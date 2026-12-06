// Copyright (c) dWallet Labs, Ltd.
// SPDX-License-Identifier: BSD-3-Clause-Clear

//! Producer side of OCS inclusion proofs.
//!
//! [`ProofProvider`] is the abstraction the relay-server-side and the
//! sui-state-direct local consumer share: "give me the current state of an Ika
//! object plus a Merkle inclusion proof against the checkpoint where it
//! was last modified."
//!
//! [`LocalProofProvider`] is the only impl right now. It wraps a raw
//! [`SuiTransport`] (direct gRPC) and a [`ProofCache`] that memoises the
//! `ModifiedObjectTree` per checkpoint so concurrent readers don't each
//! pay an O(checkpoint_size) tree build.
//!
//! The sui-state-mirrored side reaches a remote provider via anemo (see
//! `ika-network::sui_state_mirror::SuiStateMirrorClient`) and adapts the
//! responses into the same [`VerifiedObjectResponse`] shape; consumers see
//! the same trait either way.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::future::{BoxFuture, FutureExt, Shared};
use moka::future::Cache;
use moka::policy::EvictionPolicy;
use prometheus::{
    HistogramVec, IntCounter, IntCounterVec, IntGaugeVec, Registry,
    register_histogram_vec_with_registry, register_int_counter_vec_with_registry,
    register_int_counter_with_registry, register_int_gauge_vec_with_registry,
};
use serde::{Deserialize, Serialize};
use sui_light_client::proof::ocs::{ModifiedObjectTree, OCSInclusionProof};
use sui_types::base_types::{ObjectID, ObjectRef};
use sui_types::digests::TransactionDigest;
use sui_types::full_checkpoint_content::CheckpointData;
use sui_types::messages_checkpoint::{
    CertifiedCheckpointSummary, CheckpointArtifacts, CheckpointSequenceNumber,
};
use sui_types::object::Object;

use ika_sui_client::grpc::{
    MAX_CHECKPOINT_OBJECT_STATES, PART_READ_MAX_DURATION, PartReadProgress, SuiGrpcClient,
    is_object_state_cap_error, object_state_cap_error,
};
use ika_sui_client::transport::{
    CheckpointObjectStates, DynamicFieldEntry, SuiTransport, TransportError,
    check_checkpoint_written_versions_increase,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info, warn};

/// Serving-side cap on the number of object ids one `BatchVerifiedObjects`
/// request may carry — each id costs one inclusion-proof build, so this bounds
/// per-request work. Sized to comfortably exceed the largest legitimate batch
/// (the validator set, read whole by `get_validators` / `get_validator_inners`;
/// `max_validator_count` is configurable but realistically in the hundreds)
/// while still cutting off an abusive flood.
const MAX_BATCH_OBJECTS: usize = 4096;

/// Serving-side cap on `VerifiedDynamicFieldsPage` page size — one inclusion-proof build
/// per entry. The gRPC backend clamps too; this is the relay's own bound.
const MAX_DYNAMIC_FIELDS_PAGE_SIZE: u32 = 1000;

/// Producer-side metrics for the `ProofProvider` layer. sui-state-direct nodes
/// running [`LocalProofProvider`] populate the local-only counters
/// (`*_built_total`, `tree_cache_*`); sui-state-mirrored nodes running
/// `SuiMirrorProofProvider` populate the relay-call counters
/// (`relay_*`). Both share `dynamic_fields_walk_*` which counts at the wrapper
/// layer.
#[derive(Clone, Debug)]
pub struct ProofProviderMetrics {
    // -- LocalProofProvider (sui-state-direct) --
    /// Inclusion proofs successfully constructed, by request kind.
    pub proof_built_total: IntCounterVec, // labels: ["kind"="object"|"dynamic_fields_page_entry"|"batch_entry"]
    /// Proof construction failures, by kind and reason.
    pub proof_build_failures_total: IntCounterVec, // labels: ["kind", "reason"]
    /// Times we found the per-checkpoint `ModifiedObjectTree` in cache
    /// and didn't have to refetch + rebuild.
    pub proof_tree_cache_hits_total: IntCounter,
    /// Cache miss → had to fetch the full checkpoint and build the tree.
    pub proof_tree_cache_misses_total: IntCounter,
    /// Proofs reused from the durable verified-state snapshot cache after the
    /// current object's last-modifying checkpoint was pruned upstream.
    pub proof_snapshot_cache_hits_total: IntCounter,

    // -- SuiMirrorProofProvider (sui-state-mirrored) --
    /// Relay calls initiated by a sui-state-mirrored provider, by op label.
    pub relay_request_total: IntCounterVec, // labels: ["op"]
    /// Relay calls that failed (after exhausting the peer fallback list).
    pub relay_failures_total: IntCounterVec, // labels: ["op", "reason"="not_found"|"network"]
    /// Per-peer relay failovers: a peer errored and we tried the next one.
    /// Fires *before* the all-peers-exhausted `relay_failures_total`, so a
    /// single flaky serving peer is visible long before total outage. Peer
    /// label is bounded-cardinality (the committee).
    pub relay_peer_failover_total: IntCounterVec, // labels: ["op", "peer"]

    // -- SuiStateMirrorServer (sui-state-direct serving side) --
    /// Relay requests served to peers, by op. Lets a serving (direct)
    /// validator see how much load the mirrored fleet puts on it.
    pub serve_request_total: IntCounterVec, // labels: ["op"]
    /// Relay requests served, attributed to the requesting peer (for the
    /// object/dynamic-fields/snapshot ops). Bounded-cardinality peer label.
    pub serve_request_by_peer_total: IntCounterVec, // labels: ["op", "peer"]
    /// Serving-side handler latency, by op.
    pub serve_latency_seconds: HistogramVec, // labels: ["op"]
    /// Changesets of checkpoints too large to read whole, read in parts to
    /// serve a `changeset_page`, by outcome: `served`, or `failed` (the part
    /// read failed or passed the entry cap; the page is refused with the
    /// reason instead of skipping the checkpoint, so mirrored nodes reading
    /// through this relay cannot advance past it until it is served).
    pub serve_changeset_part_reads_total: IntCounterVec, // labels: ["outcome"]

    // -- Dynamic-field walk (both roles) --
    /// Children scanned in `verified_dynamic_fields_page` (across all pages).
    pub dynamic_fields_walk_entries_seen_total: IntCounter,
    /// Children successfully verified and returned.
    pub dynamic_fields_walk_entries_returned_total: IntCounter,
    /// Children skipped because their previous_transaction or object
    /// hadn't been indexed yet — picked up on the next tick.
    pub dynamic_fields_walk_entries_skipped_transient_total: IntCounter,
    /// Children skipped because building their proof failed with an encoding
    /// error — e.g. the defining checkpoint holds a transaction this binary
    /// cannot decode — or because the defining checkpoint was too large to
    /// fetch. The rest of the page is still served; the skipped id is
    /// reported to the consumer like a pruned one.
    pub dynamic_fields_walk_entries_skipped_encoding_total: IntCounter,

    // -- Static info gauges (set once at startup; value is always 1) --
    /// `role_info{role}` — set to 1 with the validator's role label.
    /// Lets dashboards filter sui-state-direct vs sui-state-mirrored without pinning to the
    /// `instance` scrape label.
    pub role_info: IntGaugeVec,
    /// `anchor_info{epoch}` — set to 1 to publish the head Sui epoch
    /// this validator booted at (post-bootstrap or post-hydrate). The
    /// digest itself is the operator-pinned constant; what dashboards
    /// want to see is *which committee* we're tracking right now.
    pub anchor_info: IntGaugeVec,

    // -- Latency histograms --
    /// Wall time for proof construction on the producer side, by kind.
    /// Captures the local hot path (cache lookup or tree build + proof
    /// extraction). Zero on sui-state-mirrored.
    pub proof_build_latency_seconds: HistogramVec,
    /// Wall time for a relay request round-trip on the consumer side,
    /// by op. Captures network + remote-side proof construction. Zero
    /// on sui-state-direct (no relay calls).
    pub relay_request_latency_seconds: HistogramVec,
}

impl ProofProviderMetrics {
    pub fn new(registry: &Registry) -> Arc<Self> {
        let metrics = Arc::new(Self {
            proof_built_total: register_int_counter_vec_with_registry!(
                "ika_ocs_proof_built_total",
                "OCS inclusion proofs successfully constructed (sui-state-direct only)",
                &["kind"],
                registry,
            )
            .unwrap(),
            proof_build_failures_total: register_int_counter_vec_with_registry!(
                "ika_ocs_proof_build_failures_total",
                "OCS proof construction failures (sui-state-direct only)",
                &["kind", "reason"],
                registry,
            )
            .unwrap(),
            proof_tree_cache_hits_total: register_int_counter_with_registry!(
                "ika_ocs_proof_tree_cache_hits_total",
                "Per-checkpoint ModifiedObjectTree found in cache",
                registry,
            )
            .unwrap(),
            proof_tree_cache_misses_total: register_int_counter_with_registry!(
                "ika_ocs_proof_tree_cache_misses_total",
                "Per-checkpoint ModifiedObjectTree not in cache; refetched and rebuilt",
                registry,
            )
            .unwrap(),
            proof_snapshot_cache_hits_total: register_int_counter_with_registry!(
                "ika_ocs_proof_snapshot_cache_hits_total",
                "OCS proofs reused from the durable verified-state snapshot cache after upstream pruning",
                registry,
            )
            .unwrap(),
            relay_request_total: register_int_counter_vec_with_registry!(
                "ika_ocs_relay_request_total",
                "SuiStateMirror relay calls initiated by a sui-state-mirrored provider",
                &["op"],
                registry,
            )
            .unwrap(),
            relay_failures_total: register_int_counter_vec_with_registry!(
                "ika_ocs_relay_failures_total",
                "Relay calls that failed (after peer fallback exhausted)",
                &["op", "reason"],
                registry,
            )
            .unwrap(),
            relay_peer_failover_total: register_int_counter_vec_with_registry!(
                "ika_ocs_relay_peer_failover_total",
                "Per-peer relay failovers (a serving peer errored and we tried the next); fires before the all-peers-exhausted relay_failures_total",
                &["op", "peer"],
                registry,
            )
            .unwrap(),
            serve_request_total: register_int_counter_vec_with_registry!(
                "ika_ocs_serve_request_total",
                "SuiStateMirror relay requests served to peers (sui-state-direct serving side)",
                &["op"],
                registry,
            )
            .unwrap(),
            serve_request_by_peer_total: register_int_counter_vec_with_registry!(
                "ika_ocs_serve_request_by_peer_total",
                "SuiStateMirror relay requests served, attributed to the requesting peer (bounded-cardinality)",
                &["op", "peer"],
                registry,
            )
            .unwrap(),
            serve_latency_seconds: register_histogram_vec_with_registry!(
                "ika_ocs_serve_latency_seconds",
                "SuiStateMirror serving-side handler latency, by op",
                &["op"],
                vec![
                    0.0005, 0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
                ],
                registry,
            )
            .unwrap(),
            serve_changeset_part_reads_total: register_int_counter_vec_with_registry!(
                "ika_ocs_serve_changeset_part_reads_total",
                "Changesets of checkpoints too large to read whole, read in parts to serve a changeset_page (sui-state-direct serving side), by outcome: served, or failed (the page is refused with the reason; mirrored nodes reading through this relay cannot advance past the checkpoint)",
                &["outcome"],
                registry,
            )
            .unwrap(),
            dynamic_fields_walk_entries_seen_total: register_int_counter_with_registry!(
                "ika_ocs_dynamic_fields_walk_entries_seen_total",
                "Children scanned during a verified dynamic-field walk",
                registry,
            )
            .unwrap(),
            dynamic_fields_walk_entries_returned_total: register_int_counter_with_registry!(
                "ika_ocs_dynamic_fields_walk_entries_returned_total",
                "Children successfully verified and returned to the consumer",
                registry,
            )
            .unwrap(),
            dynamic_fields_walk_entries_skipped_transient_total: register_int_counter_with_registry!(
                "ika_ocs_dynamic_fields_walk_entries_skipped_transient_total",
                "Children skipped due to a transient indexer race; retried next tick",
                registry,
            )
            .unwrap(),
            dynamic_fields_walk_entries_skipped_encoding_total: register_int_counter_with_registry!(
                "ika_ocs_dynamic_fields_walk_entries_skipped_encoding_total",
                "Children skipped because building their proof failed with an encoding error (e.g. an undecodable defining checkpoint) or a defining checkpoint too large to fetch; the rest of the page is still served",
                registry,
            )
            .unwrap(),
            role_info: register_int_gauge_vec_with_registry!(
                "ika_ocs_role_info",
                "OCS role for this validator (set to 1; role carried in label)",
                &["role"],
                registry,
            )
            .unwrap(),
            anchor_info: register_int_gauge_vec_with_registry!(
                "ika_ocs_anchor_info",
                "Sui epoch the validator's committee head was at on boot \
                 (set to 1; epoch in label)",
                &["epoch"],
                registry,
            )
            .unwrap(),
            proof_build_latency_seconds: register_histogram_vec_with_registry!(
                "ika_ocs_proof_build_latency_seconds",
                "Wall time for proof construction on the producer side",
                &["kind"],
                // Sub-millisecond resolution — proof construction is
                // either a cache hit (~µs) or a tree build (~ms).
                vec![
                    0.0001, 0.0005, 0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.25, 0.5, 1.0,
                    2.5, 5.0,
                ],
                registry,
            )
            .unwrap(),
            relay_request_latency_seconds: register_histogram_vec_with_registry!(
                "ika_ocs_relay_request_latency_seconds",
                "Wall time for a relay round-trip on the consumer side",
                &["op"],
                // Network round-trip dominates; floor ~hundreds of µs.
                vec![
                    0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
                ],
                registry,
            )
            .unwrap(),
        });
        // Present at 0 from the start, so an alert on `failed` reads 0 rather
        // than absent on a relay that never served a too-large checkpoint.
        for outcome in ["served", "failed"] {
            metrics
                .serve_changeset_part_reads_total
                .with_label_values(&[outcome]);
        }
        metrics
    }

    pub fn new_for_testing() -> Arc<Self> {
        Self::new(&Registry::new())
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VerifiedObjectResponse {
    pub object: Object,
    pub summary: CertifiedCheckpointSummary,
    pub proof: OCSInclusionProof,
    /// Provider's view of the current Sui checkpoint head. Receiver uses
    /// this to bound staleness.
    pub claimed_latest_checkpoint_seq: CheckpointSequenceNumber,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VerifiedObjectEntry {
    pub object: Object,
    pub checkpoint_seq: CheckpointSequenceNumber,
    pub proof: OCSInclusionProof,
    /// For entries surfaced by a dynamic-field walk (`verified_dynamic_fields_page`):
    /// the field's key — stringified `TypeTag` of the name and its BCS
    /// value. Lets the consumer bind a value object to its parent collection
    /// (an `ObjectTable`/`ObjectBag` value is owned by its `Field`, not the
    /// collection UID). Empty for direct/batch object reads.
    #[serde(default)]
    pub dynamic_field_name_type: String,
    #[serde(default)]
    pub dynamic_field_name_bcs: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BatchVerifiedObjectsResponse {
    pub summaries: BTreeMap<CheckpointSequenceNumber, CertifiedCheckpointSummary>,
    /// Parallel to request `ids`. `None` = couldn't construct (e.g.,
    /// upstream pruned the touching checkpoint).
    pub results: Vec<Option<VerifiedObjectEntry>>,
    pub claimed_latest_checkpoint_seq: CheckpointSequenceNumber,
}

/// Enumerate the dynamic-field children of `parent_id`, one verified page
/// at a time. `parent_id` is any dynamic-field-backed collection — `Bag`,
/// `Table`, `ObjectTable`, `ObjectBag`, or a raw dynamic / dynamic-object
/// field — since at the Sui level they are all dynamic fields hanging off a
/// `UID`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedDynamicFieldsPageRequest {
    pub parent_id: ObjectID,
    pub page_size: Option<u32>,
    pub page_token: Option<Vec<u8>>,
}

/// One verified page of a parent's dynamic-field children. `entries` are the
/// proven children (each an object plus its field key — see
/// `VerifiedObjectEntry`); `summaries` carries each distinct last-modifying
/// checkpoint summary once (BLS dedup); `next_page_token` continues the walk.
/// The parent object itself is **not** returned: it is inlined inside its own
/// parent struct and so isn't fetchable by id — a consumer that needs
/// omission detection reads the authenticated collection `size` from verified
/// parent state instead.
#[derive(Debug, Serialize, Deserialize)]
pub struct VerifiedDynamicFieldsPageResponse {
    pub summaries: BTreeMap<CheckpointSequenceNumber, CertifiedCheckpointSummary>,
    pub entries: Vec<VerifiedObjectEntry>,
    pub next_page_token: Option<Vec<u8>>,
    pub claimed_latest_checkpoint_seq: CheckpointSequenceNumber,
    /// Children the upstream LISTED for this page but could not build a
    /// proof for — typically because the child's defining checkpoint was
    /// already pruned upstream, which is PERMANENT: the entry would be
    /// silently missing from every future page too. Being live-listed
    /// proves the child still exists on-chain, so the consumer can resolve
    /// each id through a verified object read, whose committee-verified
    /// cache fallback serves entries whose defining checkpoint is gone.
    /// `serde(default)` keeps wire compatibility with older relays.
    #[serde(default)]
    pub skipped_entry_ids: Vec<ObjectID>,
}

#[async_trait]
pub trait ProofProvider: Send + Sync {
    async fn verified_object(&self, id: ObjectID)
    -> Result<VerifiedObjectResponse, TransportError>;

    async fn batch_verified_objects(
        &self,
        ids: &[ObjectID],
    ) -> Result<BatchVerifiedObjectsResponse, TransportError>;

    /// Verified, paginated enumeration of a parent object's dynamic-field
    /// children. Generic over the collection kind — `Bag`, `Table`,
    /// `ObjectTable`, `ObjectBag`, and raw dynamic / dynamic-object fields are
    /// all dynamic fields under a `UID`, so this one call covers every
    /// dynamic-field-backed collection. Each child carries its own inclusion
    /// proof and field key; the caller binds it to `parent_id` via the
    /// proof-bound owner (`dynamic_field_child_owned_by`), since an inclusion
    /// proof alone shows the object existed, not that it belongs to the
    /// requested collection.
    async fn verified_dynamic_fields_page(
        &self,
        request: VerifiedDynamicFieldsPageRequest,
    ) -> Result<VerifiedDynamicFieldsPageResponse, TransportError>;

    /// [`Self::verified_dynamic_fields_page`] for a collection that must be
    /// read whole, such as a table stored in chunks: a page that leaves out a
    /// child it listed (a non-empty `skipped_entry_ids`) is a failed answer.
    /// The error is `Network`, never `NotFound`, so the caller retries and
    /// never takes it for absent data. A provider that asks several relays
    /// overrides this to ask the next relay in the same pass.
    async fn verified_dynamic_fields_page_whole(
        &self,
        request: VerifiedDynamicFieldsPageRequest,
    ) -> Result<VerifiedDynamicFieldsPageResponse, TransportError> {
        let parent_id = request.parent_id;
        let page = self.verified_dynamic_fields_page(request).await?;
        match page_left_out_children(parent_id, &page) {
            Some(message) => Err(TransportError::Network(message)),
            None => Ok(page),
        }
    }

    /// Checkpoint `seq`'s changeset read in parts, to serve mirrored nodes a
    /// checkpoint whose whole read is over the decode limit. Nothing read here
    /// is trusted: the receiver binds the object states to the summary's
    /// committed artifacts digest. Only a provider over a direct fullnode
    /// reads parts; the default refuses.
    async fn checkpoint_changeset_in_parts(
        &self,
        seq: CheckpointSequenceNumber,
    ) -> Result<CheckpointChangeset, TransportError> {
        Err(TransportError::TooLarge(format!(
            "checkpoint {seq} is over the decode limit, and this provider cannot read it in parts"
        )))
    }

    /// Whether checkpoint `seq` is known to be too large to read whole, so a
    /// caller can skip the whole read. The default knows nothing.
    fn known_too_large(&self, _seq: CheckpointSequenceNumber) -> bool {
        false
    }
}

/// Why `page` of `parent_id`'s children cannot serve a read of the whole
/// collection, or `None` when it left out no child it listed.
pub(crate) fn page_left_out_children(
    parent_id: ObjectID,
    page: &VerifiedDynamicFieldsPageResponse,
) -> Option<String> {
    (!page.skipped_entry_ids.is_empty()).then(|| {
        format!(
            "the page of {parent_id}'s dynamic fields left out {} listed children it could not \
             prove, and the collection must be read whole",
            page.skipped_entry_ids.len()
        )
    })
}

/// Read-only bridge to the durable, already-verified object snapshots owned by
/// the connector. The producer consults it only after fetching the current Sui
/// object and requiring an exact object-reference match, so a stale snapshot
/// can never be served as current.
pub trait ProofSnapshotCache: Send + Sync {
    fn get_proof_snapshot(
        &self,
        id: ObjectID,
    ) -> Option<(VerifiedObjectEntry, CertifiedCheckpointSummary)>;
}

/// One object's proof as the producer builds it: the defining checkpoint, the
/// entry, and that checkpoint's summary.
pub type ProofBuildResult = Result<
    (
        CheckpointSequenceNumber,
        VerifiedObjectEntry,
        CertifiedCheckpointSummary,
    ),
    TransportError,
>;

/// The producer's fallback when building a proof failed `NotFound` (the
/// object's defining checkpoint is pruned upstream): serve the cached
/// snapshot, but only when its object reference equals `current_object_ref`,
/// the object as the node's Sui source reports it now. Returns the result and
/// whether the snapshot was used. Public so connector-level tests can drive the
/// exact rule the provider applies.
///
/// Sui 1.85.1 and later answer a read of a pruned checkpoint or transaction
/// with `OutOfRange` and the reason `BELOW_EARLIEST_AVAILABLE`, which the
/// gRPC client maps to `BelowEarliestAvailable`. That answer takes the
/// fallback too. With no exact snapshot, the build's own error is returned
/// unchanged.
pub fn recover_pruned_proof(
    result: ProofBuildResult,
    proof_snapshot_cache: Option<&dyn ProofSnapshotCache>,
    current_object_ref: ObjectRef,
) -> (ProofBuildResult, bool) {
    let error = match result {
        Err(error) if error.is_not_found_or_below_earliest_available() => error,
        other => return (other, false),
    };
    let recovered = proof_snapshot_cache
        .and_then(|cache| cache.get_proof_snapshot(current_object_ref.0))
        .filter(|(entry, _)| entry.object.compute_object_reference() == current_object_ref)
        .map(|(entry, summary)| (entry.checkpoint_seq, entry, summary));
    match recovered {
        Some(recovered) => (Ok(recovered), true),
        None => (Err(error), false),
    }
}

fn record_proof_build_failure(metrics: &ProofProviderMetrics, kind: &str, err: &TransportError) {
    let reason = match err {
        // Sui's below-earliest-available answer is the pruned-data answer Sui
        // 1.83 gave as `NotFound`, so it counts under the same label.
        TransportError::NotFound(_) | TransportError::BelowEarliestAvailable(_) => "not_found",
        TransportError::Encoding(_) => "encoding",
        TransportError::Network(_) => "network",
        TransportError::TooLarge(_) => "too_large",
    };
    metrics
        .proof_build_failures_total
        .with_label_values(&[kind, reason])
        .inc();
}

/// A listed page's children after proving: the summaries the proven entries
/// anchor to (one per checkpoint), the entries, and the listed ids that could
/// not be proven.
struct ProvenDynamicFields {
    summaries: BTreeMap<CheckpointSequenceNumber, CertifiedCheckpointSummary>,
    entries: Vec<VerifiedObjectEntry>,
    skipped_entry_ids: Vec<ObjectID>,
}

/// Prove each listed dynamic-field child with `prove_entry`, isolating
/// failures that belong to one entry from failures of the source.
///
/// - `NotFound` skips the entry: not indexed yet (picked up next tick), or its
///   defining checkpoint is pruned and no exact snapshot exists.
///   `BelowEarliestAvailable`, the gRPC client's mapping of Sui 1.85.1's
///   `OutOfRange` answer for pruned data, is skipped the same way.
/// - `Encoding` skips the entry: something about THIS entry cannot be decoded
///   or built — typically its defining checkpoint carries a transaction this
///   binary cannot decode. Failing the page instead hid every other child of
///   the collection for as long as that checkpoint stayed undecodable, which
///   halted the bag event pump outright. Warned once per id per
///   `UNPROVABLE_ENTRY_WARN_INTERVAL`, since the pump re-walks the bag many
///   times a second.
/// - `TooLarge` skips the entry the same way: the response holding its
///   defining checkpoint is over the client's decode limit. That is a
///   property of this entry's checkpoint, not of the source, so failing the
///   page would again hide every other child of the collection.
/// - `Network` fails the page: the source itself is unreachable, and the
///   consumer must back off rather than read a page that silently lost every
///   entry.
///
/// Skipped ids are reported in `skipped_entry_ids`; a direct consumer resolves
/// them through its verified cache. The listing is untrusted, so a skip only
/// ever delays delivery and never affects safety.
async fn prove_listed_dynamic_fields<F, Fut>(
    listed: Vec<DynamicFieldEntry>,
    metrics: &ProofProviderMetrics,
    warned_unprovable_entries: &Cache<ObjectID, ()>,
    prove_entry: F,
) -> Result<ProvenDynamicFields, TransportError>
where
    F: Fn(ObjectID) -> Fut,
    Fut: Future<Output = ProofBuildResult>,
{
    metrics
        .dynamic_fields_walk_entries_seen_total
        .inc_by(listed.len() as u64);
    let mut page = ProvenDynamicFields {
        summaries: BTreeMap::new(),
        entries: Vec::with_capacity(listed.len()),
        skipped_entry_ids: Vec::new(),
    };
    for entry in listed {
        match prove_entry(entry.object_id).await {
            Ok((seq, mut verified_entry, summary)) => {
                // Carry the field key so the consumer can bind this entry
                // to `parent_id` even when it's an `ObjectTable`/`ObjectBag`
                // value object (owned by its `Field`, not the collection).
                verified_entry.dynamic_field_name_type = entry.name_type;
                verified_entry.dynamic_field_name_bcs = entry.name_value_bcs;
                page.summaries.entry(seq).or_insert(summary);
                metrics
                    .proof_built_total
                    .with_label_values(&["dynamic_fields_page_entry"])
                    .inc();
                metrics.dynamic_fields_walk_entries_returned_total.inc();
                page.entries.push(verified_entry);
            }
            // Children created very recently may not yet be resolvable
            // (object 404 because the indexer hasn't caught up; or
            // `get_transaction_checkpoint` 404 because the previous tx
            // isn't indexed in a checkpoint yet). Skip and let the next
            // tick pick them up — relayer's listing is untrusted anyway,
            // so dropping a child only delays delivery, never breaks
            // safety. Sui 1.85.1 and later answer a pruned defining
            // checkpoint with `OutOfRange` and the reason
            // `BELOW_EARLIEST_AVAILABLE`, which the gRPC client maps to
            // `BelowEarliestAvailable`; it is skipped the same way.
            Err(error) if error.is_not_found_or_below_earliest_available() => {
                metrics
                    .dynamic_fields_walk_entries_skipped_transient_total
                    .inc();
                page.skipped_entry_ids.push(entry.object_id);
            }
            Err(error @ (TransportError::Encoding(_) | TransportError::TooLarge(_))) => {
                record_proof_build_failure(metrics, "dynamic_fields_page_entry", &error);
                metrics
                    .dynamic_fields_walk_entries_skipped_encoding_total
                    .inc();
                let id = entry.object_id;
                if warned_unprovable_entries.contains_key(&id) {
                    debug!(?id, %error, "dynamic-field child still cannot be proven; skipped");
                } else {
                    warned_unprovable_entries.insert(id, ()).await;
                    warn!(
                        ?id,
                        %error,
                        "dynamic-field child cannot be proven; skipping it and serving the \
                         rest of the page"
                    );
                }
                page.skipped_entry_ids.push(id);
            }
            Err(error) => {
                record_proof_build_failure(metrics, "dynamic_fields_page_entry", &error);
                return Err(error);
            }
        }
    }
    Ok(page)
}

#[derive(Clone, Debug)]
pub struct ProofCacheConfig {
    /// Capacity of the per-checkpoint tree cache, in object states summed
    /// over the cached trees. A tree holds about 220 bytes per object state
    /// (a 72-byte leaf, its position-map share and about two 32-byte Merkle
    /// nodes), so the default of 32 million is about 7 GB at most. A
    /// checkpoint read whole holds at most a few million states, so many
    /// ordinary trees fit; one tree built from the part read may take up to
    /// `MAX_CHECKPOINT_OBJECT_STATES` (also 32 million). The cache evicts the
    /// least recently used trees to admit a new one, so even a tree that
    /// takes the whole capacity is kept and reused. `tree_ttl` still bounds
    /// residency.
    pub tree_capacity: u64,
    pub tree_ttl: Duration,
    /// LRU capacity for the `tx_digest → checkpoint_seq` map. This mapping is
    /// immutable once a tx is committed, so entries never go stale; the bound
    /// only caps memory. Serves relayed reads without a `get_transaction_checkpoint`
    /// round-trip to the full node.
    pub tx_checkpoint_capacity: u64,
}

impl Default for ProofCacheConfig {
    fn default() -> Self {
        Self {
            tree_capacity: 32_000_000,
            tree_ttl: Duration::from_secs(300),
            tx_checkpoint_capacity: 8_192,
        }
    }
}

/// Per-checkpoint `ModifiedObjectTree` cache. The tree build is the
/// expensive part of proof construction (O(N) hashes for N modified
/// objects) and many proofs against the same checkpoint share it.
struct ProofCache {
    /// Keyed by checkpoint sequence. Holds both the summary and the tree
    /// so we can serve proofs without re-fetching either. Weighed by each
    /// tree's object states, and evicted least recently used first. moka's
    /// default policy admits a new entry that needs room only when it has
    /// been looked up more often than the entries it would evict, which a
    /// tree just built never has: a large part-read tree was then dropped as
    /// soon as it was built, and every later proof against its checkpoint
    /// read all the parts and built the tree again.
    trees: Cache<CheckpointSequenceNumber, Arc<CachedCheckpoint>>,
    /// `tx_digest → checkpoint_seq`, immutable once committed. Saves a
    /// `get_transaction_checkpoint` full-node round-trip per relayed read.
    tx_checkpoints: Cache<TransactionDigest, CheckpointSequenceNumber>,
    /// Checkpoints whose whole read was over the decode limit. A checkpoint
    /// never changes, so the whole read is not tried for them again: their
    /// trees are built from the part reads at once.
    too_large_checkpoints: Cache<CheckpointSequenceNumber, ()>,
    /// Checkpoints whose part read passed `MAX_CHECKPOINT_OBJECT_STATES`. A
    /// checkpoint never changes, so they are refused at once, before any
    /// read and without waiting for `part_read_builds`, for the process's
    /// lifetime (a bounded set, not expired with the tree cache: re-reading
    /// one would cost a part read up to the cap every time).
    over_state_cap_checkpoints: Cache<CheckpointSequenceNumber, ()>,
    /// One tree build from the part read at a time, so at most one such
    /// build's peak memory is in use at once. A build takes the permit for
    /// the part read and the tree build, and keeps it until its tree is in
    /// the cache and the cache has applied the tree's weight (evicting
    /// others); a failed build gives it back when it ends. A changeset read
    /// in parts takes the same permit for its read. Waiting for it is bounded
    /// by [`PART_READ_PERMIT_WAIT`].
    part_read_builds: Arc<Semaphore>,
    /// Slots of the part reads running in tasks of their own; see
    /// [`MAX_DETACHED_PART_READS`].
    detached_part_reads: Arc<Semaphore>,
    /// Checkpoints whose part read was abandoned (see
    /// [`read_parts_watched`]): refused at once for
    /// [`PART_READ_FAILURE_MEMORY`].
    part_read_failures: Cache<CheckpointSequenceNumber, ()>,
    /// The reads the running part read has completed; one part read runs at
    /// a time, under `part_read_builds`.
    part_read_progress: Arc<PartReadProgress>,
    /// Tree part reads running in tasks of their own, by checkpoint.
    running_trees: RunningPartReads<Arc<CachedCheckpoint>>,
    /// Changeset part reads running in tasks of their own, by checkpoint.
    running_changesets: RunningPartReads<Arc<CheckpointChangeset>>,
    /// Changesets of checkpoints too large to read whole, read in parts and
    /// served to mirrored nodes. Weighed by object states, least recently
    /// used evicted first, like `trees`.
    changesets: Cache<CheckpointSequenceNumber, Arc<CheckpointChangeset>>,
    /// Checkpoints whose changeset passed [`MAX_CHANGESET_ENTRY_OBJECT_STATES`]:
    /// refused at once, before any read and without waiting for
    /// `part_read_builds`, for the process's lifetime, like
    /// `over_state_cap_checkpoints`.
    changeset_over_cap: Cache<CheckpointSequenceNumber, ()>,
}

/// How many too-large checkpoint numbers [`ProofCache`] remembers (for the
/// tree cache's lifetime, `ProofCacheConfig::tree_ttl`), and how many
/// checkpoint numbers over each object-state cap (for the process's
/// lifetime).
const TOO_LARGE_CHECKPOINTS_CAPACITY: u64 = 1_024;

/// How long a part-read build, or a changeset read in parts, waits for the
/// part-read build permit before failing as `Network`, a retriable error. It
/// applies to every such read, the node's own included. Another checkpoint's
/// part read can hold the permit for a long time (see
/// [`PART_READ_NO_PROGRESS_DEADLINE`]); a read queued behind it no longer
/// waits that long. A relayed request whose wait for the permit is most of its time gets
/// this answer before the relay client's 30 s deadline, and tries another
/// relay.
const PART_READ_PERMIT_WAIT: Duration = Duration::from_secs(20);

/// How long a part read may go without completing any of its reads before it
/// is abandoned. Each read has its own deadline, up to about 4 minutes with
/// its retries (`PART_READ_MAX_DURATION`), but a checkpoint can need about 225,000
/// of them, so a part read on a degraded fullnode could hold the single
/// part-read build permit, and so every other part read, for hours. A slow
/// fullnode that keeps completing reads is never cut off by this; one that
/// completes none for longer than any single read may take has stalled.
const PART_READ_NO_PROGRESS_DEADLINE: Duration = Duration::from_secs(5 * 60);

// A part read must not be cut off while one of its reads may still be within
// its own tries.
const _: () = assert!(
    PART_READ_NO_PROGRESS_DEADLINE.as_millis() > PART_READ_MAX_DURATION.as_millis(),
    "the no-progress window must exceed one read's whole retry budget"
);

/// Backstop on one part read as a whole, however it progresses: about 225,000
/// reads at 16 in flight finish within 6 hours at up to about 1.5 s per read,
/// more than ten times a healthy fullnode's latency.
const PART_READ_BACKSTOP: Duration = Duration::from_secs(6 * 60 * 60);

/// How often a running part read's progress is checked.
const PART_READ_PROGRESS_CHECK: Duration = Duration::from_secs(10);

/// How long a checkpoint whose part read was abandoned (no progress for
/// [`PART_READ_NO_PROGRESS_DEADLINE`], or past [`PART_READ_BACKSTOP`]) is
/// refused at once, without reading.
const PART_READ_FAILURE_MEMORY: Duration = Duration::from_secs(10 * 60);

/// How many part reads that relayed requests start may run in tasks of their
/// own at once, waiting for the permit or reading. Such a part read outlives
/// a request whose client gave up, so the requests clients abandon cannot
/// leave more than this many behind; past it, a relayed request that would
/// start another gets a retriable `Network` error at once. A request for a
/// checkpoint whose part read is already running joins it without a slot,
/// and the node's own requests (not relayed) need none.
const MAX_DETACHED_PART_READS: usize = 4;

tokio::task_local! {
    /// Set while a request relayed from a peer is served; see
    /// [`serve_relayed`].
    static RELAYED: ();
}

/// Serve `request` as one relayed from a peer: a part read it starts takes
/// one of the [`MAX_DETACHED_PART_READS`] slots. The relay server wraps every
/// provider call in it; the node's own reads do not.
pub async fn serve_relayed<F: Future>(request: F) -> F::Output {
    RELAYED.scope((), request).await
}

fn is_relayed() -> bool {
    RELAYED.try_with(|_| ()).is_ok()
}

/// A part read running in a task of its own, which requests for the same
/// checkpoint join.
type RunningPartRead<T> = Shared<BoxFuture<'static, Result<T, TransportError>>>;

/// The part reads running in tasks of their own, by checkpoint.
struct RunningPartReads<T> {
    running: parking_lot::Mutex<HashMap<CheckpointSequenceNumber, RunningPartRead<T>>>,
}

impl<T> Default for RunningPartReads<T> {
    fn default() -> Self {
        Self {
            running: parking_lot::Mutex::new(HashMap::new()),
        }
    }
}

/// Where the running part reads of one kind live in a [`ProofCache`].
type RunningSelector<T> = fn(&ProofCache) -> &RunningPartReads<T>;

fn running_trees(cache: &ProofCache) -> &RunningPartReads<Arc<CachedCheckpoint>> {
    &cache.running_trees
}

fn running_changesets(cache: &ProofCache) -> &RunningPartReads<Arc<CheckpointChangeset>> {
    &cache.running_changesets
}

/// Takes a part read out of its running set when its task ends, however it
/// ends.
struct LeaveRunning<T: 'static> {
    cache: Arc<ProofCache>,
    running: RunningSelector<T>,
    seq: CheckpointSequenceNumber,
}

impl<T: 'static> Drop for LeaveRunning<T> {
    fn drop(&mut self) {
        (self.running)(&self.cache).running.lock().remove(&self.seq);
    }
}

/// The most object states a changeset entry served to mirrored nodes carries.
/// An entry ships about 72 bytes per state (id, version, digest), so the cap
/// keeps one entry near 150 MB, under the 1 GiB p2p frame, and bounds what a
/// mirrored node decodes and re-derives the artifacts digest over. Sui allows
/// a checkpoint about 131 million object states, so a legitimate checkpoint
/// can pass the cap: its changeset is then refused with the reason, and
/// mirrored nodes cannot advance past it through relays.
pub const MAX_CHANGESET_ENTRY_OBJECT_STATES: usize = 2_000_000;

/// A checkpoint's certified summary and the latest written state of each
/// object its transactions wrote: what a changeset entry carries.
pub type CheckpointChangeset = (CertifiedCheckpointSummary, CheckpointObjectStates);

/// The two reads of the node's own fullnode that building a checkpoint's tree
/// or changeset makes. A seam so the build paths can be tested without a
/// fullnode.
#[async_trait]
trait CheckpointReads: Send + Sync + 'static {
    /// The whole checkpoint, under the client's decode limit.
    async fn whole_checkpoint(
        &self,
        seq: CheckpointSequenceNumber,
    ) -> Result<CheckpointData, TransportError>;

    /// The summary and object states, read in parts, refused past
    /// `max_states` states, counting each completed read in `progress`.
    async fn checkpoint_in_parts(
        &self,
        seq: CheckpointSequenceNumber,
        max_states: usize,
        progress: Arc<PartReadProgress>,
    ) -> Result<CheckpointChangeset, TransportError>;
}

#[async_trait]
impl CheckpointReads for SuiGrpcClient {
    async fn whole_checkpoint(
        &self,
        seq: CheckpointSequenceNumber,
    ) -> Result<CheckpointData, TransportError> {
        self.get_full_checkpoint(seq).await
    }

    async fn checkpoint_in_parts(
        &self,
        seq: CheckpointSequenceNumber,
        max_states: usize,
        progress: Arc<PartReadProgress>,
    ) -> Result<CheckpointChangeset, TransportError> {
        self.get_checkpoint_object_states_in_parts_up_to(seq, max_states, &progress)
            .await
    }
}

/// The part-read build permit, waited for at most [`PART_READ_PERMIT_WAIT`].
async fn acquire_part_read_permit(
    cache: &ProofCache,
    seq: CheckpointSequenceNumber,
) -> Result<OwnedSemaphorePermit, TransportError> {
    match tokio::time::timeout(
        PART_READ_PERMIT_WAIT,
        cache.part_read_builds.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(error)) => Err(TransportError::Network(format!(
            "part-read build permit: {error}"
        ))),
        Err(_) => Err(TransportError::Network(format!(
            "checkpoint {seq}: waited {PART_READ_PERMIT_WAIT:?} for the part-read build permit, \
             held by another part read; retry"
        ))),
    }
}

/// Refuse a part read of `seq` at once when it is remembered past `cap`
/// (in `over_cap`) or abandoned recently (see [`read_parts_watched`]).
fn refuse_remembered_part_read(
    cache: &ProofCache,
    seq: CheckpointSequenceNumber,
    over_cap: &Cache<CheckpointSequenceNumber, ()>,
    cap: usize,
) -> Result<(), TransportError> {
    if over_cap.contains_key(&seq) {
        return Err(object_state_cap_error(seq, cap));
    }
    if cache.part_read_failures.contains_key(&seq) {
        return Err(TransportError::Network(format!(
            "checkpoint {seq}: its part read was abandoned recently (no progress, or past its \
             backstop); not read in parts again for {PART_READ_FAILURE_MEMORY:?}"
        )));
    }
    Ok(())
}

/// Run `read`, a part read, while it progresses. Its progress is the count of
/// reads completed in `cache.part_read_progress` (one part read runs at a
/// time, under the permit). A part read that completes no read for
/// [`PART_READ_NO_PROGRESS_DEADLINE`], or runs past [`PART_READ_BACKSTOP`], is
/// abandoned and remembered in `cache.part_read_failures`; one past the
/// object-state cap is remembered in `over_cap`.
async fn read_parts_watched<T, Read, ReadFut>(
    cache: &ProofCache,
    seq: CheckpointSequenceNumber,
    over_cap: &Cache<CheckpointSequenceNumber, ()>,
    read: Read,
) -> Result<T, TransportError>
where
    Read: FnOnce() -> ReadFut,
    ReadFut: Future<Output = Result<T, TransportError>>,
{
    let read = read();
    tokio::pin!(read);
    let started = tokio::time::Instant::now();
    let mut completed = cache.part_read_progress.completed();
    let mut progressed_at = started;
    let mut check = tokio::time::interval(PART_READ_PROGRESS_CHECK);
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let abandoned = loop {
        tokio::select! {
            result = &mut read => {
                if let Err(error) = &result
                    && is_object_state_cap_error(error)
                {
                    over_cap.insert(seq, ()).await;
                }
                return result;
            }
            _ = check.tick() => {
                let now = tokio::time::Instant::now();
                let now_completed = cache.part_read_progress.completed();
                if now_completed != completed {
                    completed = now_completed;
                    progressed_at = now;
                }
                if now.saturating_duration_since(progressed_at) >= PART_READ_NO_PROGRESS_DEADLINE {
                    break format!("completed no read for {PART_READ_NO_PROGRESS_DEADLINE:?}");
                }
                if now.saturating_duration_since(started) >= PART_READ_BACKSTOP {
                    break format!("ran past its {PART_READ_BACKSTOP:?} backstop");
                }
            }
        }
    };
    cache.part_read_failures.insert(seq, ()).await;
    warn!(
        seq,
        reason = %abandoned,
        "checkpoint part read abandoned; the checkpoint is not read in parts again for a while"
    );
    Err(TransportError::Network(format!(
        "checkpoint {seq}: part read {abandoned}"
    )))
}

/// Run `task`, a part read and what is built from it, in a task of its own,
/// and return its result. A relayed request's handler is dropped when the
/// client gives up at its 30 s deadline; a part read tied to the handler was
/// abandoned with it, and every retry started over, so a part read longer
/// than that never completed over relays. Run apart, it finishes, bounded by
/// the permit's wait, [`read_parts_watched`] and the object-state cap, and
/// caches its result for the next request.
///
/// A request for a checkpoint whose part read of this kind (`running`) is
/// already running joins it. A relayed request (see [`serve_relayed`]) that
/// starts one takes one of [`MAX_DETACHED_PART_READS`] slots, or gets a
/// retriable error at once; the node's own requests start one without a
/// slot.
async fn run_part_read<T, Task, TaskFut>(
    cache: &Arc<ProofCache>,
    running: RunningSelector<T>,
    seq: CheckpointSequenceNumber,
    task: Task,
) -> Result<T, TransportError>
where
    T: Clone + Send + Sync + 'static,
    Task: FnOnce(Arc<ProofCache>) -> TaskFut + Send + 'static,
    TaskFut: Future<Output = Result<T, TransportError>> + Send + 'static,
{
    // The task is spawned after the lock is released: a runtime that is
    // shutting down drops a spawned future at once, and its `LeaveRunning`
    // takes the same lock.
    let (read, start) = {
        let mut reads = running(cache).running.lock();
        match reads.get(&seq) {
            Some(read) => (read.clone(), None),
            None => {
                let slot = if is_relayed() {
                    Some(
                        cache
                            .detached_part_reads
                            .clone()
                            .try_acquire_owned()
                            .map_err(|_| {
                                TransportError::Network(format!(
                                    "checkpoint {seq}: {MAX_DETACHED_PART_READS} part reads \
                                     relayed requests started are already running or waiting; \
                                     retry"
                                ))
                            })?,
                    )
                } else {
                    None
                };
                let (sender, receiver) = tokio::sync::oneshot::channel();
                let read: RunningPartRead<T> = async move {
                    receiver.await.unwrap_or_else(|_| {
                        Err(TransportError::Network(format!(
                            "checkpoint {seq}: its part-read task ended without a result"
                        )))
                    })
                }
                .boxed()
                .shared();
                reads.insert(seq, read.clone());
                (read, Some((sender, slot)))
            }
        }
    };
    if let Some((sender, slot)) = start {
        let leave = LeaveRunning {
            cache: cache.clone(),
            running,
            seq,
        };
        let task_cache = cache.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _leave = leave;
            let _ = sender.send(task(task_cache).await);
        });
    }
    read.await
}

struct CachedCheckpoint {
    summary: CertifiedCheckpointSummary,
    tree: ModifiedObjectTree,
    /// How many object states the tree holds: its weight in the cache.
    object_states: usize,
}

/// Checkpoint `seq`'s summary and tree from `cache`, or built and cached.
///
/// The whole read runs in the caller: a relayed request's whole read stays
/// under the server's inflight caps and ends with the request.
/// Simultaneous misses of the same checkpoint share one whole read. A
/// checkpoint too large to read whole is built from its part read in a task
/// of its own (see [`run_part_read`] and [`build_from_part_read`]), which
/// simultaneous requests for that checkpoint join. A hit
/// counts in `proof_tree_cache_hits_total`, a build in
/// `proof_tree_cache_misses_total`, and a caller that waited for another's
/// build in neither.
async fn get_or_build_checkpoint<Full, FullFut, Parts, PartsFut>(
    cache: &Arc<ProofCache>,
    metrics: &ProofProviderMetrics,
    seq: CheckpointSequenceNumber,
    fetch_full: Full,
    fetch_parts: Parts,
) -> Result<Arc<CachedCheckpoint>, TransportError>
where
    Full: FnOnce() -> FullFut,
    FullFut: Future<Output = Result<CheckpointData, TransportError>>,
    Parts: FnOnce() -> PartsFut + Send + 'static,
    PartsFut: Future<Output = Result<CheckpointChangeset, TransportError>> + Send + 'static,
{
    if let Some(cached) = cache.trees.get(&seq).await {
        metrics.proof_tree_cache_hits_total.inc();
        return Ok(cached);
    }
    let whole = cache
        .trees
        .try_get_with(seq, async {
            metrics.proof_tree_cache_misses_total.inc();
            build_from_whole_read(seq, cache, fetch_full)
                .await
                .map(Arc::new)
        })
        .await
        .map_err(|error| (*error).clone());
    match whole {
        Err(TransportError::TooLarge(_)) => {
            refuse_remembered_part_read(
                cache,
                seq,
                &cache.over_state_cap_checkpoints,
                MAX_CHECKPOINT_OBJECT_STATES,
            )?;
            run_part_read(cache, running_trees, seq, move |cache| async move {
                build_from_part_read(seq, &cache, fetch_parts).await
            })
            .await
        }
        other => other,
    }
}

/// Checkpoint `seq`'s tree, read from the node's own fullnode through `reads`
/// and cached (see [`get_or_build_checkpoint`]).
async fn checkpoint_tree<R: CheckpointReads>(
    cache: &Arc<ProofCache>,
    metrics: &Arc<ProofProviderMetrics>,
    seq: CheckpointSequenceNumber,
    reads: &Arc<R>,
) -> Result<Arc<CachedCheckpoint>, TransportError> {
    let parts = reads.clone();
    let progress = cache.part_read_progress.clone();
    get_or_build_checkpoint(
        cache,
        metrics,
        seq,
        || reads.whole_checkpoint(seq),
        move || async move {
            parts
                .checkpoint_in_parts(seq, MAX_CHECKPOINT_OBJECT_STATES, progress)
                .await
        },
    )
    .await
}

/// Checkpoint `seq`'s tree from its whole read. When the whole read is over
/// the client's decode limit (`TooLarge`), `seq` is remembered in
/// `cache.too_large_checkpoints` and `TooLarge` returned, for the part read
/// to take over. For a `seq` already too large the whole read is not tried,
/// and a `seq` remembered past the object-state cap is refused at once. Any
/// other error of `fetch_full` is returned as is.
async fn build_from_whole_read<Full, FullFut>(
    seq: CheckpointSequenceNumber,
    cache: &ProofCache,
    fetch_full: Full,
) -> Result<CachedCheckpoint, TransportError>
where
    Full: FnOnce() -> FullFut,
    FullFut: Future<Output = Result<CheckpointData, TransportError>>,
{
    if cache.over_state_cap_checkpoints.contains_key(&seq) {
        return Err(object_state_cap_error(seq, MAX_CHECKPOINT_OBJECT_STATES));
    }
    // Remembered only when the whole read itself was too large, so a retry of
    // a remembered checkpoint does not renew its lifetime.
    if cache.too_large_checkpoints.contains_key(&seq) {
        return Err(TransportError::TooLarge(format!(
            "checkpoint {seq} is known to be over the decode limit"
        )));
    }
    match fetch_full().await {
        Ok(data) => {
            check_checkpoint_written_versions_increase(&data)?;
            let artifacts = CheckpointArtifacts::from(&data);
            build_tree(seq, data.checkpoint_summary, &artifacts)
        }
        Err(TransportError::TooLarge(reason)) => {
            info!(
                seq,
                reason, "whole checkpoint is over the decode limit; reading its effects in parts"
            );
            cache.too_large_checkpoints.insert(seq, ()).await;
            Err(TransportError::TooLarge(reason))
        }
        Err(error) => Err(error),
    }
}

/// Build checkpoint `seq`'s tree from its part read, and cache it.
///
/// `fetch_parts` reads the summary and folds each transaction's effects in
/// separate, smaller reads. It runs under the part-read build permit, waited
/// for at most [`PART_READ_PERMIT_WAIT`] and kept until the tree is in the
/// cache and the cache has applied its weight (evicting others), so at most
/// one part-read build's peak memory is in use at once. A tree another build
/// cached while this one waited is returned as is. The read is bounded by
/// [`read_parts_watched`]; a checkpoint whose read is abandoned, or past the
/// object-state cap, is remembered and refused at once.
async fn build_from_part_read<Parts, PartsFut>(
    seq: CheckpointSequenceNumber,
    cache: &ProofCache,
    fetch_parts: Parts,
) -> Result<Arc<CachedCheckpoint>, TransportError>
where
    Parts: FnOnce() -> PartsFut,
    PartsFut: Future<Output = Result<CheckpointChangeset, TransportError>>,
{
    refuse_remembered_part_read(
        cache,
        seq,
        &cache.over_state_cap_checkpoints,
        MAX_CHECKPOINT_OBJECT_STATES,
    )?;
    let held = acquire_part_read_permit(cache, seq).await?;
    if let Some(cached) = cache.trees.get(&seq).await {
        return Ok(cached);
    }
    let (summary, states) =
        read_parts_watched(cache, seq, &cache.over_state_cap_checkpoints, fetch_parts).await?;
    if *summary.sequence_number() != seq {
        return Err(TransportError::Encoding(format!(
            "asked for checkpoint {seq}, got the summary of {}",
            summary.sequence_number()
        )));
    }
    let built = Arc::new(build_tree(
        seq,
        summary,
        &CheckpointArtifacts::from_object_states(states),
    )?);
    cache.trees.insert(seq, built.clone()).await;
    cache.trees.run_pending_tasks().await;
    drop(held);
    Ok(built)
}

/// Checkpoint `seq`'s changeset from `cache`, or read in parts by
/// `read_parts` and cached. Like a part-read build: simultaneous requests
/// share one read, under the part-read build permit (waited for at most
/// [`PART_READ_PERMIT_WAIT`]) and watched by [`read_parts_watched`]. A
/// checkpoint past [`MAX_CHANGESET_ENTRY_OBJECT_STATES`], or past the tree
/// cap, is remembered and refused at once, as is one whose read passed the
/// deadline. `seq` is remembered as too large to read whole, so a relay
/// serving it again skips its whole reads.
async fn get_or_read_changeset<Parts, PartsFut>(
    cache: &ProofCache,
    seq: CheckpointSequenceNumber,
    read_parts: Parts,
) -> Result<Arc<CheckpointChangeset>, TransportError>
where
    Parts: FnOnce() -> PartsFut,
    PartsFut: Future<Output = Result<CheckpointChangeset, TransportError>>,
{
    if cache.over_state_cap_checkpoints.contains_key(&seq) {
        return Err(object_state_cap_error(
            seq,
            MAX_CHANGESET_ENTRY_OBJECT_STATES,
        ));
    }
    refuse_remembered_part_read(
        cache,
        seq,
        &cache.changeset_over_cap,
        MAX_CHANGESET_ENTRY_OBJECT_STATES,
    )?;
    if !cache.too_large_checkpoints.contains_key(&seq) {
        cache.too_large_checkpoints.insert(seq, ()).await;
    }
    cache
        .changesets
        .try_get_with(seq, async {
            let _held = acquire_part_read_permit(cache, seq).await?;
            let (summary, states) =
                read_parts_watched(cache, seq, &cache.changeset_over_cap, read_parts).await?;
            if *summary.sequence_number() != seq {
                return Err(TransportError::Encoding(format!(
                    "asked for checkpoint {seq}, got the summary of {}",
                    summary.sequence_number()
                )));
            }
            Ok(Arc::new((summary, states)))
        })
        .await
        .map_err(|error| (*error).clone())
}

/// Checkpoint `seq`'s changeset, read in parts from the node's own fullnode
/// through `reads`, at most [`MAX_CHANGESET_ENTRY_OBJECT_STATES`] states, in
/// a task of its own that simultaneous requests join (see [`run_part_read`]).
async fn checkpoint_changeset<R: CheckpointReads>(
    cache: &Arc<ProofCache>,
    seq: CheckpointSequenceNumber,
    reads: &Arc<R>,
) -> Result<Arc<CheckpointChangeset>, TransportError> {
    refuse_remembered_part_read(
        cache,
        seq,
        &cache.changeset_over_cap,
        MAX_CHANGESET_ENTRY_OBJECT_STATES,
    )?;
    let reads = reads.clone();
    run_part_read(cache, running_changesets, seq, move |cache| async move {
        let progress = cache.part_read_progress.clone();
        get_or_read_changeset(&cache, seq, || {
            reads.checkpoint_in_parts(seq, MAX_CHANGESET_ENTRY_OBJECT_STATES, progress)
        })
        .await
    })
    .await
}

/// A build of checkpoint `seq`'s tree in place: the whole read, then, when it
/// is too large, the part read, both in the caller.
#[cfg(test)]
async fn build_cached_checkpoint<Full, FullFut, Parts, PartsFut>(
    seq: CheckpointSequenceNumber,
    cache: &ProofCache,
    fetch_full: Full,
    fetch_parts: Parts,
) -> Result<Arc<CachedCheckpoint>, TransportError>
where
    Full: FnOnce() -> FullFut,
    FullFut: Future<Output = Result<CheckpointData, TransportError>>,
    Parts: FnOnce() -> PartsFut,
    PartsFut: Future<Output = Result<CheckpointChangeset, TransportError>>,
{
    match build_from_whole_read(seq, cache, fetch_full).await {
        Ok(built) => Ok(Arc::new(built)),
        Err(TransportError::TooLarge(_)) => build_from_part_read(seq, cache, fetch_parts).await,
        Err(error) => Err(error),
    }
}

/// Sui's `ModifiedObjectTree` over `artifacts`, with `summary`.
fn build_tree(
    seq: CheckpointSequenceNumber,
    summary: CertifiedCheckpointSummary,
    artifacts: &CheckpointArtifacts,
) -> Result<CachedCheckpoint, TransportError> {
    let object_states = artifacts
        .object_states()
        .map_err(|e| TransportError::Encoding(format!("object states of {seq}: {e}")))?
        .len();
    let tree = ModifiedObjectTree::new(artifacts)
        .map_err(|e| TransportError::Encoding(format!("ModifiedObjectTree::new({seq}): {e}")))?;
    Ok(CachedCheckpoint {
        summary,
        tree,
        object_states,
    })
}

impl ProofCache {
    fn new(cfg: &ProofCacheConfig) -> Self {
        Self {
            trees: Cache::builder()
                .max_capacity(cfg.tree_capacity)
                .weigher(|_, cached: &Arc<CachedCheckpoint>| {
                    u32::try_from(cached.object_states.max(1)).unwrap_or(u32::MAX)
                })
                .eviction_policy(EvictionPolicy::lru())
                .time_to_live(cfg.tree_ttl)
                .build(),
            tx_checkpoints: Cache::builder()
                .max_capacity(cfg.tx_checkpoint_capacity)
                .build(),
            too_large_checkpoints: Cache::builder()
                .max_capacity(TOO_LARGE_CHECKPOINTS_CAPACITY)
                .time_to_live(cfg.tree_ttl)
                .build(),
            over_state_cap_checkpoints: Cache::builder()
                .max_capacity(TOO_LARGE_CHECKPOINTS_CAPACITY)
                .build(),
            part_read_builds: Arc::new(Semaphore::new(1)),
            detached_part_reads: Arc::new(Semaphore::new(MAX_DETACHED_PART_READS)),
            part_read_failures: Cache::builder()
                .max_capacity(TOO_LARGE_CHECKPOINTS_CAPACITY)
                .time_to_live(PART_READ_FAILURE_MEMORY)
                .build(),
            part_read_progress: Arc::new(PartReadProgress::default()),
            running_trees: RunningPartReads::default(),
            running_changesets: RunningPartReads::default(),
            changesets: Cache::builder()
                .max_capacity(2 * MAX_CHANGESET_ENTRY_OBJECT_STATES as u64)
                .weigher(|_, changeset: &Arc<CheckpointChangeset>| {
                    u32::try_from(changeset.1.len().max(1)).unwrap_or(u32::MAX)
                })
                .eviction_policy(EvictionPolicy::lru())
                .time_to_live(cfg.tree_ttl)
                .build(),
            changeset_over_cap: Cache::builder()
                .max_capacity(TOO_LARGE_CHECKPOINTS_CAPACITY)
                .build(),
        }
    }
}

/// How long a dynamic-field child whose proof fails with an encoding error
/// stays warned about before it is warned again (repeats log at debug).
const UNPROVABLE_ENTRY_WARN_INTERVAL: Duration = Duration::from_secs(3600);

pub struct LocalProofProvider {
    /// The node's own direct gRPC client. Concrete (not `Arc<dyn SuiTransport>`)
    /// because proof building needs `get_transaction_checkpoint`, which is an
    /// inherent `SuiGrpcClient` method rather than part of the relay-able
    /// `SuiTransport` surface. A `LocalProofProvider` only ever runs on a
    /// sui-state-direct node over its own fullnode, so the concrete type fits.
    raw: Arc<SuiGrpcClient>,
    /// Shared with the builds that run in tasks of their own.
    cache: Arc<ProofCache>,
    proof_snapshot_cache: Option<Arc<dyn ProofSnapshotCache>>,
    metrics: Arc<ProofProviderMetrics>,
    /// Dynamic-field children recently warned about as unprovable, so a child
    /// that stays unprovable warns once per interval rather than on every walk.
    warned_unprovable_entries: Cache<ObjectID, ()>,
}

impl LocalProofProvider {
    pub fn new(
        raw: Arc<SuiGrpcClient>,
        cfg: &ProofCacheConfig,
        metrics: Arc<ProofProviderMetrics>,
    ) -> Self {
        Self {
            raw,
            cache: Arc::new(ProofCache::new(cfg)),
            proof_snapshot_cache: None,
            metrics,
            warned_unprovable_entries: Cache::builder()
                .max_capacity(1_024)
                .time_to_live(UNPROVABLE_ENTRY_WARN_INTERVAL)
                .build(),
        }
    }

    pub fn with_proof_snapshot_cache(mut self, cache: Arc<dyn ProofSnapshotCache>) -> Self {
        self.proof_snapshot_cache = Some(cache);
        self
    }

    async fn cached_checkpoint(
        &self,
        seq: CheckpointSequenceNumber,
    ) -> Result<Arc<CachedCheckpoint>, TransportError> {
        checkpoint_tree(&self.cache, &self.metrics, seq, &self.raw).await
    }

    async fn build_object_entry(
        &self,
        object: Object,
    ) -> Result<
        (
            CheckpointSequenceNumber,
            VerifiedObjectEntry,
            CertifiedCheckpointSummary,
        ),
        TransportError,
    > {
        let object_ref = object.compute_object_reference();
        let result = async {
            let cp_seq = self.tx_checkpoint(object.previous_transaction).await?;
            let cached = self.cached_checkpoint(cp_seq).await?;
            let proof = cached.tree.get_inclusion_proof(object_ref).map_err(|e| {
                TransportError::NotFound(format!("inclusion proof for {object_ref:?}: {e}"))
            })?;
            Ok((
                cp_seq,
                VerifiedObjectEntry {
                    object,
                    checkpoint_seq: cp_seq,
                    proof,
                    // Populated by the dynamic-fields-page walk (which has the field key);
                    // empty for direct/batch object reads.
                    dynamic_field_name_type: String::new(),
                    dynamic_field_name_bcs: Vec::new(),
                },
                cached.summary.clone(),
            ))
        }
        .await;

        let (result, recovered) =
            recover_pruned_proof(result, self.proof_snapshot_cache.as_deref(), object_ref);
        if recovered {
            self.metrics.proof_snapshot_cache_hits_total.inc();
        }
        result
    }

    /// `tx_digest → checkpoint_seq`, memoized. The mapping is immutable once
    /// committed, so a cache hit is always correct and saves a full-node
    /// round-trip on the serving side (the hot path for relayed reads).
    async fn tx_checkpoint(
        &self,
        tx: TransactionDigest,
    ) -> Result<CheckpointSequenceNumber, TransportError> {
        if let Some(seq) = self.cache.tx_checkpoints.get(&tx).await {
            return Ok(seq);
        }
        let seq = self.raw.get_transaction_checkpoint(tx).await?;
        self.cache.tx_checkpoints.insert(tx, seq).await;
        Ok(seq)
    }

    async fn current_head_seq(&self) -> Result<CheckpointSequenceNumber, TransportError> {
        // Watermark probe, not a summary fetch: this stamps
        // `claimed_latest_checkpoint_seq` on EVERY verified-read response,
        // so a window-bound read makes a pruning-at-head fullnode fatal to
        // every response this node serves — including the proof-snapshot
        // cache reads that exist precisely to survive pruning. The value is
        // untrusted by design (the reader folds it through `fetch_max`), so
        // the unverified watermark is semantically appropriate here.
        self.raw.get_latest_checkpoint_sequence().await
    }

    fn record_build_failure(&self, kind: &str, err: &TransportError) {
        record_proof_build_failure(&self.metrics, kind, err);
    }
}

#[async_trait]
impl ProofProvider for LocalProofProvider {
    async fn verified_object(
        &self,
        id: ObjectID,
    ) -> Result<VerifiedObjectResponse, TransportError> {
        let started = std::time::Instant::now();
        let object = match self.raw.get_object(id).await {
            Ok(o) => o,
            Err(e) => {
                self.record_build_failure("object", &e);
                return Err(e);
            }
        };
        let (_, entry, summary) = match self.build_object_entry(object).await {
            Ok(t) => t,
            Err(e) => {
                self.record_build_failure("object", &e);
                return Err(e);
            }
        };
        self.metrics
            .proof_built_total
            .with_label_values(&["object"])
            .inc();
        self.metrics
            .proof_build_latency_seconds
            .with_label_values(&["object"])
            .observe(started.elapsed().as_secs_f64());
        Ok(VerifiedObjectResponse {
            object: entry.object,
            summary,
            proof: entry.proof,
            claimed_latest_checkpoint_seq: self.current_head_seq().await?,
        })
    }

    async fn batch_verified_objects(
        &self,
        ids: &[ObjectID],
    ) -> Result<BatchVerifiedObjectsResponse, TransportError> {
        // Bound per-request work: the serving side builds one inclusion proof
        // per id, so an unbounded id list is unbounded server work. Reject
        // (rather than truncate) — the response is positional, so a silent
        // truncation would mis-align results with the caller's ids.
        if ids.len() > MAX_BATCH_OBJECTS {
            return Err(TransportError::Network(format!(
                "batch_verified_objects request has {} ids, over the {MAX_BATCH_OBJECTS} cap",
                ids.len()
            )));
        }
        let started = std::time::Instant::now();
        let head = self.current_head_seq().await?;
        let raw_objects = self.raw.batch_get_objects(ids).await?;
        let mut summaries: BTreeMap<CheckpointSequenceNumber, CertifiedCheckpointSummary> =
            BTreeMap::new();
        let mut results = Vec::with_capacity(raw_objects.len());
        for object in raw_objects {
            match self.build_object_entry(object).await {
                Ok((seq, entry, summary)) => {
                    summaries.entry(seq).or_insert(summary);
                    self.metrics
                        .proof_built_total
                        .with_label_values(&["batch_entry"])
                        .inc();
                    results.push(Some(entry));
                }
                Err(e) => {
                    self.record_build_failure("batch_entry", &e);
                    results.push(None);
                }
            }
        }
        self.metrics
            .proof_build_latency_seconds
            .with_label_values(&["batch"])
            .observe(started.elapsed().as_secs_f64());
        Ok(BatchVerifiedObjectsResponse {
            summaries,
            results,
            claimed_latest_checkpoint_seq: head,
        })
    }

    async fn verified_dynamic_fields_page(
        &self,
        request: VerifiedDynamicFieldsPageRequest,
    ) -> Result<VerifiedDynamicFieldsPageResponse, TransportError> {
        let started = std::time::Instant::now();
        // We deliberately do NOT fetch the parent collection object itself.
        // A Move collection (e.g. `Bag { id: UID, size: u64 }`) lives inlined
        // inside its owning struct (e.g. `DWalletCoordinatorInner`), so its
        // `id` is wrapped and `get_object(parent_id)` 404s. The dynamic-field
        // index still works via that same id, which is enough to enumerate the
        // children. Size-based omission detection is therefore deferred to the
        // consumer via the parent's verified state.
        let head = self.current_head_seq().await?;
        // Cap page size (the serving side builds one proof per entry). The
        // gRPC backend already clamps, but don't rely on the upstream's cap.
        // `None` keeps the backend default; a `Some` is clamped to our max.
        let page_size = request
            .page_size
            .map(|n| n.min(MAX_DYNAMIC_FIELDS_PAGE_SIZE));
        let page = self
            .raw
            .list_dynamic_fields(request.parent_id, page_size, request.page_token)
            .await?;

        let ProvenDynamicFields {
            summaries,
            entries,
            skipped_entry_ids,
        } = prove_listed_dynamic_fields(
            page.entries,
            &self.metrics,
            &self.warned_unprovable_entries,
            |id| async move {
                let object = self.raw.get_object(id).await?;
                self.build_object_entry(object).await
            },
        )
        .await?;

        self.metrics
            .proof_build_latency_seconds
            .with_label_values(&["dynamic_fields_page"])
            .observe(started.elapsed().as_secs_f64());
        Ok(VerifiedDynamicFieldsPageResponse {
            summaries,
            entries,
            next_page_token: page.next_page_token,
            claimed_latest_checkpoint_seq: head,
            skipped_entry_ids,
        })
    }

    async fn checkpoint_changeset_in_parts(
        &self,
        seq: CheckpointSequenceNumber,
    ) -> Result<CheckpointChangeset, TransportError> {
        let changeset = checkpoint_changeset(&self.cache, seq, &self.raw).await?;
        Ok((*changeset).clone())
    }

    fn known_too_large(&self, seq: CheckpointSequenceNumber) -> bool {
        self.cache.too_large_checkpoints.contains_key(&seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use ika_sui_client::transport::fold_written_object_states;
    use sui_light_client::proof::ocs::{ModifiedObjectTree, OCSTarget};
    use sui_types::base_types::{ObjectDigest, SequenceNumber};
    use sui_types::committee::Committee as SuiCommittee;
    use sui_types::crypto::AuthorityKeyPair;
    use sui_types::digests::CheckpointContentsDigest;
    use sui_types::effects::{TransactionEffects, TransactionEffectsAPI, TransactionEffectsV1};
    use sui_types::gas::GasCostSummary;
    use sui_types::messages_checkpoint::{
        CheckpointArtifacts, CheckpointCommitment, CheckpointSummary,
    };
    use sui_types::object::Owner;
    use sui_types::test_checkpoint_data_builder::TestCheckpointBuilder;
    use tokio::task::yield_now;
    use tokio::time::{sleep, timeout};

    struct StaticSnapshotCache {
        entry: VerifiedObjectEntry,
        summary: CertifiedCheckpointSummary,
    }

    impl ProofSnapshotCache for StaticSnapshotCache {
        fn get_proof_snapshot(
            &self,
            id: ObjectID,
        ) -> Option<(VerifiedObjectEntry, CertifiedCheckpointSummary)> {
            (id == self.entry.object.id()).then(|| {
                let entry = bcs::from_bytes(
                    &bcs::to_bytes(&self.entry).expect("verified entry must serialize"),
                )
                .expect("verified entry must deserialize");
                (entry, self.summary.clone())
            })
        }
    }

    fn snapshot_cache(
        committee: &SuiCommittee,
        keys: &[AuthorityKeyPair],
        seq: CheckpointSequenceNumber,
        object: &Object,
    ) -> StaticSnapshotCache {
        let (id, version, digest) = object.compute_object_reference();
        let artifacts =
            CheckpointArtifacts::from_object_states(BTreeMap::from([(id, (version, digest))]));
        let artifacts_digest = artifacts.digest().expect("artifacts digest");
        let summary = CheckpointSummary {
            epoch: committee.epoch(),
            sequence_number: seq,
            network_total_transactions: 0,
            content_digest: CheckpointContentsDigest::new([0; 32]),
            previous_digest: None,
            epoch_rolling_gas_cost_summary: GasCostSummary::default(),
            timestamp_ms: 0,
            checkpoint_commitments: vec![CheckpointCommitment::from(artifacts_digest)],
            end_of_epoch_data: None,
            version_specific_data: Vec::new(),
        };
        let summary =
            CertifiedCheckpointSummary::new_from_keypairs_for_testing(summary, keys, committee);
        let proof = ModifiedObjectTree::new(&artifacts)
            .expect("modified object tree")
            .get_inclusion_proof(object.compute_object_reference())
            .expect("inclusion proof");
        StaticSnapshotCache {
            entry: VerifiedObjectEntry {
                object: object.clone(),
                checkpoint_seq: seq,
                proof,
                dynamic_field_name_type: String::new(),
                dynamic_field_name_bcs: Vec::new(),
            },
            summary,
        }
    }

    #[test]
    fn pruned_proof_reuses_only_an_exact_current_snapshot() {
        let (committee, keys) = SuiCommittee::new_simple_test_committee();
        let id = ObjectID::from_single_byte(0xA1);
        let owner = Owner::ObjectOwner(ObjectID::from_single_byte(0xB2).into());
        let cached_object = Object::with_id_owner_version_for_testing(
            id,
            SequenceNumber::from(7u64),
            owner.clone(),
        );
        let cache = snapshot_cache(&committee, &keys, 42, &cached_object);

        let (recovered, cache_hit) = recover_pruned_proof(
            Err(TransportError::NotFound("checkpoint pruned".into())),
            Some(&cache),
            cached_object.compute_object_reference(),
        );
        assert!(cache_hit);
        let (_, entry, _) = recovered.expect("exact-current snapshot must recover the proof");
        assert_eq!(
            entry.object.compute_object_reference(),
            cached_object.compute_object_reference()
        );

        let newer_object =
            Object::with_id_owner_version_for_testing(id, SequenceNumber::from(8u64), owner);
        let (rejected, cache_hit) = recover_pruned_proof(
            Err(TransportError::NotFound("checkpoint pruned".into())),
            Some(&cache),
            newer_object.compute_object_reference(),
        );
        assert!(!cache_hit);
        assert!(matches!(rejected, Err(TransportError::NotFound(_))));
    }

    /// A proof build that fails with `BelowEarliestAvailable` is counted
    /// under the failure reason "not_found", as Sui 1.83's `NotFound` for
    /// pruned data was, and not under "network".
    ///
    /// Fault: count `BelowEarliestAvailable` under "network" in
    /// `record_proof_build_failure` again; this test then fails.
    #[test]
    fn a_below_earliest_available_build_failure_is_counted_as_not_found() {
        let metrics = ProofProviderMetrics::new_for_testing();
        record_proof_build_failure(
            &metrics,
            "object",
            &TransportError::BelowEarliestAvailable("pruned".into()),
        );
        assert_eq!(
            metrics
                .proof_build_failures_total
                .with_label_values(&["object", "not_found"])
                .get(),
            1
        );
        assert_eq!(
            metrics
                .proof_build_failures_total
                .with_label_values(&["object", "network"])
                .get(),
            0
        );
    }

    /// Sui 1.85.1's answer for a read below the fullnode's lowest kept
    /// checkpoint, as the gRPC client maps it.
    fn sui_below_earliest_available_answer() -> TransportError {
        TransportError::BelowEarliestAvailable(
            "requested data below earliest available; lowest available checkpoint is 251000000"
                .into(),
        )
    }

    /// Sui 1.85.1 and later answer a pruned defining checkpoint or
    /// transaction with `OutOfRange` and the reason
    /// `BELOW_EARLIEST_AVAILABLE`, which the gRPC client maps to
    /// `BelowEarliestAvailable`. The fallback serves the exact current
    /// snapshot for it, as for `NotFound`. With no exact snapshot the
    /// build's own error comes back unchanged.
    ///
    /// Fault: match only `TransportError::NotFound` in `recover_pruned_proof`
    /// again; the snapshot is then not served and this test fails.
    #[test]
    fn pruned_proof_reuses_an_exact_snapshot_on_sui_below_earliest_available_answer() {
        let (committee, keys) = SuiCommittee::new_simple_test_committee();
        let id = ObjectID::from_single_byte(0xA1);
        let owner = Owner::ObjectOwner(ObjectID::from_single_byte(0xB2).into());
        let cached_object = Object::with_id_owner_version_for_testing(
            id,
            SequenceNumber::from(7u64),
            owner.clone(),
        );
        let cache = snapshot_cache(&committee, &keys, 42, &cached_object);

        let (recovered, cache_hit) = recover_pruned_proof(
            Err(sui_below_earliest_available_answer()),
            Some(&cache),
            cached_object.compute_object_reference(),
        );
        assert!(cache_hit);
        let (_, entry, _) = recovered.expect("exact-current snapshot must recover the proof");
        assert_eq!(
            entry.object.compute_object_reference(),
            cached_object.compute_object_reference()
        );

        let newer_object =
            Object::with_id_owner_version_for_testing(id, SequenceNumber::from(8u64), owner);
        let (rejected, cache_hit) = recover_pruned_proof(
            Err(sui_below_earliest_available_answer()),
            Some(&cache),
            newer_object.compute_object_reference(),
        );
        assert!(!cache_hit);
        assert!(
            matches!(&rejected, Err(TransportError::BelowEarliestAvailable(_))),
            "with no exact snapshot the build's own error comes back unchanged, got {rejected:?}"
        );
    }

    /// tonic's decode-limit refusal is `TooLarge`, not a pruned answer: the
    /// fallback does not serve a snapshot for it, even an exact one.
    ///
    /// Fault: accept `TooLarge` as pruned in `recover_pruned_proof`; the
    /// snapshot is then served and this test fails.
    #[test]
    fn pruned_proof_fallback_does_not_take_a_decode_limit_refusal() {
        let (committee, keys) = SuiCommittee::new_simple_test_committee();
        let cached_object = Object::with_id_owner_version_for_testing(
            ObjectID::from_single_byte(0xA1),
            SequenceNumber::from(7u64),
            Owner::ObjectOwner(ObjectID::from_single_byte(0xB2).into()),
        );
        let cache = snapshot_cache(&committee, &keys, 42, &cached_object);

        let (result, cache_hit) = recover_pruned_proof(
            Err(TransportError::TooLarge(
                "Error, decoded message length too large".into(),
            )),
            Some(&cache),
            cached_object.compute_object_reference(),
        );
        assert!(!cache_hit);
        assert!(matches!(result, Err(TransportError::TooLarge(_))));
    }

    fn listed(byte: u8) -> DynamicFieldEntry {
        DynamicFieldEntry {
            object_id: ObjectID::from_single_byte(byte),
            name_type: "u64".to_string(),
            name_value_bcs: bcs::to_bytes(&u64::from(byte)).unwrap(),
        }
    }

    /// The proof a healthy source builds for the listed child `id`.
    fn proven(
        committee: &SuiCommittee,
        keys: &[AuthorityKeyPair],
        id: ObjectID,
        seq: CheckpointSequenceNumber,
    ) -> ProofBuildResult {
        let object = Object::with_id_owner_version_for_testing(
            id,
            SequenceNumber::from(3u64),
            Owner::ObjectOwner(ObjectID::from_single_byte(0xFF).into()),
        );
        let StaticSnapshotCache { entry, summary } = snapshot_cache(committee, keys, seq, &object);
        Ok((seq, entry, summary))
    }

    fn proof_cache() -> Arc<ProofCache> {
        Arc::new(ProofCache::new(&ProofCacheConfig::default()))
    }

    fn unprovable_entry_cache() -> Cache<ObjectID, ()> {
        Cache::builder().max_capacity(16).build()
    }

    /// One child whose proof fails with an encoding error — the shape of a
    /// defining checkpoint this binary cannot decode — is skipped and reported,
    /// and every other child of the page is still served. Failing the page
    /// instead starved the bag event pump of every session in the bag.
    #[tokio::test]
    async fn an_entry_failing_with_an_encoding_error_is_skipped_and_the_page_served() {
        let (committee, keys) = SuiCommittee::new_simple_test_committee();
        let metrics = ProofProviderMetrics::new_for_testing();
        let warned = unprovable_entry_cache();
        let undecodable = ObjectID::from_single_byte(0x02);
        let prove = |id: ObjectID| {
            let result = if id == undecodable {
                Err(TransportError::Encoding(
                    "decode full checkpoint: unknown variant index 3".into(),
                ))
            } else if id == ObjectID::from_single_byte(0x01) {
                proven(&committee, &keys, id, 41)
            } else {
                proven(&committee, &keys, id, 43)
            };
            async move { result }
        };

        let page = prove_listed_dynamic_fields(
            vec![listed(0x01), listed(0x02), listed(0x03)],
            &metrics,
            &warned,
            prove,
        )
        .await
        .expect("an encoding failure of one entry must not fail the page");

        let served: Vec<ObjectID> = page.entries.iter().map(|e| e.object.id()).collect();
        assert_eq!(
            served,
            vec![
                ObjectID::from_single_byte(0x01),
                ObjectID::from_single_byte(0x03)
            ]
        );
        assert_eq!(page.skipped_entry_ids, vec![undecodable]);
        assert_eq!(
            page.summaries.keys().copied().collect::<Vec<_>>(),
            vec![41, 43]
        );
        // The field key still rides each served entry.
        assert_eq!(page.entries[1].dynamic_field_name_type, "u64");
        assert_eq!(
            page.entries[1].dynamic_field_name_bcs,
            bcs::to_bytes(&3u64).unwrap()
        );
        assert_eq!(
            metrics
                .dynamic_fields_walk_entries_skipped_encoding_total
                .get(),
            1
        );
        assert_eq!(
            metrics
                .proof_build_failures_total
                .with_label_values(&["dynamic_fields_page_entry", "encoding"])
                .get(),
            1
        );
        assert_eq!(metrics.dynamic_fields_walk_entries_returned_total.get(), 2);
        assert!(warned.contains_key(&undecodable));
    }

    /// A transport failure is not a property of one entry: the page fails, so
    /// the consumer backs off instead of acting on a page that silently lost
    /// its entries.
    #[tokio::test]
    async fn a_network_error_still_fails_the_page() {
        let (committee, keys) = SuiCommittee::new_simple_test_committee();
        let metrics = ProofProviderMetrics::new_for_testing();
        let unreachable = ObjectID::from_single_byte(0x02);
        let prove = |id: ObjectID| {
            let result = if id == unreachable {
                Err(TransportError::Network("connection reset".into()))
            } else {
                proven(&committee, &keys, id, 41)
            };
            async move { result }
        };

        let result = prove_listed_dynamic_fields(
            vec![listed(0x01), listed(0x02), listed(0x03)],
            &metrics,
            &unprovable_entry_cache(),
            prove,
        )
        .await;

        assert!(matches!(result, Err(TransportError::Network(_))));
        assert_eq!(
            metrics
                .proof_build_failures_total
                .with_label_values(&["dynamic_fields_page_entry", "network"])
                .get(),
            1
        );
        assert_eq!(
            metrics
                .dynamic_fields_walk_entries_skipped_encoding_total
                .get(),
            0
        );
    }

    /// One child whose defining checkpoint is over the fetch's decode limit is
    /// skipped and reported, and every other child of the page is served.
    #[tokio::test]
    async fn an_entry_whose_checkpoint_is_too_large_is_skipped_and_the_page_served() {
        let (committee, keys) = SuiCommittee::new_simple_test_committee();
        let metrics = ProofProviderMetrics::new_for_testing();
        let warned = unprovable_entry_cache();
        let oversized = ObjectID::from_single_byte(0x02);
        let prove = |id: ObjectID| {
            let result = if id == oversized {
                Err(TransportError::TooLarge(
                    "Error, decoded message length too large: found 140000000 bytes, \
                     the limit is: 134217728 bytes"
                        .into(),
                ))
            } else {
                proven(&committee, &keys, id, 41)
            };
            async move { result }
        };

        let page = prove_listed_dynamic_fields(
            vec![listed(0x01), listed(0x02), listed(0x03)],
            &metrics,
            &warned,
            prove,
        )
        .await
        .expect("a too-large checkpoint of one entry must not fail the page");

        let served: Vec<ObjectID> = page.entries.iter().map(|e| e.object.id()).collect();
        assert_eq!(
            served,
            vec![
                ObjectID::from_single_byte(0x01),
                ObjectID::from_single_byte(0x03)
            ]
        );
        assert_eq!(page.skipped_entry_ids, vec![oversized]);
        assert_eq!(
            metrics
                .proof_build_failures_total
                .with_label_values(&["dynamic_fields_page_entry", "too_large"])
                .get(),
            1
        );
        assert_eq!(
            metrics
                .dynamic_fields_walk_entries_skipped_encoding_total
                .get(),
            1
        );
        assert_eq!(metrics.dynamic_fields_walk_entries_returned_total.get(), 2);
        assert!(warned.contains_key(&oversized));
        // The decode-limit refusal is not a pruned answer. Fault: accept
        // `TooLarge` as pruned in the walk; it is then counted as a transient
        // skip and this assertion fails.
        assert_eq!(
            metrics
                .dynamic_fields_walk_entries_skipped_transient_total
                .get(),
            0
        );
    }

    /// NotFound keeps its existing meaning: skipped and reported, not a page
    /// failure and not counted as an encoding skip.
    #[tokio::test]
    async fn a_not_found_entry_is_still_skipped_as_transient() {
        let (committee, keys) = SuiCommittee::new_simple_test_committee();
        let metrics = ProofProviderMetrics::new_for_testing();
        let pruned = ObjectID::from_single_byte(0x01);
        let prove = |id: ObjectID| {
            let result = if id == pruned {
                Err(TransportError::NotFound("checkpoint pruned".into()))
            } else {
                proven(&committee, &keys, id, 41)
            };
            async move { result }
        };

        let page = prove_listed_dynamic_fields(
            vec![listed(0x01), listed(0x02)],
            &metrics,
            &unprovable_entry_cache(),
            prove,
        )
        .await
        .unwrap();

        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.skipped_entry_ids, vec![pruned]);
        assert_eq!(
            metrics
                .dynamic_fields_walk_entries_skipped_transient_total
                .get(),
            1
        );
        assert_eq!(
            metrics
                .dynamic_fields_walk_entries_skipped_encoding_total
                .get(),
            0
        );
    }

    /// Sui 1.85.1 and later answer a pruned defining checkpoint with
    /// `OutOfRange` and the reason `BELOW_EARLIEST_AVAILABLE`, which the gRPC
    /// client maps to `BelowEarliestAvailable`. The child is skipped and
    /// reported as for `NotFound`, and the rest of the page is served.
    ///
    /// Fault: match only `TransportError::NotFound` in the walk's skip arm
    /// again; the answer then fails the whole page and this test fails.
    #[tokio::test]
    async fn a_sui_below_earliest_available_entry_is_skipped_as_transient() {
        let (committee, keys) = SuiCommittee::new_simple_test_committee();
        let metrics = ProofProviderMetrics::new_for_testing();
        let pruned = ObjectID::from_single_byte(0x01);
        let prove = |id: ObjectID| {
            let result = if id == pruned {
                Err(sui_below_earliest_available_answer())
            } else {
                proven(&committee, &keys, id, 41)
            };
            async move { result }
        };

        let page = prove_listed_dynamic_fields(
            vec![listed(0x01), listed(0x02)],
            &metrics,
            &unprovable_entry_cache(),
            prove,
        )
        .await
        .expect("Sui's below-earliest-available answer for one entry must not fail the page");

        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.skipped_entry_ids, vec![pruned]);
        assert_eq!(
            metrics
                .dynamic_fields_walk_entries_skipped_transient_total
                .get(),
            1
        );
        assert_eq!(
            metrics
                .proof_build_failures_total
                .with_label_values(&["dynamic_fields_page_entry", "network"])
                .get(),
            0
        );
    }

    /// A checkpoint of three transactions that create, mutate, transfer and
    /// delete objects, as one whole read returns it.
    fn whole_checkpoint(seq: CheckpointSequenceNumber) -> CheckpointData {
        let mut builder = TestCheckpointBuilder::new(seq)
            .start_transaction(0)
            .create_owned_object(1)
            .create_owned_object(2)
            .create_owned_object(3)
            .finish_transaction()
            .start_transaction(0)
            .mutate_owned_object(1)
            .delete_object(2)
            .finish_transaction()
            .start_transaction(0)
            .transfer_object(3, 1)
            .create_owned_object(4)
            .finish_transaction();
        CheckpointData::from(builder.build_checkpoint())
    }

    /// What the part reads return for `data`: its summary and the object
    /// states its transactions' effects fold into, in order, or the fold's
    /// refusal.
    fn parts_of(
        data: &CheckpointData,
    ) -> Result<(CertifiedCheckpointSummary, CheckpointObjectStates), TransportError> {
        let seq = data.checkpoint_summary.sequence_number;
        let states = data.transactions.iter().try_fold(
            CheckpointObjectStates::new(),
            |mut states, transaction| {
                fold_written_object_states(seq, &mut states, &transaction.effects).map(|()| states)
            },
        )?;
        Ok((data.checkpoint_summary.clone(), states))
    }

    /// When the whole checkpoint is over the decode limit, the summary and the
    /// effects are read in parts and the tree is built from them. Every proof
    /// from that tree is byte-identical to the proof the whole checkpoint
    /// gives, and verifies, so the proof uses nothing else from the whole
    /// checkpoint.
    #[tokio::test]
    async fn a_too_large_checkpoint_is_read_in_parts_and_gives_the_same_proofs() {
        let seq = 7;
        let data = whole_checkpoint(seq);
        let parts = parts_of(&data).expect("the fixture folds");

        let from_whole = build_cached_checkpoint(
            seq,
            &proof_cache(),
            || async { Ok(data.clone()) },
            || async {
                Err::<(CertifiedCheckpointSummary, CheckpointObjectStates), _>(
                    TransportError::Network("the parts must not be read".into()),
                )
            },
        )
        .await
        .expect("the whole read succeeds");
        let parts_read = AtomicBool::new(false);
        let from_parts = build_cached_checkpoint(
            seq,
            &proof_cache(),
            || async {
                Err::<CheckpointData, _>(TransportError::TooLarge(
                    "Error, decoded message length too large: found 140000000 bytes, \
                     the limit is: 134217728 bytes"
                        .into(),
                ))
            },
            || {
                parts_read.store(true, Ordering::SeqCst);
                async { Ok(parts.clone()) }
            },
        )
        .await
        .expect("the part reads build the tree");

        assert!(parts_read.load(Ordering::SeqCst));
        assert_eq!(from_parts.summary.digest(), from_whole.summary.digest());
        let latest_refs: BTreeMap<ObjectID, ObjectRef> = data
            .transactions
            .iter()
            .flat_map(|transaction| transaction.effects.written())
            .map(|object_ref| (object_ref.0, object_ref))
            .collect();
        assert!(
            latest_refs.len() >= 4,
            "the checkpoint writes several objects"
        );
        for object_ref in latest_refs.into_values() {
            let whole_proof = from_whole
                .tree
                .get_inclusion_proof(object_ref)
                .expect("the whole read proves every written object");
            let parts_proof = from_parts
                .tree
                .get_inclusion_proof(object_ref)
                .expect("the part reads prove every written object");
            assert_eq!(
                bcs::to_bytes(&parts_proof).unwrap(),
                bcs::to_bytes(&whole_proof).unwrap(),
                "proof of {object_ref:?} differs between the two reads"
            );
            parts_proof
                .verify(&OCSTarget::new_inclusion_target(object_ref))
                .expect("the proof from the part reads verifies");
        }
    }

    /// An effects list in which one transaction's effects appear twice writes
    /// the same object versions twice. The checkpoint is refused as
    /// `Encoding` before its tree is built, on the whole-read path and on the
    /// part-read path. The child defined in it is
    /// skipped, and the rest of the page is served.
    #[tokio::test]
    async fn effects_listed_twice_are_refused_and_the_page_served() {
        let (committee, keys) = SuiCommittee::new_simple_test_committee();
        let metrics = ProofProviderMetrics::new_for_testing();
        let seq = 7;
        let mut whole = whole_checkpoint(seq);
        whole.transactions.push(whole.transactions[1].clone());
        let parts = parts_of(&whole);
        assert!(matches!(parts, Err(TransportError::Encoding(_))));

        let from_whole = build_cached_checkpoint(
            seq,
            &proof_cache(),
            || async { Ok(whole.clone()) },
            || async {
                Err::<(CertifiedCheckpointSummary, CheckpointObjectStates), _>(
                    TransportError::Network("the parts must not be read".into()),
                )
            },
        )
        .await;
        assert!(matches!(from_whole, Err(TransportError::Encoding(_))));

        let listed_twice = ObjectID::from_single_byte(0x02);
        let prove = |id: ObjectID| {
            let parts = parts.clone();
            let healthy = proven(&committee, &keys, id, 41);
            async move {
                if id != listed_twice {
                    return healthy;
                }
                match build_cached_checkpoint(
                    seq,
                    &proof_cache(),
                    || async {
                        Err::<CheckpointData, _>(TransportError::TooLarge(
                            "Error, decoded message length too large".into(),
                        ))
                    },
                    || async move { parts },
                )
                .await
                {
                    Err(error) => Err(error),
                    Ok(_) => panic!("effects listed twice must be refused"),
                }
            }
        };

        let page = prove_listed_dynamic_fields(
            vec![listed(0x01), listed(0x02), listed(0x03)],
            &metrics,
            &unprovable_entry_cache(),
            prove,
        )
        .await
        .expect("a refused effects list of one entry must not fail the page");

        let served: Vec<ObjectID> = page.entries.iter().map(|e| e.object.id()).collect();
        assert_eq!(
            served,
            vec![
                ObjectID::from_single_byte(0x01),
                ObjectID::from_single_byte(0x03)
            ]
        );
        assert_eq!(page.skipped_entry_ids, vec![listed_twice]);
        assert_eq!(
            metrics
                .proof_build_failures_total
                .with_label_values(&["dynamic_fields_page_entry", "encoding"])
                .get(),
            1
        );
    }

    /// Only a too-large whole read falls back to the part reads. Any other
    /// failure of the whole read is returned, and nothing else is read.
    #[tokio::test]
    async fn a_network_error_on_the_whole_read_is_returned_without_reading_parts() {
        let seq = 7;
        let parts = parts_of(&whole_checkpoint(seq)).expect("the fixture folds");
        let parts_read = AtomicBool::new(false);
        let result = build_cached_checkpoint(
            seq,
            &proof_cache(),
            || async {
                Err::<CheckpointData, _>(TransportError::Network("connection reset".into()))
            },
            || {
                parts_read.store(true, Ordering::SeqCst);
                async { Ok(parts.clone()) }
            },
        )
        .await;

        assert!(matches!(result, Err(TransportError::Network(_))));
        assert!(!parts_read.load(Ordering::SeqCst));
    }

    fn too_large_error() -> TransportError {
        TransportError::TooLarge("Error, decoded message length too large".into())
    }

    /// A checkpoint found too large is remembered: the next build of it reads
    /// the parts without trying the whole read again.
    #[tokio::test]
    async fn a_checkpoint_found_too_large_is_not_read_whole_again() {
        let seq = 7;
        let parts = parts_of(&whole_checkpoint(seq)).expect("the fixture folds");
        let cache = proof_cache();
        let whole_reads = AtomicU32::new(0);
        let whole_read = || {
            whole_reads.fetch_add(1, Ordering::SeqCst);
            async { Err::<CheckpointData, _>(too_large_error()) }
        };

        for _ in 0..2 {
            build_cached_checkpoint(seq, &cache, whole_read, || async { Ok(parts.clone()) })
                .await
                .expect("the part reads build the tree");
        }

        assert_eq!(whole_reads.load(Ordering::SeqCst), 1);
        assert!(cache.too_large_checkpoints.contains_key(&seq));
    }

    /// Simultaneous misses of the same checkpoint share one build, and so
    /// one set of reads.
    #[tokio::test]
    async fn simultaneous_misses_of_one_checkpoint_share_one_build() {
        let seq = 7;
        let data = whole_checkpoint(seq);
        let cache = proof_cache();
        let metrics = ProofProviderMetrics::new_for_testing();
        let whole_reads = AtomicU32::new(0);
        let whole_read = || {
            whole_reads.fetch_add(1, Ordering::SeqCst);
            let data = data.clone();
            async move {
                yield_now().await;
                Ok(data)
            }
        };
        let no_parts = || async {
            Err::<(CertifiedCheckpointSummary, CheckpointObjectStates), _>(TransportError::Network(
                "the parts must not be read".into(),
            ))
        };

        let (first, second) = tokio::join!(
            get_or_build_checkpoint(&cache, &metrics, seq, whole_read, no_parts),
            get_or_build_checkpoint(&cache, &metrics, seq, whole_read, no_parts),
        );

        let (first, second) = (first.unwrap(), second.unwrap());
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(whole_reads.load(Ordering::SeqCst), 1);
        assert_eq!(metrics.proof_tree_cache_misses_total.get(), 1);
    }

    /// Version 1 effects of the checkpoint's own transaction are refused as
    /// `Encoding` on the whole read and on the part read.
    #[tokio::test]
    async fn version_one_effects_are_refused_on_both_reads() {
        let seq = 7;
        let mut whole = whole_checkpoint(seq);
        let digest = *whole.transactions[0].effects.transaction_digest();
        let mut effects = TransactionEffects::V1(TransactionEffectsV1::default());
        *effects.transaction_digest_mut_for_testing() = digest;
        whole.transactions[0].effects = effects;
        let parts = parts_of(&whole);
        assert!(matches!(parts, Err(TransportError::Encoding(_))));

        let from_whole = build_cached_checkpoint(
            seq,
            &proof_cache(),
            || async { Ok(whole.clone()) },
            || async {
                Err::<(CertifiedCheckpointSummary, CheckpointObjectStates), _>(
                    TransportError::Network("the parts must not be read".into()),
                )
            },
        )
        .await;
        assert!(matches!(from_whole, Err(TransportError::Encoding(_))));

        let from_parts = build_cached_checkpoint(
            seq,
            &proof_cache(),
            || async { Err::<CheckpointData, _>(too_large_error()) },
            || async { parts.clone() },
        )
        .await;
        assert!(matches!(from_parts, Err(TransportError::Encoding(_))));
    }

    /// Objects written by several transactions of the checkpoint, in order:
    /// created, then mutated twice, then transferred.
    fn several_writes_checkpoint(seq: CheckpointSequenceNumber) -> CheckpointData {
        let mut builder = TestCheckpointBuilder::new(seq)
            .start_transaction(0)
            .create_owned_object(1)
            .create_owned_object(2)
            .finish_transaction()
            .start_transaction(0)
            .mutate_owned_object(1)
            .finish_transaction()
            .start_transaction(0)
            .mutate_owned_object(1)
            .mutate_owned_object(2)
            .finish_transaction()
            .start_transaction(0)
            .transfer_object(1, 1)
            .finish_transaction();
        CheckpointData::from(builder.build_checkpoint())
    }

    /// Objects wrapped, deleted and unwrapped across transactions.
    fn wraps_and_deletions_checkpoint(seq: CheckpointSequenceNumber) -> CheckpointData {
        let mut builder = TestCheckpointBuilder::new(seq)
            .start_transaction(0)
            .create_owned_object(1)
            .create_owned_object(2)
            .create_owned_object(3)
            .finish_transaction()
            .start_transaction(0)
            .wrap_object(1)
            .delete_object(2)
            .finish_transaction()
            .start_transaction(0)
            .unwrap_object(1)
            .wrap_object(3)
            .finish_transaction();
        CheckpointData::from(builder.build_checkpoint())
    }

    /// The object states the part read folds are exactly the ones Sui's
    /// `CheckpointArtifacts::from` builds from the whole checkpoint, and so
    /// is the artifacts digest a proof's tree commits to.
    #[test]
    fn folded_object_states_equal_sui_s_artifacts() {
        let fixtures = [
            ("mixed", whole_checkpoint(7)),
            ("several writes", several_writes_checkpoint(8)),
            ("wraps and deletions", wraps_and_deletions_checkpoint(9)),
        ];
        for (name, data) in fixtures {
            let (_, states) = parts_of(&data).expect("the fixture folds");
            let whole = CheckpointArtifacts::from(&data);
            assert_eq!(
                &states,
                whole.object_states().expect("object states"),
                "folded object states differ from Sui's for the {name} checkpoint"
            );
            assert_eq!(
                CheckpointArtifacts::from_object_states(states)
                    .digest()
                    .expect("artifacts digest"),
                whole.digest().expect("artifacts digest"),
                "folded artifacts digest differs from Sui's for the {name} checkpoint"
            );
        }
    }

    async fn no_parts()
    -> Result<(CertifiedCheckpointSummary, CheckpointObjectStates), TransportError> {
        Err(TransportError::Network("the parts must not be read".into()))
    }

    /// The tree cache is weighed by object states: trees whose states sum
    /// past the capacity are evicted, however few they are.
    #[tokio::test]
    async fn the_tree_cache_is_weighed_by_object_states() {
        let cache = Arc::new(ProofCache::new(&ProofCacheConfig {
            tree_capacity: 10,
            ..ProofCacheConfig::default()
        }));
        let metrics = ProofProviderMetrics::new_for_testing();
        let states_per_tree = parts_of(&whole_checkpoint(1))
            .expect("the fixture folds")
            .1
            .len();
        assert!(states_per_tree * 5 > 10);
        for seq in 1..=5 {
            let data = whole_checkpoint(seq);
            get_or_build_checkpoint(
                &cache,
                &metrics,
                seq,
                move || async move { Ok(data) },
                no_parts,
            )
            .await
            .expect("the whole read builds the tree");
        }
        cache.trees.run_pending_tasks().await;
        assert!(cache.trees.weighted_size() <= 10);
        assert!(
            cache.trees.entry_count() < 5,
            "the cache must evict trees past its object-state capacity"
        );
    }

    /// Part-read tree builds of different checkpoints run one at a time, and
    /// a build that fails gives its turn back.
    #[tokio::test]
    async fn part_read_builds_run_one_at_a_time_and_a_failed_build_releases_its_turn() {
        let cache = proof_cache();
        let metrics = ProofProviderMetrics::new_for_testing();
        let in_flight = Arc::new(AtomicU32::new(0));
        let most_in_flight = Arc::new(AtomicU32::new(0));
        let read_parts = |seq: CheckpointSequenceNumber| {
            let parts = parts_of(&whole_checkpoint(seq)).expect("the fixture folds");
            let in_flight = in_flight.clone();
            let most_in_flight = most_in_flight.clone();
            async move {
                let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                most_in_flight.fetch_max(now, Ordering::SeqCst);
                sleep(Duration::from_millis(50)).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                Ok(parts)
            }
        };
        let too_large = || async { Err::<CheckpointData, _>(too_large_error()) };

        let (first, second) = tokio::join!(
            get_or_build_checkpoint(&cache, &metrics, 7, too_large, {
                let read = read_parts(7);
                move || read
            }),
            get_or_build_checkpoint(&cache, &metrics, 8, too_large, {
                let read = read_parts(8);
                move || read
            }),
        );
        first.expect("the first part read builds");
        second.expect("the second part read builds");
        assert_eq!(
            most_in_flight.load(Ordering::SeqCst),
            1,
            "part-read builds must run one at a time"
        );

        let failed = get_or_build_checkpoint(&cache, &metrics, 9, too_large, || async {
            Err::<(CertifiedCheckpointSummary, CheckpointObjectStates), _>(TransportError::Network(
                "refused".into(),
            ))
        })
        .await;
        assert!(failed.is_err());
        let next = timeout(
            Duration::from_secs(5),
            get_or_build_checkpoint(&cache, &metrics, 10, too_large, {
                let read = read_parts(10);
                move || read
            }),
        )
        .await;
        assert!(
            matches!(next, Ok(Ok(_))),
            "a failed build must give its turn back"
        );
    }

    /// A checkpoint whose part read passed the object-state cap is
    /// remembered: the next build of it is refused with the same error at
    /// once, with no read and without waiting for the build permit.
    #[tokio::test]
    async fn a_checkpoint_over_the_state_cap_is_refused_at_once_afterwards() {
        let cache = proof_cache();
        let seq = 7;
        let first = build_cached_checkpoint(
            seq,
            &cache,
            || async { Err::<CheckpointData, _>(too_large_error()) },
            || async {
                Err::<(CertifiedCheckpointSummary, CheckpointObjectStates), _>(
                    object_state_cap_error(seq, MAX_CHECKPOINT_OBJECT_STATES),
                )
            },
        )
        .await;
        assert!(matches!(&first, Err(error) if is_object_state_cap_error(error)));

        let _held = cache.part_read_builds.acquire().await.expect("the permit");
        let reads = AtomicU32::new(0);
        let second = timeout(
            Duration::from_secs(5),
            build_cached_checkpoint(
                seq,
                &cache,
                || {
                    reads.fetch_add(1, Ordering::SeqCst);
                    async { Err::<CheckpointData, _>(too_large_error()) }
                },
                || {
                    reads.fetch_add(1, Ordering::SeqCst);
                    no_parts()
                },
            ),
        )
        .await;
        match second {
            Ok(Err(error)) if is_object_state_cap_error(&error) => {}
            _ => panic!("a checkpoint over the state cap must be refused at once"),
        }
        assert_eq!(reads.load(Ordering::SeqCst), 0);
    }

    /// Many object states for checkpoint `seq`, so that building its tree
    /// takes a while.
    fn large_parts(
        seq: CheckpointSequenceNumber,
        count: usize,
    ) -> (CertifiedCheckpointSummary, CheckpointObjectStates) {
        let summary = whole_checkpoint(seq).checkpoint_summary;
        let states = (0..count)
            .map(|_| {
                (
                    ObjectID::random(),
                    (SequenceNumber::from_u64(1), ObjectDigest::random()),
                )
            })
            .collect();
        (summary, states)
    }

    /// The part-read build permit covers the tree build too: a second
    /// part-read build, on another worker thread, starts only once the
    /// first build's tree is built and in the cache.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn part_read_builds_run_one_at_a_time_through_the_tree_build() {
        let cache = proof_cache();
        let metrics = ProofProviderMetrics::new_for_testing();
        let first_parts_read = Arc::new(AtomicBool::new(false));
        let first_in_cache_when_second_started = Arc::new(Mutex::new(None));

        let first = tokio::spawn({
            let cache = cache.clone();
            let metrics = metrics.clone();
            let first_parts_read = first_parts_read.clone();
            async move {
                get_or_build_checkpoint(
                    &cache,
                    &metrics,
                    7,
                    || async { Err::<CheckpointData, _>(too_large_error()) },
                    move || async move {
                        let parts = large_parts(7, 400_000);
                        first_parts_read.store(true, Ordering::SeqCst);
                        Ok(parts)
                    },
                )
                .await
                .map(|_| ())
            }
        });
        while !first_parts_read.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(1)).await;
        }
        let second = tokio::spawn({
            let cache = cache.clone();
            let metrics = metrics.clone();
            let seen = first_in_cache_when_second_started.clone();
            async move {
                let parts = parts_of(&whole_checkpoint(8)).expect("the fixture folds");
                let probe = cache.clone();
                get_or_build_checkpoint(
                    &cache,
                    &metrics,
                    8,
                    || async { Err::<CheckpointData, _>(too_large_error()) },
                    move || async move {
                        let in_cache = probe.trees.contains_key(&7);
                        *seen.lock().unwrap() = Some(in_cache);
                        Ok(parts)
                    },
                )
                .await
                .map(|_| ())
            }
        });
        first.await.unwrap().expect("the first part read builds");
        second.await.unwrap().expect("the second part read builds");
        assert_eq!(
            *first_in_cache_when_second_started.lock().unwrap(),
            Some(true),
            "a part-read build must hold its permit through the tree build"
        );
    }

    /// A part-read build keeps its permit until the cache has weighed its
    /// tree: when the next part-read build starts, the cache's own counters
    /// already show one tree at its full capacity, and that tree is the later
    /// one, admitted in place of the earlier. The test runs no cache
    /// maintenance itself, so only the build's own maintenance can have
    /// updated the counters.
    #[tokio::test]
    async fn a_part_read_build_waits_for_the_previous_tree_to_be_weighed() {
        let states = parts_of(&whole_checkpoint(1))
            .expect("the fixture folds")
            .1
            .len();
        let cache = Arc::new(ProofCache::new(&ProofCacheConfig {
            tree_capacity: states as u64,
            ..ProofCacheConfig::default()
        }));
        let metrics = ProofProviderMetrics::new_for_testing();
        let too_large = || async { Err::<CheckpointData, _>(too_large_error()) };
        for seq in [1, 2] {
            let parts = parts_of(&whole_checkpoint(seq)).expect("the fixture folds");
            get_or_build_checkpoint(&cache, &metrics, seq, too_large, move || async move {
                Ok(parts)
            })
            .await
            .expect("the part read builds");
        }
        let cache_when_third_started = Arc::new(Mutex::new(None));
        let parts = parts_of(&whole_checkpoint(3)).expect("the fixture folds");
        let (probe, seen) = (cache.clone(), cache_when_third_started.clone());
        get_or_build_checkpoint(&cache, &metrics, 3, too_large, move || {
            *seen.lock().unwrap() = Some((
                probe.trees.entry_count(),
                probe.trees.weighted_size(),
                probe.trees.contains_key(&1),
                probe.trees.contains_key(&2),
            ));
            async { Ok(parts) }
        })
        .await
        .expect("the part read builds");
        assert_eq!(
            *cache_when_third_started.lock().unwrap(),
            Some((1, states as u64, false, true)),
            "the later tree must be in the cache, weighed, before the next part-read build"
        );
    }

    /// A part-read tree that needs nearly the whole capacity is admitted,
    /// evicting smaller trees that were looked up many times, and the next
    /// lookup of its checkpoint is a cache hit, with no part read. So is a
    /// second such tree right after it, which evicts the first.
    #[tokio::test]
    async fn near_capacity_part_read_trees_are_admitted_and_reused() {
        const CAPACITY: usize = 1_000;
        let cache = Arc::new(ProofCache::new(&ProofCacheConfig {
            tree_capacity: CAPACITY as u64,
            ..ProofCacheConfig::default()
        }));
        let metrics = ProofProviderMetrics::new_for_testing();
        for seq in 1..=5 {
            for _ in 0..10 {
                let data = whole_checkpoint(seq);
                get_or_build_checkpoint(
                    &cache,
                    &metrics,
                    seq,
                    move || async move { Ok(data) },
                    no_parts,
                )
                .await
                .expect("the whole read builds the tree");
            }
        }
        cache.trees.run_pending_tasks().await;
        assert!(cache.trees.weighted_size() > 0);

        let too_large = || async { Err::<CheckpointData, _>(too_large_error()) };
        for seq in [100, 101] {
            let part_reads = Arc::new(AtomicU32::new(0));
            let parts = large_parts(seq, CAPACITY - 10);
            for _ in 0..2 {
                let parts = parts.clone();
                let counter = part_reads.clone();
                let built = get_or_build_checkpoint(&cache, &metrics, seq, too_large, move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                    async { Ok(parts) }
                })
                .await
                .expect("the part read builds the tree");
                assert_eq!(built.object_states, CAPACITY - 10);
            }
            assert_eq!(
                part_reads.load(Ordering::SeqCst),
                1,
                "checkpoint {seq}'s tree must be served from the cache on the next lookup"
            );
            assert!(cache.trees.contains_key(&seq));
        }
        assert!(
            !cache.trees.contains_key(&100),
            "the second near-capacity tree evicts the first"
        );
    }

    /// A too-large marker lives as long as a cached tree. A checkpoint over
    /// an object-state cap is remembered for the process's lifetime: its size
    /// never changes, and reading it again costs a part read up to the cap.
    #[tokio::test]
    async fn too_large_markers_expire_with_the_tree_cache_and_over_cap_markers_do_not() {
        let cache = ProofCache::new(&ProofCacheConfig {
            tree_ttl: Duration::from_millis(100),
            ..ProofCacheConfig::default()
        });
        cache.too_large_checkpoints.insert(7, ()).await;
        cache.over_state_cap_checkpoints.insert(7, ()).await;
        cache.changeset_over_cap.insert(7, ()).await;
        sleep(Duration::from_millis(300)).await;
        assert!(
            !cache.too_large_checkpoints.contains_key(&7),
            "a too-large marker must expire with the tree cache's lifetime"
        );
        assert!(cache.over_state_cap_checkpoints.contains_key(&7));
        assert!(cache.changeset_over_cap.contains_key(&7));
    }

    /// A retry of a remembered too-large checkpoint does not renew its
    /// marker: the marker expires on the schedule its first whole read set.
    #[tokio::test]
    async fn a_retry_does_not_renew_the_too_large_marker() {
        let cache = ProofCache::new(&ProofCacheConfig {
            tree_ttl: Duration::from_millis(400),
            ..ProofCacheConfig::default()
        });
        let seq = 7;
        let failing_parts = || async {
            Err::<(CertifiedCheckpointSummary, CheckpointObjectStates), _>(TransportError::Network(
                "refused".into(),
            ))
        };
        let first = build_cached_checkpoint(
            seq,
            &cache,
            || async { Err::<CheckpointData, _>(too_large_error()) },
            failing_parts,
        )
        .await;
        assert!(first.is_err());
        assert!(cache.too_large_checkpoints.contains_key(&seq));
        sleep(Duration::from_millis(250)).await;
        let retry = build_cached_checkpoint(
            seq,
            &cache,
            || async { Err::<CheckpointData, _>(too_large_error()) },
            failing_parts,
        )
        .await;
        assert!(retry.is_err());
        sleep(Duration::from_millis(250)).await;
        assert!(
            !cache.too_large_checkpoints.contains_key(&seq),
            "a retry of a remembered checkpoint must not renew its marker"
        );
    }

    // ---- part reads asked for over the relay ----

    /// A fullnode for the build paths. Whole reads answer `whole`, part reads
    /// `parts`; `None` never answers. Counts each read, the whole reads in
    /// flight, and the cap each part read was asked for.
    #[derive(Default)]
    struct MockReads {
        whole: Option<Result<CheckpointData, TransportError>>,
        parts: Option<Result<CheckpointChangeset, TransportError>>,
        /// The part read answers `parts` only this long after it starts.
        parts_after: Option<Duration>,
        /// Meanwhile it completes one read this often.
        progress_every: Option<Duration>,
        whole_reads: AtomicU32,
        whole_in_flight: AtomicU32,
        part_reads: AtomicU32,
        max_states: Mutex<Option<usize>>,
    }

    struct InFlight<'a>(&'a AtomicU32);

    impl Drop for InFlight<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl CheckpointReads for MockReads {
        async fn whole_checkpoint(
            &self,
            _seq: CheckpointSequenceNumber,
        ) -> Result<CheckpointData, TransportError> {
            self.whole_reads.fetch_add(1, Ordering::SeqCst);
            self.whole_in_flight.fetch_add(1, Ordering::SeqCst);
            let _in_flight = InFlight(&self.whole_in_flight);
            match &self.whole {
                Some(answer) => answer.clone(),
                None => std::future::pending().await,
            }
        }

        async fn checkpoint_in_parts(
            &self,
            _seq: CheckpointSequenceNumber,
            max_states: usize,
            progress: Arc<PartReadProgress>,
        ) -> Result<CheckpointChangeset, TransportError> {
            self.part_reads.fetch_add(1, Ordering::SeqCst);
            *self.max_states.lock().unwrap() = Some(max_states);
            let started = tokio::time::Instant::now();
            loop {
                if self
                    .parts_after
                    .is_none_or(|after| started.elapsed() >= after)
                    && let Some(answer) = &self.parts
                {
                    return answer.clone();
                }
                match (self.progress_every, self.parts_after) {
                    (Some(every), _) => {
                        sleep(every).await;
                        progress.complete_one();
                    }
                    (None, Some(after)) => tokio::time::sleep_until(started + after).await,
                    (None, None) => std::future::pending::<()>().await,
                }
            }
        }
    }

    /// A build that cannot get the part-read permit within
    /// `PART_READ_PERMIT_WAIT` fails as a retriable `Network` error, instead of
    /// waiting behind another checkpoint's part read for as long as it takes.
    #[tokio::test(start_paused = true)]
    async fn a_build_waiting_too_long_for_the_part_read_permit_fails_retriably() {
        let cache = proof_cache();
        let _held = cache
            .part_read_builds
            .clone()
            .acquire_owned()
            .await
            .unwrap();
        let started = tokio::time::Instant::now();
        let result = timeout(
            Duration::from_secs(3_600),
            build_cached_checkpoint(
                7,
                &cache,
                || async { Err::<CheckpointData, _>(too_large_error()) },
                no_parts,
            ),
        )
        .await
        .expect("the wait for the permit must be bounded");
        match result {
            Err(TransportError::Network(reason)) => {
                assert!(reason.contains("part-read build permit"), "{reason}")
            }
            Err(other) => panic!("expected a retriable Network error, got {other:?}"),
            Ok(_) => panic!("expected a retriable Network error, got a tree"),
        }
        let waited = started.elapsed();
        assert!(
            waited >= PART_READ_PERMIT_WAIT
                && waited < PART_READ_PERMIT_WAIT + Duration::from_secs(1),
            "{waited:?}"
        );
    }

    /// A part read whose caller gives up, as a relayed request's handler does
    /// at the client's deadline, still finishes and caches its tree: the next
    /// request is a hit, with no second part read.
    #[tokio::test(start_paused = true)]
    async fn a_part_read_outlives_a_caller_that_gives_up() {
        let cache = proof_cache();
        let metrics = ProofProviderMetrics::new_for_testing();
        let part_reads = Arc::new(AtomicU32::new(0));
        let seq = 7;
        let parts = parts_of(&whole_checkpoint(seq)).expect("the fixture folds");
        let build = || {
            let part_reads = part_reads.clone();
            let parts = parts.clone();
            get_or_build_checkpoint(
                &cache,
                &metrics,
                seq,
                || async { Err::<CheckpointData, _>(too_large_error()) },
                move || async move {
                    part_reads.fetch_add(1, Ordering::SeqCst);
                    sleep(Duration::from_secs(45)).await;
                    Ok(parts)
                },
            )
        };

        assert!(
            timeout(Duration::from_secs(30), build()).await.is_err(),
            "the caller gives up before the part read ends"
        );
        sleep(Duration::from_secs(20)).await;
        assert!(
            cache.trees.contains_key(&seq),
            "the part read finished alone"
        );
        timeout(Duration::from_secs(1), build())
            .await
            .expect("served from the cache, at once")
            .expect("the tree");
        assert_eq!(part_reads.load(Ordering::SeqCst), 1);
    }

    /// Whole reads stay in the request: requests for many checkpoints that
    /// their callers abandon leave no whole read running, so they cannot pile
    /// up past the server's inflight caps.
    #[tokio::test(start_paused = true)]
    async fn abandoned_requests_leave_no_whole_reads_running() {
        let cache = proof_cache();
        let metrics = ProofProviderMetrics::new_for_testing();
        let reads = Arc::new(MockReads::default());
        for seq in 1..=8 {
            assert!(
                timeout(
                    Duration::from_secs(30),
                    checkpoint_tree(&cache, &metrics, seq, &reads)
                )
                .await
                .is_err()
            );
        }
        yield_now().await;
        assert_eq!(reads.whole_reads.load(Ordering::SeqCst), 8);
        assert_eq!(
            reads.whole_in_flight.load(Ordering::SeqCst),
            0,
            "an abandoned request's whole read must end with it"
        );
    }

    /// At most `MAX_DETACHED_PART_READS` part reads that relayed requests
    /// started run in tasks of their own, waiting or reading; a relayed
    /// request past them is refused at once with a retriable error, so
    /// abandoned requests cannot pile up tasks. The node's own requests need
    /// no slot.
    #[tokio::test(start_paused = true)]
    async fn detached_part_reads_are_bounded() {
        let cache = proof_cache();
        let metrics = ProofProviderMetrics::new_for_testing();
        let reads = Arc::new(MockReads {
            whole: Some(Err(too_large_error())),
            ..MockReads::default()
        });
        let _held = cache
            .part_read_builds
            .clone()
            .acquire_owned()
            .await
            .unwrap();
        let waiting: Vec<_> = (1..=MAX_DETACHED_PART_READS as u64)
            .map(|seq| {
                let (cache, metrics, reads) = (cache.clone(), metrics.clone(), reads.clone());
                tokio::spawn(serve_relayed(async move {
                    checkpoint_tree(&cache, &metrics, seq, &reads).await
                }))
            })
            .collect();
        sleep(Duration::from_secs(1)).await;

        let refused = timeout(
            Duration::from_secs(1),
            serve_relayed(checkpoint_tree(&cache, &metrics, 100, &reads)),
        )
        .await
        .expect("refused at once");
        match refused {
            Err(TransportError::Network(reason)) => {
                assert!(reason.contains("already running or waiting"), "{reason}")
            }
            Err(other) => panic!("expected a retriable Network error, got {other:?}"),
            Ok(_) => panic!("expected a retriable Network error, got a tree"),
        }
        let local = timeout(
            Duration::from_secs(1),
            checkpoint_tree(&cache, &metrics, 101, &reads),
        )
        .await;
        assert!(
            local.is_err(),
            "the node's own part read is not refused for want of a slot: it waits for the permit"
        );
        for task in waiting {
            assert!(task.await.unwrap().is_err(), "the permit stays held");
        }
    }

    /// A part read that completes no read for `PART_READ_NO_PROGRESS_DEADLINE`
    /// is abandoned, gives the permit back, and is refused at once afterwards
    /// without another read.
    #[tokio::test(start_paused = true)]
    async fn a_part_read_that_stops_progressing_is_abandoned_and_remembered() {
        let cache = proof_cache();
        let metrics = ProofProviderMetrics::new_for_testing();
        let reads = Arc::new(MockReads {
            whole: Some(Err(too_large_error())),
            ..MockReads::default()
        });
        let started = tokio::time::Instant::now();
        let first = timeout(
            Duration::from_secs(3_600),
            checkpoint_tree(&cache, &metrics, 7, &reads),
        )
        .await
        .expect("a part read with no progress must be abandoned");
        match first {
            Err(TransportError::Network(reason)) => {
                assert!(reason.contains("completed no read"), "{reason}")
            }
            Err(other) => panic!("expected the no-progress error, got {other:?}"),
            Ok(_) => panic!("expected the no-progress error, got a tree"),
        }
        let took = started.elapsed();
        assert!(
            took >= PART_READ_NO_PROGRESS_DEADLINE
                && took < PART_READ_NO_PROGRESS_DEADLINE + 2 * PART_READ_PROGRESS_CHECK,
            "{took:?}"
        );
        assert!(
            cache.part_read_builds.clone().try_acquire_owned().is_ok(),
            "the permit is given back"
        );

        let again = timeout(
            Duration::from_secs(1),
            checkpoint_tree(&cache, &metrics, 7, &reads),
        )
        .await
        .expect("refused at once");
        assert!(matches!(again, Err(TransportError::Network(_))));
        assert_eq!(reads.part_reads.load(Ordering::SeqCst), 1, "not read again");
    }

    /// A slow part read that keeps completing reads is not cut off, however
    /// long it takes short of the backstop: here 40 minutes, one read every
    /// two minutes.
    #[tokio::test(start_paused = true)]
    async fn a_slow_part_read_that_keeps_progressing_finishes() {
        let cache = proof_cache();
        let metrics = ProofProviderMetrics::new_for_testing();
        let reads = Arc::new(MockReads {
            whole: Some(Err(too_large_error())),
            parts: Some(Ok(
                parts_of(&whole_checkpoint(7)).expect("the fixture folds")
            )),
            parts_after: Some(Duration::from_secs(40 * 60)),
            progress_every: Some(Duration::from_secs(2 * 60)),
            ..MockReads::default()
        });
        timeout(
            Duration::from_secs(3_600),
            checkpoint_tree(&cache, &metrics, 7, &reads),
        )
        .await
        .expect("finishes within the test's bound")
        .expect("a progressing part read builds the tree");
        assert!(cache.trees.contains_key(&7));
    }

    /// A part read that keeps progressing but never ends is abandoned at
    /// `PART_READ_BACKSTOP`.
    #[tokio::test(start_paused = true)]
    async fn a_part_read_past_its_backstop_is_abandoned() {
        let cache = proof_cache();
        let metrics = ProofProviderMetrics::new_for_testing();
        let reads = Arc::new(MockReads {
            whole: Some(Err(too_large_error())),
            progress_every: Some(Duration::from_secs(60)),
            ..MockReads::default()
        });
        let started = tokio::time::Instant::now();
        let result = timeout(
            PART_READ_BACKSTOP + Duration::from_secs(3_600),
            checkpoint_tree(&cache, &metrics, 7, &reads),
        )
        .await
        .expect("the backstop must end the part read");
        match result {
            Err(TransportError::Network(reason)) => {
                assert!(reason.contains("backstop"), "{reason}")
            }
            Err(other) => panic!("expected the backstop error, got {other:?}"),
            Ok(_) => panic!("expected the backstop error, got a tree"),
        }
        assert!(started.elapsed() >= PART_READ_BACKSTOP);
    }

    /// Simultaneous relayed requests for one too-large checkpoint share its
    /// part read: one read, one slot, and none of them refused for want of a
    /// slot. So do simultaneous requests for its changeset.
    #[tokio::test(start_paused = true)]
    async fn simultaneous_requests_for_one_checkpoint_share_its_part_read() {
        let cache = proof_cache();
        let metrics = ProofProviderMetrics::new_for_testing();
        let parts = parts_of(&whole_checkpoint(7)).expect("the fixture folds");
        let reads = Arc::new(MockReads {
            whole: Some(Err(too_large_error())),
            parts: Some(Ok(parts)),
            parts_after: Some(Duration::from_secs(60)),
            ..MockReads::default()
        });
        let requests = 2 * MAX_DETACHED_PART_READS;
        let trees: Vec<_> = (0..requests)
            .map(|_| {
                let (cache, metrics, reads) = (cache.clone(), metrics.clone(), reads.clone());
                tokio::spawn(serve_relayed(async move {
                    checkpoint_tree(&cache, &metrics, 7, &reads).await
                }))
            })
            .collect();
        sleep(Duration::from_secs(1)).await;
        assert_eq!(
            cache.detached_part_reads.available_permits(),
            MAX_DETACHED_PART_READS - 1,
            "the joiners take no slot"
        );
        for tree in trees {
            tree.await.unwrap().expect("every request gets the tree");
        }
        assert_eq!(reads.part_reads.load(Ordering::SeqCst), 1);

        let changesets: Vec<_> = (0..requests)
            .map(|_| {
                let (cache, reads) = (cache.clone(), reads.clone());
                tokio::spawn(serve_relayed(async move {
                    checkpoint_changeset(&cache, 7, &reads).await
                }))
            })
            .collect();
        sleep(Duration::from_secs(1)).await;
        assert_eq!(
            cache.detached_part_reads.available_permits(),
            MAX_DETACHED_PART_READS - 1,
            "the changeset joiners take no slot"
        );
        for changeset in changesets {
            changeset
                .await
                .unwrap()
                .expect("every request gets the changeset");
        }
        assert_eq!(reads.part_reads.load(Ordering::SeqCst), 2);
    }

    /// A changeset is read with the entry cap, not the tree cap, is cached,
    /// and simultaneous requests share one read.
    #[tokio::test]
    async fn a_changeset_is_read_once_under_the_entry_cap() {
        let cache = proof_cache();
        let seq = 7;
        let parts = parts_of(&whole_checkpoint(seq)).expect("the fixture folds");
        let reads = Arc::new(MockReads {
            parts: Some(Ok(parts.clone())),
            ..MockReads::default()
        });
        let (first, second) = tokio::join!(
            checkpoint_changeset(&cache, seq, &reads),
            checkpoint_changeset(&cache, seq, &reads),
        );
        assert_eq!(first.unwrap().1, parts.1);
        assert_eq!(second.unwrap().1, parts.1);
        checkpoint_changeset(&cache, seq, &reads).await.unwrap();
        assert_eq!(reads.part_reads.load(Ordering::SeqCst), 1);
        assert_eq!(
            *reads.max_states.lock().unwrap(),
            Some(MAX_CHANGESET_ENTRY_OBJECT_STATES)
        );
        assert!(
            cache.too_large_checkpoints.contains_key(&seq),
            "remembered as too large to read whole"
        );
    }

    /// A changeset over the entry cap is remembered: asked again, it is
    /// refused with the same error at once, with no read and without waiting
    /// for the permit. So is one whose tree was over the tree cap.
    #[tokio::test]
    async fn a_changeset_over_a_cap_is_refused_at_once() {
        let cache = proof_cache();
        let reads = Arc::new(MockReads {
            parts: Some(Err(object_state_cap_error(
                7,
                MAX_CHANGESET_ENTRY_OBJECT_STATES,
            ))),
            ..MockReads::default()
        });
        let first = checkpoint_changeset(&cache, 7, &reads).await;
        assert!(matches!(&first, Err(error) if is_object_state_cap_error(error)));

        cache.over_state_cap_checkpoints.insert(8, ()).await;
        let _held = cache.part_read_builds.acquire().await.expect("the permit");
        for seq in [7, 8] {
            match timeout(
                Duration::from_secs(5),
                checkpoint_changeset(&cache, seq, &reads),
            )
            .await
            {
                Ok(Err(error)) if is_object_state_cap_error(&error) => {}
                _ => panic!("checkpoint {seq}'s changeset must be refused at once"),
            }
            let direct = timeout(
                Duration::from_secs(5),
                get_or_read_changeset(&cache, seq, || async {
                    Err::<CheckpointChangeset, _>(TransportError::Network("must not read".into()))
                }),
            )
            .await;
            match direct {
                Ok(Err(error)) if is_object_state_cap_error(&error) => {}
                _ => panic!("checkpoint {seq}'s changeset must be refused before any read"),
            }
        }
        assert_eq!(reads.part_reads.load(Ordering::SeqCst), 1);
    }

    /// A changeset read whose caller gives up still finishes and is cached.
    #[tokio::test(start_paused = true)]
    async fn a_changeset_read_outlives_a_caller_that_gives_up() {
        let cache = proof_cache();
        let reads = Arc::new(AtomicU32::new(0));
        let seq = 7;
        let parts = parts_of(&whole_checkpoint(seq)).expect("the fixture folds");
        let read = || {
            let reads = reads.clone();
            let parts = parts.clone();
            run_part_read(&cache, running_changesets, seq, move |cache| async move {
                get_or_read_changeset(&cache, seq, || async move {
                    reads.fetch_add(1, Ordering::SeqCst);
                    sleep(Duration::from_secs(45)).await;
                    Ok(parts)
                })
                .await
            })
        };

        assert!(timeout(Duration::from_secs(30), read()).await.is_err());
        sleep(Duration::from_secs(20)).await;
        let served = timeout(Duration::from_secs(1), read())
            .await
            .expect("served from the cache, at once")
            .expect("the changeset");
        assert_eq!(served.1, parts.1);
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }
}
