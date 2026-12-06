// Copyright (c) dWallet Labs, Ltd.
// SPDX-License-Identifier: BSD-3-Clause-Clear

//! sui-state-mirrored side of the [`SuiStateMirror`] service. Two adapters live here:
//!
//! - [`SuiMirrorProofProvider`] implements
//!   [`crate::proof_provider::ProofProvider`] — the verified-read surface
//!   the consumer uses (see `OcsVerifiedReader`).
//! - [`SuiMirrorTransport`] implements [`SuiTransport`] for the
//!   committee-ratchet primitives (full-checkpoint fetch, end-of-epoch
//!   resolution). Every other `SuiTransport` method errors out: object reads
//!   use the proof-bearing surface instead, and `get_committee` /
//!   `get_transaction` fall through to the direct fallback. It implements no
//!   writer surface (`SuiWriter`) at all — a relay can neither submit nor price
//!   transactions (writes are notifier-gated to a direct uplink).
//!
//! Both adapters share an identical multi-peer health strategy: try
//! peers in order, demote on failure. The peer set comes in two modes
//! (selected by whether `sui-state-mirror-peers` is configured):
//! a pinned operator override, or automatic discovery — every operation
//! snapshots the peers currently connected through Ika's discovery
//! system, and a connected peer that doesn't serve `SuiStateMirror`
//! fails fast (anemo route miss) and is skipped.
//!
//! Trust-wise, the relayer is untrusted; every byte returned through the
//! verified-read surface is checked by the consumer-side
//! `OcsVerifiedReader` against `CommitteeStore`.

use std::collections::HashSet;
use std::sync::Arc;

use std::sync::atomic::{AtomicBool, Ordering};

use anemo::rpc::Status;
use anemo::types::header::STATUS_MESSAGE;
use anemo::types::response::StatusCode;
use anemo::types::{PeerAffinity, PeerInfo};
use anemo::{Network, PeerId, Request};
use async_trait::async_trait;
use futures::future::join_all;
use ika_config::node::SuiStateMirrorPeer;
use parking_lot::RwLock;
use sui_types::base_types::{ObjectID, SequenceNumber, TransactionDigest};
use sui_types::digests::CheckpointDigest;
use sui_types::full_checkpoint_content::CheckpointData;
use sui_types::messages_checkpoint::{CertifiedCheckpointSummary, CheckpointSequenceNumber};
use sui_types::object::Object;
use tracing::{debug, info, warn};

use ika_sui_client::transport::{
    DynamicFieldPage, ExecutedTransaction, SuiTransport, TransportError,
};

use crate::proof_provider::{
    BatchVerifiedObjectsResponse, ProofProvider, ProofProviderMetrics,
    VerifiedDynamicFieldsPageRequest, VerifiedDynamicFieldsPageResponse, VerifiedObjectResponse,
    page_left_out_children,
};

use super::{
    BatchVerifiedObjectsRequest, ChangesetPageRequest, ChangesetPageResponse,
    GetCheckpointSummaryByDigestRequest, GetFullCheckpointRequest, LastCheckpointOfEpochRequest,
    SuiStateMirrorClient, VerifiedObjectRequest,
};

/// Per-peer, per-request deadline for relay reads. anemo configures no
/// default outbound timeout and QUIC keep-alives keep an idle-but-connected
/// peer's connection alive, so without this a peer that accepts the stream and
/// never responds would hang the read forever and starve `try_peers` of any
/// failover. Matches the 30s the push path already uses.
const RELAY_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How often [`SuiMirrorTransport::reject_last_changeset_source`] warns.
const REJECT_WARN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Clone)]
pub struct SuiMirrorPeers {
    network: Network,
    /// The peer-selection working set. Pinned mode: the operator-configured
    /// list, reordered by demotion. Automatic mode: a preference-order cache
    /// over the currently-connected peers, reconciled against the live
    /// connection set on every [`Self::snapshot`] (so demotion ordering
    /// persists across passes for as long as a peer stays connected).
    peers: Arc<RwLock<Vec<PeerId>>>,
    /// True when the operator configured an explicit non-empty
    /// `sui-state-mirror-peers` list. False selects automatic mode: every
    /// operation works over the peers connected through Ika's discovery
    /// system at that moment.
    pinned: bool,
    /// A caller-chosen peer list ([`Self::scoped`]) rather than an operator pin
    /// or the connected set: used exactly as given, never rotated, a peer that
    /// does not serve `SuiStateMirror` is skipped as quietly as in automatic
    /// mode, and a peer's error answer is logged at debug.
    scoped: bool,
    /// Pinned mode only: round-robin start offset so the fleet spreads reads
    /// across serving peers instead of every node hammering `peers[0]` of the
    /// shared operator-written list. Each `try_peers` pass still visits all
    /// peers (preserving the NotFound-only-if-all semantics); only the *order*
    /// rotates. Automatic mode never rotates (see `try_peers`): demotion is
    /// its shield against non-serving/stalling peers, and rotation would cycle
    /// the pass start right back into the demoted tail.
    next_start: Arc<std::sync::atomic::AtomicUsize>,
    metrics: Arc<ProofProviderMetrics>,
}

impl SuiMirrorPeers {
    /// `peers` is the operator's pinned override; an EMPTY list selects
    /// automatic mode, where each operation snapshots the peers currently
    /// connected on the anemo network instead of a static list.
    pub fn new(network: Network, peers: Vec<PeerId>, metrics: Arc<ProofProviderMetrics>) -> Self {
        let pinned = !peers.is_empty();
        Self {
            network,
            peers: Arc::new(RwLock::new(peers)),
            pinned,
            scoped: false,
            next_start: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            metrics,
        }
    }

    /// Exactly `peers`, chosen by the caller — neither an operator pin nor the
    /// connected set. For a caller that must judge each peer's answer on its
    /// own: a sui-state-direct node's peer fallback asks one peer per provider,
    /// so that a peer whose answer fails verification is never the only one
    /// asked. The list is used as given and never rotated; a peer that does
    /// not serve `SuiStateMirror` is skipped as quietly as in automatic mode,
    /// since it is not a misconfigured pin; and a peer's error answer is
    /// logged at debug, since the caller reports the outcome itself (a scoped
    /// caller's own deadline is shorter than the relay request timeout).
    pub fn scoped(
        network: Network,
        peers: Vec<PeerId>,
        metrics: Arc<ProofProviderMetrics>,
    ) -> Self {
        Self {
            network,
            peers: Arc::new(RwLock::new(peers)),
            pinned: false,
            scoped: true,
            next_start: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            metrics,
        }
    }

    fn snapshot(&self) -> Vec<PeerId> {
        if self.pinned || self.scoped {
            return self.peers.read().clone();
        }
        // Automatic mode: work over the peers connected RIGHT NOW — peers
        // connect, disconnect, and change across epoch transitions, so the
        // set must track the live discovery/network state, not a boot-time
        // capture. The stored list is only an ordering memory layered on top.
        let connected = self.network.peers();
        let mut order = self.peers.write();
        reconcile_preference_order(&mut order, connected);
        order.clone()
    }

    fn demote(&self, bad: PeerId) {
        let mut peers = self.peers.write();
        if let Some(pos) = peers.iter().position(|p| p == &bad) {
            let id = peers.remove(pos);
            peers.push(id);
        }
    }

    /// Iterate peers, calling `op` against a fresh `SuiStateMirrorClient` for
    /// each. Returns the first `Ok`. Demotes peers that fail.
    async fn try_peers<T, F>(&self, op_label: &'static str, op: F) -> Result<T, TransportError>
    where
        F: for<'a> FnMut(
            &'a mut SuiStateMirrorClient<anemo::Peer>,
        ) -> futures::future::BoxFuture<
            'a,
            Result<anemo::Response<T>, anemo::rpc::Status>,
        >,
    {
        self.try_peers_from(op_label, &HashSet::new(), op)
            .await
            .map(|(response, _)| response)
    }

    /// [`Self::try_peers`], leaving the peers in `skip` out of the pass, and
    /// returning the peer that answered.
    async fn try_peers_from<T, F>(
        &self,
        op_label: &'static str,
        skip: &HashSet<PeerId>,
        mut op: F,
    ) -> Result<(T, PeerId), TransportError>
    where
        F: for<'a> FnMut(
            &'a mut SuiStateMirrorClient<anemo::Peer>,
        ) -> futures::future::BoxFuture<
            'a,
            Result<anemo::Response<T>, anemo::rpc::Status>,
        >,
    {
        let mut peers = self.snapshot();
        if peers.is_empty() {
            // Pinned mode always has a non-empty list (the mode is selected by
            // non-emptiness at construction), so an empty snapshot means
            // automatic mode found no connected peers to try.
            return Err(TransportError::Network(format!(
                "{op_label}: no connected p2p peers to relay through (automatic \
                 SuiStateMirror peer discovery; is the p2p network up?)"
            )));
        }
        // Pinned mode: spread load by rotating the start of the pass
        // round-robin — the fleet shares one operator-written list, so without
        // rotation every node would hammer `peers[0]`. Still a full pass over
        // every peer, so the all-peers-NotFound semantics below hold.
        //
        // Automatic mode deliberately does NOT rotate: rotation would cycle
        // the start through the demoted tail (non-serving committee peers, or
        // a stalling one that costs the full per-request timeout), taxing a
        // 1/n share of every read and neutralizing demotion. Each pass starts
        // at the preference-order head instead — demoted peers are only
        // revisited when everything ahead of them fails. Fleet load still
        // spreads because each node's preference order is emergent (its own
        // connection order + demotion history), not a shared list.
        if self.pinned && peers.len() > 1 {
            let start = self
                .next_start
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                % peers.len();
            peers.rotate_left(start);
        }

        let mut last_err: Option<String> = None;
        // One entry per peer we actually reached and that failed (a success
        // short-circuits the pass). The relay verdict is computed from these.
        let mut reached: Vec<PeerFailure> = Vec::new();
        for peer_id in peers {
            if skip.contains(&peer_id) {
                debug!(?peer_id, "{op_label}: peer left out of this pass, skipping");
                continue;
            }
            let Some(peer) = self.network.peer(peer_id) else {
                debug!(?peer_id, "{op_label}: peer not connected, skipping");
                continue;
            };
            let mut client = SuiStateMirrorClient::new(peer);
            match tokio::time::timeout(RELAY_REQUEST_TIMEOUT, op(&mut client)).await {
                Ok(Ok(resp)) => return Ok((resp.into_inner(), peer_id)),
                Ok(Err(status)) if is_service_unimplemented(&status) => {
                    // The peer is connected but doesn't serve `SuiStateMirror`
                    // at all (anemo's router fallback for an unregistered
                    // route). Expected in automatic mode, where discovery
                    // connects every committee peer, mirrored/peer-only ones
                    // included — but a misconfigured entry in pinned mode, so
                    // that mode keeps the warn + failover metric the error arm
                    // would have produced. Either way the peer is treated like
                    // a not-connected one: demoted and skipped WITHOUT
                    // counting as "reached", so a set of non-serving peers can
                    // neither manufacture an all-peers-NotFound data-absence
                    // verdict nor destroy one produced by genuinely-serving
                    // peers.
                    if self.pinned {
                        warn!(
                            ?peer_id,
                            "{op_label}: configured sui-state-mirror peer does not serve \
                             SuiStateMirror (misconfigured pin?), trying next"
                        );
                        self.metrics
                            .relay_peer_failover_total
                            .with_label_values(&[op_label, &peer_id.to_string()])
                            .inc();
                    } else {
                        debug!(
                            ?peer_id,
                            "{op_label}: peer does not serve SuiStateMirror, trying next"
                        );
                    }
                    self.demote(peer_id);
                    last_err = Some(format!("peer {peer_id} does not serve SuiStateMirror"));
                }
                Ok(Err(status)) => {
                    // Only a genuine NotFound keeps the all-peers-NotFound verdict
                    // alive; any other error is a peer/network failure.
                    reached.push(
                        if status.status() == anemo::types::response::StatusCode::NotFound {
                            PeerFailure::NotFound
                        } else {
                            PeerFailure::Unreachable
                        },
                    );
                    if op_label == "changeset_page" {
                        // Empty pages are normal at head. Retention gaps can
                        // persist for hours; the receiver emits a rate-limited
                        // warning when the full pass fails to find a successor.
                        debug!(?peer_id, ?status, "changeset_page: trying next relay");
                    } else if self.scoped {
                        // The scoped caller judges each peer's answer and
                        // reports the whole pass itself.
                        debug!(?peer_id, ?status, "{op_label}: scoped peer returned error");
                    } else {
                        warn!(
                            ?peer_id,
                            ?status,
                            "{op_label}: peer returned error, trying next"
                        );
                    }
                    if op_label != "changeset_page" || status.status() != StatusCode::NotFound {
                        self.metrics
                            .relay_peer_failover_total
                            .with_label_values(&[op_label, &peer_id.to_string()])
                            .inc();
                    }
                    self.demote(peer_id);
                    last_err = Some(format!("{status:?}"));
                }
                Err(_elapsed) => {
                    // A timeout is a peer/network failure, not a NotFound, so it
                    // must not be folded into the all-peers-NotFound result that
                    // the committee ratchet keys its fallback decision on.
                    reached.push(PeerFailure::Unreachable);
                    warn!(
                        ?peer_id,
                        timeout = ?RELAY_REQUEST_TIMEOUT,
                        "{op_label}: peer timed out, trying next"
                    );
                    self.metrics
                        .relay_peer_failover_total
                        .with_label_values(&[op_label, &peer_id.to_string()])
                        .inc();
                    self.demote(peer_id);
                    last_err = Some(format!("{op_label}: peer {peer_id} timed out"));
                }
            }
        }
        // Verdict for a pass in which no peer returned a successful response.
        Err(classify_failed_pass(op_label, &reached, last_err))
    }
}

/// One reached-but-failed peer's outcome within a `try_peers` pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerFailure {
    /// The peer answered `NotFound` — the data may genuinely be absent.
    NotFound,
    /// The peer returned a non-`NotFound` error, or timed out: a peer/network
    /// failure that must NOT be folded into the all-peers-NotFound verdict.
    Unreachable,
}

/// The relay verdict for a pass in which no peer returned a successful response.
///
/// `NotFound` is preserved across the untrusted relay ONLY when at least one
/// peer was reached AND every reached peer answered `NotFound` — the committee
/// ratchet keys its "fall back to a direct committee fetch" decision on exactly
/// this distinction, so a timeout or any non-`NotFound` error (and the
/// no-peer-reached case) must downgrade the verdict to a retriable `Network`
/// error. (Spec invariant 6.)
fn classify_failed_pass(
    op_label: &str,
    reached: &[PeerFailure],
    last_err: Option<String>,
) -> TransportError {
    let all_not_found = !reached.is_empty() && reached.iter().all(|f| *f == PeerFailure::NotFound);
    if all_not_found {
        TransportError::NotFound(last_err.unwrap_or_else(|| format!("{op_label}: not found")))
    } else {
        TransportError::Network(format!(
            "{op_label}: all peers failed (last: {})",
            last_err.unwrap_or_else(|| "no peers reachable".into())
        ))
    }
}

/// Reconcile the automatic-mode preference order with the currently-connected
/// set: drop peers no longer connected, append newly-connected peers at the
/// back. Peers already in the order keep their positions, so proven peers stay
/// preferred and demoted ones stay at the back until they disconnect.
fn reconcile_preference_order(order: &mut Vec<PeerId>, connected: Vec<PeerId>) {
    order.retain(|peer_id| connected.contains(peer_id));
    for peer_id in connected {
        if !order.contains(&peer_id) {
            order.push(peer_id);
        }
    }
}

/// True when `status` is anemo's router fallback for an unregistered route — a
/// bare `NotFound` with no `status-message` header — meaning the peer does not
/// serve the `SuiStateMirror` service at all. Every data-absence `NotFound`
/// the service itself returns goes through the server's `map_err`, which
/// always attaches a message (carried on the wire in the `status-message`
/// header), so header presence is what separates "the peer answered: the data
/// does not exist" from "the peer has no such service".
fn is_service_unimplemented(status: &anemo::rpc::Status) -> bool {
    status.status() == anemo::types::response::StatusCode::NotFound
        && !status
            .headers()
            .contains_key(anemo::types::header::STATUS_MESSAGE)
}

/// Per-peer timeout for [`find_serving_mirror_peer`] probes: generous for a
/// healthy peer's trivial `get_chain_identifier` round-trip, short enough that
/// a hung peer doesn't stall the startup wait loop it is called from.
const SERVING_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Probe the currently-connected peers for one that actually serves the
/// `SuiStateMirror` service (a cheap `get_chain_identifier` round-trip; a peer
/// without the service fails fast on anemo's route miss). Used by the
/// sui-state-mirrored startup wait in automatic discovery mode, where mere
/// connectivity is not enough: discovery connects every committee peer and
/// most may be mirrored nodes that don't serve the relay.
pub async fn find_serving_mirror_peer(network: &Network) -> Option<PeerId> {
    let probes = network.peers().into_iter().filter_map(|peer_id| {
        let peer = network.peer(peer_id)?;
        Some(async move {
            let mut client = SuiStateMirrorClient::new(peer);
            let probe = client.get_chain_identifier(Request::new(()));
            match tokio::time::timeout(SERVING_PROBE_TIMEOUT, probe).await {
                Ok(Ok(_)) => Some(peer_id),
                _ => None,
            }
        })
    });
    join_all(probes).await.into_iter().flatten().next()
}

/// Register the ADDRESSED `sui-state-mirror-peers` entries as high-affinity
/// known peers, so anemo's connection manager dials and maintains a
/// connection to each — the same mechanism that keeps seed peers connected.
/// Bare (id-only) entries carry no address and are skipped: they select among
/// connections the p2p layer establishes by other means. Malformed entries
/// warn and are skipped here; the strict parse at OCS stack construction
/// rejects them loudly. Returns how many peers were registered.
pub fn register_addressed_mirror_peers(network: &Network, peers: &[SuiStateMirrorPeer]) -> usize {
    let mut registered = 0;
    for entry in peers {
        let Some(address) = entry.address() else {
            continue;
        };
        let peer_id = match entry.parse_peer_id() {
            Ok(peer_id) => peer_id,
            Err(e) => {
                warn!(
                    peer = %entry.peer_id_hex(),
                    error = %e,
                    "skipping malformed sui-state-mirror-peers entry"
                );
                continue;
            }
        };
        let Ok(anemo_address) = address.to_anemo_address() else {
            warn!(
                %peer_id,
                p2p_address = %address,
                "sui-state-mirror-peers address is not a valid anemo address; the peer is only \
                 reachable if something else connects it"
            );
            continue;
        };
        info!(
            %peer_id,
            address = %address,
            "registering addressed sui-state-mirror peer for dialing (high affinity)"
        );
        network.known_peers().insert(PeerInfo {
            peer_id,
            affinity: PeerAffinity::High,
            address: vec![anemo_address],
        });
        registered += 1;
    }
    registered
}

// -- Verified-read surface --------------------------------------------------------------------

pub struct SuiMirrorProofProvider {
    peers: SuiMirrorPeers,
    metrics: Arc<ProofProviderMetrics>,
}

impl SuiMirrorProofProvider {
    pub fn new(peers: SuiMirrorPeers, metrics: Arc<ProofProviderMetrics>) -> Self {
        Self { peers, metrics }
    }

    fn record_relay_request(&self, op: &'static str) {
        self.metrics
            .relay_request_total
            .with_label_values(&[op])
            .inc();
    }

    fn record_relay_latency(&self, op: &'static str, started: std::time::Instant) {
        self.metrics
            .relay_request_latency_seconds
            .with_label_values(&[op])
            .observe(started.elapsed().as_secs_f64());
    }

    fn record_relay_failure(&self, op: &'static str, err: &TransportError) {
        let reason = match err {
            TransportError::NotFound(_) => "not_found",
            TransportError::Encoding(_) => "encoding",
            // `BelowEarliestAvailable` never reaches a mirrored client: the
            // relay server sends it as `NotFound`. The arm only keeps the
            // match whole.
            TransportError::Network(_) | TransportError::BelowEarliestAvailable(_) => "network",
            TransportError::TooLarge(_) => "too_large",
        };
        self.metrics
            .relay_failures_total
            .with_label_values(&[op, reason])
            .inc();
    }
}

#[async_trait]
impl ProofProvider for SuiMirrorProofProvider {
    async fn verified_object(
        &self,
        id: ObjectID,
    ) -> Result<VerifiedObjectResponse, TransportError> {
        let started = std::time::Instant::now();
        self.record_relay_request("verified_object");
        let result = self
            .peers
            .try_peers("verified_object", move |c| {
                let req = Request::new(VerifiedObjectRequest { id });
                Box::pin(async move { c.verified_object(req).await })
            })
            .await
            .inspect_err(|e| self.record_relay_failure("verified_object", e));
        self.record_relay_latency("verified_object", started);
        result
    }

    async fn batch_verified_objects(
        &self,
        ids: &[ObjectID],
    ) -> Result<BatchVerifiedObjectsResponse, TransportError> {
        let started = std::time::Instant::now();
        self.record_relay_request("batch_verified_objects");
        let ids = ids.to_vec();
        let result = self
            .peers
            .try_peers("batch_verified_objects", move |c| {
                let req = Request::new(BatchVerifiedObjectsRequest { ids: ids.clone() });
                Box::pin(async move { c.batch_verified_objects(req).await })
            })
            .await
            .inspect_err(|e| self.record_relay_failure("batch_verified_objects", e));
        self.record_relay_latency("batch_verified_objects", started);
        result
    }

    async fn verified_dynamic_fields_page(
        &self,
        request: VerifiedDynamicFieldsPageRequest,
    ) -> Result<VerifiedDynamicFieldsPageResponse, TransportError> {
        let started = std::time::Instant::now();
        self.record_relay_request("verified_dynamic_fields_page");
        let result = self
            .peers
            .try_peers("verified_dynamic_fields_page", move |c| {
                let req = Request::new(request.clone());
                Box::pin(async move { c.verified_dynamic_fields_page(req).await })
            })
            .await
            .inspect_err(|e| self.record_relay_failure("verified_dynamic_fields_page", e));
        self.record_relay_latency("verified_dynamic_fields_page", started);
        result
    }

    /// A relay's page that left out a child it listed is that relay's
    /// failure here, not a success: the relay is demoted and the next relay
    /// is asked in the same pass. The failure is not `NotFound`, so a pass in
    /// which every reached relay leaves a child out ends as `Network`.
    async fn verified_dynamic_fields_page_whole(
        &self,
        request: VerifiedDynamicFieldsPageRequest,
    ) -> Result<VerifiedDynamicFieldsPageResponse, TransportError> {
        let started = std::time::Instant::now();
        self.record_relay_request("verified_dynamic_fields_page_whole");
        let parent_id = request.parent_id;
        let result = self
            .peers
            .try_peers("verified_dynamic_fields_page_whole", move |c| {
                let req = Request::new(request.clone());
                Box::pin(async move {
                    let response = c.verified_dynamic_fields_page(req).await?;
                    match page_left_out_children(parent_id, response.body()) {
                        Some(message) => Err(Status::internal(message)),
                        None => Ok(response),
                    }
                })
            })
            .await
            .inspect_err(|e| self.record_relay_failure("verified_dynamic_fields_page_whole", e));
        self.record_relay_latency("verified_dynamic_fields_page_whole", started);
        result
    }
}

// -- Ratchet-primitive surface (a small SuiTransport) -----------------------------------------

pub struct SuiMirrorTransport {
    peers: SuiMirrorPeers,
    /// The relay that served the last changeset page.
    last_changeset_source: parking_lot::Mutex<Option<PeerId>>,
    /// Relays left out of the changeset passes until the receiver's frontier
    /// advances: those whose page failed verification
    /// ([`Self::reject_last_changeset_source`]) or could not be checked yet
    /// ([`Self::pass_over_last_changeset_source`]). A set, not one slot, so
    /// several such relays cannot take turns at the front and keep the others
    /// from being asked. Cleared when the frontier advances
    /// ([`Self::changeset_frontier_advanced`]), and when a pass that leaves
    /// them out finds no other relay to serve a page.
    passed_over_changeset: parking_lot::Mutex<HashSet<PeerId>>,
    /// When the rejection warn last fired: it is rate limited.
    last_reject_warn: parking_lot::Mutex<Option<std::time::Instant>>,
}

impl SuiMirrorTransport {
    pub fn new(peers: SuiMirrorPeers) -> Self {
        Self {
            peers,
            last_changeset_source: parking_lot::Mutex::new(None),
            passed_over_changeset: parking_lot::Mutex::new(HashSet::new()),
            last_reject_warn: parking_lot::Mutex::new(None),
        }
    }

    /// Pass over the relay that served the last changeset page: the page
    /// failed verification. The relay is demoted, which in automatic peer
    /// mode moves every read off it, and is left out of the changeset passes
    /// until the frontier advances, so in pinned mode too the next page comes
    /// from another relay.
    /// Without this, a relay serving a bad entry for the next checkpoint would
    /// keep being asked for it, and would win every pass that asks every
    /// relay.
    pub fn reject_last_changeset_source(&self) {
        let Some(peer) = self.last_changeset_source.lock().take() else {
            return;
        };
        {
            let mut last = self.last_reject_warn.lock();
            if last.is_none_or(|at| at.elapsed() >= REJECT_WARN_INTERVAL) {
                *last = Some(std::time::Instant::now());
                warn!(
                    %peer,
                    "a relay served a changeset page that failed verification; demoting it and \
                     asking other relays (logged at most once a minute)"
                );
            }
        }
        self.peers.demote(peer);
        self.passed_over_changeset.lock().insert(peer);
    }

    /// Leave the relay that served the last changeset page out of the
    /// changeset passes until the frontier advances, without demoting it: its
    /// page holds an entry that cannot be checked yet (its epoch's committee is
    /// not installed here). Other relays are asked next, so relays serving
    /// such entries cannot hold the receiver on them while another relay can
    /// serve, and an honest one keeps its place.
    pub fn pass_over_last_changeset_source(&self) {
        if let Some(peer) = self.last_changeset_source.lock().take() {
            self.passed_over_changeset.lock().insert(peer);
        }
    }

    /// The receiver's frontier advanced: every relay may be asked again.
    pub fn changeset_frontier_advanced(&self) {
        self.passed_over_changeset.lock().clear();
    }

    /// Pull a page of changesets (committee-signed summary + modified
    /// object-set per checkpoint) starting at `from_seq`, for a mirrored node
    /// to fold for currency. Not part of [`SuiTransport`] — a separate
    /// capability the changeset-stream receiver calls; each entry is still
    /// committee-bound (the receiver checks it against the summary).
    pub async fn changeset_page(
        &self,
        from_seq: CheckpointSequenceNumber,
        limit: u32,
        require_contiguous: bool,
        known_gap: bool,
    ) -> Result<ChangesetPageResponse, TransportError> {
        // A healthy head poll may accept an empty page immediately. Once a
        // gap is known (from verified gossip or this pass's retention floor),
        // probe every serving peer for the missing successor.
        let gap_detected = Arc::new(AtomicBool::new(known_gap));
        let skip = self.passed_over_changeset.lock().clone();
        let result = self
            .peers
            .try_peers_from("changeset_page", &skip, move |c| {
                let gap_detected = gap_detected.clone();
                let req = Request::new(ChangesetPageRequest { from_seq, limit });
                Box::pin(async move {
                    let response = match c.changeset_page(req).await {
                        // An index that is bootstrapping may begin anywhere:
                        // past a checkpoint this relay cannot serve, rather
                        // than stopping at it for good. An index that needs
                        // the checkpoint keeps the refusal.
                        Err(status)
                            if !require_contiguous
                                && super::is_unservable_changeset(&status, from_seq) =>
                        {
                            c.changeset_page(Request::new(ChangesetPageRequest {
                                from_seq: from_seq.saturating_add(1),
                                limit,
                            }))
                            .await?
                        }
                        other => other?,
                    };
                    let page = response.body();
                    if page.entries.len() > limit as usize {
                        return Err(Status::internal("changeset page exceeds requested limit"));
                    }
                    let Some(first) = page.entries.first() else {
                        if !gap_detected.load(Ordering::Relaxed) {
                            return Ok(response);
                        }
                        // Try every serving peer before concluding that we are
                        // caught up. An empty response from one lagging relay
                        // must not hide another relay's available successor.
                        return Err(Status::new_with_message(
                            StatusCode::NotFound,
                            "changeset page is empty",
                        )
                        .with_header(STATUS_MESSAGE, "changeset page is empty"));
                    };
                    if require_contiguous && *first.summary.sequence_number() != from_seq {
                        gap_detected.store(true, Ordering::Relaxed);
                        // A pruned relay serves its retention floor. That is
                        // useful only for bootstrap: an initialized index must
                        // find its exact successor elsewhere, never skip it.
                        return Err(Status::internal(format!(
                            "changeset retention gap: requested {from_seq}, received {}",
                            first.summary.sequence_number(),
                        )));
                    }
                    Ok(response)
                })
            })
            .await;
        let (page, source) = match result {
            Ok((page, source)) => (Ok(page), Some(source)),
            // Only unanimous data absence from the serving peers is caught-up.
            Err(TransportError::NotFound(_)) if !known_gap => (
                Ok(ChangesetPageResponse {
                    entries: Vec::new(),
                }),
                None,
            ),
            Err(error) => {
                // Nothing but the relays left out had a page to serve: ask
                // every relay again on the next pass.
                if !skip.is_empty() {
                    self.passed_over_changeset.lock().clear();
                }
                (Err(error), None)
            }
        };
        *self.last_changeset_source.lock() = source;
        page
    }
}

#[async_trait]
impl SuiTransport for SuiMirrorTransport {
    async fn get_chain_identifier(&self) -> Result<String, TransportError> {
        self.peers
            .try_peers("get_chain_identifier", |c| {
                Box::pin(async move { c.get_chain_identifier(Request::new(())).await })
            })
            .await
    }

    async fn get_current_epoch(&self) -> Result<u64, TransportError> {
        self.peers
            .try_peers("get_current_epoch", |c| {
                Box::pin(async move { c.get_current_epoch(Request::new(())).await })
            })
            .await
    }

    async fn get_latest_checkpoint(&self) -> Result<CertifiedCheckpointSummary, TransportError> {
        self.peers
            .try_peers("get_latest_checkpoint", |c| {
                Box::pin(async move { c.get_latest_checkpoint(Request::new(())).await })
            })
            .await
    }

    async fn get_full_checkpoint(
        &self,
        seq: CheckpointSequenceNumber,
    ) -> Result<CheckpointData, TransportError> {
        self.peers
            .try_peers("get_full_checkpoint", move |c| {
                let req = Request::new(GetFullCheckpointRequest { seq });
                Box::pin(async move { c.get_full_checkpoint(req).await })
            })
            .await
    }

    async fn get_checkpoint_summary_by_digest(
        &self,
        digest: CheckpointDigest,
    ) -> Result<CertifiedCheckpointSummary, TransportError> {
        self.peers
            .try_peers("get_checkpoint_summary_by_digest", move |c| {
                let req = Request::new(GetCheckpointSummaryByDigestRequest { digest });
                Box::pin(async move { c.get_checkpoint_summary_by_digest(req).await })
            })
            .await
    }

    async fn last_checkpoint_of_epoch(
        &self,
        epoch: u64,
    ) -> Result<CheckpointSequenceNumber, TransportError> {
        self.peers
            .try_peers("last_checkpoint_of_epoch", move |c| {
                let req = Request::new(LastCheckpointOfEpochRequest { epoch });
                Box::pin(async move { c.last_checkpoint_of_epoch(req).await })
            })
            .await
    }

    async fn get_committee(
        &self,
        _epoch: Option<u64>,
    ) -> Result<sui_types::committee::Committee, TransportError> {
        Err(TransportError::Network(
            "get_committee is not relayed over SuiStateMirror; \
             sui-state-mirrored should re-anchor or use the FallbackTransport"
                .into(),
        ))
    }

    async fn get_object(&self, _id: ObjectID) -> Result<Object, TransportError> {
        Err(TransportError::Network(
            "get_object is not exposed by the verified mirror surface; use \
             ProofProvider::verified_object instead"
                .into(),
        ))
    }

    async fn get_object_with_version(
        &self,
        _id: ObjectID,
        _version: SequenceNumber,
    ) -> Result<Object, TransportError> {
        Err(TransportError::Network(
            "get_object_with_version is not exposed by the verified mirror \
             surface"
                .into(),
        ))
    }

    async fn batch_get_objects(&self, _ids: &[ObjectID]) -> Result<Vec<Object>, TransportError> {
        Err(TransportError::Network(
            "batch_get_objects is not exposed by the verified mirror surface; \
             use ProofProvider::batch_verified_objects instead"
                .into(),
        ))
    }

    async fn list_dynamic_fields(
        &self,
        _parent: ObjectID,
        _page_size: Option<u32>,
        _page_token: Option<Vec<u8>>,
    ) -> Result<DynamicFieldPage, TransportError> {
        Err(TransportError::Network(
            "list_dynamic_fields is not exposed by the verified mirror \
             surface; use ProofProvider::verified_dynamic_fields_page instead"
                .into(),
        ))
    }

    async fn get_transaction(
        &self,
        _tx: TransactionDigest,
    ) -> Result<ExecutedTransaction, TransportError> {
        Err(TransportError::Network(
            "get_transaction is not relayable over SuiStateMirror; use a \
             fallback gRPC client"
                .into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sui_state_mirror::{ChangesetEntry, SuiStateMirrorServer};
    use crate::utils::build_network;
    use std::collections::BTreeMap;
    use sui_types::committee::Committee;
    use sui_types::digests::CheckpointContentsDigest;
    use sui_types::gas::GasCostSummary;
    use sui_types::messages_checkpoint::{
        CheckpointArtifacts, CheckpointCommitment, CheckpointSummary,
    };

    /// The relay verdict for a pass in which no peer succeeded: `NotFound` is
    /// preserved across the untrusted relay ONLY when at least one peer was
    /// reached and EVERY reached peer answered `NotFound`; a timeout, any
    /// non-`NotFound` error, or no peer reached at all downgrades to a retriable
    /// `Network` error. The committee ratchet's fall-back-to-direct decision keys
    /// on exactly this distinction (spec invariant 6), so this is a trust gate.
    /// (The anemo round-trip / demotion plumbing is covered by the cluster
    /// failover tests; this pins the classification logic deterministically.)
    #[test]
    fn try_peers_verdict_preserves_notfound_only_when_all_reached_agree() {
        use PeerFailure::{NotFound, Unreachable};

        // (a) every reached peer NotFound -> NotFound (carries the last message).
        match classify_failed_pass("op", &[NotFound, NotFound, NotFound], Some("gone".into())) {
            TransportError::NotFound(msg) => assert_eq!(msg, "gone"),
            other => panic!("all-NotFound must be NotFound, got {other:?}"),
        }
        // A single reached peer that said NotFound is still NotFound.
        match classify_failed_pass("op", &[NotFound], None) {
            TransportError::NotFound(_) => {}
            other => panic!("single NotFound must be NotFound, got {other:?}"),
        }
        // (b) mixed NotFound + a non-NotFound error -> Network (never NotFound).
        match classify_failed_pass("op", &[NotFound, Unreachable], Some("boom".into())) {
            TransportError::Network(_) => {}
            other => panic!("a non-NotFound error must downgrade to Network, got {other:?}"),
        }
        // (c) a single timeout / network error -> Network, never NotFound.
        match classify_failed_pass("op", &[Unreachable], Some("timed out".into())) {
            TransportError::Network(_) => {}
            other => panic!("a timeout must be Network, got {other:?}"),
        }
        // (d) no peer reached (tried_any == false) -> Network, never NotFound.
        match classify_failed_pass("op", &[], None) {
            TransportError::Network(msg) => assert!(msg.contains("no peers reachable")),
            other => panic!("no peer reached must be Network, got {other:?}"),
        }
    }

    /// `reconcile_preference_order` (the automatic-mode snapshot core): peers
    /// already in the order keep their positions (so demotion survives across
    /// passes), disconnected peers drop out, newly-connected peers append at
    /// the back behind the proven ones.
    #[test]
    fn reconcile_preference_order_keeps_order_drops_gone_appends_new() {
        let first = PeerId([1; 32]);
        let second = PeerId([2; 32]);
        let third = PeerId([3; 32]);
        let fourth = PeerId([4; 32]);

        // `second` was demoted behind `third`; `third` disconnects; `fourth`
        // is newly connected. Connected-set order must not matter.
        let mut order = vec![first, third, second];
        reconcile_preference_order(&mut order, vec![fourth, second, first]);
        assert_eq!(order, vec![first, second, fourth]);

        // Steady state is idempotent.
        reconcile_preference_order(&mut order, vec![fourth, second, first]);
        assert_eq!(order, vec![first, second, fourth]);

        // Everything disconnected -> empty.
        reconcile_preference_order(&mut order, vec![]);
        assert!(order.is_empty());
    }

    /// Classification of anemo's route-miss `NotFound` (the peer has no
    /// `SuiStateMirror` service) vs the service's own data-absence `NotFound`:
    /// the service always attaches a message (`map_err` puts it on the wire in
    /// the `status-message` header), the router fallback never does.
    /// Misclassifying a route miss as data absence would let a set of
    /// non-serving peers manufacture the all-peers-NotFound verdict the
    /// committee ratchet keys its fallback decision on (spec invariant 6).
    #[test]
    fn route_miss_not_found_is_service_absent_not_data_absence() {
        use anemo::rpc::Status;
        use anemo::types::header::STATUS_MESSAGE;
        use anemo::types::response::{IntoResponse, StatusCode};

        // Wire shapes: data-absence carries the status-message header...
        let genuine = Status::new_with_message(StatusCode::NotFound, "gone").into_response();
        assert!(genuine.headers().contains_key(STATUS_MESSAGE));
        // ...anemo's route-miss fallback is a bare NotFound without it.
        let route_miss = StatusCode::NotFound.into_response();
        assert!(!route_miss.headers().contains_key(STATUS_MESSAGE));

        // Classification over client-side `Status` values of the same shapes.
        assert!(is_service_unimplemented(&Status::new(StatusCode::NotFound)));
        assert!(!is_service_unimplemented(
            &Status::new(StatusCode::NotFound).with_header(STATUS_MESSAGE, "gone")
        ));
        assert!(!is_service_unimplemented(&Status::internal("boom")));
    }

    /// Minimal `SuiStateMirror` impl for the automatic-discovery test below:
    /// `get_chain_identifier` answers, `last_checkpoint_of_epoch` returns the
    /// service's genuine (message-bearing) data-absence `NotFound`, everything
    /// else errors as unused.
    #[derive(Default)]
    struct StubMirror {
        entries: Vec<ChangesetEntry>,
        /// A checkpoint whose changeset this relay refuses as unservable.
        unservable: Option<u64>,
        /// Fail every changeset page.
        fails: bool,
        /// The error this relay's own transport gives for a full checkpoint
        /// read, sent through the server's `map_err` as a serving relay
        /// sends it.
        full_checkpoint_error: Option<TransportError>,
        /// Answer every dynamic-field page with no proven entries and these
        /// ids as the children listed but not proven.
        dynamic_fields_page_skips: Option<Vec<ObjectID>>,
    }

    #[anemo::async_trait]
    impl crate::sui_state_mirror::SuiStateMirror for StubMirror {
        async fn get_chain_identifier(
            &self,
            _: Request<()>,
        ) -> Result<anemo::Response<String>, anemo::rpc::Status> {
            Ok(anemo::Response::new("test-chain".to_string()))
        }
        async fn get_current_epoch(
            &self,
            _: Request<()>,
        ) -> Result<anemo::Response<u64>, anemo::rpc::Status> {
            Err(anemo::rpc::Status::internal("unused"))
        }
        async fn get_latest_checkpoint(
            &self,
            _: Request<()>,
        ) -> Result<anemo::Response<CertifiedCheckpointSummary>, anemo::rpc::Status> {
            Err(anemo::rpc::Status::internal("unused"))
        }
        async fn get_checkpoint_summary_by_digest(
            &self,
            _: Request<GetCheckpointSummaryByDigestRequest>,
        ) -> Result<anemo::Response<CertifiedCheckpointSummary>, anemo::rpc::Status> {
            Err(anemo::rpc::Status::internal("unused"))
        }
        async fn get_full_checkpoint(
            &self,
            _: Request<GetFullCheckpointRequest>,
        ) -> Result<anemo::Response<CheckpointData>, anemo::rpc::Status> {
            Err(self
                .full_checkpoint_error
                .clone()
                .map(crate::sui_state_mirror::map_err)
                .unwrap_or_else(|| anemo::rpc::Status::internal("unused")))
        }
        async fn changeset_page(
            &self,
            request: Request<ChangesetPageRequest>,
        ) -> Result<anemo::Response<ChangesetPageResponse>, anemo::rpc::Status> {
            let request = request.into_body();
            if self.fails {
                return Err(anemo::rpc::Status::internal("relay unavailable"));
            }
            if self.unservable == Some(request.from_seq) {
                return Err(anemo::rpc::Status::internal(format!(
                    "{}: too large and its part read failed",
                    crate::sui_state_mirror::unservable_changeset_prefix(request.from_seq)
                )));
            }
            Ok(anemo::Response::new(ChangesetPageResponse {
                entries: self
                    .entries
                    .iter()
                    .filter(|e| *e.summary.sequence_number() >= request.from_seq)
                    .take(request.limit as usize)
                    .cloned()
                    .collect(),
            }))
        }
        async fn last_checkpoint_of_epoch(
            &self,
            _: Request<LastCheckpointOfEpochRequest>,
        ) -> Result<anemo::Response<CheckpointSequenceNumber>, anemo::rpc::Status> {
            Err(anemo::rpc::Status::new_with_message(
                anemo::types::response::StatusCode::NotFound,
                "epoch not on chain yet",
            ))
        }
        async fn verified_object(
            &self,
            _: Request<VerifiedObjectRequest>,
        ) -> Result<anemo::Response<VerifiedObjectResponse>, anemo::rpc::Status> {
            Err(anemo::rpc::Status::internal("unused"))
        }
        async fn batch_verified_objects(
            &self,
            _: Request<BatchVerifiedObjectsRequest>,
        ) -> Result<anemo::Response<BatchVerifiedObjectsResponse>, anemo::rpc::Status> {
            Err(anemo::rpc::Status::internal("unused"))
        }
        async fn verified_dynamic_fields_page(
            &self,
            _: Request<VerifiedDynamicFieldsPageRequest>,
        ) -> Result<anemo::Response<VerifiedDynamicFieldsPageResponse>, anemo::rpc::Status>
        {
            let Some(skipped_entry_ids) = self.dynamic_fields_page_skips.clone() else {
                return Err(anemo::rpc::Status::internal("unused"));
            };
            Ok(anemo::Response::new(VerifiedDynamicFieldsPageResponse {
                summaries: BTreeMap::new(),
                entries: Vec::new(),
                next_page_token: None,
                claimed_latest_checkpoint_seq: 0,
                skipped_entry_ids,
            }))
        }
    }

    /// End-to-end automatic discovery over real anemo networks: a consumer
    /// connected to one serving and one non-serving peer must (a) probe out
    /// the serving peer, (b) serve reads through it on every round-robin
    /// offset (the pass that starts at the non-serving peer proves the route
    /// miss is skipped, not fatal), (c) preserve a genuine data-absence
    /// NotFound from the serving peer (the non-serving peer must not downgrade
    /// the verdict), and (d) degrade to a Network error — never NotFound —
    /// once the serving peer disconnects and only the non-serving one remains.
    #[tokio::test]
    async fn automatic_mode_skips_non_serving_peers_and_tracks_connections() {
        use crate::sui_state_mirror::SuiStateMirrorServer;
        use crate::utils::build_network;

        let serving = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror::default()))
        });
        let non_serving = build_network(|router| router);
        let consumer = build_network(|router| router);

        let serving_id = consumer.connect(serving.local_addr()).await.unwrap();
        let non_serving_id = consumer.connect(non_serving.local_addr()).await.unwrap();
        assert_eq!(serving_id, serving.peer_id());
        assert_eq!(non_serving_id, non_serving.peer_id());

        // (a) the startup probe finds exactly the serving peer.
        assert_eq!(find_serving_mirror_peer(&consumer).await, Some(serving_id));

        // (b) automatic mode (empty configured list): reads succeed repeatedly.
        // Automatic passes start at the preference-order head (no rotation),
        // so if the non-serving peer happens to sit first it is skipped on its
        // route miss and demoted; (c) below then visits BOTH peers
        // deterministically (the serving peer's NotFound is not a success, so
        // the pass continues into the non-serving one).
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());
        let peers = SuiMirrorPeers::new(consumer.clone(), vec![], metrics);
        let transport = SuiMirrorTransport::new(peers);
        for _ in 0..2 {
            assert_eq!(
                transport.get_chain_identifier().await.unwrap(),
                "test-chain"
            );
        }

        // (c) the serving peer's genuine NotFound survives the non-serving
        // peer's presence in the pass (route misses don't count as "reached").
        match transport.last_checkpoint_of_epoch(7).await {
            Err(TransportError::NotFound(_)) => {}
            other => panic!("expected data-absence NotFound, got {other:?}"),
        }

        // (d) disconnect the serving peer and wait until the connection set
        // reflects it; the next pass sees only the non-serving peer.
        consumer.disconnect(serving_id).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while consumer.peers().contains(&serving_id) {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("serving peer should leave the connected set");
        match transport.get_chain_identifier().await {
            Err(TransportError::Network(_)) => {}
            other => panic!("expected Network error with no serving peer, got {other:?}"),
        }
    }

    /// A scoped peer set asks exactly the peers it was given — never another
    /// connected peer — and skips a peer that does not serve the relay as
    /// quietly as automatic mode does: no failover count, unlike a pin.
    #[tokio::test]
    async fn a_scoped_peer_set_asks_only_its_peers_and_skips_a_route_miss_quietly() {
        let serving = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror::default()))
        });
        let non_serving = build_network(|router| router);
        let consumer = build_network(|router| router);
        let serving_id = consumer.connect(serving.local_addr()).await.unwrap();
        let non_serving_id = consumer.connect(non_serving.local_addr()).await.unwrap();
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());

        let only_serving = SuiMirrorTransport::new(SuiMirrorPeers::scoped(
            consumer.clone(),
            vec![serving_id],
            metrics.clone(),
        ));
        assert_eq!(
            only_serving.get_chain_identifier().await.unwrap(),
            "test-chain"
        );

        // Connected to the serving peer too, but scoped away from it.
        let only_non_serving = SuiMirrorTransport::new(SuiMirrorPeers::scoped(
            consumer.clone(),
            vec![non_serving_id],
            metrics.clone(),
        ));
        assert!(matches!(
            only_non_serving.get_chain_identifier().await,
            Err(TransportError::Network(_))
        ));
        assert_eq!(
            metrics
                .relay_peer_failover_total
                .with_label_values(&["get_chain_identifier", &non_serving_id.to_string()])
                .get(),
            0,
            "a route miss on a scoped peer is not a misconfigured pin"
        );
    }

    /// A relay whose own Sui read answered `BelowEarliestAvailable` sends it
    /// as `NotFound` with its message, through the server's `map_err`.
    /// (a) When every reached peer sends it, the mirrored node receives
    /// `NotFound` and takes the same pruned-data fallbacks as for `NotFound`.
    /// (b) When another reached peer answers `Internal` instead, the mirrored
    /// node receives `Network`: across the relay, `NotFound` still needs every
    /// reached peer to agree.
    ///
    /// Part (a) also shows the message survives the wire: a `NotFound`
    /// without it would be skipped as a peer that does not run the service,
    /// and the mirrored node would receive `Network`, not `NotFound`.
    ///
    /// Faults:
    /// - `map_err` sends `BelowEarliestAvailable` as `Internal` again; the
    ///   check on `map_err`'s own status fails first.
    /// - `map_err` sends it as `NotFound` without the message; (a) then
    ///   receives `Network` and fails.
    /// - `map_err` sends `Network` as `NotFound`; (b) then receives
    ///   `NotFound` and fails.
    #[tokio::test]
    async fn a_relayed_below_earliest_available_answer_reaches_a_mirrored_node_as_not_found() {
        let pruned = || {
            TransportError::BelowEarliestAvailable(
                "requested data below earliest available; lowest available checkpoint is 9".into(),
            )
        };
        let relayed = crate::sui_state_mirror::map_err(pruned());
        assert_eq!(relayed.status(), StatusCode::NotFound);

        let pruned_relay = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                full_checkpoint_error: Some(pruned()),
                ..Default::default()
            }))
        });
        let failing_relay = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                full_checkpoint_error: Some(TransportError::Network("fullnode down".into())),
                ..Default::default()
            }))
        });
        let consumer = build_network(|router| router);
        let pruned_id = consumer.connect(pruned_relay.local_addr()).await.unwrap();
        let failing_id = consumer.connect(failing_relay.local_addr()).await.unwrap();
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());

        // (a) The only reached peer answers that the data is pruned.
        let only_pruned = SuiMirrorTransport::new(SuiMirrorPeers::scoped(
            consumer.clone(),
            vec![pruned_id],
            metrics.clone(),
        ));
        let error = only_pruned.get_full_checkpoint(5).await.unwrap_err();
        assert!(
            matches!(error, TransportError::NotFound(_)),
            "a pruned-data answer from every reached peer must arrive as NotFound, got {error:?}"
        );

        // (b) One peer answers pruned, the other answers Internal.
        let mixed = SuiMirrorTransport::new(SuiMirrorPeers::scoped(
            consumer.clone(),
            vec![pruned_id, failing_id],
            metrics,
        ));
        let error = mixed.get_full_checkpoint(5).await.unwrap_err();
        assert!(
            matches!(error, TransportError::Network(_)),
            "a peer answering Internal must keep the verdict Network, got {error:?}"
        );
    }

    /// A relay failure of `BelowEarliestAvailable` is counted under the
    /// reason "network", as a `Network` failure is, so the relay failure
    /// metric keeps its labels.
    ///
    /// Fault: give `BelowEarliestAvailable` its own label, or any label other
    /// than "network", in `record_relay_failure`; this test then fails.
    #[tokio::test]
    async fn a_below_earliest_available_relay_failure_is_counted_as_network() {
        let consumer = build_network(|router| router);
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());
        let provider = SuiMirrorProofProvider::new(
            SuiMirrorPeers::new(consumer, vec![], metrics.clone()),
            metrics.clone(),
        );
        provider.record_relay_failure(
            "verified_object",
            &TransportError::BelowEarliestAvailable("pruned".into()),
        );
        assert_eq!(
            metrics
                .relay_failures_total
                .with_label_values(&["verified_object", "network"])
                .get(),
            1
        );
    }

    /// A relay serving `SuiStateMirror` whose every dynamic-field page leaves
    /// out `skipped`, the children it listed but could not prove.
    fn relay_leaving_out(skipped: Vec<ObjectID>) -> Network {
        build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                dynamic_fields_page_skips: Some(skipped),
                ..Default::default()
            }))
        })
    }

    fn page_request() -> VerifiedDynamicFieldsPageRequest {
        VerifiedDynamicFieldsPageRequest {
            parent_id: ObjectID::from_single_byte(0x50),
            page_size: None,
            page_token: None,
        }
    }

    /// Automatic mode, with the relay that leaves a child out at the front of
    /// the preference order: a read of a collection that must be read whole
    /// takes the page of the relay behind it, which left nothing out, and the
    /// front relay is demoted, so the next pass starts at the other relay.
    ///
    /// Fault: in `SuiMirrorProofProvider::verified_dynamic_fields_page_whole`,
    /// accept the page without the `page_left_out_children` check; the read
    /// then returns the front relay's page and the assertion "the page comes
    /// from the relay that left nothing out" fails.
    #[tokio::test]
    async fn a_whole_read_passes_over_a_relay_whose_page_left_a_child_out() {
        let skipping = relay_leaving_out(vec![ObjectID::from_single_byte(0x51)]);
        let complete = relay_leaving_out(Vec::new());
        let consumer = build_network(|router| router);
        let skipping_id = consumer.connect(skipping.local_addr()).await.unwrap();
        let complete_id = consumer.connect(complete.local_addr()).await.unwrap();
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());
        let peers = SuiMirrorPeers::new(consumer, vec![], metrics.clone());
        peers.snapshot();
        peers.demote(complete_id);
        assert_eq!(peers.snapshot(), vec![skipping_id, complete_id]);
        let provider = SuiMirrorProofProvider::new(peers.clone(), metrics);

        let page = provider
            .verified_dynamic_fields_page_whole(page_request())
            .await
            .unwrap();
        assert!(
            page.skipped_entry_ids.is_empty(),
            "the page comes from the relay that left nothing out"
        );
        assert_eq!(
            peers.snapshot(),
            vec![complete_id, skipping_id],
            "the relay that left a child out is demoted"
        );
    }

    /// When every reached relay leaves a child out, a read of a collection
    /// that must be read whole fails as `Network`, never `NotFound`: the
    /// child exists (the relays listed it), so the caller must retry rather
    /// than take it as absent.
    ///
    /// Fault: in `SuiMirrorProofProvider::verified_dynamic_fields_page_whole`,
    /// replace `Err(Status::internal(message))` with
    /// `Err(Status::new_with_message(StatusCode::NotFound, message.clone())
    /// .with_header(STATUS_MESSAGE, message))`. Every relay then counts as
    /// answering `NotFound`, the pass ends as `NotFound`, and the assertion
    /// fails with "a pass in which every relay left a child out must be
    /// Network, got NotFound(". The `with_header` is what makes the fault
    /// count: a status built here without that header is taken as a relay
    /// that does not serve the mirror, which is not counted as reached, so
    /// the pass would still end as `Network` and the test would pass.
    #[tokio::test]
    async fn a_whole_read_fails_as_network_when_every_relay_left_a_child_out() {
        let first = relay_leaving_out(vec![ObjectID::from_single_byte(0x51)]);
        let second = relay_leaving_out(vec![ObjectID::from_single_byte(0x52)]);
        let consumer = build_network(|router| router);
        consumer.connect(first.local_addr()).await.unwrap();
        consumer.connect(second.local_addr()).await.unwrap();
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());
        let provider = SuiMirrorProofProvider::new(
            SuiMirrorPeers::new(consumer, vec![], metrics.clone()),
            metrics,
        );

        let error = provider
            .verified_dynamic_fields_page_whole(page_request())
            .await
            .unwrap_err();
        assert!(
            matches!(error, TransportError::Network(_)),
            "a pass in which every relay left a child out must be Network, got {error:?}"
        );
    }

    /// The request-list walk keeps taking a page that left a child out: the
    /// plain page read returns the front relay's page with its skipped id,
    /// and the front relay keeps its place.
    ///
    /// Fault: make `SuiMirrorProofProvider::verified_dynamic_fields_page`
    /// refuse a page with skipped ids as the whole read does; the read then
    /// returns the other relay's page, and the assertion on the skipped ids
    /// fails with left `[]`.
    #[tokio::test]
    async fn the_request_list_walk_still_takes_a_page_that_left_a_child_out() {
        let skipped_child = ObjectID::from_single_byte(0x51);
        let skipping = relay_leaving_out(vec![skipped_child]);
        let complete = relay_leaving_out(Vec::new());
        let consumer = build_network(|router| router);
        let skipping_id = consumer.connect(skipping.local_addr()).await.unwrap();
        let complete_id = consumer.connect(complete.local_addr()).await.unwrap();
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());
        let peers = SuiMirrorPeers::new(consumer, vec![], metrics.clone());
        peers.snapshot();
        peers.demote(complete_id);
        let provider = SuiMirrorProofProvider::new(peers.clone(), metrics);

        let page = provider
            .verified_dynamic_fields_page(page_request())
            .await
            .unwrap();
        assert_eq!(page.skipped_entry_ids, vec![skipped_child]);
        assert_eq!(
            peers.snapshot(),
            vec![skipping_id, complete_id],
            "the front relay keeps its place"
        );
    }

    #[tokio::test]
    async fn changeset_retention_gap_and_empty_peer_fall_back_to_exact_successor() {
        let entry = changeset_entry(11);
        let pruned = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                entries: vec![changeset_entry(20)],
                ..Default::default()
            }))
        });
        let empty = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror::default()))
        });
        let retaining = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                entries: vec![entry],
                ..Default::default()
            }))
        });
        let consumer = build_network(|router| router);
        let pruned_id = consumer.connect(pruned.local_addr()).await.unwrap();
        let empty_id = consumer.connect(empty.local_addr()).await.unwrap();
        let retaining_id = consumer.connect(retaining.local_addr()).await.unwrap();
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());
        let transport = SuiMirrorTransport::new(SuiMirrorPeers::new(
            consumer.clone(),
            vec![pruned_id, empty_id, retaining_id],
            metrics.clone(),
        ));
        let page = transport.changeset_page(11, 64, true, false).await.unwrap();
        assert_eq!(
            *page.entries[0].summary.sequence_number(),
            11,
            "initialized receiver must try another relay for the exact successor"
        );
        let empty_first = SuiMirrorTransport::new(SuiMirrorPeers::new(
            consumer.clone(),
            vec![empty_id, retaining_id],
            metrics.clone(),
        ));
        assert_eq!(
            *empty_first
                .changeset_page(11, 64, true, true)
                .await
                .unwrap()
                .entries[0]
                .summary
                .sequence_number(),
            11,
            "a known gap must probe beyond an empty first relay"
        );
        let only_pruned = SuiMirrorTransport::new(SuiMirrorPeers::new(
            consumer.clone(),
            vec![pruned_id],
            metrics.clone(),
        ));
        assert!(
            matches!(
                only_pruned.changeset_page(11, 64, true, false).await,
                Err(TransportError::Network(_))
            ),
            "exhausted retention gaps must not report caught-up"
        );
        assert_eq!(
            *only_pruned
                .changeset_page(11, 64, false, false)
                .await
                .unwrap()
                .entries[0]
                .summary
                .sequence_number(),
            20
        );
        let only_empty =
            SuiMirrorTransport::new(SuiMirrorPeers::new(consumer, vec![empty_id], metrics));
        assert!(
            only_empty.changeset_page(11, 64, true, true).await.is_err(),
            "a known missing successor cannot be declared caught-up"
        );
        assert!(
            only_empty
                .changeset_page(11, 64, true, false)
                .await
                .unwrap()
                .entries
                .is_empty()
        );
    }

    /// Automatic mode: a relay at the front of the preference order that has
    /// stopped (its pages are empty) is taken as caught up by a plain poll. A
    /// poll that seeks the successor passes it over for the relay that has
    /// the next checkpoint and demotes it, so later plain polls go to the
    /// relay that is ahead. This is what the changeset receiver relies on once
    /// its frontier stalls.
    #[tokio::test]
    async fn seeking_the_successor_demotes_a_frozen_front_relay_in_automatic_mode() {
        let frozen = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                entries: vec![changeset_entry(10)],
                ..Default::default()
            }))
        });
        let ahead = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                entries: vec![
                    changeset_entry(10),
                    changeset_entry(11),
                    changeset_entry(12),
                ],
                ..Default::default()
            }))
        });
        let consumer = build_network(|router| router);
        consumer.connect(frozen.local_addr()).await.unwrap();
        let ahead_id = consumer.connect(ahead.local_addr()).await.unwrap();
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());
        let peers = SuiMirrorPeers::new(consumer.clone(), vec![], metrics);
        peers.snapshot();
        peers.demote(ahead_id);
        let transport = SuiMirrorTransport::new(peers.clone());

        assert!(
            transport
                .changeset_page(11, 64, true, false)
                .await
                .unwrap()
                .entries
                .is_empty(),
            "a plain poll takes the frozen front relay's empty page as caught up"
        );
        let sought = transport.changeset_page(11, 64, true, true).await.unwrap();
        assert_eq!(*sought.entries[0].summary.sequence_number(), 11);
        assert_eq!(
            peers.snapshot().first(),
            Some(&ahead_id),
            "the frozen relay is demoted"
        );
        let plain = transport.changeset_page(11, 64, true, false).await.unwrap();
        assert_eq!(
            plain.entries.len(),
            2,
            "later plain polls go to the relay that is ahead"
        );
    }

    /// A relay that cannot serve checkpoint 11's changeset: an index that is
    /// bootstrapping begins after it, from the same relay; an index that
    /// needs checkpoint 11 gets the refusal.
    #[tokio::test]
    async fn a_bootstrapping_index_begins_after_an_unservable_checkpoint() {
        let relay = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                entries: vec![changeset_entry(11), changeset_entry(12)],
                unservable: Some(11),
                ..Default::default()
            }))
        });
        let consumer = build_network(|router| router);
        let relay_id = consumer.connect(relay.local_addr()).await.unwrap();
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());
        let transport =
            SuiMirrorTransport::new(SuiMirrorPeers::new(consumer, vec![relay_id], metrics));

        let bootstrap = transport
            .changeset_page(11, 64, false, false)
            .await
            .unwrap();
        assert_eq!(*bootstrap.entries[0].summary.sequence_number(), 12);
        match transport.changeset_page(11, 64, true, false).await {
            Err(TransportError::Network(reason)) => {
                assert!(reason.contains("changeset 11 cannot be served"), "{reason}")
            }
            other => panic!("an index that needs 11 must get the refusal, got {other:?}"),
        }
    }

    /// A relay whose page failed verification is passed over: rejected, it
    /// is left out of the next pass, so with pinned peers too, where passes
    /// rotate their start, the next page comes from the other relay.
    #[tokio::test]
    async fn a_rejected_relay_is_left_out_of_the_next_changeset_pass() {
        let bad = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                entries: vec![changeset_entry(11)],
                ..Default::default()
            }))
        });
        let good = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                entries: vec![changeset_entry(11), changeset_entry(12)],
                ..Default::default()
            }))
        });
        let consumer = build_network(|router| router);
        let bad_id = consumer.connect(bad.local_addr()).await.unwrap();
        let good_id = consumer.connect(good.local_addr()).await.unwrap();
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());
        let transport = SuiMirrorTransport::new(SuiMirrorPeers::new(
            consumer,
            vec![bad_id, good_id],
            metrics,
        ));

        let first = transport.changeset_page(11, 64, true, false).await.unwrap();
        assert_eq!(first.entries.len(), 1, "the pass starts at the bad relay");
        transport.reject_last_changeset_source();
        let next = transport.changeset_page(11, 64, true, false).await.unwrap();
        assert_eq!(
            next.entries.len(),
            2,
            "the next page comes from the other relay"
        );
    }

    /// A pass that asks every relay for the next checkpoint answers
    /// `NotFound` when every relay has nothing newer, and `Network` when any
    /// relay fails: the receiver reads the first as "none ahead", the second
    /// as a failed pass.
    #[tokio::test]
    async fn a_seek_pass_is_not_found_only_when_every_relay_is_caught_up() {
        let empty = || {
            build_network(|router| {
                router.add_rpc_service(SuiStateMirrorServer::new(StubMirror::default()))
            })
        };
        let (first, second) = (empty(), empty());
        let failing = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                fails: true,
                ..Default::default()
            }))
        });
        let consumer = build_network(|router| router);
        let first_id = consumer.connect(first.local_addr()).await.unwrap();
        let second_id = consumer.connect(second.local_addr()).await.unwrap();
        let failing_id = consumer.connect(failing.local_addr()).await.unwrap();
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());

        let caught_up = SuiMirrorTransport::new(SuiMirrorPeers::new(
            consumer.clone(),
            vec![first_id, second_id],
            metrics.clone(),
        ));
        assert!(matches!(
            caught_up.changeset_page(11, 64, true, true).await,
            Err(TransportError::NotFound(_))
        ));
        let one_failing = SuiMirrorTransport::new(SuiMirrorPeers::new(
            consumer,
            vec![first_id, failing_id],
            metrics,
        ));
        assert!(matches!(
            one_failing.changeset_page(11, 64, true, true).await,
            Err(TransportError::Network(_))
        ));
    }

    /// A relay passed over, its page not checkable yet, is left out of the
    /// passes until the frontier advances, and keeps its place in automatic
    /// mode: it is not demoted.
    #[tokio::test]
    async fn a_passed_over_relay_is_skipped_until_the_frontier_advances_and_keeps_its_place() {
        let front = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                entries: vec![changeset_entry(11)],
                ..Default::default()
            }))
        });
        let other = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                entries: vec![changeset_entry(11), changeset_entry(12)],
                ..Default::default()
            }))
        });
        let consumer = build_network(|router| router);
        let front_id = consumer.connect(front.local_addr()).await.unwrap();
        let other_id = consumer.connect(other.local_addr()).await.unwrap();
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());
        let peers = SuiMirrorPeers::new(consumer, vec![], metrics);
        peers.snapshot();
        peers.demote(other_id);
        let transport = SuiMirrorTransport::new(peers.clone());

        let first = transport.changeset_page(11, 64, true, false).await.unwrap();
        assert_eq!(first.entries.len(), 1, "the front relay serves");
        transport.pass_over_last_changeset_source();
        let next = transport.changeset_page(11, 64, true, false).await.unwrap();
        assert_eq!(next.entries.len(), 2, "the next pass asks the other relay");
        assert_eq!(peers.snapshot().first(), Some(&front_id), "not demoted");
        let still = transport.changeset_page(11, 64, true, false).await.unwrap();
        assert_eq!(still.entries.len(), 2, "still left out");
        transport.changeset_frontier_advanced();
        let after = transport.changeset_page(11, 64, true, false).await.unwrap();
        assert_eq!(
            after.entries.len(),
            1,
            "asked again once the frontier advances"
        );
    }

    /// Two relays serving pages a bootstrapping receiver cannot check yet,
    /// at the front of the order, cannot keep it from the honest relay
    /// behind them: each is passed over in turn, and the third pass asks the
    /// honest one. Once every relay has been passed over, a pass with nobody
    /// left to ask fails and the next one asks every relay again.
    #[tokio::test]
    async fn relays_passed_over_in_turn_cannot_keep_a_bootstrap_from_an_honest_relay() {
        let serving = |entries: Vec<ChangesetEntry>| {
            build_network(move |router| {
                router.add_rpc_service(SuiStateMirrorServer::new(StubMirror {
                    entries,
                    ..Default::default()
                }))
            })
        };
        let first = serving(vec![changeset_entry(11)]);
        let second = serving(vec![
            changeset_entry(11),
            changeset_entry(12),
            changeset_entry(13),
        ]);
        let honest = serving(vec![changeset_entry(11), changeset_entry(12)]);
        let consumer = build_network(|router| router);
        let first_id = consumer.connect(first.local_addr()).await.unwrap();
        let second_id = consumer.connect(second.local_addr()).await.unwrap();
        let honest_id = consumer.connect(honest.local_addr()).await.unwrap();
        let metrics = ProofProviderMetrics::new(&prometheus::Registry::new());
        let peers = SuiMirrorPeers::new(consumer, vec![], metrics);
        // Order: first, second, honest.
        peers.snapshot();
        peers.demote(second_id);
        peers.demote(honest_id);
        assert_eq!(peers.snapshot(), vec![first_id, second_id, honest_id]);
        let transport = SuiMirrorTransport::new(peers);
        let served = |page: ChangesetPageResponse| page.entries.len();

        assert_eq!(
            served(
                transport
                    .changeset_page(11, 64, false, false)
                    .await
                    .unwrap()
            ),
            1
        );
        transport.pass_over_last_changeset_source();
        assert_eq!(
            served(
                transport
                    .changeset_page(11, 64, false, false)
                    .await
                    .unwrap()
            ),
            3
        );
        transport.pass_over_last_changeset_source();
        assert_eq!(
            served(
                transport
                    .changeset_page(11, 64, false, false)
                    .await
                    .unwrap()
            ),
            2,
            "the honest relay is asked"
        );

        transport.pass_over_last_changeset_source();
        assert!(
            transport
                .changeset_page(11, 64, false, false)
                .await
                .is_err(),
            "nobody is left to ask"
        );
        assert_eq!(
            served(
                transport
                    .changeset_page(11, 64, false, false)
                    .await
                    .unwrap()
            ),
            1,
            "then every relay is asked again"
        );
    }

    fn changeset_entry(seq: u64) -> ChangesetEntry {
        let (committee, keys) = Committee::new_simple_test_committee();
        let object_states = BTreeMap::new();
        let artifacts = CheckpointArtifacts::from_object_states(object_states.clone());
        let summary = CheckpointSummary {
            epoch: committee.epoch(),
            sequence_number: seq,
            network_total_transactions: 0,
            content_digest: CheckpointContentsDigest::new([0; 32]),
            previous_digest: None,
            epoch_rolling_gas_cost_summary: GasCostSummary::default(),
            timestamp_ms: 0,
            checkpoint_commitments: vec![CheckpointCommitment::from(artifacts.digest().unwrap())],
            end_of_epoch_data: None,
            version_specific_data: Vec::new(),
        };
        ChangesetEntry {
            summary: CertifiedCheckpointSummary::new_from_keypairs_for_testing(
                summary, &keys, &committee,
            ),
            object_states,
        }
    }

    /// Addressed `sui-state-mirror-peers` entries ({peer-id, address}) are
    /// registered as high-affinity known peers, so anemo's connection manager
    /// dials and maintains the connection on its own — a pinned relay outside
    /// every other dial path (p2p seeds, committee discovery) still becomes
    /// reachable. Bare (id-only) entries register nothing: they only select
    /// among connections established by other means.
    #[tokio::test]
    async fn addressed_mirror_peers_are_dialed_via_known_peers() {
        use crate::sui_state_mirror::SuiStateMirrorServer;
        use crate::utils::{build_network, build_network_with_anemo_config};
        use ika_config::node::AddressedSuiStateMirrorPeer;

        let serving = build_network(|router| {
            router.add_rpc_service(SuiStateMirrorServer::new(StubMirror::default()))
        });
        // Fast connectivity checks so the auto-dial happens promptly (the
        // production default is 5s).
        let mut anemo_config = anemo::Config::default();
        anemo_config.connectivity_check_interval_ms = Some(200);
        let (consumer, _key) = build_network_with_anemo_config(|router| router, anemo_config);

        // Bare entries carry no address: nothing to register.
        let bare = SuiStateMirrorPeer::PeerId(hex::encode(serving.peer_id().0));
        assert_eq!(register_addressed_mirror_peers(&consumer, &[bare]), 0);
        assert!(consumer.peers().is_empty());

        // Addressed entry: registered, and anemo establishes the connection
        // with no explicit connect() call anywhere. Derive the multiaddr from
        // the actual bound socket — `build_network` binds `localhost:0`, which
        // may resolve to either 127.0.0.1 or ::1, and a hard-coded /ip4 would
        // silently dial the wrong stack on an ::1 bind.
        let bound = serving.local_addr();
        let address = match bound {
            std::net::SocketAddr::V4(v4) => format!("/ip4/{}/udp/{}", v4.ip(), v4.port()),
            std::net::SocketAddr::V6(v6) => format!("/ip6/{}/udp/{}", v6.ip(), v6.port()),
        };
        let addressed = SuiStateMirrorPeer::Addressed(AddressedSuiStateMirrorPeer {
            peer_id: hex::encode(serving.peer_id().0),
            address: address.parse().unwrap(),
        });
        assert_eq!(register_addressed_mirror_peers(&consumer, &[addressed]), 1);

        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            while consumer.peer(serving.peer_id()).is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("anemo should dial the registered high-affinity addressed peer");
        assert_eq!(
            find_serving_mirror_peer(&consumer).await,
            Some(serving.peer_id())
        );
    }
}
