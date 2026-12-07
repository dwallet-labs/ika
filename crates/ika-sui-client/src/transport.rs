// Copyright (c) dWallet Labs, Ltd.
// SPDX-License-Identifier: BSD-3-Clause-Clear

//! Source-agnostic Sui read/write surface.
//!
//! Two implementations exist:
//! - [`crate::grpc::SuiGrpcClient`]: direct gRPC to a Sui fullnode.
//! - `SuiMirrorTransport` (in `ika-network`): peer-relayed reads via Ika p2p.

use std::collections::BTreeMap;
use std::str::FromStr;

use async_trait::async_trait;
use futures::stream::BoxStream;
use serde::{Deserialize, Serialize};
use sui_rpc::proto::sui::rpc::v2::changed_object::OutputObjectState;
use sui_rpc::proto::sui::rpc::v2::owner::OwnerKind;
use sui_rpc::proto::sui::rpc::v2::{ChangedObject, CleverError};
use sui_sdk_types::BalanceChange;
use sui_types::TypeTag;
use sui_types::base_types::{
    ObjectDigest, ObjectID, ObjectRef, SequenceNumber, SuiAddress, TransactionDigest,
};
use sui_types::committee::Committee;
use sui_types::digests::{ChainIdentifier, CheckpointDigest};
use sui_types::dynamic_field::{DynamicFieldInfo, derive_dynamic_field_id};
use sui_types::effects::{TransactionEffects, TransactionEffectsAPI, TransactionEvents};
use sui_types::full_checkpoint_content::CheckpointData;
use sui_types::messages_checkpoint::{CertifiedCheckpointSummary, CheckpointSequenceNumber};
use sui_types::move_package::UpgradeCap;
use sui_types::object::{Object, Owner};
use sui_types::signature::GenericSignature;
use sui_types::transaction::{Transaction, TransactionData};

/// A Sui transaction together with its execution result.
///
/// This keeps Ika's public client surface independent of Sui main's RPC
/// compatibility wrapper. The direct gRPC implementation fills it from
/// `sui-rust-sdk` protobuf responses.
#[derive(Clone, Debug, Serialize)]
pub struct ExecutedTransaction {
    pub transaction: TransactionData,
    pub signatures: Vec<GenericSignature>,
    pub effects: TransactionEffects,
    pub clever_error: Option<CleverError>,
    pub events: Option<TransactionEvents>,
    pub event_json: Vec<Option<serde_json::Value>>,
    pub changed_objects: Vec<ChangedObject>,
    pub balance_changes: Vec<BalanceChange>,
    pub checkpoint: Option<u64>,
    #[serde(skip)]
    pub timestamp_ms: Option<u64>,
}

impl ExecutedTransaction {
    pub fn get_new_package_obj(&self) -> Option<ObjectRef> {
        self.changed_objects
            .iter()
            .find(|object| matches!(object.output_state(), OutputObjectState::PackageWrite))
            .and_then(|object| {
                Some((
                    object.object_id().parse().ok()?,
                    object.output_version().into(),
                    object.output_digest().parse().ok()?,
                ))
            })
    }

    pub fn get_new_package_upgrade_cap(&self) -> Option<ObjectRef> {
        let upgrade_cap = UpgradeCap::type_().to_canonical_string(true);

        self.changed_objects
            .iter()
            .find(|object| {
                matches!(object.output_state(), OutputObjectState::ObjectWrite)
                    && matches!(
                        object.output_owner().kind(),
                        OwnerKind::Address | OwnerKind::ConsensusAddress
                    )
                    && object.object_type() == upgrade_cap
            })
            .and_then(|object| {
                Some((
                    object.object_id().parse().ok()?,
                    object.output_version().into(),
                    object.output_digest().parse().ok()?,
                ))
            })
    }
}

/// Minimal, transport-agnostic result of submitting a transaction: the tx
/// digest plus its committed [`TransactionEffects`]. Unlike
/// [`ExecutedTransaction`] (which has a `Serialize`-only shape), this is
/// constructible *and* `Deserialize`-able, so it can be carried back over the
/// anemo relay for a peer-only validator. The only field any caller reads is
/// `effects` (status / object changes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmittedTransaction {
    pub digest: TransactionDigest,
    pub effects: TransactionEffects,
}

#[derive(thiserror::Error, Debug, Clone)]
pub enum TransportError {
    #[error("transport: {0}")]
    Network(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("encoding: {0}")]
    Encoding(String),
    /// The response was larger than the client's decode limit for that call.
    /// The data exists upstream, but this read cannot receive it whole.
    #[error("response too large: {0}")]
    TooLarge(String),
    /// A Sui fullnode answered that the requested data is below the lowest
    /// checkpoint it still serves: the fullnode pruned it. Sui 1.85.1 and
    /// later answer this with the gRPC code `OutOfRange` and an `ErrorInfo`
    /// detail whose reason is `BELOW_EARLIEST_AVAILABLE`. Sui 1.83 answered
    /// the same read with `NotFound`.
    ///
    /// Every caller treats this exactly as `Network`, with three exceptions.
    /// A reader that has its own fallback for pruned data asks
    /// [`TransportError::is_not_found_or_below_earliest_available`]. The
    /// mirror relay server sends it to a mirrored node as `NotFound`. The
    /// proof-build failure metric counts it under "not_found".
    #[error("below earliest available: {0}")]
    BelowEarliestAvailable(String),
}

impl TransportError {
    /// Whether this error says the source does not have the data: it is
    /// absent (`NotFound`), or the fullnode pruned it
    /// (`BelowEarliestAvailable`).
    ///
    /// Only a reader with a fallback for pruned data asks this. tonic's own
    /// refusal of a response over the decode limit is `TooLarge`, which this
    /// never accepts.
    pub fn is_not_found_or_below_earliest_available(&self) -> bool {
        matches!(self, Self::NotFound(_) | Self::BelowEarliestAvailable(_))
    }
}

/// The latest written state of each object of a checkpoint, as Sui's
/// `CheckpointArtifacts` holds it: object id to (version, digest).
pub type CheckpointObjectStates = BTreeMap<ObjectID, (SequenceNumber, ObjectDigest)>;

/// Fold one transaction's effects of checkpoint `seq` into `states`, the
/// object states of the transactions before it: each written object's
/// state replaces the earlier one. This is the loop of Sui's
/// `CheckpointArtifacts::from`, which the caller can finish with
/// `CheckpointArtifacts::from_object_states(states)`.
///
/// Each object's written versions must strictly increase, and only version
/// 2 effects are accepted. Effects read from a Sui endpoint or a checkpoint
/// archive are not yet checked against the certified summary here, so a
/// list that breaks either condition is refused as `Encoding` and fails
/// only that checkpoint.
pub fn fold_written_object_states(
    seq: CheckpointSequenceNumber,
    states: &mut CheckpointObjectStates,
    effects: &TransactionEffects,
) -> Result<(), TransportError> {
    if matches!(effects, TransactionEffects::V1(_)) {
        return Err(TransportError::Encoding(format!(
            "checkpoint {seq}: transaction {} has version 1 effects",
            effects.transaction_digest()
        )));
    }
    effects
        .written()
        .into_iter()
        .try_for_each(
            |(id, version, digest)| match states.insert(id, (version, digest)) {
                Some((previous, _)) if previous >= version => {
                    Err(TransportError::Encoding(format!(
                        "checkpoint {seq}: object {id} written at version {version} after \
                         version {previous}"
                    )))
                }
                _ => Ok(()),
            },
        )
}

/// Refuse checkpoint `seq` as `Encoding` when [`fold_written_object_states`]
/// refuses any of `effects`, in order. Callers that build the artifacts with
/// Sui's `CheckpointArtifacts::from` run this first.
pub fn check_written_versions_increase<'a>(
    seq: CheckpointSequenceNumber,
    effects: impl IntoIterator<Item = &'a TransactionEffects>,
) -> Result<(), TransportError> {
    effects
        .into_iter()
        .try_fold(CheckpointObjectStates::new(), |mut states, effects| {
            fold_written_object_states(seq, &mut states, effects).map(|()| states)
        })
        .map(|_| ())
}

/// [`check_written_versions_increase`] over every transaction of `data`.
pub fn check_checkpoint_written_versions_increase(
    data: &CheckpointData,
) -> Result<(), TransportError> {
    check_written_versions_increase(
        data.checkpoint_summary.sequence_number,
        data.transactions
            .iter()
            .map(|transaction| &transaction.effects),
    )
}

/// The object states the transactions of `data` write, folded in order by
/// [`fold_written_object_states`]: the map Sui's `CheckpointArtifacts::from`
/// builds, so `CheckpointArtifacts::from_object_states` of it gives the same
/// artifacts and the same tree. Refused as `Encoding` when the fold refuses
/// an effects, and with [`crate::grpc::object_state_cap_error`] as soon as it
/// holds more than `max_states` states, before more memory goes to the map
/// or to a tree built from it.
pub fn fold_checkpoint_object_states(
    data: &CheckpointData,
    max_states: usize,
) -> Result<CheckpointObjectStates, TransportError> {
    let seq = data.checkpoint_summary.sequence_number;
    let mut states = CheckpointObjectStates::new();
    for transaction in &data.transactions {
        fold_written_object_states(seq, &mut states, &transaction.effects)?;
        if states.len() > max_states {
            return Err(crate::grpc::object_state_cap_error(seq, max_states));
        }
    }
    Ok(states)
}

/// Deterministically-derived `Field<u64, _>` child id for `(parent, version)`.
/// This is how Sui's versioned-object pattern stores the inner struct: a
/// dynamic field on the wrapper keyed by the wrapper's `version`.
pub fn derive_versioned_child_id(parent: ObjectID, version: u64) -> Result<ObjectID, String> {
    let name_bytes = bcs::to_bytes(&version).map_err(|e| format!("encode u64 name: {e}"))?;
    derive_dynamic_field_id(parent, &TypeTag::U64, &name_bytes)
        .map_err(|e| format!("derive child id: {e}"))
}

/// Deterministically-derived `Field` wrapper id for a dynamic *object* field
/// `(parent, name)`, given the stringified `TypeTag` of the unwrapped key and
/// its BCS-encoded value. Returns `None` if the key type doesn't parse.
///
/// Used to bind a relay-walked collection entry to its parent: in an
/// `ObjectTable`/`ObjectBag` the resolved entry is the wrapped value object,
/// which is owned by its `Field<Wrapper<K>, ID>` wrapper — and that wrapper's
/// id is this derivation. The on-chain key is *not* the bare `K`; it is
/// `0x2::dynamic_object_field::Wrapper<K>`. The gRPC `list_dynamic_fields`
/// reports the *unwrapped* inner key type (its field visitor strips the
/// wrapper), so we re-wrap before deriving. The key *bytes* need no change: a
/// single-field `Wrapper` BCS-encodes identically to its inner value.
///
/// Since the derivation is collision-resistant and the value object's owner is
/// committee-proven, a relay cannot supply a name that derives to a foreign
/// object's owner.
pub fn derive_object_field_wrapper_id(
    parent: ObjectID,
    name_type: &str,
    name_value_bcs: &[u8],
) -> Option<ObjectID> {
    let inner = TypeTag::from_str(name_type).ok()?;
    let wrapper = TypeTag::Struct(Box::new(DynamicFieldInfo::dynamic_object_field_wrapper(
        inner,
    )));
    derive_dynamic_field_id(parent, &wrapper, name_value_bcs).ok()
}

/// True iff a *proof-bound* `owner` proves the object is a genuine dynamic-field
/// child of `parent` — the single binding check for every "listed, then read"
/// dynamic field, so a relay can't substitute a validly-proven field of a
/// *different* collection (the list itself is untrusted).
///
/// - A plain `Field<K, V>` — a `Bag`/`Table` entry, or the value of an
///   `ExtendedField` — is owned directly by the parent UID
///   (`Owner::ObjectOwner(parent)`).
/// - A dynamic OBJECT field (`ObjectTable`/`ObjectBag`) resolves to the wrapped
///   value, owned by its derived `Field<Wrapper<K>, ID>` id; the entry's
///   (untrusted) `name_type` / `name_value_bcs` are accepted only because the
///   derivation is collision-resistant against the proven owner.
///
/// Any non-`ObjectOwner` owner is rejected: a genuine dynamic field is always
/// object-owned by its parent.
pub fn dynamic_field_child_owned_by(
    owner: &Owner,
    parent: ObjectID,
    name_type: &str,
    name_value_bcs: &[u8],
) -> bool {
    match owner {
        Owner::ObjectOwner(addr) => {
            let owner_id = ObjectID::from(*addr);
            owner_id == parent
                || derive_object_field_wrapper_id(parent, name_type, name_value_bcs)
                    .is_some_and(|field_id| owner_id == field_id)
        }
        _ => false,
    }
}

/// Borrowed BCS contents of a Move object; `None` when the object is a
/// package. Callers attach their own error context.
pub fn move_object_contents(object: &Object) -> Option<&[u8]> {
    object.data.try_as_move().map(|m| m.contents())
}

/// Lean view of a single dynamic-field entry. Independent of any specific
/// transport encoding (proto or anemo) so that consumers don't bind
/// to one source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicFieldEntry {
    pub object_id: ObjectID,
    /// Stringified `TypeTag` of the field's name. Use this to interpret
    /// `name_value_bcs` correctly.
    pub name_type: String,
    /// BCS-encoded name value. For a `u64`-named field decode with
    /// `bcs::from_bytes::<u64>(&name_value_bcs)`.
    pub name_value_bcs: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DynamicFieldPage {
    pub entries: Vec<DynamicFieldEntry>,
    pub next_page_token: Option<Vec<u8>>,
}

/// What a walk of a collection's dynamic fields accepts when the source
/// listed a child but left it out of the page because it could not prove it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicFieldsRead {
    /// The page is taken without that child. A walk over many independent
    /// entries, such as the request lists, must not lose every entry because
    /// one cannot be proven.
    SkipsAllowed,
    /// The collection must be read whole, such as a table stored in chunks:
    /// a page that leaves out a listed child is a failed answer.
    Whole,
}

/// A live stream of certified checkpoint summaries (summary + BLS signature
/// only — no contents/objects). `'static` and `Send` so it can be driven from
/// a spawned task.
pub type CheckpointSummaryStream =
    BoxStream<'static, Result<CertifiedCheckpointSummary, TransportError>>;

/// What the Sui fullnode behind a transport reports about *itself* — as
/// opposed to about the chain. Sourced from the `GetServiceInfo` RPC.
///
/// Both fields are `Option` because the proto marks them optional: a node that
/// answers the call is not obliged to fill them in, and a proxy in front of a
/// fullnode may strip them. `None` is therefore "the node answered but said
/// nothing", which is a different state from "the call failed" (an `Err` on
/// [`SuiTransport::get_sui_node_info`]) and from "this transport has no such
/// RPC" (`Ok(None)` on the same method).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SuiNodeInfo {
    /// `GetServiceInfoResponse.server` — the fullnode's own software version
    /// string, the gRPC analogue of the HTTP `server` header (e.g.
    /// `sui-node/1.78.1-abc1234`). This is the field that answers "which Sui
    /// release is this operator actually running".
    pub server_version: Option<String>,
    /// `GetServiceInfoResponse.chain_id` — the genesis checkpoint digest,
    /// verbatim as the node spelled it. Kept as the raw string rather than
    /// parsed into a [`ChainIdentifier`]: this is a label value, and a parse
    /// failure here must not cost us the `server_version` that came back in
    /// the same response.
    pub chain_identifier: Option<String>,
}

#[async_trait]
pub trait SuiTransport: Send + Sync {
    // -- chain metadata ---------------------------------------------------------------------
    async fn get_chain_identifier(&self) -> Result<String, TransportError>;
    async fn get_current_epoch(&self) -> Result<u64, TransportError>;
    /// Identity of the Sui fullnode this transport talks to: its software
    /// version and chain id. Feeds `ika_sui_client_sui_node_info` — see
    /// [`crate::metrics::SuiClientMetrics::sui_node_info`] for why the fleet
    /// needs it.
    ///
    /// `Ok(None)` means *this transport structurally cannot answer* — the p2p
    /// mirror relay speaks Ika's own wire protocol and never sees a Sui
    /// fullnode's service info. That is deliberately distinct from `Err`,
    /// which means a real fullnode was asked and the call failed. The
    /// refresher reports the two differently, and stops polling on the former.
    ///
    /// Default is `Ok(None)` so that the many test doubles and relay
    /// transports implementing this trait need no change.
    async fn get_sui_node_info(&self) -> Result<Option<SuiNodeInfo>, TransportError> {
        Ok(None)
    }
    /// Sui [`Committee`] for the given epoch (or current if `None`). Used as
    /// a fallback when the committee ratchet's BLS proof chain is broken
    /// by upstream pruning of end-of-epoch checkpoints.
    async fn get_committee(&self, epoch: Option<u64>) -> Result<Committee, TransportError>;

    // -- checkpoints ------------------------------------------------------------------------
    async fn get_latest_checkpoint(&self) -> Result<CertifiedCheckpointSummary, TransportError>;
    /// The latest checkpoint SEQUENCE only — a pruning-immune watermark
    /// probe. `get_latest_checkpoint` fetches the summary through the
    /// fullnode's availability window (`lowest_available..=latest`), and an
    /// aggressively pruning fullnode (a localnet prunes AT head) can empty
    /// that window — the fullnode then serves NotFound for its OWN latest,
    /// persistently. Consumers that only need the height (the checkpoint
    /// pusher's per-tick probe and its first-start cursor) must use this
    /// instead. Default delegates to the summary fetch for transports
    /// without a lighter path — including the mirror relay, whose wire
    /// exposes no watermark RPC, so the pruning-immunity holds for the
    /// DIRECT transports and degrades to the window-bound fetch behind a
    /// relayed one. Wrappers still forward explicitly so a direct primary
    /// keeps the property through them.
    async fn get_latest_checkpoint_sequence(
        &self,
    ) -> Result<CheckpointSequenceNumber, TransportError> {
        Ok(*self.get_latest_checkpoint().await?.sequence_number())
    }
    async fn get_full_checkpoint(
        &self,
        seq: CheckpointSequenceNumber,
    ) -> Result<CheckpointData, TransportError>;
    /// Look up a `CertifiedCheckpointSummary` by its digest. Used at
    /// boot for the trust-anchor verification: caller's pinned digest
    /// is the lookup key *and* the trust gate.
    async fn get_checkpoint_summary_by_digest(
        &self,
        digest: CheckpointDigest,
    ) -> Result<CertifiedCheckpointSummary, TransportError>;
    async fn last_checkpoint_of_epoch(
        &self,
        epoch: u64,
    ) -> Result<CheckpointSequenceNumber, TransportError>;
    /// Subscribe to the live tail of certified checkpoint summaries (summary +
    /// signature only, carrying `end_of_epoch_data.next_epoch_committee` on
    /// boundary checkpoints). Served from the fullnode's in-memory checkpoint
    /// broadcast, so — unlike a reach-back [`Self::get_full_checkpoint`] — it is
    /// **independent of object pruning**: the OCS committee chain can capture
    /// `committee[E+1]` live as the end-of-epoch summary streams by, before the
    /// fullnode prunes that checkpoint's objects.
    ///
    /// Live-tail only: yields checkpoints from subscribe-time forward, with no
    /// historical backfill. Catching up across a gap (cold start / restart) is
    /// the committee ratchet's job, not this stream's.
    ///
    /// Only the direct gRPC transport implements this; every other transport
    /// (peer-relay mirror, decorators, mocks) returns the default unsupported
    /// error, since only sui-state-direct nodes follow the Sui stream.
    async fn subscribe_checkpoint_summaries(
        &self,
    ) -> Result<CheckpointSummaryStream, TransportError> {
        Err(TransportError::Network(
            "checkpoint summary subscription is only supported by the direct gRPC transport"
                .to_string(),
        ))
    }

    // -- objects ----------------------------------------------------------------------------
    async fn get_object(&self, id: ObjectID) -> Result<Object, TransportError>;
    async fn get_object_with_version(
        &self,
        id: ObjectID,
        version: SequenceNumber,
    ) -> Result<Object, TransportError>;
    /// Fetch all of `ids` in one round-trip. **Same-order, same-length,
    /// all-or-nothing:** on success the returned vec has exactly one object per
    /// id, positionally aligned with `ids` (callers correlate by `.zip(ids)`).
    /// If *any* id is missing or deleted the whole call fails with a
    /// [`TransportError`] rather than returning a short or reordered vec — so a
    /// successful result is always `len() == ids.len()` in input order, and
    /// callers never silently mis-correlate. (The gRPC backend gets this from
    /// the underlying client's all-or-nothing collect; the mirror surface
    /// doesn't serve it — use `ProofProvider::batch_verified_objects`.)
    async fn batch_get_objects(&self, ids: &[ObjectID]) -> Result<Vec<Object>, TransportError>;

    // -- dynamic fields ---------------------------------------------------------------------
    async fn list_dynamic_fields(
        &self,
        parent: ObjectID,
        page_size: Option<u32>,
        page_token: Option<Vec<u8>>,
    ) -> Result<DynamicFieldPage, TransportError>;
    /// [`Self::list_dynamic_fields`] for a collection that must be read whole
    /// ([`DynamicFieldsRead::Whole`]): a page that leaves out a child the
    /// source listed is an error, never a short page. The default is the plain
    /// listing, which is right for a transport over a Sui fullnode: its listing
    /// leaves no child out, and the caller then fetches every listed child. A
    /// transport whose pages can leave children out overrides it.
    async fn list_dynamic_fields_whole(
        &self,
        parent: ObjectID,
        page_size: Option<u32>,
        page_token: Option<Vec<u8>>,
    ) -> Result<DynamicFieldPage, TransportError> {
        self.list_dynamic_fields(parent, page_size, page_token)
            .await
    }

    // -- transactions -----------------------------------------------------------------------
    async fn get_transaction(
        &self,
        tx: TransactionDigest,
    ) -> Result<ExecutedTransaction, TransportError>;
}

/// SUI funds of an address, split by where they live (MIST).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuiFundsBreakdown {
    /// In the SIP-58 ADDRESS BALANCE — spendable as address-balance gas.
    pub in_address_balance: u64,
    /// In owned `Coin<SUI>` objects — spendable as gas-coin payments only.
    pub in_coin_objects: u64,
}

/// The notifier's **writer** surface — building and submitting transactions.
/// Kept separate from [`SuiTransport`] because only a node with a direct Sui
/// uplink can do these: a read-only relay/peer transport never implements them.
/// `get_reference_gas_price` and `list_owned_gas_coins` live here too. Gas
/// price is required for balance-gas transactions; owned gas coins are read
/// only by the boot-time migration sweep. Both share the writer's "needs a
/// direct uplink" constraint rather than being general reads. Implemented only
/// by [`crate::grpc::SuiGrpcClient`]; a
/// gRPC-backed `SuiClient` carries one when (and only when) it was opened
/// against a direct fullnode.
#[async_trait]
pub trait SuiWriter: Send + Sync {
    async fn get_reference_gas_price(&self) -> Result<u64, TransportError>;
    /// Owned SUI gas-coin object refs for `address`. Filters owned objects to the SUI `GasCoin`
    /// struct type and returns their `ObjectRef`s for the boot-time migration
    /// sweep into the address balance.
    async fn list_owned_gas_coins(
        &self,
        address: SuiAddress,
    ) -> Result<Vec<ObjectRef>, TransportError>;
    /// The SUI held by `address`, split into its ADDRESS BALANCE (SIP-58
    /// accumulator — what address-balance-gas submissions draw on) and its
    /// owned coin objects.
    async fn get_sui_funds(&self, address: SuiAddress)
    -> Result<SuiFundsBreakdown, TransportError>;
    /// The chain's genesis-rooted `ChainIdentifier`, TYPED. The transport's
    /// string `get_chain_identifier` goes through `Display`, which is the
    /// 4-byte short id — useless for `ValidDuring`, which validators compare
    /// against the FULL identifier.
    async fn get_sui_chain_identifier(&self) -> Result<ChainIdentifier, TransportError>;
    async fn execute_transaction(
        &self,
        tx: &Transaction,
    ) -> Result<SubmittedTransaction, TransportError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    use sui_types::effects::{EffectsObjectChange, TransactionEffectsV1};
    use sui_types::execution_status::ExecutionStatus;
    use sui_types::gas::GasCostSummary;
    use sui_types::test_checkpoint_data_builder::TestCheckpointBuilder;

    fn wrapper_tag(inner: TypeTag) -> TypeTag {
        TypeTag::Struct(Box::new(DynamicFieldInfo::dynamic_object_field_wrapper(
            inner,
        )))
    }

    /// The dynamic *object* field id derives from `Wrapper<K>`, not the bare
    /// `K` — re-wrapping must change the id, and the result must equal the
    /// canonical `Wrapper<K>` derivation Sui's `dynamic_object_field::add`
    /// uses on-chain. This is what binds an ObjectTable/ObjectBag entry to its
    /// parent in `verified_dynamic_fields_page`; a regression that dropped the wrapper
    /// would silently let a relay substitute a foreign-owned entry.
    #[test]
    fn wrapper_id_re_wraps_and_matches_the_object_field_layout() {
        let parent = ObjectID::from_single_byte(0x42);
        let name_bcs = bcs::to_bytes(&7u64).unwrap();

        let wrapped = derive_object_field_wrapper_id(parent, "u64", &name_bcs).unwrap();
        let bare = derive_dynamic_field_id(parent, &TypeTag::U64, &name_bcs).unwrap();
        assert_ne!(wrapped, bare, "must derive from Wrapper<K>, not bare K");

        let canonical =
            derive_dynamic_field_id(parent, &wrapper_tag(TypeTag::U64), &name_bcs).unwrap();
        assert_eq!(wrapped, canonical);
    }

    /// The `dwallet_network_encryption_keys` ObjectTable is keyed by `ID`;
    /// the gRPC reports the unwrapped inner type as a canonical string.
    #[test]
    fn wrapper_id_works_for_an_id_keyed_object_table() {
        let parent = ObjectID::from_single_byte(0x11);
        let key_id = ObjectID::from_single_byte(0x99);
        let name_bcs = bcs::to_bytes(&key_id).unwrap();
        let id_type =
            "0x0000000000000000000000000000000000000000000000000000000000000002::object::ID";

        let wrapped = derive_object_field_wrapper_id(parent, id_type, &name_bcs).unwrap();
        let inner = TypeTag::from_str(id_type).unwrap();
        assert_eq!(
            wrapped,
            derive_dynamic_field_id(parent, &wrapper_tag(inner), &name_bcs).unwrap()
        );
    }

    #[test]
    fn wrapper_id_rejects_an_unparseable_type() {
        let parent = ObjectID::from_single_byte(0x01);
        assert!(derive_object_field_wrapper_id(parent, "not a valid type", &[]).is_none());
    }

    /// The dynamic-field binding accepts ONLY a proof-bound owner that is the
    /// parent UID (plain `Field<K,V>` / `ExtendedField` value) or the derived
    /// `Wrapper<K>` id (dynamic object field). A child owned by a *different*
    /// collection — the relay-substitution attack — is rejected.
    #[test]
    fn dynamic_field_binding_accepts_only_the_parent_or_wrapper_owner() {
        let parent = ObjectID::from_single_byte(0x42);
        let foreign = ObjectID::from_single_byte(0x99);
        let name_bcs = bcs::to_bytes(&7u64).unwrap();

        // Plain Field<K, V> (Bag/Table entry, ExtendedField value): owned by the
        // parent UID directly.
        assert!(dynamic_field_child_owned_by(
            &Owner::ObjectOwner(parent.into()),
            parent,
            "u64",
            &name_bcs,
        ));

        // Dynamic OBJECT field: owned by the derived Wrapper<K> id.
        let wrapper = derive_object_field_wrapper_id(parent, "u64", &name_bcs).unwrap();
        assert!(dynamic_field_child_owned_by(
            &Owner::ObjectOwner(wrapper.into()),
            parent,
            "u64",
            &name_bcs,
        ));

        // SUBSTITUTION: a validly-proven child owned by a different collection.
        assert!(!dynamic_field_child_owned_by(
            &Owner::ObjectOwner(foreign.into()),
            parent,
            "u64",
            &name_bcs,
        ));

        // A non-object owner is never a dynamic-field child of `parent`.
        assert!(!dynamic_field_child_owned_by(
            &Owner::AddressOwner(parent.into()),
            parent,
            "u64",
            &name_bcs,
        ));
        assert!(!dynamic_field_child_owned_by(
            &Owner::Immutable,
            parent,
            "u64",
            &name_bcs,
        ));
    }

    /// A checkpoint whose effects write each object at increasing versions
    /// passes. The same checkpoint with one transaction's effects listed twice
    /// writes the same versions again and is refused as `Encoding`.
    #[test]
    fn effects_that_write_a_version_twice_are_refused() {
        let mut builder = TestCheckpointBuilder::new(5)
            .start_transaction(0)
            .create_owned_object(1)
            .finish_transaction()
            .start_transaction(0)
            .mutate_owned_object(1)
            .finish_transaction();
        let mut data = CheckpointData::from(builder.build_checkpoint());
        check_checkpoint_written_versions_increase(&data).expect("increasing versions pass");

        data.transactions.push(data.transactions[1].clone());
        match check_checkpoint_written_versions_increase(&data) {
            Err(TransportError::Encoding(reason)) => {
                assert!(reason.contains("checkpoint 5"), "{reason}")
            }
            other => panic!("a repeated version must be refused, got {other:?}"),
        }
    }

    /// Effects of one transaction that write `object` at `lamport_version`.
    fn effects_writing(object: &Object, lamport_version: u64) -> TransactionEffects {
        TransactionEffects::new_from_execution_v2(
            ExecutionStatus::Success,
            0,
            GasCostSummary::default(),
            vec![],
            TransactionDigest::random(),
            SequenceNumber::from_u64(lamport_version),
            BTreeMap::from([(
                object.id(),
                EffectsObjectChange::new(None, Some(object), true, false),
            )]),
            None,
            None,
            vec![],
        )
    }

    /// A later transaction that writes an object at a lower version than an
    /// earlier one, 8 then 7, is refused as `Encoding`.
    #[test]
    fn a_version_written_lower_than_the_one_before_is_refused() {
        let object = Object::immutable_with_id_for_testing(ObjectID::random());
        let increasing = [effects_writing(&object, 7), effects_writing(&object, 8)];
        check_written_versions_increase(5, &increasing).expect("7 then 8 passes");
        let decreasing = [effects_writing(&object, 8), effects_writing(&object, 7)];
        assert!(matches!(
            check_written_versions_increase(5, &decreasing),
            Err(TransportError::Encoding(_))
        ));
    }

    /// The capped fold of a whole checkpoint gives Sui's object states, and
    /// so Sui's artifacts digest, at a cap of exactly its state count, and is
    /// refused with the cap error one below it. It refuses a repeated version
    /// as the uncapped check does.
    #[test]
    fn the_checkpoint_fold_gives_sui_s_states_and_refuses_past_its_cap() {
        let mut builder = TestCheckpointBuilder::new(5)
            .start_transaction(0)
            .create_owned_object(1)
            .create_owned_object(2)
            .finish_transaction()
            .start_transaction(0)
            .mutate_owned_object(1)
            .delete_object(2)
            .create_owned_object(3)
            .finish_transaction();
        let mut data = CheckpointData::from(builder.build_checkpoint());
        let whole = sui_types::messages_checkpoint::CheckpointArtifacts::from(&data);
        let count = whole.object_states().expect("object states").len();
        assert!(count >= 3, "the fixture writes several objects");

        let states = fold_checkpoint_object_states(&data, count).expect("at the cap it folds");
        assert_eq!(&states, whole.object_states().expect("object states"));
        assert_eq!(
            sui_types::messages_checkpoint::CheckpointArtifacts::from_object_states(states)
                .digest()
                .expect("artifacts digest"),
            whole.digest().expect("artifacts digest")
        );
        match fold_checkpoint_object_states(&data, count - 1) {
            Err(error) => assert!(crate::grpc::is_object_state_cap_error(&error), "{error}"),
            Ok(_) => panic!("one state past the cap must be refused"),
        }

        data.transactions.push(data.transactions[1].clone());
        assert!(matches!(
            fold_checkpoint_object_states(&data, usize::MAX),
            Err(TransportError::Encoding(reason)) if reason.contains("written at version")
        ));
    }

    /// Version 1 effects are refused as `Encoding` before their `written()`
    /// is read.
    #[test]
    fn version_one_effects_are_refused() {
        let mut effects = TransactionEffects::V1(TransactionEffectsV1::default());
        let digest = TransactionDigest::random();
        *effects.transaction_digest_mut_for_testing() = digest;
        match check_written_versions_increase(5, [&effects]) {
            Err(TransportError::Encoding(reason)) => {
                assert!(reason.contains(&digest.to_string()), "{reason}")
            }
            other => panic!("version 1 effects must be refused, got {other:?}"),
        }
    }
}
