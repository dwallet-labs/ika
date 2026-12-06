// Copyright (c) dWallet Labs, Ltd.
// SPDX-License-Identifier: BSD-3-Clause-Clear

//! gRPC implementation of [`SuiClientInner`].
//!
//! Implements the Ika-domain decode/aggregate logic over the gRPC
//! [`SuiTransport`] surface.
//!
//! Object reads return BCS by pulling the Move object's `contents()`.
//! Versioned-inner reads derive the dynamic-field child id deterministically
//! (same `derive_dynamic_field_id(parent, U64, version)` scheme the OCS
//! verified reader uses) rather than trusting a server-side field listing.

use std::collections::{BTreeMap, HashMap};

use async_trait::async_trait;
use dwallet_mpc_types::dwallet_mpc::VersionedMPCData;
use ika_config::node::SuiGrpcHeaders;
use ika_types::chain_mirror::{DWALLET_NETWORK_ENCRYPTION_KEY, decode_chain_mirror};
use ika_types::error::IkaError;
use ika_types::messages_consensus::MovePackageDigest;
use ika_types::messages_dwallet_mpc::{
    DWalletNetworkEncryptionKey, DWalletNetworkEncryptionKeyData,
};
use ika_types::sui::Validator;
use ika_types::sui::staking::StakingPool;
use ika_types::sui::system_inner_v1::DWalletCoordinatorInnerV1;
use sui_types::base_types::{EpochId, ObjectID, ObjectRef, SuiAddress};
use sui_types::collection_types::Table;
use sui_types::dynamic_field::Field;
use sui_types::object::{Object, Owner};
use sui_types::transaction::{ObjectArg, SharedObjectMutability, Transaction};

use crate::SuiClientInner;
use crate::grpc::SuiGrpcClient;
use crate::transport::{
    DynamicFieldsRead, SubmittedTransaction, SuiFundsBreakdown, SuiTransport, SuiWriter,
    TransportError, dynamic_field_child_owned_by,
};
use sui_types::digests::ChainIdentifier as SuiNetworkChainIdentifier;

/// Error surface of the gRPC backend. Satisfies the
/// `SuiClientInner::Error` bound (`Into<anyhow::Error> + Send + Sync +
/// std::error::Error + 'static`).
#[derive(thiserror::Error, Debug)]
pub enum GrpcSuiClientError {
    #[error("transport: {0}")]
    Transport(#[from] TransportError),
    #[error("decode: {0}")]
    Decode(String),
    #[error("{0}")]
    Other(String),
}

impl GrpcSuiClientError {
    fn decode(msg: impl std::fmt::Display) -> Self {
        Self::Decode(msg.to_string())
    }
}

pub struct GrpcSuiClient {
    transport: std::sync::Arc<dyn SuiTransport>,
    /// Writer uplink: gas price, migration-sweep coin reads, and transaction
    /// submission. `Some` only when this client was opened against a direct
    /// fullnode (`new`); `None` on a read-only node built over a relay
    /// transport (`with_transport`). Writes are notifier-gated to a direct
    /// uplink, so a read-only mirrored/peer-only node legitimately has none.
    writer: Option<std::sync::Arc<dyn SuiWriter>>,
}

impl GrpcSuiClient {
    /// Connect to a Sui fullnode over gRPC at `grpc_url`. The same direct
    /// client backs both the read transport and the writer uplink.
    pub async fn new(
        grpc_url: &str,
        gate: std::sync::Arc<crate::rate_limit::RateLimitGate>,
    ) -> anyhow::Result<Self> {
        Self::new_with_headers(grpc_url, &SuiGrpcHeaders::new(), gate).await
    }

    pub async fn new_with_headers(
        grpc_url: &str,
        headers: &SuiGrpcHeaders,
        gate: std::sync::Arc<crate::rate_limit::RateLimitGate>,
    ) -> anyhow::Result<Self> {
        let grpc = std::sync::Arc::new(
            SuiGrpcClient::new_with_headers(grpc_url, headers)
                .await?
                .with_gate(gate),
        );
        Ok(Self {
            transport: grpc.clone(),
            writer: Some(grpc),
        })
    }

    /// Build over an arbitrary transport. Lets a caller reuse an existing
    /// (e.g. fallback-decorated) transport instead of opening a new gRPC
    /// connection. Used by a *peer-only* node, which is read-only — so it has
    /// no writer uplink.
    pub fn with_transport(transport: std::sync::Arc<dyn SuiTransport>) -> Self {
        Self {
            transport,
            writer: None,
        }
    }

    /// The read transport this backend was built over. Handed to the
    /// `ika_sui_client_sui_node_info` refresher, which needs a `'static`
    /// handle to the same uplink the client reads through — so that the
    /// version it reports is the version of the node actually serving this
    /// client, not of some separately-opened connection.
    pub fn transport(&self) -> std::sync::Arc<dyn SuiTransport> {
        self.transport.clone()
    }

    /// The writer uplink, or a clear error on a read-only node. Transaction
    /// building/submission (and the migration-sweep reads that serve it) are
    /// notifier-gated to a direct fullnode connection.
    fn writer(&self) -> Result<&std::sync::Arc<dyn SuiWriter>, TransportError> {
        self.writer.as_ref().ok_or_else(|| {
            TransportError::Network(
                "no writer uplink on this node: transaction building/submission is \
                 notifier-gated to a direct gRPC connection"
                    .into(),
            )
        })
    }

    /// BCS contents of the Move object `id`.
    async fn object_bcs(&self, id: ObjectID) -> Result<Vec<u8>, GrpcSuiClientError> {
        let object = self.transport.get_object(id).await?;
        move_object_contents(&object, id)
    }

    /// Deterministically-derived `Field<u64, _>` child id for `(parent, version)`.
    fn versioned_child_id(parent: ObjectID, version: u64) -> Result<ObjectID, GrpcSuiClientError> {
        crate::transport::derive_versioned_child_id(parent, version)
            .map_err(GrpcSuiClientError::decode)
    }

    /// BCS of the versioned inner object backing `(parent, version)`.
    async fn versioned_inner_bcs(
        &self,
        parent: ObjectID,
        version: u64,
    ) -> Result<Vec<u8>, GrpcSuiClientError> {
        let child_id = Self::versioned_child_id(parent, version)?;
        self.object_bcs(child_id).await
    }

    /// Walk every dynamic field of `parent`, fetch each child object, and
    /// hand its `(object_id, bcs_contents)` to `handle`. Reproduces the
    /// paginated table walk. Children are
    /// fetched one batch round-trip per page rather than one per entry —
    /// on the relay transport a page is one RPC instead of `page.len()`.
    /// `read` says whether a page may leave out a child the source listed.
    async fn for_each_dynamic_child<F>(
        &self,
        parent: ObjectID,
        read: DynamicFieldsRead,
        mut handle: F,
    ) -> Result<(), GrpcSuiClientError>
    where
        F: FnMut(ObjectID, Vec<u8>) -> Result<(), GrpcSuiClientError>,
    {
        let mut page_token = None;
        loop {
            let page = match read {
                DynamicFieldsRead::SkipsAllowed => {
                    self.transport
                        .list_dynamic_fields(parent, None, page_token)
                        .await?
                }
                DynamicFieldsRead::Whole => {
                    self.transport
                        .list_dynamic_fields_whole(parent, None, page_token)
                        .await?
                }
            };
            let ids: Vec<ObjectID> = page.entries.iter().map(|entry| entry.object_id).collect();
            if !ids.is_empty() {
                let objects = self.transport.batch_get_objects(&ids).await?;
                for (object, id) in objects.iter().zip(ids.iter()) {
                    let contents = move_object_contents(object, *id)?;
                    handle(*id, contents)?;
                }
            }
            match page.next_page_token {
                Some(token) => page_token = Some(token),
                None => break,
            }
        }
        Ok(())
    }

    /// Shared-object [`ObjectArg`] for `id` with the given mutability.
    async fn shared_object_arg(
        &self,
        id: ObjectID,
        mutability: SharedObjectMutability,
    ) -> Result<ObjectArg, GrpcSuiClientError> {
        let object = self.transport.get_object(id).await?;
        let Owner::Shared {
            initial_shared_version,
        } = object.owner().clone()
        else {
            return Err(GrpcSuiClientError::Other(format!(
                "object {id:?} is not a shared object"
            )));
        };
        Ok(ObjectArg::SharedObject {
            id,
            initial_shared_version,
            mutability,
        })
    }
}

fn move_object_contents(object: &Object, id: ObjectID) -> Result<Vec<u8>, GrpcSuiClientError> {
    crate::transport::move_object_contents(object)
        .map(|contents| contents.to_vec())
        .ok_or_else(|| GrpcSuiClientError::Decode(format!("object {id:?} is not a MoveObject")))
}

/// Join the chunks of a `TableVec` into its bytes. `table` is the vector's
/// table as its parent object holds it. A `TableVec` of length `n` keeps its
/// elements under the keys `0` to `n - 1`, and `n` is the `size` of its table,
/// so a complete read holds exactly one chunk for each key below `table.size`.
/// Any other set is refused, so bytes with a hole are never returned: a chunk
/// is missing, a key was read twice, or a key is at or past the size (the
/// table changed after its parent was read). The error is a `Network` error,
/// and the caller reads the table again. An empty table joins to empty bytes.
fn join_table_vec_chunks(
    table: &Table,
    chunks: Vec<(u64, Vec<u8>)>,
) -> Result<Vec<u8>, GrpcSuiClientError> {
    let incomplete = |problem: String| {
        GrpcSuiClientError::Transport(TransportError::Network(format!(
            "table {} of size {} was not read whole: {problem}",
            table.id, table.size
        )))
    };
    let by_index =
        chunks
            .into_iter()
            .try_fold(BTreeMap::new(), |mut by_index, (index, chunk)| {
                if index >= table.size {
                    return Err(incomplete(format!("chunk {index} is past the size")));
                }
                if by_index.insert(index, chunk).is_some() {
                    return Err(incomplete(format!("chunk {index} was read twice")));
                }
                Ok(by_index)
            })?;
    if let Some(missing) = (0..table.size).find(|index| !by_index.contains_key(index)) {
        return Err(incomplete(format!(
            "chunk {missing} is missing, {} of {} chunks were read",
            by_index.len(),
            table.size
        )));
    }
    Ok(by_index.into_values().flatten().collect())
}

#[async_trait]
impl SuiClientInner for GrpcSuiClient {
    type Error = GrpcSuiClientError;

    async fn get_chain_identifier(&self) -> Result<String, Self::Error> {
        Ok(self.transport.get_chain_identifier().await?)
    }

    async fn get_sui_epoch(&self) -> Result<u64, Self::Error> {
        Ok(self.transport.get_current_epoch().await?)
    }

    async fn get_sui_chain_identifier(&self) -> Result<SuiNetworkChainIdentifier, Self::Error> {
        // Typed read through the writer uplink: the transport's STRING
        // identifier goes through `Display`, which is the 4-byte short id
        // and cannot be turned back into the full identifier `ValidDuring`
        // needs. Every balance-gas node is a writer, so the uplink exists.
        Ok(self.writer()?.get_sui_chain_identifier().await?)
    }

    async fn get_sui_funds(&self, address: SuiAddress) -> Result<SuiFundsBreakdown, Self::Error> {
        Ok(self.writer()?.get_sui_funds(address).await?)
    }

    async fn get_reference_gas_price(&self) -> Result<u64, Self::Error> {
        Ok(self.writer()?.get_reference_gas_price().await?)
    }

    async fn get_latest_checkpoint_sequence_number(&self) -> Result<u64, Self::Error> {
        // Watermark probe, not a summary fetch: this is reached from
        // `SuiClient::describe` on every node-start path, so taking the
        // height through the fullnode's availability window fails node boot
        // outright while that window is empty.
        Ok(self.transport.get_latest_checkpoint_sequence().await?)
    }

    async fn get_system(&self, ika_system_object_id: ObjectID) -> Result<Vec<u8>, Self::Error> {
        self.object_bcs(ika_system_object_id).await
    }

    async fn get_extended_field_value_bcs(&self, ef_id: ObjectID) -> Result<Vec<u8>, Self::Error> {
        // The ExtendedField wrapper has exactly one dynamic field (`Key()` ->
        // value). List it (don't derive the child id) and read that child's BCS
        // (a `Field<Key, V>`).
        let page = self
            .transport
            .list_dynamic_fields(ef_id, None, None)
            .await?;
        let entry = page.entries.first().ok_or_else(|| {
            GrpcSuiClientError::decode(format!("ExtendedField {ef_id} has no dynamic field"))
        })?;
        // Bind the listed child to the wrapper. The list is untrusted: on the
        // verified relay path a malicious peer could point us at a validly-proven
        // `Field<Key, V>` owned by a DIFFERENT ExtendedField. `get_object`'s owner
        // is proof-bound (verified-read) on a peer-only node, so checking it ==
        // the wrapper id closes the substitution. (No-op on a direct uplink — the
        // owner is then the fullnode's own authoritative answer.)
        let object = self.transport.get_object(entry.object_id).await?;
        if !dynamic_field_child_owned_by(
            object.owner(),
            ef_id,
            &entry.name_type,
            &entry.name_value_bcs,
        ) {
            return Err(GrpcSuiClientError::decode(format!(
                "ExtendedField {ef_id} child {} is owned by {:?}, not the wrapper",
                entry.object_id,
                object.owner()
            )));
        }
        move_object_contents(&object, entry.object_id)
    }

    async fn get_clock(&self, clock_obj_id: ObjectID) -> Result<Vec<u8>, Self::Error> {
        self.object_bcs(clock_obj_id).await
    }

    async fn get_dwallet_coordinator(
        &self,
        dwallet_coordinator_id: ObjectID,
    ) -> Result<Vec<u8>, Self::Error> {
        self.object_bcs(dwallet_coordinator_id).await
    }

    async fn get_mpc_data_from_validators_pool(
        &self,
        validators: &Vec<StakingPool>,
        _read_next_epoch_mpc_data: bool,
    ) -> Result<HashMap<ObjectID, VersionedMPCData>, Self::Error> {
        let mut mpc_data_from_all_validators: HashMap<ObjectID, VersionedMPCData> = HashMap::new();
        for validator in validators {
            let info = validator.verified_validator_info().map_err(|code| {
                GrpcSuiClientError::decode(format!(
                    "validator {} has unparsable on-chain metadata (Move error code {code})",
                    validator.id
                ))
            })?;
            // Always the current record, whatever the caller asked for.
            // `next_epoch_mpc_data_bytes` / `previous_mpc_data_bytes` are the
            // on-chain rotation staging slots. Since #2119 no writer for them
            // remains in this repo: the `set_next_epoch_mpc_data_bytes`
            // builders are gone and `ika validator set-next-epoch-mpc-data`
            // only regenerates the local root seed. That is a statement about
            // THIS repo, not a guarantee about chain state — the `sui_syncer`
            // call site still passes `true`, the Move entry still exists, and
            // `validator_info::rotate_next_epoch_info` would swap a staged slot
            // into the current record at an epoch change if anything ever wrote
            // one.
            //
            // Nothing has: a read-only walk of every validator record found
            // both slots `None` on all 115 mainnet validators (ika epoch 398)
            // and all 111 on testnet (epoch 401), with a current record present
            // on every one.
            //
            // The field this reads is itself deprecated and carries only a
            // placeholder for validators registered after #2119; MPC-data
            // rotation is off chain (new root seed -> restart -> re-announce).
            let mpc_data_bytes = self
                .read_table_vec_as_raw_bytes(&info.mpc_data_bytes.contents)
                .await?;

            match bcs::from_bytes::<VersionedMPCData>(&mpc_data_bytes) {
                Ok(validator_mpc_data) => {
                    mpc_data_from_all_validators.insert(validator.id, validator_mpc_data);
                }
                Err(e) => {
                    tracing::error!(
                        validator_id=?validator.id,
                        error=?e,
                        "Failed to deserialize MPC data for a validator"
                    );
                    continue;
                }
            }
        }
        Ok(mpc_data_from_all_validators)
    }

    async fn get_network_encryption_keys(
        &self,
        dwallet_coordinator_inner: &DWalletCoordinatorInnerV1,
    ) -> Result<HashMap<ObjectID, DWalletNetworkEncryptionKey>, Self::Error> {
        let mut network_encryption_keys = HashMap::new();
        self.for_each_dynamic_child(
            dwallet_coordinator_inner.dwallet_network_encryption_keys.id,
            DynamicFieldsRead::SkipsAllowed,
            |object_id, contents| {
                let value: DWalletNetworkEncryptionKey =
                    decode_chain_mirror(&contents, DWALLET_NETWORK_ENCRYPTION_KEY)
                        .map_err(GrpcSuiClientError::Decode)?;
                network_encryption_keys.insert(object_id, value);
                Ok(())
            },
        )
        .await?;
        Ok(network_encryption_keys)
    }

    async fn get_network_encryption_key_with_local_dkg_output(
        &self,
        key: &DWalletNetworkEncryptionKey,
        epoch: EpochId,
        local_network_dkg_public_output: Option<Vec<u8>>,
    ) -> Result<DWalletNetworkEncryptionKeyData, Self::Error> {
        let network_dkg_public_output = match local_network_dkg_public_output {
            Some(local_network_dkg_public_output) => local_network_dkg_public_output,
            None => {
                self.read_table_vec_as_raw_bytes(&key.network_dkg_public_output.contents)
                    .await?
            }
        };

        let mut current_reconfiguration_public_output = vec![];

        // Reading the reconfiguration public output during the DKG epoch
        // would error (there's only the NetworkDKG output then), so skip it
        // and serve the DKG output instead.
        if key.dkg_at_epoch == epoch {
            tracing::info!(
                key_id = ?key.id,
                ?epoch,
                "Network encryption key created at current epoch, getting key data from DKG output",
            );
        } else {
            let current_reconfiguration_public_output_table = self
                .get_current_reconfiguration_public_output(
                    epoch,
                    key.reconfiguration_public_outputs.id,
                )
                .await?;
            current_reconfiguration_public_output = self
                .read_table_vec_as_raw_bytes(&current_reconfiguration_public_output_table)
                .await?;
        };

        Ok(DWalletNetworkEncryptionKeyData {
            id: key.id,
            current_epoch: epoch,
            dkg_at_epoch: key.dkg_at_epoch,
            current_reconfiguration_public_output,
            network_dkg_public_output,
            state: key.state.clone(),
        })
    }

    async fn get_current_reconfiguration_public_output(
        &self,
        epoch_id: EpochId,
        table_id: ObjectID,
    ) -> Result<Table, Self::Error> {
        let mut found = None;
        // Skips allowed: the children for past epochs were written long ago,
        // and a relay whose fullnode has pruned their history leaves them out
        // of every page. Only this epoch's child is needed, and a missing one
        // fails below.
        self.for_each_dynamic_child(
            table_id,
            DynamicFieldsRead::SkipsAllowed,
            |_object_id, contents| {
                if found.is_some() {
                    return Ok(());
                }
                let reconfig_public_output = bcs::from_bytes::<Field<u64, Table>>(&contents)
                    .map_err(GrpcSuiClientError::decode)?;
                if reconfig_public_output.name == epoch_id {
                    found = Some(reconfig_public_output.value);
                }
                Ok(())
            },
        )
        .await?;
        found.ok_or_else(|| {
            GrpcSuiClientError::Other(format!(
                "failed to load current reconfiguration public output for epoch {epoch_id:?} from table {table_id:?}"
            ))
        })
    }

    async fn read_table_vec_as_raw_bytes(&self, table: &Table) -> Result<Vec<u8>, Self::Error> {
        let mut chunks = Vec::new();
        self.for_each_dynamic_child(
            table.id,
            DynamicFieldsRead::Whole,
            |_object_id, contents| {
                let bytes_chunk = bcs::from_bytes::<Field<u64, Vec<u8>>>(&contents)
                    .map_err(GrpcSuiClientError::decode)?;
                chunks.push((bytes_chunk.name, bytes_chunk.value));
                Ok(())
            },
        )
        .await?;
        join_table_vec_chunks(table, chunks)
    }

    async fn get_system_inner(
        &self,
        ika_system_object_id: ObjectID,
        version: u64,
    ) -> Result<Vec<u8>, Self::Error> {
        self.versioned_inner_bcs(ika_system_object_id, version)
            .await
    }

    async fn get_dwallet_coordinator_inner(
        &self,
        dwallet_coordinator_id: ObjectID,
        version: u64,
    ) -> Result<Vec<u8>, Self::Error> {
        self.versioned_inner_bcs(dwallet_coordinator_id, version)
            .await
    }

    async fn get_validators(
        &self,
        validator_ids: Vec<ObjectID>,
    ) -> Result<Vec<Vec<u8>>, Self::Error> {
        let objects = self.transport.batch_get_objects(&validator_ids).await?;
        objects
            .iter()
            .zip(validator_ids.iter())
            .map(|(object, id)| move_object_contents(object, *id))
            .collect()
    }

    async fn get_validator_inners(
        &self,
        validators: Vec<Validator>,
    ) -> Result<Vec<Vec<u8>>, Self::Error> {
        // The inner child ids are derivable locally from (parent, version),
        // so the whole validator set is one batch round-trip instead of one
        // per validator.
        let child_ids = validators
            .iter()
            .map(|validator| {
                Self::versioned_child_id(validator.inner.id.id.bytes, validator.inner.version)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let objects = self.transport.batch_get_objects(&child_ids).await?;
        objects
            .iter()
            .zip(child_ids.iter())
            .map(|(object, id)| move_object_contents(object, *id))
            .collect()
    }

    async fn get_mutable_shared_arg(
        &self,
        ika_system_object_id: ObjectID,
    ) -> Result<ObjectArg, Self::Error> {
        self.shared_object_arg(ika_system_object_id, SharedObjectMutability::Mutable)
            .await
    }

    async fn get_shared_arg(&self, obj_id: ObjectID) -> Result<ObjectArg, Self::Error> {
        self.shared_object_arg(obj_id, SharedObjectMutability::Immutable)
            .await
    }

    async fn get_available_move_packages(
        &self,
        _ika_package_id: ObjectID,
        _ika_system_package_id: ObjectID,
    ) -> Result<Vec<(ObjectID, MovePackageDigest)>, Self::Error> {
        // No available package discovery is implemented today.
        Ok(vec![])
    }

    async fn execute_transaction_block_with_effects(
        &self,
        tx: Transaction,
    ) -> Result<SubmittedTransaction, IkaError> {
        let tx_digest = *tx.digest();
        let submitted = self
            .writer()
            .map_err(|e| IkaError::SuiClientTxFailureGeneric(tx_digest, e.to_string()))?
            .execute_transaction(&tx)
            .await
            .map_err(|e| IkaError::SuiClientTxFailureGeneric(tx_digest, e.to_string()))?;

        Ok(submitted)
    }

    async fn get_gas_objects(&self, address: SuiAddress) -> Vec<ObjectRef> {
        let Ok(writer) = self.writer() else {
            tracing::warn!(
                "get_gas_objects on a read-only node with no writer uplink; returning no gas coins"
            );
            return Vec::new();
        };
        loop {
            match writer.list_owned_gas_coins(address).await {
                Ok(gas_objs) => return gas_objs,
                Err(err) => {
                    tracing::warn!("can't get gas objects for address {address}: {err}");
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table_of_size(size: u64) -> Table {
        Table {
            id: ObjectID::from_single_byte(0x7a),
            size,
        }
    }

    fn network_message(error: GrpcSuiClientError) -> String {
        match error {
            GrpcSuiClientError::Transport(TransportError::Network(message)) => message,
            other => panic!("expected a Network error, got {other:?}"),
        }
    }

    /// A complete set of chunks joins in key order, whatever order the walk
    /// read them in, and an empty table joins to empty bytes.
    ///
    /// Faults:
    /// - join the chunks in the order they were read instead of by key; the
    ///   first assertion fails with left `[5, 6, 1, 2, 3, 4]`.
    /// - refuse a table with no chunks; the empty-table `unwrap` panics with
    ///   "called `Result::unwrap()` on an `Err` value".
    #[test]
    fn a_complete_chunk_set_joins_in_key_order() {
        let joined = join_table_vec_chunks(
            &table_of_size(3),
            vec![(2, vec![5, 6]), (0, vec![1, 2]), (1, vec![3, 4])],
        )
        .unwrap();
        assert_eq!(joined, vec![1, 2, 3, 4, 5, 6]);

        let empty = join_table_vec_chunks(&table_of_size(0), Vec::new()).unwrap();
        assert!(empty.is_empty(), "an empty table joins to empty bytes");
    }

    /// A chunk set with a gap is refused with a `Network` error that names
    /// the table and the missing chunk, never joined around the hole.
    ///
    /// Fault: drop the missing-chunk check in `join_table_vec_chunks`; the
    /// `unwrap_err` panics with "called `Result::unwrap_err()` on an `Ok`
    /// value: [1, 3]".
    #[test]
    fn a_chunk_set_with_a_gap_is_refused() {
        let error =
            join_table_vec_chunks(&table_of_size(3), vec![(0, vec![1]), (2, vec![3])]).unwrap_err();
        let message = network_message(error);
        assert!(
            message.contains("chunk 1 is missing"),
            "the error names the missing chunk, got: {message}"
        );
        assert!(
            message.contains(&ObjectID::from_single_byte(0x7a).to_string()),
            "the error names the table, got: {message}"
        );
    }

    /// A chunk set with no gap among the chunks read, but fewer chunks than
    /// the table's size, is refused: the last chunk is missing.
    ///
    /// Fault: check only for gaps below the highest key read, instead of
    /// against `table.size`; the `unwrap_err` panics with "called
    /// `Result::unwrap_err()` on an `Ok` value: [1, 2]".
    #[test]
    fn a_chunk_set_shorter_than_the_table_size_is_refused() {
        let error =
            join_table_vec_chunks(&table_of_size(3), vec![(0, vec![1]), (1, vec![2])]).unwrap_err();
        let message = network_message(error);
        assert!(
            message.contains("chunk 2 is missing, 2 of 3 chunks were read"),
            "the error names the missing last chunk, got: {message}"
        );
    }

    /// A key read twice, or a key at or past the table's size, is refused
    /// rather than joined.
    ///
    /// Faults:
    /// - let a repeated key replace the earlier chunk; the first
    ///   `unwrap_err` panics on an `Ok` value.
    /// - drop the size bound on keys; the second `unwrap_err` panics on an
    ///   `Ok` value.
    #[test]
    fn a_repeated_chunk_or_a_chunk_past_the_size_is_refused() {
        let repeated = join_table_vec_chunks(
            &table_of_size(2),
            vec![(0, vec![1]), (1, vec![2]), (1, vec![2])],
        )
        .unwrap_err();
        assert!(network_message(repeated).contains("chunk 1 was read twice"));

        let past_the_size = join_table_vec_chunks(
            &table_of_size(2),
            vec![(0, vec![1]), (1, vec![2]), (2, vec![3])],
        )
        .unwrap_err();
        assert!(network_message(past_the_size).contains("chunk 2 is past the size"));
    }
}
