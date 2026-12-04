// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: BSD-3-Clause-Clear

use anemo::Network;
use anemo::PeerId;
use anemo_tower::callback::CallbackLayer;
use anemo_tower::trace::DefaultMakeSpan;
use anemo_tower::trace::DefaultOnFailure;
use anemo_tower::trace::TraceLayer;
use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use prometheus::{IntCounterVec, Registry};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(msim)]
use std::sync::atomic::Ordering;
use std::time::Duration;

// Re-export NodeMode from ika-config
pub use ika_config::NodeMode;

use ika_core::consensus_adapter::ConsensusClient;
use ika_core::consensus_manager::UpdatableConsensusClient;

use ika_types::digests::ChainIdentifier;
use ika_types::sui::{DWalletCoordinatorInner, SystemInner};
use sui_types::base_types::{ConciseableName, ObjectID};
use tap::tap::TapFallible;
use tokio::runtime::Handle;
use tokio::sync::{Mutex, broadcast, watch};
use tokio::task::JoinSet;
use tower::ServiceBuilder;
use tracing::{debug, warn};
use tracing::{error, info};

use dwallet_mpc_types::dwallet_mpc::NetworkKeyId;
pub use handle::IkaNodeHandle;
use ika_archival::reader::ArchiveReaderBalancer;
use ika_archival::writer::ArchiveWriter;
use ika_config::node::RunWithRange;
use ika_config::node_config_metrics::NodeConfigMetrics;
use ika_config::object_storage_config::{ObjectStoreConfig, ObjectStoreType};
use ika_config::{ConsensusConfig, NodeConfig};
use ika_core::authority::AuthorityState;
use ika_core::authority::authority_per_epoch_store::{
    AuthorityPerEpochStore, AuthorityPerEpochStoreTrait, EPOCH_DB_PREFIX, EpochStoreParams,
};
use ika_core::authority::epoch_start_configuration::EpochStartConfiguration;
use ika_core::blob_cache::BlobCache;
use ika_core::consensus_adapter::{
    CheckConnection, ConnectionMonitorStatus, ConsensusAdapter, ConsensusAdapterMetrics,
};
use ika_core::consensus_manager::ConsensusManager;
use ika_core::consensus_manager::ReplayWaiter;
use ika_core::consensus_throughput_calculator::{
    ConsensusThroughputCalculator, ConsensusThroughputProfiler, ThroughputProfileRanges,
};
use ika_core::consensus_validator::{IkaTxValidator, IkaTxValidatorMetrics};
use ika_core::dwallet_checkpoints::{
    DWalletCheckpointMetrics, DWalletCheckpointService, DWalletCheckpointStore,
    SendDWalletCheckpointToStateSync, SubmitDWalletCheckpointToConsensus,
};
use ika_core::dwallet_mpc::epoch_start_data::{
    certified_network_key_data, missing_validator_mpc_data,
};
use ika_core::dwallet_mpc::network_owned_address_signing_key::{
    self, NetworkOwnedAddressSigningKeySelection,
};
use ika_core::epoch::committee_store::CommitteeStore;
use ika_core::epoch::consensus_store_pruner::ConsensusStorePruner;
use ika_core::epoch::epoch_metrics::EpochMetrics;
use ika_core::epoch_tasks::joiner_bootstrap_verifier::{
    BootstrapOutcome, BootstrapRetryConfig, CertVerifier, JoinerBootstrapVerifier,
    P2pHandoffCertSource,
};
use ika_core::epoch_tasks::peer_blob_fetcher::fetch_missing_prior_cert_mpc_data_blobs;
use ika_core::network_key_id_mapping;
use ika_core::storage::RocksDbStore;
use ika_core::sui_connector::pubkey_provider_updater::fetch_previous_committee;
use ika_core::validator_metadata::{next_committee_pubkey_set, verify_joiner_bootstrap_cert};
use ika_network::discovery::TrustedPeerChangeEvent;
use ika_network::{discovery, state_sync};
use ika_protocol_config::{ProtocolConfig, ProtocolVersion};
use ika_types::messages_dwallet_mpc::DWalletNetworkEncryptionKeyData;
use mysten_metrics::{RegistryService, spawn_monitored_task};
use sui_macros::{fail_point_async, replay_log};
use sui_storage::{FileCompression, StorageFormat};
use sui_types::base_types::EpochId;

use ika_types::committee::{Committee, CommitteeMembership};
use ika_types::crypto::AuthorityName;
use ika_types::error::IkaResult;
use ika_types::messages_consensus::{AuthorityCapabilitiesV1, ConsensusTransaction};
use ika_types::sui::SystemInnerTrait;
use ika_types::sui::epoch_start_system::EpochStartSystem;
use ika_types::sui::epoch_start_system::EpochStartSystemTrait;
use sui_types::crypto::KeypairTraits;

use ika_core::consensus_adapter::SubmitToConsensus;
use ika_types::supported_protocol_versions::SupportedProtocolVersions;
use typed_store::DBMetrics;
use typed_store::rocks::default_db_options;

use crate::metrics::{IkaNodeMetrics, ValidatorTelemetryMetrics};

pub mod admin;
mod bind_retry;
mod commit_liveness_watchdog;
mod handle;
pub mod metrics;
mod node_runner;
mod reconfig_watchdog;
mod validator_metrics;

pub use node_runner::{NodeArgs, run_node, run_node_with_name};

pub struct ValidatorComponents {
    consensus_manager: Arc<ConsensusManager>,
    consensus_store_pruner: ConsensusStorePruner,
    consensus_adapter: Arc<ConsensusAdapter>,
    // Keeping the handle to the checkpoint service tasks to shut them down during reconfiguration.
    checkpoint_service_tasks: JoinSet<()>,
    system_checkpoint_service_tasks: JoinSet<()>,
    checkpoint_metrics: Arc<DWalletCheckpointMetrics>,
    system_checkpoint_metrics: Arc<SystemCheckpointMetrics>,
    ika_tx_validator_metrics: Arc<IkaTxValidatorMetrics>,

    dwallet_mpc_service_exit: watch::Sender<()>,
    dwallet_mpc_metrics: Arc<DWalletMPCMetrics>,
}

/// Prometheus handles for the epoch-scoped validator components.
///
/// Built ONCE per process and reused, because these register into the
/// process-wide registry while `construct_validator_components` runs again
/// every time a node (re-)enters the committee — a fullnode promoted to
/// validator, or a validator that dropped out of the active set and rejoined.
/// Rebuilding them re-registers metric names the registry already holds,
/// which is an error the constructors `unwrap`; the release profile aborts on
/// panic, so it takes the node down at exactly the moment it is trying to
/// rejoin. The metric names are process-scoped, not epoch-scoped, so there is
/// nothing to rebuild per epoch in the first place.
#[derive(Clone)]
pub struct ValidatorComponentMetrics {
    dwallet_checkpoint: Arc<DWalletCheckpointMetrics>,
    system_checkpoint: Arc<SystemCheckpointMetrics>,
    ika_tx_validator: Arc<IkaTxValidatorMetrics>,
}

impl ValidatorComponentMetrics {
    fn new(registry: &Registry) -> Self {
        Self {
            dwallet_checkpoint: DWalletCheckpointMetrics::new(registry),
            system_checkpoint: SystemCheckpointMetrics::new(registry),
            ika_tx_validator: IkaTxValidatorMetrics::new(registry),
        }
    }
}

/// The metric families driven exclusively by validator-mode subsystems: the
/// MPC service, the checkpoint builders and consensus tx validation, and the
/// handoff-barrier / commit-liveness telemetry.
///
/// Built — and therefore REGISTERED — only in validator mode, so a fullnode
/// or notifier does not export them at all. That is the point: a family
/// exported at its default value is indistinguishable from a real reading
/// (`ika_dwallet_mpc_*` at zero reads as an idle validator, not as a process
/// with no MPC service), so absence is the honest signal for a subsystem this
/// process does not run. See ika #2051 and
/// `dev-docs/conventions/metrics.md`.
///
/// Registration is per PROCESS, not per epoch: the handles are built once at
/// startup and cloned into each (re-)construction of the validator
/// components, for the reason spelled out on `ValidatorComponentMetrics`.
#[derive(Clone)]
pub struct ValidatorModeMetrics {
    dwallet_mpc: Arc<DWalletMPCMetrics>,
    components: ValidatorComponentMetrics,
    telemetry: Arc<ValidatorTelemetryMetrics>,
}

impl ValidatorModeMetrics {
    /// `Some` in validator mode, `None` in every other mode — a node that
    /// never starts these subsystems never registers their families.
    ///
    /// This keys off the process's `NodeMode` rather than current committee
    /// membership on purpose: a validator-mode process that is not (yet) in
    /// the committee still registers them, because it starts those
    /// subsystems the moment it joins, and re-registering into the
    /// process-wide registry then would panic.
    pub fn for_mode(mode: NodeMode, registry: &Registry) -> Option<Self> {
        mode.is_validator().then(|| Self {
            dwallet_mpc: DWalletMPCMetrics::new(registry),
            components: ValidatorComponentMetrics::new(registry),
            telemetry: Arc::new(ValidatorTelemetryMetrics::new(registry)),
        })
    }
}

pub struct P2pComponents {
    p2p_network: Network,
    known_peers: HashMap<PeerId, String>,
    discovery_handle: discovery::Handle,
    state_sync_handle: state_sync::Handle,
    mpc_announcement_relay: Arc<ika_network::mpc_artifacts::AnnouncementRelayHandle>,
    /// In-memory cache backing the local Anemo `GetMpcDataBlob`
    /// server. Producer caches own blob into it on epoch start;
    /// `PeerBlobFetcher` mirrors fetched peer blobs into it so we
    /// can serve them to other peers too.
    mpc_data_blob_store: Arc<ika_network::mpc_artifacts::InMemoryBlobStore>,
}

#[cfg(msim)]
mod simulator {
    use std::sync::atomic::AtomicBool;

    pub(super) struct SimState {
        pub sim_node: sui_simulator::runtime::NodeHandle,
        pub sim_safe_mode_expected: AtomicBool,
        _leak_detector: sui_simulator::NodeLeakDetector,
    }

    impl Default for SimState {
        fn default() -> Self {
            Self {
                sim_node: sui_simulator::runtime::NodeHandle::current(),
                sim_safe_mode_expected: AtomicBool::new(false),
                _leak_detector: sui_simulator::NodeLeakDetector::new(),
            }
        }
    }
}

use ika_core::SuiDataReceivers;
use ika_core::authority::authority_perpetual_tables::AuthorityPerpetualTables;
use ika_core::consensus_handler::ConsensusHandlerInitializer;
use ika_core::dwallet_checkpoints::dwallet_checkpoint_output::{
    CertifiedDWalletCheckpointMessageOutput,
    DWalletCheckpointOutput as DWalletCheckpointOutputTrait,
};
use ika_core::dwallet_mpc::dwallet_mpc_metrics::DWalletMPCMetrics;
use ika_core::dwallet_mpc::dwallet_mpc_service::{
    DWalletMPCService, NETWORK_OWNED_ADDRESS_SIGN_CHANNEL_CAPACITY,
};
use ika_core::dwallet_mpc::{NetworkOwnedAddressSignOutput, NetworkOwnedAddressSignRequest};
use ika_core::epoch::submit_to_consensus::EpochStoreSubmitToConsensus;
use ika_core::noa_checkpoints::{LogOnlyChainSubmitter, NOAChainSubmitter, NOACheckpointHandler};
use ika_core::sui_connector::SuiConnectorService;
use ika_core::sui_connector::metrics::SuiConnectorMetrics;
use ika_core::sui_connector::setup as sui_connector_setup;
use ika_core::sui_connector::sui_executor::StopReason;
use ika_core::sui_connector::verified_transport::VerifiedSuiTransport;
use ika_core::system_checkpoints::system_checkpoint_output::{
    CertifiedSystemCheckpointOutput, SystemCheckpointOutput as SystemCheckpointOutputTrait,
};
use ika_core::system_checkpoints::{
    SendSystemCheckpointToStateSync, SubmitSystemCheckpointToConsensus, SystemCheckpointMetrics,
    SystemCheckpointService, SystemCheckpointStore,
};
use ika_network::mpc_artifacts::{InMemoryBlobStore, fetch_blob, mpc_data_blob_hash};
use ika_sui_client::metrics::SuiClientMetrics;
use ika_sui_client::{SuiClient, SuiConnectorClient};
use ika_types::handoff::{CertifiedHandoffAttestation, HandoffItemKey};
use ika_types::messages_dwallet_mpc::{IkaNetworkConfig, IkaObjectsConfig, IkaPackageConfig};
#[cfg(msim)]
use simulator::*;

pub struct IkaNode {
    config: NodeConfig,
    mode: NodeMode,
    validator_components: Mutex<Option<ValidatorComponents>>,

    /// Process-lifetime watchdog that exits the node when consensus commits
    /// stop arriving outside a reconfiguration (ika #1864). `None` on a
    /// fullnode/notifier — no consensus to be isolated from — and when the
    /// watchdog is disabled by the environment.
    commit_liveness: Option<Arc<commit_liveness_watchdog::CommitLivenessWatchdog>>,

    state: Arc<AuthorityState>,
    registry_service: RegistryService,
    metrics: Arc<IkaNodeMetrics>,

    /// Handoff-barrier and commit-liveness telemetry. `None` outside
    /// validator mode, where neither subsystem runs and the families are
    /// deliberately not registered — see `ValidatorModeMetrics`.
    validator_telemetry: Option<Arc<ValidatorTelemetryMetrics>>,

    _discovery: discovery::Handle,
    _connection_monitor_handle: mysten_network::anemo_connection_monitor::ConnectionMonitorHandle,
    state_sync_handle: state_sync::Handle,
    dwallet_checkpoint_store: Arc<DWalletCheckpointStore>,
    connection_monitor_status: Arc<ConnectionMonitorStatus>,

    /// Broadcast channel to send the starting system state for the next epoch.
    end_of_epoch_channel: broadcast::Sender<SystemInner>,

    /// Broadcast channel to notify state-sync for new validator peers.
    trusted_peer_change_tx: watch::Sender<TrustedPeerChangeEvent>,

    /// Committees state sync verifies peer-supplied checkpoint certificates
    /// against. Refreshed on every reconfiguration, carrying the outgoing
    /// committee forward so a certificate signed just before the boundary
    /// still verifies.
    state_sync_committee_tx: watch::Sender<Option<ika_network::state_sync::SyncCommittees>>,

    #[cfg(msim)]
    sim_state: SimState,

    sui_connector_service: Arc<SuiConnectorService>,

    /// Late-bindable holder for the joiner-relay impl mounted on
    /// the Anemo `SubmitMpcDataAnnouncement` server. Replaced per
    /// epoch so the relay always points at the current epoch
    /// store + consensus adapter.
    mpc_announcement_relay: Arc<ika_network::mpc_artifacts::AnnouncementRelayHandle>,

    /// In-memory cache shared with the Anemo `GetMpcDataBlob`
    /// server. Producer and `PeerBlobFetcher` push blobs into it so
    /// the server can respond to peer fetches without a restart.
    mpc_data_blob_store: Arc<ika_network::mpc_artifacts::InMemoryBlobStore>,

    /// Anemo network handle, retained so per-epoch
    /// `PeerBlobFetcher` instances can issue `fetch_blob` against
    /// committee peers without re-deriving the network.
    p2p_network: Network,

    _state_archive_handle: Option<broadcast::Sender<()>>,

    shutdown_channel_tx: broadcast::Sender<Option<RunWithRange>>,
    system_checkpoint_store: Arc<SystemCheckpointStore>,
    /// Per-kind flags for NOA checkpoint finalization epoch gate.
    noa_dwallet_finalized: Arc<std::sync::atomic::AtomicBool>,
    noa_system_finalized: Arc<std::sync::atomic::AtomicBool>,

    /// Network keys the MPC manager flagged as stranded by a mid-epoch
    /// restart, shared with the sui-connector network-keys sync task (the
    /// reader) and every per-epoch MPC manager (the writer). Created once at
    /// node start and threaded to both services so the syncer and manager
    /// agree, across reconfigurations, on which keys need the chain-sourced
    /// current-epoch reconfiguration output instead of the off-chain overlay.
    stranded_network_keys: Arc<ArcSwap<HashSet<ObjectID>>>,

    /// Prunes per-epoch authority store directories
    /// (`<db-path>/live/store/epoch_<N>/`); the `perpetual/` sibling never
    /// matches its prefix filter and is never touched. Constructed once at
    /// node start (seeded with the boot epoch so the periodic tick works
    /// across restarts) and notified at every epoch transition after the
    /// outgoing epoch store's DB handles are released.
    authority_store_pruner: ConsensusStorePruner,
}

impl fmt::Debug for IkaNode {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("IkaNode")
            .field(
                "name",
                &self
                    .state
                    .load_epoch_store_one_call_per_task()
                    .name
                    .concise(),
            )
            .finish()
    }
}

const EVENTS_CHANNEL_BUFFER_SIZE: usize = 10_000;

impl IkaNode {
    pub async fn start(
        config: NodeConfig,
        registry_service: RegistryService,
        _custom_rpc_runtime: Option<Handle>,
    ) -> Result<Arc<IkaNode>> {
        Self::start_async(config, registry_service, "unknown").await
    }

    /// Start the node with automatic mode detection from config.
    pub async fn start_async(
        config: NodeConfig,
        registry_service: RegistryService,
        software_version: &'static str,
    ) -> Result<Arc<IkaNode>> {
        let mode = NodeMode::detect_from_config(&config);
        Self::start_with_mode(config, registry_service, software_version, mode).await
    }

    /// Start the node in a specific mode with validation.
    /// This method validates that the configuration matches the expected mode.
    pub async fn start_with_mode(
        mut config: NodeConfig,
        registry_service: RegistryService,
        _software_version: &'static str,
        mode: NodeMode,
    ) -> Result<Arc<IkaNode>> {
        // Keep role-specific key loading at the process boundary. In
        // particular, discard a legacy notifier root-seed path before any
        // initialization can resolve it.
        mode.validate_and_prepare_config(&mut config)?;

        info!("Starting Ika node in {} mode", mode);
        NodeConfigMetrics::new(&registry_service.default_registry()).record_metrics(&config);
        let mut config = config.clone();
        if config.supported_protocol_versions.is_none() {
            info!(
                "populating config.supported_protocol_versions with default {:?}",
                SupportedProtocolVersions::SYSTEM_DEFAULT
            );
            config.supported_protocol_versions = Some(SupportedProtocolVersions::SYSTEM_DEFAULT);
        }

        let prometheus_registry = registry_service.default_registry();

        info!(node =? config.protocol_public_key(),
            "Initializing ika-node listening on {}", config.network_address
        );

        // Initialize metrics to track db usage before creating any stores
        DBMetrics::init(registry_service.clone());

        // Initialize Mysten metrics.
        mysten_metrics::init_metrics(&prometheus_registry);
        // Unsupported (because of the use of static variable) and unnecessary in simtests.
        #[cfg(not(msim))]
        mysten_metrics::thread_stall_monitor::start_thread_stall_monitor();

        let sui_client_metrics = SuiClientMetrics::new(&registry_service.default_registry());
        // ONE rate-limit gate for this node's Sui endpoint, shared by every
        // client that talks to it: the connector stack's read client (and so
        // the ratchet, the verified reader / bag event pump, and the
        // checkpoint pusher) and the notifier's read/write `SuiClient`. Those
        // are separate gRPC connections to the same URL, so without a shared
        // gate the two halves of the node would retry through each other's
        // cooldown — see `ika_sui_client::rate_limit`.
        let sui_rate_limit_gate = std::sync::Arc::new(
            ika_sui_client::rate_limit::RateLimitGate::with_metrics(sui_client_metrics.clone()),
        );

        // Genesis-root the chain before resolving the on-chain identity: when a
        // Sui genesis blob is configured, load + verify it and DERIVE the chain
        // from its checkpoint digest, then require the declared
        // `sui_chain_identifier` to match. This roots the compiled-in ika
        // identity (resolved next) in the cryptographically-verified genesis,
        // not the operator's declared chain, and fails fast on a mismatch — e.g.
        // a config that declares `Custom` but supplies a real mainnet/testnet
        // genesis blob (which the load-and-verify alone would accept).
        if let Some(genesis_path) = config.sui_connector_config.sui_genesis.clone() {
            let boot = ika_sui_client::genesis::load_and_verify_sui_genesis(
                &genesis_path,
                config.sui_connector_config.sui_chain_identifier,
            )
            .map_err(|e| anyhow!("verify Sui genesis blob {}: {e}", genesis_path.display()))?;
            let derived = boot.chain();
            if derived != config.sui_connector_config.sui_chain_identifier {
                anyhow::bail!(
                    "configured sui_chain_identifier is {} but the genesis blob is for {}",
                    config.sui_connector_config.sui_chain_identifier,
                    derived
                );
            }
        }

        // Resolve the on-chain ika ids (packages + objects): compiled-in on
        // public chains (config overrides rejected), from
        // `ika_unsafe_identity_override` on localnet/private nets. Idempotent
        // — binaries entering via `validate_and_prepare_config` already
        // resolved; this covers in-process (swarm) nodes that construct
        // `IkaNode` directly.
        config
            .sui_connector_config
            .resolve_ika_on_chain_identity()?;

        let ika_network_config = IkaNetworkConfig {
            packages: IkaPackageConfig {
                ika_package_id: config.sui_connector_config.ika_package_id,
                ika_common_package_id: config.sui_connector_config.ika_common_package_id,
                ika_dwallet_2pc_mpc_package_id: config
                    .sui_connector_config
                    .ika_dwallet_2pc_mpc_package_id,
                ika_dwallet_2pc_mpc_package_id_v2: config
                    .sui_connector_config
                    .ika_dwallet_2pc_mpc_package_id_v2,
                ika_system_package_id: config.sui_connector_config.ika_system_package_id,
            },
            objects: IkaObjectsConfig {
                ika_system_object_id: config.sui_connector_config.ika_system_object_id,
                ika_dwallet_coordinator_object_id: config
                    .sui_connector_config
                    .ika_dwallet_coordinator_object_id,
            },
        };

        // Perpetual tables are opened here (rather than after the sui_client)
        // because the OCS-mode decision below needs to know whether we've
        // already verified past a committee head.
        let perpetual_tables_options =
            default_db_options().optimize_db_for_write_throughput(4, false);
        let perpetual_tables = Arc::new(AuthorityPerpetualTables::open(
            &config.db_path().join("store"),
            Some(perpetual_tables_options.options),
        ));
        // Reload every `ObjectID <-> NetworkKeyId` translation this process
        // persisted, before anything reads the mapping: the prepare-then-start
        // barrier below translates the handoff certificate's keys to resolve
        // the epoch's network-owned-address signing key, and a translation
        // that lived only in the previous process would leave a restarted
        // validator without a signing key for the epoch.
        let loaded_network_key_id_mappings = perpetual_tables
            .iter_network_key_id_mappings()
            .filter_map(|entry| {
                entry
                    .map_err(|e| {
                        warn!(error = ?e, "skipping an unreadable persisted NetworkKeyId mapping")
                    })
                    .ok()
            })
            .inspect(|(object_id, network_key_id)| {
                ika_core::network_key_id_mapping::register(*object_id, *network_key_id)
            })
            .count();
        info!(
            loaded_network_key_id_mappings,
            "loaded the persisted network key id mappings"
        );

        // Choose the gRPC/OCS topology before constructing the Sui client.
        use ika_config::node::{SuiDataSource, SuiTransportPlan, select_sui_transport};
        let perpetual_has_committees = perpetual_tables
            .highest_sui_committee_epoch()
            .map_err(|e| anyhow!("read sui_committee_head: {e}"))?
            .is_some();
        // A node runs the OCS (gRPC) path once it has a Sui committee trust
        // root: an already-verified perpetual committee chain, or a configured
        // genesis blob (the genesis-rooted root, verified against the
        // compiled-in chain identifier).
        let has_anchor =
            perpetual_has_committees || config.sui_connector_config.sui_genesis.is_some();

        // --- Read-independent boot infrastructure, hoisted above the Sui
        // bootstrap reads below. A peer-only validator (sui-state-mirrored with
        // no fallback_grpc_url) has no direct uplink, so it must stand up its
        // p2p network + OCS relay reader — and from them a verified
        // `sui_client` — *before* it can read any Sui state (which it can only
        // do over that relay). None of these bindings depend on the bootstrap
        // reads; they key off config, perpetual storage, and the metrics
        // registry, so hoisting them is behavior-preserving for every node. ---
        let committee_store = Arc::new(CommitteeStore::new(config.db_path().join("epochs"), None));
        let chain_identifier =
            ChainIdentifier::from(config.sui_connector_config.ika_system_object_id);
        let dwallet_checkpoint_store =
            DWalletCheckpointStore::new(&config.db_path().join("dwallet_checkpoints"));
        let system_checkpoint_store =
            SystemCheckpointStore::new(&config.db_path().join("system_checkpoints"));
        let state_sync_store = RocksDbStore::new(
            committee_store.clone(),
            dwallet_checkpoint_store.clone(),
            system_checkpoint_store.clone(),
        );
        let archive_readers =
            ArchiveReaderBalancer::new(config.archive_reader_config(), &prometheus_registry)?;
        let (trusted_peer_change_tx, trusted_peer_change_rx) = watch::channel(Default::default());
        // Committees pull-mode state sync verifies peer-supplied checkpoint
        // certificates against. Seeded `None`: a peer-only node builds the p2p
        // stack in order to READ the committee over the OCS relay, so there is
        // a bootstrap window with nothing to verify against. Sync defers during
        // that window; bootstrap itself runs over the relay, not state sync.
        let (state_sync_committee_tx, state_sync_committee_rx) =
            watch::channel::<Option<ika_network::state_sync::SyncCommittees>>(None);
        // On-chain processed checkpoint cursors: written by the Sui connector
        // service (built later), read by p2p state sync as its pull-mode sync
        // floor (`None` until the first successful chain read) — a notifier on
        // a fresh DB must sync from the chain cursor, not from sequence 1,
        // which no long-lived network's peers can serve.
        let (dwallet_checkpoint_cursor_tx, dwallet_checkpoint_cursor_rx) =
            watch::channel::<Option<u64>>(None);
        let (system_checkpoint_cursor_tx, system_checkpoint_cursor_rx) =
            watch::channel::<Option<u64>>(None);
        let on_chain_checkpoint_cursors = ika_network::state_sync::OnChainCheckpointCursors {
            dwallet: dwallet_checkpoint_cursor_rx,
            system: system_checkpoint_cursor_rx,
        };

        // Shared metrics for the OCS subsystem. Created here so all consumers
        // (verifier, pusher, push handler) report into the same registry.
        let ocs_metrics =
            ika_core::sui_connector::ocs_metrics::OcsMetrics::new(&prometheus_registry);
        let proof_provider_metrics =
            ika_network::proof_provider::ProofProviderMetrics::new(&prometheus_registry);

        // OCS verified reads are a node-level choice (a configured trust
        // anchor), not a protocol feature.
        let ocs_enabled = has_anchor;
        let proof_cache_cfg = ika_network::proof_provider::ProofCacheConfig::default();
        let is_sui_state_direct = ocs_enabled
            && matches!(
                config.sui_connector_config.sui_data_source,
                SuiDataSource::SuiStateDirect { .. }
            );
        let is_sui_state_mirrored = ocs_enabled
            && matches!(
                config.sui_connector_config.sui_data_source,
                SuiDataSource::SuiStateMirrored { .. }
            );
        if is_sui_state_direct {
            // The pusher's last-advance clock starts at boot, so a node whose
            // pusher is never built (its first watermark probe keeps failing,
            // or the boot stops before it) reads as not advancing instead of
            // reading 0 like a node that runs no pusher.
            ocs_metrics.start_pusher_upstream_clock();
        }
        if is_sui_state_mirrored {
            // Likewise the changeset receiver's, for a node whose receiver is
            // never built (the connector stack's first Sui reads do not
            // answer, or the boot stops before it).
            ocs_metrics.start_changeset_upstream_clock();
        }
        // The plan selects direct gRPC or the peer-only verified relay.
        let plan = select_sui_transport(
            &config.sui_connector_config.sui_data_source,
            has_anchor,
            mode,
        )
        .map_err(|e| anyhow!(e))?;
        let peer_only = matches!(plan, SuiTransportPlan::PeerOnlyRelay);
        // A peer-only validator stands up its p2p network + OCS stack inside the
        // transport gate below (it needs them to read any Sui state), then
        // reuses them — the normal post-read network/stack builds are skipped.
        let mut peer_only_p2p: Option<P2pComponents> = None;
        let mut peer_only_stack: Option<sui_connector_setup::SuiConnectorStack> = None;
        let sui_client = if peer_only {
            // Peer-only (sui-state-mirrored, no fallback_grpc_url): no direct
            // Sui uplink. Stand up the p2p network + OCS relay stack now, then
            // serve every `sui_client` read — including the committee/epoch
            // bootstrap just below — over the relay through a verified
            // `sui_client`. Network + stack are stashed and reused below.
            //
            // `is_notifier` here gates state_sync's *pull* behavior: when true
            // the node actively pulls checkpoint summaries from peers (what
            // non-committee nodes need — committee members get them via
            // consensus). The normal path derives it from committee
            // membership (`!authority_exists`), but the committee isn't
            // readable yet at this point — reading it is exactly what this
            // network is being built for. `mode.is_notifier()` (false for a
            // validator) assumes the peer-only validator IS in the committee,
            // which holds for every supported peer-only deployment today; a
            // peer-only *joiner* (not yet in the committee) would need
            // pull-mode state sync and is not supported on this path yet.
            // No mirror server: peer-only nodes consume the relay, they
            // don't serve it.
            let p2p = Self::create_p2p_network(
                &config,
                state_sync_store.clone(),
                chain_identifier,
                trusted_peer_change_rx.clone(),
                archive_readers.clone(),
                &prometheus_registry,
                mode.is_notifier(),
                on_chain_checkpoint_cursors.clone(),
                state_sync_committee_rx.clone(),
                perpetual_tables.clone(),
                None,
            )?;
            // Anemo dials seed peers asynchronously; `build_sui_connector_stack`
            // probes the relay at construction, so wait for a usable mirror
            // peer first (as the sui-state-mirrored path does): a configured
            // one when `sui_state_mirror_peers` pins the set, else the first
            // connected peer that answers a SuiStateMirror probe. A peer-only
            // node has no committee to publish to discovery yet (reading it is
            // what this stack is for) — its peers come from configured p2p
            // seeds and the inbound dials of validators running the
            // trusted-peer refresh loop.
            let mirror_peer_ids =
                sui_connector_setup::configured_mirror_peer_ids(&config.sui_connector_config);
            Self::wait_for_mirror_peers(
                &p2p.p2p_network,
                &mirror_peer_ids,
                !config
                    .sui_connector_config
                    .sui_state_mirror_peers
                    .is_empty(),
                std::time::Duration::from_secs(60),
            )
            .await;
            info!(
                peer_count = p2p.p2p_network.peers().len(),
                "Building OCS verifier stack (peer-only, p2p relay; no direct uplink)"
            );
            let mut stack = sui_connector_setup::build_sui_connector_stack(
                &config.sui_connector_config,
                perpetual_tables.clone(),
                Some(p2p.p2p_network.clone()),
                proof_cache_cfg.clone(),
                ocs_metrics.clone(),
                proof_provider_metrics.clone(),
                sui_rate_limit_gate.clone(),
            )
            .await
            .map_err(|e| anyhow!("build OCS connector stack (peer-only): {e}"))?;
            // Keep the reader's currency index caught up to the relay (the
            // index gates verified reads; the loop is the only writer).
            if let Some(receiver) = stack.changeset_receiver.take() {
                tokio::spawn(async move { receiver.run().await });
            }
            // A peer-only node cannot read any Sui state until its committee
            // head is current: the bootstrap reads below verify every object
            // against the committee store, and the periodic ratchet task is
            // only spawned after those reads complete — so a stale head here
            // has nothing to heal it and the reads retry forever. (The
            // mirrored-with-fallback path tolerates a failed initial ratchet
            // because its bootstrap reads go over direct gRPC instead.)
            // Retry *transient* (transport) failures with capped backoff — the
            // relay peer was reachable moments ago in wait_for_mirror_peers,
            // so a flake should clear. But a non-retryable result (a broken or
            // pruned proof chain, a checkpoint that fails BLS verification or
            // isn't end-of-epoch, a wrong-epoch fallback, a missing committee)
            // cannot be healed by retrying — spinning on it is exactly the
            // silent boot hang we are guarding against. Fail boot with an
            // actionable error so the operator can re-anchor instead.
            let mut ratchet_backoff = std::time::Duration::from_secs(1);
            loop {
                match stack.ratchet.ratchet_to_current_epoch().await {
                    Ok(()) => break,
                    Err(e) if !e.is_retryable() => {
                        return Err(anyhow!(
                            "initial ratchet to current epoch (peer-only) hit a permanent error \
                             that retrying cannot heal; the node cannot boot as peer-only until it \
                             is resolved (typically re-anchor): {e}"
                        ));
                    }
                    Err(e) => {
                        warn!(
                            error = ?e,
                            retry_in = ?ratchet_backoff,
                            "initial ratchet to current epoch (peer-only) failed (transient); \
                             retrying"
                        );
                        tokio::time::sleep(ratchet_backoff).await;
                        ratchet_backoff =
                            (ratchet_backoff * 2).min(std::time::Duration::from_secs(10));
                    }
                }
            }
            let relay = stack.ratchet.transport().clone();
            let verified: Arc<dyn ika_sui_client::transport::SuiTransport> =
                Arc::new(VerifiedSuiTransport::new(stack.reader.clone(), relay));
            let client = Arc::new(
                SuiClient::new_grpc_with_transport(
                    verified,
                    sui_client_metrics.clone(),
                    ika_network_config,
                )
                .await?,
            );
            peer_only_p2p = Some(p2p);
            peer_only_stack = Some(stack);
            client
        } else {
            let (grpc_url, grpc_headers) = match &config.sui_connector_config.sui_data_source {
                SuiDataSource::SuiStateDirect { url, headers, .. } => (url.clone(), headers),
                SuiDataSource::SuiStateMirrored {
                    fallback_grpc_url: Some(url),
                    headers,
                } => (url.clone(), headers),
                SuiDataSource::SuiStateMirrored {
                    fallback_grpc_url: None,
                    ..
                } => unreachable!("peer_only is handled in the branch above"),
            };
            Arc::new(
                SuiClient::new_grpc_with_headers(
                    &grpc_url,
                    grpc_headers,
                    sui_client_metrics.clone(),
                    // The same gate the connector stack above was built with.
                    sui_rate_limit_gate.clone(),
                    ika_network_config,
                )
                .await?,
            )
        };

        let (_, latest_system_inner) = sui_client.must_get_system_inner_object().await;
        let previous_epoch_last_system_checkpoint_sequence_number =
            latest_system_inner.previous_epoch_last_checkpoint_sequence_number();
        let epoch_start_system_state = sui_client
            .must_get_epoch_start_system(&latest_system_inner)
            .await;

        let (_, dwallet_coordinator_inner) = sui_client.must_get_dwallet_coordinator_inner().await;
        let DWalletCoordinatorInner::V1(dwallet_coordinator_inner) = dwallet_coordinator_inner;
        let previous_epoch_last_dwallet_checkpoint_sequence_number =
            dwallet_coordinator_inner.previous_epoch_last_checkpoint_sequence_number;

        let committee = epoch_start_system_state.get_ika_committee();
        let committee_arc = Arc::new(committee.clone());
        // Unblocks state-sync verification (no-op for a peer-only node, whose
        // p2p stack was already built above and is watching this channel).
        //
        // Seeded with the recent committees this node already has on disk, not
        // the current one alone. Pull-mode sync starts at the on-chain
        // processed cursor, so a node restarting while that cursor still
        // trails an epoch boundary has to verify certificates signed BEFORE
        // the boundary. The outgoing committee is otherwise only ever
        // installed by `reconfigure`, so a fresh process would hold nothing
        // for those epochs and sync would stay stuck until the next boundary
        // — a full epoch, on a node whose sync is the reason it is running.
        // A never-seen epoch simply is not in the store; sync then defers on
        // it rather than trusting it.
        let sync_committees = {
            let current_epoch = committee_arc.epoch();
            let window = ika_network::state_sync::SyncCommittees::WINDOW as u64;
            let mut recent = vec![committee_arc.clone()];
            for epoch in current_epoch.saturating_sub(window - 1)..current_epoch {
                match committee_store.get_committee(&epoch) {
                    Ok(Some(committee)) => recent.push(committee),
                    Ok(None) => {}
                    Err(e) => warn!(
                        epoch,
                        error = ?e,
                        "failed to read a past committee while seeding state-sync verification; \
                         certificates signed in that epoch will defer until it is available",
                    ),
                }
            }
            ika_network::state_sync::SyncCommittees::new(recent)
        };
        let _ = state_sync_committee_tx.send(Some(sync_committees));

        let secret = Arc::pin(config.protocol_key_pair().copy());

        let epoch_start_configuration = EpochStartConfiguration::new(epoch_start_system_state)
            .expect("EpochStartConfiguration construction cannot fail");

        // let epoch_start_configuration = store
        //     .get_epoch_start_configuration()?
        //     .expect("EpochStartConfiguration of the current epoch must exist");

        let epoch_options = default_db_options().optimize_db_for_write_throughput(4, false);

        let packages_config = IkaNetworkConfig::new(
            config.sui_connector_config.ika_package_id,
            config.sui_connector_config.ika_common_package_id,
            config.sui_connector_config.ika_dwallet_2pc_mpc_package_id,
            config
                .sui_connector_config
                .ika_dwallet_2pc_mpc_package_id_v2,
            config.sui_connector_config.ika_system_package_id,
            config.sui_connector_config.ika_system_object_id,
            config
                .sui_connector_config
                .ika_dwallet_coordinator_object_id,
        );

        // Registered once for the process, and only in the mode that runs the
        // subsystems behind them; see `ValidatorModeMetrics`.
        let validator_metrics =
            ValidatorModeMetrics::for_mode(mode, &registry_service.default_registry());
        let validator_metrics_for_reconfig = validator_metrics.clone();

        let epoch_store = AuthorityPerEpochStore::new(EpochStoreParams {
            name: config.authority_name(),
            committee: committee_arc.clone(),
            parent_path: config.db_path().join("store"),
            db_options: Some(epoch_options.options),
            metrics: EpochMetrics::new_for_mode(mode, &registry_service.default_registry()),
            epoch_start_configuration,
            chain_identifier,
            packages_config,
        })?;

        // Allow the per-epoch handoff record path to persist freshly
        // certified attestations into perpetual storage.
        epoch_store.install_perpetual_tables_for_handoff(perpetual_tables.clone());

        info!("created epoch store");

        replay_log!(
            "Beginning replay run. Epoch: {:?}, Protocol config: {:?}",
            epoch_store.epoch(),
            epoch_store.protocol_config()
        );

        let effective_buffer_stake = epoch_store.get_effective_buffer_stake_bps();
        let default_buffer_stake = epoch_store
            .protocol_config()
            .buffer_stake_for_protocol_upgrade_bps();
        if effective_buffer_stake != default_buffer_stake {
            warn!(
                ?effective_buffer_stake,
                ?default_buffer_stake,
                "buffer_stake_for_protocol_upgrade_bps is currently overridden"
            );
        }

        // OCS connector startup is two-phased to handle both data-source modes.
        //
        // sui-state-direct: the OCS stack is built up-front and produces a
        // `SuiStateMirrorServer` that must be registered on the anemo router
        // at construction time:
        //   build OCS (no network) → pre-network ratchet → bind network with mirror_server.
        //
        // sui-state-mirrored: the OCS stack's transport is `SuiMirrorTransport`,
        // which needs the live anemo network to reach peers. There's no mirror
        // server to register. Order:
        //   bind network (no mirror_server) → build OCS → post-network ratchet.
        //
        // The pre-network ratchet on sui-state-direct prevents a window where
        // the push handler is reachable while our committee head is still at
        // the trust anchor's epoch (which would reject every push as
        // `missing_committee` until the first periodic ratchet tick).
        //
        // `has_anchor` is computed earlier; reuse it here.
        // OCS verified reads are a *node-level* choice, not a protocol
        // feature: both paths read the same on-chain state (the
        // `session_events` bag and the emitted event are written together,
        // unconditionally, by the contract), so which one a node uses can't
        // desync the network. A node opts in by configuring a trust anchor
        // (`has_anchor`). Validators require one; notifier/fullnode roles may
        // use direct gRPC without building an OCS reader.
        // Orthogonal to the metadata-v2 pipeline (handoff, MPC-data
        // announcements, peer-blob fetch, ...) wired further down.

        let (
            mut reader_opt,
            mut ratchet_opt,
            sui_state_mirror_server,
            raw_transport_for_pushing,
            mut state_cache_opt,
            archive_for_pushing,
            peer_fallback,
        ) = {
            // Spread a built stack into the individually-wired component
            // slots the rest of boot threads around.
            let unpack = |stack: sui_connector_setup::SuiConnectorStack| {
                (
                    Some(stack.reader),
                    Some(stack.ratchet),
                    stack.mirror_server,
                    stack.raw_transport_for_pushing,
                    Some(stack.state_cache),
                    stack.checkpoint_archive,
                    stack.peer_fallback,
                )
            };
            if is_sui_state_direct {
                info!("Building OCS verifier stack (sui-state-direct, direct gRPC)");
                let stack = sui_connector_setup::build_sui_connector_stack(
                    &config.sui_connector_config,
                    perpetual_tables.clone(),
                    None,
                    proof_cache_cfg.clone(),
                    ocs_metrics.clone(),
                    proof_provider_metrics.clone(),
                    sui_rate_limit_gate.clone(),
                )
                .await
                .map_err(|e| anyhow!("build OCS connector stack: {e}"))?;
                match stack.ratchet.ratchet_to_current_epoch().await {
                    Ok(()) => info!(
                        head_epoch = stack.ratchet.committees().head_epoch(),
                        "Sui committee ratchet caught up before binding p2p"
                    ),
                    // A determinate failure — typically the configured source
                    // serves no history back to the persisted anchor (a pruned
                    // fullnode, or an anchor-less first boot against
                    // sui-state-direct) — cannot be healed by the periodic
                    // retry: without a current committee every verified read
                    // fails `missing_committee` and the whole MPC stack sits
                    // dead behind an invisible retry loop. Fail boot loudly
                    // instead (same posture as the peer-only boot ratchet);
                    // at this point the node holds no in-flight duties, and a
                    // crash loop is visible to supervisors where the zombie
                    // was not.
                    Err(e) if !e.is_retryable() => {
                        return Err(anyhow!(
                            "initial Sui committee ratchet hit a permanent error that retrying \
                             cannot heal; boot once against a full-retention Sui RPC (or \
                             configure a `sui_checkpoint_archive`) so the persisted committee \
                             anchor catches up, then switch back to the pruned source: {e}"
                        ));
                    }
                    Err(e) => warn!(
                        error = ?e,
                        "initial ratchet to current epoch failed (transient); periodic ratchet \
                         will retry"
                    ),
                }
                unpack(stack)
            } else if peer_only {
                // Built before the bootstrap reads (see the transport gate); reuse.
                let stack = peer_only_stack
                    .take()
                    .expect("peer-only OCS stack built in the transport gate above");
                unpack(stack)
            } else {
                (None, None, None, None, None, None, None)
            }
        };

        let P2pComponents {
            p2p_network,
            known_peers,
            discovery_handle,
            state_sync_handle,
            mpc_announcement_relay,
            mpc_data_blob_store,
        } = if let Some(p2p) = peer_only_p2p.take() {
            // Built before the bootstrap reads (see the transport gate); reuse.
            p2p
        } else {
            // state_sync's pull mode ("notifier") is committee membership
            // under `epoch_store.name`, the consensus key. The BLS protocol
            // key is absent from the committee, so deriving this from it
            // would boot state-sync as a pull-mode non-committee node.
            let is_state_sync_notifier =
                !epoch_store.committee().authority_exists(&epoch_store.name);
            info!(
                name = ?epoch_store.name.concise(),
                is_state_sync_notifier,
                "state-sync boot identity"
            );
            Self::create_p2p_network(
                &config,
                state_sync_store.clone(),
                chain_identifier,
                trusted_peer_change_rx,
                archive_readers.clone(),
                &prometheus_registry,
                is_state_sync_notifier,
                on_chain_checkpoint_cursors.clone(),
                state_sync_committee_rx.clone(),
                perpetual_tables.clone(),
                sui_state_mirror_server,
            )?
        };

        // Publish the initial trusted-peer set (this epoch's committee) to the
        // p2p stack now that the network exists. We must explicitly send this
        // instead of relying on the watch channel's initial value to trigger a
        // change notification, so that state-sync and discovery are able to
        // process it. It must also happen BEFORE the sui-state-mirrored wait
        // below: discovery only dials committee peers once it sees this event,
        // and automatic mirror-peer discovery (no configured
        // `sui_state_mirror_peers`) needs those dials to produce a serving
        // peer — sending it later would leave the wait dependent on inbound
        // dials alone. (The peer-only path can't do this: it has no committee
        // to publish before its relay stack exists.)
        send_trusted_peer_change(
            &config,
            &trusted_peer_change_tx,
            epoch_store.epoch_start_state(),
        )
        .expect("Initial trusted peers must be set");

        // sui-state-direct: the reader's peer fallback asks the direct peers
        // this network connects (discovery keeps the committee connected).
        if let Some(fallback) = &peer_fallback {
            fallback.attach_network(p2p_network.clone());
        }

        if is_sui_state_mirrored && !peer_only {
            // sui-state-mirrored *with* a fallback URL: the OCS stack is built
            // here, after the network is up. (Peer-only — mirrored with no
            // fallback — already built it in the transport gate above.)
            //
            // Anemo connects to seed peers asynchronously. `build_sui_connector_stack`
            // probes the transport (`get_latest_checkpoint`) at construction; if it
            // runs before any serving mirror peer is reachable the probe fails
            // with "no peers reachable". Wait for a usable peer first: a
            // configured one when `sui_state_mirror_peers` pins the set, else
            // (automatic discovery) the first connected peer that answers a
            // SuiStateMirror probe.
            let mirror_peer_ids =
                sui_connector_setup::configured_mirror_peer_ids(&config.sui_connector_config);
            Self::wait_for_mirror_peers(
                &p2p_network,
                &mirror_peer_ids,
                !config
                    .sui_connector_config
                    .sui_state_mirror_peers
                    .is_empty(),
                std::time::Duration::from_secs(60),
            )
            .await;
            info!(
                peer_count = p2p_network.peers().len(),
                "Building OCS verifier stack (sui-state-mirrored, p2p relay)"
            );
            let mut stack = sui_connector_setup::build_sui_connector_stack(
                &config.sui_connector_config,
                perpetual_tables.clone(),
                Some(p2p_network.clone()),
                proof_cache_cfg,
                ocs_metrics.clone(),
                proof_provider_metrics.clone(),
                sui_rate_limit_gate.clone(),
            )
            .await
            .map_err(|e| anyhow!("build OCS connector stack (sui-state-mirrored): {e}"))?;
            // Keep the reader's currency index caught up to the relay (the
            // index gates verified reads; the loop is the only writer).
            if let Some(receiver) = stack.changeset_receiver.take() {
                tokio::spawn(async move { receiver.run().await });
            }
            match stack.ratchet.ratchet_to_current_epoch().await {
                Ok(()) => {}
                // Same posture as the sui-state-direct and peer-only boot
                // ratchets: a determinate failure means verified reads can
                // never work past the persisted anchor, so fail boot loudly
                // rather than leaving the MPC stack dead behind a retry loop.
                Err(e) if !e.is_retryable() => {
                    return Err(anyhow!(
                        "initial Sui committee ratchet (sui-state-mirrored) hit a permanent \
                         error that retrying cannot heal; boot once against a full-retention \
                         Sui RPC (or configure a `sui_checkpoint_archive`) so the persisted \
                         committee anchor catches up: {e}"
                    ));
                }
                Err(e) => warn!(
                    error = ?e,
                    "initial ratchet to current epoch (sui-state-mirrored) failed (transient); \
                     periodic ratchet will retry"
                ),
            }
            reader_opt = Some(stack.reader);
            ratchet_opt = Some(stack.ratchet);
            state_cache_opt = Some(stack.state_cache);
        }

        // Periodic Sui-committee ratchet + a task mirroring the committee
        // head into the ocs_metrics gauge.
        if let Some(ratchet) = ratchet_opt.clone() {
            let metrics_for_head = ocs_metrics.clone();
            let ratchet_for_head = ratchet.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
                loop {
                    tick.tick().await;
                    metrics_for_head
                        .committee_head_epoch
                        .set(ratchet_for_head.committees().head_epoch() as i64);
                }
            });
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
                loop {
                    tick.tick().await;
                    match ratchet.ratchet_to_current_epoch().await {
                        Ok(()) => {}
                        // Mid-run we never tear the node down (it may hold live
                        // consensus/MPC duties its in-memory state can still
                        // serve), but a determinate failure is an operator
                        // problem, not a transient: escalate the log and rely
                        // on `ika_ocs_ratchet_stalled` (set inside the ratchet)
                        // for alerting.
                        Err(e) if !e.is_retryable() => error!(
                            error = ?e,
                            "Sui committee ratchet hit a permanent error retrying cannot heal \
                             (ika_ocs_ratchet_stalled=1); verified Sui reads past the persisted \
                             anchor will keep failing until the operator re-anchors — boot once \
                             against a full-retention Sui RPC or configure a \
                             `sui_checkpoint_archive`"
                        ),
                        Err(e) => warn!(error = ?e, "Sui committee ratchet failed; will retry"),
                    }
                }
            });
        }

        // sui-state-direct only: spawn the checkpoint pusher now that the anemo
        // network is up. It fans out Ika-relevant CheckpointData + all
        // end-of-epoch checkpoints to peers via SuiStateMirror.
        if let Some(raw_transport) = raw_transport_for_pushing {
            // Committee follower: a decoupled, summary-only subscription to the
            // Sui checkpoint stream that captures each committee[E+1] the moment
            // its end-of-epoch summary streams by — keeping the committee head
            // current without ever reaching back for a (possibly object-pruned)
            // full checkpoint. The background ratchet stays the catch-up
            // backstop. Present on sui-state-direct (the branch that set
            // `raw_transport_for_pushing`).
            {
                use ika_core::sui_connector::committee_follower::CommitteeFollower;
                let follower_transport = raw_transport.clone();
                let follower_committees = ratchet_opt
                    .as_ref()
                    .expect("ratchet present on sui-state-direct")
                    .committees()
                    .clone();
                tokio::spawn(CommitteeFollower::new(follower_transport, follower_committees).run());
            }

            let cache_for_push = state_cache_opt
                .clone()
                .expect("state_cache present on sui-state-direct (set in the same branch)");
            let packages = ika_types::messages_dwallet_mpc::IkaPackageConfig {
                ika_package_id: config.sui_connector_config.ika_package_id,
                ika_common_package_id: config.sui_connector_config.ika_common_package_id,
                ika_dwallet_2pc_mpc_package_id: config
                    .sui_connector_config
                    .ika_dwallet_2pc_mpc_package_id,
                ika_dwallet_2pc_mpc_package_id_v2: config
                    .sui_connector_config
                    .ika_dwallet_2pc_mpc_package_id_v2,
                ika_system_package_id: config.sui_connector_config.ika_system_package_id,
            };
            let perpetual_for_push = perpetual_tables.clone();
            let metrics_for_push = ocs_metrics.clone();
            // Shared committee chain: the pusher captures each end-of-epoch
            // committee as it streams past, so the chain isn't forced to reach
            // back for a pruned end-of-epoch checkpoint. Present on
            // sui-state-direct (same branch that set `raw_transport_for_pushing`).
            let committees_for_push = ratchet_opt
                .as_ref()
                .expect("ratchet present on sui-state-direct")
                .committees()
                .clone();
            // Checkpoints whose objects this node never folded and its fullnode
            // has since pruned: re-folded from the archive at startup, and kept
            // out of the retain window by the cache built in the connector
            // stack from the same list. The pusher adds the lost checkpoints it
            // recorded itself (persisted; the connector stack pins those too).
            let archive_backfill = config
                .sui_connector_config
                .sui_checkpoint_archive_backfill_seqs();
            // The reader's peer fallback asks peers only while the pusher has
            // seen this node's fullnode advance since start and does not report
            // it frozen (see `peer_fallback`). Its watches are taken as soon as
            // the pusher is built, before `run` consumes it; until then the
            // fallback asks nobody.
            let fallback_for_push = peer_fallback.clone();
            tokio::spawn(async move {
                use ika_core::sui_connector::peer_fallback::PusherUpstream;
                use ika_core::sui_connector::push_worker::IkaCheckpointPusher;
                // Retry construction instead of giving up for the lifetime of
                // the process. The constructor talks to the fullnode, so a
                // transient failure at boot used to disable the pusher
                // permanently — leaving this node's shared verified-state cache
                // unfed and its mirrored peers unserved, with no further
                // attempt and nothing but one warning to say so.
                const PUSHER_START_RETRY: std::time::Duration = std::time::Duration::from_secs(5);
                let pusher = loop {
                    match IkaCheckpointPusher::new(
                        raw_transport.clone(),
                        perpetual_for_push.clone(),
                        metrics_for_push.clone(),
                        &packages,
                        // The scan must outrun the fullnode's checkpoint pruning
                        // watermark, which can trail the executed head by as
                        // little as ~2 seconds: at a 2s cadence the pusher lost
                        // the 2-3 newest checkpoints of every pruner tick —
                        // permanently, since a pruned full checkpoint never
                        // materializes again. 250ms keeps the pusher within a
                        // checkpoint or two of the head (a get_latest + at most
                        // a few full-checkpoint fetches per tick — negligible
                        // load); the pusher's pending-gap retries backstop
                        // whatever still slips through.
                        std::time::Duration::from_millis(250),
                        cache_for_push.clone(),
                        committees_for_push.clone(),
                        // Verified fallback for gap checkpoints the fullnode
                        // prunes before the pusher fetches them (issue #2018):
                        // the pusher re-fetches them from the archive and folds
                        // them through the same committee verification.
                        archive_for_pushing.clone(),
                    )
                    .await
                    {
                        Ok(pusher) => {
                            if let Some(fallback) = &fallback_for_push {
                                fallback.attach_upstream(PusherUpstream::of(&pusher));
                            }
                            break pusher.with_archive_backfill(archive_backfill.clone());
                        }
                        Err(e) => {
                            warn!(
                                error = ?e,
                                retry_in = ?PUSHER_START_RETRY,
                                "checkpoint pusher failed to start; retrying"
                            );
                            tokio::time::sleep(PUSHER_START_RETRY).await;
                        }
                    }
                };
                pusher.run().await;
            });
        }

        info!("start state archival");
        // Start archiving local state to remote store
        let state_archive_handle =
            Self::start_state_archival(&config, &prometheus_registry, state_sync_store.clone())
                .await?;

        info!("create authority state");
        let state = AuthorityState::new(
            secret,
            config.supported_protocol_versions.unwrap(),
            perpetual_tables.clone(),
            epoch_store.clone(),
            committee_store.clone(),
            dwallet_checkpoint_store.clone(),
            &prometheus_registry,
            mode,
            config.clone(),
        )
        .await;
        info!("created authority state");

        let sui_connector_metrics =
            SuiConnectorMetrics::new_for_mode(mode, &registry_service.default_registry());
        let (next_epoch_committee_sender, next_epoch_committee_receiver) =
            watch::channel::<Committee>(committee.clone());
        let (chain_next_committee_sender, chain_next_epoch_committee_receiver) =
            watch::channel(CommitteeMembership {
                epoch: committee.epoch,
                voting_rights: committee.voting_rights,
                quorum_threshold: committee.quorum_threshold,
                validity_threshold: committee.validity_threshold,
            });
        let (new_requests_sender, new_requests_receiver) =
            broadcast::channel(EVENTS_CHANNEL_BUFFER_SIZE);
        let (end_of_publish_sender, end_of_publish_receiver) = watch::channel::<Option<u64>>(None);
        let (
            last_session_to_complete_in_current_epoch_sender,
            last_session_to_complete_in_current_epoch_receiver,
        ) = watch::channel((0, 0));
        let (uncompleted_requests_sender, uncompleted_requests_receiver) =
            watch::channel((Vec::new(), 0));
        // Off-chain-assembled validator MPC keys (3 PVSS + VSS HPKE), delivered
        // per-epoch to the MPC manager — the off-chain-only keys no longer live
        // on `Committee`. Current epoch feeds within-epoch network DKG; next
        // epoch feeds reconfiguration.
        let (current_epoch_mpc_keys_sender, current_epoch_mpc_keys_receiver) = watch::channel(None);
        let (next_epoch_mpc_keys_sender, next_epoch_mpc_keys_receiver) = watch::channel(None);
        // Separate flags for each NOA checkpoint kind to avoid race between handlers.
        let noa_dwallet_finalized = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let noa_system_finalized = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let noa_dwallet_finalized_clone = noa_dwallet_finalized.clone();
        let noa_system_finalized_clone = noa_system_finalized.clone();
        let noa_checkpoints_finalized: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
            noa_dwallet_finalized_clone.load(std::sync::atomic::Ordering::Acquire)
                && noa_system_finalized_clone.load(std::sync::atomic::Ordering::Acquire)
        });

        // Shared stranded-network-keys set: created once here, handed to
        // both the sui-connector syncer (reader) and every per-epoch MPC
        // manager (writer). Must be the SAME `Arc` across reconfigurations, so
        // it is stored on the node and re-cloned each epoch.
        let stranded_network_keys = Arc::new(ArcSwap::from_pointee(HashSet::new()));

        let (sui_connector_service, network_keys_receiver) = SuiConnectorService::new(
            dwallet_checkpoint_store.clone(),
            system_checkpoint_store.clone(),
            sui_client.clone(),
            config.sui_connector_config.clone(),
            sui_connector_metrics,
            mode,
            next_epoch_committee_sender,
            chain_next_committee_sender,
            current_epoch_mpc_keys_sender,
            next_epoch_mpc_keys_sender,
            new_requests_sender,
            end_of_publish_sender.clone(),
            last_session_to_complete_in_current_epoch_sender,
            uncompleted_requests_sender,
            noa_checkpoints_finalized,
            stranded_network_keys.clone(),
            reader_opt.clone(),
            ocs_metrics.clone(),
            dwallet_checkpoint_cursor_tx,
            system_checkpoint_cursor_tx,
        )
        .await?;

        let (end_of_epoch_channel, _end_of_epoch_receiver) =
            broadcast::channel(config.end_of_epoch_broadcast_channel_capacity);

        let authority_names_to_peer_ids = epoch_store
            .epoch_start_state()
            .get_authority_names_to_peer_ids();

        let network_connection_metrics = mysten_network::quinn_metrics::QuinnConnectionMetrics::new(
            "ika",
            &registry_service.default_registry(),
        );

        let authority_names_to_peer_ids = ArcSwap::from_pointee(authority_names_to_peer_ids);

        let connection_monitor_handle =
            mysten_network::anemo_connection_monitor::AnemoConnectionMonitor::spawn(
                p2p_network.downgrade(),
                Arc::new(network_connection_metrics),
                known_peers,
            );

        let connection_monitor_status = ConnectionMonitorStatus {
            connection_statuses: connection_monitor_handle.connection_statuses(),
            authority_names_to_peer_ids,
        };

        let connection_monitor_status = Arc::new(connection_monitor_status);
        let ika_node_metrics = Arc::new(IkaNodeMetrics::new(&registry_service.default_registry()));

        ika_node_metrics
            .binary_max_protocol_version
            .set(ProtocolVersion::MAX.as_u64() as i64);
        ika_node_metrics
            .configured_max_protocol_version
            .set(config.supported_protocol_versions.unwrap().max.as_u64() as i64);
        let sui_data_receivers = SuiDataReceivers {
            network_keys_receiver,
            new_requests_receiver,
            next_epoch_committee_receiver,
            chain_next_epoch_committee_receiver,
            current_epoch_mpc_keys_receiver,
            next_epoch_mpc_keys_receiver,
            last_session_to_complete_in_current_epoch_receiver,
            end_of_publish_receiver,
            uncompleted_requests_receiver,
        };
        // Armed by the first LIVE commit this process handles (not by the
        // boot replay), and from then on it exits the node if commits stop
        // for longer than its bound outside a reconfiguration while its peers
        // keep advancing or none of them answers it. Validator mode only: a
        // fullnode or notifier has no consensus subscriptions to lose. See
        // `commit_liveness_watchdog` for why the #2016 reconfiguration
        // watchdog cannot cover this.
        let commit_liveness = if let Some(validator_metrics) = &validator_metrics {
            commit_liveness_watchdog::CommitLivenessWatchdog::spawn(
                validator_metrics
                    .telemetry
                    .consensus_commit_silence_seconds
                    .clone(),
                ika_node_metrics.reconfig_phase.clone(),
            )
        } else {
            None
        };

        let is_committee_member = state.is_validator(&epoch_store);
        if is_committee_member && !mode.is_validator() {
            warn!(
                %mode,
                epoch = epoch_store.epoch(),
                "This node's protocol key is in the committee, but the process is not running in \
                 validator mode; validator duties will not start"
            );
        }
        // Set up before the boot barrier below so the barrier can signal a
        // fail-closed halt on it. Nothing subscribes until this function
        // returns, which is exactly why the barrier ALSO reports the halt to
        // its caller here (see `HandoffBarrierOutcome::FailedClosed`).
        let (shutdown_channel, _) = broadcast::channel::<Option<RunWithRange>>(1);

        // Continuously feed the p2p trusted-peer set from the on-chain
        // {active, next, previous} committee + pending_active_set, refreshed
        // every few seconds so the pending/next sets stay current mid-epoch.
        // This is what makes a DIRECT validator dial a registered-but-not-yet-
        // active joiner (inbound), so a peer-only joiner boots without static
        // seed peers. Runs on every node for its lifetime.
        //
        // Started BEFORE the boot barrier below, not after the node is built:
        // the barrier fetches the handoff certificate and its key blobs from
        // committee peers and can block for a long time doing it, and without
        // this loop running the dial set would stay pinned to the single
        // trusted-peer publish made at network setup for however long that
        // takes. It needs nothing from the assembled node.
        let trusted_peer_change_tx_for_refresh = trusted_peer_change_tx.clone();
        let trusted_peer_sui_client = sui_client.clone();
        let trusted_peer_authority_name = config.authority_name();
        spawn_monitored_task!(async move {
            ika_core::sui_connector::trusted_peer_updater::refresh_trusted_peers_loop(
                trusted_peer_sui_client,
                trusted_peer_change_tx_for_refresh,
                // Self-exclusion compares against committee identities, which
                // are consensus keys — passing the BLS protocol key here made
                // the node never recognise itself and add itself as a trusted
                // peer. It compiled only while `AuthorityName` was an alias
                // for the BLS container.
                trusted_peer_authority_name,
            )
            .await;
        });

        let validator_components = if mode.is_validator() && is_committee_member {
            // Prepare-then-start barrier on the BOOT path: a process starting
            // (or restarting) straight into an epoch reaches consensus and MPC
            // through here, not through the reconfiguration seam, so without
            // this it could enter consensus and take NOA presign demands
            // naming a network key it holds no verified material for. Blocking
            // here — before `construct_validator_components`, which is what
            // spawns consensus — is the boot-path equivalent of blocking
            // before the seam's `start_epoch_specific_validator_components`.
            //
            // The epoch's handoff anchor is the PREVIOUS epoch's certificate,
            // and this process holds no store for that epoch, so the signing
            // committee is resolved from the local committee store or from
            // chain. Entering epoch 0 has no predecessor to be handed off
            // from — the chain-true no-cert genesis epoch — and is skipped on
            // the same `>= 1` test the joiner bootstrap uses.
            let network_owned_address_signing_key_id = if epoch_store.epoch() >= 1 {
                let barrier = HandoffBarrierContext {
                    p2p_network: p2p_network.clone(),
                    perpetual_tables: perpetual_tables.clone(),
                    shutdown_channel_tx: shutdown_channel.clone(),
                    bootstrap_outcomes: ika_node_metrics.joiner_bootstrap_outcomes_total.clone(),
                    telemetry: validator_metrics
                        .as_ref()
                        .map(|metrics| metrics.telemetry.clone()),
                    withhold_anchor_for: config.withhold_handoff_anchor_for_testing,
                    network_keys_receiver: sui_data_receivers.network_keys_receiver.clone(),
                    stranded_network_keys: stranded_network_keys.clone(),
                    mpc_data_blob_store: mpc_data_blob_store.clone(),
                    mpc_data_blob_fetch_outcomes: ika_node_metrics
                        .mpc_data_blob_fetch_total
                        .clone(),
                };
                let anchor_committee = AnchorCommittee::Resolved {
                    committee_store: state.committee_store().clone(),
                    sui_client: sui_client.clone(),
                };
                let anchor_epoch = epoch_store.epoch() - 1;
                // Anything but `Ready` means the epoch must not be entered.
                // The shutdown signal the barrier may have sent has no
                // subscriber this early, so halt by failing the start instead:
                // the node runner exits the process on a start error, and a
                // supervised restart re-reads the chain — which is also the
                // recovery for an unresolvable anchor committee.
                match wait_for_handoff_data_ready(
                    &barrier,
                    anchor_epoch,
                    &anchor_committee,
                    &epoch_peer_ids(&epoch_store),
                    &epoch_store,
                )
                .await
                {
                    HandoffBarrierOutcome::Ready {
                        network_owned_address_signing_key_id,
                    } => network_owned_address_signing_key_id,
                    HandoffBarrierOutcome::FailedClosed => {
                        return Err(anyhow!(
                            "cross-epoch handoff anchor for epoch {anchor_epoch} is contradicted; \
                             refusing to start validator components (fail-closed)"
                        ));
                    }
                    HandoffBarrierOutcome::AnchorCommitteeUnresolved => {
                        return Err(anyhow!(
                            "could not resolve the epoch-{anchor_epoch} committee that signed \
                             this epoch's handoff certificate; refusing to start validator \
                             components without a verifiable cross-epoch anchor"
                        ));
                    }
                }
            } else {
                None
            };
            let components = Self::construct_validator_components(
                config.clone(),
                state.clone(),
                committee_arc,
                epoch_store.clone(),
                dwallet_checkpoint_store.clone(),
                system_checkpoint_store.clone(),
                state_sync_handle.clone(),
                connection_monitor_status.clone(),
                &registry_service,
                ika_node_metrics.clone(),
                previous_epoch_last_dwallet_checkpoint_sequence_number,
                previous_epoch_last_system_checkpoint_sequence_number,
                validator_metrics
                    .clone()
                    .expect("validator mode registers the validator metric families"),
                sui_data_receivers.clone(),
                noa_dwallet_finalized.clone(),
                noa_system_finalized.clone(),
                stranded_network_keys.clone(),
                commit_liveness.clone(),
                network_owned_address_signing_key_id,
            )
            .await?;

            Some(components)
        } else {
            None
        };

        // Per-epoch authority store directories grow unbounded without
        // pruning, and everything later epochs depend on lives in the
        // `perpetual/` sibling by design (handoff certs, epoch-keyed
        // reconfiguration outputs, blob mirror). Keep a bounded window of
        // prior epochs; see `authority_db_retention_epochs`.
        let authority_store_pruner = ConsensusStorePruner::new_with_layout(
            config.db_path().join("store"),
            EPOCH_DB_PREFIX,
            "authority",
            epoch_store.epoch(),
            config.authority_db_retention_epochs(),
            config.authority_db_pruner_period(),
            &registry_service.default_registry(),
        );

        let node = Self {
            config,
            mode,
            validator_components: Mutex::new(validator_components),
            commit_liveness,
            state,
            registry_service,
            metrics: ika_node_metrics,
            validator_telemetry: validator_metrics.map(|metrics| metrics.telemetry),

            _discovery: discovery_handle,
            _connection_monitor_handle: connection_monitor_handle,
            state_sync_handle,
            dwallet_checkpoint_store,
            system_checkpoint_store,

            end_of_epoch_channel,
            connection_monitor_status,
            trusted_peer_change_tx,
            state_sync_committee_tx,

            #[cfg(msim)]
            sim_state: Default::default(),

            sui_connector_service,
            mpc_announcement_relay,
            mpc_data_blob_store,
            p2p_network,
            _state_archive_handle: state_archive_handle,
            shutdown_channel_tx: shutdown_channel,
            noa_dwallet_finalized,
            noa_system_finalized,
            stranded_network_keys,
            authority_store_pruner,
        };

        info!("IkaNode started!");
        let node = Arc::new(node);
        let node_copy = node.clone();
        let sui_client_clone = sui_client.clone();

        // Joiner-side announcement fan-out: a node selected into the
        // next-epoch committee but not yet in the current one isn't a
        // consensus participant, so it relays its mpc_data
        // announcement to current-committee peers over P2P. Runs only in
        // validator mode and acts when it observes itself as a true joiner.
        // Spawned alongside (not inside) reconfiguration
        // because it must fire mid-epoch when `V_{e+1}` is published,
        // not at the epoch boundary.
        if mode.is_validator() {
            let joiner_node = node.clone();
            // Use the CHAIN next-epoch committee (published before the
            // off-chain assembly), not the assembled one — otherwise the
            // joiner can't learn it's a joiner until after the freeze has
            // already excluded it (see the channel's doc on SuiDataReceivers).
            let joiner_next_committee_receiver = sui_data_receivers
                .chain_next_epoch_committee_receiver
                .clone();
            spawn_monitored_task!(async move {
                Self::monitor_joiner_announcements(joiner_node, joiner_next_committee_receiver)
                    .await;
            });
        }

        spawn_monitored_task!(async move {
            let result = Self::monitor_reconfiguration(
                node_copy,
                sui_client_clone,
                validator_metrics_for_reconfig,
                sui_data_receivers.clone(),
            )
            .await;
            if let Err(error) = result {
                warn!("Reconfiguration finished with error {:?}", error);
            }
        });

        Ok(node)
    }

    /// Watches the next-epoch committee and, when this node is a true
    /// joiner (in `V_{e+1}` but not the current committee), fans its
    /// signed `ValidatorMpcDataAnnouncement` out to current-committee
    /// peers via P2P so an honest relayer forwards it into consensus.
    /// Continuing validators (in both committees) and leaving/observer
    /// nodes never act — they fall through the membership check.
    async fn monitor_joiner_announcements(
        node: Arc<Self>,
        mut next_epoch_committee_receiver: tokio::sync::watch::Receiver<
            ika_types::committee::CommitteeMembership,
        >,
    ) {
        use ika_core::blob_cache::BlobCache;
        use ika_core::epoch_tasks::joiner_announcement_sender::{
            JoinerAnnouncementSender, JoinerFanoutConfig, P2pAnnouncementFanout,
        };
        use ika_types::sui::epoch_start_system::EpochStartSystemTrait;

        // Validator-mode validation requires the root seed before this task is
        // spawned. Keep this guard as defense in depth for future direct
        // callers or startup-path changes.
        let Some(root_seed_kp) = node.config.root_seed_key_pair.as_ref() else {
            return;
        };
        let root_seed = root_seed_kp.root_seed().clone();
        let consensus_keypair = Arc::new(node.config.consensus_key_pair().copy());
        // Pre-derive our stable, seed-deterministic mpc_data blob once, up
        // front and off the critical path. The class-groups derivation is
        // slow; doing it lazily the moment we discover we're a next-epoch
        // joiner would put it on the narrow committee-publish → freeze-
        // deadline window and miss the freeze under short epochs. The blob is
        // identical every epoch (a pure function of the root seed), so one
        // derivation serves every future joiner announcement.
        let own_mpc_data_blob = match tokio::task::spawn_blocking({
            let root_seed = root_seed.clone();
            move || ika_core::validator_metadata::derive_mpc_data_blob(&root_seed)
        })
        .await
        {
            Ok(Ok(blob)) => blob,
            Ok(Err(e)) => {
                warn!(error = ?e, "joiner monitor: failed to derive own mpc_data blob; not announcing as a joiner");
                return;
            }
            Err(e) => {
                warn!(error = ?e, "joiner monitor: mpc_data blob derivation task panicked; not announcing as a joiner");
                return;
            }
        };
        let mut last_handled_next_epoch: Option<u64> = None;
        loop {
            let next_committee = next_epoch_committee_receiver.borrow_and_update().clone();
            let next_epoch = next_committee.epoch();
            if last_handled_next_epoch != Some(next_epoch) {
                let epoch_store = node.state.load_epoch_store_one_call_per_task();
                if next_epoch == epoch_store.epoch() + 1 {
                    let self_name = epoch_store.name;
                    // The next committee's names use the NEXT epoch's
                    // identity basis, which differs from this epoch's at the
                    // authority-name flip boundary — match either basis and
                    // announce under the name the next committee actually
                    // lists (the announcement's `validator` field must live
                    // in the next epoch's name space).
                    let self_consensus_name =
                        AuthorityName::from_consensus_key(consensus_keypair.public());
                    let next_epoch_self_name = next_committee
                        .voting_rights
                        .iter()
                        .map(|(name, _)| *name)
                        .find(|name| *name == self_name || *name == self_consensus_name);
                    let in_current = epoch_store.committee().authority_exists(&self_name);
                    if let Some(next_epoch_self_name) = next_epoch_self_name
                        && !in_current
                    {
                        let peer_ids: Vec<anemo::PeerId> = epoch_store
                            .epoch_start_state()
                            .get_authority_names_to_peer_ids()
                            .into_values()
                            .collect();
                        let current_committee_size = epoch_store.committee().voting_rights.len();
                        // f+1 distinct accepting peers ensures at least
                        // one honest relayer (committee is 3f+1).
                        let min_accepts = current_committee_size / 3 + 1;
                        let blob_cache = BlobCache::new(
                            node.mpc_data_blob_store.clone(),
                            node.state.perpetual_tables(),
                        );
                        let fanout = Arc::new(P2pAnnouncementFanout::new(
                            node.p2p_network.clone(),
                            peer_ids,
                        ));
                        // NOTE(authority-name-flip): the announcement still
                        // carries the CURRENT-epoch-basis name — the whole
                        // off-chain announcement/freeze pipeline (providers,
                        // ready signals, assembly lookups) shares one name
                        // space per epoch store, and re-keying it to the
                        // next epoch's basis is the remaining flip work.
                        // Until then `next_epoch_self_name` is used only for
                        // membership detection above.
                        let _ = next_epoch_self_name;
                        let sender = JoinerAnnouncementSender::new(
                            self_name,
                            next_epoch,
                            own_mpc_data_blob.clone(),
                            consensus_keypair.clone(),
                            blob_cache,
                            fanout,
                            JoinerFanoutConfig {
                                min_accepts,
                                // Retry briskly: the common early
                                // rejection is `UnregisteredJoiner`
                                // during the brief window before each
                                // relayer's JoinerPubkeyProvider picks
                                // up the just-published next committee.
                                // A coarse retry burns most of the
                                // freeze window, so scale the cadence to
                                // the epoch length (a no-op at
                                // production epoch lengths; compressed in
                                // short test epochs). max_attempts keeps
                                // a generous bound across the window.
                                retry_interval:
                                    ika_core::validator_metadata::epoch_scaled_poll_interval(
                                        epoch_store.epoch_start_state().epoch_duration_ms(),
                                        Duration::from_secs(3),
                                    ),
                                max_attempts: 100,
                            },
                        );
                        info!(
                            next_epoch,
                            "this node is a next-epoch joiner; fanning out its mpc_data announcement"
                        );
                        spawn_monitored_task!(async move {
                            sender.run().await;
                        });
                        last_handled_next_epoch = Some(next_epoch);
                    }
                }
            }
            if next_epoch_committee_receiver.changed().await.is_err() {
                return;
            }
        }
    }

    pub fn subscribe_to_epoch_change(&self) -> broadcast::Receiver<SystemInner> {
        self.end_of_epoch_channel.subscribe()
    }

    pub fn subscribe_to_shutdown_channel(&self) -> broadcast::Receiver<Option<RunWithRange>> {
        self.shutdown_channel_tx.subscribe()
    }

    pub fn current_epoch_for_testing(&self) -> EpochId {
        self.state.current_epoch_for_testing()
    }

    /// The node's dwallet checkpoint store, so in-process tests can assert on
    /// sync watermarks and per-sequence presence.
    pub fn dwallet_checkpoint_store_for_testing(&self) -> Arc<DWalletCheckpointStore> {
        self.dwallet_checkpoint_store.clone()
    }

    /// The node's Prometheus registry service, so in-process tests can read
    /// metric values (e.g. the notifier's last-written checkpoint gauge).
    pub fn registry_service_for_testing(&self) -> &RegistryService {
        &self.registry_service
    }

    /// Protocol version of the validator's current epoch store. Useful for
    /// asserting on protocol-version transitions across reconfigurations.
    pub fn current_protocol_version_for_testing(&self) -> ika_protocol_config::ProtocolVersion {
        self.state.epoch_store_for_testing().protocol_version()
    }

    pub fn db_checkpoint_path(&self) -> PathBuf {
        self.config.db_checkpoint_path()
    }

    pub fn clear_override_protocol_upgrade_buffer_stake(&self, epoch: EpochId) -> IkaResult {
        self.state
            .clear_override_protocol_upgrade_buffer_stake(epoch)
    }

    pub fn set_override_protocol_upgrade_buffer_stake(
        &self,
        epoch: EpochId,
        buffer_stake_bps: u64,
    ) -> IkaResult {
        self.state
            .set_override_protocol_upgrade_buffer_stake(epoch, buffer_stake_bps)
    }

    async fn start_state_archival(
        config: &NodeConfig,
        prometheus_registry: &Registry,
        state_sync_store: RocksDbStore,
    ) -> Result<Option<broadcast::Sender<()>>> {
        if let Some(remote_store_config) = &config.state_archive_write_config.object_store_config {
            let local_store_config = ObjectStoreConfig {
                object_store: Some(ObjectStoreType::File),
                directory: Some(config.archive_path()),
                ..Default::default()
            };
            let archive_writer = ArchiveWriter::new(
                local_store_config,
                remote_store_config.clone(),
                FileCompression::Zstd,
                StorageFormat::Blob,
                Duration::from_secs(600),
                256 * 1024 * 1024,
                prometheus_registry,
            )
            .await?;
            Ok(Some(archive_writer.start(state_sync_store).await?))
        } else {
            Ok(None)
        }
    }

    /// Block until the SuiStateMirror relay client has a usable peer, or
    /// `timeout` elapses (the OCS stack build then proceeds and surfaces its
    /// own error). Used by sui-state-mirrored startup so the OCS stack's
    /// transport probe doesn't run before a serving mirror peer is reachable.
    ///
    /// Pinned mode (`pinned_configured`, the operator wrote a non-empty
    /// `sui-state-mirror-peers` override): wait until one of the parsed peer
    /// ids is connected — presence is enough, the operator asserted they serve
    /// the mirror. `pinned` is the *leniently* parsed id list; when the config
    /// listed only malformed entries it is empty, and the wait is skipped
    /// entirely — the strict parse inside the OCS stack build is about to fail
    /// boot loudly, so probing for discovered peers here (automatic-mode
    /// behavior the operator did NOT choose) would only delay and confuse that
    /// diagnosis.
    ///
    /// Automatic mode (no configured override): wait until at least one
    /// *connected* peer answers a cheap SuiStateMirror probe. Mere
    /// connectivity is not enough here — discovery connects every committee
    /// peer, and most may be mirrored nodes that don't serve the relay.
    async fn wait_for_mirror_peers(
        network: &anemo::Network,
        pinned: &[PeerId],
        pinned_configured: bool,
        timeout: std::time::Duration,
    ) {
        let automatic = !pinned_configured;
        if pinned_configured && pinned.is_empty() {
            warn!(
                "every configured sui-state-mirror-peers entry is malformed; skipping the \
                 mirror-peer wait (the OCS stack build below will reject the config)"
            );
            return;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(200));
        loop {
            if automatic {
                if let Some(peer_id) =
                    ika_network::sui_state_mirror::find_serving_mirror_peer(network).await
                {
                    info!(
                        ?peer_id,
                        "automatic SuiStateMirror peer discovery found a serving peer"
                    );
                    return;
                }
            } else if pinned.iter().any(|p| network.peer(*p).is_some()) {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                if automatic {
                    warn!(
                        timeout_secs = timeout.as_secs(),
                        connected_peers = network.peers().len(),
                        "no connected peer serves SuiStateMirror within the startup timeout \
                         (automatic discovery: no `sui-state-mirror-peers` configured); check \
                         p2p connectivity and that at least one committee validator runs \
                         sui-state-direct with serve-mirror; proceeding anyway (the OCS build \
                         is likely to fail and the node will exit)"
                    );
                } else {
                    warn!(
                        timeout_secs = timeout.as_secs(),
                        wanted_count = pinned.len(),
                        "no configured sui-state-direct peer connected within timeout; proceeding \
                         anyway (sui-state-mirrored OCS build is likely to fail and the node will \
                         exit)"
                    );
                }
                return;
            }
            interval.tick().await;
        }
    }

    fn create_p2p_network(
        config: &NodeConfig,
        state_sync_store: RocksDbStore,
        chain_identifier: ChainIdentifier,
        trusted_peer_change_rx: watch::Receiver<TrustedPeerChangeEvent>,
        archive_readers: ArchiveReaderBalancer,
        prometheus_registry: &Registry,
        is_notifier: bool,
        on_chain_checkpoint_cursors: ika_network::state_sync::OnChainCheckpointCursors,
        committees: ika_network::state_sync::CommitteeSource,
        perpetual_tables: Arc<AuthorityPerpetualTables>,
        sui_state_mirror_server: Option<
            ika_network::sui_state_mirror::SuiStateMirrorServer<
                ika_network::sui_state_mirror::Server,
            >,
        >,
    ) -> Result<P2pComponents> {
        let (state_sync, state_sync_server) = state_sync::Builder::new()
            .config(config.p2p_config.state_sync.clone().unwrap_or_default())
            .store(state_sync_store)
            .archive_readers(archive_readers)
            .with_metrics(prometheus_registry)
            .with_on_chain_cursors(on_chain_checkpoint_cursors)
            .with_committees(committees)
            .build();

        let (discovery, discovery_server) = discovery::Builder::new(trusted_peer_change_rx)
            .config(config.p2p_config.clone())
            .build();

        // Content-addressed cache of MPC data blobs, hydrated from
        // perpetual storage so a restart doesn't lose blobs the
        // validator was serving to peers. Producer caching + cross-
        // node fetch are wired in later steps; for now this just
        // serves whatever's been persisted previously.
        let mpc_data_blob_store =
            ika_network::mpc_artifacts::InMemoryBlobStore::new_with_metrics(prometheus_registry);
        for entry in perpetual_tables.iter_mpc_artifact_blobs() {
            match entry {
                Ok((digest, bytes)) => mpc_data_blob_store.insert(digest, bytes),
                Err(e) => warn!(
                    error = ?e,
                    "skipping corrupt mpc_artifact_blobs row during hydration"
                ),
            }
        }
        let mpc_announcement_relay = ika_network::mpc_artifacts::AnnouncementRelayHandle::new();
        // Serve through a read-through BlobCache: the in-memory hot
        // cache first, durable perpetual on a miss. The fallback lets
        // the server return blobs written only to perpetual (e.g. a
        // network DKG / reconfiguration output cached by the per-epoch
        // store) without waiting for a restart to re-hydrate.
        let mpc_blob_cache = ika_core::blob_cache::BlobCache::new(
            mpc_data_blob_store.clone(),
            perpetual_tables.clone(),
        );
        let validator_metadata_server = ika_network::mpc_artifacts::build_server(
            mpc_blob_cache,
            mpc_announcement_relay.clone(),
            perpetual_tables.clone(),
        );

        let discovery_config = config.p2p_config.discovery.clone().unwrap_or_default();
        let known_peers: HashMap<PeerId, String> = discovery_config
            .allowlisted_peers
            .clone()
            .into_iter()
            .map(|ap| (ap.peer_id, "allowlisted_peer".to_string()))
            .chain(config.p2p_config.seed_peers.iter().filter_map(|peer| {
                peer.peer_id
                    .map(|peer_id| (peer_id, "seed_peer".to_string()))
            }))
            .collect();

        let p2p_network = {
            let mut routes = anemo::Router::new()
                .add_rpc_service(discovery_server)
                .add_rpc_service(state_sync_server)
                .add_rpc_service(validator_metadata_server);
            // sui-state-direct validators serve the OCS verified-read relay.
            if let Some(mirror_server) = sui_state_mirror_server {
                routes = routes.add_rpc_service(mirror_server);
            }
            let inbound_network_metrics =
                mysten_network::metrics::NetworkMetrics::new("ika", "inbound", prometheus_registry);
            let outbound_network_metrics = mysten_network::metrics::NetworkMetrics::new(
                "ika",
                "outbound",
                prometheus_registry,
            );

            let service = ServiceBuilder::new()
                .layer(
                    TraceLayer::new_for_server_errors()
                        .make_span_with(DefaultMakeSpan::new().level(tracing::Level::INFO))
                        .on_failure(DefaultOnFailure::new().level(tracing::Level::WARN)),
                )
                .layer(CallbackLayer::new(
                    mysten_network::metrics::MetricsMakeCallbackHandler::new(
                        Arc::new(inbound_network_metrics),
                        config.p2p_config.excessive_message_size(),
                    ),
                ))
                .service(routes);

            let outbound_layer = ServiceBuilder::new()
                .layer(
                    TraceLayer::new_for_client_and_server_errors()
                        .make_span_with(DefaultMakeSpan::new().level(tracing::Level::INFO))
                        .on_failure(DefaultOnFailure::new().level(tracing::Level::WARN)),
                )
                .layer(CallbackLayer::new(
                    mysten_network::metrics::MetricsMakeCallbackHandler::new(
                        Arc::new(outbound_network_metrics),
                        config.p2p_config.excessive_message_size(),
                    ),
                ))
                .into_inner();

            let mut anemo_config = config.p2p_config.anemo_config.clone().unwrap_or_default();
            // Set the max_frame_size to be 1 GB to work around the issue of there being too many
            // staking events in the epoch change txn.
            anemo_config.max_frame_size = Some(1 << 30);

            // Set a higher default value for socket send/receive buffers if not already
            // configured.
            let mut quic_config = anemo_config.quic.unwrap_or_default();
            if quic_config.socket_send_buffer_size.is_none() {
                quic_config.socket_send_buffer_size = Some(20 << 20);
            }
            if quic_config.socket_receive_buffer_size.is_none() {
                quic_config.socket_receive_buffer_size = Some(20 << 20);
            }
            quic_config.allow_failed_socket_buffer_size_setting = true;

            // Set high-performance defaults for quinn transport.
            // With 200MiB buffer size and ~500ms RTT, max throughput ~400MiB/s.
            if quic_config.max_concurrent_bidi_streams.is_none() {
                quic_config.max_concurrent_bidi_streams = Some(500);
            }
            if quic_config.max_concurrent_uni_streams.is_none() {
                quic_config.max_concurrent_uni_streams = Some(500);
            }
            if quic_config.stream_receive_window.is_none() {
                quic_config.stream_receive_window = Some(100 << 20);
            }
            if quic_config.receive_window.is_none() {
                quic_config.receive_window = Some(200 << 20);
            }
            if quic_config.send_window.is_none() {
                quic_config.send_window = Some(200 << 20);
            }
            if quic_config.crypto_buffer_size.is_none() {
                quic_config.crypto_buffer_size = Some(1 << 20);
            }
            if quic_config.max_idle_timeout_ms.is_none() {
                quic_config.max_idle_timeout_ms = Some(30_000);
            }
            if quic_config.keep_alive_interval_ms.is_none() {
                quic_config.keep_alive_interval_ms = Some(5_000);
            }
            anemo_config.quic = Some(quic_config);

            let server_name = format!("ika-{chain_identifier}");
            let network = Network::bind(config.p2p_config.listen_address)
                .server_name(&server_name)
                .private_key(config.network_key_pair().copy().private().0.to_bytes())
                .config(anemo_config)
                .outbound_request_layer(outbound_layer)
                .start(service)?;
            info!(
                server_name = server_name,
                "P2p network started on {}",
                network.local_addr()
            );

            network
        };

        // Addressed `sui-state-mirror-peers` entries ({peer-id, address}) are
        // dialable on their own: register them as high-affinity known peers so
        // anemo establishes and maintains the connection — like a seed peer,
        // but scoped to the mirrored data source (the field is meaningless
        // otherwise, and a stale list on a direct node must not create dials).
        if matches!(
            config.sui_connector_config.sui_data_source,
            ika_config::node::SuiDataSource::SuiStateMirrored { .. }
        ) {
            ika_network::sui_state_mirror::register_addressed_mirror_peers(
                &p2p_network,
                &config.sui_connector_config.sui_state_mirror_peers,
            );
        }

        let discovery_handle =
            discovery.start(p2p_network.clone(), config.network_key_pair().copy());
        let state_sync_handle = state_sync.start(p2p_network.clone(), is_notifier);

        Ok(P2pComponents {
            p2p_network,
            known_peers,
            discovery_handle,
            state_sync_handle,
            mpc_announcement_relay,
            mpc_data_blob_store,
        })
    }

    async fn construct_validator_components(
        config: NodeConfig,
        state: Arc<AuthorityState>,
        committee: Arc<Committee>,
        epoch_store: Arc<AuthorityPerEpochStore>,
        dwallet_checkpoint_store: Arc<DWalletCheckpointStore>,
        system_checkpoint_store: Arc<SystemCheckpointStore>,
        state_sync_handle: state_sync::Handle,
        connection_monitor_status: Arc<ConnectionMonitorStatus>,
        registry_service: &RegistryService,
        ika_node_metrics: Arc<IkaNodeMetrics>,
        previous_epoch_last_dwallet_checkpoint_sequence_number: u64,
        previous_epoch_last_system_checkpoint_sequence_number: u64,
        validator_metrics: ValidatorModeMetrics,
        sui_data_receivers: SuiDataReceivers,
        noa_dwallet_finalized: Arc<std::sync::atomic::AtomicBool>,
        noa_system_finalized: Arc<std::sync::atomic::AtomicBool>,
        stranded_network_keys: Arc<ArcSwap<HashSet<ObjectID>>>,
        commit_liveness: Option<Arc<commit_liveness_watchdog::CommitLivenessWatchdog>>,
        network_owned_address_signing_key_id: Option<ObjectID>,
    ) -> Result<ValidatorComponents> {
        let mut config_clone = config.clone();
        let consensus_config = config_clone
            .consensus_config
            .as_mut()
            .ok_or_else(|| anyhow!("Validator is missing consensus config"))?;

        let client = Arc::new(UpdatableConsensusClient::new());
        let consensus_adapter = Arc::new(Self::construct_consensus_adapter(
            &committee,
            consensus_config,
            // The epoch store's name, not a startup-minted one: the adapter's
            // committee is this epoch's, and the name basis (BLS below
            // protocol v6, consensus key from v6) is a property of the epoch.
            epoch_store.name,
            connection_monitor_status.clone(),
            &registry_service.default_registry(),
            epoch_store.protocol_config().clone(),
            client.clone(),
        ));

        let consensus_manager = Arc::new(ConsensusManager::new(
            &config,
            consensus_config,
            registry_service,
            client,
        ));

        // This only gets started up once, not on every epoch. (Make call to remove every epoch.)
        let consensus_store_pruner = ConsensusStorePruner::new(
            consensus_manager.get_storage_base_path(),
            epoch_store.epoch(),
            consensus_config.db_retention_epochs(),
            consensus_config.db_pruner_period(),
            &registry_service.default_registry(),
        );

        let ValidatorModeMetrics {
            dwallet_mpc: dwallet_mpc_metrics,
            components:
                ValidatorComponentMetrics {
                    dwallet_checkpoint: dwallet_checkpoint_metrics,
                    system_checkpoint: system_checkpoint_metrics,
                    ika_tx_validator: ika_tx_validator_metrics,
                },
            telemetry: _,
        } = validator_metrics;
        Self::start_epoch_specific_validator_components(
            &config,
            state.clone(),
            consensus_adapter,
            dwallet_checkpoint_store,
            system_checkpoint_store,
            epoch_store,
            state_sync_handle,
            consensus_manager,
            consensus_store_pruner,
            dwallet_checkpoint_metrics,
            dwallet_mpc_metrics,
            system_checkpoint_metrics,
            ika_node_metrics,
            ika_tx_validator_metrics,
            previous_epoch_last_dwallet_checkpoint_sequence_number,
            previous_epoch_last_system_checkpoint_sequence_number,
            sui_data_receivers,
            noa_dwallet_finalized,
            noa_system_finalized,
            stranded_network_keys,
            commit_liveness,
            network_owned_address_signing_key_id,
        )
        .await
    }

    // Already at the workspace's 20-argument threshold before the
    // commit-liveness handle; the handle has to arrive here because this is
    // the single funnel through which consensus (re)starts, and it is what
    // installs the commit sink and releases the boundary hold.
    #[allow(clippy::too_many_arguments)]
    async fn start_epoch_specific_validator_components(
        config: &NodeConfig,
        state: Arc<AuthorityState>,
        consensus_adapter: Arc<ConsensusAdapter>,
        dwallet_checkpoint_store: Arc<DWalletCheckpointStore>,
        system_checkpoint_store: Arc<SystemCheckpointStore>,
        epoch_store: Arc<AuthorityPerEpochStore>,
        state_sync_handle: state_sync::Handle,
        consensus_manager: Arc<ConsensusManager>,
        consensus_store_pruner: ConsensusStorePruner,
        dwallet_checkpoint_metrics: Arc<DWalletCheckpointMetrics>,
        dwallet_mpc_metrics: Arc<DWalletMPCMetrics>,
        system_checkpoint_metrics: Arc<SystemCheckpointMetrics>,
        ika_node_metrics: Arc<IkaNodeMetrics>,
        ika_tx_validator_metrics: Arc<IkaTxValidatorMetrics>,
        previous_epoch_last_dwallet_checkpoint_sequence_number: u64,
        previous_epoch_last_system_checkpoint_sequence_number: u64,
        sui_data_receivers: SuiDataReceivers,
        noa_dwallet_finalized: Arc<std::sync::atomic::AtomicBool>,
        noa_system_finalized: Arc<std::sync::atomic::AtomicBool>,
        stranded_network_keys: Arc<ArcSwap<HashSet<ObjectID>>>,
        commit_liveness: Option<Arc<commit_liveness_watchdog::CommitLivenessWatchdog>>,
        // Resolved by the prepare-then-start barrier from the prior epoch's
        // handoff certificate; the MPC manager takes it as a fixed input.
        network_owned_address_signing_key_id: Option<ObjectID>,
    ) -> Result<ValidatorComponents> {
        dwallet_mpc_metrics.clear_seed_identity_state();
        // Channel for network-owned-address sign requests (sender unused after
        // pipeline→handler migration; receiver still drained by service loop).
        let (
            _network_owned_address_sign_request_sender,
            network_owned_address_sign_request_receiver,
        ) = tokio::sync::mpsc::channel::<NetworkOwnedAddressSignRequest>(
            NETWORK_OWNED_ADDRESS_SIGN_CHANNEL_CAPACITY,
        );
        // Output channel: MPC service sends completed signatures here.
        let (network_owned_address_sign_output_sender, network_owned_address_sign_output_receiver) =
            tokio::sync::mpsc::channel::<NetworkOwnedAddressSignOutput>(
                NETWORK_OWNED_ADDRESS_SIGN_CHANNEL_CAPACITY,
            );

        // Start as true: at epoch start there are no checkpoints to finalize.
        // The service loop will flip to false if checkpoints arrive.
        // There is a brief window where the flag could be stale, but the epoch gate
        // has other conditions (BLS checkpoints, consensus, etc.) that take longer.
        noa_dwallet_finalized.store(true, std::sync::atomic::Ordering::Release);
        noa_system_finalized.store(true, std::sync::atomic::Ordering::Release);

        // Create NOA checkpoint handlers (driven directly by DWalletMPCService).
        let (dwallet_checkpoint_handler, system_checkpoint_handler) = if epoch_store
            .protocol_config()
            .noa_checkpoints()
        {
            use ika_types::noa_checkpoint;

            info!("Creating NOA checkpoint handlers");

            warn!(
                "Using LogOnlyChainSubmitter — NOA checkpoint chain submission is a no-op. \
                       Replace with actual chain submitter for production."
            );
            let dwallet_chain_submitter: Arc<
                dyn NOAChainSubmitter<noa_checkpoint::SuiDWalletCheckpoint>,
            > = Arc::new(LogOnlyChainSubmitter);
            let system_chain_submitter: Arc<
                dyn NOAChainSubmitter<noa_checkpoint::SuiSystemCheckpoint>,
            > = Arc::new(LogOnlyChainSubmitter);

            let dwallet_handler = NOACheckpointHandler::<noa_checkpoint::SuiDWalletCheckpoint>::new(
                dwallet_chain_submitter,
                epoch_store.epoch(),
                vec![],
                noa_dwallet_finalized.clone(),
            );
            let system_handler = NOACheckpointHandler::<noa_checkpoint::SuiSystemCheckpoint>::new(
                system_chain_submitter,
                epoch_store.epoch(),
                vec![],
                noa_system_finalized.clone(),
            );
            (Some(dwallet_handler), Some(system_handler))
        } else {
            info!("NOA checkpoints disabled, skipping NOA checkpoint handlers");
            (None, None)
        };

        // Subscribed BEFORE `ConsensusManager::start` is spawned below, so the
        // signal cannot be published into an empty subscriber set. Both
        // checkpoint builders hold one, so neither builds — and therefore
        // neither submits a signature — before consensus is accepting them.
        let dwallet_checkpoint_replay_waiter = consensus_manager.replay_waiter();
        let system_checkpoint_replay_waiter = consensus_manager.replay_waiter();

        let bls_dwallet = Self::start_dwallet_checkpoint_service(
            config,
            consensus_adapter.clone(),
            dwallet_checkpoint_store,
            epoch_store.clone(),
            state.clone(),
            state_sync_handle.clone(),
            dwallet_checkpoint_metrics.clone(),
            previous_epoch_last_dwallet_checkpoint_sequence_number,
            dwallet_checkpoint_replay_waiter,
        );
        let (checkpoint_service, checkpoint_service_tasks): (
            Option<Arc<DWalletCheckpointService>>,
            JoinSet<()>,
        ) = match bls_dwallet {
            Some((svc, tasks)) => (Some(svc), tasks),
            None => (None, JoinSet::new()),
        };

        let bls_system = Self::start_system_checkpoint_service(
            config,
            consensus_adapter.clone(),
            system_checkpoint_store,
            epoch_store.clone(),
            state.clone(),
            state_sync_handle.clone(),
            system_checkpoint_metrics.clone(),
            previous_epoch_last_system_checkpoint_sequence_number,
            system_checkpoint_replay_waiter,
        );
        let (system_checkpoint_service, system_checkpoint_service_tasks): (
            Option<Arc<SystemCheckpointService>>,
            JoinSet<()>,
        ) = match bls_system {
            Some((svc, tasks)) => (Some(svc), tasks),
            None => (None, JoinSet::new()),
        };

        let (dwallet_mpc_service_exit_sender, dwallet_mpc_service_exit_receiver) =
            watch::channel(());
        // The transport's metrics publisher ends with the same epoch as the
        // service it reports on, and on the same signal — but in a task of its
        // own, so a wedged drain cannot take the reporting down with it.
        let transport_metrics_exit_receiver = dwallet_mpc_service_exit_receiver.clone();
        // Per-epoch key verification AND root-seed resolution (#2119). Only a
        // genuine local misconfiguration (wrong network/consensus key, no root
        // seed at all) is fatal here; a seed the network's certificate does
        // not name resolves to a non-participating epoch rather than an abort,
        // because the abort made the documented rotation flow a crashloop.
        //
        // Bounded from here until `DWalletMPCService::new` returns. Both of
        // this epoch's derivations of the MPC key material from the root seed
        // run synchronously in that span, and the first one hung for days on
        // a mainnet validator at the 479→480 boundary. On breach the node
        // exits so its supervisor restarts it; see
        // `reconfig_watchdog::KeyDerivationWatchdog`.
        let key_derivation_watchdog = reconfig_watchdog::KeyDerivationWatchdog::arm(
            ika_node_metrics.reconfig_phase.clone(),
            epoch_store.epoch(),
        );
        let seed_resolution = match DWalletMPCService::verify_validator_keys(&epoch_store, config) {
            Ok(resolution) => resolution,
            Err(e) => {
                error!(error = ?e, "Failed to verify validator keys");
                panic!("Failed to verify validator keys: {e}");
            }
        };
        // Publishes `ika_dwallet_mpc_seed_identity_state` and the epoch's one
        // operator-facing line. Deliberately here, at the per-epoch component
        // start, rather than inside the MPC service: the state has to stay
        // readable when that service is the thing sitting idle.
        seed_resolution.report(&dwallet_mpc_metrics, &epoch_store.name, epoch_store.epoch());

        let dwallet_checkpoint_service_notify: Option<
            Arc<dyn ika_core::dwallet_checkpoints::DWalletCheckpointServiceNotify + Send + Sync>,
        > = checkpoint_service.clone().map(|svc| {
            svc as Arc<
                dyn ika_core::dwallet_checkpoints::DWalletCheckpointServiceNotify + Send + Sync,
            >
        });

        // The bounded channel that carries every consensus round from the
        // fold to the MPC drain. Installed on the epoch store BEFORE consensus
        // starts (which happens further down, and only after this function
        // returns), so no commit is ever folded without a receiver attached.
        // Attached is not the same as consuming: the boot replay folds into
        // this channel before consensus starts, so the service consumes from
        // it while the replay runs — see
        // `DWalletMPCService::drain_while_replaying`, which is what keeps a
        // replay longer than the capacity from parking forever.
        // Shared with the commit-liveness watchdog: while the fold is parked
        // on this channel it is holding a commit, not missing one, so the
        // watchdog must hold its clock rather than read the pause as
        // isolation.
        let fold_blocked = commit_liveness
            .as_ref()
            .map(|watchdog| watchdog.fold_blocked_flag())
            .unwrap_or_default();
        let (round_sender, round_receiver) = ika_core::authority::round_transport::round_transport(
            ika_core::authority::round_transport::DEFAULT_ROUND_CHANNEL_CAPACITY,
            fold_blocked,
        );
        epoch_store.install_round_transport(round_sender);

        let mut dwallet_mpc_service = DWalletMPCService::new(
            epoch_store.clone(),
            round_receiver,
            dwallet_mpc_service_exit_receiver,
            EpochStoreSubmitToConsensus::new(epoch_store.clone(), consensus_adapter.clone()),
            config.clone(),
            dwallet_checkpoint_service_notify,
            dwallet_mpc_metrics.clone(),
            state.clone(),
            sui_data_receivers,
            epoch_store.name,
            epoch_store.epoch(),
            epoch_store.committee().clone(),
            epoch_store.protocol_config().clone(),
            network_owned_address_sign_request_receiver,
            network_owned_address_sign_output_sender,
            network_owned_address_sign_output_receiver,
            dwallet_checkpoint_handler,
            system_checkpoint_handler,
            stranded_network_keys,
            &seed_resolution,
            network_owned_address_signing_key_id,
        );
        key_derivation_watchdog.disarm();

        // create a new map that gets injected into both the consensus handler and the consensus adapter
        // the consensus handler will write values forwarded from consensus, and the consensus adapter
        // will read the values to make decisions about which validator submits a transaction to consensus
        let low_scoring_authorities = Arc::new(ArcSwap::new(Arc::new(HashMap::new())));

        consensus_adapter.swap_low_scoring_authorities(low_scoring_authorities.clone());

        let throughput_calculator = Arc::new(ConsensusThroughputCalculator::new(
            None,
            state.metrics.clone(),
        ));

        let throughput_profiler = Arc::new(ConsensusThroughputProfiler::new(
            throughput_calculator.clone(),
            None,
            None,
            state.metrics.clone(),
            ThroughputProfileRanges::from_chain(epoch_store.get_chain_identifier()),
        ));

        consensus_adapter.swap_throughput_profiler(throughput_profiler);

        let consensus_handler_initializer = ConsensusHandlerInitializer::new(
            state.clone(),
            checkpoint_service.clone(),
            system_checkpoint_service.clone(),
            epoch_store.clone(),
            low_scoring_authorities,
            throughput_calculator,
            // The commit path feeds the liveness clock. The handler is
            // rebuilt every epoch; the sink behind it is not, which is what
            // makes the gap ACROSS a boundary measurable.
            commit_liveness.clone().map(|watchdog| {
                watchdog as Arc<dyn ika_core::consensus_handler::ConsensusCommitSink>
            }),
        );

        // Complete the inherited public parameters, AHE decryption shares,
        // and VSS caches before even the first replayed round is consumed.
        dwallet_mpc_service.prepare_epoch().await?;

        // The watchdog's evidence about its peers (advancing without us, not
        // answering us, or halted) comes from this manager's consensus
        // instance. Weak, because the manager's handler already holds the
        // watchdog as its commit sink, and a node that leaves the committee
        // drops the manager.
        if let Some(watchdog) = &commit_liveness {
            let consensus_manager = Arc::downgrade(&consensus_manager);
            watchdog.watch_peers(Box::new(move || {
                consensus_manager.upgrade()?.peer_progress()
            }));
        }

        info!("Starting consensus manager asynchronously");

        // Spawn consensus startup asynchronously to avoid blocking other components
        tokio::spawn({
            let config = config.clone();
            let epoch_store = epoch_store.clone();
            let dwallet_ckpt_notify: Option<
                Arc<
                    dyn ika_core::dwallet_checkpoints::DWalletCheckpointServiceNotify + Send + Sync,
                >,
            > = checkpoint_service.clone().map(|svc| svc as _);
            let system_ckpt_notify: Option<
                Arc<dyn ika_core::system_checkpoints::SystemCheckpointServiceNotify + Send + Sync>,
            > = system_checkpoint_service.clone().map(|svc| svc as _);
            let sui_tx_validator = IkaTxValidator::new(
                state.clone(),
                consensus_adapter.clone(),
                dwallet_ckpt_notify,
                system_ckpt_notify,
                ika_tx_validator_metrics.clone(),
            );
            let consensus_manager = consensus_manager.clone();
            let commit_liveness = commit_liveness.clone();
            async move {
                consensus_manager
                    .start(
                        &config,
                        epoch_store,
                        consensus_handler_initializer,
                        sui_tx_validator,
                    )
                    .await;
                // Consensus is running again, so the hold taken when it was
                // torn down is released here and not a line earlier: the
                // window this skips over — the handoff barrier and the
                // manager's own startup — is legitimately long, while
                // everything after it is exactly where a mesh join that
                // silently establishes no subscriptions has to be caught.
                if let Some(watchdog) = &commit_liveness {
                    watchdog.consensus_started();
                }
            }
        });
        let replay_waiter = consensus_manager.replay_waiter();

        // The round transport's depth and blocked figures are published from a
        // task of their own, NOT from the drain: they exist to report a drain
        // that stopped consuming, and a publisher inside that drain goes
        // silent in exactly that case.
        let transport_publisher_metrics = dwallet_mpc_metrics.clone();
        let transport_publisher_epoch_store = epoch_store.clone();
        spawn_monitored_task!(DWalletMPCService::publish_round_transport_metrics(
            transport_publisher_epoch_store,
            transport_publisher_metrics,
            transport_metrics_exit_receiver,
        ));

        // Spawn the dWallet MPC Service now that we are done with bootstrapping both
        // from storage and from the consensus.
        spawn_monitored_task!(dwallet_mpc_service.spawn(replay_waiter));

        Ok(ValidatorComponents {
            consensus_manager,
            consensus_store_pruner,
            consensus_adapter,
            checkpoint_service_tasks,
            system_checkpoint_service_tasks,
            checkpoint_metrics: dwallet_checkpoint_metrics,
            system_checkpoint_metrics,
            ika_tx_validator_metrics,
            dwallet_mpc_metrics,
            dwallet_mpc_service_exit: dwallet_mpc_service_exit_sender,
        })
    }

    fn start_dwallet_checkpoint_service(
        config: &NodeConfig,
        consensus_adapter: Arc<ConsensusAdapter>,
        dwallet_checkpoint_store: Arc<DWalletCheckpointStore>,
        epoch_store: Arc<AuthorityPerEpochStore>,
        state: Arc<AuthorityState>,
        state_sync_handle: state_sync::Handle,
        checkpoint_metrics: Arc<DWalletCheckpointMetrics>,
        previous_epoch_last_dwallet_checkpoint_sequence_number: u64,
        replay_waiter: ReplayWaiter,
    ) -> Option<(Arc<DWalletCheckpointService>, JoinSet<()>)> {
        if !epoch_store.protocol_config().bls_checkpoints() {
            info!("BLS checkpoints disabled, skipping DWallet checkpoint service");
            return None;
        }

        let epoch_start_timestamp_ms = epoch_store.epoch_start_state().epoch_start_timestamp_ms();
        let epoch_duration_ms = epoch_store.epoch_start_state().epoch_duration_ms();

        debug!(
            "Starting checkpoint service with epoch start timestamp {}
            and epoch duration {}",
            epoch_start_timestamp_ms, epoch_duration_ms
        );

        let checkpoint_output: Box<dyn DWalletCheckpointOutputTrait> =
            Box::new(SubmitDWalletCheckpointToConsensus {
                sender: consensus_adapter,
                signer: state.secret.clone(),
                authority: config.authority_name(),
                metrics: checkpoint_metrics.clone(),
            });

        let certified_checkpoint_output: Option<Box<dyn CertifiedDWalletCheckpointMessageOutput>> =
            Some(Box::new(SendDWalletCheckpointToStateSync::new(
                state_sync_handle,
            )));

        let max_tx_per_checkpoint = max_tx_per_checkpoint(epoch_store.protocol_config());
        let max_dwallet_checkpoint_size_bytes = epoch_store
            .protocol_config()
            .max_dwallet_checkpoint_size_bytes()
            as usize;

        Some(DWalletCheckpointService::spawn(
            state.clone(),
            dwallet_checkpoint_store,
            epoch_store,
            checkpoint_output,
            certified_checkpoint_output,
            checkpoint_metrics,
            max_tx_per_checkpoint,
            max_dwallet_checkpoint_size_bytes,
            previous_epoch_last_dwallet_checkpoint_sequence_number,
            replay_waiter,
        ))
    }

    fn start_system_checkpoint_service(
        config: &NodeConfig,
        consensus_adapter: Arc<ConsensusAdapter>,
        system_checkpoint_store: Arc<SystemCheckpointStore>,
        epoch_store: Arc<AuthorityPerEpochStore>,
        state: Arc<AuthorityState>,
        state_sync_handle: state_sync::Handle,
        system_checkpoint_metrics: Arc<SystemCheckpointMetrics>,
        previous_epoch_last_system_checkpoint_sequence_number: u64,
        replay_waiter: ReplayWaiter,
    ) -> Option<(Arc<SystemCheckpointService>, JoinSet<()>)> {
        if !epoch_store.protocol_config().bls_checkpoints() {
            info!("BLS checkpoints disabled, skipping System checkpoint service");
            return None;
        }

        let epoch_start_timestamp_ms = epoch_store.epoch_start_state().epoch_start_timestamp_ms();
        let epoch_duration_ms = epoch_store.epoch_start_state().epoch_duration_ms();

        debug!(
            "Starting system_checkpoint service with epoch start timestamp {}
            and epoch duration {}",
            epoch_start_timestamp_ms, epoch_duration_ms
        );

        let system_checkpoint_output: Box<dyn SystemCheckpointOutputTrait> =
            Box::new(SubmitSystemCheckpointToConsensus {
                sender: consensus_adapter,
                signer: state.secret.clone(),
                authority: config.authority_name(),
                metrics: system_checkpoint_metrics.clone(),
            });

        let certified_system_checkpoint_output: Option<Box<dyn CertifiedSystemCheckpointOutput>> =
            Some(Box::new(SendSystemCheckpointToStateSync::new(
                state_sync_handle,
            )));

        let max_tx_per_system_checkpoint = epoch_store
            .protocol_config()
            .max_messages_per_system_checkpoint();
        let max_system_checkpoint_size_bytes = epoch_store
            .protocol_config()
            .max_system_checkpoint_size_bytes()
            as usize;

        Some(SystemCheckpointService::spawn(
            state.clone(),
            system_checkpoint_store,
            epoch_store,
            system_checkpoint_output,
            certified_system_checkpoint_output,
            system_checkpoint_metrics,
            max_tx_per_system_checkpoint as usize,
            max_system_checkpoint_size_bytes,
            previous_epoch_last_system_checkpoint_sequence_number,
            replay_waiter,
        ))
    }

    fn construct_consensus_adapter(
        committee: &Committee,
        consensus_config: &ConsensusConfig,
        authority: AuthorityName,
        connection_monitor_status: Arc<ConnectionMonitorStatus>,
        prometheus_registry: &Registry,
        protocol_config: ProtocolConfig,
        consensus_client: Arc<dyn ConsensusClient>,
    ) -> ConsensusAdapter {
        let ca_metrics = ConsensusAdapterMetrics::new(prometheus_registry);
        // The consensus adapter allows the authority to send user certificates through consensus.

        ConsensusAdapter::new(
            consensus_client,
            authority,
            connection_monitor_status,
            consensus_config.max_pending_transactions(),
            consensus_config.max_pending_transactions() * 2 / committee.num_members(),
            consensus_config.max_submit_position,
            consensus_config.submit_delay_step_override(),
            ca_metrics,
            protocol_config,
        )
    }

    pub fn state(&self) -> Arc<AuthorityState> {
        self.state.clone()
    }

    pub fn clone_committee_store(&self) -> Arc<CommitteeStore> {
        self.state.committee_store().clone()
    }

    /// This function awaits the completion of checkpoint execution of the current epoch,
    /// after which it initiates reconfiguration of the entire system.
    pub async fn monitor_reconfiguration(
        self: Arc<Self>,
        sui_client: Arc<SuiConnectorClient>,
        // `None` outside validator mode; the branch that consumes it runs
        // only when this process may take up validator duties.
        validator_metrics: Option<ValidatorModeMetrics>,
        sui_data_receivers: SuiDataReceivers,
    ) -> Result<()> {
        loop {
            let run_with_range = self.config.run_with_range;

            let cur_epoch_store = self.state.load_epoch_store_one_call_per_task();

            let config = cur_epoch_store.protocol_config();

            // Update the current protocol version metric.
            self.metrics
                .current_protocol_version
                .set(config.version.as_u64() as i64);

            // One-shot per epoch: a capability notification lost to process
            // death before sequencing is never re-sent within the epoch (the
            // consensus adapter persists nothing), leaving this validator's
            // stake out of that epoch's protocol-upgrade tally. Deliberate:
            // any process start re-enters this loop and regenerates the
            // notification with a fresh, higher `generation`, which the
            // `generation >=` guard in `record_capabilities_v1` prefers —
            // regeneration supersedes anything a replay could deliver.
            let transaction =
                ConsensusTransaction::new_capability_notification_v1(AuthorityCapabilitiesV1::new(
                    // MUST be this epoch's name: consensus attributes the
                    // submission under the epoch committee's basis, and
                    // `verify_consensus_transaction` drops a capability whose
                    // `authority` field disagrees with that attribution — a
                    // BLS-basis name here silences every capability vote (and
                    // with it all future upgrades) once the committee is
                    // consensus-key-named.
                    cur_epoch_store.name,
                    cur_epoch_store.get_chain_identifier().chain(),
                    self.config
                        .supported_protocol_versions
                        .expect("Supported versions should be populated")
                        // no need to send digests of versions less than the current version
                        .truncate_below(config.version),
                    vec![],
                    // Note: this is a temp fix, we will handle package upgrades later.
                ));

            if let Some(components) = &*self.validator_components.lock().await {
                info!(?transaction, "submitting capabilities to consensus");
                components
                    .consensus_adapter
                    .submit_to_consensus(&[transaction], &cur_epoch_store)
                    .await?;
            }

            let handoff_signature_sender_handle = if let Some(components) =
                &*self.validator_components.lock().await
            {
                let consensus_keypair = Arc::new(self.config.consensus_key_pair().copy());
                let builders =
                    ika_core::validator_metadata::default_handoff_items_builders(&cur_epoch_store);
                let handoff_sender =
                    ika_core::epoch_tasks::handoff_signature_sender::HandoffSignatureSender::new(
                        Arc::downgrade(&cur_epoch_store),
                        cur_epoch_store.epoch(),
                        Arc::new(components.consensus_adapter.clone()),
                        sui_data_receivers.end_of_publish_receiver.clone(),
                        consensus_keypair,
                        sui_data_receivers.next_epoch_committee_receiver.clone(),
                        sui_data_receivers.network_keys_receiver.clone(),
                        builders,
                    );
                Some(tokio::spawn(async move {
                    handoff_sender.run().await;
                }))
            } else {
                None
            };

            // Producer-side broadcaster: announces this validator's
            // own mpc_data and ready signals so the freeze quorum
            // can be reached. Without it, no validator publishes its
            // mpc_data digest and the off-chain freeze never lands,
            // which leaves the step-14 kickoff gate closed and stalls
            // network DKG / reconfig.
            let mpc_data_announcement_handle = if let Some(components) =
                &*self.validator_components.lock().await
                && let Some(root_seed_kp) = self.config.root_seed_key_pair.as_ref()
            {
                let blob_cache = ika_core::blob_cache::BlobCache::new(
                    self.mpc_data_blob_store.clone(),
                    self.state.perpetual_tables(),
                );
                let sender = ika_core::epoch_tasks::mpc_data_announcement_sender::MpcDataAnnouncementSender::new(
                        Arc::downgrade(&cur_epoch_store),
                        cur_epoch_store.epoch(),
                        cur_epoch_store.name,
                        Arc::new(components.consensus_adapter.clone()),
                        blob_cache,
                        root_seed_kp.root_seed().clone(),
                        // The previous seed is never announced from — the
                        // sender always announces the CURRENT seed's bundle,
                        // which is exactly what gets the rotation certified at
                        // the next boundary. It only lets the per-tick check
                        // tell a post-freeze rotation from a lost seed (#2119).
                        // Read fallibly, like the resolution does: an
                        // unreadable previous seed must never be fatal.
                        self.config
                            .previous_root_seed_key_pair
                            .as_ref()
                            .and_then(|previous| match previous.try_root_seed() {
                                Ok(seed) => Some(seed.clone()),
                                Err(error) => {
                                    warn!(
                                        ?error,
                                        path = ?previous.path(),
                                        "`previous-root-seed-key-pair` could not be read; \
                                         the announcement sender runs without it (it never \
                                         announces from it — only classifies a post-freeze \
                                         rotation)"
                                    );
                                    None
                                }
                            }),
                        // Chain next-epoch committee (pre-assembly) for
                        // the freeze emit-gate — so the freeze waits for
                        // joiners that the assembled committee can't yet
                        // include (see SuiDataReceivers doc).
                        sui_data_receivers.chain_next_epoch_committee_receiver.clone(),
                    );
                let sender = Arc::new(sender);
                Some(tokio::spawn(async move {
                    sender.run().await;
                }))
            } else {
                None
            };

            // Consumer-side fetcher: pulls peer validators' mpc_data
            // blobs from their Anemo `GetMpcDataBlob` endpoint and
            // caches them locally so the off-chain validator-mpc_data
            // assembler can resolve every committee member without a
            // chain read.
            let peer_blob_fetcher_handle = {
                let authority_names_to_peer_ids = cur_epoch_store
                    .epoch_start_state()
                    .get_authority_names_to_peer_ids();
                let blob_cache = ika_core::blob_cache::BlobCache::new(
                    self.mpc_data_blob_store.clone(),
                    self.state.perpetual_tables(),
                );
                let fetcher = ika_core::epoch_tasks::peer_blob_fetcher::PeerBlobFetcher::new(
                    Arc::downgrade(&cur_epoch_store),
                    cur_epoch_store.epoch(),
                    cur_epoch_store.name,
                    blob_cache,
                    self.p2p_network.clone(),
                    authority_names_to_peer_ids,
                    self.metrics.mpc_data_blob_fetch_total.clone(),
                );
                let fetcher = Arc::new(fetcher);
                tokio::spawn(async move {
                    fetcher.run().await;
                })
            };

            // Joiner bootstrap verification: a node that is a validator
            // this epoch (E) but was NOT in the prior committee (E-1) is
            // a true joiner. Its cross-epoch off-chain trust anchor is
            // the E-1 handoff cert (signed by the E-1 committee, pinning
            // the handoff into E). Fetch it from current-committee peers
            // and verify it (epoch-bound, prior committee, next-committee
            // pubkey-set hash).
            //
            // For a VALIDATOR this is now a no-op re-check: every path that
            // starts a validator's epoch components blocks on the
            // prepare-then-start barrier first, and the barrier anchors this
            // same epoch inline, so by the time this task runs the cert is
            // already persisted and the outputs installed — it re-verifies
            // and returns. It is kept because it is NOT redundant off the
            // validator paths: a process that runs this loop without ever
            // constructing validator components — one whose key is in the
            // committee while the process is not in validator mode, or a
            // fullnode following the epoch — never reaches the barrier, and
            // this is what keeps its handoff cert and off-chain network-key
            // overlay populated (and, when its key is in the committee,
            // servable to peers still fetching). The barrier NEVER waits on
            // this task: it runs from inside the epoch's own run loop, which
            // is after the barrier by construction.
            //
            // A contradicted anchor (peers served certs and none verified, or
            // a persisted cert that no longer verifies) halts the node
            // fail-closed, the same as in the barrier; absence alone only
            // warns.
            let joiner_bootstrap_handle = if cur_epoch_store.epoch() >= 1 {
                use ika_core::epoch_tasks::joiner_bootstrap_verifier::{
                    BootstrapOutcome, BootstrapRetryConfig, CertVerifier, JoinerBootstrapVerifier,
                    P2pHandoffCertSource, warn_bootstrap_inputs_unavailable,
                };
                use ika_core::sui_connector::pubkey_provider_updater::fetch_previous_committee;
                use ika_core::validator_metadata::{
                    next_committee_pubkey_set, verify_joiner_bootstrap_cert,
                };
                use ika_types::sui::epoch_start_system::EpochStartSystemTrait;
                let current_epoch = cur_epoch_store.epoch();
                let prior_epoch = current_epoch - 1;
                let self_name = cur_epoch_store.name;
                let prior_committee = match self
                    .state
                    .committee_store()
                    .get_committee(&prior_epoch)
                    .ok()
                    .flatten()
                {
                    Some(committee) => Some(committee),
                    // A true joiner that never observed/persisted the prior
                    // epoch has no local committee for it, so the cross-epoch
                    // trust anchor (and the network-key blob install it gates)
                    // would be skipped — leaving the joiner's off-chain overlay
                    // permanently incomplete and wedging the epoch advance.
                    // Chain-read the prior committee from
                    // `validator_set.previous_committee` (the same source the
                    // bootstrap already chain-reads consensus pubkeys from) so
                    // bootstrap can still run.
                    None => match fetch_previous_committee(&sui_client, prior_epoch).await {
                        Ok(Some(committee)) => {
                            info!(
                                prior_epoch,
                                "prior committee absent locally; chain-read it for joiner \
                                 bootstrap from validator_set.previous_committee"
                            );
                            Some(Arc::new(committee))
                        }
                        Ok(None) => {
                            info!(
                                prior_epoch,
                                "chain holds no committee for the prior epoch — this network's \
                                 first off-chain epoch is the current one, so no handoff cert \
                                 exists for {prior_epoch} and there is nothing to bootstrap"
                            );
                            None
                        }
                        Err(error) => {
                            warn!(
                                ?error,
                                prior_epoch,
                                "failed to chain-read the prior committee for joiner bootstrap"
                            );
                            None
                        }
                    },
                };
                let perpetual = self.state.perpetual_tables();
                // Every validator anchors the new epoch on the prior
                // epoch's handoff cert. A continuing validator that
                // crossed quorum already persisted it during E-1 — that
                // cert is re-verified before it anchors (a persisted cert
                // is never trusted blindly); anyone missing it (a joiner,
                // or a continuing validator that didn't observe quorum)
                // fetches + verifies + persists it here, so the
                // cross-epoch trust anchor is locally available for
                // network-key instantiation.
                let already_have_cert = perpetual
                    .get_certified_handoff_attestation(prior_epoch)
                    .ok()
                    .flatten()
                    .is_some();
                match prior_committee {
                    Some(prior_committee) => {
                        let is_joiner = !prior_committee.authority_exists(&self_name);
                        let expected_next = next_committee_pubkey_set(cur_epoch_store.committee());
                        let peer_ids: Vec<anemo::PeerId> = cur_epoch_store
                            .epoch_start_state()
                            .get_authority_names_to_peer_ids()
                            .into_values()
                            .collect();
                        if already_have_cert {
                            info!(
                                current_epoch,
                                prior_epoch,
                                is_joiner,
                                "anchoring the new epoch on the locally-persisted prior-epoch \
                                 handoff cert (re-verifying it before it anchors)"
                            );
                        } else {
                            info!(
                                current_epoch,
                                prior_epoch,
                                is_joiner,
                                "anchoring the new epoch on the prior-epoch handoff cert \
                                 (not held locally; fetching + verifying from peers)"
                            );
                        }
                        let fetch_network = self.p2p_network.clone();
                        let source_network = self.p2p_network.clone();
                        let fetch_store = cur_epoch_store.clone();
                        let cert_perpetual = perpetual.clone();
                        let fail_closed_shutdown = self.shutdown_channel_tx.clone();
                        let bootstrap_outcomes =
                            self.metrics.joiner_bootstrap_outcomes_total.clone();
                        Some(tokio::spawn(async move {
                            // The prior committee carries every member's
                            // consensus key — continuing members and ones
                            // that departed the active set since signing
                            // (chain-read by object id when the committee was
                            // built) — so it serves as the cert verifier's
                            // consensus-pubkey provider directly.
                            let verify: CertVerifier = Arc::new(move |cert| {
                                verify_joiner_bootstrap_cert(
                                    cert,
                                    prior_epoch,
                                    &prior_committee,
                                    prior_committee.as_ref(),
                                    expected_next.iter().copied(),
                                )
                            });
                            // Defense in depth — same policy as
                            // `prepare_handoff_anchor`: a persisted cert is
                            // ALWAYS re-verified before it anchors, so a
                            // tampered or corrupted local handoff-cert DB
                            // can't silently anchor the epoch. On a verified
                            // persisted cert, (re-)install the outputs it
                            // certifies (idempotent: digests already held
                            // locally skip the fetch) and skip the peer fetch.
                            // (When the cert vanished between the epoch-start
                            // check and this task, fall through to the peer
                            // fetch path below.)
                            if already_have_cert
                                && let Some(persisted) = cert_perpetual
                                    .get_certified_handoff_attestation(prior_epoch)
                                    .ok()
                                    .flatten()
                            {
                                match verify(&persisted) {
                                    Ok(()) => {
                                        let missing_outputs = install_joiner_network_key_outputs(
                                            &persisted,
                                            &fetch_network,
                                            &peer_ids,
                                            &fetch_store,
                                        )
                                        .await;
                                        if !missing_outputs.is_empty() {
                                            warn!(
                                                prior_epoch,
                                                missing_key_ids = ?missing_outputs,
                                                "could not fetch cert-matching network-key \
                                                 outputs for some keys from any peer; the \
                                                 prepare barrier will keep retrying"
                                            );
                                        }
                                        return;
                                    }
                                    Err(e) => {
                                        error!(
                                            prior_epoch,
                                            error = ?e,
                                            "the locally-persisted handoff cert FAILED \
                                             re-verification at epoch start. Only two \
                                             things reach this branch: the cert attests a \
                                             different epoch than the prior epoch \
                                             {prior_epoch} this joiner expected, or its \
                                             signatures do not reach a stake quorum in the \
                                             epoch-{prior_epoch} committee. (A \
                                             next_committee_pubkey_set_hash mismatch does \
                                             NOT — that is advisory and verification \
                                             proceeds past it.) So suspect a tampered or \
                                             corrupted local handoff-cert DB, or a wrong \
                                             view of the committee that signed it. Halting \
                                             the node (fail-closed) rather than anchoring \
                                             the epoch on an unverified cert."
                                        );
                                        let _ = fail_closed_shutdown.send(None);
                                        return;
                                    }
                                }
                            }
                            let source = Arc::new(P2pHandoffCertSource::new(
                                source_network,
                                peer_ids.clone(),
                            ));
                            let verifier = JoinerBootstrapVerifier::new(
                                prior_epoch,
                                source,
                                verify,
                                BootstrapRetryConfig {
                                    retry_interval: Duration::from_secs(10),
                                    max_attempts: 30,
                                },
                            );
                            match verifier.run().await {
                                BootstrapOutcome::Verified(cert) => {
                                    bootstrap_outcomes.with_label_values(&["verified"]).inc();
                                    // Persist the verified anchor so
                                    // network-key instantiation can read
                                    // it locally and this node can serve
                                    // it to peers still fetching.
                                    if let Err(e) = cert_perpetual
                                        .insert_certified_handoff_attestation(prior_epoch, &cert)
                                    {
                                        warn!(
                                            error = ?e,
                                            prior_epoch,
                                            "failed to persist bootstrap handoff cert"
                                        );
                                    }
                                    let missing_outputs = install_joiner_network_key_outputs(
                                        &cert,
                                        &fetch_network,
                                        &peer_ids,
                                        &fetch_store,
                                    )
                                    .await;
                                    if !missing_outputs.is_empty() {
                                        // One summary warn for the one-shot
                                        // bootstrap path (the per-key fetch
                                        // failures inside log at debug); the
                                        // prepare barrier keeps retrying.
                                        warn!(
                                            prior_epoch,
                                            missing_key_ids = ?missing_outputs,
                                            "joiner bootstrap could not fetch cert-matching \
                                             network-key outputs for some keys from any peer; \
                                             the prepare barrier will keep retrying"
                                        );
                                    }
                                }
                                BootstrapOutcome::Rejected => {
                                    bootstrap_outcomes.with_label_values(&["rejected"]).inc();
                                    // Fail-closed: peers served certs but
                                    // NONE verified against the prior
                                    // committee — a genuine cross-epoch
                                    // trust-anchor mismatch (a wrong
                                    // prior-committee view, or every
                                    // reachable peer serving certs for the
                                    // wrong committee — a possible eclipse).
                                    // A single bad peer can't cause this
                                    // (every peer is tried each round), so
                                    // refuse to participate on a broken
                                    // anchor: halt the node so an operator
                                    // investigates instead of silently
                                    // limping without a verified handoff.
                                    error!(
                                        prior_epoch,
                                        "cross-epoch bootstrap trust anchor REJECTED — \
                                         halting the node (fail-closed). Investigate a wrong \
                                         prior-committee view or peers serving certs for the \
                                         wrong committee (possible eclipse)."
                                    );
                                    let _ = fail_closed_shutdown.send(None);
                                }
                                // The attempt budget was exhausted with no peer
                                // serving a cert. Usually propagation lag (the
                                // anchor is merely unconfirmed, not
                                // contradicted) — but it is ALSO the visible
                                // symptom of #1736: if the epoch closed without a
                                // handoff-cert quorum the cert was minted on NO
                                // validator and will never become available, so
                                // this epoch stalls at the prepare-then-start
                                // barrier. Surface it loudly (alertable) instead
                                // of silently benign so an operator can tell lag
                                // from a missing cert.
                                BootstrapOutcome::Unavailable => {
                                    bootstrap_outcomes.with_label_values(&["unavailable"]).inc();
                                    warn!(
                                        prior_epoch,
                                        "cross-epoch bootstrap obtained no handoff cert from any \
                                         peer within the attempt budget — likely propagation lag, \
                                         but if it persists the cert may have been minted on no \
                                         validator (epoch closed without a handoff-cert quorum, \
                                         #1736) and this epoch will stall at the prepare-then-start \
                                         barrier"
                                    );
                                }
                            }
                        }))
                    }
                    None => {
                        warn_bootstrap_inputs_unavailable(
                            prior_epoch,
                            "prior committee not in committee store",
                        );
                        None
                    }
                }
            } else {
                None
            };

            // Installs a `JoinerPubkeyProvider` derived from the
            // next-epoch committee so the per-epoch store accepts
            // next-epoch (joiner) `ValidatorMpcDataAnnouncement`s
            // instead of silently dropping them.
            let joiner_pubkey_updater_handle = {
                let updater = ika_core::sui_connector::pubkey_provider_updater::PubkeyProviderUpdater::new_for_next_epoch_committee(
                        Arc::downgrade(&cur_epoch_store),
                        cur_epoch_store.epoch(),
                        sui_client.clone(),
                    );
                let updater = Arc::new(updater);
                tokio::spawn(async move {
                    updater.run().await;
                })
            };

            // Install the off-chain blob overlay so the network-
            // keys sync task prefers locally-cached DKG /
            // reconfiguration output bytes (populated by the
            // producer cache) over the chain blobs. Replaces the
            // previous-epoch installation (if any); the `Weak`
            // adapter naturally expires when the per-epoch store
            // drops.
            self.sui_connector_service
                .install_network_key_blob_source(Box::new(
                    ika_core::validator_metadata::EpochStoreBlobSource::new(Arc::downgrade(
                        &cur_epoch_store,
                    )),
                ));

            // Install the off-chain validator-mpc_data assembler so
            // `sync_next_committee` builds the next `Committee`'s
            // class_groups_public_keys_and_proofs from validators'
            // own `mpc_data` announcements + the perpetual blob
            // store. There is NO chain fallback: an `Incomplete`
            // off-chain set makes the sync loop retry on the next
            // tick, and since #2119 no chain read contributes
            // validator key material at all.
            self.sui_connector_service.install_mpc_data_source(Box::new(
                ika_core::validator_metadata::EpochStoreMpcDataSource::new(
                    Arc::downgrade(&cur_epoch_store),
                    self.state.perpetual_tables(),
                ),
            ));

            // Install the joiner-announcement relay impl on the
            // Anemo `SubmitMpcDataAnnouncement` server so a peer
            // joiner's announcement gets verified locally and
            // forwarded into consensus instead of being rejected
            // with "relay not installed".
            if let Some(components) = &*self.validator_components.lock().await {
                self.mpc_announcement_relay.install(Box::new(
                    ika_core::epoch_tasks::announcement_relay::ConsensusBackedAnnouncementRelay::new(
                        Arc::downgrade(&cur_epoch_store),
                        Arc::new(components.consensus_adapter.clone()),
                        ika_core::blob_cache::BlobCache::new(
                            self.mpc_data_blob_store.clone(),
                            self.state.perpetual_tables(),
                        ),
                    ),
                ));
            }

            let stop_condition = self
                .sui_connector_service
                .run_epoch(cur_epoch_store.epoch(), run_with_range)
                .await;

            let (latest_system_state, epoch_start_system_state) = match stop_condition {
                StopReason::EpochComplete(latest_system_state, epoch_start_system_state) => {
                    info!(
                        epoch_number=?latest_system_state.epoch(),
                        "Epoch completed, switching to the next epoch"
                    );
                    (latest_system_state, epoch_start_system_state)
                }
                StopReason::RunWithRangeCondition => {
                    IkaNode::shutdown(&self).await;
                    self.shutdown_channel_tx
                        .send(run_with_range)
                        .expect("RunWithRangeCondition met but failed to send shutdown message");
                    return Ok(());
                }
            };
            handoff_signature_sender_handle.map(|handle| {
                handle.abort();
                Some(())
            });
            mpc_data_announcement_handle.map(|handle| {
                handle.abort();
                Some(())
            });
            joiner_pubkey_updater_handle.abort();
            peer_blob_fetcher_handle.abort();
            joiner_bootstrap_handle.map(|handle| {
                handle.abort();
                Some(())
            });

            if let Err(err) = self.end_of_epoch_channel.send(*latest_system_state)
                && self.state.is_fullnode(&cur_epoch_store)
            {
                warn!(
                    "Failed to send the end-of-epoch notification to subscriber: {:?}",
                    err
                );
            }
            let (_, dwallet_coordinator_inner) =
                sui_client.must_get_dwallet_coordinator_inner().await;
            let DWalletCoordinatorInner::V1(dwallet_coordinator_inner) = dwallet_coordinator_inner;
            let previous_epoch_last_checkpoint_sequence_number =
                dwallet_coordinator_inner.previous_epoch_last_checkpoint_sequence_number;

            let (_, system_inner) = sui_client.must_get_system_inner_object().await;
            let previous_epoch_last_system_checkpoint_sequence_number =
                system_inner.previous_epoch_last_checkpoint_sequence_number();

            let next_epoch_committee = epoch_start_system_state.get_ika_committee();
            let next_epoch = next_epoch_committee.epoch();
            assert_eq!(cur_epoch_store.epoch() + 1, next_epoch);

            info!(
                next_epoch,
                "Finished executing all checkpoints in the epoch. About to reconfigure the system."
            );

            fail_point_async!("reconfig_delay");

            // We save the connection monitor status map regardless of validator / fullnode status
            // so that we don't need to restart the connection monitor every epoch.
            // Update the mappings that will be used by the consensus adapter if it exists or is
            // about to be created.
            let authority_names_to_peer_ids =
                epoch_start_system_state.get_authority_names_to_peer_ids();
            self.connection_monitor_status
                .update_mapping_for_epoch(authority_names_to_peer_ids);

            cur_epoch_store.record_epoch_reconfig_start_time_metric();

            let _ = send_trusted_peer_change(
                &self.config,
                &self.trusted_peer_change_tx,
                &epoch_start_system_state,
            );

            // The following code handles 4 different cases, depending on whether the node
            // was a validator in the previous epoch
            // and whether the node is a validator
            // in the new epoch.
            let new_validator_components = if let Some(ValidatorComponents {
                consensus_manager,
                consensus_store_pruner,
                consensus_adapter,
                mut checkpoint_service_tasks,
                mut system_checkpoint_service_tasks,
                checkpoint_metrics,
                system_checkpoint_metrics,
                ika_tx_validator_metrics,
                dwallet_mpc_metrics,
                dwallet_mpc_service_exit,
            }) = self.validator_components.lock().await.take()
            {
                info!("Reconfiguring the validator.");
                // Consensus subscriptions die in this window and only come
                // back when the new epoch's components start, so a hang
                // anywhere in it is a permanent, silent consensus-dead node.
                let watchdog = reconfig_watchdog::ReconfigWatchdog::arm(
                    self.metrics.reconfig_phase.clone(),
                    next_epoch,
                );
                // The commit-liveness clock covers the window this one does
                // not, so it must not run while consensus is legitimately
                // gone: held here, released when consensus is running again
                // (`start_epoch_specific_validator_components`). A node that
                // leaves the committee never releases it, which is how the
                // watchdog stays off a node that correctly has no consensus.
                if let Some(commit_liveness) = &self.commit_liveness {
                    commit_liveness.consensus_stopped();
                }
                // Cancel the old dwallet checkpoint service & system checkpoint service tasks.
                // Waiting for checkpoint builder to finish gracefully is not possible, because it
                // may wait on transactions while consensus on peers have already shut down.
                checkpoint_service_tasks.abort_all();
                system_checkpoint_service_tasks.abort_all();

                if let Err(err) = dwallet_mpc_service_exit.send(()) {
                    warn!(error=?err, "failed to send exit signal to dwallet mpc service");
                }
                drop(dwallet_mpc_service_exit);

                while let Some(result) = checkpoint_service_tasks.join_next().await {
                    if let Err(err) = result {
                        if err.is_panic() {
                            std::panic::resume_unwind(err.into_panic());
                        }
                        warn!(error=?err, "error in checkpoint service task");
                    }
                }
                info!("DWallet checkpoint service has shut down.");

                while let Some(result) = system_checkpoint_service_tasks.join_next().await {
                    if let Err(err) = result {
                        if err.is_panic() {
                            std::panic::resume_unwind(err.into_panic());
                        }
                        warn!("Error in system_checkpoint service task: {:?}", err);
                    }
                }
                info!("System checkpoint service was shut down");

                watchdog.phase(reconfig_watchdog::phase::CONSENSUS_SHUTDOWN);
                consensus_manager.shutdown().await;
                info!("Consensus was shut down");

                watchdog.phase(reconfig_watchdog::phase::RECONFIGURE_STATE);
                let new_epoch_store = self
                    .reconfigure_state(
                        &cur_epoch_store,
                        next_epoch_committee.clone(),
                        epoch_start_system_state,
                    )
                    .await;
                info!("Epoch store finished reconfiguration.");

                watchdog.phase(reconfig_watchdog::phase::CONSENSUS_STORE_PRUNE);
                consensus_store_pruner.prune(next_epoch).await;
                // The prepare-then-start barrier below can legitimately
                // block for minutes and carries its own gauge, retry counter
                // and alert, so the watchdog's coverage ends here.
                watchdog.disarm();

                // Prepare-then-start barrier. Block here until the full
                // verified handoff data for the epoch we are entering is
                // locally present, THEN start the epoch's MPC components.
                // Otherwise the components start while network-key handoff
                // data is still arriving asynchronously, and epoch-N sign
                // rounds run against STALE (epoch N-1) network-key shares,
                // failing with `FailedToAdvanceMPC(InvalidParameters)`.
                //
                // Readiness is decided off the verified handoff cert + this
                // validator's local reconfiguration-output digest slice (see
                // `wait_for_handoff_data_ready`), so the barrier needs no
                // blob-source overlay pre-install here — the per-iteration
                // install (~line 1991) handles the syncer overlay in the
                // next loop iteration as before.
                //
                // Only a validator in the NEW epoch needs the handoff data,
                // so only it prepares. A node leaving the committee
                // (validator last epoch, not this one) must not block on
                // handoff data it will never use.
                let network_owned_address_signing_key_id =
                    if self.state.is_validator(&new_epoch_store) {
                        match wait_for_handoff_data_ready(
                            &HandoffBarrierContext::from_node(
                                &self,
                                sui_data_receivers.network_keys_receiver.clone(),
                            ),
                            cur_epoch_store.epoch(),
                            // The epoch we are leaving IS the anchor epoch,
                            // so its committee is in hand.
                            &AnchorCommittee::Held(cur_epoch_store.committee().clone()),
                            &epoch_peer_ids(&cur_epoch_store),
                            &new_epoch_store,
                        )
                        .await
                        {
                            HandoffBarrierOutcome::Ready {
                                network_owned_address_signing_key_id,
                            } => network_owned_address_signing_key_id,
                            // The cross-epoch anchor is contradicted and the node
                            // has been signalled to halt (the barrier logged why).
                            // Leave the reconfiguration loop instead of starting
                            // the epoch's components on it — consensus is already
                            // torn down at this point, so the node is deliberately
                            // inert from here.
                            //
                            // Matched as "not Ready" rather than on the
                            // contradicted variant alone so no future outcome can
                            // start the epoch by default. Only that variant is
                            // reachable here: the anchor committee is HELD (the
                            // outgoing store's own), so the resolution this arm's
                            // sibling reports on cannot fail.
                            _ => {
                                error!(
                                    next_epoch,
                                    "prepare-then-start: the cross-epoch anchor for epoch \
                                 {next_epoch} is CONTRADICTED; refusing to enter the epoch and \
                                 leaving the reconfiguration loop with consensus down. The node \
                                 has been signalled to shut down (the barrier logged which \
                                 contradiction)."
                                );
                                return Ok(());
                            }
                        }
                    } else {
                        None
                    };

                if self.state.is_validator(&new_epoch_store) {
                    // Only restart consensus if this node is still a validator in the new epoch.
                    Some(
                        Self::start_epoch_specific_validator_components(
                            &self.config,
                            self.state.clone(),
                            consensus_adapter,
                            self.dwallet_checkpoint_store.clone(),
                            self.system_checkpoint_store.clone(),
                            new_epoch_store.clone(),
                            self.state_sync_handle.clone(),
                            consensus_manager,
                            consensus_store_pruner,
                            checkpoint_metrics,
                            dwallet_mpc_metrics,
                            system_checkpoint_metrics,
                            self.metrics.clone(),
                            ika_tx_validator_metrics,
                            previous_epoch_last_checkpoint_sequence_number,
                            previous_epoch_last_system_checkpoint_sequence_number,
                            sui_data_receivers.clone(),
                            self.noa_dwallet_finalized.clone(),
                            self.noa_system_finalized.clone(),
                            self.stranded_network_keys.clone(),
                            self.commit_liveness.clone(),
                            network_owned_address_signing_key_id,
                        )
                        .await?,
                    )
                } else {
                    info!("This node is no longer a validator after reconfiguration");
                    None
                }
            } else {
                // No consensus to tear down here, but reconfigure_state
                // crosses the same unbounded awaits; a fullnode parked in
                // them silently stops following epochs.
                let watchdog = reconfig_watchdog::ReconfigWatchdog::arm(
                    self.metrics.reconfig_phase.clone(),
                    next_epoch,
                );
                watchdog.phase(reconfig_watchdog::phase::RECONFIGURE_STATE);
                let new_epoch_store = self
                    .reconfigure_state(
                        &cur_epoch_store,
                        next_epoch_committee.clone(),
                        epoch_start_system_state,
                    )
                    .await;
                watchdog.disarm();

                let is_committee_member = self.state.is_validator(&new_epoch_store);
                if is_committee_member && !self.mode.is_validator() {
                    warn!(
                        mode = %self.mode,
                        epoch = new_epoch_store.epoch(),
                        "This node's protocol key entered the committee, but the process is not \
                         running in validator mode; validator duties will not start"
                    );
                }

                if self.mode.is_validator() && is_committee_member {
                    info!("Promoting the node from fullnode to validator, starting grpc server");

                    // Prepare-then-start barrier, same contract as the
                    // continuing-validator seam above: a node promoted INTO
                    // the committee needs the epoch's verified handoff data
                    // before its MPC components exist, and it is the node
                    // LEAST likely to already hold it — it computed none of
                    // the outputs itself. The epoch it is leaving is the
                    // anchor epoch even though this node was not in that
                    // committee: the store still carries the committee the
                    // cert was signed by and the peers that serve it.
                    let network_owned_address_signing_key_id = match wait_for_handoff_data_ready(
                        &HandoffBarrierContext::from_node(
                            &self,
                            sui_data_receivers.network_keys_receiver.clone(),
                        ),
                        cur_epoch_store.epoch(),
                        &AnchorCommittee::Held(cur_epoch_store.committee().clone()),
                        &epoch_peer_ids(&cur_epoch_store),
                        &new_epoch_store,
                    )
                    .await
                    {
                        HandoffBarrierOutcome::Ready {
                            network_owned_address_signing_key_id,
                        } => network_owned_address_signing_key_id,
                        // Matched as "not Ready" for the same reason as the
                        // continuing-validator seam above.
                        _ => {
                            error!(
                                next_epoch,
                                "prepare-then-start: the cross-epoch anchor for epoch \
                                 {next_epoch} is CONTRADICTED; refusing to promote this node \
                                 into that committee and leaving the reconfiguration loop. The \
                                 node has been signalled to shut down (the barrier logged which \
                                 contradiction)."
                            );
                            return Ok(());
                        }
                    };

                    Some(
                        Self::construct_validator_components(
                            self.config.clone(),
                            self.state.clone(),
                            Arc::new(next_epoch_committee.clone()),
                            new_epoch_store.clone(),
                            self.dwallet_checkpoint_store.clone(),
                            self.system_checkpoint_store.clone(),
                            self.state_sync_handle.clone(),
                            self.connection_monitor_status.clone(),
                            &self.registry_service,
                            self.metrics.clone(),
                            previous_epoch_last_checkpoint_sequence_number,
                            previous_epoch_last_system_checkpoint_sequence_number,
                            validator_metrics
                                .clone()
                                .expect("validator mode registers the validator metric families"),
                            sui_data_receivers.clone(),
                            self.noa_dwallet_finalized.clone(),
                            self.noa_system_finalized.clone(),
                            self.stranded_network_keys.clone(),
                            self.commit_liveness.clone(),
                            network_owned_address_signing_key_id,
                        )
                        .await?,
                    )
                } else {
                    None
                }
            };
            {
                let mut components = self.validator_components.lock().await;
                // Leaving the committee (or never in it): zero the
                // seed-identity state gauge. It is a one-hot SET once per
                // epoch from the per-epoch validator start and written
                // nowhere else, so without this a departing validator keeps
                // exporting its last state for the life of the process — and
                // an `awaiting_certification == 1` alert would fire forever
                // against a node that no longer has an epoch to participate
                // in. The children stay present at 0 so "healthy" remains
                // distinguishable from "not scraped".
                if new_validator_components.is_none()
                    && let Some(outgoing) = components.as_ref()
                {
                    outgoing.dwallet_mpc_metrics.clear_seed_identity_state();
                }
                *components = new_validator_components;
            }
            // Force releasing the current epoch store DB handle, because the
            // Arc<AuthorityPerEpochStore> may linger.
            cur_epoch_store.release_db_handles();

            // Only after the handles release is dropping epoch dirs safe in
            // every configuration; with the default retention (>0) the
            // pruned dirs are older still.
            self.authority_store_pruner.prune(next_epoch).await;

            info!("Reconfiguration finished, sending exit signal");
        }
    }

    async fn shutdown(&self) {
        if let Some(validator_components) = &*self.validator_components.lock().await {
            validator_components.consensus_manager.shutdown().await;
        }
    }

    async fn reconfigure_state(
        &self,
        cur_epoch_store: &AuthorityPerEpochStore,
        next_epoch_committee: Committee,
        next_epoch_start_system_state: EpochStartSystem,
    ) -> Arc<AuthorityPerEpochStore> {
        let next_epoch = next_epoch_committee.epoch();

        let epoch_start_configuration = EpochStartConfiguration::new(next_epoch_start_system_state)
            .expect("EpochStartConfiguration construction cannot fail");

        let new_epoch_store = self
            .state
            .reconfigure(
                cur_epoch_store,
                self.config.supported_protocol_versions.unwrap(),
                next_epoch_committee,
                epoch_start_configuration,
            )
            .await
            .expect("Reconfigure authority state cannot fail");
        info!(next_epoch, "Node State has been reconfigured");
        assert_eq!(next_epoch, new_epoch_store.epoch());

        // Advance the verification window rather than replacing it: a
        // checkpoint certified in the epoch we just left — or in any epoch the
        // on-chain cursor still trails — is legitimate and must stay
        // verifiable.
        let current = new_epoch_store.committee().clone();
        let advanced = match self.state_sync_committee_tx.borrow().as_ref() {
            Some(committees) => committees.advanced_to(current),
            None => ika_network::state_sync::SyncCommittees::new([current]),
        };
        let _ = self.state_sync_committee_tx.send(Some(advanced));

        new_epoch_store
    }

    pub fn get_config(&self) -> &NodeConfig {
        &self.config
    }
}

#[cfg(msim)]
impl IkaNode {
    pub fn get_sim_node_id(&self) -> sui_simulator::task::NodeId {
        self.sim_state.sim_node.id()
    }

    pub fn set_safe_mode_expected(&self, new_value: bool) {
        info!("Setting safe mode expected to {}", new_value);
        self.sim_state
            .sim_safe_mode_expected
            .store(new_value, Ordering::Relaxed);
    }
}

/// The anemo peer ids of an epoch's committee — who the barrier asks for the
/// handoff certificate and the network-key output blobs it certifies.
fn epoch_peer_ids(epoch_store: &AuthorityPerEpochStore) -> Vec<PeerId> {
    epoch_store
        .epoch_start_state()
        .get_authority_names_to_peer_ids()
        .into_values()
        .collect()
}

/// The process-level handles the prepare-then-start barrier needs, whichever
/// path entered it.
///
/// Assembled from the live `IkaNode` on the reconfiguration and
/// fullnode-to-validator promotion paths, and from the locals in
/// `start_with_mode` on the boot path — there the barrier has to run BEFORE
/// the validator components are constructed, and constructing them is part of
/// producing the node, so no `IkaNode` exists yet to hang a method off.
struct HandoffBarrierContext {
    p2p_network: Network,
    perpetual_tables: Arc<AuthorityPerpetualTables>,
    /// Fail-closed halt signal for a CONTRADICTED anchor. On the boot path it
    /// has no subscriber yet (the forwarder is installed only once
    /// `start_with_mode` returns), which is why the barrier also reports the
    /// halt to its caller — see [`HandoffBarrierOutcome::FailedClosed`].
    shutdown_channel_tx: broadcast::Sender<Option<RunWithRange>>,
    bootstrap_outcomes: IntCounterVec,
    /// `None` outside validator mode, where these families are deliberately
    /// not registered at all; every barrier caller is in validator mode.
    telemetry: Option<Arc<ValidatorTelemetryMetrics>>,
    /// TESTS ONLY — `NodeConfig::withhold_handoff_anchor_for_testing`.
    withhold_anchor_for: Option<Duration>,
    /// The network-key syncer's chain-fed overlay: every on-chain network
    /// encryption key with its metadata. The barrier reads each certified
    /// key's `dkg_at_epoch` from it to resolve the epoch's
    /// network-owned-address signing key.
    network_keys_receiver: watch::Receiver<Arc<HashMap<ObjectID, DWalletNetworkEncryptionKeyData>>>,
    /// Lets preparation request missing blobs before the MPC manager exists.
    stranded_network_keys: Arc<ArcSwap<HashSet<ObjectID>>>,
    mpc_data_blob_store: Arc<InMemoryBlobStore>,
    mpc_data_blob_fetch_outcomes: IntCounterVec,
}

impl HandoffBarrierContext {
    /// The two paths that run inside `monitor_reconfiguration` build the
    /// context from the running node.
    fn from_node(
        node: &IkaNode,
        network_keys_receiver: watch::Receiver<
            Arc<HashMap<ObjectID, DWalletNetworkEncryptionKeyData>>,
        >,
    ) -> Self {
        Self {
            p2p_network: node.p2p_network.clone(),
            perpetual_tables: node.state.perpetual_tables(),
            shutdown_channel_tx: node.shutdown_channel_tx.clone(),
            bootstrap_outcomes: node.metrics.joiner_bootstrap_outcomes_total.clone(),
            telemetry: node.validator_telemetry.clone(),
            withhold_anchor_for: node.config.withhold_handoff_anchor_for_testing,
            network_keys_receiver,
            stranded_network_keys: node.stranded_network_keys.clone(),
            mpc_data_blob_store: node.mpc_data_blob_store.clone(),
            mpc_data_blob_fetch_outcomes: node.metrics.mpc_data_blob_fetch_total.clone(),
        }
    }

    /// Halt the node: the cross-epoch anchor is contradicted, so refuse to
    /// participate rather than limp. A send with no subscriber is not an
    /// error to log over — the boot path has none by construction and turns
    /// the returned `FailedClosed` into a startup failure instead.
    fn signal_fail_closed(&self) {
        let _ = self.shutdown_channel_tx.send(None);
    }
}

/// How the barrier obtains the committee that SIGNED the anchor epoch's
/// handoff certificate: every signature on the certificate is verified
/// against it, and its members are the peers asked to serve the certificate.
enum AnchorCommittee {
    /// The outgoing epoch store's own committee. Available whenever the node
    /// is crossing a reconfiguration seam — continuing validator or promoted
    /// fullnode alike — because the epoch it is leaving IS the anchor epoch.
    Held(Arc<Committee>),
    /// Resolved on the boot path, where this process holds no store for the
    /// anchor epoch: the local committee store if this node followed that
    /// epoch, else `validator_set.previous_committee` from chain. This is the
    /// joiner bootstrap's own resolution, reused.
    ///
    /// Unlike every other not-ready condition in the barrier, failure here is
    /// not always transient, so it is the one thing the barrier does NOT wait
    /// out indefinitely — see `ANCHOR_COMMITTEE_RESOLVE_ATTEMPTS`.
    Resolved {
        committee_store: Arc<CommitteeStore>,
        sui_client: Arc<SuiConnectorClient>,
    },
}

/// How many times the boot path re-tries resolving the anchor epoch's
/// committee before giving up and failing the node's startup, and how long it
/// waits between attempts.
///
/// The chain-read fallback refuses to serve `validator_set.previous_committee`
/// unless the on-chain epoch is exactly `anchor_epoch + 1` — otherwise it
/// would hand back a committee for the wrong epoch. The barrier's
/// `anchor_epoch` is fixed at `entering_epoch - 1`, decided from the chain read
/// this process booted with, so once the chain crosses the next boundary that
/// condition is false FOREVER. A node whose local committee store also lacks
/// the epoch (it was down across all of it) would then spin at the barrier
/// with nothing that could ever satisfy it, inside `start_with_mode` — before
/// the reconfiguration loop that would re-read the chain, before the admin
/// server, and before any watchdog arms. Nothing recovers it but an operator.
///
/// So this one condition is bounded. Exhausting the budget fails the startup
/// rather than starting the epoch: the process exits, and its supervisor
/// restarts it into whatever epoch the chain has actually reached, where the
/// anchor resolves. That preserves "never start without the verified handoff
/// data" — the node still does not enter the epoch — while turning an
/// unrecoverable spin into a self-healing restart. Every other not-ready
/// condition (cert absent, outputs missing) stays unbounded, because for those
/// waiting is what makes them resolvable.
const ANCHOR_COMMITTEE_RESOLVE_ATTEMPTS: u32 = 24;
const ANCHOR_COMMITTEE_RESOLVE_INTERVAL: Duration = Duration::from_secs(5);

/// How often a blocked prepare-then-start barrier re-states what it is still
/// missing. On the boot path this warn and the `handoff_prepare_waiting` gauge
/// are the ONLY operator-facing signals: the admin server, the uptime metric
/// and both watchdogs all come up after node startup returns, which a blocked
/// boot barrier delays.
const BARRIER_STALL_WARN_INTERVAL: Duration = Duration::from_secs(10);

/// What resolving the anchor epoch's committee produced.
enum AnchorCommitteeResolution {
    /// The committee that signed the anchor epoch's handoff certificate.
    Resolved(Arc<Committee>),
    /// The chain says NO committee preceded the epoch being entered: this
    /// network's first off-chain epoch is the current one, so the anchor epoch
    /// never ran, no certificate was ever minted for it, and none ever will
    /// be. Genesis-equivalent — the barrier has nothing to wait for and must
    /// not block. Distinct from `Unavailable` because it is a chain ANSWER,
    /// and waiting on it is a permanent wedge rather than a delay.
    NoPredecessorEpoch,
    /// Not answerable this attempt — a chain read failed, or the chain has
    /// moved past the epoch whose predecessor we are asking about.
    Unavailable,
}

impl AnchorCommittee {
    /// Failures log at debug: the barrier's own periodic warn reports
    /// `have_signing_committee=false`, and the bounded caller reports the
    /// give-up at error, so a per-attempt warn inside a retry loop would be
    /// pure noise.
    async fn resolve(&self, anchor_epoch: EpochId) -> AnchorCommitteeResolution {
        match self {
            Self::Held(committee) => AnchorCommitteeResolution::Resolved(committee.clone()),
            Self::Resolved {
                committee_store,
                sui_client,
            } => {
                if let Ok(Some(committee)) = committee_store.get_committee(&anchor_epoch) {
                    return AnchorCommitteeResolution::Resolved(committee);
                }
                match fetch_previous_committee(sui_client, anchor_epoch).await {
                    Ok(Some(committee)) => {
                        info!(
                            anchor_epoch,
                            "prepare-then-start: anchor committee absent locally; chain-read it \
                             from validator_set.previous_committee"
                        );
                        AnchorCommitteeResolution::Resolved(Arc::new(committee))
                    }
                    Ok(None) => AnchorCommitteeResolution::NoPredecessorEpoch,
                    Err(error) => {
                        debug!(
                            ?error,
                            anchor_epoch,
                            "prepare-then-start: failed to resolve the anchor epoch's committee"
                        );
                        AnchorCommitteeResolution::Unavailable
                    }
                }
            }
        }
    }

    /// `true` for the boot path's chain-backed resolution, which is the only
    /// variant that can fail and therefore the only one the attempt budget
    /// applies to.
    fn is_bounded(&self) -> bool {
        matches!(self, Self::Resolved { .. })
    }
}

/// What one attempt at obtaining the verified anchor certificate produced.
enum AnchorOutcome {
    /// The verified certificate for the anchor epoch, now persisted locally.
    Anchored(Box<CertifiedHandoffAttestation>),
    /// Not obtainable this attempt — no peer served one within the attempt
    /// budget, or the signing committee is not resolvable yet. Absence, not
    /// contradiction: retry.
    Unavailable,
    /// Contradicted: peers served certificates and none verified, or the
    /// locally persisted one no longer verifies. The node has been signalled
    /// to halt.
    FailedClosed,
}

/// How the prepare-then-start barrier ended. Only `Ready` permits the caller
/// to start the epoch's components.
enum HandoffBarrierOutcome {
    /// The epoch's full verified handoff data is local — start the epoch's
    /// components, with the network-owned-address signing key the barrier
    /// resolved from the certificate: `None` when the epoch has no such key
    /// (no certificate, or one naming no network key) or when this
    /// validator could not translate every certified key and sits NOA
    /// signing out this epoch.
    Ready {
        network_owned_address_signing_key_id: Option<ObjectID>,
    },
    /// The cross-epoch anchor is contradicted. The node has been signalled to
    /// halt and the caller MUST NOT start the epoch's components. The boot
    /// path additionally turns this into a startup error, because the
    /// shutdown forwarder it would otherwise rely on is not subscribed until
    /// `start_with_mode` returns and the signal would be dropped.
    FailedClosed,
    /// The anchor epoch's committee could not be resolved within the attempt
    /// budget, so the certificate cannot be verified at all. Boot path only —
    /// see `ANCHOR_COMMITTEE_RESOLVE_ATTEMPTS` for why this one condition is
    /// bounded and why the answer is to fail startup rather than keep waiting.
    AnchorCommitteeUnresolved,
}

/// Ensures the cross-epoch trust anchor for the epoch being entered is
/// locally present + verified, fetching it inline if it is not.
///
/// Every validator anchors the epoch it enters (`anchor_epoch + 1`) on the
/// `anchor_epoch` handoff cert — the cert the `anchor_epoch` committee
/// produced, pinning the handoff into `anchor_epoch + 1` (it certifies the
/// network-key output digests the new epoch inherits and binds the hash of
/// the new committee's pubkey set). A continuing validator that crossed
/// quorum at `anchor_epoch`'s EndOfPublish has already persisted this cert;
/// for anyone missing it — a joiner, a continuing validator that didn't
/// observe quorum, or a process that just booted into the epoch — it must be
/// fetched + verified + persisted here.
///
/// This is the synchronous, inline-awaited sibling of the
/// `joiner_bootstrap_handle` task spawned at epoch start: that task anchors
/// the same epoch but runs from inside the epoch's own run loop, which is too
/// late for a barrier that has to finish BEFORE the epoch's components start
/// (the barrier would deadlock waiting on a cert that nothing fetches until
/// after the barrier). So the barrier never waits on that task and always
/// fetches inline.
///
/// `signing_committee` is the `anchor_epoch` committee: on a reconfiguration
/// seam it is the outgoing epoch store's committee, and on the boot path it
/// is resolved from the local committee store or from chain (see
/// [`AnchorCommittee`]). It doubles as the cert verifier's consensus-pubkey
/// provider, because committee members carry their consensus keys.
///
/// REDUNDANT VERIFICATION (defense in depth): a handoff cert is verified
/// TWICE in its lifetime. The first verification is in the fetch path, before
/// the cert is ever written to the local DB. The second is HERE, when the
/// cert is *consumed* to anchor the new epoch — a persisted cert is ALWAYS
/// re-verified against the signing committee before it is allowed to anchor,
/// so a corrupted or tampered local handoff-cert DB cannot silently anchor an
/// epoch on a cert that no longer verifies. The same `verify` closure backs
/// both the persisted-cert re-check and the fetch path's per-candidate
/// verification.
async fn prepare_handoff_anchor(
    ctx: &HandoffBarrierContext,
    anchor_epoch: EpochId,
    signing_committee: &Committee,
    peer_ids: &[PeerId],
    new_epoch_store: &Arc<AuthorityPerEpochStore>,
) -> AnchorOutcome {
    // Build the verification closure FIRST so it can re-verify a persisted
    // cert as well as back the fetch path.
    let signing_committee = signing_committee.clone();
    // The cert pins the hash of the committee being handed into — the epoch
    // we are entering, whose committee is `new_epoch_store`'s.
    let expected_next = next_committee_pubkey_set(new_epoch_store.committee());
    let verify: CertVerifier = Arc::new(move |cert| {
        verify_joiner_bootstrap_cert(
            cert,
            anchor_epoch,
            &signing_committee,
            &signing_committee,
            expected_next.iter().copied(),
        )
    });

    // SECOND verification (the first was before this cert was written to the
    // DB in the fetch path): a persisted cert must NOT silently anchor an
    // epoch — re-verify it now. A tampered or corrupted local handoff-cert DB
    // fails here and fail-closes rather than anchoring the new epoch on a
    // cert that no longer verifies against the signing committee.
    if let Some(persisted) = new_epoch_store
        .get_certified_handoff_attestation(anchor_epoch)
        .ok()
        .flatten()
    {
        return match verify(&persisted) {
            Ok(()) => {
                // Holding the cert does NOT imply holding the network-key
                // outputs it certifies: a lagging validator can adopt the
                // cert from a buffered peer-signature quorum (see
                // `quorum_attestation_in_buffer`) without ever computing or
                // caching those outputs, and a validator that just booted
                // into the epoch may hold neither. The barrier's condition 2
                // requires every certified output held locally, so fetch +
                // cache them now (idempotent — a no-op when already present).
                // Without this a cert-but-no-outputs validator blocks at the
                // barrier forever, never enters the epoch, and never
                // publishes its mpc_data — wedging the next
                // reconfiguration's committee assembly at sub-full coverage.
                install_joiner_network_key_outputs(
                    &persisted,
                    &ctx.p2p_network,
                    peer_ids,
                    new_epoch_store,
                )
                .await;
                AnchorOutcome::Anchored(Box::new(persisted))
            }
            Err(e) => {
                error!(
                    anchor_epoch,
                    error = ?e,
                    "prepare-then-start: the locally-persisted handoff cert FAILED \
                     re-verification. Only two things reach this branch: the cert attests a \
                     different epoch than the one being anchored, or its signatures do not \
                     reach a stake quorum in the epoch-{anchor_epoch} committee. (A \
                     next_committee_pubkey_set_hash mismatch does NOT — that is advisory and \
                     verification proceeds past it.) So suspect a tampered or corrupted local \
                     handoff-cert DB, or a wrong view of the committee that signed it. Halting \
                     the node (fail-closed) rather than anchoring the epoch on an unverified \
                     cert."
                );
                ctx.signal_fail_closed();
                AnchorOutcome::FailedClosed
            }
        };
    }

    // Absent from the DB — fetch + verify + persist + install.
    info!(
        anchor_epoch,
        "prepare-then-start: anchor cert for the epoch being entered is not held locally; \
         fetching + verifying it inline from peers before starting MPC"
    );

    let source = Arc::new(P2pHandoffCertSource::new(
        ctx.p2p_network.clone(),
        peer_ids.to_vec(),
    ));
    let verifier = JoinerBootstrapVerifier::new(
        anchor_epoch,
        source,
        verify,
        BootstrapRetryConfig {
            retry_interval: Duration::from_secs(10),
            max_attempts: 30,
        },
    );

    match verifier.run().await {
        BootstrapOutcome::Verified(cert) => {
            ctx.bootstrap_outcomes
                .with_label_values(&["verified"])
                .inc();
            // Persist the verified anchor so network-key instantiation can
            // read it locally and this node can serve it to peers still
            // fetching.
            if let Err(e) = ctx
                .perpetual_tables
                .insert_certified_handoff_attestation(anchor_epoch, &cert)
            {
                warn!(error = ?e, anchor_epoch, "failed to persist anchor handoff cert");
                return AnchorOutcome::Unavailable;
            }
            install_joiner_network_key_outputs(&cert, &ctx.p2p_network, peer_ids, new_epoch_store)
                .await;
            AnchorOutcome::Anchored(cert)
        }
        BootstrapOutcome::Rejected => {
            ctx.bootstrap_outcomes
                .with_label_values(&["rejected"])
                .inc();
            // Fail-closed: peers served certs but NONE verified against the
            // signing committee — a genuine cross-epoch trust-anchor mismatch
            // (a wrong committee view, or every reachable peer serving certs
            // for the wrong committee, a possible eclipse). Refuse to
            // participate on a broken anchor: halt so an operator
            // investigates rather than silently entering the epoch on an
            // unverified handoff.
            error!(
                anchor_epoch,
                "prepare-then-start: cross-epoch anchor REJECTED — halting the node \
                 (fail-closed). Investigate a wrong committee view or peers serving certs \
                 for the wrong committee (possible eclipse)."
            );
            ctx.signal_fail_closed();
            AnchorOutcome::FailedClosed
        }
        // No peer served a cert within the attempt budget (propagation lag) —
        // the anchor is unconfirmed, not contradicted. The barrier
        // re-attempts.
        BootstrapOutcome::Unavailable => {
            ctx.bootstrap_outcomes
                .with_label_values(&["unavailable"])
                .inc();
            AnchorOutcome::Unavailable
        }
    }
}

/// Prepare-then-start barrier: blocks until the full handoff data for the
/// epoch being entered (`new_epoch_store`'s epoch) is locally present AND
/// verified, then returns so that epoch's MPC components may start.
///
/// WHY THIS EXISTS: without it, the new epoch's MPC components start
/// immediately while the network-key handoff data still arrives
/// asynchronously. A validator can then begin epoch-N signing with STALE
/// (epoch N-1) network-key shares, and threshold sign rounds fail with
/// `FailedToAdvanceMPC(InvalidParameters)`. Starting the epoch stale is never
/// acceptable, so this blocks INDEFINITELY (no timeout): a stuck validator
/// that is visibly not signing is strictly safer than one signing with the
/// wrong shares.
///
/// EVERY path that starts a validator's epoch-specific components goes
/// through here first — the continuing validator at a reconfiguration seam,
/// a fullnode promoted into the committee at a boundary, and a process
/// booting (or rebooting) into an epoch. The only skip is the epoch that has
/// no predecessor to be handed off from: entering epoch 0 at genesis, which
/// the boot caller filters out the same way the joiner bootstrap does.
///
/// The barrier waits for the verified certificate, its durable artifacts,
/// and the chain metadata needed to identify the inherited keys:
///   1. The cross-epoch trust anchor (the `anchor_epoch` handoff cert) is
///      locally present + verified — `prepare_handoff_anchor` returns it,
///      fetching it inline if missing.
///   2. Every network-key output item the cert certifies —
///      `NetworkReconfigurationOutput` AND `NetworkDkgOutput` — is held
///      locally with matching digest rows AND hash-verified backing bytes.
///      The cert's single `epoch`
///      field scopes the whole handoff, so there is no per-key epoch to
///      check — only per-key presence. BOTH digest sources are read from the
///      store for the epoch being ENTERED, which is the only store a booting
///      process has: the reconfiguration digests come from the epoch-keyed
///      PERPETUAL slice (keyed by `anchor_epoch`, the reconfiguration
///      session's own epoch), which is shared process-wide and so reads
///      identically through any epoch store; the DKG digests come from the
///      merged view, whose per-epoch table is empty at entry so the value is
///      the perpetual canonical mirror — the exact value the installer
///      repairs. Reading the DKG digests from an outgoing store instead would
///      consult ITS per-epoch table first, which is precisely what the
///      end-of-epoch hydration pass may have poisoned (the issue #1852
///      clobber variant), and the repaired perpetual value would never win —
///      deadlocking this barrier. A continuing validator caches its own MPC
///      output; `prepare_handoff_anchor` and the per-retry installer fetch +
///      cache missing/mismatching outputs from peers. See
///      `all_cert_network_key_outputs_held_locally`.
///   3. Every certified validator MPC bundle belonging to the entering
///      committee is durable, hash-matching and structurally decodable.
///      Missing bundles are fetched inline, before the epoch's fetcher starts.
///   4. The NOA signing key is resolved from the certificate and chain
///      metadata. Preparation recovers missing mappings before startup; only
///      a certificate naming no key resolves to None.
///
/// After this barrier, `DWalletMPCService::prepare_epoch` instantiates the
/// certified parameters and derives local shares before consensus starts.
/// See `dev-docs/specs/epoch-start-preparation.md` for the complete boundary.
async fn wait_for_handoff_data_ready(
    ctx: &HandoffBarrierContext,
    anchor_epoch: EpochId,
    anchor_committee: &AnchorCommittee,
    peer_ids: &[PeerId],
    new_epoch_store: &Arc<AuthorityPerEpochStore>,
) -> HandoffBarrierOutcome {
    let next_epoch = new_epoch_store.epoch();
    info!(
        next_epoch,
        anchor_epoch,
        "prepare-then-start: awaiting full verified handoff data for epoch {next_epoch} \
         before starting MPC"
    );
    // Present in validator mode, which is the only mode that reaches this
    // barrier; the families are not registered anywhere else.
    let telemetry = ctx.telemetry.clone();
    if let Some(telemetry) = &telemetry {
        telemetry.handoff_prepare_waiting.set(1);
    }
    let started_at = std::time::Instant::now();
    let mut retries: u64 = 0;
    // The stall breakdown is emitted on a WALL-CLOCK cadence, not every Nth
    // retry. One iteration is a second while the barrier is only waiting on
    // blobs, but up to the anchor fetch's whole attempt budget (five minutes)
    // when no peer is serving the cert — which is exactly when an operator
    // needs the breakdown, and is the case where a per-retry cadence would
    // stretch the interval to the better part of an hour.
    let mut last_warn_at = std::time::Instant::now();

    // The verified anchor is obtained ONCE and reused across iterations: the
    // cert is immutable for the epoch, so re-fetching/re-verifying its
    // committee signatures every second would be pure waste (and on the fetch
    // path, a per-second P2P hammering of converging peers). The signing
    // committee is cached for the same reason — on the boot path resolving it
    // costs a chain read.
    let mut key_id_derivation_inputs = HashMap::new();
    let blob_cache = BlobCache::new(
        ctx.mpc_data_blob_store.clone(),
        ctx.perpetual_tables.clone(),
    );
    let current_peers = new_epoch_store
        .epoch_start_state()
        .get_authority_names_to_peer_ids();
    let mut anchor_cert: Option<CertifiedHandoffAttestation> = None;
    let mut signing_committee: Option<Arc<Committee>> = None;
    let mut committee_resolve_attempts: u32 = 0;
    let mut last_committee_resolve_at: Option<std::time::Instant> = None;
    loop {
        // TESTS ONLY (`NodeConfig::withhold_handoff_anchor_for_testing`):
        // hold the anchor back so a test can observe a validator declining to
        // start its epoch components without it. This suppresses only the
        // ACQUISITION of the handoff data — the readiness predicate below
        // still evaluates real local state, and reads not-ready because the
        // anchor is absent, exactly as it would under prolonged propagation
        // lag.
        let withheld = ctx
            .withhold_anchor_for
            .is_some_and(|withhold| started_at.elapsed() < withhold);

        // Condition 1: the cross-epoch trust anchor — the `anchor_epoch`
        // handoff cert — is present + verified. `prepare_handoff_anchor`
        // returns it (re-verified) when already held, fetches + verifies +
        // persists it inline when missing, and also fetches + caches the
        // certified outputs this node is missing into the local digest slices
        // condition 2 reads. `Unavailable` means the anchor is not yet
        // confirmed (propagation lag) — re-attempt next iteration.
        if !withheld && anchor_cert.is_none() {
            // Resolving the signing committee can cost a chain read, so space
            // the attempts rather than issuing one per barrier iteration, and
            // give up after the budget when the resolution is the chain-backed
            // one — the only failure the barrier cannot wait out.
            if signing_committee.is_none()
                && last_committee_resolve_at
                    .is_none_or(|at| at.elapsed() >= ANCHOR_COMMITTEE_RESOLVE_INTERVAL)
            {
                last_committee_resolve_at = Some(std::time::Instant::now());
                committee_resolve_attempts += 1;
                match anchor_committee.resolve(anchor_epoch).await {
                    AnchorCommitteeResolution::Resolved(committee) => {
                        signing_committee = Some(committee);
                    }
                    // No epoch preceded this one off-chain, so no certificate
                    // was ever minted for `anchor_epoch` and none ever will
                    // be. This is the genesis case one epoch along: a network
                    // whose validators come up for the first time already at
                    // epoch 1 has exactly this shape. Blocking would wedge
                    // every validator on the network's own first epoch, so
                    // pass — loudly, because on an established network this
                    // would mean the chain lost its previous committee.
                    AnchorCommitteeResolution::NoPredecessorEpoch => {
                        if let Some(telemetry) = &telemetry {
                            telemetry.handoff_prepare_waiting.set(0);
                        }
                        info!(
                            next_epoch,
                            anchor_epoch,
                            "prepare-then-start: the chain holds no committee for epoch \
                             {anchor_epoch}, so no handoff certificate exists for it and none \
                             ever will — this network's first off-chain epoch is \
                             {next_epoch}. Entering it without a cross-epoch anchor, the same \
                             as entering epoch 0 at genesis."
                        );
                        return HandoffBarrierOutcome::Ready {
                            network_owned_address_signing_key_id: None,
                        };
                    }
                    AnchorCommitteeResolution::Unavailable => {}
                }
                if signing_committee.is_none()
                    && anchor_committee.is_bounded()
                    && committee_resolve_attempts >= ANCHOR_COMMITTEE_RESOLVE_ATTEMPTS
                {
                    error!(
                        next_epoch,
                        anchor_epoch,
                        attempts = committee_resolve_attempts,
                        "prepare-then-start: could not resolve the epoch-{anchor_epoch} committee \
                         from the local committee store or from chain, so the handoff certificate \
                         cannot be verified at all. The likeliest cause is that the chain has \
                         advanced past epoch {next_epoch} since this process read it at boot — \
                         the chain-read fallback only serves the previous committee while the \
                         on-chain epoch is exactly {anchor_epoch}+1. Failing startup rather than \
                         entering the epoch unanchored; a restart will boot into the epoch the \
                         chain has actually reached."
                    );
                    if let Some(telemetry) = &telemetry {
                        telemetry.handoff_prepare_waiting.set(0);
                    }
                    return HandoffBarrierOutcome::AnchorCommitteeUnresolved;
                }
            }
            if let Some(committee) = &signing_committee {
                match prepare_handoff_anchor(
                    ctx,
                    anchor_epoch,
                    committee,
                    peer_ids,
                    new_epoch_store,
                )
                .await
                {
                    AnchorOutcome::Anchored(cert) => anchor_cert = Some(*cert),
                    AnchorOutcome::Unavailable => {}
                    AnchorOutcome::FailedClosed => {
                        if let Some(telemetry) = &telemetry {
                            telemetry.handoff_prepare_waiting.set(0);
                        }
                        return HandoffBarrierOutcome::FailedClosed;
                    }
                }
            }
        }
        let cert = anchor_cert.as_ref();

        // Resolve all inherited key identities before any round can run.
        // NOA demand assignment also needs the same pool choice on every node.
        // The syncer and rayon workers are process-level services, so this
        // recovery does not depend on starting the epoch's MPC manager.
        let overlay = ctx.network_keys_receiver.borrow().clone();
        if cert.is_some_and(|cert| {
            cert.attestation.items.iter().any(|(item, _)| match item {
                HandoffItemKey::NetworkDkgOutput { key_id }
                | HandoffItemKey::NetworkReconfigurationOutput { key_id } => {
                    network_key_id_mapping::object_id_for(key_id).is_none()
                }
                HandoffItemKey::ValidatorMpcData { .. } => false,
            })
        }) {
            network_owned_address_signing_key::prepare_missing_key_mappings(
                anchor_epoch,
                &overlay,
                &mut key_id_derivation_inputs,
                &ctx.stranded_network_keys,
            );
        }

        // Condition 2: every network-key output the cert certifies —
        // reconfiguration AND DKG — is held locally with a digest matching
        // the cert. Grounded entirely in the verified cert (the off-chain
        // anchor) and this validator's own digest slices — no chain state,
        // and no per-key epoch (the cert's single epoch scopes the whole
        // handoff). A read error is treated as not-ready (empty slice); the
        // periodic WARN below surfaces a persistent failure.
        //
        // Both slices are read from the store for the epoch being entered —
        // see this function's doc for why the DKG digests in particular must
        // not come from an outgoing store.
        let local_reconfiguration_digests = new_epoch_store
            .get_network_reconfiguration_output_digests_for_epoch(anchor_epoch)
            .unwrap_or_default();
        let local_dkg_digests = new_epoch_store
            .get_network_dkg_output_digests()
            .unwrap_or_default();
        let ready = cert.is_some_and(|cert| {
            all_cert_network_key_outputs_held_locally(
                cert,
                &local_dkg_digests,
                &local_reconfiguration_digests,
            )
        });

        // Digests alone are insufficient: their backing bytes may be absent,
        // and the current validator bundle is also inherited from this cert.
        let missing_validator_data = cert
            .map(|cert| {
                missing_validator_mpc_data(cert, new_epoch_store.committee(), |digest| {
                    ctx.perpetual_tables
                        .get_mpc_artifact_blob(digest)
                        .ok()
                        .flatten()
                })
            })
            .unwrap_or_default();
        let network_key_data_error = cert.and_then(|cert| {
            certified_network_key_data(cert, next_epoch, &overlay, |digest| {
                ctx.perpetual_tables
                    .get_mpc_artifact_blob(digest)
                    .ok()
                    .flatten()
            })
            .err()
        });
        let ready = ready && missing_validator_data.is_empty() && network_key_data_error.is_none();

        // Resolve the epoch's NOA key before construction. Missing metadata
        // and mappings wait in every mode. None is valid only when the cert
        // names no key, never as a local opt-out from shared pool drains.
        let mut awaiting_metadata_key_ids: Vec<ObjectID> = Vec::new();
        if let Some(cert) = cert.filter(|_| ready) {
            let selection = network_owned_address_signing_key::select(
                cert,
                network_key_id_mapping::object_id_for,
                |object_id| overlay.get(object_id).map(|data| data.dkg_at_epoch),
            );
            if let Some(network_owned_address_signing_key_id) = selection.epoch_start_key() {
                let elapsed = started_at.elapsed();
                if let Some(telemetry) = &telemetry {
                    telemetry.handoff_prepare_waiting.set(0);
                    telemetry
                        .handoff_prepare_duration_seconds
                        .observe(elapsed.as_secs_f64());
                }
                info!(
                    next_epoch,
                    ?selection,
                    ?network_owned_address_signing_key_id,
                    "prepare-then-start: epoch {next_epoch} handoff data ready+verified \
                     after {}s, {retries} retries; starting MPC",
                    elapsed.as_secs()
                );
                return HandoffBarrierOutcome::Ready {
                    network_owned_address_signing_key_id,
                };
            }
            if let NetworkOwnedAddressSigningKeySelection::AwaitingMetadata(key_ids) = selection {
                awaiting_metadata_key_ids = key_ids;
            }
        }

        retries += 1;
        if let Some(telemetry) = &telemetry {
            telemetry.handoff_prepare_retries_total.inc();
        }

        // Anchor held but some certified output still missing locally: retry
        // fetching JUST the missing ones (the local-presence precheck inside
        // skips everything already held, so this is not a refetch of held
        // blobs).
        if let Some(cert) = cert.filter(|_| !withheld) {
            install_joiner_network_key_outputs(cert, &ctx.p2p_network, peer_ids, new_epoch_store)
                .await;
            fetch_missing_prior_cert_mpc_data_blobs(
                cert,
                new_epoch_store.name,
                &blob_cache,
                &ctx.p2p_network,
                &current_peers,
                &ctx.mpc_data_blob_fetch_outcomes,
            )
            .await;
        }

        // Surface the breakdown at least every 10 SECONDS so a hang is never
        // silent on a dashboard or in the logs. Wall-clock rather than every
        // Nth retry: see `last_warn_at`.
        if last_warn_at.elapsed() >= BARRIER_STALL_WARN_INTERVAL {
            last_warn_at = std::time::Instant::now();
            let (cert_network_key_items, missing_key_ids, unmapped_cert_keys) = match &cert {
                Some(cert) => {
                    let total = cert
                        .attestation
                        .items
                        .iter()
                        .filter(|(item, _)| {
                            matches!(
                                item,
                                HandoffItemKey::NetworkReconfigurationOutput { .. }
                                    | HandoffItemKey::NetworkDkgOutput { .. }
                            )
                        })
                        .count();
                    let missing: Vec<ObjectID> = cert
                        .attestation
                        .items
                        .iter()
                        .filter_map(|(item, digest)| {
                            // Cert keys by NetworkKeyId; local digests by
                            // ObjectID — translate via the temporary map.
                            let (key_id, local_digests) = match item {
                                HandoffItemKey::NetworkReconfigurationOutput { key_id } => {
                                    (key_id, &local_reconfiguration_digests)
                                }
                                HandoffItemKey::NetworkDkgOutput { key_id } => {
                                    (key_id, &local_dkg_digests)
                                }
                                HandoffItemKey::ValidatorMpcData { .. } => return None,
                            };
                            let object_id =
                                ika_core::network_key_id_mapping::object_id_for(key_id)?;
                            (local_digests.get(&object_id) != Some(digest)).then_some(object_id)
                        })
                        .collect();
                    // Cert keys with NO ObjectID mapping (this validator
                    // never instantiated the key and it is not one of the
                    // compiled-in deployed keys) are keys the barrier can
                    // neither check nor install yet. These hold the startup
                    // barrier closed in every mode while preparation requests
                    // chain recovery and derives the mappings.
                    // A key with both a DKG
                    // and a reconfiguration item would list twice — dedup via
                    // the ordered set.
                    let unmapped: BTreeSet<NetworkKeyId> = cert
                        .attestation
                        .items
                        .iter()
                        .filter_map(|(item, _)| match item {
                            HandoffItemKey::NetworkReconfigurationOutput { key_id }
                            | HandoffItemKey::NetworkDkgOutput { key_id }
                                if ika_core::network_key_id_mapping::object_id_for(key_id)
                                    .is_none() =>
                            {
                                Some(*key_id)
                            }
                            _ => None,
                        })
                        .collect();
                    let unmapped: Vec<NetworkKeyId> = unmapped.into_iter().collect();
                    (total, missing, unmapped)
                }
                None => (0, Vec::new(), Vec::new()),
            };
            warn!(
                next_epoch,
                anchor_epoch,
                have_cert = cert.is_some(),
                have_signing_committee = signing_committee.is_some(),
                cert_network_key_items,
                missing_locally = missing_key_ids.len(),
                missing_key_ids = ?missing_key_ids,
                unmapped_cert_keys = ?unmapped_cert_keys,
                awaiting_metadata_key_ids = ?awaiting_metadata_key_ids,
                ?missing_validator_data,
                ?network_key_data_error,
                retries,
                withheld_for_testing = withheld,
                "prepare-then-start: still awaiting full verified handoff data for epoch \
                 {next_epoch}"
            );
        }

        // Re-check after 1s. No timeout — block indefinitely (safety-first:
        // never start the epoch without the verified handoff outputs the cert
        // certifies).
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// A freshly-active joiner never computed this epoch's network-key
/// outputs — it wasn't in the committee that produced them, so it
/// *receives* them. After its bootstrap cert verifies, fetch each DKG /
/// reconfiguration output the cert certifies from current-committee
/// peers (by the cert's item digest), verify the returned bytes against
/// that digest (the serving peer is untrusted and `fetch_blob` does not
/// check), and cache it locally so the node can instantiate the key.
/// Best-effort and idempotent — a content-addressed re-cache is a no-op.
///
/// Items whose certified output is ALREADY held locally (the local digest
/// equals the cert's) are skipped before any network I/O: a continuing
/// validator holds every output it computed, so without this precheck each
/// epoch boundary would re-download multi-MB blobs from peers that are
/// busy converging the same handoff.
///
/// Returns the key ids of certified outputs that could NOT be fetched and
/// installed this pass. Per-key fetch failures log at debug only — the
/// prepare barrier calls this every second of its 1s retry loop, so the
/// operator-facing stall signal is the barrier's own every-10th-retry warn
/// (which carries the missing key ids); one-shot callers (joiner bootstrap)
/// summarize the returned list themselves.
async fn install_joiner_network_key_outputs(
    cert: &CertifiedHandoffAttestation,
    network: &Network,
    peers: &[PeerId],
    epoch_store: &Arc<AuthorityPerEpochStore>,
) -> Vec<ObjectID> {
    let mut missing_key_ids: Vec<ObjectID> = Vec::new();
    let local_dkg_digests = epoch_store
        .get_network_dkg_output_digests()
        .unwrap_or_default();
    let local_reconfiguration_digests = epoch_store
        .get_network_reconfiguration_output_digests_for_epoch(cert.attestation.epoch)
        .unwrap_or_default();
    for (item_key, expected_digest) in &cert.attestation.items {
        let (key_id, is_reconfiguration) = match item_key {
            HandoffItemKey::NetworkDkgOutput { key_id } => (*key_id, false),
            HandoffItemKey::NetworkReconfigurationOutput { key_id } => (*key_id, true),
            HandoffItemKey::ValidatorMpcData { .. } => continue,
        };
        // The cert is keyed by NetworkKeyId; the local digest tables and
        // caches are keyed by ObjectID. Translate via the temporary map; an
        // unmapped key is unknown to this joiner and can't be cached locally.
        let Some(object_id) = ika_core::network_key_id_mapping::object_id_for(&key_id) else {
            debug!(
                ?key_id,
                "no ObjectID mapping for cert network key; skipping"
            );
            continue;
        };
        let held_locally = if is_reconfiguration {
            local_reconfiguration_digests.get(&object_id) == Some(expected_digest)
        } else {
            local_dkg_digests.get(&object_id) == Some(expected_digest)
        };
        let bytes_held = epoch_store
            .perpetual_tables_handle()
            .is_some_and(|perpetual| {
                perpetual
                    .get_mpc_artifact_blob(expected_digest)
                    .ok()
                    .flatten()
                    .is_some_and(|bytes| mpc_data_blob_hash(&bytes) == *expected_digest)
            });
        if held_locally && bytes_held {
            continue;
        }
        let mut verified_bytes = None;
        for peer in peers {
            match fetch_blob(network, *peer, *expected_digest).await {
                Ok(Some(bytes)) => {
                    // `fetch_blob` trusts the serving peer; the network-key
                    // output digest is `Blake2b256`, identical to
                    // `mpc_data_blob_hash`, so re-derive and match against
                    // the cert's item digest before accepting the bytes.
                    if &mpc_data_blob_hash(&bytes) == expected_digest {
                        verified_bytes = Some(bytes);
                        break;
                    }
                    debug!(
                        ?key_id,
                        ?peer,
                        "network-key output blob from peer did not match the cert digest; ignoring"
                    );
                }
                Ok(None) => {}
                Err(e) => debug!(?key_id, error = %e, "network-key output fetch transport error"),
            }
        }
        let Some(bytes) = verified_bytes else {
            debug!(
                ?key_id,
                "could not fetch a cert-matching network-key output from any peer this pass"
            );
            missing_key_ids.push(object_id);
            continue;
        };
        let cached = if is_reconfiguration {
            // Key the digest under the epoch this cert attests — the
            // epoch whose reconfiguration output the cert certifies —
            // not the joiner's wall-clock epoch, matching the producer
            // side's session-epoch keying.
            epoch_store.cache_network_reconfiguration_output(
                object_id,
                cert.attestation.epoch,
                &bytes,
            )
        } else {
            epoch_store.cache_network_dkg_output(object_id, &bytes)
        };
        if let Err(e) = cached {
            warn!(?key_id, error = ?e, "failed to cache fetched joiner network-key output");
            missing_key_ids.push(object_id);
        }
    }
    missing_key_ids
}

/// Notify state-sync that a new list of trusted peers are now available.
fn send_trusted_peer_change(
    config: &NodeConfig,
    sender: &watch::Sender<TrustedPeerChangeEvent>,
    epoch_state_state: &EpochStartSystem,
) -> Result<(), watch::error::SendError<TrustedPeerChangeEvent>> {
    sender
        .send(TrustedPeerChangeEvent {
            new_peers: epoch_state_state.get_validator_as_p2p_peers(config.authority_name()),
        })
        .tap_err(|err| {
            warn!(
                "Failed to send validator peer information to state sync: {:?}",
                err
            );
        })
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct Threshold {
    pub threshold_seconds: Option<u32>,
}

#[allow(unused)]
async fn health_check_handler(
    axum::extract::Query(Threshold { threshold_seconds }): axum::extract::Query<Threshold>,
    axum::Extension(state): axum::Extension<Arc<AuthorityState>>,
) -> impl axum::response::IntoResponse {
    if let Some(threshold_seconds) = threshold_seconds {
        // Attempt to get the latest checkpoint
        let summary = match state
            .get_checkpoint_store()
            .get_highest_executed_dwallet_checkpoint()
        {
            Ok(Some(summary)) => summary,
            Ok(None) => {
                warn!("Highest executed checkpoint not found");
                return (axum::http::StatusCode::SERVICE_UNAVAILABLE, "down");
            }
            Err(err) => {
                warn!("Failed to retrieve highest executed checkpoint: {:?}", err);
                return (axum::http::StatusCode::SERVICE_UNAVAILABLE, "down");
            }
        };
    }
    // if health endpoint is responding and no threshold is given, respond success
    (axum::http::StatusCode::OK, "up")
}

#[cfg(not(test))]
fn max_tx_per_checkpoint(protocol_config: &ProtocolConfig) -> usize {
    protocol_config.max_messages_per_dwallet_checkpoint() as usize
}

#[cfg(test)]
fn max_tx_per_checkpoint(_: &ProtocolConfig) -> usize {
    2
}

/// Readiness predicate for the prepare-then-start barrier's network-key
/// condition, grounded entirely in the verified handoff cert (the off-chain
/// cross-epoch trust anchor) and this validator's local digest slices — no
/// chain state.
///
/// The cert's single `epoch` field scopes the whole handoff (one cert per
/// epoch, committee-signed), so there is no per-key epoch to check: every
/// `NetworkReconfigurationOutput` item is an output of the same reconfiguration
/// session (the one that ran during `cert.attestation.epoch`), and the DKG
/// items pin the key's canonical anchor. The only per-key question is
/// presence: for each certified output, has this validator locally
/// computed/cached a digest-matching copy? (A continuing validator caches its
/// own MPC output; `install_joiner_network_key_outputs` fetches + caches
/// missing/mismatching ones from peers into the same slices.)
///
/// Returns true iff every `NetworkReconfigurationOutput { key_id }` AND every
/// `NetworkDkgOutput { key_id }` item in the cert has a local digest equal to
/// the cert's item digest. The reconfiguration output is the epoch-varying
/// sharing material; the DKG output is equally load-bearing — adoption's
/// cert-digest gate rejects the key when the local DKG mirror doesn't hash to
/// the cert's digest, and a mirror poisoned with the chain's pre-migration
/// (V1/V2) anchor
/// (the hydration-clobber variant of issue #1852) can ONLY be repaired here,
/// because the installer runs solely while this predicate reads not-ready.
/// Do not narrow this back to reconfiguration-only: that made the barrier
/// instantly ready for a poisoned validator every epoch and the wedge
/// permanent. `ValidatorMpcData` and the backing network-key bytes have
/// separate readiness checks in the barrier. A cert with no network-key
/// items is trivially ready on this condition.
///
/// Every certified key must translate before this check
/// passes. The barrier requests missing chain blobs and derives mappings
/// before constructing the MPC manager. Checking the translation here as
/// well as at key selection prevents a background registration between the
/// two checks from releasing an epoch with unverified key material.
fn all_cert_network_key_outputs_held_locally(
    cert: &CertifiedHandoffAttestation,
    local_dkg_digests: &BTreeMap<ObjectID, [u8; 32]>,
    local_reconfiguration_digests: &BTreeMap<ObjectID, [u8; 32]>,
) -> bool {
    cert.attestation
        .items
        .iter()
        .all(|(item, cert_digest)| match item {
            HandoffItemKey::NetworkReconfigurationOutput { key_id } => {
                // Cert keys by NetworkKeyId; local digests by ObjectID. An
                // unmapped key must be resolved before the epoch starts.
                ika_core::network_key_id_mapping::object_id_for(key_id).is_some_and(|object_id| {
                    local_reconfiguration_digests.get(&object_id) == Some(cert_digest)
                })
            }
            // The DKG output is as load-bearing as the reconfiguration
            // output: adoption's cert-digest gate rejects the key when the
            // locally-mirrored DKG bytes don't hash to the cert's digest,
            // and a mirror poisoned with the chain's pre-migration
            // (V1/V2) anchor (the
            // hydration-clobber variant of issue #1852) can only be
            // repaired here — the barrier's installer fetches the
            // cert-pinned bytes from peers and re-caches them. Skipping
            // DKG items made that repair unreachable (the gate read ready
            // instantly and the installer only runs while not-ready),
            // leaving a poisoned validator wedged permanently.
            HandoffItemKey::NetworkDkgOutput { key_id } => {
                ika_core::network_key_id_mapping::object_id_for(key_id)
                    .is_some_and(|object_id| local_dkg_digests.get(&object_id) == Some(cert_digest))
            }
            HandoffItemKey::ValidatorMpcData { .. } => true,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dwallet_mpc_types::dwallet_mpc::NetworkKeyId;
    use ika_types::handoff::{CertifiedHandoffAttestation, HandoffAttestation, HandoffItemKey};

    fn key_id(index: u8) -> ObjectID {
        ObjectID::new([index; 32])
    }

    fn network_key_id(index: u8) -> NetworkKeyId {
        NetworkKeyId([index | 0x80; 32])
    }

    /// Builds a cert whose only items are `NetworkReconfigurationOutput`s for
    /// the given `(key_id, digest)` pairs. Signatures are irrelevant to the
    /// readiness predicate, so they are left empty.
    fn cert_with_reconfiguration_items(
        items: Vec<(NetworkKeyId, [u8; 32])>,
    ) -> CertifiedHandoffAttestation {
        CertifiedHandoffAttestation {
            attestation: HandoffAttestation {
                epoch: 7,
                next_committee_pubkey_set_hash: [0u8; 32],
                items: items
                    .into_iter()
                    .map(|(key_id, digest)| {
                        (
                            HandoffItemKey::NetworkReconfigurationOutput { key_id },
                            digest,
                        )
                    })
                    .collect(),
            },
            signatures: vec![],
        }
    }

    #[test]
    fn all_cert_network_key_outputs_held_locally_cases() {
        // The cert is keyed by NetworkKeyId; the local slices by ObjectID.
        // Register the mappings so the predicate can translate.
        ika_core::network_key_id_mapping::register(key_id(0), network_key_id(0));
        ika_core::network_key_id_mapping::register(key_id(1), network_key_id(1));
        let no_dkg = BTreeMap::new();
        // Cert certifies one reconfiguration output; the local slice holds a
        // matching digest → ready.
        let cert = cert_with_reconfiguration_items(vec![(network_key_id(0), [1u8; 32])]);
        let held = BTreeMap::from([(key_id(0), [1u8; 32])]);
        assert!(all_cert_network_key_outputs_held_locally(
            &cert, &no_dkg, &held
        ));

        // Output not yet computed/cached locally (empty slice) → not ready.
        assert!(!all_cert_network_key_outputs_held_locally(
            &cert,
            &no_dkg,
            &BTreeMap::new(),
        ));

        // Local digest differs from the cert's (a stale/wrong local output —
        // the exact condition the cert-digest match exists to catch) → not ready.
        let stale = BTreeMap::from([(key_id(0), [9u8; 32])]);
        assert!(!all_cert_network_key_outputs_held_locally(
            &cert, &no_dkg, &stale
        ));

        // Two certified outputs, only one held locally → not ready (EVERY item
        // the cert certifies must be held + matching).
        let cert_two = cert_with_reconfiguration_items(vec![
            (network_key_id(0), [1u8; 32]),
            (network_key_id(1), [2u8; 32]),
        ]);
        let one = BTreeMap::from([(key_id(0), [1u8; 32])]);
        assert!(!all_cert_network_key_outputs_held_locally(
            &cert_two, &no_dkg, &one
        ));

        // Both held with matching digests → ready.
        let both = BTreeMap::from([(key_id(0), [1u8; 32]), (key_id(1), [2u8; 32])]);
        assert!(all_cert_network_key_outputs_held_locally(
            &cert_two, &no_dkg, &both
        ));

        // A certified DKG output is load-bearing too: a local mirror whose
        // digest contradicts the cert (the hydration-clobber shape of issue
        // #1852 — e.g. the chain's pre-migration (V1/V2) anchor over the
        // canonical V4) must
        // read NOT ready, so the barrier's installer runs and repairs it.
        let dkg_only = CertifiedHandoffAttestation {
            attestation: HandoffAttestation {
                epoch: 7,
                next_committee_pubkey_set_hash: [0u8; 32],
                items: vec![(
                    HandoffItemKey::NetworkDkgOutput {
                        key_id: network_key_id(0),
                    },
                    [5u8; 32],
                )],
            },
            signatures: vec![],
        };
        // Absent locally → not ready.
        assert!(!all_cert_network_key_outputs_held_locally(
            &dkg_only,
            &BTreeMap::new(),
            &BTreeMap::new(),
        ));
        // Poisoned mirror (digest mismatch) → not ready.
        let poisoned = BTreeMap::from([(key_id(0), [9u8; 32])]);
        assert!(!all_cert_network_key_outputs_held_locally(
            &dkg_only,
            &poisoned,
            &BTreeMap::new(),
        ));
        // Canonical mirror matching the cert → ready.
        let canonical = BTreeMap::from([(key_id(0), [5u8; 32])]);
        assert!(all_cert_network_key_outputs_held_locally(
            &dkg_only,
            &canonical,
            &BTreeMap::new(),
        ));

        // An unmapped item blocks startup before the material check can
        // compare its digest, regardless of whether NOA is enabled.
        let unmapped = cert_with_reconfiguration_items(vec![(network_key_id(200), [3u8; 32])]);
        assert!(!all_cert_network_key_outputs_held_locally(
            &unmapped,
            &BTreeMap::new(),
            &BTreeMap::new(),
        ));
        // Registering the mapping arms the gate for that same key: now the
        // missing local output DOES hold the barrier closed.
        ika_core::network_key_id_mapping::register(key_id(200), network_key_id(200));
        assert!(!all_cert_network_key_outputs_held_locally(
            &unmapped,
            &BTreeMap::new(),
            &BTreeMap::new(),
        ));
    }
}
