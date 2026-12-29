use std::sync::Arc;

use quil_types::store::{ClockStore, KvDb};
use tracing::{debug, info, warn};

#[cfg(any(test, feature = "confidential-tokens"))]
use quil_hypergraph::snapshot::SCAN_MAX_AGE;
use quil_lifecycle::Supervisor;

type RemoteAppShardMap =
    std::collections::HashMap<Vec<u8>, Vec<quil_types::proto::global::AppShardInfo>>;

/// The shard info one archive gave, and that archive as logs name peers.
type ReportedAppShards = (RemoteAppShardMap, Option<String>);

/// The global anchor a mint or settlement claim through this node may cite:
/// the least anchor among its QUIL shard engines that are keeping up with the
/// GLOBAL `head`, so the claim is admissible at any of them. `None` when none
/// is: the caller then caps at the head less `MINT_CLAIM_CITATION_LAG`, which
/// any shard whose proposer holds a GLOBAL frame within
/// `GLOBAL_ANCHOR_SAFETY_MARGIN` of the head admits.
///
/// An engine's anchor moves only when it materializes a frame, so one more
/// than the lag behind the head (or behind the freshest engine, when this
/// node's GLOBAL view trails its engines) has stopped producing. Judged
/// against the freshest engine alone, engines that all stopped together held
/// the cap where they stopped while GLOBAL moved on, and a settlement
/// included after it could not be claimed through the node.
fn claim_anchor(anchors: &[Option<u64>], head: u64) -> Option<u64> {
    let lag = quil_execution::token_intrinsic::constants::MINT_CLAIM_CITATION_LAG;
    let live: Vec<u64> = anchors
        .iter()
        .flatten()
        .copied()
        .filter(|anchor| *anchor > 0)
        .collect();
    let reference = live.iter().copied().max()?.max(head);
    live.into_iter()
        .filter(|anchor| reference - anchor <= lag)
        .min()
}

/// Where the last claim cap through this node came from, for the line logged
/// when it changes: 0 not yet asked, 1 a QUIL shard anchor, 2 the GLOBAL head
/// less the citation lag.
static CLAIM_CAP_SOURCE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Logs one line when the claim cap's source changes, so an operator sees
/// when this node's QUIL engines stop standing for the network's anchors and
/// when they recover. Bounded by the changes, at most a few per frame.
fn note_claim_cap_source(anchor: Option<u64>, head: u64, anchors: &[Option<u64>]) {
    let lag = quil_execution::token_intrinsic::constants::MINT_CLAIM_CITATION_LAG;
    let source = if anchor.is_some() { 1 } else { 2 };
    let previous = CLAIM_CAP_SOURCE.swap(source, std::sync::atomic::Ordering::Relaxed);
    if previous == source {
        return;
    }
    match anchor {
        Some(cap) => info!(
            cap,
            head,
            ?anchors,
            cap_source = "QUIL shard anchor",
            "mint claim witness: claim cap source changed"
        ),
        None => info!(
            cap = head.saturating_sub(lag),
            head,
            lag,
            ?anchors,
            cap_source = "GLOBAL head minus citation lag",
            reason = "no QUIL engine of this node has materialized a frame anchored within the \
                      lag of the GLOBAL head",
            ends_when = "a QUIL engine materializes a frame; check its workers' frame progress",
            "mint claim witness: claim cap source changed"
        ),
    }
}

fn has_nonzero_remote_shard_size(shards: &RemoteAppShardMap) -> bool {
    shards
        .values()
        .flatten()
        .any(|info| info.size.iter().any(|b| *b != 0))
}

/// Whether `GetShardInfo` must take shard sizes from the archives rather than
/// from the local view. Only an archive materializes app shards. A regular
/// node's master store holds no app data and need not hold the committed
/// grid, so its only nonzero local sizes are the nominal sizes of shards GLOBAL
/// has committed outputs into: a view of a few KB that must never stand for
/// the network.
fn local_shard_info_incomplete(basis: &num_bigint::BigInt, archive_mode: bool) -> bool {
    !archive_mode || basis.sign() == num_bigint::Sign::NoSign
}

/// A connection this process shares with an archive.
type SharedArchiveClient = quil_rpc::archive_client::shared::Shared<quil_rpc::ArchiveClient>;

/// Each shard's info from `client`; `shared`, the shared connection it
/// rides (if any), gets each request's outcome.
async fn fetch_remote_app_shards(
    client: &mut quil_rpc::ArchiveClient,
    shared: Option<&SharedArchiveClient>,
    shard_keys: &[Vec<u8>],
) -> RemoteAppShardMap {
    let mut out = RemoteAppShardMap::with_capacity(shard_keys.len());
    for shard_key in shard_keys {
        let fetched = client.get_app_shards(shard_key.clone(), Vec::new()).await;
        if let Some(shared) = shared {
            shared.settle(
                fetched.as_ref().map(|_| ()),
                quil_rpc::archive_client::SHARED_SHORT,
            );
        }
        match fetched {
            Ok(infos) => {
                out.insert(shard_key.clone(), infos);
            }
            Err(e) => {
                tracing::debug!(error = %e, "remote shard info: get_app_shards failed for one shard")
            }
        }
    }
    out
}

/// The filters this prover currently owns, for `GetShardInfo`'s
/// `include_all == false` view.
///
/// The registry has two lookups and both take a bare `&[u8]`: `get_provers` is
/// keyed by *confirmation filter*, `get_prover_info` by *address*. This site
/// asked `get_provers` for the local address. An address is never a filter key
/// — `SharedProverRegistry::get_provers` misses `filter_cache` and returns
/// empty — so the owned set was always empty and `include_all == false`
/// filtered every shard away: `qclient node prover shards` printed "No
/// allocated shards" on a node whose `node prover status` listed twenty-seven.
/// `GetNodeInfo` builds the same view from `get_prover_info`, and this matches
/// its liveness predicate so the two surfaces agree allocation for allocation.
fn owned_filters(
    registry: &dyn quil_types::consensus::ProverRegistry,
    address: &[u8],
    frame_number: u64,
) -> std::collections::HashSet<Vec<u8>> {
    match registry.get_prover_info(address) {
        Ok(Some(info)) => owned_filters_of(&info, frame_number),
        _ => std::collections::HashSet::new(),
    }
}

/// [`owned_filters`] of one registry read.
fn owned_filters_of(
    info: &quil_types::consensus::ProverInfo,
    frame_number: u64,
) -> std::collections::HashSet<Vec<u8>> {
    info.allocations
        .iter()
        .filter(|a| owned(a, frame_number))
        .map(|a| a.confirmation_filter.clone())
        .collect()
}

/// Whether the prover owns allocation `a` at `frame_number`.
fn owned(a: &quil_types::consensus::ProverAllocationInfo, frame_number: u64) -> bool {
    // Same predicate as `GetNodeInfo`. `ExpiredEpoch` is an Active
    // data-shard allocation that missed this epoch's re-confirm: not
    // live, but not lost either — it comes back the moment the prover
    // re-registers. `status` shows it as `re-confirm!`, so dropping it
    // here would put the two surfaces back into disagreement over
    // exactly the allocation the operator most needs to act on.
    let eff = a.effective_status(frame_number);
    eff.is_live() || eff == quil_types::consensus::EffectiveStatus::ExpiredEpoch
}

/// The first epoch each of the prover's owned allocations was active in, by
/// filter: the epoch after its join confirmed (`EffectiveStatus` defers
/// activation to that boundary), 0 for one confirmed before the field was
/// recorded, and never (`u64::MAX`) for one still joining. Where a filter has
/// more than one, the earliest. Empty for a prover the registry lacks
/// (`info` `None`).
fn seat_active_epochs(
    info: Option<&quil_types::consensus::ProverInfo>,
    frame_number: u64,
) -> std::collections::BTreeMap<Vec<u8>, u64> {
    use quil_types::consensus::{epoch_for_frame, ProverStatus};
    let mut epochs = std::collections::BTreeMap::new();
    let Some(info) = info else {
        return epochs;
    };
    for a in &info.allocations {
        // The same allocations as `owned_filters`.
        if !owned(a, frame_number) {
            continue;
        }
        let from = match a.status {
            ProverStatus::Joining => u64::MAX,
            _ if a.join_confirm_frame_number > 0 => {
                epoch_for_frame(a.join_confirm_frame_number) + 1
            }
            _ => 0,
        };
        epochs
            .entry(a.confirmation_filter.clone())
            .and_modify(|e: &mut u64| *e = (*e).min(from))
            .or_insert(from);
    }
    epochs
}

pub(crate) struct GrpcArgs {
    pub frame_observations_path: std::path::PathBuf,
    /// Where approved diagnostics log bundles wait for their requester.
    pub diagnostics_spool: std::path::PathBuf,
    /// Where this node approves allowlisted peers' log requests itself
    /// from: its log files and token-map directory; `None` when it writes
    /// no log files, leaving requests to its operator.
    pub diagnostics_auto: Option<quil_rpc::diagnostics_logs::AutoApproval>,
    /// Rebuilds legacy committees; served to the node's standalone workers.
    pub historical_committees:
        Arc<std::sync::OnceLock<Arc<super::historical_committees::HistoricalCommittees>>>,
    /// Holds standalone workers' reward proofs back during a coverage halt, as
    /// thread workers' are.
    pub halt_state: Arc<quil_engine::halt_state::HaltState>,
    /// Kept shard sizes shared with every other reader in the node.
    pub committed_shard_sizes: Arc<quil_engine::shard_info::CommittedShardSizes>,
    /// Filter → covering thread worker's stores (wallet reads of app state).
    pub worker_app_states: super::worker_manager::WorkerAppStates,
    pub config: quil_config::Config,
    pub network: u8,
    pub archive_mode: bool,
    pub db_arc: Arc<quil_store::RocksDb>,
    pub clock_store: Arc<quil_store::RocksClockStore>,
    pub hg_store: Arc<quil_store::RocksHypergraphStore>,
    pub message_collector: Arc<quil_engine::message_collector::MessageCollector>,
    pub current_frame: Arc<quil_engine::current_frame::CurrentFrame>,
    pub last_global_head_frame: Arc<std::sync::atomic::AtomicU64>,
    /// The GLOBAL executor (archives): the health report reads its last
    /// executed frame.
    pub global_executor: Option<Arc<quil_engine::frame_materializer::FrameMaterializer>>,
    pub prover_address: [u8; 32],
    pub prover_registry: Arc<quil_execution::SharedProverRegistry>,
    /// Peer→prover-key registry (KeyRegistry gossip), used to gate submit RPCs to
    /// ACTIVE provers (Go `authenticateProverFromContext`).
    pub signer_registry: Arc<quil_p2p::SignerRegistry>,
    pub prover_pipeline: Arc<quil_engine::prover_pipeline::ProverPipeline>,
    pub worker_manager: Arc<dyn quil_engine::worker::WorkerManager>,
    pub inclusion_prover: Arc<dyn quil_types::crypto::InclusionProver>,
    pub peer_id: quil_p2p::PeerId,
    pub p2p_handle: quil_p2p::node::P2PHandle,
    /// The master's addresses of the last published PeerInfo.
    pub announced_addrs: tokio::sync::watch::Receiver<super::peer_info_publisher::AnnouncedAddrs>,
    /// Receives the multiaddr the peer gRPC listener serves once it is bound.
    pub stream_served: tokio::sync::watch::Sender<String>,
    pub file_key_manager: Arc<quil_keys::FileKeyManager>,
    pub mtls_seed: Option<[u8; 57]>,
    pub crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    pub exec_manager: Arc<quil_execution::ExecutionEngineManager>,
    pub shard_engines: Arc<
        parking_lot::RwLock<
            std::collections::HashMap<Vec<u8>, quil_engine::app_engine::AppEngineHandle>,
        >,
    >,
    pub remote_fee_workers:
        Arc<std::sync::OnceLock<Arc<quil_engine::remote_worker::RemoteWorkerManager>>>,
    pub peer_info_cache:
        Arc<parking_lot::RwLock<std::collections::HashMap<Vec<u8>, quil_p2p::CanonicalPeerInfo>>>,
    pub key_store: Arc<quil_store::RocksKeyStore>,
    pub metrics_handle: Option<metrics_exporter_prometheus::PrometheusHandle>,
    pub global_msg_tx:
        tokio::sync::broadcast::Sender<quil_types::proto::global::StreamGlobalMessagesResponse>,
    pub archive_pool: Arc<quil_rpc::ArchiveEndpointPool>,
    /// Archives: where the app-shard frame service reports each numbered
    /// frame a peer asks for and the store lacks, for the ingest to recover.
    pub app_frame_misses: Option<tokio::sync::mpsc::Sender<(Vec<u8>, u64)>>,
    pub spawner: quil_lifecycle::DetachedSpawner<anyhow::Error>,
    /// Receive side of the direct global-consensus transport: peers'
    /// `SubmitGlobalConsensus` RPCs are admitted here, within size limits and
    /// budgets, into the message loop's remote consensus queues.
    pub consensus_intake: Arc<super::consensus_intake::ConsensusIntake>,
    /// The message loop's self-loopback: a shard-domain submission this node
    /// publishes reaches its own engines through it, as if gossiped.
    pub consensus_loopback: tokio::sync::mpsc::Sender<quil_p2p::node::ReceivedMessage>,
}

/// Serves forest-sync JMT nodes/values from the local CRDT's forest — the
/// server half of the efficient Merkle-diff sync ([`quil_forest::diff_leaves`]).
pub(crate) struct CrdtForestServer(pub(crate) Arc<quil_hypergraph::HypergraphCrdt>);

impl quil_rpc::global_service::ForestServer for CrdtForestServer {
    /// Served without the commit lock
    /// ([`quil_hypergraph::crdt::ServedGlobalReads`]), so a GLOBAL
    /// finalization holding it holds no server task.
    fn global_vertex_proof(&self, root: [u8; 32], address: [u8; 32]) -> Option<Vec<u8>> {
        let proof = self
            .0
            .served_global_reads()
            .and_then(|reads| reads.membership(&root, &address))
            .ok()??;
        let bytes = quil_forest::MembershipProof {
            inputs: vec![proof],
        }
        .to_bytes();
        (bytes.len() <= quil_engine::storage_history::MAX_GLOBAL_VERTEX_PROOF_BYTES)
            .then_some(bytes)
    }
    fn serve_node(&self, shard_id: &[u8], phase: u32, node_key: &[u8]) -> Option<Vec<u8>> {
        self.0.serve_forest_node(shard_id, phase as usize, node_key)
    }
    fn serve_value(
        &self,
        shard_id: &[u8],
        phase: u32,
        version: u64,
        key_hash: [u8; 32],
    ) -> Option<Vec<u8>> {
        self.0
            .serve_forest_value(shard_id, phase as usize, version, key_hash)
    }
    fn serve_head(&self, shard_id: &[u8], phase: u32) -> Option<(u64, [u8; 32])> {
        self.0.serve_forest_head(shard_id, phase as usize)
    }
    fn serve_leaves(
        &self,
        shard_id: &[u8],
        phase: u32,
        version: u64,
        first: &[u8; 32],
        last: &[u8; 32],
        after: Option<&[u8; 32]>,
    ) -> Option<(Vec<([u8; 32], Vec<u8>)>, bool)> {
        use quil_rpc::global_service::{MAX_FOREST_BATCH_BYTES, MAX_FOREST_LEAVES};
        self.0.serve_forest_leaves(
            shard_id,
            phase as usize,
            version,
            first,
            last,
            after,
            MAX_FOREST_LEAVES,
            MAX_FOREST_BATCH_BYTES,
        )
    }
    fn serve_preimage(&self, shard_id: &[u8], phase: u32, key_hash: [u8; 32]) -> Option<Vec<u8>> {
        self.0
            .serve_forest_preimage(shard_id, phase as usize, key_hash)
    }
    fn serve_vertex_blob(
        &self,
        shard_key: &[u8],
        phase: u32,
        id: &[u8],
        version: Option<u64>,
    ) -> Option<Vec<u8>> {
        if shard_key.len() < 35 {
            return None;
        }
        let shard = quil_types::store::ShardKey {
            l1: [shard_key[0], shard_key[1], shard_key[2]],
            l2: shard_key[3..35].try_into().ok()?,
        };
        self.0
            .serve_vertex_blob(&shard, phase as usize, id, version)
    }
    fn resolve_root(&self, shard_id: &[u8], phase: u32, root: [u8; 32]) -> Option<(u64, u64)> {
        self.0.resolve_root(shard_id, phase as usize, root)
    }
    fn serve_app_manifest(
        &self,
        app_address: &[u8],
        phase: u32,
        app_root: [u8; 32],
    ) -> Option<Vec<(Vec<u8>, [u8; 32], u64)>> {
        self.0
            .serve_app_manifest(app_address, phase as usize, app_root)
    }
}

/// Serves QCT3 coin/escrow discovery, indexed membership and mint witnesses.
struct CrdtCoinWitness {
    crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    clock: Arc<dyn quil_types::store::ClockStore>,
    #[cfg(feature = "confidential-tokens")]
    network: u8,
    #[cfg(feature = "confidential-tokens")]
    coin_feed_issuer: [u8; 32],
    #[cfg(feature = "confidential-tokens")]
    archive_mode: bool,
    #[cfg(feature = "confidential-tokens")]
    witness_index: Arc<crate::witness_index::NodeWitnessIndex>,
    /// QUIL's legacy coins by owner. Built only on an archive, which holds the
    /// whole application; other nodes ask an archive.
    #[cfg(feature = "confidential-tokens")]
    legacy_index: Option<Arc<crate::legacy_index::LegacyOwnerIndex>>,
    /// The QUIL shard's latest certified global anchor seen by this node's
    /// shard engines (local or remote workers), bounding mint-claim citations.
    shard_anchor: Arc<dyn Fn() -> Option<u64> + Send + Sync>,
    /// Application state held by this node's thread workers rather than the
    /// master's stores: filter → worker stores. Wallet scans and coin
    /// witnesses for such an application read the worker's CRDT and index.
    #[cfg(feature = "confidential-tokens")]
    worker_app_states: super::worker_manager::WorkerAppStates,
    #[cfg(feature = "confidential-tokens")]
    spawner: quil_lifecycle::DetachedSpawner<anyhow::Error>,
    /// Scans in progress over an application held in SEVERAL local worker
    /// stores: the identity handed to the wallet → each store's own retained
    /// snapshot, plus the root every page of that scan advertises.
    #[cfg(feature = "confidential-tokens")]
    composite_scans: parking_lot::Mutex<std::collections::HashMap<[u8; 32], CompositeScan>>,
}

/// One wallet scan spanning several worker stores of one application.
///
/// An application's shards partition its data addresses, and a scan walks
/// addresses in ascending order, so the scan is the concatenation of each
/// store's scan in range order. Every store keeps its own retained snapshot;
/// the wallet sees one identity and one root for the whole scan. Pages
/// advertise the CANONICAL application root, which is the same record in every
/// store once delivered; the first page's copy is kept so that a store one
/// delivery behind cannot make the scan look as if its root had moved.
#[cfg(any(test, feature = "confidential-tokens"))]
struct CompositeScan {
    /// `(filter, that store's scan identity)`, in address-range order.
    stores: Vec<(Vec<u8>, [u8; 32])>,
    root_record: Option<Vec<u8>>,
    /// Bootstrap watermarks from these exact source snapshots (Coin scans only).
    change_sources: Option<Vec<(Vec<u8>, Vec<u8>)>>,
    /// When the scan started, against [`SCAN_MAX_AGE`].
    created: std::time::Instant,
    /// When a page of the scan was last read.
    used: std::time::Instant,
    /// Pages served, for the expiry log.
    pages: u64,
}

/// A scan nobody has paged for this long is dropped, as each store drops a
/// scan snapshot nobody pages. A scan still paging lives until
/// [`SCAN_MAX_AGE`] after its start, as each store's scan snapshot does: a
/// fixed 900 s failed every wallet whose page budget (2,048 pages) took
/// longer to page, as a scan forwarded to an archive can, while paging alone
/// must not keep the stores' snapshots pinned.
#[cfg(any(test, feature = "confidential-tokens"))]
const COMPOSITE_SCAN_IDLE: std::time::Duration = quil_hypergraph::snapshot::SCAN_IDLE;
#[cfg(any(test, feature = "confidential-tokens"))]
const MAX_COMPOSITE_SCANS: usize = 64;

/// Drop multi-store scans idle past [`COMPOSITE_SCAN_IDLE`] or started more
/// than [`SCAN_MAX_AGE`] ago, as each store releases its scan snapshots;
/// continuing a dropped scan reports it expired, so the client restarts it.
/// Logs one info line per sweep that drops scans for age.
#[cfg(any(test, feature = "confidential-tokens"))]
fn expire_composite_scans(scans: &mut std::collections::HashMap<[u8; 32], CompositeScan>) {
    let (mut aged, mut oldest, mut pages) = (0usize, std::time::Duration::ZERO, 0u64);
    scans.retain(|_, scan| {
        let age = scan.created.elapsed();
        if age >= SCAN_MAX_AGE {
            aged += 1;
            oldest = oldest.max(age);
            pages += scan.pages;
            return false;
        }
        scan.used.elapsed() < COMPOSITE_SCAN_IDLE
    });
    if aged > 0 {
        info!(
            released = aged,
            oldest_age_secs = oldest.as_secs(),
            pages_served = pages,
            max_age_secs = SCAN_MAX_AGE.as_secs(),
            "multi-store wallet scans released at their maximum age; a client still \
             paging one is told the scan expired and must restart it"
        );
    }
}

/// How long every store of `scan` keeps its snapshot, and the scan itself.
#[cfg(any(test, feature = "confidential-tokens"))]
fn composite_scan_remaining(
    scan: &CompositeScan,
    sources: &[(Vec<u8>, Arc<quil_hypergraph::HypergraphCrdt>)],
) -> Option<std::time::Duration> {
    let own = SCAN_MAX_AGE.saturating_sub(scan.created.elapsed());
    scan.stores.iter().try_fold(own, |least, (filter, id)| {
        let (_, crdt) = sources.iter().find(|(held, _)| held == filter)?;
        Some(least.min(crdt.scan_snapshot_remaining(id)?))
    })
}

/// The peer listener's deadline for a PQNoise handshake.
const PQ_HANDSHAKE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// PQNoise handshakes the peer listener dropped at their deadline, logged
/// at most once a minute with their count, and at most a minute after the
/// first one not yet logged. The dialer is unknown until its handshake
/// completes, so the line names none.
#[derive(Default)]
struct HandshakeTimeouts {
    state: std::sync::Mutex<TimeoutCount>,
}

#[derive(Default)]
struct TimeoutCount {
    /// When the last line was logged.
    logged_at: Option<std::time::Instant>,
    /// Timeouts since.
    pending: u64,
    /// A flush of `pending` is scheduled.
    flush_scheduled: bool,
}

/// What a counted timeout or a scheduled flush calls for.
#[derive(Debug, PartialEq, Eq)]
enum TimeoutsDue {
    /// Log now: the timeouts since the previous line and how long ago that
    /// line was.
    Log(u64, Option<std::time::Duration>),
    /// Flush the count after this long, when the next line is due.
    FlushAfter(std::time::Duration),
    /// Nothing to log: counted for a scheduled flush, or already logged.
    Nothing,
}

impl HandshakeTimeouts {
    const EVERY: std::time::Duration = std::time::Duration::from_secs(60);

    /// Count a timeout at `now`.
    fn record(&self, now: std::time::Instant) -> TimeoutsDue {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.pending += 1;
        match state.logged_at.map(|at| now.saturating_duration_since(at)) {
            Some(since) if since < Self::EVERY => {
                if std::mem::replace(&mut state.flush_scheduled, true) {
                    TimeoutsDue::Nothing
                } else {
                    TimeoutsDue::FlushAfter(Self::EVERY - since)
                }
            }
            since => {
                state.logged_at = Some(now);
                TimeoutsDue::Log(std::mem::take(&mut state.pending), since)
            }
        }
    }

    /// The scheduled flush at `now`. A line logged since it was scheduled
    /// defers the timeouts counted after it until the next line is due.
    fn flush(&self, now: std::time::Instant) -> TimeoutsDue {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.pending == 0 {
            state.flush_scheduled = false;
            return TimeoutsDue::Nothing;
        }
        match state.logged_at.map(|at| now.saturating_duration_since(at)) {
            Some(since) if since < Self::EVERY => TimeoutsDue::FlushAfter(Self::EVERY - since),
            since => {
                state.flush_scheduled = false;
                state.logged_at = Some(now);
                TimeoutsDue::Log(std::mem::take(&mut state.pending), since)
            }
        }
    }
}

/// Count a handshake the peer listener dropped at its deadline. Called on
/// the handshake runtime, which runs the scheduled flush.
fn note_handshake_timeout() {
    static TIMEOUTS: std::sync::OnceLock<HandshakeTimeouts> = std::sync::OnceLock::new();
    let timeouts = TIMEOUTS.get_or_init(HandshakeTimeouts::default);
    match timeouts.record(std::time::Instant::now()) {
        TimeoutsDue::Log(count, since) => log_handshake_timeouts(count, since),
        TimeoutsDue::FlushAfter(mut delay) => {
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(delay).await;
                    match timeouts.flush(std::time::Instant::now()) {
                        TimeoutsDue::Log(count, since) => {
                            log_handshake_timeouts(count, since);
                            break;
                        }
                        TimeoutsDue::FlushAfter(again) => delay = again,
                        TimeoutsDue::Nothing => break,
                    }
                }
            });
        }
        TimeoutsDue::Nothing => {}
    }
}

fn log_handshake_timeouts(timeouts: u64, since: Option<std::time::Duration>) {
    info!(timeouts, since_previous_line_secs = %since.map_or_else(|| "none".to_string(), |d| d.as_secs().to_string()),
        deadline_secs = PQ_HANDSHAKE_DEADLINE.as_secs(), scope = "inbound connections to this node's peer gRPC listener",
        action = "connections that did not finish a PQNoise handshake in time were dropped; slow or stalled dialers \
            and scanners that never speak both count, and the line names no dialer; a steady high count may mean \
            this node's handshake runtime is overloaded: report it with this line",
        "PQNoise handshakes timed out on the peer gRPC listener");
}

/// Whether `peer` (a `PeerId::to_bytes()`) resolves, through its verified
/// KeyRegistry binding, to a prover that is active or holds an active
/// allocation.
pub(crate) fn peer_is_active_prover(
    signer_registry: &quil_p2p::SignerRegistry,
    prover_registry: &dyn quil_types::consensus::ProverRegistry,
    peer: &[u8],
) -> bool {
    let Some(prover_key) = signer_registry.prover_key_for_peer_id(peer) else {
        return false;
    };
    let Ok(addr) =
        quil_execution::global_intrinsic::materialize::prover_address_from_pubkey(&prover_key)
    else {
        return false;
    };
    matches!(
        prover_registry.get_prover_info(&addr),
        Ok(Some(info))
            if info.status == quil_types::consensus::ProverStatus::Active
                || info
                    .allocations
                    .iter()
                    .any(|a| a.status == quil_types::consensus::ProverStatus::Active)
    )
}

/// Where NodeService is served, for the address `listenGrpcMultiaddr` names.
#[derive(Debug, PartialEq, Eq)]
enum NodeServiceBind {
    /// A loopback address, as configured.
    Loopback(String),
    /// A non-loopback address, as configured and allowed by
    /// `listenGrpcAllowRemote`.
    Remote(String),
    /// The loopback address on the configured port: the configured
    /// non-loopback address was not allowed.
    Refused { bind: String, configured: String },
}

/// NodeService authenticates no caller, so it is served on a non-loopback
/// address only when `allow_remote` (`listenGrpcAllowRemote`) is set. An
/// address that does not parse is left for the server to refuse.
fn node_service_bind(configured: String, allow_remote: bool) -> NodeServiceBind {
    match configured.parse::<std::net::SocketAddr>() {
        Ok(addr) if !addr.ip().is_loopback() && !allow_remote => NodeServiceBind::Refused {
            bind: std::net::SocketAddr::from(([127, 0, 0, 1], addr.port())).to_string(),
            configured,
        },
        Ok(addr) if !addr.ip().is_loopback() => NodeServiceBind::Remote(configured),
        _ => NodeServiceBind::Loopback(configured),
    }
}

/// How often refused peer submits are summarized in the log.
const SUBMIT_REFUSAL_REPORT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// The message collector's refusal reasons, as the summary names them.
const SUBMIT_REFUSAL_NAMES: [&str; 17] = [
    "prover_only",
    "unknown_shard",
    "rank_full",
    "invalid_shard_frame",
    "awaiting_execution",
    "no_proposer",
    "invalid_alt_shard_update",
    "shield_claimed",
    "unsendable_seal",
    "applied_seat_part",
    "share_full",
    "window_ended",
    "seal_room_kept",
    "verifier_busy",
    "not_canonical",
    "precommit_unchecked",
    "unproposable_bundle",
];

fn submit_refusal_slot(refusal: quil_engine::message_collector::Refusal) -> usize {
    use quil_engine::message_collector::{Refusal, Share};
    match refusal {
        Refusal::ProverOnly => 0,
        Refusal::UnknownShard => 1,
        Refusal::RankFull => 2,
        Refusal::InvalidShardFrame => 3,
        Refusal::AwaitingExecution => 4,
        Refusal::NoProposer => 5,
        Refusal::InvalidAltShardUpdate => 6,
        Refusal::ShieldClaimed => 7,
        Refusal::UnsendableSeal => 8,
        Refusal::AppliedSeatPart => 9,
        // Room in the active provers' share kept for a proof due no later:
        // counted apart from a full share, which it reads as to senders of
        // every release.
        Refusal::ShareFull(Share::SealsKept) => 12,
        // Senders read every full share as a full rank. This node's line
        // counts apart the shares the collector expects to fill
        // (`Share::expected`): a full storage epoch proof share is no sign of
        // a failing duty.
        Refusal::ShareFull(share) if share.expected() => 10,
        Refusal::ShareFull(_) => 2,
        Refusal::WindowEnded => 11,
        Refusal::VerifierBusy => 13,
        Refusal::NotCanonical => 14,
        Refusal::PrecommitUnchecked => 15,
        Refusal::UnproposableBundle => 16,
    }
}

/// Peer submits the message collector refused since the last line: the
/// first is logged at once, the rest at most once per
/// [`SUBMIT_REFUSAL_REPORT_INTERVAL`], with the next refusal after it.
struct SubmitRefusals {
    counts: [u64; SUBMIT_REFUSAL_NAMES.len()],
    /// Of the `rank_full` count, the refusals over a capacity messages' share
    /// ([`Share::capacity`](quil_engine::message_collector::Share::capacity)).
    capacity_full: u64,
    latest_peer: String,
    latest_reason: &'static str,
    logged_at: Option<std::time::Instant>,
}

#[derive(Debug, PartialEq, Eq)]
struct SubmitRefusalSummary {
    counts: [u64; SUBMIT_REFUSAL_NAMES.len()],
    capacity_full: u64,
    latest_peer: String,
    latest_reason: &'static str,
    since_previous: Option<std::time::Duration>,
}

impl SubmitRefusals {
    const fn new() -> Self {
        Self {
            counts: [0; SUBMIT_REFUSAL_NAMES.len()],
            capacity_full: 0,
            latest_peer: String::new(),
            latest_reason: "",
            logged_at: None,
        }
    }

    fn record(
        &mut self,
        refusal: quil_engine::message_collector::Refusal,
        peer: String,
        now: std::time::Instant,
    ) -> Option<SubmitRefusalSummary> {
        let slot = submit_refusal_slot(refusal);
        self.counts[slot] += 1;
        if let quil_engine::message_collector::Refusal::ShareFull(share) = refusal {
            let rank_full = submit_refusal_slot(quil_engine::message_collector::Refusal::RankFull);
            if slot == rank_full && share.capacity() {
                self.capacity_full += 1;
            }
        }
        self.latest_peer = peer;
        self.latest_reason = refusal.reason();
        let since_previous = self.logged_at.map(|at| now.saturating_duration_since(at));
        if since_previous.is_some_and(|elapsed| elapsed < SUBMIT_REFUSAL_REPORT_INTERVAL) {
            return None;
        }
        self.logged_at = Some(now);
        Some(SubmitRefusalSummary {
            counts: std::mem::take(&mut self.counts),
            capacity_full: std::mem::take(&mut self.capacity_full),
            latest_peer: std::mem::take(&mut self.latest_peer),
            latest_reason: self.latest_reason,
            since_previous,
        })
    }
}

/// What a refused submitter is told. A node that proposes no GLOBAL frames
/// keeps no rank and executes no GLOBAL frame: "rank 76982, executed 0" would
/// read as a stalled node.
fn submit_refusal_reason(
    refusal: quil_engine::message_collector::Refusal,
    rank: u64,
    executed: u64,
    head: u64,
) -> String {
    match refusal {
        quil_engine::message_collector::Refusal::NoProposer => {
            format!("message collector rejected: {}", refusal.reason())
        }
        _ => format!(
            "message collector rejected: {} (rank {rank}, executed {executed}, head {head})",
            refusal.reason(),
        ),
    }
}

/// The reply to a peer submit `mc` refused for `refusal` at `now`, this
/// node at rank `rank` and at `(executed, head)` frames: why
/// ([`submit_refusal_reason`]), whether to send again, and when the share
/// refusing a storage epoch proof for room next frees room
/// ([`MessageCollector::seal_room_in`](quil_engine::message_collector::MessageCollector::seal_room_in)),
/// which its sender rests until.
fn submit_refusal_reply(
    mc: &quil_engine::message_collector::MessageCollector,
    refusal: quil_engine::message_collector::Refusal,
    rank: u64,
    (executed, head): (u64, u64),
    now: std::time::Instant,
) -> quil_rpc::SubmitRefusal {
    quil_rpc::SubmitRefusal {
        reason: submit_refusal_reason(refusal, rank, executed, head),
        retry: refusal.retryable(),
        retry_after: mc.seal_room_in(refusal, now),
    }
}

/// Count a refused peer submit, and log the refusals at most once a minute.
fn note_submit_refusal(
    refusal: quil_engine::message_collector::Refusal,
    peer: String,
    executed: u64,
    head: u64,
) {
    static REFUSALS: std::sync::Mutex<SubmitRefusals> =
        std::sync::Mutex::new(SubmitRefusals::new());
    let summary = REFUSALS.lock().unwrap_or_else(|e| e.into_inner()).record(
        refusal,
        peer,
        std::time::Instant::now(),
    );
    if let Some(summary) = summary {
        log_submit_refusals(&summary, executed, head);
    }
}

fn log_submit_refusals(summary: &SubmitRefusalSummary, executed: u64, head: u64) {
    let counts = SUBMIT_REFUSAL_NAMES
        .iter()
        .zip(summary.counts)
        .map(|(name, count)| format!("{name}={count}"))
        .collect::<Vec<_>>()
        .join(" ");
    let window = match summary.since_previous {
        Some(elapsed) => format!("the last {}s", elapsed.as_secs()),
        None => "startup".to_string(),
    };
    let (latest_peer, latest_reason) = (&summary.latest_peer, summary.latest_reason);
    if summary.counts[submit_refusal_slot(quil_engine::message_collector::Refusal::NoProposer)] > 0
    {
        info!(
            scope = "peer",
            action = "nothing to fix on this node; the submitting node's operator should remove \
                      this node from its engine.archiveEndpoints",
            %latest_peer,
            "gRPC submits refused since {window}: {counts}; a peer sends GLOBAL messages to this \
             node as if it were an archive, and this node proposes no GLOBAL frames"
        );
    } else if let Some((duty_failing, full)) = full_refusals_note(summary) {
        macro_rules! full_line {
            ($level:ident) => {
                $level!(
                    executed,
                    head,
                    %latest_peer,
                    latest_reason,
                    "gRPC submits refused by the message collector since {window}: {counts}; \
                     {full}; submitters are told why and retry"
                )
            };
        }
        if duty_failing {
            full_line!(warn);
        } else {
            full_line!(info);
        }
    } else {
        info!(
            executed,
            head,
            %latest_peer,
            latest_reason,
            "gRPC submits refused by the message collector since {window}: {counts}; submitters \
             are told why and retry awaiting_execution and precommit_unchecked ones; \
             unknown_shard and invalid_shard_frame are the senders' unless this node's execution \
             trails its head; not_canonical is always the sender's"
        );
    }
}

/// What the full-mempool refusals of `summary` mean, if any: whose problem
/// each is and how long it lasts, and whether a duty fails (the line warns)
/// or only storage epoch proofs filled their share (`share_full`, at info).
fn full_refusals_note(summary: &SubmitRefusalSummary) -> Option<(bool, String)> {
    use quil_engine::message_collector::{Refusal, Share};
    let rank_full = summary.counts[submit_refusal_slot(Refusal::RankFull)];
    let capacity = summary.capacity_full > 0;
    let mempool = rank_full > summary.capacity_full;
    let share_full = summary.counts[submit_refusal_slot(Refusal::ShareFull(Share::Seals))] > 0;
    let kept = summary.counts[submit_refusal_slot(Refusal::ShareFull(Share::SealsKept))] > 0;
    let notes: Vec<&str> = [
        (mempool, RANK_FULL_NOTE),
        (capacity, CAPACITY_FULL_NOTE),
        (share_full, SHARE_FULL_NOTE),
        (kept, SEAL_ROOM_KEPT_NOTE),
    ]
    .into_iter()
    .filter_map(|(counted, note)| counted.then_some(note))
    .collect();
    (!notes.is_empty()).then(|| (mempool || capacity, notes.join("; ")))
}

const RANK_FULL_NOTE: &str = "rank_full means this node's mempool is at its cap, which a node \
                              whose GLOBAL execution trails its head reaches first";
const CAPACITY_FULL_NOTE: &str = "rank_full refusals of capacity messages over their \
                                  share, other senders' half of it or one sender's, if they \
                                  last, mean members send capacity messages faster than GLOBAL \
                                  carries them: check the release of latest_capacity_sender in \
                                  the message collector's line refusing submits over their class \
                                  share";
const SHARE_FULL_NOTE: &str = "share_full counts storage epoch proofs over their share of this \
                               node's mempool: active provers' proofs, other senders' proofs or \
                               one sender's proofs (latest_reason, the last refusal of any kind, \
                               names its share when it is one of these); they fill it as each \
                               epoch boundary's proofs arrive, senders resend, and frames free \
                               the room within about 25 minutes: nothing to fix on this node for \
                               these";
const SEAL_ROOM_KEPT_NOTE: &str = "seal_room_kept counts active provers' storage epoch proofs \
                                   refused while their share had room, kept for another \
                                   prover's proof due no later that it refused before; that \
                                   proof takes the room when it is sent again: nothing to fix \
                                   on this node for these";

/// The open files the peer listener derives its connection cap from: the
/// process's limit less the table budget of its archive store
/// ([`quil_store::open_files::archive_table_files`]).
fn listener_fd_limit(fd_limit: u64, archive_table_files: u64) -> u64 {
    fd_limit.saturating_sub(archive_table_files)
}

/// The peer listener's connection caps and the readings they came from.
struct PeerListenerCaps {
    limiter: Arc<quil_rpc::connection_limits::ConnectionLimiter>,
    fd_limit: u64,
    archive_table_files: u64,
}

/// The peer listener's connection caps (`quil_rpc::connection_limits`):
/// per public source address and in all, each from `p2p` unless 0. The
/// total is else derived from the soft open file limit under `limits` (1024
/// when unreadable) less the archive store's table budget, so connections
/// and tables never sum past the limit (`quil_store::open_files`).
fn peer_listener_caps(
    p2p: &quil_config::P2PConfig,
    limits: &dyn quil_store::open_files::FileLimits,
) -> PeerListenerCaps {
    let fd_limit = limits.get().map_or(1024, |limit| limit.soft);
    let archive_table_files = quil_store::open_files::archive_table_files();
    let limiter = quil_rpc::connection_limits::ConnectionLimiter::new(
        match p2p.stream_max_connections_per_source {
            0 => quil_rpc::connection_limits::DEFAULT_MAX_CONNECTIONS_PER_SOURCE,
            n => n,
        },
        match p2p.stream_max_connections {
            0 => quil_rpc::connection_limits::default_max_connections(listener_fd_limit(
                fd_limit,
                archive_table_files,
            )),
            n => n,
        },
    );
    PeerListenerCaps {
        limiter,
        fd_limit,
        archive_table_files,
    }
}

/// Requests one peer connection may carry at once. A compliant client queues
/// past it rather than failing.
const PEER_MAX_STREAMS_PER_CONNECTION: u32 = 256;

/// How long a peer request may take until its response starts (a streaming
/// response's stream then runs on). It bounds a request whose body arrives
/// slowly as well as a slow handler; every handler answers well within it, and
/// peers give up sooner.
const PEER_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

fn log_connection_refusals(
    limiter: &quil_rpc::connection_limits::ConnectionLimiter,
    report: &quil_rpc::connection_limits::RefusalReport,
) {
    warn!(
        per_source = report.per_source,
        total = report.total,
        reserve = report.reserve,
        open = report.open,
        max_connections = limiter.total(),
        max_per_source = limiter.per_source(),
        latest_source = %report
            .latest_source
            .map_or_else(|| "none".to_string(), |ip| ip.to_string()),
        since_previous_line_secs = %report
            .since_previous
            .map_or_else(|| "none".to_string(), |d| d.as_secs().to_string()),
        "peer gRPC listener refused connections: per_source counts a source address at its cap \
         (p2p.streamMaxConnectionsPerSource), total the listener at its cap \
         (p2p.streamMaxConnections), reserve a connection kept for active provers and the GLOBAL \
         committee whose peer was neither; one source at its cap is a peer opening too many \
         connections, a steady total count a node that needs a higher cap or open file limit"
    );
}

/// The shard path of a full filter, and the last address of its range.
#[cfg(any(test, feature = "confidential-tokens"))]
pub(super) fn shard_range(filter: &[u8]) -> Option<(quil_types::execution::ShardPath, [u8; 32])> {
    let (_, bits) = quil_forest::decode_shard_filter_or_root(filter, 32)?;
    if bits.len() > 256 {
        return None;
    }
    let mut last = [0xffu8; 32];
    for (i, bit) in bits.iter().enumerate() {
        if !bit {
            last[i / 8] &= !(0x80 >> (i % 8));
        }
    }
    Some((quil_types::execution::ShardPath::from_bits(&bits), last))
}

/// One store's contribution to a page.
#[cfg(any(test, feature = "confidential-tokens"))]
struct StorePage<T> {
    entries: Vec<([u8; 32], T)>,
    cursor: Option<[u8; 32]>,
    has_more: bool,
    root_record: Option<Vec<u8>>,
}

#[cfg(feature = "confidential-tokens")]
fn coin_store_page(
    snapshot: &dyn quil_types::store::SnapshotReadable,
    network: &[u8; 32],
    domain: &[u8; 32],
    after: Option<&[u8; 32]>,
) -> quil_types::error::Result<StorePage<quil_execution::token_intrinsic::state::StoredCoin>> {
    use quil_execution::token_intrinsic::scan::{
        scan_wallet_page, unrooted_coins_error, WalletPage,
    };
    use quil_types::{error::QuilError, store::VertexPageLimits};
    let limits = VertexPageLimits {
        max_entries: 8,
        max_bytes: 240 * 1024,
    };
    let page = scan_wallet_page(snapshot, network, domain, after, limits)?;
    match page {
        WalletPage::NoRoot { cursor, has_more } => Ok(StorePage {
            entries: Vec::new(),
            cursor,
            has_more,
            root_record: None,
        }),
        WalletPage::UnrootedCoins => Err(unrooted_coins_error()),
        WalletPage::Page(page) => Ok(StorePage {
            entries: page.coins,
            cursor: page.cursor,
            has_more: page.has_more,
            root_record: Some(
                page.root
                    .encode()
                    .map_err(|e| QuilError::Internal(format!("coin scan root: {e:?}")))?
                    .to_vec(),
            ),
        }),
    }
}

/// Serve one page of a scan over an application held in several local worker
/// stores. `scan_store` reads one page from one store's retained snapshot (it
/// is told which store). Returns `(scan identity, root, entries, cursor,
/// has_more)`.
#[allow(clippy::type_complexity)]
/// Whether a set of shard bit paths covers every address of an application:
/// the root, or a complete binary partition (every branch below the root is
/// either a path in the set or split into two covered halves).
pub(crate) fn shard_paths_cover_application(paths: &[Vec<bool>]) -> bool {
    fn covers(paths: &[Vec<bool>], prefix: &mut Vec<bool>) -> bool {
        if paths.iter().any(|p| p == prefix) {
            return true;
        }
        if !paths.iter().any(|p| p.starts_with(prefix)) {
            return false;
        }
        prefix.push(false);
        let left = covers(paths, prefix);
        prefix.pop();
        prefix.push(true);
        let right = left && covers(paths, prefix);
        prefix.pop();
        right
    }
    covers(paths, &mut Vec::new())
}

#[cfg(any(test, feature = "confidential-tokens"))]
fn composite_page<T>(
    composite_scans: &parking_lot::Mutex<std::collections::HashMap<[u8; 32], CompositeScan>>,
    local: Vec<(Vec<u8>, Arc<quil_hypergraph::HypergraphCrdt>)>,
    snapshot_id: Option<&[u8; 32]>,
    after: Option<&[u8; 32]>,
    scan_store: impl Fn(
        &[u8],
        &dyn quil_types::store::SnapshotReadable,
        Option<&[u8; 32]>,
    ) -> quil_types::error::Result<StorePage<T>>,
) -> quil_types::error::Result<(
    [u8; 32],
    Option<Vec<u8>>,
    Vec<([u8; 32], T)>,
    Option<[u8; 32]>,
    bool,
)> {
    composite_page_with_coin_domain(
        composite_scans,
        &local,
        snapshot_id,
        after,
        None,
        scan_store,
    )
}

#[cfg(any(test, feature = "confidential-tokens"))]
fn composite_page_with_coin_domain<T>(
    composite_scans: &parking_lot::Mutex<std::collections::HashMap<[u8; 32], CompositeScan>>,
    local: &[(Vec<u8>, Arc<quil_hypergraph::HypergraphCrdt>)],
    snapshot_id: Option<&[u8; 32]>,
    after: Option<&[u8; 32]>,
    coin_domain: Option<&[u8; 32]>,
    scan_store: impl Fn(
        &[u8],
        &dyn quil_types::store::SnapshotReadable,
        Option<&[u8; 32]>,
    ) -> quil_types::error::Result<StorePage<T>>,
) -> quil_types::error::Result<(
    [u8; 32],
    Option<Vec<u8>>,
    Vec<([u8; 32], T)>,
    Option<[u8; 32]>,
    bool,
)> {
    {
        use quil_types::error::QuilError;
        use sha2::Digest as _;
        let mut ranged: Vec<_> = local
            .iter()
            .map(|(filter, crdt)| {
                shard_range(filter).map(|(path, last)| (last, path, filter.as_slice(), crdt))
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                QuilError::ExecutionUnavailable(
                    "a local worker store has an undecodable shard filter".into(),
                )
            })?;
        ranged.sort_by(|a, b| a.0.cmp(&b.0));

        let expired = || {
            QuilError::NotFound("coin scan snapshot unavailable or expired; restart scan".into())
        };
        let too_many = || {
            QuilError::ExecutionUnavailable("too many coin scans in progress; retry shortly".into())
        };
        if snapshot_id.is_none() {
            let mut scans = composite_scans.lock();
            expire_composite_scans(&mut scans);
            if scans.len() >= MAX_COMPOSITE_SCANS {
                return Err(too_many());
            }
        }
        // Worker captures may wait for forest maintenance. Keep the shared
        // composite table available to continuations while they do.
        let fresh = if snapshot_id.is_none() {
            let now = std::time::Instant::now();
            let mut stores = Vec::with_capacity(ranged.len());
            let mut hash = sha2::Sha256::new();
            hash.update(if coin_domain.is_some() {
                b"quil/node/composite-coin-scan/v3"
            } else {
                b"quil/node/composite-coin-scan/v2"
            });
            let mut change_sources = coin_domain.map(|_| Vec::new());
            for (_, _, filter, crdt) in &ranged {
                let generation = match coin_domain {
                    Some(domain) => crdt.acquire_or_capture_coin_scan_snapshot(None, domain)?,
                    None => crdt.acquire_or_capture_scan_snapshot(None)?,
                }
                .ok_or_else(expired)?;
                if let (Some(domain), Some(cursors)) = (coin_domain, change_sources.as_mut()) {
                    let snapshot = generation.db_snapshot.as_ref().ok_or_else(expired)?;
                    let cursor =
                        quil_store::coin_changes::snapshot_cursor(snapshot.as_ref(), domain)?;
                    if ranged.len() <= quil_types::store::MAX_COIN_CHANGE_SOURCES {
                        cursors.push((filter.to_vec(), cursor));
                    }
                }
                let scan_id = generation.scan_id.ok_or_else(expired)?;
                hash.update((filter.len() as u64).to_be_bytes());
                hash.update(filter);
                hash.update(scan_id);
                stores.push((filter.to_vec(), scan_id));
            }
            let id: [u8; 32] = hash.finalize().into();
            Some((
                id,
                CompositeScan {
                    stores,
                    root_record: None,
                    change_sources,
                    created: now,
                    used: now,
                    pages: 0,
                },
            ))
        } else {
            None
        };
        let mut scans = composite_scans.lock();
        expire_composite_scans(&mut scans);
        let id = match snapshot_id {
            Some(id) => *id,
            None => {
                let (id, scan) = fresh.expect("a new composite scan was captured");
                if !scans.contains_key(&id) && scans.len() >= MAX_COMPOSITE_SCANS {
                    return Err(too_many());
                }
                // Equal store snapshots share the original scan start time.
                scans.entry(id).or_insert(scan);
                id
            }
        };
        let scan = scans.get_mut(&id).ok_or_else(expired)?;
        if coin_domain.is_some() && scan.change_sources.is_none() {
            return Err(expired());
        }
        scan.used = std::time::Instant::now();
        scan.pages += 1;
        // Page the snapshots of the stores still ahead too: each store drops
        // one nobody pages after its idle time, or first when newer scans
        // crowd it out, and the scan would expire on reaching that store.
        for (last, _, filter, crdt) in &ranged {
            if after.is_some_and(|after| after >= last) {
                continue;
            }
            let store_scan = scan
                .stores
                .iter()
                .find(|(f, _)| f.as_slice() == *filter)
                .map(|(_, id)| *id)
                .ok_or_else(expired)?;
            let generation = crdt.acquire_or_capture_scan_snapshot(Some(&store_scan))?;
            generation.ok_or_else(expired)?;
        }

        for (index, (last, path, filter, crdt)) in ranged.iter().enumerate() {
            // Stores whose whole range lies at or below the cursor are done.
            if after.is_some_and(|after| after >= last) {
                continue;
            }
            let store_scan = scan
                .stores
                .iter()
                .find(|(f, _)| f.as_slice() == *filter)
                .map(|(_, id)| *id)
                // The node's shards changed under the scan.
                .ok_or_else(expired)?;
            let generation = crdt
                .acquire_or_capture_scan_snapshot(Some(&store_scan))?
                .ok_or_else(expired)?;
            let snapshot = generation.db_snapshot.as_ref().ok_or_else(expired)?;
            let page = scan_store(filter, snapshot.as_ref(), after)?;
            if scan.root_record.is_none() {
                scan.root_record = page.root_record;
            }
            // A store can still hold records outside its range (copied before
            // a split); only the store that owns an address reports it.
            let entries: Vec<_> = page
                .entries
                .into_iter()
                .filter(|(address, _)| path.covers(address))
                .collect();
            let is_last = index + 1 == ranged.len();
            // Split stores may retain higher-range rows. Their cursor must
            // never skip outputs in the next Coin source's snapshot.
            let range_finished =
                coin_domain.is_some() && page.cursor.is_some_and(|cursor| cursor >= *last);
            if page.has_more && !range_finished {
                return Ok((id, scan.root_record.clone(), entries, page.cursor, true));
            }
            if is_last {
                let cursor = page.cursor.or(after.copied());
                return Ok((id, scan.root_record.clone(), entries, cursor, false));
            }
            if !entries.is_empty() {
                // This store is exhausted: resume after the end of its range.
                return Ok((id, scan.root_record.clone(), entries, Some(*last), true));
            }
        }
        Ok((
            id,
            scan.root_record.clone(),
            Vec::new(),
            after.copied(),
            false,
        ))
    }
}

#[cfg(feature = "confidential-tokens")]
impl CrdtCoinWitness {
    fn coin_sources(
        &self,
        domain: &[u8; 32],
    ) -> Vec<(Vec<u8>, Arc<quil_hypergraph::HypergraphCrdt>)> {
        let local = self.worker_states(domain);
        if local.is_empty() {
            vec![(domain.to_vec(), self.crdt.clone())]
        } else {
            Self::local_crdts(local)
        }
    }

    fn coin_scan_sources(
        &self,
        domain: &[u8; 32],
    ) -> quil_types::error::Result<Vec<(Vec<u8>, Arc<quil_hypergraph::HypergraphCrdt>)>> {
        use quil_types::error::QuilError;
        // Validate the same handles used for the scan, after RPC admission.
        // Worker assignment may have changed while the request was queued.
        let local = self.worker_states(domain);
        let covered = if local.is_empty() {
            if self.archive_mode || domain == &[0xff; 32] {
                true
            } else if domain == &quil_execution::domains::QUIL_TOKEN {
                false
            } else {
                let disc = quil_execution::hypergraph_state::vertex_adds_discriminator()?;
                quil_execution::hypergraph_state::HypergraphState::new(self.crdt.clone())
                    .get(
                        domain,
                        &quil_execution::hypergraph_state::HYPERGRAPH_METADATA_ADDRESS,
                        &disc,
                    )?
                    .is_some_and(|blob| !blob.is_empty())
            }
        } else {
            local
                .iter()
                .map(|(filter, _)| {
                    quil_forest::decode_shard_filter_or_root(filter, 32).map(|(_, bits)| bits)
                })
                .collect::<Option<Vec<_>>>()
                .is_some_and(|paths| shard_paths_cover_application(&paths))
        };
        if !covered {
            return Err(QuilError::ExecutionUnavailable(
                "Coin domain coverage changed or is incomplete; retry the scan".into(),
            ));
        }
        Ok(if local.is_empty() {
            vec![(domain.to_vec(), self.crdt.clone())]
        } else {
            Self::local_crdts(local)
        })
    }

    fn composite_coin_snapshot_cursor(
        &self,
        domain: &[u8; 32],
        snapshot_id: &[u8; 32],
        sources: &[(Vec<u8>, Arc<quil_hypergraph::HypergraphCrdt>)],
    ) -> quil_types::error::Result<Vec<u8>> {
        use quil_types::error::QuilError;
        let expired = || QuilError::NotFound("coin change snapshot expired; restart scan".into());
        let cursors = {
            let scans = self.composite_scans.lock();
            let scan = scans.get(snapshot_id).ok_or_else(expired)?;
            if sources.len() != scan.stores.len()
                || sources
                    .iter()
                    .any(|(filter, _)| !scan.stores.iter().any(|(held, _)| held == filter))
            {
                return Err(expired());
            }
            if sources.len() > quil_types::store::MAX_COIN_CHANGE_SOURCES {
                return Ok(Vec::new());
            }
            scan.change_sources.clone().ok_or_else(expired)?
        };
        super::coin_changes::bootstrap(
            &quil_execution::token_intrinsic::state::network_identifier(self.network),
            &self.coin_feed_issuer,
            domain,
            cursors,
        )
    }

    fn local_crdts(
        local: Vec<(Vec<u8>, super::worker_manager::WorkerAppState)>,
    ) -> Vec<(Vec<u8>, Arc<quil_hypergraph::HypergraphCrdt>)> {
        local
            .into_iter()
            .map(|(filter, state)| (filter, state.crdt))
            .collect()
    }

    /// Every worker store covering part of `domain`, filter-ordered so the
    /// choice is deterministic across nodes.
    fn worker_states(
        &self,
        domain: &[u8; 32],
    ) -> Vec<(Vec<u8>, super::worker_manager::WorkerAppState)> {
        if domain == &[0xff; 32] {
            return Vec::new();
        }
        let mut states: Vec<_> = self
            .worker_app_states
            .read()
            .iter()
            .filter(|(filter, _)| filter.starts_with(domain))
            .map(|(filter, state)| (filter.clone(), state.clone()))
            .collect();
        states.sort_by(|a, b| a.0.cmp(&b.0));
        states
    }

    /// The worker stores covering `domain`, if a thread worker holds it.
    fn worker_state(
        &self,
        domain: &[u8; 32],
    ) -> Option<(Vec<u8>, super::worker_manager::WorkerAppState)> {
        self.worker_states(domain).into_iter().next()
    }

    /// The CRDT holding `domain`'s application state on this node.
    fn crdt_for(&self, domain: &[u8; 32]) -> Arc<quil_hypergraph::HypergraphCrdt> {
        self.worker_state(domain)
            .map_or_else(|| self.crdt.clone(), |(_, state)| state.crdt)
    }

    /// Witnesses for coins that may live in different local worker stores of one
    /// application: each coin is looked up in the store whose range holds its
    /// address (that store's index is the only one that has it), and all of them
    /// are folded against the same canonical root read from GLOBAL.
    fn canonical_witnesses_across_stores(
        &self,
        domain: &[u8; 32],
        addresses: &[[u8; 32]],
    ) -> quil_types::error::Result<quil_execution::token_intrinsic::witnesses::Witnesses> {
        use quil_types::error::QuilError;
        let local = self.worker_states(domain);
        if local.len() <= 1 {
            return self.witness_index_for(domain).canonical_witnesses(
                domain,
                addresses,
                self.crdt.clone(),
            );
        }
        let mut merged: Option<quil_execution::token_intrinsic::witnesses::Witnesses> = None;
        let mut found: std::collections::HashMap<[u8; 32], _> = std::collections::HashMap::new();
        for (filter, state) in local {
            let (path, _) = shard_range(&filter).ok_or_else(|| {
                QuilError::ExecutionUnavailable(
                    "a local worker store has an undecodable shard filter".into(),
                )
            })?;
            let owned: Vec<[u8; 32]> = addresses
                .iter()
                .filter(|a| path.covers(*a))
                .copied()
                .collect();
            if owned.is_empty() {
                continue;
            }
            let index = state
                .witness_index
                .get_or_init(|| {
                    crate::witness_index::NodeWitnessIndex::start(
                        state.db.clone(),
                        state.crdt.clone(),
                        self.network,
                        self.spawner.clone(),
                    )
                })
                .clone();
            let part = index.canonical_witnesses(domain, &owned, self.crdt.clone())?;
            if merged.as_ref().is_some_and(
                |m: &quil_execution::token_intrinsic::witnesses::Witnesses| m.root != part.root,
            ) {
                // The canonical root advanced between two stores' lookups.
                return Err(QuilError::ExecutionUnavailable(
                    "the application's canonical root changed during the lookup; retry".into(),
                ));
            }
            let quil_execution::token_intrinsic::witnesses::Witnesses { root, coins } = part;
            for coin in coins {
                found.insert(coin.address, coin);
            }
            merged.get_or_insert(quil_execution::token_intrinsic::witnesses::Witnesses {
                root,
                coins: Vec::new(),
            });
        }
        let mut merged = match merged {
            Some(merged) => merged,
            // None of the addresses lies in a range this node holds.
            None => {
                return self.witness_index_for(domain).canonical_witnesses(
                    domain,
                    addresses,
                    self.crdt.clone(),
                )
            }
        };
        merged.coins = addresses
            .iter()
            .map(|address| {
                found.remove(address).unwrap_or(
                    quil_execution::token_intrinsic::witnesses::CoinWitness {
                        address: *address,
                        path: None,
                    },
                )
            })
            .collect();
        Ok(merged)
    }

    /// The coin witness index for `domain`: a worker's own index (started on
    /// first use) when a thread worker holds the application.
    fn witness_index_for(&self, domain: &[u8; 32]) -> Arc<crate::witness_index::NodeWitnessIndex> {
        match self.worker_state(domain) {
            None => self.witness_index.clone(),
            Some((_filter, state)) => state
                .witness_index
                .get_or_init(|| {
                    crate::witness_index::NodeWitnessIndex::start(
                        state.db.clone(),
                        state.crdt.clone(),
                        self.network,
                        self.spawner.clone(),
                    )
                })
                .clone(),
        }
    }
}

impl quil_types::store::CoinWitnessProvider for CrdtCoinWitness {
    #[cfg(feature = "confidential-tokens")]
    fn coin_changes(
        &self,
        domain: &[u8; 32],
        cursor: &[u8],
        max_coins: usize,
    ) -> quil_types::error::Result<Option<quil_types::store::CoinChangesPageData>> {
        super::coin_changes::page(
            quil_execution::token_intrinsic::state::network_identifier(self.network),
            &self.coin_feed_issuer,
            domain,
            self.coin_sources(domain),
            cursor,
            max_coins,
        )
    }

    #[cfg(feature = "confidential-tokens")]
    fn legacy_coins(
        &self,
        domain: &[u8; 32],
        owner: &[u8; 32],
        after: Option<&[u8; 32]>,
    ) -> quil_types::error::Result<Option<quil_types::store::LegacyCoinPageData>> {
        use quil_execution::token_intrinsic::{global_commit, spent_check};
        use quil_types::store::{LegacyCoinData, LegacyCoinPageData, MAX_LEGACY_COINS_PER_PAGE};
        // Only QUIL held coins before the transparent migration.
        if domain != &quil_execution::domains::QUIL_TOKEN {
            return Ok(Some(LegacyCoinPageData::default()));
        }
        let Some(index) = self.legacy_index.as_ref() else {
            return Ok(None);
        };
        let Some((coins, has_more)) = index.page(owner, after, MAX_LEGACY_COINS_PER_PAGE)? else {
            return Ok(None);
        };
        // A shield consumes its source through a GLOBAL marker; the coin
        // itself never changes.
        let global = quil_execution::hypergraph_state::HypergraphState::new(self.crdt.clone());
        let coins = coins
            .into_iter()
            .map(|(address, amount, origin)| {
                let marker = spent_check::key_image_spent_address(&address)?;
                Ok(LegacyCoinData {
                    address,
                    amount,
                    origin,
                    shielded: global_commit::is_consumed(&global, domain, &marker)?,
                })
            })
            .collect::<quil_types::error::Result<Vec<_>>>()?;
        let cursor = coins.last().map(|coin| coin.address);
        Ok(Some(LegacyCoinPageData {
            coins,
            cursor,
            has_more,
        }))
    }

    fn mint_authorization_witness(
        &self,
        receipt: &[u8; 32],
    ) -> quil_types::error::Result<quil_types::store::MintAuthorizationWitnessData> {
        let state = quil_execution::hypergraph_state::HypergraphState::new(self.crdt.clone());
        let anchor = (self.shard_anchor)();
        quil_execution::token_intrinsic::mint_authorization_witness::witness(
            &state,
            self.clock.as_ref(),
            receipt,
            anchor,
        )
    }

    fn mint_authorization_status(
        &self,
        receipt: &[u8; 32],
    ) -> quil_types::error::Result<quil_types::store::MintAuthorizationStatusData> {
        let state = quil_execution::hypergraph_state::HypergraphState::new(self.crdt.clone());
        let anchor = (self.shard_anchor)();
        quil_execution::token_intrinsic::mint_authorization_witness::status(
            &state,
            self.clock.as_ref(),
            receipt,
            anchor,
        )
    }

    #[cfg(feature = "confidential-tokens")]
    fn escrow_page(
        &self,
        domain: &[u8; 32],
        snapshot_id: Option<&[u8; 32]>,
        after: Option<&[u8; 32]>,
    ) -> quil_types::error::Result<Option<quil_types::store::EscrowPageData>> {
        use quil_execution::token_intrinsic::{scan::scan_escrow_page, state::network_identifier};
        use quil_types::{
            error::QuilError,
            store::{EscrowPageData, VertexPageLimits},
        };
        if after.is_some() && snapshot_id.is_none() {
            return Err(QuilError::InvalidArgument(
                "coin scan continuation requires snapshot identity".into(),
            ));
        }
        // An application split across several local worker stores is scanned
        // store by store in address order (see `CompositeScan`).
        let local = self.worker_states(domain);
        if local.len() > 1 {
            let network = network_identifier(self.network);
            let (id, _root, escrows, cursor, has_more) = composite_page(
                &self.composite_scans,
                Self::local_crdts(local),
                snapshot_id,
                after,
                |_, snapshot, after| {
                    let page = scan_escrow_page(
                        snapshot,
                        &network,
                        domain,
                        after,
                        VertexPageLimits {
                            max_entries: 8,
                            max_bytes: 240 * 1024,
                        },
                    )?;
                    Ok(StorePage {
                        entries: page.escrows,
                        cursor: page.cursor,
                        has_more: page.has_more,
                        root_record: None,
                    })
                },
            )?;
            return Ok(Some(EscrowPageData {
                network,
                snapshot_id: id,
                escrows,
                cursor,
                has_more,
            }));
        }
        let generation = self
            .crdt_for(domain)
            .acquire_or_capture_scan_snapshot(snapshot_id)?
            .ok_or_else(|| {
                QuilError::NotFound(
                    "coin scan snapshot unavailable or expired; restart scan".into(),
                )
            })?;
        let network = network_identifier(self.network);
        let result = scan_escrow_page(
            generation.db_snapshot.as_ref().unwrap().as_ref(),
            &network,
            domain,
            after,
            VertexPageLimits {
                max_entries: 8,
                max_bytes: 240 * 1024,
            },
        )?;
        Ok(Some(EscrowPageData {
            network,
            snapshot_id: generation.scan_id.unwrap(),
            escrows: result.escrows,
            cursor: result.cursor,
            has_more: result.has_more,
        }))
    }

    #[cfg(feature = "confidential-tokens")]
    fn coin_scan_remaining(
        &self,
        domain: &[u8; 32],
        snapshot_id: &[u8; 32],
    ) -> Option<std::time::Duration> {
        let sources = self.coin_sources(domain);
        if let [(_, crdt)] = sources.as_slice() {
            return crdt.scan_snapshot_remaining(snapshot_id);
        }
        // Held while a page of another scan is read.
        let scans = self.composite_scans.try_lock()?;
        composite_scan_remaining(scans.get(snapshot_id)?, &sources)
    }

    #[cfg(feature = "confidential-tokens")]
    fn coin_page(
        &self,
        domain: &[u8; 32],
        snapshot_id: Option<&[u8; 32]>,
        after: Option<&[u8; 32]>,
    ) -> quil_types::error::Result<Option<quil_types::store::CoinPageData>> {
        use quil_execution::token_intrinsic::{
            scan::{scan_wallet_page, unrooted_coins_error, WalletPage},
            state::network_identifier,
        };
        use quil_types::{
            error::QuilError,
            store::{CoinData, CoinPageData, VertexPageLimits},
        };
        if after.is_some() && snapshot_id.is_none() {
            return Err(QuilError::InvalidArgument(
                "coin scan continuation requires snapshot identity".into(),
            ));
        }
        // An application split across several local worker stores is scanned
        // store by store in address order (see `CompositeScan`).
        let sources = self.coin_scan_sources(domain)?;
        if sources.len() > 1 {
            let network = network_identifier(self.network);
            let (id, mut root, coins, cursor, has_more) = composite_page_with_coin_domain(
                &self.composite_scans,
                &sources,
                snapshot_id,
                after,
                Some(domain),
                |_, snapshot, after| coin_store_page(snapshot, &network, domain, after),
            )?;
            // A bounded empty probe in the first worker can end before a
            // later worker whose retained snapshot already has the root.
            // Pin that root on the first response, before the wallet sees a
            // rootless continuation that would change identity mid-scan.
            if root.is_none() && has_more {
                let store_ids = self
                    .composite_scans
                    .lock()
                    .get(&id)
                    .map(|scan| scan.stores.clone())
                    .ok_or_else(|| {
                        QuilError::NotFound(
                            "coin scan snapshot unavailable or expired; restart scan".into(),
                        )
                    })?;
                for (filter, crdt) in &sources {
                    let store_id = store_ids
                        .iter()
                        .find(|(candidate, _)| candidate == filter)
                        .map(|(_, store_id)| store_id)
                        .ok_or_else(|| {
                            QuilError::NotFound("coin scan source changed; restart scan".into())
                        })?;
                    let generation = crdt
                        .acquire_or_capture_scan_snapshot(Some(store_id))?
                        .ok_or_else(|| {
                            QuilError::NotFound(
                                "coin scan snapshot unavailable or expired; restart scan".into(),
                            )
                        })?;
                    let snapshot = generation.db_snapshot.as_ref().ok_or_else(|| {
                        QuilError::NotFound(
                            "coin scan snapshot unavailable or expired; restart scan".into(),
                        )
                    })?;
                    match quil_execution::token_intrinsic::scan::snapshot_root(
                        snapshot.as_ref(),
                        &network,
                        domain,
                    ) {
                        Ok(record) => {
                            root = Some(
                                record
                                    .encode()
                                    .map_err(|e| {
                                        QuilError::Internal(format!("coin scan root: {e:?}"))
                                    })?
                                    .to_vec(),
                            );
                            break;
                        }
                        Err(QuilError::NotFound(_)) => {}
                        Err(error) => return Err(error),
                    }
                }
                if let Some(record) = &root {
                    if let Some(scan) = self.composite_scans.lock().get_mut(&id) {
                        scan.root_record = Some(record.clone());
                    }
                }
            }
            let root_record = match root {
                Some(root) => root,
                // No store has a root or a coin: the answer a single store
                // gives for an application without confidential coins.
                None if coins.is_empty() => Vec::new(),
                None => return Err(QuilError::NotFound("coin scan: no root in snapshot".into())),
            };
            return Ok(Some(CoinPageData {
                change_cursor: self.composite_coin_snapshot_cursor(domain, &id, &sources)?,
                network,
                snapshot_id: id,
                root_record,
                coins: coins
                    .into_iter()
                    .map(|(address, coin)| CoinData {
                        address,
                        frame_number: coin.frame_number,
                        position: coin.position,
                        owner: coin.output.owner.to_vec(),
                        commitment: coin.output.commitment.to_bytes().to_vec(),
                        memo: coin.output.memo.to_vec(),
                    })
                    .collect(),
                cursor,
                has_more,
            }));
        }
        let crdt = &sources[0].1;
        let generation = match snapshot_id {
            Some(id) => crdt.acquire_or_capture_scan_snapshot(Some(id))?,
            None => crdt.acquire_or_capture_coin_scan_snapshot(None, domain)?,
        }
        .ok_or_else(|| {
            QuilError::NotFound("coin scan snapshot unavailable or expired; restart scan".into())
        })?;
        let network = network_identifier(self.network);
        let snapshot = generation.db_snapshot.as_ref().unwrap().as_ref();
        let change_cursor = super::coin_changes::bootstrap(
            &network,
            &self.coin_feed_issuer,
            domain,
            vec![(
                sources[0].0.clone(),
                quil_store::coin_changes::snapshot_cursor(snapshot, domain)?,
            )],
        )?;
        let result = match scan_wallet_page(
            snapshot,
            &network,
            domain,
            after,
            VertexPageLimits {
                max_entries: 8,
                max_bytes: 240 * 1024,
            },
        )? {
            WalletPage::Page(page) => page,
            // No confidential coin was found in this bounded rootless page.
            WalletPage::NoRoot { cursor, has_more } => {
                return Ok(Some(CoinPageData {
                    change_cursor,
                    network,
                    snapshot_id: generation.scan_id.unwrap(),
                    root_record: Vec::new(),
                    coins: Vec::new(),
                    cursor,
                    has_more,
                }))
            }
            WalletPage::UnrootedCoins => return Err(unrooted_coins_error()),
        };
        Ok(Some(CoinPageData {
            change_cursor,
            network,
            snapshot_id: generation.scan_id.unwrap(),
            root_record: result
                .root
                .encode()
                .map_err(|e| QuilError::Internal(format!("coin scan root: {e:?}")))?
                .to_vec(),
            coins: result
                .coins
                .into_iter()
                .map(|(address, coin)| CoinData {
                    address,
                    frame_number: coin.frame_number,
                    position: coin.position,
                    owner: coin.output.owner.to_vec(),
                    commitment: coin.output.commitment.to_bytes().to_vec(),
                    memo: coin.output.memo.to_vec(),
                })
                .collect(),
            cursor: result.cursor,
            has_more: result.has_more,
        }))
    }

    #[cfg(feature = "confidential-tokens")]
    fn coin_witnesses(
        &self,
        domain: &[u8; 32],
        addresses: &[[u8; 32]],
    ) -> quil_types::error::Result<Option<quil_types::store::CoinWitnessBundle>> {
        let network = quil_execution::token_intrinsic::state::network_identifier(self.network);
        // A spend proves against the application's canonical root, which folds
        // every shard's subtree: each coin's path
        // runs through the subtree its own block belongs to and then over what
        // the other shards reported, read from GLOBAL.
        let result = self.canonical_witnesses_across_stores(domain, addresses)?;
        let root_record = result
            .root
            .encode()
            .map_err(|e| quil_types::error::QuilError::Internal(format!("coin root: {e:?}")))?
            .to_vec();
        Ok(Some(quil_types::store::CoinWitnessBundle {
            network,
            root_record,
            depth: result.root.depth,
            witnesses: result
                .coins
                .into_iter()
                .map(|coin| {
                    let (found, siblings, right) = match coin.path {
                        Some(path) => (
                            true,
                            path.siblings
                                .iter()
                                .map(|node| node.to_bytes().to_vec())
                                .collect(),
                            path.right,
                        ),
                        None => (false, Vec::new(), Vec::new()),
                    };
                    quil_types::store::CoinWitnessData {
                        address: coin.address,
                        found,
                        siblings,
                        right,
                    }
                })
                .collect(),
        }))
    }

    fn prover_reward_witness(
        &self,
        domain: &[u8],
        owner: &[u8],
    ) -> quil_types::error::Result<quil_types::store::RewardWitnessData> {
        use quil_hypergraph::addressing::{shard_key_for_location, Location};

        let is_quil = domain == quil_execution::domains::QUIL_TOKEN;
        if is_quil {
            let owner: &[u8; 32] = owner.try_into().map_err(|_| {
                quil_types::error::QuilError::InvalidArgument(
                    "reward owner must be 32 bytes".into(),
                )
            })?;
            let state = quil_execution::hypergraph_state::HypergraphState::new(self.crdt.clone());
            return quil_execution::token_intrinsic::reward_witness::quil_reward_witness(
                &state,
                self.clock.as_ref(),
                owner,
            );
        }
        // Reward vertex addressing (mirrors the engine's mint verify).
        let (prover_root_domain, leaf_owner) =
            quil_execution::token_intrinsic::reward_witness::derive_pomw_addressing(domain, owner)?;
        let reward_domain: Vec<u8> = if is_quil {
            quil_execution::domains::GLOBAL.to_vec()
        } else {
            domain.to_vec()
        };

        let state = quil_execution::hypergraph_state::HypergraphState::new(self.crdt.clone());
        let va_disc = quil_execution::hypergraph_state::vertex_adds_discriminator()?;
        let blob = match state.get(&reward_domain, &leaf_owner, &va_disc)? {
            Some(b) => b,
            None => return Ok(quil_types::store::RewardWitnessData::default()),
        };
        // Claimable value = the reward vertex's Balance (low 16 bytes as u128).
        let tree = quil_execution::prover_registry::rebuild_vertex_tree_from_blob(&blob);
        let bal = quil_execution::global_intrinsic::materialize::read_reward_balance(&tree);
        let mut buf = [0u8; 16];
        if bal.len() >= 16 {
            buf.copy_from_slice(&bal[bal.len() - 16..]);
        } else {
            buf[16 - bal.len()..].copy_from_slice(&bal);
        }
        let value = u128::from_be_bytes(buf);
        if value == 0 {
            return Ok(quil_types::store::RewardWitnessData::default());
        }

        // Forest membership proof of the reward vertex against the committed root.
        let mut app = [0u8; 32];
        app.copy_from_slice(&prover_root_domain);
        let mut data = [0u8; 32];
        data.copy_from_slice(&leaf_owner);
        let shard = shard_key_for_location(&Location {
            app_address: app,
            data_address: data,
        });
        let mut vertex_address = prover_root_domain.to_vec();
        vertex_address.extend_from_slice(&leaf_owner);
        let mp = self.crdt.build_membership_proof(
            "vertex",
            "adds",
            &shard,
            &[(vertex_address, Vec::new())],
        )?;
        let forest_proof = mp.to_bytes();

        // cited_frame = the latest committed global frame; its stored header
        // `prover_tree_commitment` is the reward root the engine resolves.
        let cited_frame = self
            .clock
            .get_latest_global_clock_frame()
            .ok()
            .and_then(|f| f.header.map(|h| h.frame_number))
            .unwrap_or(0);

        Ok(quil_types::store::RewardWitnessData {
            found: true,
            forest_proof,
            value,
            cited_frame,
            reward_root: Vec::new(),
        })
    }
}

// Bridge RocksClockStore to the FrameLookup trait
pub(super) struct ClockStoreFrameLookup(pub(super) Arc<quil_store::RocksClockStore>);
impl quil_rpc::FrameLookup for ClockStoreFrameLookup {
    fn get_latest_frame(&self) -> Result<quil_types::proto::global::GlobalFrame, String> {
        let latest = self
            .0
            .get_latest_global_frame()
            .map_err(|e| e.to_string())?;
        refuse_header_alone(&latest)?;
        Ok(latest)
    }
    fn get_frame(&self, n: u64) -> Result<quil_types::proto::global::GlobalFrame, String> {
        refuse_pruned_requests(&self.0, n)?;
        self.0.get_global_frame(n).map_err(|e| e.to_string())
    }
    /// Assemble the full proposal for frame `n` from the clock store, mirroring
    /// Go `GlobalConsensusEngine.GetGlobalProposal` (`services.go`): state + the
    /// parent's QC + the prior-rank TC (optional) + the proposer vote (keyed by
    /// `(filter, rank, frame-identity)`, where the frame identity is
    /// `poseidon(header.output)`).
    fn get_global_proposal(
        &self,
        n: u64,
    ) -> Result<quil_types::proto::global::GlobalProposal, String> {
        // Delegate to the shared, candidate-aware assembler so peers can
        // fetch an uncommitted TIP candidate over `GetGlobalProposal`.
        // Without the QCT3 fallback, a coordinated-halt tip (a frame
        // some replicas produced but never committed) is invisible to sync
        // and the chain can only be unstuck manually. See
        // `archive_sync::load_committed_or_tip_candidate`.
        refuse_pruned_requests(&self.0, n)?;
        let proposal = super::archive_sync::reconstruct_local_proposal(self.0.as_ref(), n)?;
        if let Some(state) = &proposal.state {
            refuse_header_alone(state)?;
        }
        Ok(proposal)
    }
    /// The node's own worker needs only the header, which pruning keeps.
    fn get_anchor_frame(
        &self,
        n: u64,
    ) -> Result<Option<quil_types::proto::global::GlobalFrame>, String> {
        match self.0.get_global_frame(n) {
            Ok(frame) => Ok(Some(frame)),
            Err(quil_types::error::QuilError::NotFound(_)) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
    /// Read without the request bundles; pruning keeps every header, so any
    /// stored frame has one to give.
    fn get_frame_header(
        &self,
        n: u64,
    ) -> Result<quil_types::proto::global::GlobalFrameHeader, String> {
        if n == 0 {
            let latest = self
                .0
                .get_latest_global_frame()
                .map_err(|e| e.to_string())?;
            return latest
                .header
                .ok_or_else(|| "the latest frame has no header".to_string());
        }
        self.0.get_global_frame_header(n).map_err(|e| e.to_string())
    }
}
// A frame whose request bodies were pruned is only a header here; never
// hand it to a peer as if it were complete.
fn refuse_pruned_requests(store: &quil_store::RocksClockStore, n: u64) -> Result<(), String> {
    match store.global_requests_retained_from() {
        Some(from) if n != 0 && n < from => Err(format!(
            "frame {n} {} (kept from {from})",
            quil_rpc::REQUESTS_NOT_RETAINED
        )),
        _ => Ok(()),
    }
}
// Nor a frame read as its header alone, from the store or from memory: the
// head of a node that stores headers only, once it is no longer whole in
// memory.
fn refuse_header_alone(frame: &quil_types::proto::global::GlobalFrame) -> Result<(), String> {
    if !quil_store::lacks_its_requests(frame) {
        return Ok(());
    }
    Err(format!(
        "frame {} {}",
        frame.header.as_ref().map_or(0, |h| h.frame_number),
        quil_rpc::REQUESTS_NOT_RETAINED
    ))
}

/// Tries, half a second apart, to publish a submission that finds no peer on
/// its topic: a fresh subscription may not have learned the topic's peers yet.
const SUBMISSION_PEER_RETRIES: u32 = 10;
const SUBMISSION_PEER_RETRY_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// The condition of submissions to an application not reaching a peer: one
/// warn when it starts, a repeat every ten minutes while it continues, as a
/// sender resends for minutes, and one line when publishing works again.
fn submission_delivery_key(domain: &[u8]) -> quil_engine::bounded_warn::Key {
    ("submission delivery", domain.to_vec(), 0, 0)
}

/// What that condition logs at this attempt: the attempts since its last line
/// and how long it has lasted; `None` while it stays quiet.
fn submission_undelivered_report(domain: &[u8]) -> Option<(u64, u64)> {
    match quil_engine::bounded_warn::failed(&submission_delivery_key(domain), 0) {
        Some(quil_engine::bounded_warn::Report::Failing { attempts, duration }) => {
            Some((attempts, duration.as_secs()))
        }
        _ => None,
    }
}

/// A submission this node could not get to any node that could execute it. A
/// refusal to retry: nothing is wrong with the submission, and a sender that
/// keeps its signed bytes may send them again.
fn submission_undelivered(domain: &[u8], reason: String) -> quil_rpc::SubmitRefusal {
    if let Some((attempts, ongoing_secs)) = submission_undelivered_report(domain) {
        tracing::warn!(
            domain = %hex::encode(domain),
            error = %reason,
            attempts,
            ongoing_secs,
            scope = "this node's peers or the network",
            action = "the sender may send the same signed bytes again, but makes a new submission only after its wallet shows the coins unspent and no pending operation, as one that picks other coins can pay twice; check this node's peer count (`qclient node doctor`) and whether the application's shards have provers",
            "submission not delivered: this node reached no prover of its application"
        );
    }
    quil_rpc::SubmitRefusal::retry_later(format!(
        "this node reached no prover of this application: {reason}"
    ))
}

/// Refuse a shard submission no leader proposes, with the reason its sender
/// needs: `payload` is a canonical bundle past the proofs
/// (`unproposable_proof_units`, the rule shards refuse arrivals by) or the
/// coin deliveries (`unproposable_deliveries`) a proposal may carry. No resend
/// can make it fit.
fn refuse_unproposable(payload: &[u8]) -> Result<(), quil_rpc::SubmitRefusal> {
    use quil_engine::frame_bound;
    if let Some(units) = frame_bound::unproposable_proof_units(payload) {
        return Err(quil_rpc::SubmitRefusal::invalid(format!(
            "the bundle carries {units} proof units, past the {} a proposal may carry; \
             split its operations over more bundles",
            frame_bound::MAX_PROOF_UNITS
        )));
    }
    if let Some(deliveries) = frame_bound::unproposable_deliveries(payload) {
        return Err(quil_rpc::SubmitRefusal::invalid(format!(
            "the bundle carries {deliveries} coin deliveries, past the {} a proposal may carry",
            quil_execution::token_intrinsic::constants::MAX_DELIVERIES_PER_FRAME
        )));
    }
    Ok(())
}

/// Shard-domain message (token / app intrinsic). App engines collect request
/// bundles from the per-app prover topic `0x000000 || appFilter(domain)`
/// (message_loop routes it to `AppEngineMessage::Prover` → the message
/// collector). Every sub-shard of the app shares that topic: a wallet knows
/// only the application, so the bloom is taken over the 32-byte app address on
/// BOTH sides — `app_prover_bitmask` is what the shards subscribe with.
///
/// BlossomSub does not count the publisher among a topic's peers, so a shard's
/// only prover finds no peer: its own engines are then the only ones that can
/// take the submission, and they do. With no engine of the application here
/// either, the refusal says to retry.
///
/// Every node ignores one publisher's submissions to an application past its
/// budget, so a submission past it is refused to retry here
/// (`networking::own_submission_counted`); one this node did not send is
/// uncounted.
async fn deliver_shard_submission<H>(
    p2p: &quil_p2p::node::P2PHandle,
    loopback: &tokio::sync::mpsc::Sender<quil_p2p::node::ReceivedMessage>,
    engines: &Arc<parking_lot::RwLock<std::collections::HashMap<Vec<u8>, H>>>,
    domain: &[u8],
    payload: Vec<u8>,
) -> Result<(), quil_rpc::SubmitRefusal> {
    let bitmask = quil_engine::bitmasks::app_prover_bitmask(domain);
    let len = payload.len();
    let counted = super::networking::own_submission_counted(&bitmask, len)?;
    let delivered = publish_shard_submission(p2p, loopback, engines, domain, payload).await;
    if delivered.is_err() {
        super::networking::own_submission_unsent(counted, &bitmask, len);
    }
    delivered
}

/// [`deliver_shard_submission`] past the budget check.
async fn publish_shard_submission<H>(
    p2p: &quil_p2p::node::P2PHandle,
    loopback: &tokio::sync::mpsc::Sender<quil_p2p::node::ReceivedMessage>,
    engines: &Arc<parking_lot::RwLock<std::collections::HashMap<Vec<u8>, H>>>,
    domain: &[u8],
    payload: Vec<u8>,
) -> Result<(), quil_rpc::SubmitRefusal> {
    let bitmask = quil_engine::bitmasks::app_prover_bitmask(domain);
    // A node submitting for a shard it does not follow (a wallet on a master
    // whose workers cover the shard, or no coverage at all) joins the topic
    // first; the subscription is idempotent and publishing requires it.
    if let Err(e) = p2p.subscribe_confirmed(bitmask.clone()).await {
        return Err(submission_undelivered(
            domain,
            format!("p2p subscribe failed: {e}"),
        ));
    }
    let mut attempt = 0;
    let published = loop {
        match p2p.publish(bitmask.clone(), payload.clone()).await {
            Err(e)
                if attempt < SUBMISSION_PEER_RETRIES
                    && e.to_string().contains("NoPeersSubscribedToTopic") =>
            {
                attempt += 1;
                tokio::time::sleep(SUBMISSION_PEER_RETRY_WAIT).await;
            }
            outcome => break outcome,
        }
    };
    let no_peer = match published {
        Ok(()) => {
            let report = quil_engine::bounded_warn::succeeded(&submission_delivery_key(domain), 0);
            if let Some(quil_engine::bounded_warn::Report::Recovered { attempts, duration }) =
                report
            {
                tracing::info!(
                    domain = %hex::encode(domain),
                    attempts,
                    lasted_secs = duration.as_secs(),
                    "submissions to this application reach peers again"
                );
            }
            false
        }
        // No resend can make it fit.
        Err(e) if e.to_string().contains("MessageTooLarge") => {
            return Err(quil_rpc::SubmitRefusal::invalid(format!(
                "p2p publish failed: {e}"
            )));
        }
        Err(e) => {
            let reason = format!("p2p publish failed: {e}");
            let serves_application = engines
                .read()
                .keys()
                .any(|filter| quil_engine::bitmasks::app_prover_bitmask(filter) == bitmask);
            if !serves_application || !reason.contains("NoPeersSubscribedToTopic") {
                return Err(submission_undelivered(domain, reason));
            }
            true
        }
    };
    // BlossomSub does not deliver a node's own message to it: hand the
    // submission to this node's own engines of the application too, as if
    // gossiped, so they verify its proofs on arrival like every other member.
    // A submitting member verified its own batch shield only once a frame
    // carried it, 490 s after the others (devnet, 2026-10-29).
    match loopback.try_send(quil_p2p::node::ReceivedMessage {
        bitmask,
        data: payload,
        from: Vec::new(),
        via: Vec::new(),
        direct: false,
        ack: None,
        received: None,
    }) {
        Ok(()) if no_peer => {
            if let Some((attempts, ongoing_secs)) = submission_undelivered_report(domain) {
                tracing::warn!(
                    domain = %hex::encode(domain),
                    attempts,
                    ongoing_secs,
                    scope = "this node's peers or the network",
                    action = "only this node's shards can execute it until a peer of the application connects; check this node's peer count (`qclient node doctor`)",
                    "submission handed to this node's own engines: no other node of its application is reachable"
                );
            }
        }
        Ok(()) => {}
        Err(error) if no_peer => {
            return Err(submission_undelivered(
                domain,
                format!("no peer on the topic, and this node's own queue refused it: {error}"),
            ));
        }
        Err(error) => {
            tracing::warn!(%error, scope = "this node", action = "its own engines verify the submission once a proposal or frame carries it", "own submission not looped back to this node's engines");
        }
    }
    Ok(())
}

pub(crate) fn spawn_all(sup: &mut Supervisor<anyhow::Error>, args: GrpcArgs) -> anyhow::Result<()> {
    let GrpcArgs {
        frame_observations_path,
        diagnostics_spool,
        diagnostics_auto,
        historical_committees,
        halt_state,
        committed_shard_sizes,
        config,
        network,
        archive_mode,
        db_arc,
        clock_store,
        hg_store,
        message_collector,
        current_frame,
        last_global_head_frame,
        global_executor,
        prover_address,
        prover_registry,
        signer_registry,
        prover_pipeline,
        worker_manager,
        inclusion_prover,
        peer_id,
        p2p_handle,
        announced_addrs,
        stream_served,
        file_key_manager,
        mtls_seed,
        crdt,
        exec_manager,
        shard_engines,
        worker_app_states,
        remote_fee_workers,
        peer_info_cache,
        key_store,
        metrics_handle,
        global_msg_tx,
        archive_pool,
        app_frame_misses,
        spawner,
        consensus_intake,
        consensus_loopback,
    } = args;
    let announced_for_seats = announced_addrs.clone();

    // Prover authorizer (mirrors Go `authenticateProverFromContext`, used by
    // `GetGlobalProposal`): allow ONLY (a) THIS node's own identity — its
    // data-worker processes and pipeline, which dial with the node's own Ed448
    // seed and thus authenticate as this peer_id — or (b) a peer that resolves,
    // via its cross-signature-VERIFIED KeyRegistry binding, to an ACTIVE prover.
    // The `SignerRegistry` binds peer_id → the prover's FALCON consensus key (the
    // `bls_pubkey` field name is vestigial; it is verified with
    // `FalconKeyConstructor`); `prover_address_from_pubkey` = poseidon(key) is the
    // registry address. Unresolved / non-active ⇒ denied (strict, Go parity).
    #[allow(clippy::type_complexity)]
    let prover_authorizer: Arc<
        dyn Fn(&quil_rpc::peer_auth_middleware::AuthenticatedPeer) -> bool + Send + Sync,
    > = {
        let self_peer = peer_id.to_bytes();
        let sr = signer_registry.clone();
        let pr: Arc<dyn quil_types::consensus::ProverRegistry> = prover_registry.clone();
        Arc::new(move |auth| {
            let caller = auth.peer_id.to_bytes();
            if caller == self_peer {
                return true; // (a) the node's own workers/pipeline.
            }
            // (b) resolve peer_id → Falcon prover key → address → ACTIVE.
            peer_is_active_prover(&sr, pr.as_ref(), &caller)
        })
    };

    // The member a sender is, for the collector's held storage epoch proofs:
    // this node's own address for its own identity, else the prover address
    // of its verified KeyRegistry binding.
    {
        let self_peer = peer_id.to_bytes();
        let sr = signer_registry.clone();
        message_collector.set_sender_member(move |peer| {
            if peer == self_peer.as_slice() {
                return Some(prover_address);
            }
            let key = sr.prover_key_for_peer_id(peer)?;
            quil_execution::global_intrinsic::materialize::prover_address_from_pubkey(&key).ok()
        });
    }

    // SECURITY: an empty listener means LOCALHOST (quil-config's
    // DEFAULT_LISTEN_GRPC_MULTIADDR), not 0.0.0.0. This NodeService exposes
    // unauthenticated mutating RPCs (request_join, set_manually_managed, …) —
    // its per-RPC no-auth assumes a local/trusted caller. A world-open default
    // bind turns it into a remotely-reachable control plane. Operators who
    // need remote access set `listen_grpc_multiaddr` explicitly.
    let grpc_addr = {
        let parts: Vec<&str> = config
            .effective_listen_grpc_multiaddr()
            .trim_start_matches('/')
            .split('/')
            .collect();
        if parts.len() >= 4 && parts[0] == "ip4" && parts[2] == "tcp" {
            format!("{}:{}", parts[1], parts[3])
        } else {
            "127.0.0.1:8337".to_string()
        }
    };
    let grpc_addr = match node_service_bind(grpc_addr, config.listen_grpc_allow_remote) {
        NodeServiceBind::Loopback(addr) => addr,
        NodeServiceBind::Remote(addr) => {
            warn!(
                %addr,
                "NodeService is served on a non-loopback address (listenGrpcAllowRemote): it \
                 authenticates no caller, so anyone who reaches this port can join, leave and \
                 manage this node's provers and read its state; restrict the port to trusted \
                 hosts with a firewall"
            );
            addr
        }
        NodeServiceBind::Refused { bind, configured } => {
            warn!(
                %configured,
                %bind,
                "NodeService is served on loopback only, not on the configured non-loopback \
                 address: it authenticates no caller, so anyone who reached it could join, leave \
                 and manage this node's provers and read its state; to serve it remotely anyway, \
                 set listenGrpcAllowRemote: true and restrict the port to trusted hosts"
            );
            bind
        }
    };

    // Submit handler
    let offer_proofs: ProofOffer = {
        let (exec, provers) = (exec_manager.clone(), prover_registry.clone());
        Arc::new(move |data: &[u8], frame, sender| {
            quil_engine::global_proof_lane::offer_arrival(
                &exec,
                provers.as_ref(),
                data,
                frame,
                sender,
            );
        })
    };
    let submit_handler = peer_submit_handler(
        message_collector.clone(),
        current_frame.clone(),
        prover_authorizer.clone(),
        offer_proofs,
    );
    // Direct global-consensus delivery handler. Peer archives call
    // `SubmitGlobalConsensus(bitmask, data)`; the intake checks each message
    // against its kind's size limit and the callers' budgets, and queues it
    // for the message loop, tagged with the original topic, so the existing
    // GLOBAL_FRAME / GLOBAL_CONSENSUS arms and the commonware router process
    // it exactly as they did for gossip. This is the receive half of moving
    // global consensus off gossip (app consensus is unaffected).
    let consensus_delivery: quil_rpc::global_service::ConsensusDeliveryHandler = {
        let intake = consensus_intake.clone();
        Arc::new(
            move |request: tonic::Request<
                quil_types::proto::global::SubmitGlobalConsensusRequest,
            >| {
                let auth = request
                    .extensions()
                    .get::<quil_rpc::peer_auth_middleware::AuthenticatedPeer>()
                    .cloned();
                let Some(auth) = auth else {
                    return Err("unauthenticated peer — global consensus delivery requires a valid Ed448 client cert".into());
                };
                let req = request.into_inner();
                tracing::debug!(
                    peer = %auth.peer_id,
                    bitmask = %hex::encode(&req.bitmask),
                    bytes = req.data.len(),
                    "inbound SubmitGlobalConsensus",
                );
                intake.admit(auth.peer_id.to_bytes(), req.bitmask, req.data)
            },
        )
    };

    let shards_store: Arc<dyn quil_types::store::ShardsStore> =
        Arc::new(quil_store::RocksShardsStore::new(db_arc.inner()));

    let global_worker_snap: quil_rpc::global_service::WorkerSnapshotFn = {
        let wm = worker_manager.clone();
        Arc::new(move || {
            quil_engine::worker::WorkerView::snapshot(wm.as_ref())
                .all
                .into_iter()
                .map(
                    |w| quil_types::proto::global::GlobalGetWorkerInfoResponseItem {
                        core_id: w.core_id,
                        listen_multiaddr: String::new(),
                        stream_listen_multiaddr: String::new(),
                        filter: w.filter.clone(),
                        total_storage: w.total_storage,
                        allocated: !w.filter.is_empty(),
                    },
                )
                .collect()
        })
    };

    let global_shards_provider: quil_rpc::global_service::GlobalShardsProvider = {
        let store = hg_store.clone();
        let prover = inclusion_prover.clone();
        Arc::new(move |l1: &[u8; 3], l2: &[u8; 32]| {
            let shard = quil_types::store::ShardKey { l1: *l1, l2: *l2 };
            let phases = [
                ("vertex", "adds"),
                ("vertex", "removes"),
                ("hyperedge", "adds"),
                ("hyperedge", "removes"),
            ];
            let mut out: [(Vec<u8>, Vec<u8>, u64); 4] = [
                (vec![0u8; 64], Vec::new(), 0),
                (vec![0u8; 64], Vec::new(), 0),
                (vec![0u8; 64], Vec::new(), 0),
                (vec![0u8; 64], Vec::new(), 0),
            ];
            for (i, (set, phase)) in phases.iter().enumerate() {
                let Ok(Some(blob)) = store.load_tree_blob(set, phase, &shard) else {
                    continue;
                };
                let Ok(Some(root)) = quil_tries::deserialize_tree(&blob) else {
                    continue;
                };
                let mut tree = quil_tries::VectorCommitmentTree::new();
                tree.root = Some(root);
                tree.commit(prover.as_ref());
                if let Some(node) = tree.root.as_ref() {
                    match node {
                        quil_tries::VectorCommitmentNode::Branch(b) => {
                            out[i] = (
                                b.commitment.clone(),
                                b.size.to_signed_bytes_be(),
                                b.leaf_count as u64,
                            );
                        }
                        quil_tries::VectorCommitmentNode::Leaf(l) => {
                            out[i] = (l.commitment.clone(), l.size.to_signed_bytes_be(), 1);
                        }
                    }
                }
            }
            out
        })
    };

    // Every read on the GLOBAL path slowed ~100x after the 837360 split;
    // this shows whether the store itself was behind when that happens.
    {
        let db = db_arc.clone();
        let crdt = crdt.clone();
        sup.spawn("rocksdb-health", move |token| async move {
            let mut latency = super::store_latency::StoreLatency::default();
            let probe = super::store_latency::FsyncProbe::new(db.inner().path());
            loop {
                tokio::select! {
                    _ = token.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                }
                // Releases a published generation's store snapshot past its
                // window if GLOBAL publication stalls; open snapshots keep
                // every later deletion on disk, and the generation pins and
                // wallet scans name two holders.
                let held = crdt.release_expired_snapshots();
                let health = db.health();
                crate::mem_stats::set_store_block_cache(health.block_cache);
                latency.observe(super::store_latency::Sample {
                    fsync_ms: probe.measure().await,
                    pressure: super::store_latency::Pressure::read(),
                    master: db.inner().take_write_times(),
                    all_stores: quil_forest::take_all_stores_write_times(),
                    pending_compaction_mb: health.pending_compaction_bytes >> 20,
                    level0_files: health.level0_files,
                    write_stopped: health.write_stopped,
                });
                info!(
                    level0_files = health.level0_files,
                    pending_compaction_mb = health.pending_compaction_bytes >> 20,
                    running_compactions = health.running_compactions,
                    write_stopped = health.write_stopped,
                    delayed_write_rate = health.delayed_write_rate,
                    block_cache_mb = health.block_cache.map(|bytes| bytes >> 20),
                    block_cache_capacity_mb = health.block_cache_capacity >> 20,
                    rocksdb_snapshots = health.snapshots.count,
                    oldest_snapshot_age_secs = health.snapshots.oldest_age_secs,
                    generation_pins = held.map(|h| h.generations),
                    scan_snapshots = held.map(|h| h.scans),
                    "rocksdb health"
                );
            }
        });
    }

    // The committed GLOBAL frame: shard topology, pending changes and the
    // deliveries an empty shard reports change only when it moves.
    let committed_global_frame = {
        let db = db_arc.clone();
        move || -> Option<u64> {
            db.get(&quil_store::encoding::global_materialized_cursor_key())
                .ok()
                .flatten()
                .filter(|v| v.len() == 8)
                .map(|v| u64::from_be_bytes(v.as_slice().try_into().expect("8-byte cursor")))
        }
    };
    let app_shards_provider: quil_rpc::global_service::AppShardsProvider = {
        let crdt = crdt.clone();
        let db = db_arc.clone();
        let clock = clock_store.clone();
        let sizes = committed_shard_sizes.clone();
        let committed_global_frame = committed_global_frame.clone();
        Arc::new(move |shard_key: &[u8], prefix: &[u32]| {
            let info = quil_types::store::ShardInfo {
                shard_key: shard_key.to_vec(),
                prefix: prefix.to_vec(),
                size: Vec::new(),
                data_shards: 0,
                commitment: Vec::new(),
            };
            // Sections: a slow `GetAppShards` logs where its per-shard reads went.
            use quil_execution::step_timing::section;
            let meta = {
                let _timed = section("metadata");
                quil_engine::app_shard_metadata::get_app_shard_metadata(crdt.as_ref(), &info)?
            };
            let filter = quil_forest::shard_prefix_to_filter(&shard_key.get(3..35)?, prefix);
            let materialized_frame = {
                let _timed = section("materialized cursor");
                db.get(&quil_store::encoding::consensus_materialized_cursor_key(
                    &filter,
                ))
                .ok()
                .flatten()
                .filter(|v| v.len() == 8)
                .map(|v| u64::from_be_bytes(v.as_slice().try_into().expect("8-byte cursor")))
                .unwrap_or(0)
            };
            // The number alone: decoding each shard's latest frame (megabytes
            // with its proofs) was most of what this cost.
            let latest_frame = {
                let _timed = section("latest frame number");
                clock
                    .get_latest_shard_clock_frame_number(&filter)
                    .ok()
                    .flatten()
                    .unwrap_or(0)
            };
            // A split's empty shards report committed deliveries, so the
            // regular nodes this answers staff them and outputs placed there land.
            let size = {
                let _timed = section("size");
                match committed_global_frame() {
                    Some(committed) => sizes.size(&crdt, shard_key, prefix, meta.size, committed),
                    None => quil_engine::shard_info::reported_shard_size(
                        &crdt, shard_key, prefix, meta.size,
                    ),
                }
            };
            Some((
                size,
                meta.data_shards,
                meta.commitments,
                materialized_frame,
                latest_frame,
            ))
        })
    };

    // Retain finalized frames at the store so consensus, proposal assembly,
    // and RPC all use the same 720-frame window, within a byte budget that is
    // smaller on a regular node: archives serve frame history to every node.
    // Restore on a blocking worker; the store publishes new entries only
    // after successful transaction commit.
    let cache_budget = clock_store.set_global_frame_cache_budget(archive_mode);
    let warm_clock = clock_store.clone();
    tokio::task::spawn_blocking(move || match warm_clock.warm_global_frame_cache() {
        Ok(frames) => info!(
            frames,
            budget_mb = cache_budget >> 20,
            "restored finalized global frame cache"
        ),
        Err(error) => {
            warn!(%error, "global frame cache restore incomplete; reads will fill misses")
        }
    });
    // Keep the proposal cache and short head TTL without retaining a second
    // by-number copy of frames already owned by the clock store.
    let cached_lookup = quil_rpc::global_service::CachingFrameLookup::new(
        ClockStoreFrameLookup(clock_store.clone()),
        256,
        std::time::Duration::from_secs(1),
    )
    .with_frame_capacity(0);
    // A storage epoch proof made or sent again here leaves out the
    // settlements committed GLOBAL state shows settled: GLOBAL refuses a
    // proof whole for one.
    let settled = crdt.clone();
    quil_engine::storage_epoch_batch::set_settled_view(Arc::new(
        move |member: &[u8; 32], filter: &[u8], epoch: u64| {
            let state = quil_execution::hypergraph_state::HypergraphState::new(settled.clone());
            settled_at(&state, member, filter, epoch)
        },
    ));
    // One an archive took goes again only once that state could show it.
    let (head, committed) = (clock_store.clone(), committed_global_frame.clone());
    quil_engine::storage_epoch_batch::set_global_progress(Arc::new(move || {
        (head.get_latest_frame_number(), committed())
    }));
    let grpc_server = quil_rpc::GlobalRpcServer::new(
        Arc::new(cached_lookup),
    )
    .with_submit_handler(submit_handler.clone())
    .with_consensus_delivery(consensus_delivery)
    .with_shards_store(shards_store.clone())
    .with_worker_snapshot(global_worker_snap)
    .with_global_shards_provider(global_shards_provider)
    .with_app_shards_provider(app_shards_provider)
    .with_app_shards_version(Arc::new(committed_global_frame))
    .with_forest_server(Arc::new(CrdtForestServer(crdt.clone())))
    .with_archive_directory(archive_pool.clone())
    .with_global_vertex_proof_source(if !archive_mode && mtls_seed.is_some() {
        file_key_manager.get_secret_key_bytes_by_id("q-prover-key").ok()
            .map(|key| crate::storage_history::from_pool(archive_pool.clone(), key))
    } else { None })
    // Own workers' historical anchors this node never held, from an archive.
    .with_global_anchor_source(Some(super::historical_committees::global_anchor_source(historical_committees.clone())))
    .with_message_broadcast(global_msg_tx.clone())
    // Gate worker-privileged RPCs (StreamGlobalMessages, GetWorkerInfo) to this
    // node's OWN identity: only our data-worker processes — which dial with the
    // node's Ed448 seed and thus authenticate as this same peer_id — may invoke
    // them. A remote machine handshakes as a different peer_id and is denied.
    .with_self_peer_id(peer_id.to_bytes())
    // A standalone worker's shard consensus messages, delivered by this node
    // to the members they name (the worker's own connections cannot be
    // attributed to its committee key). Members not served directly get a
    // topic copy sent from here: the worker sends to the topic itself only
    // when this node does not take the request (too many copies in flight,
    // or an earlier build's "not delivered").
    .with_shard_direct_relay({
        let p2p = p2p_handle.clone();
        let peers = super::direct_delivery::CommitteePeers::new(peer_info_cache.clone());
        Arc::new(move |filter: Vec<u8>, channel: u64, data: Vec<u8>, recipients: Vec<Vec<u8>>| {
            let (p2p, peers) = (p2p.clone(), peers.clone());
            Box::pin(async move {
                super::direct_delivery::relay_for_worker(
                    &p2p,
                    &peers,
                    &super::direct_delivery::WORKER_TOPIC_COPIES,
                    filter,
                    channel,
                    data,
                    recipients,
                )
                .await
            }) as std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>
        }) as quil_rpc::global_service::ShardDirectRelay
    })
    // A standalone worker's finalized shard frame headers (reward proofs),
    // closing seals and presence reports, sent on through this node's archive
    // transport exactly as its thread workers' are. A standalone worker has no
    // transport of its own, and GLOBAL_PROVER gossip needs a subscription
    // regular nodes do not hold. Its presence reports, relayed only while the
    // presence report frame is set, are registered with the own-operation
    // tracker here, which logs whether a GLOBAL frame includes them, as it
    // does for a thread worker's.
    .with_historical_committees(super::worker_manager::historical_committee_source(historical_committees.clone()))
    .with_worker_prover_submitter({
        let transport = prover_pipeline.transport.clone();
        let halt = halt_state.clone();
        let frames = current_frame.clone();
        Arc::new(move |core_id: u32, request: Vec<u8>| {
            let (transport, halt, frames) = (transport.clone(), halt.clone(), frames.clone());
            Box::pin(async move {
                use super::reward_proofs::{
                    describe_request, log_reward_proof, prover_bundle, track_worker_request, unpublished,
                    worker_submission, WorkerSubmission,
                };
                // A storage seat part is proved here with the member's other
                // seats (`storage_epoch_batch`); the proof goes out like any
                // other submission, unless a coverage halt holds it.
                if quil_engine::storage_epoch_batch::is_seat_message(&request) {
                    let message = quil_engine::storage_epoch_batch::SeatMessage::from_bytes(&request)
                        .map_err(|error| error.to_string())?;
                    // Called from a storage job's thread, outside the runtime.
                    let (transport, halt, runtime) = (transport.clone(), halt.clone(), tokio::runtime::Handle::current());
                    let publish: quil_engine::storage_epoch_batch::Publish = Arc::new(move |proof: Vec<u8>| {
                        if halt.any_halted() {
                            tracing::debug!("holding back a storage epoch proof — coverage halt active");
                            quil_engine::storage_epoch_batch::note_withheld(&proof);
                            return;
                        }
                        let Ok(bundle) = prover_bundle(proof) else { return };
                        let transport = transport.clone();
                        runtime.spawn(async move {
                            if let Err(error) = transport.publish_prover_bundle(bundle).await {
                                tracing::warn!(%error, "storage epoch proof: transport submission failed");
                            }
                        });
                    });
                    quil_engine::storage_epoch_batch::deliver(message, publish);
                    return Ok(true);
                }
                let kind = worker_submission(&request)
                    .ok_or_else(|| "not a frame header, committee-handoff submission or presence report".to_string())?;
                if !kind.active() {
                    return Err("presence reports are not active on this node".to_string());
                }
                if halt.any_halted() {
                    tracing::debug!(core_id, "holding back a standalone worker's GLOBAL submission — coverage halt active");
                    return Ok(false);
                }
                if kind == WorkerSubmission::FrameHeader {
                    log_reward_proof(core_id, "standalone", &request);
                }
                let copy = request.clone();
                let bundle = prover_bundle(request)?;
                let tracked = track_worker_request(&copy, Some(frames.effective()));
                let is_reward_proof = kind == WorkerSubmission::FrameHeader;
                let failed = move |error: &dyn std::fmt::Display| {
                    unpublished(&copy, tracked);
                    let (kind, filter) = describe_request(&copy);
                    if is_reward_proof {
                        // The transport counts what became of it in the
                        // interval's summary, a warn if it was dropped.
                        tracing::debug!(core_id, kind, filter = %filter, error = %error,
                            "standalone worker submission: transport submission failed");
                        return;
                    }
                    tracing::warn!(core_id, kind, filter = %filter, error = %error,
                        "standalone worker submission: transport submission failed");
                };
                if kind == WorkerSubmission::PresenceReport {
                    // Published before answering, so that the worker learns
                    // whether its report went out, and keeps its budget if not.
                    return match transport.publish_prover_bundle(bundle).await {
                        Ok(()) => Ok(true),
                        Err(error) => {
                            failed(&error);
                            Err(format!("presence report not published: {error}"))
                        }
                    };
                }
                tokio::spawn(async move {
                    if let Err(error) = transport.publish_prover_bundle(bundle).await {
                        failed(&error);
                    }
                });
                Ok(true)
            }) as std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, String>> + Send>>
        }) as quil_rpc::global_service::WorkerProverSubmitter
    })
    // GetGlobalProposal: self OR an active prover (Go authenticateProverFromContext).
    .with_prover_authorizer(prover_authorizer.clone());
    // (The legacy KZG HyperSync serve side + its dedicated runtime were removed
    // with the forest-sync cutover — forest sync serves via GlobalService's
    // GetForest* RPCs, and the KZG PerformSync stream had no remaining clients.)

    // Dedicated runtime for Ed448 TLS handshakes. Handshake tasks used to be
    // spawned onto the peer-gRPC runtime itself, so a connect storm (e.g.
    // every prover reconnecting the moment frames start moving again after a
    // halt) ran an UNBOUNDED number of concurrent Ed448 handshakes — heavy
    // CPU work — on the same 8 workers that carry latency-critical
    // archive↔archive consensus delivery (SubmitGlobalConsensus votes /
    // proposals). Isolating the handshake crypto here keeps a hammer of new
    // connections from delaying vote delivery; completed connections are
    // handed back to the peer-gRPC runtime for h2/RPC serving as before.
    // Leaked for the same reason as `hypersync_rt`.
    let tls_handshake_rt: &'static tokio::runtime::Runtime = Box::leak(Box::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("tls-handshake")
            .enable_all()
            .build()?,
    ));

    let node_submit_mc = message_collector.clone();
    let node_submit_cf = current_frame.clone();
    let user_submit_handler: quil_rpc::node_service::UserSubmitHandler =
        Arc::new(move |data: Vec<u8>| -> Result<(), String> {
            if data.is_empty() {
                return Err("empty message".into());
            }
            // Consensus rank, not frame number (see peer submit handler).
            let rank = node_submit_cf.effective_rank();
            match admit_user_submit(&node_submit_mc, rank, data) {
                // Duplicate = already delivered → success (not a drop).
                quil_engine::message_collector::SubmitOutcome::Accepted
                | quil_engine::message_collector::SubmitOutcome::Duplicate => Ok(()),
                quil_engine::message_collector::SubmitOutcome::Filtered(refusal) => Err(format!(
                    "message collector rejected: {} (rank {rank})",
                    refusal.reason()
                )),
            }
        });
    // What this node can answer for: an application whose shards a thread
    // worker covers, or one whose state the node's own store holds because it
    // materializes it (a globally executed application on a global
    // materializer, or everything on an archive). QUIL and GLOBAL are the
    // node's own domains. Anything else is refused or forwarded — never
    // answered empty, which a wallet cannot tell from "you have nothing".
    let application_coverage: Arc<dyn Fn(&[u8]) -> bool + Send + Sync> = {
        let states = worker_app_states.clone();
        let own = crdt.clone();
        Arc::new(move |app: &[u8]| {
            if app.len() != 32 || app.iter().all(|b| *b == 0xff) {
                return true;
            }
            // Coverage means the WHOLE application: a regular whose workers
            // hold one child of a split application would otherwise answer a
            // wallet with the coins of that child alone, which the wallet
            // cannot tell from the whole. Such a node forwards instead. An
            // archive materializes every shard.
            if archive_mode {
                return true;
            }
            let paths: Vec<Vec<bool>> = states
                .read()
                .keys()
                .filter(|filter| filter.starts_with(app))
                .filter_map(|filter| {
                    quil_forest::decode_shard_filter_or_root(filter, 32).map(|(_, bits)| bits)
                })
                .collect();
            if !paths.is_empty() {
                return shard_paths_cover_application(&paths);
            }
            if app == quil_execution::domains::QUIL_TOKEN {
                return false;
            }
            let Ok(disc) = quil_execution::hypergraph_state::vertex_adds_discriminator() else {
                return true;
            };
            let Ok(domain): Result<[u8; 32], _> = app.try_into() else {
                return true;
            };
            quil_execution::hypergraph_state::HypergraphState::new(own.clone())
                .get(
                    &domain,
                    &quil_execution::hypergraph_state::HYPERGRAPH_METADATA_ADDRESS,
                    &disc,
                )
                .map(|blob| blob.is_some_and(|blob| !blob.is_empty()))
                .unwrap_or(true)
        })
    };
    // One coin provider, shared by the wallet-facing scan and the peer-facing
    // scan a node without coverage forwards to.
    let coin_provider: Arc<CrdtCoinWitness> = Arc::new(CrdtCoinWitness {
        crdt: crdt.clone(),
        clock: clock_store.clone() as Arc<dyn quil_types::store::ClockStore>,
        #[cfg(feature = "confidential-tokens")]
        network,
        #[cfg(feature = "confidential-tokens")]
        coin_feed_issuer: {
            use sha2::Digest as _;
            sha2::Sha256::digest(peer_id.to_string().as_bytes()).into()
        },
        #[cfg(feature = "confidential-tokens")]
        archive_mode,
        #[cfg(feature = "confidential-tokens")]
        witness_index: crate::witness_index::NodeWitnessIndex::start(
            db_arc.clone(),
            crdt.clone(),
            network,
            spawner.clone(),
        ),
        #[cfg(feature = "confidential-tokens")]
        legacy_index: if archive_mode {
            match crate::legacy_index::LegacyOwnerIndex::start(
                db_arc.clone(),
                hg_store.clone() as Arc<dyn quil_types::store::HypergraphStore>,
                quil_execution::domains::QUIL_TOKEN,
                &spawner,
            ) {
                Ok(index) => Some(index),
                Err(error) => {
                    tracing::warn!(%error, "legacy owner index unavailable");
                    None
                }
            }
        } else {
            None
        },
        shard_anchor: {
            let engines = shard_engines.clone();
            let remote_workers = remote_fee_workers.clone();
            let clock = clock_store.clone();
            Arc::new(move || {
                let quil = quil_execution::domains::QUIL_TOKEN;
                // The head `claim_cap` falls back to when no engine keeps up.
                let head = clock
                    .get_latest_global_clock_frame()
                    .ok()
                    .and_then(|frame| frame.header)
                    .map(|header| header.frame_number)
                    .unwrap_or(0);
                // Minimum over this node's QUIL shard engines: conservative
                // when sub-shards anchor at different frames.
                let (engine_count, quil_engines, anchors) = {
                    let map = engines.read();
                    let quil_handles: Vec<_> = map
                        .iter()
                        .filter(|(filter, _)| filter.starts_with(&quil))
                        .map(|(_, handle)| handle.clone())
                        .collect();
                    let anchors: Vec<Option<u64>> = quil_handles
                        .iter()
                        .map(|handle| handle.fee_snapshot().map(|s| s.global_frame_number))
                        .collect();
                    (map.len(), quil_handles.len(), anchors)
                };
                let local = claim_anchor(&anchors, head);
                tracing::info!(
                    engine_count,
                    quil_engines,
                    ?anchors,
                    head,
                    "mint claim witness: QUIL shard anchor view"
                );
                let anchor = local.or_else(|| {
                    let remote = remote_workers.get()?.clone();
                    let remote = tokio::runtime::Handle::try_current()
                        .ok()?
                        .block_on(remote.app_fee_snapshot(quil))
                        .ok()
                        .map(|snapshot| snapshot.global_frame_number);
                    // A remote worker's anchor goes stale the same way.
                    claim_anchor(&[remote], head)
                });
                note_claim_cap_source(anchor, head, &anchors);
                anchor
            }) as Arc<dyn Fn() -> Option<u64> + Send + Sync>
        },
        #[cfg(feature = "confidential-tokens")]
        worker_app_states: worker_app_states.clone(),
        #[cfg(feature = "confidential-tokens")]
        composite_scans: parking_lot::Mutex::new(std::collections::HashMap::new()),
        #[cfg(feature = "confidential-tokens")]
        spawner: spawner.clone(),
    });
    let app_hypergraph_stores: quil_rpc::node_service::AppHypergraphStores = {
        let states = worker_app_states.clone();
        Arc::new(move |app: &[u8]| {
            if archive_mode || app.len() != 32 || app.iter().all(|b| *b == 0xff) {
                return Ok(Vec::new());
            }
            let guard = states.read();
            let mut local: Vec<_> = guard
                .iter()
                .filter(|(filter, _)| filter.starts_with(app))
                .collect();
            if !local.is_empty() || app == quil_execution::domains::QUIL_TOKEN {
                let paths: Vec<_> = local
                    .iter()
                    .filter_map(|(filter, _)| {
                        quil_forest::decode_shard_filter_or_root(filter, 32).map(|(_, path)| path)
                    })
                    .collect();
                if !shard_paths_cover_application(&paths) {
                    return Err(tonic::Status::unavailable(
                        "application coverage changed; retry the read",
                    ));
                }
            }
            local.sort_by(|a, b| a.0.cmp(b.0));
            Ok(local
                .into_iter()
                .map(|(_, state)| state.hg_store.clone())
                .collect())
        })
    };
    let mut node_rpc_builder = quil_rpc::NodeRpcServer::new()
        .with_peer_id(peer_id.to_string())
        .with_frame_counters(current_frame.clone(), last_global_head_frame.clone())
        .with_prover_address(prover_address.to_vec())
        .with_reachable(true)
        .with_prover_registry(
            prover_registry.clone() as Arc<dyn quil_types::consensus::ProverRegistry>
        )
        .with_clock_store(clock_store.clone() as Arc<dyn quil_types::store::ClockStore>)
        .with_hypergraph_store(hg_store.clone() as Arc<dyn quil_types::store::HypergraphStore>)
        .with_application_coverage(application_coverage.clone())
        .with_app_hypergraph_stores(app_hypergraph_stores.clone())
        .with_coin_witness_provider(coin_provider.clone())
        .with_submit_handler(user_submit_handler);
    // An application this node does not hold is read from a node that does:
    // covering nodes first, an archive last, over the peer transport
    // Needs the Falcon transport identity to dial.
    if let Some(falcon) = mtls_seed
        .is_some()
        .then(|| {
            file_key_manager
                .get_secret_key_bytes_by_id("q-prover-key")
                .ok()
        })
        .flatten()
    {
        // Covering nodes are the registered provers serving the shards.
        let registry: Arc<dyn quil_types::consensus::ProverRegistry> = prover_registry.clone();
        let reader = crate::master_node::remote_reads::PeerCoinReader::new(
            peer_info_cache.clone(),
            archive_pool.clone(),
            falcon,
            network,
        )
        .with_prover_registry(registry)
        .with_coin_feed_routes(db_arc.inner(), peer_id.to_string().into_bytes())?;
        let reader = Arc::new(reader);
        tracing::info!(
            "state reads for uncovered applications will be forwarded to covering nodes"
        );
        node_rpc_builder = node_rpc_builder
            .with_remote_coin_changes({
                let reader = reader.clone();
                Arc::new(move |domain, cursor, max_coins| {
                    let reader = reader.clone();
                    Box::pin(async move { reader.coin_changes(domain, cursor, max_coins).await })
                })
            })
            .with_remote_coin_page({
                let reader = reader.clone();
                Arc::new(move |domain, snapshot, after, max_coins| {
                    let reader = reader.clone();
                    Box::pin(
                        async move { reader.coin_page(domain, snapshot, after, max_coins).await },
                    )
                })
            })
            .with_remote_legacy_coins({
                let reader = reader.clone();
                Arc::new(move |domain, owner, after| {
                    let reader = reader.clone();
                    Box::pin(async move { reader.legacy_coins(domain, owner, after).await })
                })
            })
            .with_remote_escrow_page({
                let reader = reader.clone();
                Arc::new(move |domain, snapshot, after, max_escrows| {
                    let reader = reader.clone();
                    Box::pin(async move {
                        reader
                            .escrow_page(domain, snapshot, after, max_escrows)
                            .await
                    })
                })
            })
            .with_remote_vertex({
                let reader = reader.clone();
                Arc::new(move |domain, data_address| {
                    let reader = reader.clone();
                    Box::pin(async move { reader.vertex(domain, data_address).await })
                })
            })
            .with_remote_coin_witnesses(Arc::new(move |domain, addresses| {
                let reader = reader.clone();
                Box::pin(async move { reader.coin_witnesses(domain, addresses).await })
            }));
    } else {
        tracing::warn!("no Falcon transport identity: state reads for uncovered applications cannot be forwarded");
    }
    if let Some(h) = metrics_handle.clone() {
        // Unified exposition: the facade recorder's snapshot plus the p2p
        // `prometheus-client` families (blossomsub_* / libp2p_*, registered
        // via set_extra_metrics_render once networking is up).
        node_rpc_builder = node_rpc_builder.with_metrics_renderer(Arc::new(move || {
            let mut out = h.render();
            let extra = crate::rpc_metrics::extra_metrics_render();
            if !extra.is_empty() {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&extra);
            }
            out
        }));
    }
    {
        let pic = peer_info_cache.clone();
        node_rpc_builder = node_rpc_builder
            .with_peer_info_snapshot(Arc::new(move || pic.read().values().cloned().collect()));
    }
    let node_reachability: Arc<
        dyn Fn() -> quil_types::proto::node::NodeReachability + Send + Sync,
    > = {
        let p2p = p2p_handle.clone();
        let external = p2p_handle.watch_external_addresses();
        let listening = super::peer_info_publisher::Listening {
            autonat_ipv6: p2p_handle.autonat_probes_ipv6(),
            by_default: config.p2p.listens_by_default(),
        };
        Arc::new(move || {
            super::peer_info_publisher::node_reachability(
                p2p.listen_addresses(),
                listening,
                &external.borrow(),
                &announced_addrs.borrow(),
                std::time::Instant::now(),
            )
        })
    };
    node_rpc_builder = node_rpc_builder.with_node_reachability(node_reachability.clone());
    {
        let p2p_handle_for_score = p2p_handle.clone();
        let self_peer_id_for_score = p2p_handle.peer_id;
        node_rpc_builder = node_rpc_builder.with_peer_score_provider(Arc::new(move || {
            let h = p2p_handle_for_score.clone();
            let pid = self_peer_id_for_score;
            Box::pin(async move { h.get_peer_score(pid).await })
        }));
    }
    node_rpc_builder = node_rpc_builder.with_gossip_traffic(p2p_handle.gossip_traffic_counters());

    {
        let store = hg_store.clone();
        let prover_for_tp = inclusion_prover.clone();
        let crdt_for_tp = crdt.clone();
        let gen: quil_rpc::TraversalProofGenerator = Arc::new(
            move |domain: [u8; 32],
                  atom: String,
                  phase: String,
                  keys: Vec<Vec<u8>>|
                  -> Result<Vec<u8>, String> {
                if keys.is_empty() {
                    return Err("keys must be non-empty".into());
                }
                let shard = quil_types::store::ShardKey {
                    l1: quil_hypergraph::addressing::get_bloom_filter_indices(&domain, 256, 3),
                    l2: domain,
                };
                // Forest cutover: on a migrated node produce a
                // `quil_forest::MembershipProof` (per-field JMT inclusion
                // proofs) instead of the KZG multiproof. Each request key is
                // `data_address(32) ‖ field_key`; the vertex's L3 id is
                // `domain ‖ data_address` (`Location::to_id`), and keys sharing
                // a data_address are grouped into one vertex proof.
                if crdt_for_tp.has_forest() {
                    let mut groups: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
                    for k in &keys {
                        if k.len() <= 32 {
                            return Err(format!(
                                "forest proof key must be data_address(32) ‖ field_key, got {} bytes",
                                k.len()
                            ));
                        }
                        let mut vertex_id = Vec::with_capacity(64);
                        vertex_id.extend_from_slice(&domain);
                        vertex_id.extend_from_slice(&k[..32]);
                        let field_key = k[32..].to_vec();
                        match groups.iter_mut().find(|(a, _)| *a == vertex_id) {
                            Some((_, fields)) => fields.push(field_key),
                            None => groups.push((vertex_id, vec![field_key])),
                        }
                    }
                    let mp = crdt_for_tp
                        .build_membership_proof(&atom, &phase, &shard, &groups)
                        .map_err(|e| format!("build_membership_proof: {e}"))?;
                    return Ok(mp.to_bytes());
                }
                let blob = store
                    .load_tree_blob(&atom, &phase, &shard)
                    .map_err(|e| format!("load_tree_blob: {e}"))?
                    .ok_or_else(|| "tree not found for domain".to_string())?;
                let root = quil_tries::deserialize_tree(&blob)
                    .map_err(|e| format!("deserialize: {e}"))?
                    .ok_or_else(|| "empty tree".to_string())?;
                let mut tree = quil_tries::VectorCommitmentTree::new();
                tree.root = Some(root);
                tree.commit(prover_for_tp.as_ref());
                let key_refs: Vec<&[u8]> = keys.iter().map(|k| k.as_slice()).collect();
                let proof = tree
                    .prove_multiple(prover_for_tp.as_ref(), &key_refs)
                    .ok_or_else(|| "no keys matched in tree".to_string())?;
                Ok(proof.to_bytes())
            },
        );
        node_rpc_builder = node_rpc_builder.with_traversal_proof_generator(gen);
    }

    let (peer_ed448_pub, peer_key_source): (Option<Vec<u8>>, &'static str) = match file_key_manager
        .get_signer_by_id("q-peer-key")
    {
        Ok(s) => (Some(s.public_key().to_vec()), "keystore q-peer-key"),
        Err(e) => {
            tracing::warn!(error = %e, "q-peer-key not loaded; Send will fall back to mtls_seed");
            match mtls_seed.as_ref() {
                Some(seed) => (
                    Some(quil_p2p::ed448_identity::derive_public_key(seed)),
                    "config.p2p.peer_priv_key (mtls_seed)",
                ),
                None => (None, ""),
            }
        }
    };
    if let Some(peer_ed448_pub) = peer_ed448_pub {
        tracing::info!(
            pubkey_prefix = %hex::encode(&peer_ed448_pub[..peer_ed448_pub.len().min(8)]),
            pubkey_len = peer_ed448_pub.len(),
            source = peer_key_source,
            "Send authentication pubkey wired"
        );
        let send_p2p = p2p_handle.clone();
        let send_loopback = consensus_loopback.clone();
        let send_engines = shard_engines.clone();
        // Reuse the prover pipeline's transport for GLOBAL_PROVER-domain
        // sends. The transport already implements the correct fan-out:
        // gRPC to every known archive (so non-archive nodes have a
        // delivery path) plus optional BlossomSub publish on archive
        // nodes. A direct `p2p.publish(GLOBAL_PROVER, ...)` on a
        // non-archive node fails — the node is not subscribed to that
        // bitmask, so BlossomSub returns "not subscribed". This was the
        // observed failure in the client prover-manage TUI: the Send
        // RPC reached a non-archive node, which tried a raw BlossomSub
        // publish and bounced.
        let send_transport = prover_pipeline.transport.clone();
        let send_lifecycle = prover_pipeline.lifecycle.clone();
        let send_owner = prover_address.to_vec();
        let send_frame = current_frame.clone();
        let send_handler: quil_rpc::SendHandler = Arc::new(
            move |domain: Vec<u8>,
                  payload: Vec<u8>,
                  authentication: Vec<u8>|
                  -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), quil_rpc::SubmitRefusal>> + Send>,
            > {
                let p2p = send_p2p.clone();
                let loopback = send_loopback.clone();
                let engines = send_engines.clone();
                let transport = send_transport.clone();
                let lifecycle = send_lifecycle.clone();
                let owner = send_owner.clone();
                let frame = send_frame.clone();
                let ed448_pub = peer_ed448_pub.clone();
                Box::pin(async move {
                    if domain.len() != 32 {
                        return Err("domain must be 32 bytes".into());
                    }
                    if payload.is_empty() {
                        return Err("empty payload".into());
                    }
                    let mut digest = Vec::with_capacity(19 + 32 + payload.len());
                    digest.extend_from_slice(b"NODE_AUTHENTICATION");
                    digest.extend_from_slice(&domain);
                    digest.extend_from_slice(&payload);
                    let pk = ed448_rust::PublicKey::try_from(ed448_pub.as_slice())
                        .map_err(|e| format!("bad pubkey: {:?}", e))?;
                    if let Err(e) = pk.verify(&digest, &authentication, None) {
                        let head_n = payload.len().min(16);
                        let tail_n = payload.len().saturating_sub(16);
                        tracing::warn!(
                            pubkey = %hex::encode(&ed448_pub),
                            payload_len = payload.len(),
                            payload_head = %hex::encode(&payload[..head_n]),
                            payload_tail = %hex::encode(&payload[tail_n..]),
                            auth_len = authentication.len(),
                            auth_prefix = %hex::encode(&authentication[..authentication.len().min(8)]),
                            domain = %hex::encode(&domain),
                            error = ?e,
                            "Send Ed448 verify failed"
                        );
                        return Err(format!("authentication failed: {:?}", e).into());
                    }
                    if domain.iter().all(|&b| b == 0xff) {
                        if let Ok(bundle) = quil_execution::message_envelope::CanonicalMessageBundle::from_canonical_bytes(&payload) {
                            for request in bundle.requests.into_iter().flatten() {
                                // Its outcome is read from this node's view: bring
                                // the view past the op instead of waiting for the
                                // periodic pull.
                                if let Some(through) = quil_engine::global_view_refresh::operator_op_view_frame(request.inner_type_prefix, frame.effective()) {
                                    quil_engine::global_view_refresh::shared().request(
                                        quil_engine::global_view_refresh::Reason::OperatorOpSent,
                                        through,
                                        std::time::Instant::now(),
                                    );
                                }
                                if request.inner_type_prefix == quil_execution::global_intrinsic::prover_filter_ops::TYPE_PROVER_LEAVE {
                                    if let Ok(leave) = quil_execution::global_intrinsic::prover_filter_ops::ProverLeave::from_canonical_bytes(&request.inner_bytes) {
                                        if leave.public_key_signature_bls48581.as_ref().is_some_and(|sig| sig.address == owner) {
                                            lifecycle.allocation_reasons.record(&leave.filters, false, leave.frame_number, "M")
                                                .map_err(|e| e.to_string())?;
                                        }
                                    }
                                }
                            }
                        }
                        // Global-prover-domain bundle (Join / Leave /
                        // Confirm / Resume / Reject / AltShard /
                        // Delegate). Route through the transport so a
                        // non-archive node still reaches the network
                        // via the archive gRPC fan-out.
                        transport
                            .publish_prover_bundle(payload)
                            .await
                            .map_err(|e| format!("prover transport publish failed: {}", e))?;
                    } else {
                        refuse_unproposable(&payload)?;
                        deliver_shard_submission(&p2p, &loopback, &engines, &domain, payload)
                            .await?;
                    }
                    Ok(())
                })
            },
        );
        node_rpc_builder = node_rpc_builder.with_send_handler_fn(send_handler);
    }
    struct WorkerControlBridge {
        worker_manager: Arc<dyn quil_engine::worker::WorkerManager>,
        prover_pipeline: Arc<quil_engine::prover_pipeline::ProverPipeline>,
        current_frame: Arc<quil_engine::current_frame::CurrentFrame>,
        spawner: quil_lifecycle::DetachedSpawner<anyhow::Error>,
    }
    impl quil_rpc::WorkerControl for WorkerControlBridge {
        fn set_manually_managed(&self, core_id: u32, manually_managed: bool) -> Result<(), String> {
            self.worker_manager
                .set_manually_managed(core_id, manually_managed)
                .map_err(|e| e.to_string())
        }
        fn request_join<'a>(
            &'a self,
            filters: Vec<Vec<u8>>,
            worker_ids: Vec<u32>,
            _delegate: Vec<u8>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>
        {
            let pp = self.prover_pipeline.clone();
            let wm = self.worker_manager.clone();
            let frame = self.current_frame.effective();
            let join_spawner = self.spawner.clone();
            Box::pin(async move {
                if frame == 0 {
                    return Err("no frames received yet".into());
                }
                if filters.is_empty() {
                    return Err("filters must be non-empty".into());
                }
                // Every node refuses a join naming a filter longer than this,
                // whatever else it carries. A request of more filters than one
                // join carries goes out as several joins.
                use quil_execution::global_intrinsic::prover_ops::MAX_FILTER_LEN;
                if let Some(filter) = filters.iter().find(|filter| filter.len() > MAX_FILTER_LEN) {
                    return Err(format!(
                        "filters: a filter of {} bytes; no node decodes one over {MAX_FILTER_LEN}",
                        filter.len()
                    ));
                }
                if let Some(core_id) = worker_ids.iter().find(|core_id| wm.is_draining(**core_id)) {
                    return Err(format!(
                        "worker {core_id} is above the configured worker count and drains; \
                        it takes no new seat"
                    ));
                }
                if !worker_ids.is_empty() {
                    if worker_ids.len() != filters.len() {
                        return Err(format!(
                            "worker_ids length ({}) must match filters length ({})",
                            worker_ids.len(),
                            filters.len()
                        ));
                    }
                    for (filter, &core_id) in filters.iter().zip(worker_ids.iter()) {
                        wm.set_worker_filter(core_id, filter, false)
                            .map_err(|e| format!("pre-pin worker {core_id}: {e}"))?;
                        wm.set_pending_filter_frame(core_id, frame)
                            .map_err(|e| format!("set_pending_filter_frame {core_id}: {e}"))?;
                    }
                }
                pp.lifecycle
                    .allocation_reasons
                    .record(&filters, true, frame, "M")
                    .map_err(|e| e.to_string())?;
                let filters_for_task = filters.clone();
                let worker_ids_for_task = worker_ids.clone();
                join_spawner.detach("request-join-submit", async move {
                    // Each join marks pending only the workers of its own filters.
                    let chunks = quil_engine::prover_pipeline::join_chunks(
                        &filters_for_task,
                        &worker_ids_for_task,
                    );
                    let chunk_count = chunks.len();
                    for (chunk, (chunk_filters, chunk_workers)) in chunks.into_iter().enumerate() {
                        let count = chunk_filters.len();
                        if let Err(e) = pp.submit_join(chunk_filters, &chunk_workers, frame).await {
                            tracing::warn!(error = %e, frame, chunk, chunk_count, filters = count,
                                "request_join detached submit_join failed");
                        }
                    }
                    Ok(())
                });
                Ok(())
            })
        }
    }
    node_rpc_builder = node_rpc_builder.with_worker_control(Arc::new(WorkerControlBridge {
        worker_manager: worker_manager.clone(),
        prover_pipeline: prover_pipeline.clone(),
        current_frame: current_frame.clone(),
        spawner: spawner.clone(),
    }));

    let workers_view: Arc<std::sync::RwLock<Vec<quil_rpc::WorkerEntry>>> =
        Arc::new(std::sync::RwLock::new(Vec::new()));
    let worker_capacity: Arc<std::sync::atomic::AtomicU32> = Arc::default();
    {
        let wm = worker_manager.clone();
        let view = workers_view.clone();
        let capacity = worker_capacity.clone();
        sup.run_until_cancelled("workers-view-refresh", move |_token| async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                interval.tick().await;
                let entries = worker_entries(wm.as_ref());
                {
                    *view.write().unwrap() = entries;
                }
                if let Ok(count) = wm.allocation_capacity() {
                    capacity.store(
                        u32::try_from(count).unwrap_or(u32::MAX),
                        std::sync::atomic::Ordering::Relaxed,
                    );
                }
            }
        });
    }
    node_rpc_builder = node_rpc_builder
        .with_workers_view(workers_view.clone())
        .with_worker_capacity(worker_capacity.clone())
        .with_halted_shards({
            let halt = halt_state.clone();
            Arc::new(move || halt.reported_halted_shards())
        });

    struct LocalShardInfoProvider {
        lifecycle: Arc<quil_engine::provers::lifecycle::ProverLifecycle>,
        allocation_scoring_strategy: &'static str,
        registry: Arc<dyn quil_types::consensus::ProverRegistry>,
        clock_store: Arc<dyn quil_types::store::ClockStore>,
        crdt: Arc<quil_hypergraph::HypergraphCrdt>,
        shards_store: Arc<dyn quil_types::store::ShardsStore>,
        self_address: Vec<u8>,
        current_frame: Arc<quil_engine::current_frame::CurrentFrame>,
        key_store: Arc<dyn quil_types::store::KeyStore>,
        peer_info_lookup: Arc<dyn Fn(&[u8]) -> Vec<String> + Send + Sync>,
        /// The network id: on mainnet the prover is dialed only at a public
        /// address.
        network: u8,
        // The node's FALCON q-prover-key (1281 B) — the `:8340` PQNoise transport
        // identity for the outbound shard-info dial. `ed448_seed` is the legacy
        // Ed448 mTLS seed (57 B), kept only as a last-resort fallback: handing it
        // to the Falcon transport fails to decode ("falcon feature not enabled").
        falcon_signing_key: Option<Vec<u8>>,
        ed448_seed: Option<[u8; 57]>,
        archive_mode: bool,
        archive_pool: Arc<quil_rpc::ArchiveEndpointPool>,
        sizes: Arc<quil_engine::shard_info::CommittedShardSizes>,
        /// The configured worker count, for a leave's inferred reason.
        worker_capacity: Arc<std::sync::atomic::AtomicU32>,
        /// Last source of the served shard sizes, so a change is logged once.
        size_source: std::sync::atomic::AtomicU8,
    }
    const SIZES_LOCAL: u8 = 1;
    const SIZES_ARCHIVE: u8 = 2;
    const SIZES_FALLBACK_FAILED: u8 = 3;
    impl quil_types::consensus::ShardInfoProvider for LocalShardInfoProvider {
        fn allocation_scoring_strategy(&self) -> &'static str {
            self.allocation_scoring_strategy
        }

        fn get_global_app_heads(
            &self,
            filters: &[Vec<u8>],
        ) -> quil_types::error::Result<Vec<Option<quil_types::proto::node::GlobalAppFrameHead>>>
        {
            committed_global_app_heads(&self.crdt, filters)
        }

        fn get_shard_info(
            &self,
            include_all: bool,
        ) -> quil_types::error::Result<(
            Vec<quil_types::consensus::ShardDetail>,
            u64,
            num_bigint::BigInt,
            u64,
            num_bigint::BigInt,
        )> {
            let mut result = self.get_shard_info_inner(include_all)?;
            let own = self.registry.get_prover_info(&self.self_address)?;
            let capacity = self
                .worker_capacity
                .load(std::sync::atomic::Ordering::Relaxed) as usize;
            for detail in &mut result.0 {
                if let Some(own) = own.as_ref() {
                    if let Some(a) = own
                        .allocations
                        .iter()
                        .find(|a| a.confirmation_filter == detail.filter)
                    {
                        detail.allocation_reason = self.lifecycle.allocation_reason(
                            a,
                            &own.allocations,
                            result.3,
                            capacity,
                        );
                    }
                }
            }
            Ok(result)
        }
    }
    impl LocalShardInfoProvider {
        /// Whether the served sizes changed source since the last call.
        fn size_source_changed(&self, source: u8) -> bool {
            self.size_source
                .swap(source, std::sync::atomic::Ordering::Relaxed)
                != source
        }

        fn get_shard_info_inner(
            &self,
            include_all: bool,
        ) -> quil_types::error::Result<(
            Vec<quil_types::consensus::ShardDetail>,
            u64,
            num_bigint::BigInt,
            u64,
            num_bigint::BigInt,
        )> {
            let cf = self.current_frame.effective();
            let (difficulty, frame_number) = match self.clock_store.get_latest_global_clock_frame()
            {
                Ok(frame) => {
                    let h = frame.header.unwrap_or_default();
                    (h.difficulty as u64, h.frame_number.max(cf))
                }
                Err(_) => (0u64, cf),
            };
            let allocated_filters =
                owned_filters(self.registry.as_ref(), &self.self_address, frame_number);
            let current = self
                .lifecycle
                .current_shards(self.registry.as_ref(), frame_number);
            let local_get_sizes = quil_engine::shard_info::local_app_shard_get_sizes(
                self.crdt.clone(),
                self.shards_store.clone(),
                self.sizes.clone(),
            );
            // Check full local coverage before filtering owned rows; otherwise
            // one materialized holding can hide a partial world denominator.
            let local_result = quil_engine::shard_info::get_shard_info(
                true,
                &self.self_address,
                &allocated_filters,
                difficulty,
                frame_number,
                self.shards_store.as_ref(),
                self.registry.as_ref(),
                &current,
                &local_get_sizes,
            );
            let local_rows = local_result.as_ref().map_or(0, |result| result.0.len());
            let local_incomplete = match &local_result {
                Ok((_details, _diff, basis, _frame, _world)) => {
                    local_shard_info_incomplete(basis, self.archive_mode)
                }
                Err(_) => true,
            };
            let local_result = local_result.map(|(mut details, diff, basis, frame, world)| {
                if !include_all {
                    details.retain(|d| d.is_allocated);
                }
                (details, diff, basis, frame, world)
            });
            if !local_incomplete {
                if self.size_source_changed(SIZES_LOCAL) {
                    info!(local_rows, "shard info: serving local shard sizes");
                }
                return local_result;
            }
            // The :8340 transport decodes a FALCON signing key on both ends, so the
            // outbound dial MUST present the node's Falcon q-prover-key (1281 B),
            // NOT the legacy Ed448 seed (57 B) — the latter fails to decode as
            // Falcon and the dial dies with "falcon keypair: ... feature not
            // enabled". Fall back to the Ed448 seed only if the Falcon key is
            // unavailable, matching the server side.
            let Some(seed) = self
                .falcon_signing_key
                .clone()
                .or_else(|| self.ed448_seed.map(|s| s.to_vec()))
            else {
                if self.size_source_changed(SIZES_FALLBACK_FAILED) {
                    warn!(
                        local_rows,
                        reason = "no transport identity for the archive dial",
                        action = "check the node's q-prover-key; shard sizes, world size and live-shard counts stay incomplete until the archive fallback succeeds",
                        "shard info: archive fallback unavailable; serving the incomplete local view"
                    );
                }
                return local_result;
            };

            use std::collections::HashMap;
            let key_store = self.key_store.clone();
            let peer_info_lookup = self.peer_info_lookup.clone();
            let network = self.network;
            let clock_store = self.clock_store.clone();
            let shards_store = self.shards_store.clone();
            let archive_pool = self.archive_pool.clone();
            let prefetched: Result<ReportedAppShards, quil_types::error::QuilError> =
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async move {
                        let mut unique: HashMap<Vec<u8>, ()> = HashMap::new();
                        for s in shards_store.range_app_shards()? { unique.insert(s.shard_key, ()); }
                        let unique_keys: Vec<Vec<u8>> = unique.into_keys().collect();
                        let mut clients: Vec<(quil_rpc::ArchiveClient, Option<SharedArchiveClient>)> = Vec::new();
                        match clock_store.get_latest_global_clock_frame() {
                            Ok(frame) => match quil_rpc::peer_dial::dial_latest_frame_prover(&frame, key_store, move |peer_id| peer_info_lookup(peer_id), &seed, network).await {
                                Ok(c) => clients.push((c, None)),
                                Err(e) => tracing::debug!(error = %e, "shard info: dial_latest_frame_prover failed"),
                            },
                            Err(e) => tracing::debug!(error = %e, "shard info: no latest frame yet"),
                        }
                        // A peer can know the shard layout before it has materialized
                        // its data. A successful all-zero response must not blank the
                        // TUI when another archive has usable size metadata.
                        // Query every known archive. The pool is deliberately
                        // small (the mainnet committee currently has four
                        // members), and a topology-only archive must not hide
                        // a different archive with materialized state.
                        // Over the connections this process shares with the
                        // archives, each held until its queries end.
                        for endpoint in archive_pool.archives().await {
                            match quil_rpc::ArchiveClient::shared(&endpoint, &seed).await {
                                Ok(client) => clients.push(((*client).clone(), Some(client))),
                                Err(e) => tracing::debug!(endpoint = %endpoint, error = %e, "shard info: archive-pool dial failed"),
                            }
                        }
                        if clients.is_empty() {
                            return Err(quil_types::error::QuilError::Internal("shard info: no archive endpoint reachable for fallback".into()));
                        }
                        for (mut client, shared) in clients {
                            let out = fetch_remote_app_shards(&mut client, shared.as_ref(), &unique_keys).await;
                            if has_nonzero_remote_shard_size(&out) {
                                let peer = client.peer().map(|peer| quil_rpc::diagnostics_service::peer_tail(&peer));
                                return Ok::<_, quil_types::error::QuilError>((out, peer));
                            }
                        }
                        Err(quil_types::error::QuilError::Internal("shard info: archive candidates returned no nonzero shard sizes".into()))
                    })
                });
            let (prefetched, reported_by) = match prefetched {
                Ok(fetched) => fetched,
                Err(e) => {
                    if self.size_source_changed(SIZES_FALLBACK_FAILED) {
                        warn!(
                            error = %e,
                            local_rows,
                            scope = "archives",
                            action = "expected while the archives are unreachable or restarting; retried on every shard-info request, and a later success is logged",
                            "shard info: archive fallback failed; serving the incomplete local view"
                        );
                    }
                    return local_result;
                }
            };
            if self.size_source_changed(SIZES_ARCHIVE) {
                info!(
                    local_rows,
                    archive_shard_keys = prefetched.len(),
                    "shard info: serving archive shard sizes"
                );
            }
            let prefetched = std::sync::Arc::new(prefetched);
            let remote_get_sizes = {
                let prefetched = prefetched.clone();
                move |shard_key: &[u8], shard_info: &quil_types::store::ShardInfo|
                    -> quil_types::error::Result<Vec<quil_engine::shard_info::ShardSizeEntry>>
                {
                    let infos = match prefetched.get(shard_key) { Some(v) => v.clone(), None => return Ok(Vec::new()), };
                    let mut out = Vec::with_capacity(infos.len().max(1));
                    if infos.is_empty() { return Ok(Vec::new()); }
                    for info in infos {
                        out.push(quil_engine::shard_info::ShardSizeEntry {
                            prefix: if info.prefix.is_empty() { shard_info.prefix.clone() } else { info.prefix },
                            size: info.size,
                            data_shards: info.data_shards,
                            materialized_frame: info.materialized_frame,
                            latest_frame: info.latest_frame,
                        });
                    }
                    Ok(out)
                }
            };
            quil_engine::shard_info::get_shard_info(
                include_all,
                &self.self_address,
                &allocated_filters,
                difficulty,
                frame_number,
                self.shards_store.as_ref(),
                self.registry.as_ref(),
                &current,
                &remote_get_sizes,
            )
            .map(|mut result| {
                for detail in &mut result.0 {
                    detail.reported_by = reported_by.clone();
                }
                result
            })
        }
    }
    let pic_for_lookup = peer_info_cache.clone();
    let peer_info_lookup: Arc<dyn Fn(&[u8]) -> Vec<String> + Send + Sync> =
        Arc::new(move |peer_id: &[u8]| -> Vec<String> {
            let map = pic_for_lookup.read();
            match map.get(peer_id) {
                Some(info) => info
                    .reachability
                    .first()
                    .map(|r| r.stream_multiaddrs.clone())
                    .unwrap_or_default(),
                None => Vec::new(),
            }
        });
    #[cfg(feature = "native-proof")]
    {
        let fee_frames = current_frame.clone();
        let fee_manager = exec_manager.clone();
        let fee_registry = prover_registry.clone();
        let fee_local_engines = shard_engines.clone();
        let fee_remote_workers = remote_fee_workers.clone();
        let fee_policy =
            quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(network);
        let fee_clock = clock_store.clone();
        node_rpc_builder =
            node_rpc_builder.with_token_fee_provider(Arc::new(move |application, global_venue| {
                use quil_types::{consensus::ProverRegistry, error::QuilError};
                // The global venue prices at vote 1 from the materialized global
                // snapshot or, on a node that does not materialize global frames,
                // the latest stored global header (consensus data).
                let global_snapshot =
                    || -> quil_types::error::Result<quil_rpc::node_service::TokenFeeSnapshot> {
                        let (frame_number, difficulty, world_state_bytes) = match fee_manager
                            .global_venue_fee_snapshot(fee_frames.materialized())?
                        {
                            Some(snapshot) => (
                                snapshot.frame_number,
                                snapshot.difficulty,
                                snapshot.world_state_bytes,
                            ),
                            None => {
                                let header = fee_clock
                                    .get_latest_global_clock_frame()
                                    .ok()
                                    .and_then(|frame| frame.header)
                                    .ok_or_else(|| {
                                        QuilError::ExecutionUnavailable(
                                            "global venue fee snapshot not available".into(),
                                        )
                                    })?;
                                (
                                    header.frame_number,
                                    header.difficulty as u64,
                                    header.world_state_size,
                                )
                            }
                        };
                        Ok(quil_rpc::node_service::TokenFeeSnapshot {
                            network: fee_policy.network,
                            observed_frame: frame_number,
                            global_execution: true,
                            difficulty,
                            world_state_bytes,
                            fee_multiplier_vote: 1,
                        })
                    };
                if global_venue {
                    // Reward mints execute in the global venue at vote 1 whatever
                    // the QUIL shard's coverage; quote exactly those inputs.
                    return global_snapshot();
                }
                // EVERY priced QUIL operation is charged at the global vote of one,
                // so QUIL is always quoted there — see
                // `every_priced_quil_operation_is_charged_at_the_global_vote`. The
                // relayed ones (transfer, pending, claim, shield, settlement) commit
                // in the global frame, and the frame that merely carries them prices
                // them the same way (`materialize_app_shard_requests`); the QUIL
                // reward mint executes in the global venue and nowhere else
                // (`check_venue`). Quoting QUIL from an app-shard snapshot instead
                // returns that shard's own, much larger fee vote: a node that
                // materializes global frames and one that does not would answer the
                // same question very differently, and after a split a wallet MUST
                // ask an archive, because its own node covers only part of the
                // application.
                if application == quil_execution::domains::QUIL_TOKEN {
                    // A global materializer's own QUIL snapshot is the most precise
                    // form of that price; every other node falls back to the
                    // anchored global header below.
                    if let Some(snapshot) =
                        fee_manager.global_quil_fee_snapshot(fee_frames.materialized())?
                    {
                        return Ok(quil_rpc::node_service::TokenFeeSnapshot {
                            network: fee_policy.network,
                            observed_frame: snapshot.frame_number,
                            global_execution: true,
                            difficulty: snapshot.difficulty,
                            world_state_bytes: snapshot.world_state_bytes,
                            fee_multiplier_vote: 1,
                        });
                    }
                    return global_snapshot();
                }
                let unavailable = || {
                    QuilError::ExecutionUnavailable(
                        "current execution-venue fee snapshot not available".into(),
                    )
                };
                // A node that does not materialize global frames (a regular node)
                // never advances `materialized`; its stored global chain is the
                // reference for "not ahead of this node's view".
                let global_frame = fee_frames.materialized().max(
                    fee_clock
                        .get_latest_global_clock_frame()
                        .ok()
                        .and_then(|frame| frame.header.map(|h| h.frame_number))
                        .unwrap_or(0),
                );
                let active = fee_registry.get_active_provers(&application, global_frame)?;
                // Mirror the router: an uncovered application executes in the
                // global venue only once that rule is active; before it, the
                // application's own shard executes it however few provers it has.
                let globally_routed = global_frame
                    >= quil_execution::token_intrinsic::constants::global_uncovered_shard_tx_frame(
                        network,
                    )
                    && quil_execution::token_intrinsic::constants::shard_is_globally_executed(
                        network,
                        active.len() as u64,
                    );
                // An application without a viable shard committee (including an
                // intrinsic's base domain, where deploys execute) is executed by
                // the global venue: quote its pricing.
                if globally_routed {
                    return global_snapshot();
                }
                let local = fee_local_engines
                    .read()
                    .get(application.as_slice())
                    .cloned()
                    .and_then(|handle| handle.fee_snapshot());
                let snapshot = match local {
                    Some(snapshot) => snapshot,
                    None => {
                        let remote = fee_remote_workers.get().ok_or_else(unavailable)?;
                        // Fee providers run on the RPC's bounded blocking pool. Use
                        // its runtime for the deadline-bounded worker RPC.
                        tokio::runtime::Handle::current()
                            .block_on(remote.app_fee_snapshot(application))?
                    }
                };
                if snapshot.application != application
                    || snapshot.global_frame_number > global_frame
                {
                    return Err(unavailable());
                }
                Ok(quil_rpc::node_service::TokenFeeSnapshot {
                    network: fee_policy.network,
                    observed_frame: snapshot.frame_number,
                    global_execution: false,
                    difficulty: snapshot.difficulty,
                    world_state_bytes: snapshot.world_state_bytes,
                    fee_multiplier_vote: snapshot.fee_multiplier_vote,
                })
            }));
    }

    node_rpc_builder =
        node_rpc_builder.with_shard_info_provider(Arc::new(LocalShardInfoProvider {
            lifecycle: prover_pipeline.lifecycle.clone(),
            allocation_scoring_strategy: if config.engine.reward_strategy == "reward-greedy" {
                "reward-greedy"
            } else {
                "data-greedy"
            },
            sizes: committed_shard_sizes.clone(),
            worker_capacity: worker_capacity.clone(),
            registry: prover_registry.clone() as Arc<dyn quil_types::consensus::ProverRegistry>,
            clock_store: clock_store.clone() as Arc<dyn quil_types::store::ClockStore>,
            crdt: crdt.clone(),
            shards_store: shards_store.clone(),
            self_address: prover_address.to_vec(),
            current_frame: current_frame.clone(),
            key_store: key_store.clone() as Arc<dyn quil_types::store::KeyStore>,
            peer_info_lookup,
            network,
            // Falcon transport identity for the outbound shard-info dial (gated by a
            // transport identity being present, same as the onion dialer / server).
            falcon_signing_key: if mtls_seed.is_some() {
                file_key_manager
                    .get_secret_key_bytes_by_id("q-prover-key")
                    .ok()
            } else {
                None
            },
            ed448_seed: mtls_seed,
            archive_mode,
            archive_pool: archive_pool.clone(),
            size_source: std::sync::atomic::AtomicU8::new(0),
        }));
    // Sample without clients, archive requests or changes to consensus/reward policy.
    let mut cadence_scope = vec![network];
    cadence_scope.extend_from_slice(&prover_address);
    let restored = match super::frame_observations::Observations::load(
        &frame_observations_path,
        &cadence_scope,
        super::frame_observations::unix_seconds(),
    ) {
        Ok(cache) => {
            info!(
                tracked_shards = cache.filters().len(),
                "frame observation cache restored; awaiting fresh samples"
            );
            cache
        }
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                warn!(error = %e, "frame observation cache unavailable; starting fresh");
            }
            Default::default()
        }
    };
    let cadence = Arc::new(std::sync::Mutex::new(restored));
    {
        let state = cadence.clone();
        node_rpc_builder = node_rpc_builder.with_frame_cadence_provider(Arc::new(move |filter| {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            state.track(filter);
            state.snapshot(filter, super::frame_observations::unix_seconds())
        }));
    }
    node_rpc_builder = node_rpc_builder
        .with_certificate_share_provider(Arc::new(super::seat_certificates::snapshot));
    // The node's health conditions, served in its health report: fed by
    // every shard info served (peer-reported and committed heads, provers
    // and forecasts), the frame-observation sampler (committed heads), the
    // worker view, the seat tracker, the master store, this node's view of
    // its reachability and its GLOBAL head, and judged every 15 s by each
    // shard's cadence.
    let health = Arc::new(std::sync::Mutex::new(
        quil_rpc::health_conditions::HealthRegistry::default(),
    ));
    {
        let health = health.clone();
        node_rpc_builder = node_rpc_builder.with_shard_info_observer(Arc::new(
            move |response: &quil_types::proto::node::GetShardInfoResponse,
                  details: &[quil_types::consensus::ShardDetail]| {
                observe_served_shards(
                    &health,
                    response,
                    details,
                    quil_engine::worker_execution::now_ms(),
                );
            },
        ));
    }
    {
        let (health, cadence, view, registry, head, reachability) = (
            health.clone(),
            cadence.clone(),
            workers_view.clone(),
            prover_registry.clone(),
            current_frame.clone(),
            node_reachability.clone(),
        );
        // The expected waits' inputs: the GLOBAL head this node serves and
        // its committed GLOBAL state.
        let global = (last_global_head_frame.clone(), crdt.clone());
        let lifecycle = prover_pipeline.lifecycle.clone();
        let host_workers = HostWorkers::of(&config, archive_mode);
        sup.spawn("health-conditions", move |token| async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! { _ = token.cancelled() => break, _ = interval.tick() => {} }
                let (global, lifecycle) = (global.clone(), lifecycle.clone());
                let (health, cadence, view, registry, head, reachability) = (
                    health.clone(),
                    cadence.clone(),
                    view.clone(),
                    registry.clone(),
                    head.clone(),
                    reachability.clone(),
                );
                tokio::task::spawn_blocking(move || {
                    let now = quil_engine::worker_execution::now_ms();
                    let frame = head.effective();
                    let current = lifecycle.current_shards(registry.as_ref(), frame);
                    let workers =
                        health_workers(&view, registry.as_ref(), &current, &prover_address, frame);
                    let allocations = prover_allocations(registry.as_ref(), &prover_address, frame);
                    let observed = health_global(&global.0, &global.1);
                    let seats = super::seat_certificates::low_episodes()
                        .into_iter()
                        .map(|(filter, low)| quil_rpc::health_conditions::SeatShare { filter, low })
                        .collect();
                    let store_io = quil_forest::store_io::latest().map(|report| report.to_proto());
                    let fsync = super::store_latency::latest_fsync();
                    let host_memory = crate::mem_stats::latest_host_memory();
                    let write_failed =
                        quil_forest::storage_health::store_latched(quil_forest::StoreRole::Master);
                    let damaged =
                        quil_forest::storage_health::store_damaged(quil_forest::StoreRole::Master);
                    let reachability = reachability();
                    let transitions = {
                        let cadence = cadence.lock().unwrap_or_else(|e| e.into_inner());
                        let mut health = health.lock().unwrap_or_else(|e| e.into_inner());
                        health.observe_global(observed, now);
                        health.observe_workers(workers, now);
                        observe_global_progress(&mut health, &head, now);
                        if let Some(allocations) = allocations {
                            let epoch = quil_types::consensus::epoch_for_frame(frame);
                            health.observe_allocations(allocations, epoch, now);
                        }
                        health.observe_seats(seats, now);
                        health.observe_store_io(store_io, now);
                        if let Some(f) = fsync {
                            health.observe_store_fsync(f.fsync_ms, f.bound_ms, f.unix_ms);
                        }
                        health.observe_master_store(write_failed, damaged, now);
                        if let Some(m) = host_memory {
                            let memory = host_memory_health(&m, host_workers);
                            health.observe_host_memory(memory, m.low_ms, m.unix_ms);
                        }
                        health.observe_reachability(&reachability, now);
                        health.evaluate(now, &|filter: &[u8]| cadence.snapshot(filter, now / 1000))
                    };
                    for transition in &transitions {
                        quil_rpc::health_conditions::log_transition(transition);
                    }
                })
                .await?;
            }
            Ok(())
        });
    }
    {
        let state = cadence.clone();
        let registry = prover_registry.clone();
        let wm = worker_manager.clone();
        let committed = crdt.clone();
        let head = current_frame.clone();
        let health = health.clone();
        let lifecycle = prover_pipeline.lifecycle.clone();
        let read_failures = Arc::new(std::sync::Mutex::new(
            super::frame_observations::ReadFailures::default(),
        ));
        sup.spawn("frame-observation-sampler", move |token| async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut ticks = 0;
            loop {
                tokio::select! { _ = token.cancelled() => break, _ = interval.tick() => {} }
                let (state, registry, wm, committed, head, health, read_failures) = (
                    state.clone(),
                    registry.clone(),
                    wm.clone(),
                    committed.clone(),
                    head.clone(),
                    health.clone(),
                    read_failures.clone(),
                );
                let lifecycle = lifecycle.clone();
                let path = frame_observations_path.clone();
                let scope = cadence_scope.clone();
                tokio::task::spawn_blocking(move || {
                    let now = super::frame_observations::unix_seconds();
                    let mut filters = std::collections::BTreeSet::new();
                    // One registry read serves the owned filters and the
                    // seats' first active epochs (`None` when unreadable).
                    let frame = head.effective();
                    let info = quil_types::consensus::ProverRegistry::get_prover_info(
                        registry.as_ref(),
                        &prover_address,
                    );
                    if let Ok(Some(info)) = &info {
                        filters.extend(owned_filters_of(info, frame));
                    }
                    let active_from = info
                        .as_ref()
                        .ok()
                        .map(|info| seat_active_epochs(info.as_ref(), frame));
                    filters.extend(
                        quil_engine::worker::WorkerView::snapshot(wm.as_ref())
                            .all
                            .into_iter()
                            .filter(|w| !w.filter.is_empty())
                            .map(|w| w.filter),
                    );
                    let seats = filters.clone();
                    {
                        let mut cache = state.lock().unwrap_or_else(|e| e.into_inner());
                        cache.expire(now);
                        cache.prioritize(&filters);
                        filters.extend(cache.filters());
                    }
                    let filters: Vec<_> = filters.into_iter().collect();
                    let started = std::time::Instant::now();
                    let read = committed_global_app_heads(&committed, &filters);
                    let read_ms = started.elapsed().as_millis() as u64;
                    let line = {
                        let mut failures = read_failures.lock().unwrap_or_else(|e| e.into_inner());
                        match &read {
                            Ok(_) => failures.succeeded(now),
                            Err(e) => failures.failed(now, &e.to_string(), read_ms),
                        }
                    };
                    if let Some(line) = line {
                        line.emit(filters.len());
                    }
                    let heads = read.ok();
                    if let Some(heads) = heads.as_ref() {
                        // Read before the health lock is taken.
                        let current = lifecycle.current_shards(registry.as_ref(), frame);
                        observe_sampled_heads(
                            &health,
                            &current,
                            &filters,
                            heads,
                            quil_engine::worker_execution::now_ms(),
                        );
                    }
                    let mut cache = state.lock().unwrap_or_else(|e| e.into_inner());
                    cache.observe(&[], Some((head.effective(), 0)), now);
                    if let Some(catch_up) = cache.finished_catch_up(now) {
                        catch_up.emit();
                    }
                    for (i, filter) in filters.iter().enumerate() {
                        let head = heads
                            .as_ref()
                            .and_then(|h| h.get(i))
                            .and_then(|h| h.as_ref())
                            .map(|h| (h.frame, h.generation));
                        cache.observe(filter, head, now);
                    }
                    if ticks % 5 == 0 {
                        match cache.save(&path, &scope) {
                            Ok(()) => {
                                let global = cache.snapshot(&[], now);
                                info!(
                                    tracked_shards = filters.len(),
                                    global_frame = head.effective(),
                                    hour_observed_seconds = global
                                        .as_ref()
                                        .and_then(|c| c.hour.as_ref())
                                        .map_or(0, |w| w.observed_seconds),
                                    day_observed_seconds = global
                                        .as_ref()
                                        .and_then(|c| c.day.as_ref())
                                        .map_or(0, |w| w.observed_seconds),
                                    "frame observation cache saved"
                                );
                            }
                            Err(e) => warn!(error = %e, "frame observation cache save failed"),
                        }
                    }
                    drop(cache);
                    // Each seat's head session, for its certificate share; a
                    // failed read leaves the seats as they were.
                    if let Some(heads) = heads.as_ref() {
                        let seat_heads: Vec<(Vec<u8>, u64)> = filters
                            .iter()
                            .zip(heads)
                            .filter(|(filter, _)| seats.contains(*filter))
                            .filter_map(|(filter, head)| {
                                head.as_ref().map(|head| (filter.clone(), head.generation))
                            })
                            .collect();
                        super::seat_certificates::refresh(
                            &committed,
                            &prover_address,
                            &seat_heads,
                            active_from.as_ref(),
                            now,
                        );
                    }
                })
                .await?;
                ticks += 1;
            }
            let state = state.clone();
            tokio::task::spawn_blocking(move || {
                if let Err(e) = state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .save(&frame_observations_path, &cadence_scope)
                {
                    warn!(error = %e, "frame observation cache shutdown save failed");
                }
            })
            .await?;
            Ok(())
        });
    }
    // Seat concentration of the committees this node sits in, once per
    // session and epoch (seat_concentration.rs).
    let seat_concentrations = Arc::new(parking_lot::RwLock::new(
        super::seat_concentration::SeatConcentrations::default(),
    ));
    {
        let state = seat_concentrations.clone();
        node_rpc_builder = node_rpc_builder
            .with_seat_concentration_provider(Arc::new(move |filter| state.read().report(filter)));
    }
    {
        let state = seat_concentrations;
        let engines = shard_engines.clone();
        let remote = remote_fee_workers.clone();
        let committed = crdt.clone();
        let pic = peer_info_cache.clone();
        let frames = current_frame.clone();
        let own_peer = peer_id.to_bytes();
        let announced = announced_for_seats;
        sup.spawn("seat-concentration", move |token| async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! { _ = token.cancelled() => break, _ = interval.tick() => {} }
                let own_networks = {
                    let addrs = announced.borrow();
                    super::seat_concentration::networks(addrs.pubsub.iter().chain(&addrs.stream))
                };
                let (state, engines, remote, committed, pic, frames, own_peer) = (
                    state.clone(),
                    engines.clone(),
                    remote.clone(),
                    committed.clone(),
                    pic.clone(),
                    frames.clone(),
                    own_peer.clone(),
                );
                tokio::task::spawn_blocking(move || {
                    use quil_execution::global_intrinsic::handoff::{self, CommittedView};
                    let mut served: std::collections::BTreeSet<Vec<u8>> =
                        engines.read().keys().cloned().collect();
                    if let Some(remote) = remote.get() {
                        served.extend(remote.served_filters());
                    }
                    // Unreadable committed state is reported by the committee
                    // peer policy; the next pass retries.
                    let Ok(view) = CommittedView::capture(&committed) else {
                        return;
                    };
                    super::seat_concentration::pass(
                        &state,
                        &served,
                        |filter| handoff::head(&view, filter),
                        quil_types::consensus::epoch_for_frame(frames.effective()),
                        &own_peer,
                        &own_networks,
                        |peer| {
                            pic.read()
                                .get(peer)
                                .map(super::seat_concentration::peer_networks)
                                .unwrap_or_default()
                        },
                    );
                })
                .await?;
            }
            Ok(())
        });
    }
    let node_rpc = node_rpc_builder;

    let scan_pacer = quil_rpc::scan_pacer::ScanPacer::new(
        config.p2p.stream_scan_pacing,
        config.p2p.stream_scan_burst_bytes,
        config.p2p.stream_scan_bytes_per_hour,
    );
    sup.run_until_cancelled("rpc-traffic-log", {
        let scans = scan_pacer.clone();
        |_token| crate::rpc_traffic_log::run(scans)
    });

    let stream_addr = match crate::util::multiaddr::stream_listen_host_port(
        &config.p2p.stream_listen_multiaddr,
    ) {
        Some(addr) => addr,
        None => {
            warn!(
                configured = %config.p2p.stream_listen_multiaddr,
                fallback = "0.0.0.0:8340",
                "p2p.streamListenMultiaddr is not /ip4/HOST/tcp/PORT or /ip6/HOST/tcp/PORT, so \
                 the peer gRPC listener takes the fallback address, on IPv4 only; fix the setting"
            );
            "0.0.0.0:8340".to_string()
        }
    };

    if let Ok(addr) = grpc_addr.parse::<std::net::SocketAddr>() {
        let node_rpc_service = tonic::service::interceptor::InterceptedService::new(
            quil_types::proto::node::node_service_server::NodeServiceServer::new(node_rpc),
            quil_rpc::peer_auth_middleware::peer_auth_interceptor,
        );
        sup.spawn("node-grpc-server", move |node_grpc_token| async move {
            info!(addr = %addr, "starting NodeService gRPC (plaintext, qclient-facing)");
            node_service_server()
                .add_service(node_rpc_service)
                .serve_with_shutdown(addr, async move {
                    node_grpc_token.cancelled().await;
                })
                .await
                .map_err(anyhow::Error::from)
        });
    } else {
        warn!(addr = %grpc_addr, "invalid NodeService listen address, server disabled");
    }

    if let Ok(addr) = stream_addr.parse::<std::net::SocketAddr>() {
        use quil_rpc::request_limits::{Limited, TONIC_DEFAULT};
        use quil_types::proto::global::{
            app_shard_service_server::AppShardServiceServer,
            dispatch_service_server::DispatchServiceServer,
            key_registry_service_server::KeyRegistryServiceServer,
            mixnet_service_server::MixnetServiceServer, onion_service_server::OnionServiceServer,
        };
        use quil_types::proto::node::connectivity_service_server::ConnectivityServiceServer;

        let stream_plan = crate::util::stream_listener::bind_plan(addr, &config.p2p);
        let (main_listen, additional_listens) = config.p2p.listen_multiaddrs();
        let listens: Vec<String> = std::iter::once(main_listen)
            .chain(additional_listens)
            .collect();
        if crate::util::stream_listener::leaves_ipv6_unserved(&listens, stream_plan.0, &config.p2p)
        {
            warn!(
                listen = %listens.join(","),
                stream_listen = %config.p2p.stream_listen_multiaddr,
                "the p2p listener takes IPv6 but the peer gRPC listener IPv4 only, so PeerInfo \
                 carries no IPv6 stream address and peers cannot reach this node's stream port \
                 over IPv6; set p2p.streamListenMultiaddr to /ip6/::/tcp/8340, or \
                 p2p.announceStreamListenMultiaddr"
            );
        }
        // Each service but the diagnostics ones, which set one small limit of
        // their own, takes a request up to its method's limit.
        let own_peer_id = peer_id.to_bytes();
        let global_service = tonic::service::interceptor::InterceptedService::new(
            grpc_server.into_service(),
            quil_rpc::peer_auth_middleware::peer_auth_interceptor,
        );
        let app_shard_service = tonic::service::interceptor::InterceptedService::new(
            Limited::new(
                AppShardServiceServer::new({
                    let store = clock_store.clone() as Arc<dyn quil_types::store::ClockStore>;
                    let server = match app_frame_misses {
                        Some(missing) => {
                            quil_rpc::stub_services::AppShardRpcServer::reporting_missing_frames(
                                store, missing,
                            )
                        }
                        None => quil_rpc::stub_services::AppShardRpcServer::new(store),
                    };
                    // Answer peers asking about applications this node holds, so a
                    // node without coverage can serve its own wallet by asking one
                    // that has it.
                    server
                        .with_coin_scan(
                            coin_provider.clone()
                                as Arc<dyn quil_types::store::CoinWitnessProvider>,
                            application_coverage.clone(),
                        )
                        .with_scan_pacer(scan_pacer)
                        .with_vertex_stores(
                            hg_store.clone() as Arc<dyn quil_types::store::HypergraphStore>,
                            app_hypergraph_stores.clone(),
                        )
                }),
                AppShardServiceServer::max_decoding_message_size,
                Some(&own_peer_id),
                TONIC_DEFAULT,
            ),
            quil_rpc::peer_auth_middleware::peer_auth_interceptor,
        );
        let key_registry_service = tonic::service::interceptor::InterceptedService::new(
            Limited::new(
                KeyRegistryServiceServer::new(quil_rpc::stub_services::KeyRegistryRpcServer::new(
                    prover_registry.clone() as Arc<dyn quil_types::consensus::ProverRegistry>,
                )),
                KeyRegistryServiceServer::max_decoding_message_size,
                Some(&own_peer_id),
                TONIC_DEFAULT,
            ),
            quil_rpc::peer_auth_middleware::peer_auth_interceptor,
        );
        let connectivity_service = tonic::service::interceptor::InterceptedService::new(
            Limited::new(
                ConnectivityServiceServer::new(quil_rpc::stub_services::ConnectivityRpcServer),
                ConnectivityServiceServer::max_decoding_message_size,
                Some(&own_peer_id),
                TONIC_DEFAULT,
            ),
            quil_rpc::peer_auth_middleware::peer_auth_interceptor,
        );

        let inbox_store = Arc::new(quil_store::RocksInboxStore::new(db_arc.inner()));
        // Construct permissive (`responsible_filters = None` => responsible
        // for ALL filters). This keeps external dispatch working while the
        // responsibility guard is PRESENT and ENFORCED-when-set. Archives
        // legitimately store all filters, so they stay `None`.
        //
        // TODO(non-archive coverage): a non-archive node should only accept
        // dispatch puts/gets for the shards it actually covers. Once the
        // lifecycle cleanly exposes its live covered-shard set, call
        // `dispatch.set_responsible_filters(Some(covered_shard_bloom_filters))`
        // (3-byte `get_bloom_filter_indices(addr,256,3)` filters) to enforce
        // it. Archives must remain `None` (store all). Getting this set
        // wrong (empty/stale) would reject-all and break messaging
        // network-wide, so we default permissive rather than Go's reject-all.
        let dispatch_service = tonic::service::interceptor::InterceptedService::new(
            Limited::new(
                DispatchServiceServer::new(quil_rpc::dispatch_service::DispatchRpcServer::new(
                    inbox_store.clone(),
                )),
                DispatchServiceServer::max_decoding_message_size,
                Some(&own_peer_id),
                TONIC_DEFAULT,
            ),
            quil_rpc::peer_auth_middleware::peer_auth_interceptor,
        );

        let mixnet_service = tonic::service::interceptor::InterceptedService::new(
            Limited::new(
                MixnetServiceServer::new(quil_rpc::mixnet_service::MixnetRpcServer::new()),
                MixnetServiceServer::max_decoding_message_size,
                Some(&own_peer_id),
                TONIC_DEFAULT,
            ),
            quil_rpc::peer_auth_middleware::peer_auth_interceptor,
        );

        // Onion routing link-layer transport (OnionService.Connect). Mirrors Go
        // `RegisterOnionServiceServer(server, e.onionService)`: a peer that
        // advertises the routing capability can open a bidi cell stream through
        // us. Routing eligibility = peer is in the PeerInfo cache AND advertises
        // `PROTOCOL_ROUTING`; the lookup returns its stream multiaddrs (as Go's
        // `validatePeer` + `ConnectToPeer` do). The circuit crypto is the PQ
        // sntrup761 KEM + AES-GCM stack in `quil_p2p::onion`.
        let onion_peer_lookup = onion_peer_lookup(peer_info_cache.clone());
        // With the node's ed448 seed the transport gains an OUTBOUND dialer
        // (`ensure_connected` opens pqnoise client streams to peers), so this node
        // can proactively build circuits and forward to hops that haven't dialed
        // it. Without a seed it's server-only (relays/replies for inbound diallers).
        // Onion dialer identity = the Falcon network key (present iff this node
        // has a transport identity, gated by mtls_seed presence as before).
        let onion_dialer_falcon: Option<Vec<u8>> = if mtls_seed.is_some() {
            file_key_manager
                .get_secret_key_bytes_by_id("q-prover-key")
                .ok()
        } else {
            None
        };
        let onion_transport = onion_link(
            &config.p2p,
            peer_id.to_bytes(),
            onion_peer_lookup.clone(),
            onion_dialer_falcon.clone(),
        );

        // Activate the unified onion node: install the CREATE/forward/EXTEND/
        // backward dispatcher on the transport, keyed by this node's sntrup761
        // `q-onion-key` secret so it can decapsulate CREATE cells. This turns the
        // node into a live PQ onion relay (and exit) for peers that build circuits
        // through it. `OnionNode` shares the transport's inner state, so the
        // dispatcher and the served `OnionService` operate on the same streams.
        // The node handle is intentionally not retained: the dispatcher closure it
        // installs owns its own relay/originator Arcs, so relaying continues for
        // the transport's lifetime; a handle is only needed once this node also
        // *originates* circuits (no such driver yet).
        // On by default; `p2p.disableOnionRouting: true` turns the relay off (the
        // transport is still served, but no dispatcher runs and the routing
        // capability is not advertised, so no circuits traverse this node).
        if config.p2p.disable_onion_routing {
            info!("onion routing disabled by config (p2p.disableOnionRouting)");
        } else {
            match file_key_manager.get_secret_key_bytes_by_id("q-onion-key") {
                Ok(onion_secret) => {
                    let onion_dyn: Arc<dyn quil_p2p::onion::Transport> =
                        Arc::new(onion_transport.clone());
                    // DEFENSE: next-hop / endpoint validator — a peer is a valid
                    // onion hop only if it's in the PeerInfo cache AND advertises
                    // PROTOCOL_ROUTING. Circuits therefore stay inside the network;
                    // an open-web address is never a hop. (Self-connection is
                    // rejected separately by OnionNode + the transport.)
                    let onion_peer_validator = onion_peer_validator(peer_info_cache.clone());
                    // Exit consumer: when a circuit terminates here, proxy its
                    // payload to another peer's gRPC and relay the response back.
                    // AUTHORIZATION allow-list — only these methods may be reached
                    // through the tunnel (anonymous circuit traffic must not be able
                    // to hit consensus submits, self-gated, or streaming RPCs). The
                    // target peer still applies its own per-caller auth to this
                    // exit's authenticated pqnoise identity. Needs the ed448 seed to
                    // dial; without it we fall back to log-and-drop.
                    let (exit_handler, exit_proxy): (quil_p2p::onion::OnData, _) =
                        match onion_dialer_falcon.clone() {
                            Some(seed) => {
                                let proxy =
                                    onion_exit(&config.p2p, seed, onion_peer_lookup.clone());
                                (proxy.clone().into_on_data(), Some(proxy))
                            }
                            None => {
                                let h: quil_p2p::onion::OnData =
                                    Arc::new(|_up_peer: &[u8], circ_id, payload: Vec<u8>| {
                                        debug!(
                                            circ_id,
                                            bytes = payload.len(),
                                            "onion exit: no dialer seed; dropping"
                                        );
                                    });
                                (h, None)
                            }
                        };
                    let onion_node = quil_p2p::onion::node::OnionNode::new(
                        onion_dyn,
                        peer_id.to_bytes(),
                        Some(onion_secret),
                        Some(onion_peer_validator),
                        Some(exit_handler),
                        None,
                    );
                    // Give the exit proxy a reply handle (self-sufficient: it holds
                    // the relay + transport Arcs, so the node itself may be dropped).
                    if let Some(proxy) = exit_proxy {
                        proxy.set_reply_handle(onion_node.reply_handle());
                    }
                    let _ = onion_node;
                    info!("onion routing active: node is a live PQ onion relay + RPC-proxy exit");
                }
                Err(e) => {
                    warn!(error = %e, "q-onion-key unavailable; onion relay dispatcher disabled (transport still served)");
                }
            }
        }

        let onion_service = tonic::service::interceptor::InterceptedService::new(
            Limited::new(
                OnionServiceServer::new(onion_transport),
                OnionServiceServer::max_decoding_message_size,
                Some(&own_peer_id),
                TONIC_DEFAULT,
            ),
            quil_rpc::peer_auth_middleware::peer_auth_interceptor,
        );

        let pubsub_proxy_service = if config.engine.enable_master_proxy {
            let p2p_for_proxy = p2p_handle.clone();
            let peer_id_bytes: Vec<u8> = p2p_for_proxy.peer_id.to_bytes();
            let p2p_publish = p2p_for_proxy.clone();
            let p2p_sub = p2p_for_proxy.clone();
            let p2p_unsub = p2p_for_proxy.clone();
            let p2p_count = p2p_for_proxy.clone();
            let p2p_get_score = p2p_for_proxy.clone();
            let p2p_set_score = p2p_for_proxy.clone();
            let p2p_add_score = p2p_for_proxy.clone();
            let p2p_reconnect = p2p_for_proxy.clone();
            let p2p_bootstrap = p2p_for_proxy.clone();
            let p2p_discover = p2p_for_proxy.clone();
            let p2p_is_connected = p2p_for_proxy.clone();
            let sp_pub = spawner.clone();
            let sp_sub = spawner.clone();
            let sp_unsub = spawner.clone();
            let sp_set = spawner.clone();
            let sp_add = spawner.clone();
            let shim = quil_rpc::pubsub_proxy::P2pHandleShim {
                peer_id_bytes,
                publish: Arc::new(move |bitmask, data| {
                    let h = p2p_publish.clone();
                    sp_pub.detach("pubsub-proxy-publish", async move {
                        if let Err(e) = h.publish(bitmask, data).await {
                            warn!(error = %e, "pubsub-proxy publish failed");
                        }
                        Ok(())
                    });
                }),
                subscribe: Arc::new(move |bitmask| {
                    let h = p2p_sub.clone();
                    sp_sub.detach("pubsub-proxy-subscribe", async move {
                        h.subscribe(bitmask).await;
                        Ok(())
                    });
                }),
                unsubscribe: Arc::new(move |bitmask| {
                    let h = p2p_unsub.clone();
                    sp_unsub.detach("pubsub-proxy-unsubscribe", async move {
                        h.unsubscribe(bitmask).await;
                        Ok(())
                    });
                }),
                peer_count: Arc::new(move || p2p_count.peer_count()),
                get_peer_score: Arc::new(move |pid_bytes| {
                    let h = p2p_get_score.clone();
                    Box::pin(async move {
                        let peer = quil_p2p::PeerId::from_bytes(&pid_bytes)
                            .map_err(|e| format!("invalid peer id: {}", e))?;
                        Ok(h.get_peer_score(peer).await)
                    })
                }),
                set_peer_score: Arc::new(move |pid_bytes, score| {
                    let h = p2p_set_score.clone();
                    if let Ok(peer) = quil_p2p::PeerId::from_bytes(&pid_bytes) {
                        sp_set.detach("pubsub-proxy-set-score", async move {
                            h.set_peer_score(peer, score).await;
                            Ok(())
                        });
                    }
                }),
                add_peer_score: Arc::new(move |pid_bytes, delta| {
                    let h = p2p_add_score.clone();
                    if let Ok(peer) = quil_p2p::PeerId::from_bytes(&pid_bytes) {
                        sp_add.detach("pubsub-proxy-add-score", async move {
                            h.add_peer_score(peer, delta).await;
                            Ok(())
                        });
                    }
                }),
                reconnect: Arc::new(move |pid_bytes| {
                    let h = p2p_reconnect.clone();
                    Box::pin(async move {
                        let peer = quil_p2p::PeerId::from_bytes(&pid_bytes)
                            .map_err(|e| format!("invalid peer id: {}", e))?;
                        h.reconnect_peer(peer).await.map_err(|e| e.to_string())
                    })
                }),
                bootstrap: Arc::new(move || {
                    let h = p2p_bootstrap.clone();
                    Box::pin(async move { h.bootstrap().await.map_err(|e| e.to_string()) })
                }),
                discover_peers: Arc::new(move || {
                    let h = p2p_discover.clone();
                    Box::pin(async move { h.discover_peers().await.map_err(|e| e.to_string()) })
                }),
                is_peer_connected: Arc::new(move |_pid| p2p_is_connected.peer_count() > 0),
            };
            let ma_getter_handle = p2p_handle.clone();
            let own_multiaddrs: quil_rpc::pubsub_proxy::OwnMultiaddrsGetter =
                Arc::new(move || ma_getter_handle.observed_addresses());
            let peers_getter: quil_rpc::pubsub_proxy::PeerListGetter = Arc::new(|| Vec::new());
            let network = network as u32;
            let mut proxy_srv = quil_rpc::pubsub_proxy::PubSubProxyServer::new(
                shim,
                global_msg_tx.clone(),
                own_multiaddrs,
                peers_getter,
                network,
            );
            if let Some(seed) = mtls_seed {
                let pubkey = quil_p2p::ed448_identity::derive_public_key(&seed);
                let seed_for_sign = seed;
                let signer: quil_rpc::pubsub_proxy::Ed448Signer =
                    Arc::new(move |msg: &[u8]| -> Result<Vec<u8>, String> {
                        let priv_key = ed448_rust::PrivateKey::from(seed_for_sign);
                        priv_key
                            .sign(msg, None)
                            .map(|sig| sig.to_vec())
                            .map_err(|e| format!("{:?}", e))
                    });
                let pubkey_for_get = pubkey.clone();
                let pubkey_getter: quil_rpc::pubsub_proxy::Ed448PubkeyGetter =
                    Arc::new(move || pubkey_for_get.clone());
                proxy_srv = proxy_srv.with_signer(signer).with_pubkey(pubkey_getter);
            }
            Some(tonic::service::interceptor::InterceptedService::new(
                proxy_srv.into_service(),
                quil_rpc::peer_auth_middleware::peer_auth_interceptor,
            ))
        } else {
            None
        };

        // The opt-in health report, on this authenticated listener only and
        // never on the plaintext NodeService: its handler admits a caller by
        // the peer ID the PQNoise handshake proved.
        let diagnostics_service = {
            let admission = Arc::new(quil_rpc::diagnostics_service::Admission::new(
                &config.diagnostics.health_report,
                peer_id,
            ));
            let (view, head, crdt) = (
                workers_view.clone(),
                last_global_head_frame.clone(),
                crdt.clone(),
            );
            let registry =
                prover_registry.clone() as Arc<dyn quil_types::consensus::ProverRegistry>;
            let capacity = worker_capacity.clone();
            let health = health.clone();
            let executor = global_executor.clone();
            let source: quil_rpc::diagnostics_service::HealthSource = Arc::new(move || {
                let mut inputs =
                    health_inputs(&view, &head, &crdt, registry.as_ref(), &prover_address);
                inputs.worker_capacity = capacity.load(std::sync::atomic::Ordering::Relaxed);
                inputs.last_executed_global_frame = executed_global_frame(executor.as_deref());
                // The expected waits are judged on the head served now: a
                // client deciding when to sign reads them.
                let observed = health_global(&head, &crdt);
                let now = quil_engine::worker_execution::now_ms();
                let (snapshot, transitions) = {
                    let mut health = health.lock().unwrap_or_else(|e| e.into_inner());
                    let transitions = health.refresh_waits(observed, now);
                    (health.snapshot(), transitions)
                };
                for transition in &transitions {
                    quil_rpc::health_conditions::log_transition(transition);
                }
                inputs.health = Some(snapshot);
                inputs
            });
            let fingerprint = hex::decode(env!("QUIL_BUILD_FINGERPRINT"))
                .expect("build script emits a SHA-256 fingerprint");
            tonic::service::interceptor::InterceptedService::new(
                quil_rpc::diagnostics_service::DiagnosticsServer::new(
                    admission,
                    source,
                    fingerprint,
                )
                .into_service(),
                quil_rpc::peer_auth_middleware::peer_auth_interceptor,
            )
        };

        // Peers' requests for this node's redacted logs, on the same
        // listener: the requester service for allowlisted peers, the
        // operator service for this node's own identity only. Listing a
        // peer consents to sending it these logs, so the node approves its
        // requests itself, one export at a time off the async runtime.
        let (log_request_service, log_operator_service) = {
            // Standalone workers write their logs on their own hosts: the
            // node collects their lines over the worker channels (mTLS
            // only) into the bundles it approves.
            let standalone_workers = remote_fee_workers.clone();
            let worker_logs = quil_rpc::diagnostics_logs::workers::DataIpcWorkers::new(move || {
                standalone_workers
                    .get()
                    .map(|manager| manager.log_export_channels())
                    .unwrap_or_default()
            });
            let requests = Arc::new(
                quil_rpc::diagnostics_logs::LogRequests::with_approval(
                    &config.diagnostics.log_requests,
                    peer_id,
                    diagnostics_spool,
                    diagnostics_auto,
                )
                .with_worker_logs(Arc::new(worker_logs)),
            );
            if requests.automatic() {
                let requests = requests.clone();
                sup.spawn("diagnostics-log-approval", move |token| async move {
                    tokio::select! {
                        _ = token.cancelled() => {}
                        _ = requests.run_automatic_approval() => {}
                    }
                    Ok(())
                });
            }
            if requests.enabled() {
                let requests = requests.clone();
                sup.spawn("diagnostics-log-requests", move |token| async move {
                    loop {
                        tokio::select! {
                            _ = token.cancelled() => return Ok(()),
                            _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                        }
                        requests.tick(quil_engine::worker_execution::now_ms());
                    }
                });
            }
            let server = quil_rpc::diagnostics_logs::LogRequestServer::new(requests);
            (
                tonic::service::interceptor::InterceptedService::new(
                    server.peer_service(),
                    quil_rpc::peer_auth_middleware::peer_auth_interceptor,
                ),
                tonic::service::interceptor::InterceptedService::new(
                    server.operator_service(),
                    quil_rpc::peer_auth_middleware::peer_auth_interceptor,
                ),
            )
        };

        let seed = mtls_seed.ok_or_else(|| anyhow::anyhow!(
            "peer gRPC requires an Ed448 identity — set `p2p.peerPrivKey` to a 57-byte hex seed (or 114-byte seed+pubkey). Without it no peer can authenticate against this node.",
        ))?;
        // Connection caps: per public source address and in all, with a
        // reserve for privileged peers; the total from what the open file
        // limit leaves after an archive's table budget unless configured.
        let PeerListenerCaps {
            limiter,
            fd_limit,
            archive_table_files,
        } = peer_listener_caps(&config.p2p, &quil_store::open_files::ProcessLimit);
        info!(
            max_connections = limiter.total(),
            max_per_source = limiter.per_source(),
            open_file_limit = fd_limit,
            archive_table_files,
            "peer gRPC listener connection caps"
        );
        // This node's identity, the configured GLOBAL committee (the
        // archives) and active provers.
        let privileged_peer: Arc<dyn Fn(&[u8]) -> bool + Send + Sync> = {
            let self_peer = peer_id.to_bytes();
            let committee = super::consensus_intake::committee_members(
                &config.engine.consensus_committee_peer_ids,
                Default::default(),
            );
            let (sr, pr) = (signer_registry.clone(), prover_registry.clone());
            Arc::new(move |peer: &[u8]| {
                peer == self_peer.as_slice()
                    || committee(peer)
                    || peer_is_active_prover(&sr, pr.as_ref(), peer)
            })
        };
        // What callers' unfinished requests and unread answers hold on the
        // listener, by class (quil_rpc::request_budget, answer_budget).
        let committee_size = config.engine.consensus_committee_peer_ids.len();
        let peer_budget = {
            let committee = super::consensus_intake::committee_members(
                &config.engine.consensus_committee_peer_ids,
                Default::default(),
            );
            let intake = consensus_intake.clone();
            let (sr, pr) = (signer_registry.clone(), prover_registry.clone());
            let classify: quil_rpc::request_budget::Classifier =
                Arc::new(move |peer: &[u8]| quil_rpc::request_budget::Standing {
                    member: committee(peer) || intake.is_member(peer),
                    prover: peer_is_active_prover(&sr, pr.as_ref(), peer),
                });
            let budget = quil_rpc::request_budget::PeerBudget::new(
                quil_rpc::request_budget::BudgetConfig {
                    enforce_committee: config.p2p.stream_enforce_committee_budget,
                    enforce_prover: config.p2p.stream_enforce_prover_budget,
                },
                classify,
            );
            Arc::new(budget.with_answers_enforced(config.p2p.stream_enforce_answer_budget))
        };
        let stream_configured = config.p2p.stream_listen_multiaddr.clone();
        sup.spawn("peer-grpc-server", move |peer_grpc_token| async move {
            // The peer-facing gRPC server (:8340) runs on its OWN dedicated
            // multi-threaded runtime. The main runtime carries consensus,
            // commit (which holds the CRDT write lock across KZG+I/O),
            // materialization and frame production — bursts of that heavy,
            // .await-free work saturate every main-runtime worker and starve
            // this network-facing path: field captures showed get_global_frame
            // (a single frame read) AND even the Ed448 TLS handshake timing
            // out at 10-15s while the node was busy, which blocked prover
            // submission and archive↔archive sync network-wide. Isolating the
            // accept loop / handshakes / RPC handlers onto separate worker
            // threads keeps :8340 responsive regardless of main-runtime load.
            //
            // Driven via spawn_blocking so (a) we don't pin a main-runtime
            // async worker for the server's whole lifetime and (b) dropping
            // the dedicated runtime happens in a blocking context (dropping a
            // runtime inside an async context panics).
            let serve = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                // 8 threads (was 4): this runtime drives the TLS accept loop,
                // Ed448 handshakes, and latency-critical archive↔archive
                // consensus delivery. Heavy hypersync `perform_sync` producers
                // are spawned onto their OWN dedicated runtime (see
                // `hypersync_rt` above), so a flood of sync streams can't
                // occupy these workers and stall the accept/consensus path —
                // that starvation was timing out consensus dials network-wide.
                // The extra headroom keeps the accept loop draining even while
                // this runtime still streams sync RESPONSES (light channel
                // piping; the heavy work happens on the sync runtime).
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(8)
                    .thread_name("peer-grpc")
                    .enable_all()
                    .build()
                    .map_err(anyhow::Error::from)?;
                let res = rt.block_on(async move {
            info!(addr = %addr, "starting peer gRPC (mTLS) on dedicated runtime");
            crate::runtime_heartbeat::watch("peer-grpc");
            let listener = crate::util::stream_listener::bind_served(
                stream_plan,
                &stream_configured,
                &stream_served,
            )
            .await
            .map_err(|e| anyhow::anyhow!("binding the peer gRPC listener on {addr} failed: {e}"))?;
            let bound = listener.local_addr().map_err(anyhow::Error::from)?;
            info!(
                addr = %bound,
                both_families = crate::util::stream_listener::takes_both_families(bound),
                "peer gRPC listener bound"
            );
            peer_budget.log_start(committee_size);
            let budget_summary = peer_budget.clone();
            tokio::spawn(async move {
                let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
                every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    every.tick().await;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |since| since.as_secs());
                    budget_summary.tick(now);
                }
            });
            // Post-quantum :8340 transport: each connection runs a sntrup761
            // PQNoise handshake (replacing Ed448-mTLS) that authenticates the
            // peer's identity by its signature over the channel-binding hash.
            // The server identity is the FALCON network key (`q-prover-key`) —
            // the migrated transport decodes a Falcon signing key on BOTH ends;
            // handing it the legacy Ed448 seed makes the server's own keypair
            // setup fail and it drops the connection (client sees EOF). Fall
            // back to the Ed448 seed only if the Falcon key is unavailable.
            let pq_seed: Vec<u8> = file_key_manager
                .get_secret_key_bytes_by_id("q-prover-key")
                .unwrap_or_else(|_| seed.to_vec());
            // TLS handshakes run in per-connection tasks with a deadline,
            // never inline in the accept loop — one peer stalling
            // mid-handshake must not block new accepts, and a handshake
            // that never completes must not hold its fd forever.
            //
            // The archive RPC connection limit is intentionally UNBOUNDED:
            // neither the accept backlog nor the concurrent-handshake count
            // is capped, so a legitimate connection (a peer hypersync, an
            // archive↔archive consensus dial) is never dropped because a
            // count was hit. Protection against a connect / TLS-handshake
            // flood is instead time- and fd-bounded: each handshake has a
            // 10 s deadline (half-open sockets self-clean), `raise_fd_limit`
            // lifts RLIMIT_NOFILE, and the h2/tcp keepalives below reap dead
            // peers so fds don't leak. The previous count-based semaphore was
            // belt-and-suspenders once permits were released the instant the
            // crypto finished (no permit is ever held across the enqueue, so
            // the old starvation cascade can't recur regardless).
            let (conn_tx, mut conn_rx) = tokio::sync::mpsc::unbounded_channel::<
                quil_rpc::pqnoise_channel::PqServerStream,
            >();
            let accept_token = peer_grpc_token.clone();
            tokio::spawn(async move {
                loop {
                    let (tcp, source) = tokio::select! {
                        r = listener.accept() => match r {
                            Ok(v) => v,
                            Err(e) => {
                                // EMFILE lands here — sleep so fd
                                // exhaustion doesn't become a hot loop.
                                warn!(error = %e, "peer gRPC accept failed");
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                                continue;
                            }
                        },
                        _ = accept_token.cancelled() => return,
                    };
                    // Refused before any handshake work; the dropped socket
                    // closes the connection.
                    let slot = match limiter.try_acquire(source.ip()) {
                        Ok(slot) => slot,
                        Err(_) => {
                            if let Some(report) = limiter.report_due(std::time::Instant::now()) {
                                log_connection_refusals(&limiter, &report);
                            }
                            continue;
                        }
                    };
                    let tx = conn_tx.clone();
                    let pq_seed = pq_seed.clone();
                    let (limiter, privileged_peer) = (limiter.clone(), privileged_peer.clone());
                    let budget = peer_budget.clone();
                    crate::rpc_metrics::inc_connection_accepted();
                    // Handshake runs on the dedicated tls-handshake runtime
                    // (see `tls_handshake_rt`), NOT on the peer-gRPC workers —
                    // Ed448 handshake crypto from a connect storm must never
                    // compete with consensus vote/proposal delivery. The
                    // socket's readiness events still flow through the
                    // peer-gRPC runtime's IO driver (where it was accepted);
                    // only the task execution moves.
                    tls_handshake_rt.spawn(async move {
                        let pq = match tokio::time::timeout(
                            PQ_HANDSHAKE_DEADLINE,
                            quil_rpc::pqnoise_channel::pq_server_handshake(tcp, &pq_seed),
                        )
                        .await
                        {
                            Ok(Ok(pq)) => {
                                crate::rpc_metrics::inc_tls_handshake("ok");
                                pq
                            }
                            Ok(Err(e)) => {
                                crate::rpc_metrics::inc_tls_handshake("failed");
                                debug!(error = %e, "PQNoise handshake failed");
                                return;
                            }
                            Err(_) => {
                                crate::rpc_metrics::inc_tls_handshake("timeout");
                                debug!("PQNoise handshake timed out");
                                note_handshake_timeout();
                                return;
                            }
                        };
                        // A connection in the reserve is kept only for a
                        // privileged peer.
                        let peer = pq.peer_id().to_bytes();
                        if slot.in_reserve() && !privileged_peer(peer.as_slice()) {
                            slot.refuse();
                            if let Some(report) = limiter.report_due(std::time::Instant::now()) {
                                log_connection_refusals(&limiter, &report);
                            }
                            return;
                        }
                        let pq = pq.with_slot(slot).with_budget(budget);
                        // Hand off to tonic. The backlog is unbounded, so this
                        // never blocks and never sheds a completed handshake;
                        // `send` only errors if the receiver (tonic serve loop)
                        // is gone, i.e. the listener is shutting down.
                        if let Err(e) = tx.send(pq) {
                            debug!(error = %e, "peer gRPC accept receiver closed — dropping connection (shutdown)");
                        }
                    });
                }
            });
            let incoming = async_stream::stream! {
                while let Some(tls) = conn_rx.recv().await {
                    yield Ok::<_, std::io::Error>(tls);
                }
            };
            let mut builder = quil_rpc::pqnoise_channel::peer_server()
                // h2 PING-based reaping of dead peers. This server faces
                // the whole network; without keepalive every peer that
                // disappears without FIN (crash, NAT timeout) leaks one
                // fd permanently — the node eventually dies of EMFILE
                // regardless of how high the ulimit is.
                .http2_keepalive_interval(Some(std::time::Duration::from_secs(20)))
                .http2_keepalive_timeout(Some(std::time::Duration::from_secs(10)))
                // Bound what one connection and one request may hold.
                .max_concurrent_streams(PEER_MAX_STREAMS_PER_CONNECTION)
                .timeout(PEER_REQUEST_TIMEOUT)
                // Count every inbound RPC and its bytes by method; no
                // request buffering.
                .layer(crate::rpc_metrics::RpcMetricsLayer::peer_listener())
                .add_service(global_service)
                .add_service(app_shard_service)
                .add_service(key_registry_service)
                .add_service(connectivity_service)
                .add_service(dispatch_service)
                .add_service(mixnet_service)
                .add_service(onion_service)
                .add_service(diagnostics_service)
                .add_service(log_request_service)
                .add_service(log_operator_service);
            if let Some(pp) = pubsub_proxy_service {
                info!("registering PubSubProxy on peer gRPC listener");
                builder = builder.add_service(pp);
            }
            builder
                .serve_with_incoming_shutdown(incoming, async move { peer_grpc_token.cancelled().await; })
                .await
                .map_err(anyhow::Error::from)
                });
                // `rt` is dropped here, inside the blocking thread — legal
                // (dropping a runtime in an async context would panic).
                res
            })
            .await;
            match serve {
                Ok(r) => r,
                Err(join_err) => Err(anyhow::anyhow!(
                    "peer-grpc dedicated runtime thread panicked: {join_err}"
                )),
            }
        });
    } else {
        warn!(addr = %stream_addr, "invalid peer gRPC listen address, server disabled");
    }

    Ok(())
}

/// The NodeService listener's server, which counts the calls it serves.
fn node_service_server() -> tonic::transport::Server<
    tower::layer::util::Stack<crate::rpc_metrics::RpcMetricsLayer, tower::layer::util::Identity>,
> {
    tonic::transport::Server::builder()
        // h2 PING-based reaping of dead clients. Without it a peer that
        // vanishes without FIN holds its fd forever and the fd count grows
        // monotonically.
        .http2_keepalive_interval(Some(std::time::Duration::from_secs(20)))
        .http2_keepalive_timeout(Some(std::time::Duration::from_secs(10)))
        .tcp_keepalive(Some(std::time::Duration::from_secs(60)))
        .layer(crate::rpc_metrics::RpcMetricsLayer::node_service())
}

/// The stream addresses of a peer onion circuits may traverse: one whose
/// PeerInfo is in `peers` and advertises
/// [`PROTOCOL_ROUTING`](quil_rpc::onion_service::PROTOCOL_ROUTING). `None`
/// for any other peer.
fn onion_peer_lookup(
    peers: super::peer_info_file::PeerInfoCache,
) -> quil_rpc::onion_service::PeerRoutingLookup {
    Arc::new(move |peer_id: &[u8]| {
        let map = peers.read();
        let info = map.get(peer_id)?;
        let has_routing = info
            .capabilities
            .iter()
            .any(|c| c.protocol_identifier == quil_rpc::onion_service::PROTOCOL_ROUTING);
        if !has_routing {
            return None;
        }
        Some(
            info.reachability
                .first()
                .map(|r| r.stream_multiaddrs.clone())
                .unwrap_or_default(),
        )
    })
}

/// Whether a circuit may extend to a peer: only one [`onion_peer_lookup`]
/// knows, so circuits stay inside the network.
fn onion_peer_validator(
    peers: super::peer_info_file::PeerInfoCache,
) -> quil_p2p::onion::PeerValidator {
    let lookup = onion_peer_lookup(peers);
    Arc::new(move |peer_id: &[u8]| lookup(peer_id).is_some())
}

/// This node's onion link transport, dialing peers only with `dialer`. On
/// mainnet a link is dialed only at a peer's public address: its PeerInfo
/// names the address, so a loopback or private one would point this node
/// at services on its own host or network.
fn onion_link(
    p2p: &quil_config::P2PConfig,
    self_peer_id: Vec<u8>,
    lookup: quil_rpc::onion_service::PeerRoutingLookup,
    dialer: Option<Vec<u8>>,
) -> quil_rpc::onion_service::OnionTransport {
    match dialer {
        Some(key) => {
            quil_rpc::onion_service::OnionTransport::new_with_dialer(self_peer_id, lookup, key)
        }
        None => quil_rpc::onion_service::OnionTransport::new(self_peer_id, lookup),
    }
    .with_private_addresses(p2p.onion_dials_private_addresses())
}

/// This node's onion exit, dialing with `key` the [`ONION_EXIT_METHODS`]
/// of a peer at its public address only on mainnet, as [`onion_link`].
fn onion_exit(
    p2p: &quil_config::P2PConfig,
    key: Vec<u8>,
    lookup: quil_rpc::onion_service::PeerRoutingLookup,
) -> Arc<quil_rpc::onion_exit::OnionExitProxy> {
    quil_rpc::onion_exit::OnionExitProxy::with_private_addresses(
        key,
        lookup,
        ONION_EXIT_METHODS.iter().map(|s| s.to_string()).collect(),
        p2p.onion_dials_private_addresses(),
    )
}

/// The only methods anonymous onion circuits reach through this node's exit.
/// The exit dials with this node's identity, which other operators may
/// allowlist for diagnostics, so the diagnostics service is never one.
pub(crate) const ONION_EXIT_METHODS: [&str; 4] = [
    "/quilibrium.node.global.pb.DispatchService/PutInboxMessage",
    "/quilibrium.node.global.pb.DispatchService/GetInboxMessages",
    "/quilibrium.node.global.pb.GlobalService/GetGlobalFrame",
    "/quilibrium.node.global.pb.GlobalService/GetAppShards",
];

/// The worker view: each worker with its engine's execution report, and a
/// worker whose own store refuses writes as blocked by it. Only this view
/// shows the store: the lifecycle's renewal reads the engine's own report.
fn worker_entries(wm: &dyn quil_engine::worker::WorkerManager) -> Vec<quil_rpc::WorkerEntry> {
    let execution = wm.worker_execution();
    let draining = wm.draining_workers();
    quil_engine::worker::WorkerView::snapshot(wm)
        .all
        .into_iter()
        .map(|w| quil_rpc::WorkerEntry {
            execution: quil_engine::worker_execution::with_restart_readiness(
                &w.filter,
                quil_engine::worker_execution::with_store_state(
                    w.core_id,
                    quil_engine::worker_execution::with_renewal_state(
                        &w.filter,
                        execution
                            .iter()
                            .find(|(id, filter, _)| *id == w.core_id && *filter == w.filter)
                            .map(|(_, _, s)| s.clone()),
                    ),
                ),
            ),
            core_id: w.core_id,
            filter: w.filter.clone(),
            available_storage: w.available_storage,
            total_storage: w.total_storage,
            manually_managed: w.manually_managed,
            allocated: !w.filter.is_empty(),
            draining: draining.contains(&w.core_id),
        })
        .collect()
}

/// The last GLOBAL frame `executor` executed, as its durable cursor says;
/// `None` without one (a regular node) or before its first.
fn executed_global_frame(
    executor: Option<&quil_engine::frame_materializer::FrameMaterializer>,
) -> Option<u64> {
    executor
        .map(|executor| executor.last_materialized_frame())
        .filter(|frame| *frame > 0)
}

/// What a health report reads: the worker view, the GLOBAL head, the
/// committed session head of each allocated worker's shard and what this
/// prover's joining allocations wait for in the prover registry.
fn health_inputs(
    view: &std::sync::RwLock<Vec<quil_rpc::WorkerEntry>>,
    head: &std::sync::atomic::AtomicU64,
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    registry: &dyn quil_types::consensus::ProverRegistry,
    prover_address: &[u8],
) -> quil_rpc::diagnostics_service::HealthInputs {
    let workers = view
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let filters: Vec<Vec<u8>> = workers
        .iter()
        .filter(|w| !w.filter.is_empty())
        .map(|w| w.filter.clone())
        .collect();
    let committee_heads = match committed_global_app_heads(crdt, &filters) {
        Ok(heads) => filters
            .into_iter()
            .zip(heads)
            .filter_map(|(filter, head)| Some((filter, head?)))
            .collect(),
        Err(error) => {
            debug!(%error, "health report without committee heads: committed GLOBAL state unavailable");
            Default::default()
        }
    };
    let global_head_frame = head.load(std::sync::atomic::Ordering::Relaxed);
    let join_waits = match registry.get_prover_info(prover_address) {
        Ok(Some(prover)) if global_head_frame > 0 => prover
            .allocations
            .iter()
            .filter_map(|a| {
                Some((
                    a.confirmation_filter.clone(),
                    a.join_wait(global_head_frame)?,
                ))
            })
            .collect(),
        Ok(_) => Default::default(),
        Err(error) => {
            debug!(%error, "health report without join waits: prover registry unavailable");
            Default::default()
        }
    };
    let master_store_write_failed =
        quil_forest::storage_health::store_latched(quil_forest::StoreRole::Master);
    quil_rpc::diagnostics_service::HealthInputs {
        workers,
        committee_heads,
        global_head_frame,
        // The GLOBAL executor's; the source sets it.
        last_executed_global_frame: None,
        join_waits,
        master_store_write_failed,
        // The configured count is the worker manager's; the source sets it.
        worker_capacity: 0,
        store_io: quil_forest::store_io::latest().map(|report| report.to_proto()),
        // The node's registry; the source sets it.
        health: None,
        store_space: quil_rpc::diagnostics_service::store_space(
            quil_forest::storage_health::store_path(quil_forest::StoreRole::Master)
                .and_then(|path| quil_forest::storage_health::fs_usage(&path)),
            quil_forest::storage_health::stores_file_bytes(),
            quil_engine::storage_labels::installed().map(|labels| labels.space()),
        ),
        machine: Some(quil_rpc::machine::current()),
    }
}

/// The workers a low-memory condition judges this node's memory by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostWorkers {
    /// Run in this process: how many, and the count it computed at start.
    /// An archive runs none and computes none.
    Here { count: u32, computed: Option<u32> },
    /// A cluster master's, in processes of their own: some may run on this
    /// host, and this process's memory leaves them out.
    Elsewhere,
}

impl HostWorkers {
    fn of(config: &quil_config::Config, archive: bool) -> Self {
        if !config.engine.data_worker_stream_multiaddrs.is_empty() {
            return Self::Elsewhere;
        }
        let derived = super::worker_manager::derived_worker_count(config, 0, archive, false);
        Self::Here {
            count: derived.map_or(0, |derived| derived.count),
            computed: derived.map(|derived| derived.auto),
        }
    }
}

/// The host's memory as the health conditions judge it. A cluster master's
/// own memory counts only when it is most of what is used by itself:
/// otherwise the rest may be its workers', not other programs'.
fn host_memory_health(
    m: &crate::mem_stats::HostMemoryReading,
    workers: HostWorkers,
) -> quil_types::proto::diagnostics::HostMemoryHealth {
    let used = m.host.total_bytes.saturating_sub(m.host.available_bytes);
    let (node_bytes, workers, workers_computed) = match workers {
        HostWorkers::Here { count, computed } => (m.node_bytes, count, computed),
        HostWorkers::Elsewhere => (m.node_bytes.filter(|&node| node > used / 2), 0, None),
    };
    quil_types::proto::diagnostics::HostMemoryHealth {
        available_bytes: m.host.available_bytes,
        total_bytes: m.host.total_bytes,
        low_secs: m.low_ms.unwrap_or(0) / 1000,
        node_bytes,
        workers,
        workers_computed,
    }
}

/// This node's GLOBAL position and settings as the health conditions'
/// expected waits judge them: the head it serves, the epoch length, the
/// frames admission takes legacy coin shields from, and whether a GLOBAL
/// state sync has installed some of its chunks but not the last (committed
/// GLOBAL state is unreadable until it does).
fn health_global(
    head: &std::sync::atomic::AtomicU64,
    crdt: &quil_hypergraph::HypergraphCrdt,
) -> quil_rpc::health_conditions::GlobalObservation {
    #[cfg(feature = "confidential-tokens")]
    let shields_from = Some((
        quil_execution::token_intrinsic::legacy_migration::migrated_owner_frame(),
        quil_execution::token_intrinsic::global_commit::batch_shield_frame(),
    ));
    #[cfg(not(feature = "confidential-tokens"))]
    let shields_from = None;
    let sync_installing = crdt.capture_committed_snapshot().and_then(|snapshot| {
        quil_hypergraph::crdt::snapshot_sync_incomplete(
            snapshot.as_ref(),
            &quil_execution::global_schema::GLOBAL_INTRINSIC_ADDRESS,
        )
    });
    if let Err(error) = &sync_installing {
        debug!(%error, "health conditions: GLOBAL sync state unreadable");
    }
    quil_rpc::health_conditions::GlobalObservation {
        head_frame: head.load(std::sync::atomic::Ordering::Relaxed),
        epoch_length: quil_types::consensus::epoch_length_frames(),
        shields_from,
        sync_installing: sync_installing.ok(),
    }
}

/// Feed this node's GLOBAL head to the health conditions, with the GLOBAL
/// provers it hears when it is one.
fn observe_global_progress(
    health: &mut quil_rpc::health_conditions::HealthRegistry,
    frame: &quil_engine::current_frame::CurrentFrame,
    now_ms: u64,
) {
    health.observe_global_head(
        frame.effective(),
        quil_engine::global_stall::reach(),
        now_ms,
    );
}

/// Feed one served shard info, with the `details` its rows were built from,
/// to the health conditions: the head peers report for each shard and the
/// peer that did, its head in committed GLOBAL state, its provers and a
/// seat's forecast on it. A split-away parent, a row only while this prover's
/// leave of it completes, is no shard to judge: its provers all leave and its
/// head has ended, as expected after a split.
fn observe_served_shards(
    health: &std::sync::Mutex<quil_rpc::health_conditions::HealthRegistry>,
    response: &quil_types::proto::node::GetShardInfoResponse,
    details: &[quil_types::consensus::ShardDetail],
    now_ms: u64,
) {
    let current = move || {
        response
            .shards
            .iter()
            .enumerate()
            .map(move |(i, s)| (s, details.get(i)))
            .filter(|(_, d)| d.is_none_or(|d| !d.split_away))
    };
    let peers: Vec<_> = current()
        .map(|(s, d)| quil_rpc::health_conditions::PeerObservation {
            filter: s.filter.clone(),
            latest_frame: s.latest_frame,
            materialized_frame: s.materialized_frame,
            active_provers: s.active_provers,
            generation: s.global_head.as_ref().map(|h| h.generation),
            reported_by: d.and_then(|d| d.reported_by.clone()),
        })
        .collect();
    let committed: Vec<_> = current()
        .filter_map(|(s, _)| Some((s.filter.clone(), s.global_head?)))
        .collect();
    let shards = current()
        .map(|(s, _)| quil_rpc::health_conditions::ShardObservation::of(s))
        .collect();
    let mut health = health.lock().unwrap_or_else(|e| e.into_inner());
    health.observe_peers(&peers, now_ms);
    health.observe_committed(&committed, now_ms);
    health.observe_shards(shards, now_ms);
}

/// Feed the committed heads the frame sampler read for `filters` to the
/// health conditions, without the split-away parents this prover still holds:
/// their heads have ended.
fn observe_sampled_heads(
    health: &std::sync::Mutex<quil_rpc::health_conditions::HealthRegistry>,
    current: &quil_engine::provers::lifecycle::CurrentShards,
    filters: &[Vec<u8>],
    heads: &[Option<quil_types::proto::node::GlobalAppFrameHead>],
    now_ms: u64,
) {
    let observed: Vec<_> = filters
        .iter()
        .zip(heads)
        .filter(|(filter, _)| !current.is_split_away(filter))
        .filter_map(|(filter, head)| Some((filter.clone(), (*head)?)))
        .collect();
    health
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .observe_committed(&observed, now_ms);
}

/// The worker view as the health conditions judge it: each allocated
/// worker with its engine's report, earning while its allocation is active
/// or leaving in this node's prover registry at `frame`, on a shard no split
/// replaced.
fn health_workers(
    view: &std::sync::RwLock<Vec<quil_rpc::WorkerEntry>>,
    registry: &dyn quil_types::consensus::ProverRegistry,
    current: &quil_engine::provers::lifecycle::CurrentShards,
    prover_address: &[u8],
    frame: u64,
) -> Vec<quil_rpc::health_conditions::WorkerObservation> {
    use quil_types::consensus::EffectiveStatus;
    let earning: std::collections::HashSet<Vec<u8>> = match registry.get_prover_info(prover_address)
    {
        Ok(Some(prover)) if frame > 0 => prover
            .allocations
            .iter()
            .filter(|a| {
                matches!(
                    a.effective_status(frame),
                    EffectiveStatus::Active | EffectiveStatus::Leaving
                )
            })
            .map(|a| a.confirmation_filter.clone())
            .collect(),
        Ok(_) => Default::default(),
        Err(error) => {
            debug!(%error, "health conditions without earning allocations: prover registry unavailable");
            Default::default()
        }
    };
    view.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|w| w.allocated && !w.filter.is_empty())
        .map(|w| {
            let e = w.execution.as_ref();
            let recovery = e.and_then(|e| e.recovery.as_ref());
            quil_rpc::health_conditions::WorkerObservation {
                core_id: w.core_id,
                filter: w.filter.clone(),
                earning: earning.contains(&w.filter) && !current.is_split_away(&w.filter),
                state: e.map(|e| e.state.clone()).unwrap_or_default(),
                blocker: e.map(|e| e.blocker.clone()).unwrap_or_default(),
                observed_unix_ms: e.map_or(0, |e| e.observed_unix_ms),
                materialized_frame: e.and_then(|e| e.materialized_frame),
                last_advance_unix_ms: e.map_or(0, |e| e.last_advance_unix_ms),
                recovery_error_unix_ms: recovery.map_or(0, |r| r.last_error_unix_ms),
                recovery_outcome_unix_ms: recovery.map_or(0, |r| r.last_outcome_unix_ms),
            }
        })
        .collect()
}

/// This prover's allocations at `frame` as the health conditions judge
/// them; `None` without a frame or a readable prover registry, which
/// establishes nothing.
fn prover_allocations(
    registry: &dyn quil_types::consensus::ProverRegistry,
    prover_address: &[u8],
    frame: u64,
) -> Option<Vec<quil_rpc::health_conditions::AllocationObservation>> {
    if frame == 0 {
        return None;
    }
    match registry.get_prover_info(prover_address) {
        Ok(prover) => Some(prover.map_or_else(Vec::new, |p| health_allocations(&p, frame))),
        Err(error) => {
            debug!(%error, "health conditions without allocations: prover registry unavailable");
            None
        }
    }
}

/// `prover`'s shard allocations at `frame`: each one's effective status and,
/// for one lost (rejected, kicked, or a join that missed its confirm
/// window), the epoch it was lost in. The global allocation serves no shard
/// and is left out.
fn health_allocations(
    prover: &quil_types::consensus::ProverInfo,
    frame: u64,
) -> Vec<quil_rpc::health_conditions::AllocationObservation> {
    use quil_types::consensus::{epoch_for_frame, EffectiveStatus};
    let epoch_of = |frame: u64| (frame > 0).then(|| epoch_for_frame(frame));
    prover
        .allocations
        .iter()
        .filter(|a| !a.confirmation_filter.is_empty())
        .map(|a| {
            let status = a.effective_status(frame);
            let lost_epoch = match status {
                EffectiveStatus::Rejected => {
                    epoch_of(a.kick_frame_number.max(a.join_reject_frame_number))
                }
                EffectiveStatus::Kicked => {
                    epoch_of(a.kick_frame_number.max(prover.kick_frame_number))
                }
                // A join must be confirmed in the epoch after its proposal;
                // from the next one it reads as implicitly rejected.
                EffectiveStatus::ExpiredJoining => {
                    epoch_of(a.join_frame_number).map(|epoch| epoch + 2)
                }
                _ => None,
            };
            quil_rpc::health_conditions::AllocationObservation {
                filter: a.confirmation_filter.clone(),
                status,
                lost_epoch,
            }
        })
        .collect()
}

/// Keep shard diagnostics on a single durable GLOBAL snapshot, never the
/// volatile clock or an archive provider's reported materialization cursor.
fn committed_global_app_heads(
    crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
    filters: &[Vec<u8>],
) -> quil_types::error::Result<Vec<Option<quil_types::proto::node::GlobalAppFrameHead>>> {
    use quil_execution::global_intrinsic::handoff::{self, CommittedView};
    let view = CommittedView::capture(crdt)?;
    filters
        .iter()
        .map(|filter| {
            let Some(session) = handoff::head(&view, filter)? else {
                return Ok(None);
            };
            let tip = handoff::session_tip(&view, &session.id()?)?;
            Ok(Some(quil_types::proto::node::GlobalAppFrameHead {
                frame: tip.map_or(session.base_frame, |tip| tip.frame),
                global_frame: view.frame(),
                generation: session.generation,
            }))
        })
        .collect()
}

#[cfg(test)]
mod listener_fd_limit_tests {
    use quil_rpc::connection_limits::{default_max_connections, FD_HEADROOM, MIN_MAX_CONNECTIONS};
    use quil_store::open_files::{
        table_file_budget, FileLimit, FileLimits, ARCHIVE_FD_RESERVE, NODE_MAX_OPEN_FILES,
    };

    /// An open file limit of its value, soft and hard.
    struct Fixed(u64);

    impl FileLimits for Fixed {
        fn get(&self) -> std::io::Result<FileLimit> {
            Ok(FileLimit {
                soft: self.0,
                hard: self.0,
            })
        }

        fn set(&self, _: FileLimit) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The split of a raised limit: an archive's table budget, then the
    /// listener's cap from what it leaves, never past the limit with the
    /// listener's headroom, whatever the tables at open.
    #[test]
    fn an_archive_table_budget_and_the_listener_cap_never_sum_past_the_limit() {
        assert!(ARCHIVE_FD_RESERVE >= FD_HEADROOM + MIN_MAX_CONNECTIONS as u64);
        let floor = ARCHIVE_FD_RESERVE + NODE_MAX_OPEN_FILES as u64;
        let limits = [
            floor,
            10_000,
            16_384,
            48_191,
            48_192,
            58_192,
            65_535,
            131_072,
            524_288,
            1 << 20,
        ];
        for limit in limits {
            for tables in [0, 1, 737, 10_000, 40_000, 50_000, 60_000, 200_000] {
                let budget = u64::try_from(table_file_budget(limit, tables))
                    .expect("SPLIT-OVERCOMMITTED: an unbounded budget");
                let cap = default_max_connections(super::listener_fd_limit(limit, budget)) as u64;
                assert!(
                    budget + cap + FD_HEADROOM <= limit,
                    "SPLIT-OVERCOMMITTED: limit {limit}, {tables} tables: budget {budget}, \
                     cap {cap}, headroom {FD_HEADROOM}"
                );
            }
        }
        // Mainnet's archives, 40,000 tables under 65,535: 10,000 tables to
        // grow by and 11,439 connections.
        assert_eq!(table_file_budget(65_535, 40_000), 50_000);
        let cap = default_max_connections(super::listener_fd_limit(65_535, 50_000));
        assert_eq!(cap, 11_439, "SPLIT-OVERCOMMITTED");
        // Under the floor an archive keeps a regular node's 1000 tables.
        for limit in [1024, 4096, floor - 1] {
            assert_eq!(table_file_budget(limit, 40_000), NODE_MAX_OPEN_FILES);
        }
        // A regular node claims none: its cap is unchanged.
        assert_eq!(
            default_max_connections(super::listener_fd_limit(65_535, 0)),
            default_max_connections(65_535)
        );
    }

    /// `spawn_all`'s caps take the budget an archive's store claimed at its
    /// open. Its claim only grows in a process, so these hold with other
    /// tests' archives open too.
    #[test]
    fn the_peer_listener_caps_connections_within_what_the_archive_table_budget_leaves() {
        let directory = tempfile::tempdir().unwrap();
        let _store = quil_store::RocksDb::open_archive(directory.path()).unwrap();
        let limits = Fixed(20_000);
        let caps = super::peer_listener_caps(&quil_config::P2PConfig::default(), &limits);
        assert_eq!(caps.fd_limit, 20_000);
        assert!(
            caps.archive_table_files >= NODE_MAX_OPEN_FILES as u64,
            "CLAIM-UNREAD: claim {}",
            caps.archive_table_files
        );
        assert_eq!(
            caps.limiter.total(),
            default_max_connections(20_000 - caps.archive_table_files.min(20_000)),
            "CLAIM-UNREAD"
        );
        assert!(
            caps.limiter.total() < default_max_connections(20_000),
            "CLAIM-UNREAD"
        );
        // Configured caps stand as configured.
        let p2p = quil_config::P2PConfig {
            stream_max_connections: 77,
            stream_max_connections_per_source: 5,
            ..quil_config::P2PConfig::default()
        };
        let caps = super::peer_listener_caps(&p2p, &limits);
        assert_eq!((caps.limiter.total(), caps.limiter.per_source()), (77, 5));
    }
}

#[cfg(test)]
mod handshake_timeout_tests {
    use super::HandshakeTimeouts;
    use std::time::{Duration, Instant};

    #[test]
    fn handshake_timeouts_log_at_most_once_a_minute_and_flush_within_one() {
        use super::TimeoutsDue::{FlushAfter, Log, Nothing};
        let timeouts = HandshakeTimeouts::default();
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let secs = Duration::from_secs;
        assert_eq!(timeouts.record(at(0)), Log(1, None));
        assert_eq!(timeouts.record(at(1)), FlushAfter(secs(59)));
        assert_eq!(timeouts.record(at(59)), Nothing);
        // The scheduled flush logs the trailing count without a further timeout.
        assert_eq!(timeouts.flush(at(60)), Log(2, Some(secs(60))));
        assert_eq!(timeouts.record(at(200)), Log(1, Some(secs(140))));
        assert_eq!(timeouts.record(at(201)), FlushAfter(secs(59)));
        // A timeout once the line is due logs at once; the flush finds nothing.
        assert_eq!(timeouts.record(at(260)), Log(2, Some(secs(60))));
        assert_eq!(timeouts.flush(at(260)), Nothing);
        assert_eq!(timeouts.record(at(261)), FlushAfter(secs(59)));
        // Timeouts counted after such a line wait until the next one is due.
        assert_eq!(timeouts.record(at(320)), Log(2, Some(secs(60))));
        assert_eq!(timeouts.record(at(330)), Nothing);
        assert_eq!(timeouts.flush(at(320)), FlushAfter(secs(60)));
        assert_eq!(timeouts.flush(at(380)), Log(1, Some(secs(60))));
        assert_eq!(timeouts.record(at(381)), FlushAfter(secs(59)));
    }
}

#[cfg(test)]
mod onion_exit_tests {
    /// The node's onion links and exit dial a peer's private addresses only
    /// off mainnet: the setting comes from the node's network, never a
    /// constant.
    #[test]
    fn the_onion_link_and_exit_dial_private_addresses_only_off_mainnet() {
        let lookup: quil_rpc::onion_service::PeerRoutingLookup =
            std::sync::Arc::new(|_: &[u8]| None);
        for (network, private) in [(0, false), (1, true)] {
            let p2p = quil_config::P2PConfig {
                network,
                ..quil_config::P2PConfig::default()
            };
            let key = quil_p2p::generate_falcon_signing_key();
            let link = |dialer| super::onion_link(&p2p, b"me".to_vec(), lookup.clone(), dialer);
            assert_eq!(
                [
                    link(Some(key.clone())).dials_private_addresses(),
                    link(None).dials_private_addresses(),
                    super::onion_exit(&p2p, key, lookup.clone()).dials_private_addresses(),
                ],
                [private; 3],
                "network {network}: [dialing link, server-only link, exit]"
            );
        }
    }

    /// Circuits reach only peers whose cached PeerInfo advertises routing, at
    /// the stream addresses it names; the cache is read at each call.
    #[test]
    fn onion_circuits_reach_only_cached_peers_that_advertise_routing() {
        const ADDR: &str = "/ip4/203.0.113.7/tcp/8340";
        let peer = |capability: u32| quil_p2p::CanonicalPeerInfo {
            reachability: vec![quil_p2p::CanonicalReachability {
                stream_multiaddrs: vec![ADDR.into()],
                ..Default::default()
            }],
            capabilities: vec![quil_p2p::CanonicalCapability {
                protocol_identifier: capability,
                ..Default::default()
            }],
            ..Default::default()
        };
        let routing = quil_rpc::onion_service::PROTOCOL_ROUTING;
        let peers = super::super::peer_info_file::PeerInfoCache::default();
        let lookup = super::onion_peer_lookup(peers.clone());
        let validator = super::onion_peer_validator(peers.clone());
        assert!(!validator(b"router"), "a hop outside the cache is taken");
        peers.write().extend([
            (b"router".to_vec(), peer(routing)),
            (b"other".to_vec(), peer(routing + 1)),
        ]);
        assert_eq!(lookup(b"router"), Some(vec![ADDR.to_string()]));
        assert!(validator(b"router"), "a routing peer is refused as a hop");
        assert!(
            !validator(b"other"),
            "a peer that does not route is taken as a hop"
        );
        assert_eq!(
            lookup(b"other"),
            None,
            "a peer that does not route is dialed"
        );
        assert_eq!(lookup(b"unknown"), None, "an unknown peer is dialed");
    }

    /// Anonymous circuits leave through the exit under this node's
    /// identity: they reach the four listed reads, never diagnostics.
    #[test]
    fn the_onion_exit_never_reaches_diagnostics() {
        use quil_types::proto::diagnostics::diagnostics_service_server::SERVICE_NAME;
        assert_eq!(
            SERVICE_NAME,
            "quilibrium.node.diagnostics.pb.DiagnosticsService"
        );
        for method in super::ONION_EXIT_METHODS {
            assert!(
                !method.starts_with(&format!("/{SERVICE_NAME}/"))
                    && !method.contains(".diagnostics."),
                "{method}"
            );
        }
        assert_eq!(
            super::ONION_EXIT_METHODS,
            [
                "/quilibrium.node.global.pb.DispatchService/PutInboxMessage",
                "/quilibrium.node.global.pb.DispatchService/GetInboxMessages",
                "/quilibrium.node.global.pb.GlobalService/GetGlobalFrame",
                "/quilibrium.node.global.pb.GlobalService/GetAppShards",
            ],
            "a method added to the exit needs its own review"
        );
    }

    /// Every service on the peer listener takes a stranger's request by its
    /// method's limit, but the diagnostics ones, whose every request is small.
    #[test]
    fn every_peer_service_limits_requests_by_method_and_caller() {
        let source = include_str!("grpc.rs");
        let source = &source[..source.find("#[cfg(test)]\nmod onion_exit_tests").unwrap()];
        let builder = source
            .find("let mut builder = quil_rpc::pqnoise_channel::peer_server()")
            .unwrap();
        let served = &source[builder..];
        let served = &served[..served.find(".serve_with_incoming_shutdown").unwrap()];
        let services: Vec<&str> = served
            .split(".add_service(")
            .skip(1)
            .map(|rest| rest.split(')').next().unwrap())
            .collect();
        assert!(services.len() >= 11, "{services:?}");
        // `pp` is the optional `pubsub_proxy_service`, limited by its
        // `into_service`.
        let own_limits = [
            "diagnostics_service",
            "log_request_service",
            "log_operator_service",
            "pp",
        ];
        for service in services {
            if own_limits.contains(&service) {
                continue;
            }
            let built = source
                .rfind(&format!("let {service} = "))
                .unwrap_or_else(|| panic!("{service} not found"));
            let built = &source[built..];
            let built = &built[..built.find(";\n").unwrap()];
            assert!(
                built.contains("Limited::new(") || built.contains("grpc_server.into_service()"),
                "{service} takes any caller's request up to one limit"
            );
        }
    }

    /// The service is added once, to the authenticated peer listener, and
    /// never to the plaintext NodeService.
    #[test]
    fn diagnostics_are_served_on_the_peer_listener_only() {
        let source = include_str!("grpc.rs");
        let source = &source[..source.find("#[cfg(test)]\nmod onion_exit_tests").unwrap()];
        let at = |text: &str| {
            source
                .find(text)
                .unwrap_or_else(|| panic!("{text} not found"))
        };
        assert_eq!(
            source.matches(".add_service(diagnostics_service)").count(),
            1
        );
        assert_eq!(source.matches("DiagnosticsServer::new").count(), 1);
        let peer = at("let mut builder = quil_rpc::pqnoise_channel::peer_server()");
        let added = at(".add_service(diagnostics_service)");
        let served = peer
            + source[peer..]
                .find(".serve_with_incoming_shutdown(incoming")
                .unwrap();
        assert!(
            peer < added && added < served,
            "outside the peer listener's builder"
        );
        let built = at("DiagnosticsServer::new");
        assert!(
            source[built..added].contains("peer_auth_interceptor"),
            "without the handshake identity"
        );
        for service in [
            ".add_service(log_request_service)",
            ".add_service(log_operator_service)",
        ] {
            assert_eq!(source.matches(service).count(), 1, "{service}");
            let added = at(service);
            assert!(
                peer < added && added < served,
                "{service} outside the peer listener's builder"
            );
        }
        let logs = at("LogRequestServer::new");
        assert_eq!(
            source[logs..logs + source[logs..].find("let seed = mtls_seed").unwrap()]
                .matches("peer_auth_interceptor")
                .count(),
            2,
            "both log request services carry the handshake identity"
        );
        let plaintext = &source[at("NodeServiceServer::new")..];
        let plaintext = &plaintext[..plaintext.find(".serve_with_shutdown(addr").unwrap()];
        assert!(!plaintext.contains("diagnostics"), "{plaintext}");
    }
}

#[cfg(test)]
mod host_memory_health_tests {
    use super::*;
    use crate::mem_stats::{HostMemory, HostMemoryReading};

    fn reading(node_bytes: u64) -> HostMemoryReading {
        HostMemoryReading {
            host: HostMemory {
                total_bytes: 1_000,
                available_bytes: 50,
                swap_total_bytes: 0,
                swap_used_bytes: 0,
            },
            low_ms: Some(61_500),
            node_bytes: Some(node_bytes),
            unix_ms: 7,
        }
    }

    /// Workers in this process are in its memory, so its share stands as
    /// sampled; a cluster master's leaves its workers out, so a small share
    /// says nothing about whose the rest is.
    #[test]
    fn a_cluster_masters_small_share_names_no_holder() {
        let here = HostWorkers::Here {
            count: 9,
            computed: Some(6),
        };
        let m = host_memory_health(&reading(100), here);
        assert_eq!((m.available_bytes, m.total_bytes), (50, 1_000));
        assert_eq!((m.low_secs, m.node_bytes), (61, Some(100)));
        assert_eq!((m.workers, m.workers_computed), (9, Some(6)));
        let small = host_memory_health(&reading(475), HostWorkers::Elsewhere);
        assert_eq!(
            (small.node_bytes, small.workers, small.workers_computed),
            (None, 0, None),
            "HOST-MEM cluster_share_claimed"
        );
        let most = host_memory_health(&reading(476), HostWorkers::Elsewhere);
        assert_eq!(most.node_bytes, Some(476));
    }

    /// A master with its workers in its process gives the count it runs
    /// beside the one it computed; an archive runs none, and a cluster
    /// master's run elsewhere.
    #[test]
    fn the_worker_counts_follow_the_nodes_mode() {
        let config = |text: &str| -> quil_config::Config {
            let directory = tempfile::tempdir().unwrap();
            std::fs::write(directory.path().join("config.yml"), text).unwrap();
            quil_config::load_config(directory.path()).expect("test config")
        };
        let set = config("engine:\n  dataWorkerCount: 3\n");
        let derived = super::super::worker_manager::init_worker_count(&set);
        assert_eq!(
            HostWorkers::of(&set, false),
            HostWorkers::Here {
                count: derived.count,
                computed: Some(derived.auto),
            }
        );
        assert_eq!(
            HostWorkers::of(&set, true),
            HostWorkers::Here {
                count: 0,
                computed: None,
            }
        );
        let cluster = config("engine:\n  dataWorkerStreamMultiaddrs: [\"/ip4/127.0.0.1/tcp/1\"]\n");
        assert_eq!(HostWorkers::of(&cluster, false), HostWorkers::Elsewhere);
    }
}

#[cfg(test)]
mod health_input_tests {
    use super::*;
    use quil_execution::{global_intrinsic::handoff, hypergraph_state::HypergraphState};
    use quil_rpc::diagnostics_service::build_report;
    use quil_types::crypto::Signer as _;
    use quil_types::proto::diagnostics::Phase;

    /// The worker view carries each seat's restart readiness: a seat whose
    /// committee has no spare voter reads as stopping its shard, and a worker
    /// without a seat has none.
    #[test]
    fn the_worker_view_carries_each_seats_restart_readiness() {
        let workers = quil_engine::test_support::TestWorkerManager::new();
        let filter = vec![7; 32];
        workers.add_with_filter(1, filter.clone());
        workers.add_with_filter(2, Vec::new());
        let now = quil_engine::worker_execution::now_ms();
        let tight = quil_types::proto::node::WorkerExecution {
            state: "serving".into(),
            observed_unix_ms: now,
            own_votes: Some(2),
            committee_members: 28,
            committee_quorum: 19,
            committee_voters: 19,
            committee_observed_unix_ms: now,
            ..Default::default()
        };
        workers.set_execution(1, &filter, tight.clone());
        workers.set_execution(2, &[], tight);
        let entries = worker_entries(&workers);
        let restart = |core: u32| {
            entries
                .iter()
                .find(|w| w.core_id == core)
                .and_then(|w| w.execution.as_ref())
                .and_then(|e| e.restart.clone())
        };
        let seat = restart(1).expect("a seat has a verdict");
        assert_eq!(
            (seat.verdict.as_str(), seat.committee_margin),
            ("stops_shard", Some(0))
        );
        assert_eq!(restart(2), None);
    }

    /// The health task judges this node's own GLOBAL head: one that stays
    /// for the stall window is the GLOBAL progress condition.
    #[test]
    fn the_health_task_feeds_this_nodes_global_head() {
        use quil_rpc::health_conditions::{HealthRegistry, GLOBAL_STALL_MS};
        use quil_types::proto::diagnostics::ConditionKind;
        let frame = quil_engine::current_frame::CurrentFrame::default();
        frame.observe(935_134);
        let mut health = HealthRegistry::default();
        let t0 = 1_800_000_000_000;
        for now in [t0, t0 + GLOBAL_STALL_MS] {
            observe_global_progress(&mut health, &frame, now);
            health.evaluate(now, &|_: &[u8]| None);
        }
        let snapshot = health.snapshot();
        let stalled = snapshot
            .conditions
            .iter()
            .find(|c| c.kind == ConditionKind::GlobalHeadUnchanged as i32)
            .expect("the head stayed for the stall window");
        assert_eq!(stalled.global.as_ref().map(|g| g.head), Some(935_134));
    }

    /// The report reads the master's worker view as the refresh loop builds
    /// it, each allocated shard's committed session head and this node's
    /// machine.
    #[test]
    fn the_report_reads_the_worker_view_and_committed_session_heads() {
        let workers = quil_engine::test_support::TestWorkerManager::new();
        let (filter, other) = (vec![1; 32], vec![2; 32]);
        workers.add_with_filter(1, filter.clone());
        workers.add_with_filter(2, other.clone());
        workers.add_with_filter(3, Vec::new());
        let serving = quil_types::proto::node::WorkerExecution {
            state: "serving".into(),
            materialized_frame: Some(5),
            observed_unix_ms: 1,
            ..Default::default()
        };
        workers.set_execution(1, &filter, serving);
        workers.set_execution(
            2,
            &[9; 32],
            quil_types::proto::node::WorkerExecution {
                state: "blocked".into(),
                ..Default::default()
            },
        );
        // A join proposed at frame 90 waits for its confirm in epoch 1.
        let joining = vec![4; 32];
        workers.add_with_filter(4, joining.clone());
        let address = vec![0xAA; 32];
        let registry = quil_engine::test_support::TestProverRegistry::with_prover(
            quil_types::consensus::ProverInfo {
                public_key: Vec::new(),
                address: address.clone(),
                status: quil_types::consensus::ProverStatus::Active,
                kick_frame_number: 0,
                available_storage: 0,
                seniority: 0,
                delegate_address: Vec::new(),
                allocations: vec![quil_types::consensus::ProverAllocationInfo {
                    status: quil_types::consensus::ProverStatus::Joining,
                    confirmation_filter: joining.clone(),
                    rejection_filter: Vec::new(),
                    join_frame_number: 90,
                    leave_frame_number: 0,
                    pause_frame_number: 0,
                    resume_frame_number: 0,
                    kick_frame_number: 0,
                    join_confirm_frame_number: 0,
                    join_reject_frame_number: 0,
                    leave_confirm_frame_number: 0,
                    leave_reject_frame_number: 0,
                    last_active_frame_number: 0,
                    last_signed_frame_number: 0,
                    epoch: 0,
                    ring: 0,
                    vertex_address: Vec::new(),
                }],
            },
        );
        let view = std::sync::RwLock::new(worker_entries(&workers));
        let head = std::sync::atomic::AtomicU64::new(100);

        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        crdt.set_forest(quil_forest::Forest::new(db.inner()));
        let unread = health_inputs(&view, &head, &crdt, &registry, &address);
        assert!(
            unread.committee_heads.is_empty(),
            "no committed GLOBAL state yet"
        );
        assert_eq!(
            unread.workers.len(),
            4,
            "the workers are reported without it"
        );

        let state = HypergraphState::new(crdt.clone());
        let signer = quil_crypto::FalconSigner::generate();
        let session = quil_cw_consensus::handoff::Session {
            chain_id: [0x11; 32],
            filter: filter.clone(),
            generation: 1,
            genesis: [0x33; 32],
            base_frame: 0,
            authorization: [0x22; 32],
            members: vec![signer.public_key().to_vec()],
        };
        handoff::initialize(&state, 100, &session).unwrap();
        state.commit().unwrap();
        state.abort();
        crdt.commit_with_global_cursor(
            100,
            &quil_store::encoding::global_materialized_cursor_key(),
        )
        .unwrap();

        let inputs = health_inputs(&view, &head, &crdt, &registry, &address);
        assert_eq!(inputs.global_head_frame, 100);
        assert!(
            inputs.machine.is_some(),
            "HEALTH-MACHINE: the report carries this node's machine"
        );
        assert_eq!(
            inputs.committee_heads.keys().collect::<Vec<_>>(),
            [&filter],
            "only shards with a session"
        );
        let report = build_report(
            &inputs,
            &[],
            0,
            quil_rpc::diagnostics_service::Requester::Own,
        );
        let rows: Vec<_> = report
            .workers
            .iter()
            .map(|w| {
                (
                    w.core_id,
                    w.allocated,
                    w.phase(),
                    w.materialized_frame,
                    w.committee_head_frame,
                    w.committed_generation,
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                (1, true, Phase::Serving, Some(5), Some(0), Some(1)),
                (2, true, Phase::Unspecified, None, None, None),
                (4, true, Phase::Joining, None, None, None),
                (3, false, Phase::Unspecified, None, None, None),
            ],
            "a report for another filter is not the worker's"
        );
        let joining = &report.workers[2];
        assert_eq!(
            (joining.join_confirm_epoch, joining.activation_frame),
            (
                Some(1),
                Some(2 * quil_types::consensus::epoch_length_frames())
            )
        );
    }

    /// Served shard info feeds the health conditions: the head peers report
    /// and the committed head of each shard.
    #[test]
    fn served_shard_info_feeds_the_health_conditions() {
        use quil_types::proto::diagnostics::ConditionKind;
        use quil_types::proto::node::{
            GetShardInfoResponse, GlobalAppFrameHead, ShardProverCounts, ShardRewardInfo,
        };
        let health = std::sync::Mutex::new(quil_rpc::health_conditions::HealthRegistry::default());
        let response = |global_frame| GetShardInfoResponse {
            shards: vec![ShardRewardInfo {
                filter: vec![1],
                active_provers: 3,
                latest_frame: 200,
                materialized_frame: 150,
                shard_size: vec![1],
                prover_counts: Some(ShardProverCounts {
                    active: 3,
                    ..Default::default()
                }),
                global_head: Some(GlobalAppFrameHead {
                    frame: 50,
                    global_frame,
                    generation: 1,
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let details = [quil_types::consensus::ShardDetail {
            allocation_reason: None,
            ring_known: true,
            filter: vec![1],
            shard_size: 1.into(),
            active_provers: 3,
            ring: 0,
            estimated_reward: 0.into(),
            is_allocated: false,
            data_shards: 1,
            materialized_frame: 150,
            latest_frame: 200,
            reported_by: Some("…abcdef".into()),
            prover_counts: None,
            split_away: false,
        }];
        let t0 = 1_800_000_000_000;
        observe_served_shards(&health, &response(10), &details, t0);
        observe_served_shards(&health, &response(10), &details, t0 + 60_000);
        let mut health = health.into_inner().unwrap();
        let started = health.evaluate(t0 + 60_000, &|_: &[u8]| None);
        let evidence = started.iter().find_map(|t| match t {
            quil_rpc::health_conditions::Transition::Started {
                condition,
                log_evidence,
                ..
            } if condition.kind == ConditionKind::PeerAppFramesUnchanged as i32 => {
                log_evidence.as_deref()
            }
            _ => None,
        });
        assert_eq!(evidence, Some("shard 01 from …abcdef unchanged 60s"));
        let kinds: Vec<i32> = health
            .snapshot()
            .conditions
            .iter()
            .map(|c| c.kind)
            .collect();
        assert_eq!(
            kinds,
            [
                ConditionKind::PeerAppFramesUnchanged as i32,
                ConditionKind::GlobalAppFramesBehind as i32,
                ConditionKind::ShardHaltRisk as i32,
                ConditionKind::PeerMaterializationLag as i32,
            ]
        );
    }

    /// Two applications, each one shard on this node's grid.
    struct TwoApps([[u8; 32]; 2]);

    impl quil_types::store::ShardsStore for TwoApps {
        fn range_app_shards(&self) -> quil_types::error::Result<Vec<quil_types::store::ShardInfo>> {
            let shard = |app: &[u8; 32]| quil_types::store::ShardInfo {
                shard_key: [&[0u8; 3][..], app].concat(),
                prefix: Vec::new(),
                size: Vec::new(),
                data_shards: 0,
                commitment: Vec::new(),
            };
            Ok(self.0.iter().map(shard).collect())
        }
        fn get_app_shards(
            &self,
            _: &[u8],
            _: &[u32],
        ) -> quil_types::error::Result<Vec<quil_types::store::ShardInfo>> {
            Ok(Vec::new())
        }
        fn put_app_shard(
            &self,
            _: &dyn quil_types::store::Transaction,
            _: &quil_types::store::ShardInfo,
        ) -> quil_types::error::Result<()> {
            Ok(())
        }
        fn delete_app_shard(
            &self,
            _: &dyn quil_types::store::Transaction,
            _: &[u8],
            _: &[u32],
        ) -> quil_types::error::Result<()> {
            Ok(())
        }
    }

    /// This prover's address in the split and merge tests below.
    const OWNER: [u8; 32] = [0xAA; 32];

    /// This prover holding `status` on each of `filters`, with the other
    /// shards' live allocations given as `(filter, status, count)`.
    fn holding(
        status: quil_types::consensus::ProverStatus,
        filters: &[&[u8]],
        others: &[(&[u8], quil_types::consensus::ProverStatus, u32)],
    ) -> quil_engine::test_support::TestProverRegistry {
        use quil_types::consensus::{
            ProverAllocationInfo, ProverInfo, ProverShardSummary, ProverStatus,
        };
        let allocation = |filter: &&[u8]| ProverAllocationInfo {
            status,
            confirmation_filter: filter.to_vec(),
            rejection_filter: Vec::new(),
            join_frame_number: 1,
            leave_frame_number: if status == ProverStatus::Leaving {
                100
            } else {
                0
            },
            pause_frame_number: 0,
            resume_frame_number: 0,
            kick_frame_number: 0,
            join_confirm_frame_number: 0,
            join_reject_frame_number: 0,
            leave_confirm_frame_number: 0,
            leave_reject_frame_number: 0,
            last_active_frame_number: 0,
            last_signed_frame_number: 0,
            epoch: 0,
            ring: 0,
            vertex_address: Vec::new(),
        };
        let registry = quil_engine::test_support::TestProverRegistry::with_prover(ProverInfo {
            public_key: Vec::new(),
            address: OWNER.to_vec(),
            status: ProverStatus::Active,
            kick_frame_number: 0,
            available_storage: 0,
            seniority: 0,
            delegate_address: Vec::new(),
            allocations: filters.iter().map(allocation).collect(),
        });
        let summary = |filter: &[u8], status, count| ProverShardSummary {
            filter: filter.to_vec(),
            status_counts: std::iter::once((status, count)).collect(),
            total_size: 0,
        };
        let own = filters.iter().map(|filter| summary(filter, status, 1));
        let others = others.iter().map(|(filter, s, n)| summary(filter, *s, *n));
        registry.set_summaries(own.chain(others).collect());
        registry
    }

    /// A regular node's view of which shards are current: its grid names
    /// `apps`, and the archives listed `listed` before and after it asked
    /// about the live shards they lack.
    fn settled_view(
        registry: &quil_engine::test_support::TestProverRegistry,
        apps: [[u8; 32]; 2],
        listed: &[&[u8]],
    ) -> quil_engine::provers::lifecycle::CurrentShards {
        let workers = Arc::new(quil_engine::test_support::TestWorkerManager::new());
        let frame = quil_engine::current_frame::CurrentFrame::new();
        frame.observe(1);
        let lifecycle = quil_engine::provers::lifecycle::ProverLifecycle::new(
            OWNER.to_vec(),
            Arc::new(quil_engine::worker_allocator::WorkerAllocator::new(
                workers.clone(),
                Arc::new(quil_engine::test_support::TestProverRegistry::new()),
                OWNER.to_vec(),
            )),
            Arc::new(quil_engine::halt_state::HaltState::new()),
            frame,
            quil_engine::provers::proposer::Strategy::RewardGreedy,
        );
        lifecycle.hold_gone_shard_leaves_for_sync();
        lifecycle.set_sync_complete();
        lifecycle.set_prover_root_verified_frame(123);
        lifecycle.set_shards_store(Arc::new(TwoApps(apps)));
        let sizes: std::collections::HashMap<Vec<u8>, u64> =
            listed.iter().map(|f| (f.to_vec(), 4096)).collect();
        lifecycle.set_remote_shard_sizes(sizes.clone());
        lifecycle
            .evaluate(123, 1000, registry, workers.as_ref())
            .unwrap();
        lifecycle.set_remote_shard_sizes(sizes);
        lifecycle.current_shards(registry, 123)
    }

    /// The conditions `health` raises for `filter`.
    fn conditions_listing(
        health: &quil_rpc::health_conditions::HealthRegistry,
        filter: &[u8],
    ) -> Vec<quil_types::proto::diagnostics::ConditionKind> {
        health
            .snapshot()
            .conditions
            .iter()
            .filter(|c| c.shards.iter().any(|s| s.filter == filter))
            .map(|c| c.kind())
            .collect()
    }

    /// Serve this prover's shard info for `apps`, both of which it holds, to
    /// the health conditions twice a minute apart. Returns the details and
    /// the judged conditions.
    fn judge_served_shards(
        registry: &quil_engine::test_support::TestProverRegistry,
        view: &quil_engine::provers::lifecycle::CurrentShards,
        apps: [[u8; 32]; 2],
    ) -> (
        Vec<quil_types::consensus::ShardDetail>,
        quil_rpc::health_conditions::HealthRegistry,
    ) {
        use quil_types::proto::node::{
            GetShardInfoResponse, GlobalAppFrameHead, ShardProverCounts, ShardRewardInfo,
        };
        let (details, ..) = quil_engine::shard_info::get_shard_info(
            true,
            &OWNER,
            &apps.iter().map(|app| app.to_vec()).collect(),
            1000,
            123,
            &TwoApps(apps),
            registry,
            view,
            &|_: &[u8], _: &quil_types::store::ShardInfo| {
                Ok(vec![quil_engine::shard_info::ShardSizeEntry {
                    prefix: Vec::new(),
                    size: vec![0x10, 0x00],
                    data_shards: 1,
                    materialized_frame: 150,
                    latest_frame: 200,
                }])
            },
        )
        .unwrap();
        assert_eq!(details.len(), 2, "both allocated shards are rows");
        let response = GetShardInfoResponse {
            shards: details
                .iter()
                .map(|d| ShardRewardInfo {
                    filter: d.filter.clone(),
                    active_provers: d.active_provers,
                    latest_frame: d.latest_frame,
                    materialized_frame: d.materialized_frame,
                    shard_size: d.shard_size.to_signed_bytes_be(),
                    prover_counts: d.prover_counts.map(|c| ShardProverCounts {
                        active: c.active,
                        leaving: c.leaving,
                        ..Default::default()
                    }),
                    global_head: Some(GlobalAppFrameHead {
                        frame: 50,
                        global_frame: 10,
                        generation: 1,
                    }),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let health = std::sync::Mutex::new(quil_rpc::health_conditions::HealthRegistry::default());
        let t0 = 1_800_000_000_000;
        observe_served_shards(&health, &response, &details, t0);
        observe_served_shards(&health, &response, &details, t0 + 60_000);
        let mut health = health.into_inner().unwrap();
        health.evaluate(t0 + 60_000, &|_: &[u8]| None);
        (details, health)
    }

    /// A split leaves this prover's allocation on the parent until its leave
    /// completes. The parent is then no shard: its provers all leave and its
    /// head has ended, so no shard condition lists it, though it stays a row
    /// of the shard info. A current shard in the same state is listed.
    #[test]
    fn an_owned_split_parent_being_left_raises_no_shard_condition() {
        use quil_types::consensus::ProverStatus::{Active, Leaving};
        use quil_types::proto::diagnostics::ConditionKind;
        let (parent, current) = ([0x41u8; 32], [0x42u8; 32]);
        let child = quil_forest::encode_shard_bit_path(&parent, &[false]);
        let registry = holding(Leaving, &[&parent, &current], &[(&child, Active, 4)]);
        let view = settled_view(&registry, [parent, current], &[&child, &current]);
        let (_, health) = judge_served_shards(&registry, &view, [parent, current]);
        assert_eq!(
            conditions_listing(&health, &parent),
            [],
            "SPLIT-PARENT-READS-AS-FAULT"
        );
        assert_eq!(
            conditions_listing(&health, &current),
            [
                ConditionKind::PeerAppFramesUnchanged,
                ConditionKind::GlobalAppFramesBehind,
                ConditionKind::ShardHaltRisk,
                ConditionKind::PeerMaterializationLag,
            ],
            "CURRENT-SHARD-NOT-JUDGED"
        );
    }

    /// A merge moves only committee members, so a retired child keeps the
    /// allocations of provers that were joining or paused. They do not make
    /// the merged parent this prover serves a split-away one: it keeps its
    /// halt-risk condition, before the first archive list too.
    #[test]
    fn a_merged_parent_with_allocations_left_below_it_keeps_its_halt_risk() {
        use quil_types::consensus::ProverStatus::{Active, Joining, Paused};
        use quil_types::proto::diagnostics::ConditionKind;
        let (merged, other) = ([0x43u8; 32], [0x44u8; 32]);
        let retired = quil_forest::encode_shard_bit_path(&merged, &[false]);
        for left in [Joining, Paused] {
            let registry = holding(Active, &[&merged, &other], &[(&retired, left, 1)]);
            for listed in [&[&merged[..], &other[..]][..], &[]] {
                let view = settled_view(&registry, [merged, other], listed);
                let (details, health) = judge_served_shards(&registry, &view, [merged, other]);
                let row = details.iter().find(|d| d.filter == merged).unwrap();
                assert!(
                    !row.split_away
                        && conditions_listing(&health, &merged)
                            .contains(&ConditionKind::ShardHaltRisk),
                    "MERGED-PARENT-NOT-JUDGED: {left:?} left below it, {} shards listed",
                    listed.len()
                );
            }
        }
    }

    /// Two workers whose heads stopped 150 frames past the committed ones,
    /// one on a split-away parent and one on a current shard.
    struct StoppedWorkers {
        parent: [u8; 32],
        current: [u8; 32],
        view: quil_engine::provers::lifecycle::CurrentShards,
        health: std::sync::Mutex<quil_rpc::health_conditions::HealthRegistry>,
        now_ms: u64,
    }

    fn stopped_workers() -> StoppedWorkers {
        use quil_types::consensus::ProverStatus::Active;
        let (parent, current) = ([0x45u8; 32], [0x46u8; 32]);
        let child = quil_forest::encode_shard_bit_path(&parent, &[false]);
        let registry = holding(Active, &[&parent, &current], &[(&child, Active, 4)]);
        let view = settled_view(&registry, [parent, current], &[&child, &current]);
        let now_ms = 1_800_000_000_000;
        let workers = quil_engine::test_support::TestWorkerManager::new();
        for (core, filter) in [(1, parent), (2, current)] {
            workers.add_with_filter(core, filter.to_vec());
            workers.set_execution(
                core,
                &filter,
                quil_types::proto::node::WorkerExecution {
                    state: "serving".into(),
                    materialized_frame: Some(200),
                    observed_unix_ms: now_ms,
                    last_advance_unix_ms: now_ms - 3_600_000,
                    ..Default::default()
                },
            );
        }
        let entries = std::sync::RwLock::new(worker_entries(&workers));
        let mut health = quil_rpc::health_conditions::HealthRegistry::default();
        health.observe_workers(
            health_workers(&entries, &registry, &view, &OWNER, 123),
            now_ms,
        );
        StoppedWorkers {
            parent,
            current,
            view,
            health: std::sync::Mutex::new(health),
            now_ms,
        }
    }

    /// The frame sampler reads the committed head of every shard this prover
    /// holds. A split-away parent's has ended, so a worker still bound to it
    /// does not make GLOBAL read as behind.
    #[test]
    fn a_sampled_split_parent_head_does_not_read_as_behind() {
        use quil_types::proto::diagnostics::ConditionKind;
        let stopped = stopped_workers();
        let head = Some(quil_types::proto::node::GlobalAppFrameHead {
            frame: 50,
            global_frame: 10,
            generation: 1,
        });
        observe_sampled_heads(
            &stopped.health,
            &stopped.view,
            &[stopped.parent.to_vec(), stopped.current.to_vec()],
            &[head, head],
            stopped.now_ms,
        );
        let mut health = stopped.health.into_inner().unwrap();
        health.evaluate(stopped.now_ms, &|_: &[u8]| None);
        let behind = ConditionKind::GlobalAppFramesBehind;
        assert!(
            conditions_listing(&health, &stopped.current).contains(&behind),
            "a current shard's lag is listed"
        );
        assert!(
            !conditions_listing(&health, &stopped.parent).contains(&behind),
            "SAMPLED-SPLIT-PARENT-BEHIND"
        );
    }

    /// A worker still bound to a split-away parent stops advancing because
    /// the shard ended; one stopped on a current shard is a fault.
    #[test]
    fn a_worker_on_a_split_parent_does_not_read_as_stalled() {
        use quil_types::proto::diagnostics::ConditionKind;
        let stopped = stopped_workers();
        let mut health = stopped.health.into_inner().unwrap();
        health.evaluate(stopped.now_ms, &|_: &[u8]| None);
        let unchanged = ConditionKind::LocalAppFramesUnchanged;
        assert!(
            conditions_listing(&health, &stopped.current).contains(&unchanged),
            "a stopped worker on a current shard is listed"
        );
        assert!(
            !conditions_listing(&health, &stopped.parent).contains(&unchanged),
            "SPLIT-PARENT-WORKER-STALLED"
        );
    }

    /// The expected waits read the head this node serves and its committed
    /// GLOBAL state: a GLOBAL state sync that installed some of its chunks
    /// but not the last reads as installing until the last one is in.
    #[test]
    fn the_expected_waits_read_the_served_head_and_a_global_sync() {
        use quil_execution::global_schema::GLOBAL_INTRINSIC_ADDRESS;
        use quil_hypergraph::testing::{CrdtTreeReader, MemStore, StubProver};
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(StubProver),
        ));
        crdt.set_forest(quil_forest::Forest::new(db.inner()));
        let head = std::sync::atomic::AtomicU64::new(712);
        let observed = health_global(&head, &crdt);
        assert_eq!(
            (
                observed.head_frame,
                observed.epoch_length,
                observed.sync_installing
            ),
            (
                712,
                quil_types::consensus::epoch_length_frames(),
                Some(false)
            )
        );

        let archive = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(MemStore::new()),
            Arc::new(StubProver),
        ));
        for byte in 1..=2u8 {
            let location = quil_hypergraph::Location {
                app_address: GLOBAL_INTRINSIC_ADDRESS,
                data_address: [byte; 32],
            };
            archive.add_vertex(&location, &[byte; 48]).unwrap();
        }
        archive.commit(1).unwrap();
        let (version, root) = archive
            .serve_forest_head(&GLOBAL_INTRINSIC_ADDRESS, 0)
            .unwrap();
        let reader = CrdtTreeReader {
            source: archive,
            shard_id: GLOBAL_INTRINSIC_ADDRESS.to_vec(),
            phase: 0,
        };
        let mut plan = crdt
            .prepare_phase_sync(
                &reader,
                version,
                &GLOBAL_INTRINSIC_ADDRESS,
                0,
                &[],
                Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
                None,
            )
            .unwrap();
        assert_eq!(plan.remaining().len(), 2);
        let byte = plan.remaining()[0].0[0];
        crdt.apply_sync_chunk(&mut plan, &[vec![byte; 48]]).unwrap();
        assert_eq!(
            health_global(&head, &crdt).sync_installing,
            Some(true),
            "between a sync's chunks"
        );
        let byte = plan.remaining()[0].0[0];
        crdt.apply_sync_chunk(&mut plan, &[vec![byte; 48]]).unwrap();
        assert_eq!(crdt.finish_phase_sync(&plan).unwrap(), root);
        assert_eq!(
            health_global(&head, &crdt).sync_installing,
            Some(false),
            "the last chunk is in"
        );
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::shard_paths_cover_application;

    #[test]
    fn a_stalled_engine_does_not_pin_the_mint_claim_anchor() {
        use super::claim_anchor;
        assert_eq!(
            claim_anchor(
                &[
                    None,
                    Some(1293),
                    Some(1292),
                    Some(1293),
                    Some(1180),
                    Some(1261)
                ],
                1297
            ),
            Some(1292),
            "LIVE-ANCHOR: the live run, two stalled engines are left out"
        );
        assert_eq!(
            claim_anchor(&[Some(100), Some(97)], 104),
            Some(97),
            "engines keeping up: the least"
        );
        assert_eq!(
            claim_anchor(&[Some(100), Some(97)], 0),
            Some(97),
            "no GLOBAL head yet: judged against the freshest engine"
        );
        assert_eq!(
            claim_anchor(&[Some(100), Some(93)], 95),
            Some(93),
            "a GLOBAL view trailing the engines: judged against the freshest"
        );
        assert_eq!(claim_anchor(&[None, Some(0)], 1300), None);
    }

    #[test]
    fn engines_all_behind_the_head_yield_to_the_head_minus_the_lag() {
        use super::claim_anchor;
        // The mainnet case: no QUIL engine materialized for many frames, so
        // every anchor trails the head by far more than the lag. Their own
        // least anchor would hold the cap there until one materializes.
        let cap = claim_anchor(&[Some(5180), Some(5181), None], 5300);
        assert!(
            cap.is_none(),
            "STALE-CAP: engines {} behind the head still set the claim cap {cap:?}",
            5300 - 5181
        );
        // One within the lag of the head is live; the stale one is left out.
        assert_eq!(claim_anchor(&[Some(5180), Some(5292)], 5300), Some(5292));
        // A remote worker's single anchor is judged the same way.
        assert_eq!(claim_anchor(&[Some(5291)], 5300), None);
    }

    #[test]
    fn a_node_whose_quil_engines_lag_the_head_offers_near_the_head() {
        use super::claim_anchor;
        let lag = quil_execution::token_intrinsic::constants::MINT_CLAIM_CITATION_LAG;
        // One node's eight QUIL engines over 15 minutes, as (engine, anchor)
        // for those reporting one, with the GLOBAL head interpolated between
        // its two readings: five engines sync and never materialize, two
        // trail by hundreds of frames, and one materializes once near the
        // head and stops.
        type View = (&'static str, &'static [(usize, u64)], u64);
        let views: [View; 6] = [
            ("12:29:04", &[(2, 1027583), (7, 1026253)], 1027865),
            ("12:32:25", &[(2, 1027584), (7, 1026253)], 1027883),
            (
                "12:33:00",
                &[(1, 1027881), (2, 1027584), (7, 1026254)],
                1027886,
            ),
            (
                "12:33:25",
                &[(1, 1027881), (2, 1027603), (7, 1026267)],
                1027889,
            ),
            (
                "12:38:25",
                &[(1, 1027881), (2, 1027603), (7, 1026268)],
                1027916,
            ),
            (
                "12:44:05",
                &[(1, 1027881), (2, 1027603), (7, 1026269)],
                1027947,
            ),
        ];
        for (at, reported, head) in views {
            let mut anchors = [None; 8];
            for &(engine, anchor) in reported {
                anchors[engine] = Some(anchor);
            }
            // `claim_cap` takes the head less the lag when no engine keeps up.
            let cap = claim_anchor(&anchors, head).unwrap_or(head - lag);
            assert!(
                cap >= head - lag,
                "STALE-CAP at {at}: cap {cap} is {} frames behind head {head}",
                head - cap
            );
            // Above the head less the lag only at an anchor a shard certified.
            assert!(
                cap <= head && (cap == head - lag || anchors.contains(&Some(cap))),
                "cap {cap} at {at} is no certified anchor (head {head})"
            );
        }
    }

    #[test]
    fn coverage_requires_the_whole_application() {
        let b = |s: &str| s.chars().map(|c| c == '1').collect::<Vec<bool>>();
        assert!(
            shard_paths_cover_application(&[b("")]),
            "the root covers everything"
        );
        assert!(shard_paths_cover_application(&[b("0"), b("1")]));
        assert!(
            shard_paths_cover_application(&[b("00"), b("01"), b("1")]),
            "a deep split with its spine"
        );
        assert!(shard_paths_cover_application(&[
            b("0000"),
            b("0001"),
            b("001"),
            b("01"),
            b("1")
        ]));
        assert!(
            !shard_paths_cover_application(&[b("0")]),
            "one child of a split is partial"
        );
        assert!(
            !shard_paths_cover_application(&[b("00"), b("1")]),
            "a missing sibling is partial"
        );
        assert!(!shard_paths_cover_application(&[]));
    }
}

#[cfg(test)]
mod composite_scan_tests {
    use super::*;

    /// A scan over several stores lives as long as the first snapshot
    /// released, and not at all once a store dropped its own.
    #[test]
    fn a_composite_scan_remains_as_long_as_its_shortest_store() {
        let minutes = |minutes: u64| std::time::Duration::from_secs(minutes * 60);
        let sources: Vec<_> = (0..2).map(|n| (vec![n], store())).collect();
        let mut stores: Vec<_> = sources
            .iter()
            .map(|(filter, crdt)| {
                let view = crdt.acquire_or_capture_scan_snapshot(None).unwrap();
                (filter.clone(), view.unwrap().scan_id.unwrap())
            })
            .collect();
        let now = std::time::Instant::now();
        let scan = |stores, created| CompositeScan {
            stores,
            root_record: None,
            change_sources: None,
            created,
            used: now,
            pages: 0,
        };
        let left = composite_scan_remaining(&scan(stores.clone(), now), &sources).unwrap();
        assert!(left > SCAN_MAX_AGE - minutes(1) && left < SCAN_MAX_AGE);
        let older = scan(stores.clone(), now - minutes(20));
        let left = composite_scan_remaining(&older, &sources).unwrap();
        assert!(
            left > SCAN_MAX_AGE - minutes(21) && left <= SCAN_MAX_AGE - minutes(20),
            "an old scan has {left:?} left"
        );
        stores[1].1 = [9; 32];
        assert_eq!(composite_scan_remaining(&scan(stores, now), &sources), None);
    }

    #[test]
    fn a_full_composite_scan_table_rejects_before_worker_capture() {
        use std::time::Duration;

        let domain = [3; 32];
        let source = store();
        let sources = vec![(
            quil_forest::encode_shard_bit_path(&domain, &[]),
            source.clone(),
        )];
        let scans = parking_lot::Mutex::new(std::collections::HashMap::new());
        let now = std::time::Instant::now();
        {
            let mut table = scans.lock();
            for index in 0..MAX_COMPOSITE_SCANS {
                let mut id = [0; 32];
                id[0] = index as u8;
                table.insert(
                    id,
                    CompositeScan {
                        stores: Vec::new(),
                        root_record: None,
                        change_sources: None,
                        created: now,
                        used: now,
                        pages: 0,
                    },
                );
            }
        }
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let guard = source.lock_forest_writes();
            scope.spawn(|| {
                result_tx
                    .send(composite_page_with_coin_domain(
                        &scans,
                        &sources,
                        None,
                        None,
                        Some(&domain),
                        |_, _, _| {
                            Ok(StorePage::<u8> {
                                entries: Vec::new(),
                                cursor: None,
                                has_more: false,
                                root_record: None,
                            })
                        },
                    ))
                    .unwrap();
            });
            let early = result_rx.recv_timeout(Duration::from_secs(2));
            drop(guard);
            assert!(matches!(
                early.expect("a full table must reject before worker capture"),
                Err(quil_types::error::QuilError::ExecutionUnavailable(_))
            ));
        });
    }

    #[test]
    fn a_worker_capture_does_not_hold_the_composite_scan_table() {
        use std::time::Duration;

        let domain = [3; 32];
        let source = store();
        let sources = vec![(
            quil_forest::encode_shard_bit_path(&domain, &[]),
            source.clone(),
        )];
        let scans = parking_lot::Mutex::new(std::collections::HashMap::new());
        let (asked_tx, asked_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let guard = source.lock_forest_writes();
            scope.spawn(|| {
                asked_tx.send(()).unwrap();
                composite_page_with_coin_domain(
                    &scans,
                    &sources,
                    None,
                    None,
                    Some(&domain),
                    |_, _, _| {
                        Ok(StorePage::<u8> {
                            entries: Vec::new(),
                            cursor: None,
                            has_more: false,
                            root_record: None,
                        })
                    },
                )
                .unwrap();
            });
            asked_rx.recv().unwrap();
            std::thread::sleep(Duration::from_millis(500));
            let table_available = scans.try_lock().is_some();
            drop(guard);
            assert!(
                table_available,
                "worker capture must not hold the composite scan table"
            );
        });
    }

    #[cfg(feature = "confidential-tokens")]
    fn wallet_worker() -> super::super::worker_manager::WorkerAppState {
        let db = Arc::new(quil_store::RocksDb::open_in_memory_with_coin_changes(true).unwrap());
        let hg = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            hg.clone(),
            Arc::new(quil_tries::ShaInclusionProver),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        super::super::worker_manager::WorkerAppState {
            db,
            hg_store: hg,
            crdt,
            witness_index: Arc::new(std::sync::OnceLock::new()),
        }
    }

    #[cfg(feature = "confidential-tokens")]
    fn wallet_provider(
        workers: Vec<(Vec<u8>, super::super::worker_manager::WorkerAppState)>,
        archive_mode: bool,
    ) -> (quil_lifecycle::Supervisor<anyhow::Error>, CrdtCoinWitness) {
        let own = wallet_worker();
        let supervisor = quil_lifecycle::Supervisor::<anyhow::Error>::new();
        let spawner = supervisor.detached_spawner();
        let provider = CrdtCoinWitness {
            crdt: own.crdt.clone(),
            clock: Arc::new(quil_store::RocksClockStore::new(own.db.inner())),
            network: 0,
            coin_feed_issuer: [2; 32],
            archive_mode,
            witness_index: Arc::new(crate::witness_index::NodeWitnessIndex::new(
                own.db.clone(),
                own.crdt.clone(),
                0,
                spawner.clone(),
            )),
            legacy_index: None,
            shard_anchor: Arc::new(|| None),
            spawner,
            worker_app_states: Arc::new(parking_lot::RwLock::new(workers.into_iter().collect())),
            composite_scans: parking_lot::Mutex::new(std::collections::HashMap::new()),
        };
        (supervisor, provider)
    }

    #[cfg(feature = "confidential-tokens")]
    fn wallet_coin(
        worker: &super::super::worker_manager::WorkerAppState,
        domain: &[u8; 32],
    ) -> [u8; 32] {
        use quil_lattice_ct::confidential::{
            relation::membership::IDENTITY_BYTES,
            transfer::{parameter_context, Output},
            AmountOpening, CommitmentKey,
        };
        let network = quil_execution::token_intrinsic::state::network_identifier(0);
        let context = parameter_context(&network, domain);
        let output = Output {
            owner: [3; IDENTITY_BYTES],
            memo: [4; 1115],
            commitment: CommitmentKey::derive(&context)
                .commit(5, &AmountOpening::from_seed(&context, &[6; 32])),
        };
        let (address, tree) =
            quil_execution::token_intrinsic::state::create_coin(&context, 7, &output, 0).unwrap();
        let shard = quil_hypergraph::addressing::shard_key_for_location(
            &quil_hypergraph::addressing::Location {
                app_address: *domain,
                data_address: address,
            },
        );
        let txn = worker.hg_store.new_transaction(false).unwrap();
        worker
            .hg_store
            .save_vertex_underlying_versioned(
                txn.as_ref(),
                "vertex",
                "adds",
                &shard,
                &[domain.as_slice(), address.as_slice()].concat(),
                &quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
                7,
            )
            .unwrap();
        txn.commit().unwrap();
        address
    }

    #[cfg(feature = "confidential-tokens")]
    #[tokio::test]
    async fn a_coin_bootstrap_rejects_sources_lost_after_the_coverage_check() {
        use quil_types::proto::node::{self, node_service_server::NodeService};
        let domain = [3; 32];
        let cases = [
            (vec![vec![false], vec![true]], vec![0]),
            (vec![vec![false], vec![true]], vec![0, 1]),
            (
                vec![
                    vec![false, false],
                    vec![false, true],
                    vec![true, false],
                    vec![true, true],
                ],
                vec![0, 2],
            ),
        ];
        for (paths, removed) in cases {
            let workers: Vec<_> = paths
                .iter()
                .map(|bits| {
                    (
                        quil_forest::encode_shard_bit_path(&domain, bits),
                        wallet_worker(),
                    )
                })
                .collect();
            let missing_coin = wallet_coin(&workers[0].1, &domain);
            assert!(shard_range(&workers[0].0).unwrap().0.covers(&missing_coin));
            let (_supervisor, provider) = wallet_provider(workers.clone(), false);
            let states = provider.worker_app_states.clone();
            let filters: Vec<_> = removed.iter().map(|i| workers[*i].0.clone()).collect();
            let server = quil_rpc::NodeRpcServer::new()
                .with_coin_witness_provider(Arc::new(provider))
                .with_application_coverage(Arc::new(move |_| {
                    let paths = states
                        .read()
                        .keys()
                        .map(|filter| {
                            quil_forest::decode_shard_filter_or_root(filter, 32)
                                .unwrap()
                                .1
                        })
                        .collect::<Vec<_>>();
                    let covered = shard_paths_cover_application(&paths);
                    // A worker can exit after admission and before the queued read runs.
                    for filter in &filters {
                        states.write().remove(filter);
                    }
                    covered
                }));
            let result = NodeService::list_coins(
                &server,
                tonic::Request::new(node::ListCoinsRequest {
                    domain: domain.to_vec(),
                    snapshot_id: Vec::new(),
                    after: Vec::new(),
                    max_coins: 8,
                }),
            )
            .await;
            assert_eq!(
                result
                    .expect_err("a partial domain cannot issue a successful bootstrap")
                    .code(),
                tonic::Code::Unavailable
            );
        }
    }

    #[cfg(feature = "confidential-tokens")]
    #[test]
    fn a_coin_bootstrap_keeps_the_existing_master_store_fallbacks() {
        use quil_types::store::CoinWitnessProvider;
        for (domain, archive, metadata) in [
            ([3; 32], true, false),
            ([0xff; 32], false, false),
            ([4; 32], false, true),
        ] {
            let (_supervisor, provider) = wallet_provider(Vec::new(), archive);
            if metadata {
                let state =
                    quil_execution::hypergraph_state::HypergraphState::new(provider.crdt.clone());
                let disc = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
                state
                    .set(
                        &domain,
                        &quil_execution::hypergraph_state::HYPERGRAPH_METADATA_ADDRESS,
                        &disc,
                        0,
                        vec![1],
                    )
                    .unwrap();
                state.commit().unwrap();
                state.abort();
                provider.crdt.commit(1).unwrap();
            }
            let page = provider.coin_page(&domain, None, None).unwrap().unwrap();
            assert!(page.coins.is_empty() && !page.has_more);
            assert!(!page.change_cursor.is_empty());
        }
    }

    #[test]
    fn a_coin_scan_never_passes_an_out_of_range_cursor_to_the_next_worker() {
        let domain = [3; 32];
        let paths = [
            vec![false, false, false],
            vec![false, false, true],
            vec![false, true],
            vec![true],
        ];
        let sources: Vec<_> = paths
            .iter()
            .map(|bits| (quil_forest::encode_shard_bit_path(&domain, bits), store()))
            .collect();
        let low = sources[0].0.clone();
        let high = sources[1].0.clone();
        let read = |filter: &[u8],
                    _: &dyn quil_types::store::SnapshotReadable,
                    after: Option<&[u8; 32]>| {
            // The first worker retains copies of nine rows from before a split.
            // Eight-row paging can therefore stop beyond its owned range.
            let rows = if filter == low.as_slice() {
                std::iter::once(address(1, 1))
                    .chain((1..=9).map(|i| address(0x20, i)))
                    .collect()
            } else if filter == high.as_slice() {
                vec![address(0x20, 2)]
            } else {
                Vec::new()
            };
            let remaining: Vec<_> = rows
                .into_iter()
                .filter(|a| after.is_none_or(|after| a > after))
                .collect();
            let entries: Vec<_> = remaining.iter().take(8).map(|a| (*a, ())).collect();
            Ok(StorePage {
                cursor: entries.last().map(|(a, _)| *a),
                entries,
                has_more: remaining.len() > 8,
                root_record: Some(vec![1]),
            })
        };
        let scans = parking_lot::Mutex::new(std::collections::HashMap::new());
        let (id, _, entries, cursor, more) =
            composite_page_with_coin_domain(&scans, &sources, None, None, Some(&domain), &read)
                .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(more);
        assert_eq!(
            cursor,
            Some(shard_range(&low).unwrap().1),
            "a source cursor cannot skip another source's rows"
        );
        let (_, _, entries, _, _) = composite_page_with_coin_domain(
            &scans,
            &sources,
            Some(&id),
            cursor.as_ref(),
            Some(&domain),
            &read,
        )
        .unwrap();
        assert_eq!(entries, vec![(address(0x20, 2), ())]);
    }

    #[cfg(feature = "confidential-tokens")]
    #[tokio::test]
    async fn a_composite_bootstrap_keeps_late_coins_after_a_finished_sources_snapshot_expires() {
        use quil_types::store::CoinWitnessProvider;
        let domain = [3; 32];
        let (low, high) = (wallet_worker(), wallet_worker());
        let (_supervisor, provider) = wallet_provider(
            vec![
                (
                    quil_forest::encode_shard_bit_path(&domain, &[false]),
                    low.clone(),
                ),
                (quil_forest::encode_shard_bit_path(&domain, &[true]), high),
            ],
            false,
        );
        let first = provider.coin_page(&domain, None, None).unwrap().unwrap();
        assert!(first.coins.is_empty() && !first.has_more);
        assert!(!first.change_cursor.is_empty());

        let address = wallet_coin(&low, &domain);
        low.crdt.close_snapshots();
        let cursor = provider
            .composite_coin_snapshot_cursor(
                &domain,
                &first.snapshot_id,
                &provider.coin_scan_sources(&domain).unwrap(),
            )
            .unwrap();
        assert_eq!(
            cursor, first.change_cursor,
            "bootstrap must not advance to the live tail"
        );
        let changes = provider.coin_changes(&domain, &cursor, 8).unwrap().unwrap();
        assert!(!changes.reset);
        assert_eq!(changes.coins.len(), 1);
        assert_eq!(
            (changes.coins[0].address, changes.coins[0].frame_number),
            (address, 7)
        );
    }

    #[cfg(feature = "confidential-tokens")]
    #[test]
    fn a_composite_rootless_prefix_uses_a_later_workers_retained_root() {
        use quil_execution::{
            hypergraph_state::{vertex_adds_discriminator, HypergraphState},
            token_intrinsic::{
                escrow::StoredEscrow,
                roots,
                state::{network_identifier, SnapshotLimits},
            },
        };
        use quil_lattice_ct::confidential::{
            memo::EscrowRecoveryMemo,
            pending_claim::EscrowPolicy,
            relation::membership::IDENTITY_BYTES,
            transfer::{parameter_context, Output},
            AmountOpening, CommitmentKey,
        };
        use quil_types::store::CoinWitnessProvider;

        let domain = [3; 32];
        let network = network_identifier(0);
        let low_filter = quil_forest::encode_shard_bit_path(&domain, &[false]);
        let high_filter = quil_forest::encode_shard_bit_path(&domain, &[true]);
        let (low, high) = (wallet_worker(), wallet_worker());
        let low_state = HypergraphState::new(low.crdt.clone());
        let context = parameter_context(&network, &domain);
        let output = Output {
            owner: [3; IDENTITY_BYTES],
            commitment: CommitmentKey::derive(&context)
                .commit(5, &AmountOpening::from_seed(&context, &[4; 32])),
            memo: [0; 1115],
        };
        let mut escrow = StoredEscrow {
            frame_number: 73,
            output,
            policy: EscrowPolicy {
                recipient: [6; 897],
                refund: [7; 897],
                refund_after_global_frame: 100,
            },
            refund_recovery: EscrowRecoveryMemo {
                owner: [8; IDENTITY_BYTES],
                ciphertext: [9; 1115],
            },
        };
        let disc = vertex_adds_discriminator().unwrap();
        let range = shard_range(&low_filter).unwrap().0;
        let mut addresses = std::collections::BTreeSet::new();
        for frame in 100..500 {
            escrow.policy.refund_after_global_frame = frame;
            let (address, blob) = escrow.encode(&context).unwrap();
            if range.covers(&address) && addresses.insert(address) {
                low_state.set(&domain, &address, &disc, 0, blob).unwrap();
                if addresses.len() == 65 {
                    break;
                }
            }
        }
        assert_eq!(addresses.len(), 65);
        low_state.commit().unwrap();
        low_state.abort();
        low.crdt.commit(1).unwrap();

        let high_state = HypergraphState::new(high.crdt.clone());
        let root = roots::refresh_root(
            &high_state,
            &network,
            &domain,
            SnapshotLimits {
                max_coins: 8,
                max_depth: 32,
                max_nodes: 1 << 12,
            },
        )
        .unwrap();
        high_state.commit().unwrap();
        high_state.abort();
        high.crdt.commit(1).unwrap();
        let expected = root.encode().unwrap().to_vec();

        let (_supervisor, provider) =
            wallet_provider(vec![(low_filter, low), (high_filter, high)], false);
        let first = provider.coin_page(&domain, None, None).unwrap().unwrap();
        assert!(first.coins.is_empty() && first.has_more);
        assert_eq!(first.root_record, expected);
        let mut cursor = first.cursor;
        for _ in 0..20 {
            let page = provider
                .coin_page(&domain, Some(&first.snapshot_id), cursor.as_ref())
                .unwrap()
                .unwrap();
            assert_eq!(page.root_record, expected);
            assert!(page.coins.is_empty());
            if !page.has_more {
                return;
            }
            cursor = page.cursor;
        }
        panic!("the rootless prefix did not finish");
    }

    #[cfg(feature = "confidential-tokens")]
    #[test]
    fn an_empty_rootless_worker_finishes_a_coin_continuation() {
        let domain = [3; 32];
        let network = quil_execution::token_intrinsic::state::network_identifier(0);
        let low = quil_forest::encode_shard_bit_path(&domain, &[false]);
        let high = quil_forest::encode_shard_bit_path(&domain, &[true]);
        let sources = vec![(low.clone(), store()), (high, store())];
        let scans = parking_lot::Mutex::new(std::collections::HashMap::new());
        let read = |filter: &[u8],
                    snapshot: &dyn quil_types::store::SnapshotReadable,
                    after: Option<&[u8; 32]>| {
            if filter == low.as_slice() {
                return Ok(StorePage {
                    entries: vec![([1; 32], ())],
                    cursor: Some([1; 32]),
                    has_more: false,
                    root_record: Some(vec![1]),
                });
            }
            let page = coin_store_page(snapshot, &network, &domain, after)?;
            Ok(StorePage {
                entries: page.entries.into_iter().map(|(a, _)| (a, ())).collect(),
                cursor: page.cursor,
                has_more: page.has_more,
                root_record: page.root_record,
            })
        };
        let (id, _, entries, cursor, more) =
            composite_page(&scans, sources.clone(), None, None, &read).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(more);
        let (_, _, entries, _, more) =
            composite_page(&scans, sources, Some(&id), cursor.as_ref(), &read).unwrap();
        assert!(entries.is_empty() && !more);
    }

    #[test]
    fn a_generic_composite_scan_does_not_apply_the_coin_sync_gate() {
        let domain = [3; 32];
        let left = store();
        let right = store();
        let mut key = b"quil/forest-sync/incomplete/v1/".to_vec();
        key.extend_from_slice(&32u16.to_be_bytes());
        key.extend_from_slice(&domain);
        left.forest_store().unwrap().put(key, [0, 0, 0]).unwrap();
        let local = vec![
            (quil_forest::encode_shard_bit_path(&domain, &[false]), left),
            (quil_forest::encode_shard_bit_path(&domain, &[true]), right),
        ];
        let scans = parking_lot::Mutex::new(std::collections::HashMap::new());
        let result = composite_page(&scans, local, None, None, |_, _, _| {
            Ok(StorePage::<u8> {
                entries: Vec::new(),
                cursor: None,
                has_more: false,
                root_record: None,
            })
        });
        assert!(
            result.is_ok(),
            "the shared escrow path must not inherit a Coin-only gate"
        );
    }

    #[test]
    fn composite_snapshot_identity_binds_the_application_and_filter_layout() {
        let scans = parking_lot::Mutex::new(std::collections::HashMap::new());
        let left = store();
        let right = store();
        let mut ids = Vec::new();
        for domain in [[1; 32], [2; 32]] {
            let local = vec![
                (
                    quil_forest::encode_shard_bit_path(&domain, &[false]),
                    left.clone(),
                ),
                (
                    quil_forest::encode_shard_bit_path(&domain, &[true]),
                    right.clone(),
                ),
            ];
            let (id, _, _, _, _) = composite_page(&scans, local, None, None, |_, _, _| {
                Ok(StorePage::<u8> {
                    entries: Vec::new(),
                    cursor: None,
                    has_more: false,
                    root_record: None,
                })
            })
            .expect("each application has an independent composite snapshot");
            ids.push(id);
        }
        assert_ne!(ids[0], ids[1]);
    }

    fn store() -> Arc<quil_hypergraph::HypergraphCrdt> {
        let db: &'static quil_store::RocksDb = Box::leak(Box::new(
            quil_store::RocksDb::open_in_memory_with_coin_changes(true).unwrap(),
        ));
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_tries::ShaInclusionProver),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        crdt
    }

    fn address(first: u8, last: u8) -> [u8; 32] {
        let mut a = [0u8; 32];
        a[0] = first;
        a[31] = last;
        a
    }

    /// A wallet scan over an application this node holds in two worker stores
    /// is the two stores' scans concatenated in address order, under one
    /// identity and one root, with each address reported only by its owner.
    #[test]
    fn a_scan_spans_worker_stores_in_address_order_under_one_identity() {
        let app = [0x11u8; 32];
        let low = quil_forest::encode_shard_bit_path(&app, &[false]);
        let high = quil_forest::encode_shard_bit_path(&app, &[true]);
        assert_eq!(shard_range(&low).unwrap().1[0], 0x7f);
        assert_eq!(shard_range(&high).unwrap().1, [0xff; 32]);
        assert_eq!(shard_range(&app).unwrap().1, [0xff; 32]);

        // Two entries per page. The low store also holds a record from before
        // the split that now belongs to the high store.
        let contents = |filter: &[u8]| -> Vec<[u8; 32]> {
            if filter == low.as_slice() {
                vec![
                    address(0x01, 1),
                    address(0x01, 2),
                    address(0x20, 3),
                    address(0x90, 9),
                ]
            } else {
                vec![address(0x80, 4), address(0x90, 9), address(0xf0, 5)]
            }
        };
        let low_for_scan = low.clone();
        let scan_store = move |filter: &[u8],
                               _: &dyn quil_types::store::SnapshotReadable,
                               after: Option<&[u8; 32]>| {
            let rest: Vec<_> = contents(filter)
                .into_iter()
                .filter(|a| after.is_none_or(|after| a > after))
                .collect();
            let page: Vec<_> = rest.iter().take(2).map(|a| (*a, a[31])).collect();
            Ok(StorePage {
                cursor: page.last().map(|(a, _)| *a),
                has_more: rest.len() > 2,
                entries: page,
                root_record: Some(if filter == low_for_scan.as_slice() {
                    vec![0xaa]
                } else {
                    vec![0xbb]
                }),
            })
        };
        let scans = parking_lot::Mutex::new(std::collections::HashMap::new());
        // Handed over in the "wrong" order: range order must not depend on it.
        let stores = vec![(high.clone(), store()), (low.clone(), store())];

        let mut seen = Vec::new();
        let (mut id, mut after, mut pages) = (None, None, 0);
        loop {
            let (scan, root, entries, cursor, has_more) = composite_page(
                &scans,
                stores.clone(),
                id.as_ref(),
                after.as_ref(),
                &scan_store,
            )
            .unwrap();
            assert_eq!(
                *id.get_or_insert(scan),
                scan,
                "one identity for the whole scan"
            );
            assert_eq!(
                root,
                Some(vec![0xaa]),
                "every page advertises the first page's root"
            );
            assert!(entries
                .iter()
                .all(|(a, _)| after.is_none_or(|after| *a > after)
                    && cursor.is_some_and(|c| *a <= c)));
            seen.extend(entries.into_iter().map(|(_, value)| value));
            pages += 1;
            assert!(pages < 10, "the scan must terminate");
            if !has_more {
                break;
            }
            assert!(cursor > after, "a continued scan always advances");
            after = cursor;
        }
        assert_eq!(
            seen,
            vec![1, 2, 3, 4, 9, 5],
            "ascending, and 0x90… only from the store that owns it"
        );

        // A continuation needs the scan it belongs to, and the same store set.
        assert!(composite_page(&scans, stores.clone(), Some(&[9; 32]), None, &scan_store).is_err());
        let other = vec![
            (high, store()),
            (
                quil_forest::encode_shard_bit_path(&app, &[false, true]),
                store(),
            ),
        ];
        assert!(composite_page(&scans, other, id.as_ref(), None, &scan_store).is_err());
    }

    /// A scan lives on while it is paged, within its maximum age, and is
    /// dropped once nobody has paged it for the stores' idle time.
    #[test]
    fn a_composite_scan_lives_while_paged_and_expires_when_idle() {
        let app = [0x11u8; 32];
        let low = quil_forest::encode_shard_bit_path(&app, &[false]);
        let high = quil_forest::encode_shard_bit_path(&app, &[true]);
        let scan_store =
            |_: &[u8], _: &dyn quil_types::store::SnapshotReadable, after: Option<&[u8; 32]>| {
                let next = after.map_or(1, |a| a[31] + 1);
                Ok(StorePage {
                    entries: vec![(address(0x01, next), next)],
                    cursor: Some(address(0x01, next)),
                    has_more: true,
                    root_record: Some(vec![0xaa]),
                })
            };
        let scans = parking_lot::Mutex::new(std::collections::HashMap::new());
        let stores = vec![(low, store()), (high, store())];
        let (id, _, _, mut after, _) =
            composite_page(&scans, stores.clone(), None, None, &scan_store).unwrap();
        let idle_for = |idle: std::time::Duration| {
            scans.lock().get_mut(&id).unwrap().used = std::time::Instant::now() - idle;
        };
        idle_for(COMPOSITE_SCAN_IDLE - std::time::Duration::from_secs(5));
        let (_, _, entries, cursor, _) = composite_page(
            &scans,
            stores.clone(),
            Some(&id),
            after.as_ref(),
            &scan_store,
        )
        .unwrap();
        assert_eq!(entries, vec![(address(0x01, 2), 2)]);
        assert!(
            scans.lock()[&id].used.elapsed() < std::time::Duration::from_secs(60),
            "a page keeps the scan alive"
        );
        after = cursor;
        idle_for(COMPOSITE_SCAN_IDLE);
        assert!(composite_page(&scans, stores, Some(&id), after.as_ref(), &scan_store).is_err());
        assert!(scans.lock().is_empty(), "an idle scan is dropped");
    }

    /// A client paging a scan more often than the idle time does not keep it
    /// past [`SCAN_MAX_AGE`], as no store keeps a scan snapshot past it:
    /// continuing it then reports the scan expired, and it is dropped.
    #[test]
    fn a_composite_scan_paged_within_the_idle_time_expires_at_its_maximum_age() {
        let app = [0x11u8; 32];
        let low = quil_forest::encode_shard_bit_path(&app, &[false]);
        let high = quil_forest::encode_shard_bit_path(&app, &[true]);
        let scan_store =
            |_: &[u8], _: &dyn quil_types::store::SnapshotReadable, after: Option<&[u8; 32]>| {
                let next = after.map_or(1, |a| a[31] + 1);
                Ok(StorePage {
                    entries: vec![(address(0x01, next), next)],
                    cursor: Some(address(0x01, next)),
                    has_more: true,
                    root_record: Some(vec![0xaa]),
                })
            };
        let scans = parking_lot::Mutex::new(std::collections::HashMap::new());
        let stores = vec![(low, store()), (high, store())];
        let (id, _, _, mut after, _) =
            composite_page(&scans, stores.clone(), None, None, &scan_store).unwrap();
        // Move the scan's clocks back by `by`, as if `by` had passed.
        let elapse = |by: std::time::Duration| {
            let mut scans = scans.lock();
            let scan = scans.get_mut(&id).unwrap();
            scan.created -= by;
            scan.used -= by;
        };
        let page_every = COMPOSITE_SCAN_IDLE - std::time::Duration::from_secs(1);
        let mut paged = std::time::Duration::ZERO;
        while paged + page_every < SCAN_MAX_AGE {
            elapse(page_every);
            paged += page_every;
            let (_, _, _, cursor, _) = composite_page(
                &scans,
                stores.clone(),
                Some(&id),
                after.as_ref(),
                &scan_store,
            )
            .unwrap_or_else(|e| panic!("paged for {paged:?}, under the maximum age: {e}"));
            after = cursor;
        }
        elapse(page_every);
        let paged = paged + page_every;
        let result = composite_page(&scans, stores, Some(&id), after.as_ref(), &scan_store);
        assert!(
            matches!(
                result,
                Err(quil_types::error::QuilError::NotFound(ref m)) if m.contains("expired")
            ),
            "a scan paged every {}s for {}s is still served",
            page_every.as_secs(),
            paged.as_secs()
        );
        assert!(scans.lock().is_empty(), "an expired scan is dropped");
    }

    /// A long scan keeps the snapshots of the stores it has still to reach:
    /// each page touches them, so newer scans of such a store do not crowd
    /// its snapshot out before the scan gets there.
    #[test]
    fn a_long_scan_keeps_the_stores_it_has_still_to_reach() {
        use quil_hypergraph::snapshot::MAX_SCAN_GENERATIONS;
        let app = [0x11u8; 32];
        let low = quil_forest::encode_shard_bit_path(&app, &[false]);
        let high = quil_forest::encode_shard_bit_path(&app, &[true]);
        // The low store lists one record a page, for more pages than a store
        // keeps scan snapshots; the high store holds one record.
        let records: u8 = 128;
        assert!(usize::from(records) > MAX_SCAN_GENERATIONS);
        let low_for_scan = low.clone();
        let scan_store = move |filter: &[u8],
                               _: &dyn quil_types::store::SnapshotReadable,
                               after: Option<&[u8; 32]>| {
            let (first, count) = if filter == low_for_scan.as_slice() {
                (0x01, records)
            } else {
                (0x80, 1)
            };
            let next = after.filter(|a| a[0] == first).map_or(1, |a| a[31] + 1);
            Ok(StorePage {
                entries: vec![(address(first, next), next)],
                cursor: Some(address(first, next)),
                has_more: next < count,
                root_record: Some(vec![0xaa]),
            })
        };
        let scans = parking_lot::Mutex::new(std::collections::HashMap::new());
        let high_store = store();
        let stores = vec![(low, store()), (high, high_store.clone())];
        let (mut id, mut after) = (None, None);
        let mut seen = Vec::new();
        let mut newer = std::collections::HashSet::new();
        for frame in 1.. {
            let (scan, _, entries, cursor, has_more) = composite_page(
                &scans,
                stores.clone(),
                id.as_ref(),
                after.as_ref(),
                &scan_store,
            )
            .unwrap();
            id = Some(scan);
            seen.extend(entries.into_iter().map(|(_, value)| value));
            if !has_more {
                break;
            }
            after = cursor;
            // Another wallet starts a scan of the high store after a commit.
            high_store
                .checkpoint_frame_cursor(frame, b"test/scan-cursor")
                .unwrap();
            let generation = high_store
                .acquire_or_capture_scan_snapshot(None)
                .unwrap()
                .unwrap();
            newer.insert(generation.scan_id.unwrap());
            assert!(frame < 1_000, "the scan must terminate");
        }
        assert!(
            newer.len() > MAX_SCAN_GENERATIONS,
            "newer scans of the high store outnumber its retained snapshots"
        );
        assert_eq!(seen.len(), usize::from(records) + 1);
        assert_eq!(seen.last(), Some(&1), "the high store's record, at the end");
    }
}

#[cfg(test)]
#[path = "peer_standing_tests.rs"]
mod peer_standing_tests;

#[cfg(test)]
mod active_prover_tests {
    use super::peer_is_active_prover;
    use quil_engine::test_support::TestProverRegistry;
    use quil_types::consensus::{ProverAllocationInfo, ProverInfo, ProverStatus};
    use quil_types::crypto::{BlsConstructor as _, Signer as _};

    /// A binding of the identity `seed_byte` to a fresh prover key, with
    /// valid cross-signatures, and that key.
    fn binding(seed_byte: u8) -> (quil_p2p::CanonicalKeyRegistry, Vec<u8>) {
        quil_crypto::init();
        let (prover, prover_key) = quil_crypto::FalconKeyConstructor.new_key().unwrap();
        (binding_of(seed_byte, prover.as_ref()), prover_key)
    }

    /// The binding of the identity `seed_byte` to `prover`'s key.
    pub(super) fn binding_of(
        seed_byte: u8,
        prover: &dyn quil_types::crypto::Signer,
    ) -> quil_p2p::CanonicalKeyRegistry {
        let prover_key = prover.public_key();
        let seed = [seed_byte; 57];
        let identity = quil_crypto::Ed448Signer::from_bytes(
            &seed,
            &quil_crypto::Ed448Signer::derive_public(&seed).unwrap(),
        )
        .unwrap();
        let ed448 = identity.public_key().to_vec();
        let domain = quil_p2p::signer_registry::KEY_REGISTRY_DOMAIN;
        let mut identity_msg = domain.to_vec();
        identity_msg.extend_from_slice(prover_key);
        quil_p2p::CanonicalKeyRegistry {
            ed448_pubkey: ed448.clone(),
            bls_pubkey: prover_key.to_vec(),
            identity_to_prover_sig: identity.sign(&identity_msg).unwrap(),
            prover_to_identity_sig: prover.sign_with_domain(&ed448, domain).unwrap(),
            last_updated_ms: 1,
            ..Default::default()
        }
    }

    fn allocation(status: ProverStatus) -> ProverAllocationInfo {
        ProverAllocationInfo {
            status,
            confirmation_filter: vec![1; 32],
            rejection_filter: Vec::new(),
            join_frame_number: 1,
            leave_frame_number: 0,
            pause_frame_number: 0,
            resume_frame_number: 0,
            kick_frame_number: 0,
            join_confirm_frame_number: 0,
            join_reject_frame_number: 0,
            leave_confirm_frame_number: 0,
            leave_reject_frame_number: 0,
            last_active_frame_number: 1,
            last_signed_frame_number: 0,
            epoch: 0,
            ring: 0,
            vertex_address: Vec::new(),
        }
    }

    fn prover(
        key: &[u8],
        status: ProverStatus,
        allocations: Vec<ProverAllocationInfo>,
    ) -> ProverInfo {
        ProverInfo {
            public_key: key.to_vec(),
            address: quil_execution::global_intrinsic::materialize::prover_address_from_pubkey(key)
                .unwrap()
                .to_vec(),
            status,
            kick_frame_number: 0,
            allocations,
            available_storage: 0,
            seniority: 0,
            delegate_address: Vec::new(),
        }
    }

    /// A peer bound in the signer registry to a prover key is an active
    /// prover when that prover is Active or holds an Active allocation, not
    /// while it is only joining; a peer with no binding is not, even when
    /// its key's prover is Active. The submit paths hold storage epoch
    /// proofs by this, and `GetGlobalProposal` admits callers by it.
    #[test]
    fn a_bound_peer_is_an_active_prover_by_its_status_or_an_active_allocation() {
        let signers = quil_p2p::SignerRegistry::new();
        let (reg, key) = binding(0x21);
        assert!(signers.update(reg), "the binding verifies");
        let peer = quil_p2p::peer_id_from_falcon_pubkey(&key);
        let provers = TestProverRegistry::new();
        let cases = [
            ("active", ProverStatus::Active, vec![], true),
            (
                "active allocation",
                ProverStatus::Joining,
                vec![
                    allocation(ProverStatus::Joining),
                    allocation(ProverStatus::Active),
                ],
                true,
            ),
            (
                "joining",
                ProverStatus::Joining,
                vec![allocation(ProverStatus::Joining)],
                false,
            ),
        ];
        for (case, status, allocations, active) in cases {
            provers.set_prover(prover(&key, status, allocations));
            assert_eq!(
                peer_is_active_prover(&signers, &provers, &peer),
                active,
                "active-prover {case}"
            );
        }
        // Unbound: its key's prover is Active, but no binding names its peer.
        let (_, unbound) = binding(0x22);
        provers.set_prover(prover(&unbound, ProverStatus::Active, vec![]));
        let stranger = quil_p2p::peer_id_from_falcon_pubkey(&unbound);
        assert!(
            !peer_is_active_prover(&signers, &provers, &stranger),
            "active-prover unbound"
        );
    }
}

#[cfg(test)]
mod owned_filter_tests {
    use super::{health_allocations, owned_filters, seat_active_epochs};
    use quil_types::consensus::{
        EffectiveStatus, ProverAllocationInfo, ProverInfo, ProverRegistry, ProverShardSummary,
        ProverStatus,
    };
    use quil_types::error::Result;

    const ADDRESS: [u8; 32] = [7u8; 32];
    const FILTER: [u8; 4] = [1, 2, 3, 4];

    /// A registry that keys `get_provers` by filter, the way the production
    /// `SharedProverRegistry` does.
    ///
    /// `quil_engine::test_support::TestProverRegistry` returned every prover
    /// for any filter, which is exactly why an address handed to a
    /// filter-keyed lookup passed unnoticed: under that stub the buggy call
    /// and the correct one were indistinguishable. It still lists an
    /// allocation-free prover under every filter.
    struct FilterKeyedRegistry {
        provers: Vec<ProverInfo>,
    }

    impl FilterKeyedRegistry {
        fn under(&self, filter: &[u8]) -> Vec<ProverInfo> {
            self.provers
                .iter()
                .filter(|p| {
                    p.allocations
                        .iter()
                        .any(|a| a.confirmation_filter == filter)
                })
                .cloned()
                .collect()
        }
    }

    impl ProverRegistry for FilterKeyedRegistry {
        fn get_prover_info(&self, address: &[u8]) -> Result<Option<ProverInfo>> {
            Ok(self.provers.iter().find(|p| p.address == address).cloned())
        }
        fn get_provers(&self, filter: &[u8]) -> Result<Vec<ProverInfo>> {
            Ok(self.under(filter))
        }
        fn get_provers_by_status(
            &self,
            filter: &[u8],
            status: ProverStatus,
        ) -> Result<Vec<ProverInfo>> {
            Ok(self
                .under(filter)
                .into_iter()
                .filter(|p| p.status == status)
                .collect())
        }
        fn get_active_provers(&self, filter: &[u8], _frame: u64) -> Result<Vec<ProverInfo>> {
            Ok(self.under(filter))
        }
        fn get_prover_count(&self, filter: &[u8]) -> Result<usize> {
            Ok(self.under(filter).len())
        }
        fn get_next_prover(
            &self,
            _input: &[u8; 32],
            _filter: &[u8],
            _frame: u64,
        ) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
        fn get_ordered_provers(
            &self,
            _input: &[u8; 32],
            _filter: &[u8],
            _frame: u64,
        ) -> Result<Vec<Vec<u8>>> {
            Ok(Vec::new())
        }
        fn get_prover_shard_summaries(&self, _frame: u64) -> Result<Vec<ProverShardSummary>> {
            Ok(Vec::new())
        }
    }

    fn allocation(filter: &[u8], status: ProverStatus, join_frame: u64) -> ProverAllocationInfo {
        ProverAllocationInfo {
            status,
            confirmation_filter: filter.to_vec(),
            rejection_filter: Vec::new(),
            join_frame_number: join_frame,
            leave_frame_number: 0,
            pause_frame_number: 0,
            resume_frame_number: 0,
            kick_frame_number: 0,
            join_confirm_frame_number: 0,
            join_reject_frame_number: 0,
            leave_confirm_frame_number: 0,
            leave_reject_frame_number: 0,
            last_active_frame_number: join_frame,
            last_signed_frame_number: 0,
            epoch: 0,
            ring: 0,
            vertex_address: Vec::new(),
        }
    }

    fn registry(allocs: Vec<ProverAllocationInfo>) -> FilterKeyedRegistry {
        FilterKeyedRegistry {
            provers: vec![ProverInfo {
                public_key: Vec::new(),
                address: ADDRESS.to_vec(),
                status: ProverStatus::Active,
                kick_frame_number: 0,
                allocations: allocs,
                available_storage: 1 << 30,
                seniority: 0,
                delegate_address: Vec::new(),
            }],
        }
    }

    /// The regression: the local prover holds one Active allocation, and the
    /// owned set has to contain its filter. Against the old
    /// `get_provers(&self_address)` this is empty — an address is not a filter
    /// key — and `GetShardInfo(include_all: false)` returns nothing.
    #[test]
    fn an_active_allocation_is_owned() {
        let reg = registry(vec![allocation(&FILTER, ProverStatus::Active, 100)]);
        assert_eq!(
            reg.provers[0].allocations[0].effective_status(200),
            EffectiveStatus::Active
        );
        assert!(
            reg.get_provers(&ADDRESS).unwrap().is_empty(),
            "the regression fixture must distinguish addresses from filters"
        );
        let owned = owned_filters(&reg, &ADDRESS, 200);
        assert_eq!(owned.len(), 1, "the prover's own allocation went missing");
        assert!(owned.contains(&FILTER.to_vec()));
    }

    /// A seat is active from the epoch after its join confirmed, a legacy
    /// one (no confirm frame) from the start, a joining one not yet; dead
    /// allocations are not seats.
    #[test]
    fn a_seat_is_active_from_the_epoch_after_its_join_confirmed() {
        let l = quil_types::consensus::epoch_length_frames();
        let mut confirmed = allocation(&FILTER, ProverStatus::Active, 3 * l);
        confirmed.join_confirm_frame_number = 3 * l + 5;
        confirmed.epoch = 6;
        let reg = registry(vec![
            confirmed,
            allocation(&[8; 4], ProverStatus::Active, 100),
            allocation(&[9; 4], ProverStatus::Joining, 6 * l),
            allocation(&[5; 4], ProverStatus::Kicked, 100),
        ]);
        let expected = std::collections::BTreeMap::from([
            (FILTER.to_vec(), 4),
            (vec![8; 4], 0),
            (vec![9; 4], u64::MAX),
        ]);
        let info = reg.get_prover_info(&ADDRESS).unwrap();
        assert_eq!(
            seat_active_epochs(info.as_ref(), 6 * l + 1),
            expected,
            "active_epoch_wrong"
        );
        assert!(
            seat_active_epochs(None, 6 * l + 1).is_empty(),
            "a prover the registry lacks holds no seat"
        );
    }

    /// Terminal, historic, unknown, and expired Joining/Leaving slots are not owned.
    #[test]
    fn dead_allocations_are_not_owned() {
        let stale = [9u8; 4];
        let mut leaving = allocation(&[8; 4], ProverStatus::Leaving, 100);
        leaving.leave_frame_number = 100;
        let reg = registry(vec![
            allocation(&FILTER, ProverStatus::Kicked, 100),
            allocation(&stale, ProverStatus::Joining, 100),
            allocation(&[5; 4], ProverStatus::Rejected, 100),
            allocation(&[6; 4], ProverStatus::Historic, 100),
            allocation(&[7; 4], ProverStatus::Unknown, 100),
            leaving,
        ]);
        // Frame 5000 is epoch 6; a join proposed in epoch 0 had to be
        // confirmed in epoch 1, so it reads as implicitly rejected.
        assert!(owned_filters(&reg, &ADDRESS, 5_000).is_empty());
    }

    /// A lost seat carries the epoch it was lost in: a kick or rejection by
    /// its frame, a join that missed its confirm window from the second
    /// epoch after its proposal; without a frame the epoch is unknown. The
    /// global allocation serves no shard and is left out.
    #[test]
    fn health_allocations_date_each_lost_seat() {
        let mut kicked = allocation(&[1; 4], ProverStatus::Rejected, 100);
        kicked.kick_frame_number = 1_500;
        let mut rejected = allocation(&[2; 4], ProverStatus::Rejected, 100);
        rejected.join_reject_frame_number = 800;
        let undated = allocation(&[3; 4], ProverStatus::Kicked, 100);
        let mut expired = allocation(&[4; 4], ProverStatus::Joining, 100);
        expired.join_frame_number = 100;
        let global = allocation(&[], ProverStatus::Active, 100);
        let reg = registry(vec![
            kicked,
            rejected,
            undated,
            expired,
            allocation(&FILTER, ProverStatus::Paused, 100),
            global,
        ]);
        let seats = health_allocations(&reg.provers[0], 5_000);
        let seen: Vec<(Vec<u8>, EffectiveStatus, Option<u64>)> = seats
            .into_iter()
            .map(|a| (a.filter, a.status, a.lost_epoch))
            .collect();
        assert_eq!(
            seen,
            [
                (vec![1; 4], EffectiveStatus::Rejected, Some(2)),
                (vec![2; 4], EffectiveStatus::Rejected, Some(1)),
                (vec![3; 4], EffectiveStatus::Kicked, None),
                (vec![4; 4], EffectiveStatus::ExpiredJoining, Some(2)),
                (FILTER.to_vec(), EffectiveStatus::Paused, None),
            ]
        );
    }

    #[test]
    fn pending_paused_and_leaving_allocations_are_owned() {
        let mut deferred = allocation(&[4; 4], ProverStatus::Active, 100);
        deferred.join_confirm_frame_number = 101;
        assert_eq!(deferred.effective_status(200), EffectiveStatus::Joining);
        let reg = registry(vec![
            allocation(&[1; 4], ProverStatus::Joining, 100),
            allocation(&[2; 4], ProverStatus::Paused, 100),
            allocation(&[3; 4], ProverStatus::Leaving, 100),
            deferred,
        ]);
        assert_eq!(
            owned_filters(&reg, &ADDRESS, 200),
            [[1; 4], [2; 4], [3; 4], [4; 4]]
                .into_iter()
                .map(Vec::from)
                .collect()
        );
    }

    #[test]
    fn ownership_is_address_scoped_and_filters_are_unique() {
        let mut reg = registry(vec![
            allocation(&FILTER, ProverStatus::Active, 100),
            allocation(&FILTER, ProverStatus::Paused, 100),
        ]);
        let mut other = reg.provers[0].clone();
        other.address = vec![8; 32];
        other.allocations = vec![allocation(&[9; 4], ProverStatus::Active, 100)];
        reg.provers.push(other);
        assert_eq!(
            owned_filters(&reg, &ADDRESS, 200),
            [FILTER.to_vec()].into_iter().collect()
        );
    }

    /// A stale-epoch allocation is still owned. It is an Active data-shard
    /// allocation that missed this epoch's re-confirm — recoverable, and shown
    /// by `node prover status` as `re-confirm!`. Dropping it here would put
    /// `shards` and `status` back into disagreement over precisely the
    /// allocation the operator most needs to act on.
    #[test]
    fn a_stale_epoch_allocation_is_still_owned() {
        let reg = registry(vec![allocation(&FILTER, ProverStatus::Active, 100)]);
        assert_eq!(
            reg.provers[0].allocations[0].effective_status(5_000),
            EffectiveStatus::ExpiredEpoch,
            "fixture no longer produces the state under test"
        );
        assert!(owned_filters(&reg, &ADDRESS, 5_000).contains(&FILTER.to_vec()));
    }

    /// An address the registry has never seen yields nothing rather than
    /// erroring; a node that is not a prover simply owns no filters.
    #[test]
    fn an_unknown_address_owns_nothing() {
        let reg = registry(vec![allocation(&FILTER, ProverStatus::Active, 100)]);
        assert!(owned_filters(&reg, &[0u8; 32], 200).is_empty());
    }
}

#[cfg(test)]
mod anchor_lookup_tests {
    use super::*;
    use quil_rpc::FrameLookup as _;

    /// A frame whose request bodies were pruned is the node's own worker's
    /// anchor as its header while a peer is still refused it; a retained
    /// frame is whole either way, and one never held is no anchor here. A
    /// peer asking for headers alone gets the header of either.
    #[test]
    fn own_workers_read_pruned_headers_that_peers_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let frame = |n: u64| quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: n,
                ..Default::default()
            }),
            requests: vec![quil_types::proto::global::MessageBundle {
                timestamp: n as i64,
                ..Default::default()
            }],
        };
        for n in (1..=10).filter(|n| *n != 4) {
            clock.put_global_frame(&frame(n), None).unwrap();
        }
        assert_eq!(
            clock.prune_global_frame_requests(3).unwrap().retained_from,
            Some(7)
        );
        let lookup = ClockStoreFrameLookup(clock.clone());
        assert!(lookup.get_frame(5).unwrap_err().contains("not retained"));
        let anchor = lookup
            .get_anchor_frame(5)
            .unwrap()
            .expect("the header is kept");
        assert_eq!(anchor.header, frame(5).header);
        assert!(anchor.requests.is_empty());
        assert_eq!(lookup.get_frame(8).unwrap(), frame(8));
        assert_eq!(lookup.get_anchor_frame(8).unwrap(), Some(frame(8)));
        assert_eq!(lookup.get_anchor_frame(4).unwrap(), None);
        assert_eq!(
            lookup.get_frame_header(5).unwrap(),
            frame(5).header.unwrap(),
            "a peer asking for headers alone"
        );
        assert_eq!(
            lookup.get_frame_header(8).unwrap(),
            frame(8).header.unwrap()
        );
        assert!(lookup.get_frame_header(4).is_err());
    }

    /// A node that stores headers alone serves its head whole while it is in
    /// memory. After a restart it refuses the frame and its proposal, over
    /// and over, though a read put the bare head in memory, and serves the
    /// header.
    #[test]
    fn a_head_stored_as_its_header_is_refused_after_a_restart() {
        use quil_types::consensus::{
            set_committee_handoff_policy, CommitteeHandoffPolicy, LegacyHistory,
        };
        set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
            activation_frame: 0,
            chain_id: [7; 32],
            legacy_history: LegacyHistory::Discard,
            membership_boundary_frame: u64::MAX,
            first_session_boundary_frame: u64::MAX,
        }));
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            let db = quil_store::RocksDb::open(dir.path()).unwrap();
            let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
            clock.strip_global_requests();
            clock.warm_global_frame_cache().unwrap();
            clock
        };
        let head = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: 3,
                output: vec![3; 516],
                requests_root: vec![7; 64],
                ..Default::default()
            }),
            requests: vec![Default::default()],
        };
        let clock = open();
        clock.put_global_frame(&head, None).unwrap();
        let lookup = ClockStoreFrameLookup(clock.clone());
        assert_eq!(lookup.get_latest_frame().unwrap(), head, "still in memory");
        drop((lookup, clock));

        let clock = open();
        let bare = clock.get_latest_global_frame().unwrap();
        assert!(bare.requests.is_empty(), "the control: the body is gone");
        let lookup = ClockStoreFrameLookup(clock);
        for _ in 0..2 {
            let refused = lookup.get_latest_frame().expect_err("HEAD-BARE-SERVED");
            assert!(refused.contains(quil_rpc::REQUESTS_NOT_RETAINED));
            let refused = lookup.get_global_proposal(3).unwrap_err();
            assert!(refused.contains(quil_rpc::REQUESTS_NOT_RETAINED));
            for n in [0, 3] {
                assert_eq!(lookup.get_frame_header(n).ok(), head.header);
            }
        }
    }
}

#[cfg(test)]
mod forest_sync_wire_tests {
    use super::*;

    struct NoFrames;
    impl quil_rpc::global_service::FrameLookup for NoFrames {
        fn get_latest_frame(&self) -> Result<quil_types::proto::global::GlobalFrame, String> {
            Err("no frames".into())
        }
        fn get_frame(&self, _: u64) -> Result<quil_types::proto::global::GlobalFrame, String> {
            Err("no frames".into())
        }
    }

    fn crdt() -> (tempfile::TempDir, Arc<quil_hypergraph::HypergraphCrdt>) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(quil_store::RocksDb::open(dir.path()).unwrap());
        let crdt = super::super::worker_manager::build_thread_worker_hypergraph(
            &db,
            Arc::new(quil_tries::ShaInclusionProver),
            false,
        );
        (dir, crdt)
    }

    /// A peer's GLOBAL vertex proof request answers while a finalization
    /// holds the commit lock, with the proof it gave before the holder took
    /// it.
    #[test]
    fn a_peer_vertex_proof_answers_while_a_finalization_holds_the_commit_lock() {
        use quil_rpc::global_service::ForestServer;
        // A GLOBAL commit as the materializer makes one, which indexes its
        // root for proofs at it.
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let crdt = super::super::worker_manager::build_thread_worker_hypergraph(
            &db,
            Arc::new(quil_tries::ShaInclusionProver),
            false,
        );
        crdt.set_unified_tree(true);
        let app = [0xffu8; 32];
        let address = [5u8; 32];
        let mut tree = quil_tries::VectorCommitmentTree::new();
        tree.insert(&[0], &[9], &[], &num_bigint::BigInt::from(1))
            .unwrap();
        crdt.add_vertex(
            &quil_hypergraph::Location {
                app_address: app,
                data_address: address,
            },
            &quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
        )
        .unwrap();
        crdt.commit_with_global_cursor(3, &quil_store::encoding::global_materialized_cursor_key())
            .unwrap();
        let root = crdt.current_forest_phase_root(&app, 0).unwrap();
        // A running node's master loop captures a committed view every 5 s.
        crdt.committed_global_view().unwrap();
        let server = CrdtForestServer(crdt.clone());
        let before = server
            .global_vertex_proof(root, address)
            .expect("premise: the vertex is proved at its root");
        let held = crdt.hold_commit_lock();
        let (sender, answers) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let _ = sender.send(server.global_vertex_proof(root, address));
            });
            // It answers in milliseconds; a read waiting for the holder never
            // does, so the generous bound only ends a failing run.
            let answered = answers.recv_timeout(std::time::Duration::from_secs(30));
            drop(held);
            let now = answered
                .expect("peer_proof_blocked_by_commit_lock: no answer while the lock was held");
            assert!(now == Some(before), "the proof differs from the one before");
        });
    }

    /// The prover tree syncs over real gRPC through the batched reads (nodes,
    /// values, blobs) to the archive's exact root with readable data, and a
    /// second syncing node is answered largely from the archive's cache.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_prover_tree_syncs_over_the_wire_in_batches_and_repeats_hit_the_cache() {
        let app = [0xffu8; 32];
        let (_source_dir, source) = crdt();
        let location = |i: u16| {
            let mut data = [0u8; 32];
            data[..2].copy_from_slice(&i.to_be_bytes());
            data[2] = (i % 251) as u8;
            quil_hypergraph::Location {
                app_address: app,
                data_address: data,
            }
        };
        for i in 0..700u16 {
            source
                .add_vertex(&location(i), &vec![(i % 256) as u8; 48 + (i % 64) as usize])
                .unwrap();
        }
        source.commit(3).unwrap();
        let (version, root) = source.serve_forest_head(&app, 0).unwrap();

        let server = quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames))
            .with_forest_server(Arc::new(CrdtForestServer(source.clone())));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming =
            tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    quil_types::proto::global::global_service_server::GlobalServiceServer::new(
                        server,
                    ),
                )
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let handle = tokio::runtime::Handle::current();
        let before = quil_rpc::global_service::forest_read_stats();
        for round in 0..2 {
            let (_target_dir, target) = crdt();
            let mut client = quil_rpc::ArchiveClient::connect_plaintext(&addr.to_string())
                .await
                .unwrap();
            let got = crate::forest_sync::sync_one_phase(
                &mut client,
                &handle,
                &target,
                &app,
                0,
                version,
                Some(root),
            )
            .await
            .unwrap();
            assert_eq!(got, root, "round {round}");
            for i in [0u16, 1, 350, 699] {
                assert_eq!(
                    target.get_vertex_data_checked(&location(i)).unwrap(),
                    Some(vec![(i % 256) as u8; 48 + (i % 64) as usize]),
                );
            }
        }
        let after = quil_rpc::global_service::forest_read_stats();
        assert!(
            after.cache.hits > before.cache.hits,
            "the second node's walk is answered from the cache"
        );
    }
}

#[cfg(test)]
mod committed_app_head_tests {
    use super::*;
    use quil_execution::{global_intrinsic::handoff, hypergraph_state::HypergraphState};
    use quil_types::crypto::Signer as _;

    #[test]
    fn app_heads_ignore_uncommitted_tips_and_require_a_committed_cursor() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        crdt.set_forest(quil_forest::Forest::new(db.inner()));
        let state = HypergraphState::new(crdt.clone());
        let filter = vec![1; 32];
        assert!(committed_global_app_heads(&crdt, &[filter.clone()]).is_err());
        let signer = quil_crypto::FalconSigner::generate();
        let session = quil_cw_consensus::handoff::Session {
            chain_id: [0x11; 32],
            filter: filter.clone(),
            generation: 1,
            genesis: [0x33; 32],
            base_frame: 0,
            authorization: [0x22; 32],
            members: vec![signer.public_key().to_vec()],
        };
        handoff::initialize(&state, 100, &session).unwrap();
        let commit = |frame| {
            state.commit().unwrap();
            state.abort();
            crdt.commit_with_global_cursor(
                frame,
                &quil_store::encoding::global_materialized_cursor_key(),
            )
            .unwrap();
        };
        commit(100);
        let read = || committed_global_app_heads(&crdt, &[filter.clone(), vec![2; 32]]).unwrap();
        let heads = read();
        assert_eq!(
            heads[0].as_ref().map(|h| (h.frame, h.global_frame)),
            Some((0, 100))
        );
        assert!(heads[1].is_none());
        handoff::record_session_tip(
            &state,
            101,
            &session.id().unwrap(),
            &quil_cw_consensus::handoff::Checkpoint {
                frame: 744,
                view: 1110,
                digest: [0x44; 32],
                state_roots: [[0; 32]; 4],
                history_root: [0; 32],
            },
        )
        .unwrap();
        assert_eq!(read()[0].as_ref().unwrap().frame, 0);
        commit(101);
        assert_eq!(
            read()[0].as_ref().map(|h| (h.frame, h.global_frame)),
            Some((744, 101))
        );
        crdt.set_covered_prefix(&[63; 43]).unwrap();
        assert!(committed_global_app_heads(&crdt, &[filter]).is_err());
    }
}

/// The GLOBAL frame at which committed `state` shows `member`'s settlement
/// of `epoch` on `filter` settled; `None` while it shows it owed or
/// expired, or cannot be read: the settled view storage epoch proofs read
/// (`quil_engine::storage_epoch_batch::set_settled_view`).
fn settled_at(
    state: &quil_execution::hypergraph_state::HypergraphState,
    member: &[u8; 32],
    filter: &[u8],
    epoch: u64,
) -> Option<u64> {
    use quil_execution::global_intrinsic::storage_seat::{self, Outcome};
    match storage_seat::read(state, member, filter)
        .ok()??
        .slot(epoch)?
        .outcome
    {
        Outcome::Settled(at) => Some(at),
        _ => None,
    }
}

#[cfg(test)]
mod settled_view_tests {
    use super::*;
    use quil_execution::global_intrinsic::storage_seat::{self, Outcome, Seat, SeatSlot};
    use quil_execution::hypergraph_state::HypergraphState;

    /// The settled view reads the epoch's own slot of the seat in committed
    /// state, and only a settled one: GLOBAL refuses a proof whole for a
    /// settled seat, and an expired one is left out by its window.
    #[test]
    fn the_settled_view_shows_only_a_settled_slot_of_the_epoch() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        crdt.set_forest(quil_forest::Forest::new(db.inner()));
        let (member, filter) = ([0x4c; 32], vec![0x2a; 35]);
        let slot = |epoch, outcome| SeatSlot {
            epoch,
            outcome,
            ..Default::default()
        };
        let seat = Seat {
            member,
            filter: filter.clone(),
            slots: vec![
                slot(1500, Outcome::Settled(1_070_111)),
                slot(1501, Outcome::Open),
                slot(1502, Outcome::Expired(1_071_000)),
            ],
        };
        let state = HypergraphState::new(crdt.clone());
        storage_seat::write(&state, 1_071_000, &seat).unwrap();
        state.commit().unwrap();
        state.abort();
        crdt.commit_with_global_cursor(
            1_071_000,
            &quil_store::encoding::global_materialized_cursor_key(),
        )
        .unwrap();
        let committed = HypergraphState::new(crdt.clone());
        assert!(
            storage_seat::read(&committed, &member, &filter)
                .unwrap()
                .is_some_and(|read| read.slots.len() == 3),
            "the seat is not in committed state: the test proves nothing"
        );
        let shown: Vec<Option<u64>> = (1500..=1502)
            .map(|epoch| settled_at(&committed, &member, &filter, epoch))
            .collect();
        assert_eq!(
            shown,
            vec![Some(1_070_111), None, None],
            "settled_view_wrong: the view showed a slot other than the epoch's settled one"
        );
    }
}

/// Offers a message, for the GLOBAL frame it would ride, to the GLOBAL proof
/// lane from its sender.
type ProofOffer = Arc<dyn Fn(&[u8], u64, quil_engine::global_proof_lane::Sender) + Send + Sync>;

/// The peer listener's `SubmitGlobalMessage`: hands each message to
/// `submit_mc` at `submit_cf`'s rank, `submit_prover` telling whether its
/// sender is this node or an active prover, and each one taken to
/// `offer_proofs`.
fn peer_submit_handler(
    submit_mc: Arc<quil_engine::message_collector::MessageCollector>,
    submit_cf: Arc<quil_engine::current_frame::CurrentFrame>,
    submit_prover: Arc<
        dyn Fn(&quil_rpc::peer_auth_middleware::AuthenticatedPeer) -> bool + Send + Sync,
    >,
    offer_proofs: ProofOffer,
) -> quil_rpc::SubmitHandler {
    use quil_types::proto::global::SubmitGlobalMessageRequest;
    Arc::new(move |request: tonic::Request<SubmitGlobalMessageRequest>| {
        let submit_mc = submit_mc.clone();
        let submit_cf = submit_cf.clone();
        let submit_prover = submit_prover.clone();
        let offer_proofs = offer_proofs.clone();
        Box::pin(async move {
            use quil_rpc::SubmitRefusal;
            let auth = request
                .extensions()
                .get::<quil_rpc::peer_auth_middleware::AuthenticatedPeer>()
                .cloned();
            let Some(auth) = auth else {
                quil_engine::metrics::inc_grpc_submits_rejected();
                return Err(
                    "unauthenticated peer — submit requires a valid Ed448 client cert".into(),
                );
            };
            // Presence-only, matching Go `SubmitGlobalMessage` (services.go:525):
            // any authenticated peer may submit; message CONTENT is prover-validated
            // downstream. (The self-OR-active-prover gate applies to
            // `GetGlobalProposal`, not the submit path.)
            let data = request.into_inner().data;
            if data.is_empty() {
                quil_engine::metrics::inc_grpc_submits_rejected();
                return Err("empty payload".into());
            }
            // Tag with the CONSENSUS RANK (not the frame number) — the
            // collector is keyed by rank and the leader collects via
            // `collect_for_rank(rank)`. Tagging with `effective()` (the
            // frame number, larger by the genesis offset) put messages
            // out of the collect range, so they never landed.
            let rank = submit_cf.effective_rank();
            // Kept for the GLOBAL proof lane once the collector takes it.
            let offered = data.clone();
            // Shard frames are verified before they are held, and a copy of
            // a held precommit has signatures checked; that runs on the
            // blocking pool, not the runtime that delivers consensus.
            let outcome = if submit_mc.requires_verification_by(&data, &auth.peer_id.to_bytes()) {
                // Held back for a slot rather than refused: the submitter
                // retries only when every archive refuses.
                let wait = std::time::Duration::from_secs(5);
                let Some(permit) = super::message_loop::SHARD_FRAME_VERIFY_TASKS
                    .enter_within(wait)
                    .await
                else {
                    return Err(SubmitRefusal::retry_later(
                        "message verification is saturated",
                    ));
                };
                let collector = submit_mc.clone();
                let sender = auth.clone();
                let is_prover = submit_prover.clone();
                quil_rpc::request_budget::spawn_blocking(move || {
                    let _permit = permit;
                    // Only this node and active provers may have a frame
                    // held before it can be verified.
                    let provenance = if is_prover(&sender) {
                        quil_engine::message_collector::Provenance::Prover
                    } else {
                        quil_engine::message_collector::Provenance::Other
                    };
                    admit_peer_submit(&collector, rank, data, provenance, &sender)
                })
                .await
                .map_err(|error| {
                    SubmitRefusal::retry_later(format!("verification task failed: {error}"))
                })?
            } else {
                // Storage epoch proofs from active provers are held apart
                // from any other sender's; the lookup runs only for them.
                let provenance = quil_engine::message_collector::sender_provenance(&data, || {
                    submit_prover(&auth)
                });
                admit_peer_submit(&submit_mc, rank, data, provenance, &auth)
            };
            match outcome {
                quil_engine::message_collector::SubmitOutcome::Accepted => {
                    tracing::debug!(peer = %auth.peer_id, rank, "accepted gRPC submit");
                    quil_engine::metrics::inc_grpc_submits_accepted();
                    // Class P for active provers (one queue each), O for
                    // any other sender; verified off the execution lease.
                    // The offer reads the message, so it holds the request's
                    // charge until it ends; the lane bounds what it keeps.
                    let frame = submit_cf.effective().saturating_add(1);
                    quil_rpc::request_budget::spawn_blocking(move || {
                        let sender = if submit_prover(&auth) {
                            quil_engine::global_proof_lane::Sender::Prover(auth.peer_id.to_bytes())
                        } else {
                            quil_engine::global_proof_lane::Sender::Other
                        };
                        offer_proofs(&offered, frame, sender);
                    });
                    Ok(())
                }
                // Already delivered (or superseded by a newer shard frame) —
                // the submitter's work is NOT lost, so report success. This is
                // what stops a prover's idempotent bundle re-submission from
                // being reported back to it as "message likely dropped" and
                // triggering a wasteful gossip-fallback + retry.
                quil_engine::message_collector::SubmitOutcome::Duplicate => {
                    quil_engine::metrics::inc_grpc_submits_duplicate();
                    Ok(())
                }
                quil_engine::message_collector::SubmitOutcome::Filtered(refusal) => {
                    quil_engine::metrics::inc_grpc_submits_rejected();
                    // The submitter cannot read this log, so the reply says
                    // why, with this node's executed frame against its head:
                    // a node still executing older frames judges shard
                    // addresses and ranks by its own state. A full mempool
                    // asks for a retry.
                    let (executed, head) = (submit_cf.materialized(), submit_cf.effective());
                    note_submit_refusal(refusal, auth.peer_id.to_string(), executed, head);
                    Err(submit_refusal_reply(
                        &submit_mc,
                        refusal,
                        rank,
                        (executed, head),
                        std::time::Instant::now(),
                    ))
                }
            }
        })
    })
}

/// Admits a peer's submit: a capacity message is charged to the share of
/// `peer`, by its authenticated identity.
fn admit_peer_submit(
    collector: &quil_engine::message_collector::MessageCollector,
    rank: u64,
    data: Vec<u8>,
    provenance: quil_engine::message_collector::Provenance,
    peer: &quil_rpc::peer_auth_middleware::AuthenticatedPeer,
) -> quil_engine::message_collector::SubmitOutcome {
    collector.add_message_outcome_by(rank, data, provenance, &peer.peer_id.to_bytes())
}

/// Admits a NodeService submit. NodeService authenticates no caller, so a
/// capacity message is charged to the one share of senders the node cannot
/// name, apart from this node's and every peer's.
fn admit_user_submit(
    collector: &quil_engine::message_collector::MessageCollector,
    rank: u64,
    data: Vec<u8>,
) -> quil_engine::message_collector::SubmitOutcome {
    collector.add_message_outcome_from(
        rank,
        data,
        quil_engine::message_collector::Provenance::Other,
    )
}

#[cfg(test)]
mod submit_sender_tests {
    use super::super::message_loop::admit_prover_message;
    use super::{admit_peer_submit, admit_user_submit, peer_submit_handler};
    use quil_engine::global_proof_lane::Sender;
    use quil_engine::message_collector::{MessageCollector, Provenance, SubmitOutcome};
    use quil_p2p::node::ReceivedMessage;
    use quil_p2p::PeerId;
    use quil_rpc::peer_auth_middleware::AuthenticatedPeer;
    use quil_types::proto::global;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc, Mutex};

    const RANK: u64 = 1;

    /// A precommit naming `member`'s sector `sector`.
    fn precommit(member: u8, sector: u8) -> Vec<u8> {
        use quil_crypto::persistent_storage::{Certificate, Profile};
        use quil_execution::global_intrinsic::persistent_storage::CapacityMessage;
        use quil_execution::global_intrinsic::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF;
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let message = CapacityMessage {
            member: [member; 32],
            epoch: 1500,
            certificate: Certificate {
                profile: Profile::Eleven,
                sector: [sector; 32],
                n: 32,
                columns: [0; 32],
                labels: [0; 32],
            },
            signed_at: 100,
            signature: vec![1; 72],
            proof: Vec::new(),
        };
        CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
                inner_bytes: message.envelope().to_canonical_bytes(),
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// Admits `member`'s precommits through `admit` until one is refused,
    /// which must be before the 200th.
    fn fill(member: u8, admit: impl Fn(Vec<u8>) -> SubmitOutcome) {
        let held = (0..200u8)
            .take_while(|sector| admit(precommit(member, *sector)) == SubmitOutcome::Accepted)
            .count();
        eprintln!("member {member}: {held} precommits held from one sender");
        assert!(
            (1..200).contains(&held),
            "sender-wiring: one sender's precommits naming member {member} filled no share ({held} held)"
        );
    }

    fn peer() -> AuthenticatedPeer {
        AuthenticatedPeer {
            peer_id: PeerId::random(),
            falcon_public_key: Vec::new(),
        }
    }

    fn gossiped(from: &[u8], data: Vec<u8>) -> ReceivedMessage {
        ReceivedMessage {
            bitmask: Vec::new(),
            data,
            from: from.to_vec(),
            via: PeerId::random().to_bytes(),
            direct: false,
            ack: None,
            received: None,
        }
    }

    /// Each of `outcomes` (a sender and its submit's outcome) went in beside
    /// `full`'s full share.
    fn admitted_beside(full: &str, outcomes: &[(&str, SubmitOutcome)]) {
        for (sender, outcome) in outcomes {
            assert_eq!(
                *outcome,
                SubmitOutcome::Accepted,
                "sender-wiring: {full}'s full share refused {sender}"
            );
        }
    }

    /// Each submit path charges a capacity message to the share of the sender
    /// it names: a gRPC submit from the peer's TLS identity, a
    /// gossiped message from its signer, and a NodeService submit from no
    /// sender. Each sender's full share leaves the others' room.
    #[test]
    fn each_submit_path_charges_capacity_shares_to_its_sender() {
        let mc = MessageCollector::new();
        mc.set_class_shares();
        let local = |m| mc.add_message_outcome(RANK, precommit(m, 250));
        let unnamed = |m| mc.add_message_outcome_from(RANK, precommit(m, 251), Provenance::Other);
        let by = |m, peer: &[u8]| {
            mc.add_message_outcome_by(RANK, precommit(m, 252), Provenance::Other, peer)
        };

        let (a, b) = (peer(), peer());
        fill(7, |data| {
            admit_peer_submit(&mc, RANK, data, Provenance::Prover, &a)
        });
        assert_ne!(
            by(7, &a.peer_id.to_bytes()),
            SubmitOutcome::Accepted,
            "sender-wiring: a gRPC submit was not charged to its peer's identity"
        );
        let other = admit_peer_submit(&mc, RANK, precommit(7, 253), Provenance::Prover, &b);
        admitted_beside(
            "a gRPC peer",
            &[
                ("another peer", other),
                ("this node", local(7)),
                ("no sender", unnamed(7)),
            ],
        );

        let (signer, second) = (PeerId::random().to_bytes(), PeerId::random().to_bytes());
        fill(8, |data| {
            admit_prover_message(&mc, RANK, gossiped(&signer, data), Provenance::Prover)
        });
        assert_ne!(
            by(8, &signer),
            SubmitOutcome::Accepted,
            "sender-wiring: a gossiped message was not charged to its signer"
        );
        let message = gossiped(&second, precommit(8, 253));
        let other = admit_prover_message(&mc, RANK, message, Provenance::Prover);
        admitted_beside(
            "a gossip signer",
            &[
                ("another signer", other),
                ("this node", local(8)),
                ("no sender", unnamed(8)),
            ],
        );

        fill(9, |data| admit_user_submit(&mc, RANK, data));
        assert_ne!(
            unnamed(9),
            SubmitOutcome::Accepted,
            "sender-wiring: a NodeService submit was charged to a sender"
        );
        let other = admit_peer_submit(&mc, RANK, precommit(9, 253), Provenance::Prover, &b);
        admitted_beside("NodeService", &[("a peer", other), ("this node", local(9))]);
    }

    /// Work the handler starts holds its request's charge.
    #[test]
    fn the_submit_handler_starts_no_uncharged_work() {
        let source = include_str!("grpc.rs");
        let start = source.find("\nfn peer_submit_handler(").unwrap();
        let handler = &source[start..];
        let handler = &handler[..handler.find("\n}\n").unwrap()];
        assert!(handler.contains("quil_rpc::request_budget::spawn_blocking("));
        for bare in ["tokio::spawn(", "task::spawn", "thread::spawn("] {
            assert!(
                !handler.contains(bare),
                "UNCHARGED: {bare} in the submit handler"
            );
        }
    }

    struct NoFrames;
    impl quil_rpc::FrameLookup for NoFrames {
        fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
            Err("unused".into())
        }
        fn get_frame(&self, _: u64) -> Result<global::GlobalFrame, String> {
            Err("unused".into())
        }
        fn get_global_proposal(&self, _: u64) -> Result<global::GlobalProposal, String> {
            Err("unused".into())
        }
    }

    type Server = quil_rpc::request_limits::Limited<
        global::global_service_server::GlobalServiceServer<quil_rpc::GlobalRpcServer>,
    >;

    /// The peer listener's submit handler behind its request budget. The
    /// checks of messages from `parked`, and the proof offers of those from
    /// `offering`, wait until `release` is dropped.
    struct Submits {
        server: Server,
        budget: Arc<quil_rpc::request_budget::PeerBudget>,
        parked: PeerId,
        checks: Arc<AtomicUsize>,
        offering: PeerId,
        offers: Arc<AtomicUsize>,
        release: [mpsc::Sender<()>; 2],
    }

    fn submits() -> Submits {
        let collector = MessageCollector::new();
        collector.set_class_shares();
        collector.set_shard_frame_verifier(Arc::new(|_: &[u8]| {
            quil_engine::message_collector::ShardFrameVerdict::Valid
        }));
        let frame = quil_engine::current_frame::CurrentFrame::new();
        frame.observe_rank(RANK);
        let (release, held) = mpsc::channel::<()>();
        let held = Mutex::new(held);
        let (parked, checks) = (PeerId::random(), Arc::new(AtomicUsize::new(0)));
        let seen = checks.clone();
        let (release_offers, held_offers) = mpsc::channel::<()>();
        let held_offers = Mutex::new(held_offers);
        let (offering, offers) = (PeerId::random(), Arc::new(AtomicUsize::new(0)));
        let offered = offers.clone();
        let handler = peer_submit_handler(
            Arc::new(collector),
            frame,
            Arc::new(move |sender: &AuthenticatedPeer| {
                if sender.peer_id == parked {
                    seen.fetch_add(1, Ordering::SeqCst);
                    let _ = held.lock().unwrap().recv();
                }
                true
            }),
            Arc::new(move |_: &[u8], _, sender| {
                if sender == Sender::Prover(offering.to_bytes()) {
                    offered.fetch_add(1, Ordering::SeqCst);
                    let _ = held_offers.lock().unwrap().recv();
                }
            }),
        );
        let server = quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames))
            .with_self_peer_id(PeerId::random().to_bytes())
            .with_submit_handler(handler)
            .into_service();
        let budget = quil_rpc::request_budget::PeerBudget::new(
            Default::default(),
            Arc::new(|_: &[u8]| Default::default()),
        );
        Submits {
            server,
            budget: Arc::new(budget),
            parked,
            checks,
            offering,
            offers,
            release: [release, release_offers],
        }
    }

    impl Submits {
        /// The submission of `data` by `sender` at `address`.
        async fn submit(
            &self,
            sender: PeerId,
            address: [u8; 4],
            data: Vec<u8>,
        ) -> Result<(), tonic::Status> {
            let mut request = tonic::Request::new(global::SubmitGlobalMessageRequest { data });
            let extensions = request.extensions_mut();
            extensions.insert(AuthenticatedPeer {
                peer_id: sender,
                falcon_public_key: Vec::new(),
            });
            extensions.insert(quil_rpc::pqnoise_channel::PqConnectInfo {
                peer_id: sender,
                source: Some(address.into()),
                budget: Some(self.budget.clone()),
                standing: Default::default(),
                own: false,
                closer: Default::default(),
            });
            let server = self.server.clone();
            let mut client = global::global_service_client::GlobalServiceClient::new(server);
            client.submit_global_message(request).await.map(|_| ())
        }

        /// Submits `data` from the parked sender and cancels it once its
        /// check runs; or why it was refused.
        async fn submit_and_cancel(&self, data: Vec<u8>) -> Result<(), tonic::Status> {
            let before = self.checks.load(Ordering::SeqCst);
            let mut call = Box::pin(self.submit(self.parked, [198, 51, 100, 1], data));
            loop {
                if let std::task::Poll::Ready(answer) = futures::poll!(call.as_mut()) {
                    return answer;
                }
                if self.checks.load(Ordering::SeqCst) > before {
                    return Ok(());
                }
                tokio::task::yield_now().await;
            }
        }

        /// Ends the parked checks and offers and waits until nothing is charged.
        async fn released(self) -> bool {
            drop(self.release);
            let budget = self.budget;
            let settled = async {
                while budget.charged() != 0 {
                    tokio::task::yield_now().await;
                }
            };
            let limit = std::time::Duration::from_secs(60);
            tokio::time::timeout(limit, settled).await.is_ok()
        }
    }

    /// A submission of about the largest size, carrying a shard frame, which
    /// is verified off the runtime.
    fn largest_submission(frame_number: u64) -> Vec<u8> {
        use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        let header = FrameHeader {
            address: vec![0x11; 32],
            frame_number,
            output: vec![0; quil_engine::message_collector::MAX_SUBMISSION_BYTES - 4096],
            ..Default::default()
        };
        CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_FRAME_HEADER,
                inner_bytes: header.to_canonical_bytes().unwrap(),
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// A caller that resets its submission while it is checked leaves the
    /// check behind, which owns the message: it stays charged until then.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_submission_stays_charged_until_its_check_ends() {
        let submits = submits();
        let data = largest_submission(1);
        let bytes = data.len();
        submits.submit_and_cancel(data).await.unwrap();
        let held = submits.budget.charged();
        assert!(
            held >= bytes,
            "CANCELLED_SUBMIT: {held} bytes charged while the check holds {bytes}"
        );
        assert!(
            submits.released().await,
            "CANCELLED_SUBMIT: bytes stayed charged after the check ended"
        );
    }

    /// The proof offer of an accepted submission runs on after its answer
    /// and reads the message: it stays charged until then.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_accepted_submission_stays_charged_until_its_proof_offer_ends() {
        let submits = submits();
        let data = largest_submission(1);
        let bytes = data.len();
        let answer = submits.submit(submits.offering, [198, 51, 100, 1], data);
        answer.await.unwrap();
        while submits.offers.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let held = submits.budget.charged();
        assert!(
            held >= bytes,
            "UNCHARGED_OFFER: {held} bytes charged while the offer holds {bytes}"
        );
        assert!(
            submits.released().await,
            "UNCHARGED_OFFER: bytes stayed charged after the offer ended"
        );
    }

    /// One network that submits and resets in turn is refused past its part
    /// of the lane, and another network's submissions are taken.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn one_networks_cancelled_submissions_are_refused_past_its_part() {
        let submits = submits();
        let mut refused = None;
        for frame in 1..=6 {
            if let Err(status) = submits.submit_and_cancel(largest_submission(frame)).await {
                refused = Some((frame, status.code()));
                break;
            }
        }
        assert_eq!(
            refused,
            Some((3, tonic::Code::ResourceExhausted)),
            "CANCELLED_SUBMITS: one network's cancelled submissions passed its part"
        );
        let other = PeerId::random();
        for (what, data) in [
            ("small", precommit(7, 1)),
            ("largest", largest_submission(9)),
        ] {
            let answer = submits.submit(other, [203, 0, 113, 1], data).await;
            assert!(
                answer.is_ok(),
                "CANCELLED_SUBMITS: another network's {what} submission was refused: {answer:?}"
            );
        }
        assert!(
            submits.released().await,
            "CANCELLED_SUBMITS: bytes stayed charged after the checks ended"
        );
    }
}

#[cfg(test)]
mod submit_reply_tests {
    use super::submit_refusal_reply;
    use quil_engine::message_collector::{MessageCollector, Refusal, Share, SubmitOutcome};
    use quil_execution::global_intrinsic::storage_epoch_proof::{
        SeatProof, StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
    };
    use quil_execution::global_intrinsic::storage_seat::settlement_window;
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
    use std::time::Instant;

    /// The epoch the settlements below settle.
    const EPOCH: u64 = 1478;

    /// Member `id`'s settlement of one seat of [`EPOCH`], with 1 MB of proof.
    fn settlement(id: u32) -> Vec<u8> {
        let mut member = [0u8; 32];
        member[..4].copy_from_slice(&id.to_be_bytes());
        let mut bytes = vec![0u8; 1_000_000];
        bytes[..4].copy_from_slice(&id.to_be_bytes());
        let proof = StorageEpochProof {
            member,
            seats: vec![SeatProof {
                shard_filter: member.to_vec(),
                epoch: EPOCH,
                settles: true,
                ..Default::default()
            }],
            proof: bytes,
        };
        CanonicalMessageBundle {
            requests: vec![Some(CanonicalMessageRequest {
                inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
                inner_bytes: proof.to_canonical_bytes(),
            })],
            timestamp: 0,
        }
        .to_canonical_bytes()
        .unwrap()
    }

    /// A peer refused for room in the active provers' full share, once
    /// frames freed room in it twice, is told when it next frees room as
    /// the collector reckons it, beside the reason and a retry; a refusal of
    /// another kind tells no time.
    #[test]
    fn a_full_seal_share_reply_tells_when_room_frees() {
        let mc = MessageCollector::new();
        mc.set_class_shares();
        mc.note_finalized_frame(settlement_window(EPOCH).0);
        let mut held = Vec::new();
        let refusal = loop {
            assert!(held.len() < 100, "premise: 100 settlements filled no share");
            let proof = settlement(held.len() as u32 + 1);
            match mc.add_message_outcome(1, proof.clone()) {
                SubmitOutcome::Accepted => held.push(proof),
                SubmitOutcome::Filtered(refusal) => break refusal,
                other => panic!("premise: settlement {}: {other:?}", held.len() + 1),
            }
        };
        assert_eq!(
            refusal,
            Refusal::ShareFull(Share::Seals),
            "premise: refused for the provers' share"
        );
        assert!(held.len() >= 2, "premise: {} held", held.len());
        let before = Instant::now();
        mc.mark_finalized(&held[..1]);
        mc.mark_finalized(&held[1..2]);
        let computed = mc.seal_room_in(refusal, before);
        let reply = submit_refusal_reply(&mc, refusal, 7, (90, 100), before);
        let other = submit_refusal_reply(&mc, Refusal::RankFull, 7, (90, 100), before);
        eprintln!(
            "REACH reply-hint retry_after={:?} computed={computed:?} other={:?} reason={:?}",
            reply.retry_after, other.retry_after, reply.reason
        );
        assert!(
            reply.retry_after.is_some() && reply.retry_after == computed,
            "REPLY-HINT: the reply to a full share's refusal tells {:?}, the collector \
             reckons {computed:?} from two drains",
            reply.retry_after
        );
        assert!(
            reply.retry
                && reply.reason.contains(refusal.reason())
                && reply.reason.contains("(rank 7, executed 90, head 100)"),
            "REPLY-HINT-REASON: retry {}, reason {:?}",
            reply.retry,
            reply.reason
        );
        assert_eq!(
            other.retry_after, None,
            "REPLY-HINT-OTHER: a full rank's refusal tells a time"
        );
    }
}

#[cfg(test)]
mod rpc_bound_tests {
    use super::{
        full_refusals_note, log_submit_refusals, node_service_bind, submit_refusal_reason,
        submit_refusal_slot, NodeServiceBind, SubmitRefusalSummary, SubmitRefusals,
        SUBMIT_REFUSAL_NAMES, SUBMIT_REFUSAL_REPORT_INTERVAL,
    };
    use crate::util::log_capture::Capture;
    use quil_engine::message_collector::{Refusal, Share};
    use std::time::{Duration, Instant};

    /// NodeService authenticates no caller: a non-loopback address is served
    /// only with `listenGrpcAllowRemote`, otherwise loopback on its port.
    #[test]
    fn node_service_is_served_on_loopback_unless_remote_access_is_allowed() {
        let bind = |configured: &str, allow| node_service_bind(configured.to_string(), allow);
        assert_eq!(
            bind("127.0.0.1:8337", false),
            NodeServiceBind::Loopback("127.0.0.1:8337".into())
        );
        assert_eq!(
            bind("0.0.0.0:8337", false),
            NodeServiceBind::Refused {
                bind: "127.0.0.1:8337".into(),
                configured: "0.0.0.0:8337".into()
            }
        );
        assert_eq!(
            bind("192.0.2.4:9000", false),
            NodeServiceBind::Refused {
                bind: "127.0.0.1:9000".into(),
                configured: "192.0.2.4:9000".into()
            }
        );
        assert_eq!(
            bind("0.0.0.0:8337", true),
            NodeServiceBind::Remote("0.0.0.0:8337".into())
        );
        assert_eq!(
            bind("127.0.0.1:8337", true),
            NodeServiceBind::Loopback("127.0.0.1:8337".into())
        );
        assert_eq!(
            bind("not an address", false),
            NodeServiceBind::Loopback("not an address".into()),
            "left for the server to refuse"
        );
    }

    #[test]
    fn a_submit_a_regular_node_refuses_does_not_read_as_a_stall() {
        let reason = submit_refusal_reason(Refusal::NoProposer, 76_982, 0, 990_000);
        assert!(reason.contains("not an archive"), "{reason}");
        assert!(!reason.contains("executed"), "{reason}");
        assert!(submit_refusal_reason(Refusal::RankFull, 5, 6, 7)
            .contains("(rank 5, executed 6, head 7)"));
    }

    /// The first refused submit is logged at once, the rest summarized with
    /// the first refusal at least a minute after the previous line.
    #[test]
    fn refused_submits_are_logged_at_most_once_a_minute() {
        let mut refusals = SubmitRefusals::new();
        let start = Instant::now();
        assert_eq!(
            refusals.record(Refusal::InvalidShardFrame, "a".into(), start),
            Some(SubmitRefusalSummary {
                counts: [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                capacity_full: 0,
                latest_peer: "a".into(),
                latest_reason: Refusal::InvalidShardFrame.reason(),
                since_previous: None,
            })
        );
        for n in 1..100u64 {
            let at = start + Duration::from_secs(n % 59);
            assert_eq!(
                refusals.record(Refusal::UnknownShard, format!("p{n}"), at),
                None
            );
        }
        assert_eq!(
            refusals.record(
                Refusal::RankFull,
                "b".into(),
                start + SUBMIT_REFUSAL_REPORT_INTERVAL
            ),
            Some(SubmitRefusalSummary {
                counts: [0, 99, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                capacity_full: 0,
                latest_peer: "b".into(),
                latest_reason: Refusal::RankFull.reason(),
                since_previous: Some(SUBMIT_REFUSAL_REPORT_INTERVAL),
            })
        );
    }

    /// A bundle not in its canonical encoding is counted in a slot of its
    /// own, and its sender is told why and not to send it again.
    #[test]
    fn a_noncanonical_bundle_is_counted_and_its_sender_told() {
        use quil_engine::message_collector::{MessageCollector, SubmitOutcome};
        use quil_execution::message_envelope::CanonicalMessageBundle;
        let mut bytes = CanonicalMessageBundle {
            requests: vec![None],
            timestamp: 1,
        }
        .to_canonical_bytes()
        .unwrap();
        bytes.push(0);
        let outcome = MessageCollector::new().add_message_outcome(1, bytes);
        let SubmitOutcome::Filtered(refusal) = outcome else {
            panic!("NONCANONICAL HELD: {outcome:?}");
        };
        let summary = SubmitRefusals::new()
            .record(refusal, "a".into(), Instant::now())
            .expect("the first refusal is logged");
        let slot = SUBMIT_REFUSAL_NAMES
            .iter()
            .position(|name| *name == "not_canonical")
            .unwrap();
        assert_eq!(summary.counts[slot], 1);
        assert_eq!(summary.counts.iter().sum::<u64>(), 1);
        assert!(submit_refusal_reason(refusal, 5, 6, 7).contains("not in its canonical encoding"));
        assert!(!refusal.retryable());
    }

    /// A precommit copy refused for its sender's checks is counted in a slot
    /// of its own, and its sender is told why and to send it again.
    #[test]
    fn an_unchecked_precommit_is_counted_and_its_sender_told() {
        use quil_engine::message_collector::MessageCollector;
        let refusal = Refusal::PrecommitUnchecked;
        let summary = SubmitRefusals::new()
            .record(refusal, "a".into(), Instant::now())
            .expect("the first refusal is logged");
        let slot = SUBMIT_REFUSAL_NAMES
            .iter()
            .position(|name| *name == "precommit_unchecked")
            .unwrap();
        assert_eq!(summary.counts[slot], 1);
        assert_eq!(summary.counts.iter().sum::<u64>(), 1);
        let mc = MessageCollector::new();
        let reply = super::submit_refusal_reply(&mc, refusal, 5, (6, 7), Instant::now());
        assert!(
            reply.retry && reply.reason.contains("no signature check left"),
            "PRECOMMIT-TOLD: the sender is not told to send it again: {}",
            reply.reason
        );
    }

    /// What one refusal over `share` comes to: the slot it is counted in, and
    /// the level and text of the line `log_submit_refusals` writes for it.
    fn share_line(share: Share) -> (&'static str, &'static str, String) {
        let refusal = Refusal::ShareFull(share);
        let summary = SubmitRefusals::new()
            .record(refusal, "a".into(), Instant::now())
            .expect("the first refusal is logged");
        let counted: Vec<&str> = SUBMIT_REFUSAL_NAMES
            .iter()
            .copied()
            .zip(summary.counts)
            .filter(|(_, count)| *count > 0)
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            counted,
            [SUBMIT_REFUSAL_NAMES[submit_refusal_slot(refusal)]],
            "one refusal, one slot"
        );
        let logs = Capture::default();
        {
            let _guard = logs.install();
            log_submit_refusals(&summary, 7, 9);
        }
        let lines = logs.lines_with("gRPC submits refused");
        assert_eq!(lines.len(), 1, "one line: {lines:?}");
        let line = lines[0].clone();
        let level = if line.contains(" WARN ") {
            "warn"
        } else if line.contains(" INFO ") {
            "info"
        } else {
            "other"
        };
        eprintln!(
            "REACH share-full share={share:?} slot={} level={level} line={line:?}",
            counted[0]
        );
        (counted[0], level, line)
    }

    /// A storage epoch proof share full: counted as `share_full`, logged at
    /// info, with nothing to fix on this node.
    fn assert_expected(share: Share, tag: &str, names: &str) {
        let (slot, level, line) = share_line(share);
        assert_eq!(
            (slot, level),
            ("share_full", "info"),
            "{tag}: {share:?} counted as {slot} at {level}: {line}"
        );
        assert!(
            line.contains("share_full counts storage epoch proofs")
                && line.contains(names)
                && line.contains("nothing to fix on this node")
                && line.contains(Refusal::ShareFull(share).reason())
                && !line.contains("trails")
                && !line.contains("capacity messages"),
            "{tag}: {share:?} explained as {line}"
        );
    }

    /// A capacity messages' share full: counted as `rank_full` as on tip,
    /// at warn, naming capacity senders and not this node's execution.
    fn assert_capacity(share: Share, tag: &str) {
        let (slot, level, line) = share_line(share);
        assert_eq!(
            (slot, level),
            ("rank_full", "warn"),
            "{tag}: {share:?} counted as {slot} at {level}: {line}"
        );
        assert!(
            line.contains("members send capacity messages faster than GLOBAL carries them")
                && line.contains("latest_capacity_sender")
                && !line.contains("trails")
                && !line.contains("nothing to fix"),
            "{tag}: {share:?} explained as {line}"
        );
    }

    /// The room outside the reserve full: a full mempool, as on tip.
    #[test]
    fn a_full_unreserved_share_warns_as_a_full_rank() {
        let (slot, level, line) = share_line(Share::Unreserved);
        assert_eq!(
            (slot, level),
            ("rank_full", "warn"),
            "SHARE-LINE-UNRESERVED: counted as {slot} at {level}: {line}"
        );
        assert!(
            line.contains("trails its head")
                && !line.contains("capacity messages")
                && !line.contains("nothing to fix"),
            "SHARE-LINE-UNRESERVED: explained as {line}"
        );
    }

    #[test]
    fn a_full_capacity_share_warns_of_capacity_senders() {
        assert_capacity(Share::Capacity, "SHARE-LINE-CAPACITY");
    }

    #[test]
    fn a_full_other_capacity_share_warns_of_capacity_senders() {
        assert_capacity(Share::OtherCapacity, "SHARE-LINE-OTHER-CAPACITY");
    }

    #[test]
    fn a_full_member_share_warns_of_capacity_senders() {
        assert_capacity(Share::Member, "SHARE-LINE-MEMBER");
    }

    #[test]
    fn a_full_seal_share_is_expected_at_info() {
        assert_expected(Share::Seals, "SHARE-LINE-SEALS", "active provers' proofs");
    }

    /// Room in the active provers' share kept for another proof: counted
    /// apart from a full share, at info, explained as kept room.
    #[test]
    fn a_kept_seal_share_refusal_counts_apart_at_info() {
        let (slot, level, line) = share_line(Share::SealsKept);
        assert_eq!(
            (slot, level),
            ("seal_room_kept", "info"),
            "SHARE-LINE-KEPT: counted as {slot} at {level}: {line}"
        );
        assert!(
            line.contains("seal_room_kept counts active provers' storage epoch proofs")
                && line.contains("nothing to fix on this node")
                && line.contains(Refusal::ShareFull(Share::SealsKept).reason())
                && !line.contains("share_full counts")
                && !line.contains("trails"),
            "SHARE-LINE-KEPT: explained as {line}"
        );
    }

    #[test]
    fn a_full_other_seal_share_is_expected_at_info() {
        assert_expected(
            Share::OtherSeals,
            "SHARE-LINE-OTHER-SEALS",
            "other senders' proofs",
        );
    }

    #[test]
    fn a_full_sender_seal_share_is_expected_at_info() {
        assert_expected(Share::Sender, "SHARE-LINE-SENDER", "one sender's proofs");
    }

    /// Full refusals of every kind in one interval: the line warns and
    /// explains each kind once; an interval without one has no note.
    #[test]
    fn mixed_full_refusals_warn_and_explain_each_kind() {
        let mut refusals = SubmitRefusals::new();
        let start = Instant::now();
        refusals.record(Refusal::InvalidShardFrame, "a".into(), start);
        for refusal in [
            Refusal::RankFull,
            Refusal::ShareFull(Share::Capacity),
            Refusal::ShareFull(Share::Seals),
        ] {
            assert_eq!(refusals.record(refusal, "b".into(), start), None);
        }
        let summary = refusals
            .record(
                Refusal::ShareFull(Share::Member),
                "c".into(),
                start + SUBMIT_REFUSAL_REPORT_INTERVAL,
            )
            .expect("the interval's line is due");
        let (warns, note) = full_refusals_note(&summary).unwrap_or_default();
        eprintln!(
            "REACH share-full mixed counts={:?} note={note:?}",
            summary.counts
        );
        assert!(
            warns
                && note.contains("trails its head")
                && note.contains("members send capacity messages")
                && note.contains("share_full counts storage epoch proofs")
                && note.matches("rank_full").count() == 2,
            "SHARE-LINE-MIXED: {:?} explained as {note:?} (warns {warns})",
            summary.counts
        );
        assert_eq!(summary.capacity_full, 2, "SHARE-LINE-MIXED: {summary:?}");
        let quiet = SubmitRefusals::new()
            .record(Refusal::InvalidShardFrame, "a".into(), start)
            .expect("the first refusal is logged");
        assert_eq!(full_refusals_note(&quiet), None);
    }
}

#[cfg(test)]
mod shard_info_completeness_tests {
    use super::local_shard_info_incomplete;
    use num_bigint::BigInt;

    /// On 2026-10-27 GLOBAL committed outputs into two genesis-grid shards
    /// of a regular node's local view (4 KB each). With a nonzero basis and
    /// one L2 key, the release served that view: world 8 KB, two rows with
    /// no provers, none of the node's allocations, and no live shard for
    /// shield-all. Every genesis shard can gain such commits, so no local
    /// row count makes a regular node's view complete.
    #[test]
    fn a_regular_node_takes_archive_sizes() {
        for basis in [BigInt::from(1), BigInt::from(2_965_820_800_757_861u64)] {
            assert!(local_shard_info_incomplete(&basis, false));
        }
    }

    #[test]
    fn an_archive_serves_its_local_view() {
        assert!(!local_shard_info_incomplete(&BigInt::from(1), true));
        assert!(local_shard_info_incomplete(&BigInt::from(0), true));
    }
}

#[cfg(test)]
mod shard_submission_tests {
    use super::*;
    use quil_types::proto::node::node_service_server::NodeService as _;
    use std::collections::HashMap;
    use tokio::sync::mpsc;

    type Engines = Arc<parking_lot::RwLock<HashMap<Vec<u8>, ()>>>;

    /// A real node with no peers, as a shard's only prover finds itself on the
    /// shard's submission topic.
    struct LoneNode {
        p2p: quil_p2p::node::P2PHandle,
        inbound: mpsc::Receiver<quil_p2p::node::ReceivedMessage>,
        /// The loopback TCP port it listens on.
        port: u16,
        _sup: Supervisor<anyhow::Error>,
    }

    fn p2p_config() -> quil_config::P2PConfig {
        quil_config::P2PConfig {
            network: 99,
            bootstrap_peers: Vec::new(),
            direct_peers: Vec::new(),
            ..Default::default()
        }
    }

    /// Once the proof cap frame is set the sender of a bundle past the cap learns
    /// its count and the limit, and that resending is no use.
    #[test]
    fn a_bundle_past_the_proof_cap_is_refused_with_its_reason() {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        std::env::set_var(quil_engine::frame_bound::PROOF_CAP_FRAME_SETTING, "100");
        let transfers = |count: usize| {
            let tp = quil_execution::token_engine::TYPE_LATTICE_TRANSACTION;
            let request = Some(CanonicalMessageRequest {
                inner_type_prefix: tp,
                inner_bytes: tp.to_be_bytes().to_vec(),
            });
            CanonicalMessageBundle {
                requests: vec![request; count],
                timestamp: 1,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let refusal = refuse_unproposable(&transfers(65)).unwrap_err();
        assert!(!refusal.retry);
        assert!(
            refusal.reason.contains("65 proof units, past the 64"),
            "{}",
            refusal.reason
        );
        assert!(refuse_unproposable(&transfers(64)).is_ok());
    }

    /// Once the delivery cap frame is set a bundle past that cap is refused
    /// the same way.
    #[test]
    fn a_bundle_past_the_delivery_cap_is_refused_with_its_reason() {
        use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
        std::env::set_var("QUIL_DELIVERY_CAP_FRAME", "100");
        let deliveries = |count: usize| {
            let tp = quil_execution::token_intrinsic::constants::TYPE_COIN_DELIVERY;
            let request = Some(CanonicalMessageRequest {
                inner_type_prefix: tp,
                inner_bytes: tp.to_be_bytes().to_vec(),
            });
            CanonicalMessageBundle {
                requests: vec![request; count],
                timestamp: 1,
            }
            .to_canonical_bytes()
            .unwrap()
        };
        let refusal = refuse_unproposable(&deliveries(65))
            .expect_err("a bundle of 65 deliveries is refused once the frame is set");
        assert!(!refusal.retry);
        assert!(
            refusal.reason.contains("65 coin deliveries, past the 64"),
            "{}",
            refusal.reason
        );
        assert!(refuse_unproposable(&deliveries(64)).is_ok());
    }

    async fn start_node(config: &quil_config::P2PConfig) -> LoneNode {
        let mut sup = Supervisor::<anyhow::Error>::new();
        let node = quil_p2p::P2PNode::new_with_options(config, true, None).unwrap();
        let (p2p, inbound, port) = node
            .start_on_loopback(
                &mut sup,
                quil_p2p::node::ListenTransport::Tcp,
                quil_p2p::node::ListenFamily::Ip4,
            )
            .await
            .unwrap();
        LoneNode {
            p2p,
            inbound,
            port,
            _sup: sup,
        }
    }

    async fn lone_node() -> LoneNode {
        start_node(&p2p_config()).await
    }

    fn engines_of(applications: &[[u8; 32]]) -> Engines {
        Arc::new(parking_lot::RwLock::new(
            applications
                .iter()
                .map(|app| (quil_forest::encode_shard_bit_path(app, &[true]), ()))
                .collect(),
        ))
    }

    /// The RPC over the delivery path, as `spawn_all` wires it past the
    /// signature check.
    fn node_rpc(
        p2p: quil_p2p::node::P2PHandle,
        loopback: mpsc::Sender<quil_p2p::node::ReceivedMessage>,
        engines: Engines,
    ) -> quil_rpc::NodeRpcServer {
        quil_rpc::NodeRpcServer::new().with_send_handler_fn(Arc::new(
            move |domain, payload, _authentication| {
                let (p2p, loopback, engines) = (p2p.clone(), loopback.clone(), engines.clone());
                Box::pin(async move {
                    deliver_shard_submission(&p2p, &loopback, &engines, &domain, payload).await
                })
            },
        ))
    }

    async fn send(server: &quil_rpc::NodeRpcServer, domain: [u8; 32]) -> Result<(), tonic::Status> {
        server
            .send(tonic::Request::new(quil_types::proto::node::SendRequest {
                domain: domain.to_vec(),
                request: Some(quil_types::proto::global::MessageBundle {
                    requests: Vec::new(),
                    timestamp: 1,
                }),
                authentication: vec![1],
                delivery_data: Vec::new(),
            }))
            .await
            .map(|_| ())
    }

    #[derive(Clone, Default)]
    struct Logged(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Logged {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Logged {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
        /// Lines at info and above, on this test's thread, while the guard lives.
        fn start(&self) -> tracing::subscriber::DefaultGuard {
            let writer = self.clone();
            tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_max_level(tracing::Level::INFO)
                    .with_writer(move || writer.clone())
                    .finish(),
            )
        }
    }

    /// The shard's only prover has no peer on the submission topic, and its own
    /// engine can execute the submission: it takes it, and the sender is told
    /// it was taken.
    #[tokio::test]
    async fn a_send_from_the_only_prover_goes_to_its_own_engine() {
        let app = [0x41u8; 32];
        let node = lone_node().await;
        let (loopback, mut own_engines) = mpsc::channel(4);
        let server = node_rpc(node.p2p.clone(), loopback, engines_of(&[app]));
        let outcome = send(&server, app).await;
        let taken = own_engines.try_recv().ok();
        assert!(
            outcome.is_ok() && taken.is_some(),
            "a send from the shard's only prover: the node answered {outcome:?}, and its own \
             engines got {}",
            if taken.is_some() {
                "the submission"
            } else {
                "nothing"
            }
        );
        let taken = taken.unwrap();
        assert_eq!(
            taken.bitmask,
            quil_engine::bitmasks::app_prover_bitmask(&app),
            "the message loop routes the submission topic to the application's engines"
        );
        assert!(!taken.data.is_empty());
    }

    /// No peer on the topic and no engine of the application here: nothing can
    /// execute it now, which is not a verdict on the submission. The sender is
    /// told to retry, the operator is told once, and the node tried for a peer
    /// first.
    #[tokio::test]
    async fn a_send_nothing_here_can_take_is_unavailable_and_warned_once() {
        let (app, other) = ([0x42u8; 32], [0x43u8; 32]);
        let node = lone_node().await;
        let (loopback, mut own_engines) = mpsc::channel(4);
        let server = node_rpc(node.p2p.clone(), loopback, engines_of(&[other]));
        let logged = Logged::default();
        let _logging = logged.start();
        let started = std::time::Instant::now();
        let first = send(&server, app).await;
        let waited = started.elapsed();
        let code = first.as_ref().err().map(|status| status.code());
        let warnings = logged
            .text()
            .lines()
            .filter(|line| line.contains("WARN") && line.contains("submission"))
            .count();
        assert_eq!(
            code,
            Some(tonic::Code::Unavailable),
            "a send no prover could take: the node answered {first:?} and logged {warnings} \
             warnings about it; a sender cannot tell that from a bad signature and does not \
             resend"
        );
        assert!(
            own_engines.try_recv().is_err(),
            "no engine of the application here"
        );
        assert!(
            waited >= SUBMISSION_PEER_RETRY_WAIT * SUBMISSION_PEER_RETRIES,
            "refused after {waited:?}, without waiting for a peer on the topic"
        );
        send(&server, app).await.unwrap_err();
        let text = logged.text();
        let warned: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("submission not delivered"))
            .collect();
        assert_eq!(warned.len(), 1, "one warn for two sends in a row:\n{text}");
        for field in [
            "WARN",
            hex::encode(app).as_str(),
            "NoPeersSubscribedToTopic",
            "this node's peers or the network",
            "qclient node doctor",
        ] {
            assert!(warned[0].contains(field), "no {field} in: {}", warned[0]);
        }
    }

    /// The only prover's hand-over warns once, naming what it means.
    #[tokio::test]
    async fn a_hand_over_warns_once() {
        let app = [0x47u8; 32];
        let node = lone_node().await;
        let (loopback, _own_engines) = mpsc::channel(4);
        let server = node_rpc(node.p2p.clone(), loopback, engines_of(&[app]));
        let logged = Logged::default();
        let _logging = logged.start();
        send(&server, app).await.expect("handed over");
        send(&server, app).await.expect("handed over");
        let text = logged.text();
        let warned: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("handed to this node's own engines"))
            .collect();
        assert_eq!(warned.len(), 1, "one warn for two sends in a row:\n{text}");
        assert!(warned[0].contains(&hex::encode(app)), "{}", warned[0]);
    }

    /// Every node takes at most a budget of one publisher's submissions to an
    /// application in a window (`networking::PUBLISHER_BYTES`) and ignores the
    /// rest. A submission of this node's past it is refused to retry, not
    /// answered as sent while every other node drops it.
    #[tokio::test]
    async fn an_own_submission_past_the_mesh_budget_is_refused_to_retry() {
        let app = [0x48u8; 32];
        let node = lone_node().await;
        let (loopback, _own_engines) = mpsc::channel(4);
        let engines = engines_of(&[app]);
        let big = vec![1u8; 700 << 10];
        deliver_shard_submission(&node.p2p, &loopback, &engines, &app, big.clone())
            .await
            .expect("a window's first submission goes whatever its size");
        let second = deliver_shard_submission(&node.p2p, &loopback, &engines, &app, big).await;
        assert!(
            second
                .as_ref()
                .is_err_and(|refusal| refusal.retry && refusal.reason.contains("budget")),
            "OWN SUBMISSION PAST THE MESH BUDGET ANSWERED AS SENT: {second:?}"
        );
    }

    /// A message over the gossip limit fails the same on every resend, peers or
    /// not, and no engine here is handed what no peer could carry.
    #[tokio::test]
    async fn a_submission_too_large_for_gossip_stays_a_refusal() {
        let app = [0x44u8; 32];
        let node = lone_node().await;
        let (loopback, mut own_engines) = mpsc::channel(4);
        let refusal = deliver_shard_submission(
            &node.p2p,
            &loopback,
            &engines_of(&[app]),
            &app,
            vec![1u8; quil_p2p::protocol::MAX_MESSAGE_SIZE + 1],
        )
        .await
        .expect_err("over the limit");
        assert!(!refusal.retry, "{refusal:?}");
        assert!(refusal.reason.contains("MessageTooLarge"), "{refusal:?}");
        assert!(own_engines.try_recv().is_err());
    }

    /// The only prover's own queue is full, so nothing took the submission:
    /// answering success would lose it unseen.
    #[tokio::test]
    async fn a_hand_over_refused_by_a_full_queue_is_unavailable() {
        let app = [0x45u8; 32];
        let node = lone_node().await;
        let (loopback, _queue) = mpsc::channel(1);
        loopback
            .try_send(quil_p2p::node::ReceivedMessage {
                bitmask: Vec::new(),
                data: Vec::new(),
                from: Vec::new(),
                via: Vec::new(),
                direct: false,
                ack: None,
                received: None,
            })
            .unwrap();
        let server = node_rpc(node.p2p.clone(), loopback, engines_of(&[app]));
        let status = send(&server, app)
            .await
            .expect_err("a full queue took nothing");
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
    }

    /// With a peer on the topic the submission is gossiped and looped back as
    /// before, and an earlier failing condition logs its end.
    #[tokio::test]
    async fn a_send_with_a_peer_on_the_topic_is_gossiped_and_ends_the_condition() {
        let app = [0x46u8; 32];
        let topic = quil_engine::bitmasks::app_prover_bitmask(&app);
        let mut receiver = start_node(&p2p_config()).await;
        receiver
            .p2p
            .subscribe_confirmed(topic.clone())
            .await
            .unwrap();
        let mut sender_config = p2p_config();
        sender_config.bootstrap_peers = vec![format!(
            "/ip4/127.0.0.1/tcp/{}/p2p/{}",
            receiver.port, receiver.p2p.peer_id
        )];
        let sender = start_node(&sender_config).await;
        let cap = std::time::Duration::from_secs(120);
        let deadline = tokio::time::Instant::now() + cap;
        while sender
            .p2p
            .subscribed_peer_count(topic.clone())
            .await
            .unwrap()
            == 0
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the receiver's subscription never reached the sender"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(submission_undelivered_report(&app).is_some());
        let (loopback, mut own_engines) = mpsc::channel(4);
        let server = node_rpc(sender.p2p.clone(), loopback, engines_of(&[]));
        let logged = Logged::default();
        let _logging = logged.start();
        send(&server, app).await.expect("a peer is on the topic");
        let looped = own_engines.try_recv().expect("own engines get a copy");
        let gossiped = tokio::time::timeout(cap, receiver.inbound.recv())
            .await
            .expect("the peer gets the submission")
            .expect("the peer's channel stays open");
        assert_eq!(gossiped.data, looped.data);
        assert_eq!(gossiped.bitmask, topic);
        let text = logged.text();
        assert!(text.contains("reach peers again"), "{text}");
    }
}

#[cfg(test)]
mod worker_stream_limit_tests {
    use super::*;
    use quil_types::proto::global::StreamGlobalMessagesResponse;

    struct NoFrames;
    impl quil_rpc::global_service::FrameLookup for NoFrames {
        fn get_latest_frame(&self) -> Result<quil_types::proto::global::GlobalFrame, String> {
            Err("no frames".into())
        }
        fn get_frame(&self, _: u64) -> Result<quil_types::proto::global::GlobalFrame, String> {
            Err("no frames".into())
        }
    }

    /// The master's GlobalService on a local port, streaming what the
    /// returned sender fans out to a worker client subscribed to it.
    async fn subscribed_worker() -> (
        tokio::sync::broadcast::Sender<StreamGlobalMessagesResponse>,
        tonic::Streaming<StreamGlobalMessagesResponse>,
    ) {
        let (fan_out, _) = tokio::sync::broadcast::channel(4);
        let server = quil_rpc::GlobalRpcServer::new(Arc::new(NoFrames))
            .with_message_broadcast(fan_out.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming =
            tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(server.into_service())
                .serve_with_incoming(incoming),
        );
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = quil_engine::worker_node::master_global_client(channel);
        let stream = client
            .stream_global_messages(quil_types::proto::global::StreamGlobalMessagesRequest {})
            .await
            .unwrap()
            .into_inner();
        // The handler subscribed before it answered.
        assert_eq!(fan_out.receiver_count(), 1, "the worker is subscribed");
        (fan_out, stream)
    }

    fn message(bytes: usize) -> StreamGlobalMessagesResponse {
        StreamGlobalMessagesResponse {
            data: vec![0x5a; bytes],
            bitmask: quil_engine::bitmasks::GLOBAL_FRAME.to_vec(),
        }
    }

    /// A GLOBAL_* message over tonic's default 4 MiB (the size a devnet's
    /// workers refused, breaking their stream) reaches the worker whole.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_worker_receives_a_master_stream_message_over_4_mib() {
        let (fan_out, mut stream) = subscribed_worker().await;
        let size = 4_887_812;
        fan_out.send(message(size)).unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(60), stream.message())
            .await
            .expect("no message within 60 s");
        println!("REACH grpc-limit stream answered");
        let got = match got {
            Ok(Some(got)) => got,
            other => panic!("stream message over 4 MiB refused: {other:?}"),
        };
        assert_eq!(got.data.len(), size);
        assert_eq!(got.bitmask, quil_engine::bitmasks::GLOBAL_FRAME);
    }

    /// A message over the shared limit is refused, never truncated, and the
    /// worker's error names its size.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_master_stream_message_over_the_shared_limit_is_refused_with_its_size() {
        let (fan_out, mut stream) = subscribed_worker().await;
        let limit = quil_p2p::protocol::MAX_GRPC_MESSAGE_SIZE;
        fan_out.send(message(limit + 1)).unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(60), stream.message())
            .await
            .expect("no answer within 60 s");
        println!("REACH grpc-limit stream answered");
        let status = match got {
            Err(status) => status,
            Ok(other) => panic!(
                "over-limit message not refused: {:?}",
                other.map(|m| m.data.len())
            ),
        };
        assert_eq!(status.code(), tonic::Code::OutOfRange, "{status}");
        let sized = quil_engine::worker_node::refused_message_bytes(&status);
        assert!(
            sized.is_some_and(|bytes| bytes > limit as u64),
            "refused size unnamed: {sized:?} from {status}"
        );
    }
}

#[cfg(test)]
mod node_service_traffic_tests {
    use quil_types::proto::node::node_service_client::NodeServiceClient;
    use quil_types::proto::node::node_service_server::NodeServiceServer;
    use quil_types::proto::node::GetNodeInfoRequest;

    /// The NodeService listener counts the calls it serves, as its own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_node_service_listener_counts_its_calls() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let incoming =
            tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
        tokio::spawn(
            super::node_service_server()
                .add_service(NodeServiceServer::new(quil_rpc::NodeRpcServer::default()))
                .serve_with_incoming(incoming),
        );
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = NodeServiceClient::new(channel);
        client.get_node_info(GetNodeInfoRequest {}).await.unwrap();
        let counted: Vec<_> = quil_rpc::rpc_traffic::node_service()
            .take()
            .into_iter()
            .map(|method| (method.method, method.calls, method.callers))
            .collect();
        assert_eq!(
            counted,
            [("NodeService/GetNodeInfo", 1, 1)],
            "the listener's calls"
        );
        assert_eq!(quil_rpc::rpc_traffic::peer_listener().take(), []);
    }
}
