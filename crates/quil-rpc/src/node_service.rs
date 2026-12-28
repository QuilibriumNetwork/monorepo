use std::sync::Arc;
/// Canonical rank-1 identity encoding size (one packed polynomial) of the
/// QCT token suite; mirrors `quil_lattice_ct::...::membership::IDENTITY_BYTES`.
const IDENTITY_BYTES: usize = 3648;
/// Bounds both local aggregate cursors and forwarded cursor envelopes.
pub use quil_types::store::MAX_COIN_CHANGE_CURSOR_BYTES;
/// Canonical root record size: 8 + 32 + 1 + 8 + NODE_BYTES (six 1,216-byte proof-ring polynomials).
const NODE_BYTES: usize = 4 * 1216;
const ROOT_RECORD_BYTES: usize = 8 + 32 + 1 + 8 + NODE_BYTES;
use std::sync::atomic::{AtomicU64, Ordering};

use tonic::{Request, Response, Status};

use quil_engine::current_frame::CurrentFrame;
use quil_types::consensus::{
    epoch_for_frame, epoch_length_frames, EffectiveStatus, ProverRegistry, ShardInfoProvider,
};
use quil_types::proto::node::node_service_server::NodeService;
use quil_types::proto::{global, node};
use quil_types::store::ClockStore;

use crate::request_budget;

fn coin_witness_status(error: quil_types::error::QuilError) -> Status {
    use quil_types::error::QuilError;
    match error {
        QuilError::NotFound(message) | QuilError::ExecutionUnavailable(message) => {
            Status::unavailable(message)
        }
        QuilError::InvalidArgument(message) => Status::invalid_argument(message),
        other => Status::internal(format!("coin spend witness: {other}")),
    }
}

/// A legacy coin listing request's domain, owner and cursor.
pub fn legacy_coins_request(
    req: global::ListLegacyCoinsRequest,
) -> Result<([u8; 32], [u8; 32], Option<[u8; 32]>), Status> {
    let domain = req
        .domain
        .try_into()
        .map_err(|_| Status::invalid_argument("domain must be 32 bytes"))?;
    let owner = req
        .owner
        .try_into()
        .map_err(|_| Status::invalid_argument("owner must be 32 bytes"))?;
    let after = if req.after.is_empty() {
        None
    } else {
        Some(
            req.after
                .try_into()
                .map_err(|_| Status::invalid_argument("cursor must be empty or 32 bytes"))?,
        )
    };
    Ok((domain, owner, after))
}

/// A legacy coin page as sent, checked the same whether this node or a peer
/// produced it: ascending addresses past the cursor, within the page bound,
/// the cursor at the last coin, and more only after a non-empty page (so a
/// listing always advances).
pub fn legacy_coins_response(
    page: quil_types::store::LegacyCoinPageData,
    after: Option<[u8; 32]>,
) -> Result<global::ListLegacyCoinsResponse, Status> {
    let invalid = || Status::internal("invalid legacy coin page");
    let cursor_ok = match page.coins.last() {
        Some(last) => page.cursor == Some(last.address),
        None => !page.has_more,
    };
    if page.coins.len() > quil_types::store::MAX_LEGACY_COINS_PER_PAGE || !cursor_ok {
        return Err(invalid());
    }
    let mut previous = after;
    for coin in &page.coins {
        if previous.is_some_and(|previous| coin.address <= previous) {
            return Err(invalid());
        }
        previous = Some(coin.address);
    }
    Ok(global::ListLegacyCoinsResponse {
        coins: page
            .coins
            .into_iter()
            .map(|coin| global::LegacyCoin {
                address: coin.address.to_vec(),
                amount: coin.amount.to_le_bytes().to_vec(),
                origin: coin.origin.to_vec(),
                shielded: coin.shielded,
            })
            .collect(),
        cursor: page
            .cursor
            .map(|cursor| cursor.to_vec())
            .unwrap_or_default(),
        has_more: page.has_more,
    })
}

// Rebuilding an entire domain accumulator is CPU/memory intensive. Acquire
// before spawning, and retain the permit in the worker even if the RPC cancels.
const COIN_WITNESS_SLOTS: usize = 2;
static COIN_WITNESS_WORKERS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(COIN_WITNESS_SLOTS);
// A scan or escrow page is one bounded read of a retained snapshot. Every
// wallet whose own node lacks the application pages through an archive, and
// with two shared slots and no queue a few wallets refused everyone else
// ("no node serving application ... answered this node").
const COIN_SCAN_SLOTS: usize = 8;
pub(crate) static COIN_SCAN_WORKERS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(COIN_SCAN_SLOTS);
static COIN_READ_WAITERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// How long a coin read waits for a worker before the node answers busy.
pub(crate) const COIN_READ_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// Coin reads waiting for a worker beyond which more are refused at once.
const MAX_COIN_READ_WAITERS: usize = 128;

/// Keys one retro seniority request may name; a merge names a handful.
const MAX_RETRO_SENIORITY_KEYS: usize = 32;
/// Each key scans the four retro tables, so lookups run one at a time.
static RETRO_SENIORITY_WORKER: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
static RETRO_SENIORITY_WAITERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// A status read walks up to a lookback of headers and several roots, each
/// briefly under the commit lock, so they run one at a time.
static MINT_STATUS_WORKER: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
static MINT_STATUS_WAITERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Requests waiting for a one-at-a-time worker (retro seniority, mint
/// status) beyond which more are refused at once. Each pool counts its own
/// waiters, so a burst on one never refuses another's callers.
const MAX_SINGLE_WORKER_WAITERS: usize = 8;

/// Coin reads since the last summary, by how they got a worker or why not.
struct CoinReadCounts {
    at_once: AtomicU64,
    after_wait: AtomicU64,
    refused_queue_full: AtomicU64,
    refused_after_wait: AtomicU64,
    /// Cancelled by their caller while waiting.
    abandoned: AtomicU64,
    peak_waiting: std::sync::atomic::AtomicUsize,
}

impl CoinReadCounts {
    const fn new() -> Self {
        Self {
            at_once: AtomicU64::new(0),
            after_wait: AtomicU64::new(0),
            refused_queue_full: AtomicU64::new(0),
            refused_after_wait: AtomicU64::new(0),
            abandoned: AtomicU64::new(0),
            peak_waiting: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Reads served and refused since the last call; the rest restart.
    fn take_served_refused(&self) -> (u64, u64) {
        let take = |count: &AtomicU64| count.swap(0, Ordering::Relaxed);
        take(&self.abandoned);
        self.peak_waiting.store(0, Ordering::Relaxed);
        (
            take(&self.at_once) + take(&self.after_wait),
            take(&self.refused_queue_full) + take(&self.refused_after_wait),
        )
    }
}

static COIN_READS: CoinReadCounts = CoinReadCounts::new();
/// Mint status and retro seniority reads, each counted apart from the coin
/// reads as they wait in their own queues.
static MINT_STATUS_READS: CoinReadCounts = CoinReadCounts::new();
static RETRO_SENIORITY_READS: CoinReadCounts = CoinReadCounts::new();

/// A worker slot from `workers`, waiting briefly in a bounded queue when all
/// are busy.
async fn coin_read_permit(
    workers: &'static tokio::sync::Semaphore,
    what: &str,
) -> Result<tokio::sync::SemaphorePermit<'static>, Status> {
    queued_permit(
        workers,
        &COIN_READ_WAITERS,
        MAX_COIN_READ_WAITERS,
        &COIN_READS,
        what,
    )
    .await
}

/// A slot from `workers`, waiting up to [`COIN_READ_WAIT`] when all are
/// busy, as one of at most `max_waiters` callers counted in `waiters`; the
/// rest are answered busy at once. A caller cancelled while it waits leaves
/// the count. Each outcome counts into `counts`.
async fn queued_permit(
    workers: &'static tokio::sync::Semaphore,
    waiters: &'static std::sync::atomic::AtomicUsize,
    max_waiters: usize,
    counts: &'static CoinReadCounts,
    what: &str,
) -> Result<tokio::sync::SemaphorePermit<'static>, Status> {
    if let Ok(permit) = workers.try_acquire() {
        counts.at_once.fetch_add(1, Ordering::Relaxed);
        return Ok(permit);
    }
    let busy = || Status::resource_exhausted(format!("{what} workers busy; retry later"));
    // A cancelled RPC drops this future mid-wait; the place still leaves.
    let Some(place) = crate::queue_place::QueuePlace::take(waiters, max_waiters) else {
        counts.refused_queue_full.fetch_add(1, Ordering::Relaxed);
        return Err(busy());
    };
    let place = place.abandoned_into(&counts.abandoned);
    counts
        .peak_waiting
        .fetch_max(place.queued(), Ordering::Relaxed);
    let acquired = tokio::time::timeout(COIN_READ_WAIT, workers.acquire()).await;
    place.leave();
    match acquired {
        Ok(Ok(permit)) => {
            counts.after_wait.fetch_add(1, Ordering::Relaxed);
            Ok(permit)
        }
        _ => {
            counts.refused_after_wait.fetch_add(1, Ordering::Relaxed);
            Err(busy())
        }
    }
}

/// Coin reads (wallet scans, legacy pages, witnesses, mint status) and retro
/// seniority lookups a node served to wallets since the last call, and its
/// slots and queue now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoinReadInterval {
    /// Slots held now, of `COIN_SCAN_SLOTS` scan, `COIN_WITNESS_SLOTS`
    /// witness and 1 mint status.
    pub scan_held: usize,
    pub witness_held: usize,
    pub mint_status_held: usize,
    /// Reads waiting for a slot now, and the most at once this interval.
    pub waiting: usize,
    pub peak_waiting: usize,
    pub at_once: u64,
    pub after_wait: u64,
    /// Refused at once: `MAX_COIN_READ_WAITERS` already waited.
    pub refused_queue_full: u64,
    /// Refused after waiting `COIN_READ_WAIT` for a slot.
    pub refused_after_wait: u64,
    pub abandoned: u64,
    /// Mint status and retro seniority reads, each in its own queue of
    /// `MAX_SINGLE_WORKER_WAITERS`: served, and refused busy either way.
    pub mint_status_served: u64,
    pub mint_status_refused: u64,
    pub retro_seniority_served: u64,
    pub retro_seniority_refused: u64,
}

impl CoinReadInterval {
    /// The counts since the last call; each call starts a new interval.
    pub fn take() -> Self {
        let take = |count: &AtomicU64| count.swap(0, Ordering::Relaxed);
        let held = |workers: &tokio::sync::Semaphore, slots: usize| {
            slots.saturating_sub(workers.available_permits())
        };
        let waiting = COIN_READ_WAITERS.load(Ordering::Relaxed);
        let (mint_status_served, mint_status_refused) = MINT_STATUS_READS.take_served_refused();
        let (retro_seniority_served, retro_seniority_refused) =
            RETRO_SENIORITY_READS.take_served_refused();
        Self {
            scan_held: held(&COIN_SCAN_WORKERS, COIN_SCAN_SLOTS),
            witness_held: held(&COIN_WITNESS_WORKERS, COIN_WITNESS_SLOTS),
            mint_status_held: held(&MINT_STATUS_WORKER, 1),
            waiting,
            peak_waiting: COIN_READS
                .peak_waiting
                .swap(waiting, Ordering::Relaxed)
                .max(waiting),
            at_once: take(&COIN_READS.at_once),
            after_wait: take(&COIN_READS.after_wait),
            refused_queue_full: take(&COIN_READS.refused_queue_full),
            refused_after_wait: take(&COIN_READS.refused_after_wait),
            abandoned: take(&COIN_READS.abandoned),
            mint_status_served,
            mint_status_refused,
            retro_seniority_served,
            retro_seniority_refused,
        }
    }

    fn refused(&self) -> u64 {
        self.refused_queue_full
            + self.refused_after_wait
            + self.mint_status_refused
            + self.retro_seniority_refused
    }

    /// The summary's level: none for an idle node, warn when it refused.
    fn level(&self) -> Option<tracing::Level> {
        if self.refused() > 0 {
            Some(tracing::Level::WARN)
        } else if *self == Self::default() {
            None
        } else {
            Some(tracing::Level::INFO)
        }
    }

    fn log(&self, seconds: u64) {
        macro_rules! summary {
            ($level:ident, $message:literal) => {
                tracing::$level!(
                    interval_s = seconds,
                    scan_held = self.scan_held,
                    witness_held = self.witness_held,
                    mint_status_held = self.mint_status_held,
                    waiting = self.waiting,
                    peak_waiting = self.peak_waiting,
                    at_once = self.at_once,
                    after_wait = self.after_wait,
                    refused_queue_full = self.refused_queue_full,
                    refused_after_wait = self.refused_after_wait,
                    abandoned = self.abandoned,
                    mint_status_served = self.mint_status_served,
                    mint_status_refused = self.mint_status_refused,
                    retro_seniority_served = self.retro_seniority_served,
                    retro_seniority_refused = self.retro_seniority_refused,
                    $message
                )
            };
        }
        match self.level() {
            Some(tracing::Level::WARN) => summary!(
                warn,
                "coin reads refused busy: wallets retry and scan slowly; if \
                 refusals persist, check this host's CPU and store I/O (slow \
                 pages hold the slots) and how many wallets scan through it"
            ),
            Some(_) => summary!(info, "coin reads served"),
            None => {}
        }
    }
}

/// Coin reads are summarized at most this often.
pub const COIN_READ_SUMMARY_EVERY: std::time::Duration = std::time::Duration::from_secs(300);

/// Log the coin reads since the last summary, once `COIN_READ_SUMMARY_EVERY`
/// has passed; the first call only starts the interval, so the first summary
/// also counts reads served before it. Call it from a periodic tick.
pub fn log_coin_reads() {
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(elapsed) = coin_read_summary_due(&mut last, std::time::Instant::now()) {
        CoinReadInterval::take().log(elapsed.as_secs());
    }
}

/// The time since the summary before when one is due at `now`, which then
/// starts the next interval; the first call only starts one.
fn coin_read_summary_due(
    last: &mut Option<std::time::Instant>,
    now: std::time::Instant,
) -> Option<std::time::Duration> {
    let Some(since) = *last else {
        *last = Some(now);
        return None;
    };
    let elapsed = now.saturating_duration_since(since);
    if elapsed < COIN_READ_SUMMARY_EVERY {
        return None;
    }
    *last = Some(now);
    Some(elapsed)
}

/// One page of a wallet scan as a provider answers it.
trait ScanPage: Sized {
    fn entries(&self) -> usize;
    fn has_more(&self) -> bool;
    fn snapshot_id(&self) -> [u8; 32];
    fn cursor(&self) -> Option<[u8; 32]>;
    /// Append `next`, the page read after this one's cursor, when it
    /// continues the same scan; `false` leaves this page as it was.
    fn append(&mut self, next: Self) -> bool;
}

impl ScanPage for quil_types::store::CoinPageData {
    fn entries(&self) -> usize {
        self.coins.len()
    }
    fn has_more(&self) -> bool {
        self.has_more
    }
    fn snapshot_id(&self) -> [u8; 32] {
        self.snapshot_id
    }
    fn cursor(&self) -> Option<[u8; 32]> {
        self.cursor
    }
    fn append(&mut self, next: Self) -> bool {
        if next.network != self.network
            || next.snapshot_id != self.snapshot_id
            || next.change_cursor != self.change_cursor
            || next.root_record != self.root_record
            || next.cursor < self.cursor
        {
            return false;
        }
        self.coins.extend(next.coins);
        self.cursor = next.cursor;
        self.has_more = next.has_more;
        true
    }
}

impl ScanPage for quil_types::store::EscrowPageData {
    fn entries(&self) -> usize {
        self.escrows.len()
    }
    fn has_more(&self) -> bool {
        self.has_more
    }
    fn snapshot_id(&self) -> [u8; 32] {
        self.snapshot_id
    }
    fn cursor(&self) -> Option<[u8; 32]> {
        self.cursor
    }
    fn append(&mut self, next: Self) -> bool {
        if next.network != self.network
            || next.snapshot_id != self.snapshot_id
            || next.cursor < self.cursor
        {
            return false;
        }
        self.escrows.extend(next.escrows);
        self.cursor = next.cursor;
        self.has_more = next.has_more;
        true
    }
}

/// A scan page of up to `entries` coins or escrows, read through `read`,
/// which answers provider pages of at most
/// [`quil_types::store::DEFAULT_SCAN_PAGE_ENTRIES`] from one retained
/// snapshot. The page continues while another provider page surely fits,
/// with at most `entries / DEFAULT_SCAN_PAGE_ENTRIES` provider pages in all,
/// so a larger page costs the node no more per entry than the default one,
/// and the default page is exactly one provider page. A continuation that
/// fails ends the page early: the wallet's next request meets the failure.
fn gather_scan_page<P, F>(
    entries: usize,
    snapshot_id: Option<[u8; 32]>,
    after: Option<[u8; 32]>,
    mut read: F,
) -> quil_types::error::Result<Option<P>>
where
    P: ScanPage,
    F: FnMut(Option<&[u8; 32]>, Option<&[u8; 32]>) -> quil_types::error::Result<Option<P>>,
{
    use quil_types::store::DEFAULT_SCAN_PAGE_ENTRIES;
    let Some(mut page) = read(snapshot_id.as_ref(), after.as_ref())? else {
        return Ok(None);
    };
    for _ in 1..entries / DEFAULT_SCAN_PAGE_ENTRIES {
        if !page.has_more() || page.entries() + DEFAULT_SCAN_PAGE_ENTRIES > entries {
            break;
        }
        let (id, Some(cursor)) = (page.snapshot_id(), page.cursor()) else {
            break;
        };
        let Ok(Some(next)) = read(Some(&id), Some(&cursor)) else {
            break;
        };
        if !page.append(next) {
            break;
        }
    }
    Ok(Some(page))
}

/// Handler installed by the caller to route a Go-CLI `submit_message`
/// into the same message-collection pipeline used by
/// `GlobalService::submit_global_message`. Returns an error string
/// surfaced as `Status::invalid_argument`.
pub type UserSubmitHandler = Arc<dyn Fn(Vec<u8>) -> Result<(), String> + Send + Sync>;

/// A provider must resolve the application's execution venue and return its
/// pricing inputs together. Never synthesize this from shard-info totals.
#[derive(Clone, Debug)]
pub struct TokenFeeSnapshot {
    pub network: [u8; 32],
    pub observed_frame: u64,
    pub global_execution: bool,
    pub difficulty: u64,
    pub world_state_bytes: u64,
    pub fee_multiplier_vote: u64,
}
/// `(application, global_venue)`: `global_venue` asks for the global frame
/// materializer's pricing inputs instead of the application's current venue.
pub type TokenFeeProvider =
    Arc<dyn Fn([u8; 32], bool) -> quil_types::error::Result<TokenFeeSnapshot> + Send + Sync>;
static TOKEN_FEE_WORKERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

/// A worker entry for populating WorkerInfoResponse.
/// No WorkerManager trait exists yet — the caller pushes entries directly.
#[derive(Debug, Clone)]
pub struct WorkerEntry {
    pub core_id: u32,
    pub filter: Vec<u8>,
    pub available_storage: u64,
    pub total_storage: u64,
    pub manually_managed: bool,
    pub allocated: bool,
    pub execution: Option<node::WorkerExecution>,
    /// Above the configured worker count (`WorkerManager::is_draining`).
    pub draining: bool,
}

/// gRPC NodeService implementation with live node state.
/// Forwards a coin-witness request to a node holding the application.
pub type RemoteCoinWitnesses = Arc<
    dyn Fn(
            [u8; 32],
            Vec<[u8; 32]>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Option<quil_types::store::CoinWitnessBundle>>
                    + Send,
            >,
        > + Send
        + Sync,
>;

/// Forwards one vertex read to a node holding the application, as
/// `(present, blob)`.
pub type RemoteVertex = Arc<
    dyn Fn(
            [u8; 32],
            Vec<u8>,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<(bool, Vec<u8>)>> + Send>>
        + Send
        + Sync,
>;

/// Forwarded feed statuses retain UNIMPLEMENTED for older peers.
pub type RemoteCoinChanges = Arc<
    dyn Fn(
            [u8; 32],
            Vec<u8>,
            u32,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<quil_types::store::CoinChangesPageData, Status>,
                    > + Send,
            >,
        > + Send
        + Sync,
>;

/// Forwards one coin-scan page to a node that holds the application, asking
/// for pages of up to the given number of coins (`max_coins`). `Err`
/// carries the asked peers' reasons for declining, for the wallet's status.
pub type RemoteCoinPage = Arc<
    dyn Fn(
            [u8; 32],
            Option<[u8; 32]>,
            Option<[u8; 32]>,
            u32,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<quil_types::store::CoinPageData, String>>
                    + Send,
            >,
        > + Send
        + Sync,
>;

/// Forwards one legacy coin page — `(domain, owner, after)` — to an archive.
pub type RemoteLegacyCoins = Arc<
    dyn Fn(
            [u8; 32],
            [u8; 32],
            Option<[u8; 32]>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Option<quil_types::store::LegacyCoinPageData>>
                    + Send,
            >,
        > + Send
        + Sync,
>;

/// Forwards one escrow-scan page, as [`RemoteCoinPage`] does a coin page.
pub type RemoteEscrowPage = Arc<
    dyn Fn(
            [u8; 32],
            Option<[u8; 32]>,
            Option<[u8; 32]>,
            u32,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Option<quil_types::store::EscrowPageData>> + Send>,
        > + Send
        + Sync,
>;

/// Every local worker store holding part of an application. An error means
/// coverage changed while resolving the stores; an empty list uses the master.
pub type AppHypergraphStores = Arc<
    dyn Fn(&[u8]) -> Result<Vec<Arc<dyn quil_types::store::HypergraphStore>>, Status> + Send + Sync,
>;

/// Sees every shard info this node serves, with the details its rows were
/// built from, in the same order.
pub type ShardInfoObserver =
    Arc<dyn Fn(&node::GetShardInfoResponse, &[quil_types::consensus::ShardDetail]) + Send + Sync>;

/// This node's seat's share of a shard's certificates, by shard filter.
pub type CertificateShareProvider =
    Arc<dyn Fn(&[u8]) -> Option<node::CertificateShare> + Send + Sync>;

/// The seat concentration of a shard's session this node sits in, by shard
/// filter.
pub type SeatConcentrationProvider =
    Arc<dyn Fn(&[u8]) -> Option<node::SeatConcentration> + Send + Sync>;

pub struct NodeRpcServer {
    pub peer_id: String,
    pub version: Vec<u8>,
    pub patch_number: Vec<u8>,
    /// Source of truth for "what frame is this node on right now."
    /// Use `current_frame.effective()` for any consumer that needs
    /// the current frame — the `last_received_frame` field on the
    /// `NodeInfoResponse` proto is populated from this same value.
    pub current_frame: Arc<CurrentFrame>,
    pub last_global_head_frame: Arc<AtomicU64>,
    pub prover_address: Vec<u8>,
    pub reachable: bool,
    pub frame_cadence_provider:
        Option<Arc<dyn Fn(&[u8]) -> Option<node::FrameCadence> + Send + Sync>>,
    /// The seat concentration of a shard's session this node sits in.
    pub seat_concentration_provider: Option<SeatConcentrationProvider>,
    /// This node's seat's share of a shard's certificates
    /// (`ShardRewardInfo.certificate_share`); `None` for no seat.
    pub certificate_share_provider: Option<CertificateShareProvider>,
    /// Sees every shard info served: the node's health conditions judge
    /// the peer-reported and committed heads in it.
    pub shard_info_observer: Option<ShardInfoObserver>,

    // Stores and registries (optional — None means unavailable).
    pub prover_registry: Option<Arc<dyn ProverRegistry>>,
    pub shard_info_provider: Option<Arc<dyn ShardInfoProvider>>,
    pub token_fee_provider: Option<TokenFeeProvider>,
    pub clock_store: Option<Arc<dyn ClockStore>>,
    pub hypergraph_store: Option<Arc<dyn quil_types::store::HypergraphStore>>,
    /// Local stores for a vertex's application, instead of the master store.
    pub app_hypergraph_stores: Option<AppHypergraphStores>,
    /// See [`NodeRpcServer::with_application_coverage`].
    pub application_coverage: Option<Arc<dyn Fn(&[u8]) -> bool + Send + Sync>>,
    /// See [`NodeRpcServer::with_remote_coin_page`].
    pub remote_coin_page: Option<RemoteCoinPage>,
    pub remote_coin_changes: Option<RemoteCoinChanges>,
    pub remote_escrow_page: Option<RemoteEscrowPage>,
    /// See [`NodeRpcServer::with_remote_legacy_coins`].
    pub remote_legacy_coins: Option<RemoteLegacyCoins>,
    /// See [`NodeRpcServer::with_remote_vertex`].
    pub remote_vertex: Option<RemoteVertex>,
    /// See [`NodeRpcServer::with_remote_coin_witnesses`].
    pub remote_coin_witnesses: Option<RemoteCoinWitnesses>,
    /// QCT3 coin/escrow discovery and membership/mint witnesses.
    pub coin_witness_provider: Option<Arc<dyn quil_types::store::CoinWitnessProvider>>,
    pub submit_handler: Option<UserSubmitHandler>,
    /// Optional Prometheus text-format snapshot handle. When present,
    /// `get_metrics` returns the rendered text as response bytes.
    pub metrics_renderer: Option<Arc<dyn Fn() -> String + Send + Sync>>,
    /// Handler for admin-side worker control.
    pub worker_control: Option<Arc<dyn WorkerControl>>,
    /// Snapshot function returning the current peer-info cache for
    /// `get_peer_info`. Each entry is a raw `CanonicalPeerInfo`
    /// decoded from GLOBAL_PEER_INFO bitmask.
    pub peer_info_snapshot: Option<Arc<dyn Fn() -> Vec<quil_p2p::CanonicalPeerInfo> + Send + Sync>>,
    /// This node's own reachability for `get_node_info`: its p2p listeners,
    /// AutoNAT's view and the addresses its PeerInfo announces.
    pub node_reachability: Option<Arc<dyn Fn() -> node::NodeReachability + Send + Sync>>,
    /// Optional traversal-proof generator. Given
    /// `(domain, atom_type, phase_type, keys)`, returns the serialized
    /// `MultiKeyTraversalProof` bytes. Implemented by the caller so
    /// the RPC crate doesn't have to link the live hypergraph CRDT.
    pub traversal_proof_generator: Option<TraversalProofGenerator>,
    /// Optional handler for `NodeService::Send` — verifies
    /// authentication and routes the MessageBundle.
    pub send_handler_fn: Option<SendHandler>,
    /// When unset, `peer_score` in `GetNodeInfo` returns 0.
    pub peer_score_provider: Option<PeerScoreProvider>,
    /// The configured worker count, refreshed with `workers`; 0 unknown.
    pub worker_capacity: Arc<std::sync::atomic::AtomicU32>,
    /// How many shards the node sees halted for too few provers, for
    /// `GetNodeInfo`; unreported when unset.
    pub halted_shards: Option<Arc<dyn Fn() -> u32 + Send + Sync>>,
    pub workers: Arc<std::sync::RwLock<Vec<WorkerEntry>>>,
    /// This process's gossip traffic counters, reported by `GetNodeInfo`.
    pub gossip_traffic: Option<Arc<quil_p2p::GossipTraffic>>,
}

/// Async closure returning the local node's peer-score as `f64`. The
/// handler casts to `u64` by truncation.
pub type PeerScoreProvider =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = f64> + Send>> + Send + Sync>;

/// Closure signature for traversal-proof generation.
pub type TraversalProofGenerator =
    Arc<dyn Fn([u8; 32], String, String, Vec<Vec<u8>>) -> Result<Vec<u8>, String> + Send + Sync>;

/// Closure signature for `NodeService::Send`. Arguments are
/// `(domain, payload, authentication)`. Verifies the Ed448
/// authentication over the payload under the
/// `NODE_AUTHENTICATION || domain` prefix, then routes the
/// MessageBundle to the correct BlossomSub bitmask. A refusal with `retry`
/// (no route to a node that can execute it now) answers `Unavailable`, which a
/// sender resends; any other answers `Unauthenticated`.
pub type SendHandler = Arc<
    dyn Fn(
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), crate::global_service::SubmitRefusal>>
                    + Send,
            >,
        > + Send
        + Sync,
>;

/// Admin hook for NodeService worker controls (set_manually_managed,
/// request_join). Implemented by the caller in main.rs to bridge to
/// the live `WorkerManager` and the prover submission pipeline.
pub trait WorkerControl: Send + Sync {
    fn set_manually_managed(&self, core_id: u32, manually_managed: bool) -> Result<(), String>;

    /// Force an immediate `ProverJoin` for the given filters,
    /// bypassing the lifecycle's cooldown + readiness gate. Returns as
    /// soon as the request has been validated and (when `worker_ids`
    /// is supplied) the target workers are pinned — the VDF, sign,
    /// and publish work runs in a detached background task. RPC ack
    /// means "request queued, workers pinned", NOT "message on the
    /// wire". The TUI's await-confirm loop observes alloc landing
    /// separately.
    ///
    /// `worker_ids` is optional. When non-empty it MUST be parallel
    /// to `filters` (one entry per filter, in order). Each
    /// `(filters[i], worker_ids[i])` pair is pre-bound synchronously
    /// so the reconcile pass matches each landing allocation back to
    /// its intended worker via `worker.filter == alloc.filter` —
    /// closing the prior bug where the reconciler `pop()`ed from
    /// `manual_pending` / `idle_workers` with no knowledge of which
    /// manual worker the operator picked for which filter. When
    /// empty, falls back to the legacy reconcile-side pick.
    fn request_join<'a>(
        &'a self,
        filters: Vec<Vec<u8>>,
        worker_ids: Vec<u32>,
        delegate: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>;
}

impl NodeRpcServer {
    pub fn new() -> Self {
        Self {
            peer_id: String::new(),
            version: vec![2, 1, 0],
            patch_number: vec![quil_config::PATCH_NUMBER],
            current_frame: CurrentFrame::new(),
            last_global_head_frame: Arc::new(AtomicU64::new(0)),
            prover_address: Vec::new(),
            reachable: false,
            frame_cadence_provider: None,
            seat_concentration_provider: None,
            certificate_share_provider: None,
            shard_info_observer: None,
            prover_registry: None,
            shard_info_provider: None,
            token_fee_provider: None,
            clock_store: None,
            hypergraph_store: None,
            app_hypergraph_stores: None,
            application_coverage: None,
            remote_coin_page: None,
            remote_coin_changes: None,
            remote_escrow_page: None,
            remote_legacy_coins: None,
            remote_vertex: None,
            remote_coin_witnesses: None,
            coin_witness_provider: None,
            submit_handler: None,
            metrics_renderer: None,
            worker_control: None,
            peer_info_snapshot: None,
            node_reachability: None,
            traversal_proof_generator: None,
            send_handler_fn: None,
            peer_score_provider: None,
            worker_capacity: Arc::default(),
            halted_shards: None,
            workers: Arc::new(std::sync::RwLock::new(Vec::new())),
            gossip_traffic: None,
        }
    }

    pub fn with_token_fee_provider(mut self, provider: TokenFeeProvider) -> Self {
        self.token_fee_provider = Some(provider);
        self
    }

    pub fn with_peer_score_provider(mut self, provider: PeerScoreProvider) -> Self {
        self.peer_score_provider = Some(provider);
        self
    }

    pub fn with_peer_id(mut self, peer_id: String) -> Self {
        self.peer_id = peer_id;
        self
    }
    pub fn with_frame_counters(
        mut self,
        current_frame: Arc<CurrentFrame>,
        last_head: Arc<AtomicU64>,
    ) -> Self {
        self.current_frame = current_frame;
        self.last_global_head_frame = last_head;
        self
    }
    pub fn with_prover_address(mut self, address: Vec<u8>) -> Self {
        self.prover_address = address;
        self
    }
    pub fn with_reachable(mut self, reachable: bool) -> Self {
        self.reachable = reachable;
        self
    }
    pub fn with_prover_registry(mut self, registry: Arc<dyn ProverRegistry>) -> Self {
        self.prover_registry = Some(registry);
        self
    }
    pub fn with_frame_cadence_provider(
        mut self,
        provider: Arc<dyn Fn(&[u8]) -> Option<node::FrameCadence> + Send + Sync>,
    ) -> Self {
        self.frame_cadence_provider = Some(provider);
        self
    }
    pub fn with_seat_concentration_provider(mut self, provider: SeatConcentrationProvider) -> Self {
        self.seat_concentration_provider = Some(provider);
        self
    }
    pub fn with_certificate_share_provider(mut self, provider: CertificateShareProvider) -> Self {
        self.certificate_share_provider = Some(provider);
        self
    }
    pub fn with_shard_info_observer(mut self, observer: ShardInfoObserver) -> Self {
        self.shard_info_observer = Some(observer);
        self
    }
    pub fn with_shard_info_provider(mut self, provider: Arc<dyn ShardInfoProvider>) -> Self {
        self.shard_info_provider = Some(provider);
        self
    }
    pub fn with_clock_store(mut self, store: Arc<dyn ClockStore>) -> Self {
        self.clock_store = Some(store);
        self
    }
    /// Refuse a state read for an application this node does not hold, rather
    /// than returning an empty answer that a caller cannot tell apart from
    /// "there is nothing there". Applications with no declared coverage hook
    /// are served as before.
    // Regression helper for the production serves_application/coverage_error policy.
    #[allow(dead_code)]
    fn require_application_coverage(&self, application: &[u8]) -> Result<(), Status> {
        if self.serves_application(application) {
            return Ok(());
        }
        Err(self.coverage_error(application))
    }

    /// Whether this node holds `application`'s state. With no coverage hook
    /// wired every application is served, as before.
    fn serves_application(&self, application: &[u8]) -> bool {
        self.application_coverage
            .as_ref()
            .is_none_or(|serves| serves(application))
    }

    fn coverage_error(&self, application: &[u8]) -> Status {
        Status::unavailable(format!(
            "this node does not serve application {}; read through a node covering it, or an archive",
            hex::encode(&application[..application.len().min(32)])
        ))
    }

    /// Continue durable reads on the backend selected by a snapshot.
    /// Remote statuses, including UNIMPLEMENTED, reach the wallet unchanged.
    pub fn with_remote_coin_changes(mut self, remote: RemoteCoinChanges) -> Self {
        self.remote_coin_changes = Some(remote);
        self
    }

    /// Forward a coin scan to a node that holds the application, when this one
    /// does not. The page it returns faces exactly the same validation as a
    /// local page — a peer is a source of data, not of authority.
    pub fn with_remote_coin_page(mut self, remote: RemoteCoinPage) -> Self {
        self.remote_coin_page = Some(remote);
        self
    }

    pub fn with_remote_escrow_page(mut self, remote: RemoteEscrowPage) -> Self {
        self.remote_escrow_page = Some(remote);
        self
    }

    /// Ask an archive for legacy coins when this node has no complete owner
    /// index (every node but an archive). Pages face the local validation.
    pub fn with_remote_legacy_coins(mut self, remote: RemoteLegacyCoins) -> Self {
        self.remote_legacy_coins = Some(remote);
        self
    }

    /// `owner`'s legacy coins from this node's own owner index, never
    /// forwarded: what a peer asking this node is served. `None` when this
    /// node cannot list them.
    pub async fn legacy_coins_local(
        &self,
        domain: [u8; 32],
        owner: [u8; 32],
        after: Option<[u8; 32]>,
    ) -> Result<Option<quil_types::store::LegacyCoinPageData>, Status> {
        let Some(provider) = self.coin_witness_provider.clone() else {
            return Ok(None);
        };
        let permit = coin_read_permit(&COIN_SCAN_WORKERS, "legacy coin").await?;
        request_budget::spawn_blocking(move || {
            let _permit = permit;
            provider.legacy_coins(&domain, &owner, after.as_ref())
        })
        .await
        .map_err(|e| Status::internal(format!("legacy coin task: {e}")))?
        .map_err(coin_witness_status)
    }

    /// Forward a vertex read to a node holding the application. A forwarded
    /// coin scan is not usable without this: the wallet reads spent markers as
    /// vertices to decide which coins it can still spend.
    pub fn with_remote_vertex(mut self, remote: RemoteVertex) -> Self {
        self.remote_vertex = Some(remote);
        self
    }

    /// Forward coin witnesses to a node holding the application, so a holder
    /// can spend a coin from a node that does not cover it.
    pub fn with_remote_coin_witnesses(mut self, remote: RemoteCoinWitnesses) -> Self {
        self.remote_coin_witnesses = Some(remote);
        self
    }

    /// Whether this node can answer for an application's state at all: it
    /// covers the application's shards, or holds it because it materializes
    /// everything. A node that cannot must say so — answering "empty" for an
    /// application it does not hold is indistinguishable from "you have
    /// nothing", which reads as a zero balance for a token the caller owns.
    pub fn with_application_coverage(
        mut self,
        serves: Arc<dyn Fn(&[u8]) -> bool + Send + Sync>,
    ) -> Self {
        self.application_coverage = Some(serves);
        self
    }

    /// Route vertex reads for applications whose state lives outside the
    /// node's own hypergraph store (see `app_hypergraph_stores`).
    pub fn with_app_hypergraph_stores(mut self, resolver: AppHypergraphStores) -> Self {
        self.app_hypergraph_stores = Some(resolver);
        self
    }

    pub fn with_hypergraph_store(
        mut self,
        store: Arc<dyn quil_types::store::HypergraphStore>,
    ) -> Self {
        self.hypergraph_store = Some(store);
        self
    }
    pub fn with_coin_witness_provider(
        mut self,
        provider: Arc<dyn quil_types::store::CoinWitnessProvider>,
    ) -> Self {
        self.coin_witness_provider = Some(provider);
        self
    }
    pub fn with_submit_handler(mut self, handler: UserSubmitHandler) -> Self {
        self.submit_handler = Some(handler);
        self
    }
    pub fn with_metrics_renderer(
        mut self,
        renderer: Arc<dyn Fn() -> String + Send + Sync>,
    ) -> Self {
        self.metrics_renderer = Some(renderer);
        self
    }
    pub fn with_gossip_traffic(mut self, traffic: Arc<quil_p2p::GossipTraffic>) -> Self {
        self.gossip_traffic = Some(traffic);
        self
    }
    pub fn with_worker_control(mut self, ctl: Arc<dyn WorkerControl>) -> Self {
        self.worker_control = Some(ctl);
        self
    }
    pub fn with_peer_info_snapshot(
        mut self,
        snapshot: Arc<dyn Fn() -> Vec<quil_p2p::CanonicalPeerInfo> + Send + Sync>,
    ) -> Self {
        self.peer_info_snapshot = Some(snapshot);
        self
    }
    pub fn with_node_reachability(
        mut self,
        reachability: Arc<dyn Fn() -> node::NodeReachability + Send + Sync>,
    ) -> Self {
        self.node_reachability = Some(reachability);
        self
    }
    pub fn with_traversal_proof_generator(mut self, generator: TraversalProofGenerator) -> Self {
        self.traversal_proof_generator = Some(generator);
        self
    }
    pub fn with_send_handler_fn(mut self, handler: SendHandler) -> Self {
        self.send_handler_fn = Some(handler);
        self
    }
    pub fn with_workers_view(mut self, workers: Arc<std::sync::RwLock<Vec<WorkerEntry>>>) -> Self {
        self.workers = workers;
        self
    }
    /// The configured worker count `GetNodeInfo` reports.
    pub fn with_worker_capacity(mut self, capacity: Arc<std::sync::atomic::AtomicU32>) -> Self {
        self.worker_capacity = capacity;
        self
    }
    /// The count of shards halted for too few provers `GetNodeInfo` reports.
    pub fn with_halted_shards(mut self, halted: Arc<dyn Fn() -> u32 + Send + Sync>) -> Self {
        self.halted_shards = Some(halted);
        self
    }
}

impl Default for NodeRpcServer {
    fn default() -> Self {
        Self::new()
    }
}

#[tonic::async_trait]
impl NodeService for NodeRpcServer {
    async fn get_peer_info(
        &self,
        _request: Request<node::GetPeerInfoRequest>,
    ) -> Result<Response<node::PeerInfoResponse>, Status> {
        let entries = match &self.peer_info_snapshot {
            Some(f) => f(),
            None => Vec::new(),
        };
        let peer_info: Vec<node::PeerInfo> = entries
            .into_iter()
            .map(|i| node::PeerInfo {
                peer_id: i.peer_id,
                reachability: i
                    .reachability
                    .into_iter()
                    .map(|r| node::Reachability {
                        filter: r.filter,
                        pubsub_multiaddrs: r.pubsub_multiaddrs,
                        stream_multiaddrs: r.stream_multiaddrs,
                    })
                    .collect(),
                timestamp: i.timestamp,
                version: i.version,
                patch_number: i.patch_number,
                capabilities: i
                    .capabilities
                    .into_iter()
                    .map(|c| node::Capability {
                        protocol_identifier: c.protocol_identifier,
                        additional_metadata: c.additional_metadata,
                    })
                    .collect(),
                public_key: i.public_key,
                signature: i.signature,
                last_received_frame: i.last_received_frame,
                last_global_head_frame: i.last_global_head_frame,
            })
            .collect();
        Ok(Response::new(node::PeerInfoResponse { peer_info }))
    }

    async fn get_node_info(
        &self,
        _request: Request<node::GetNodeInfoRequest>,
    ) -> Result<Response<node::NodeInfoResponse>, Status> {
        // The non-Send `RwLockReadGuard` must not cross the
        // peer-score `await` below.
        let (running, allocated) = {
            let workers = self.workers.read().unwrap();
            let running = workers.len() as u32;
            let allocated = workers.iter().filter(|w| w.allocated).count() as u32;
            (running, allocated)
        };

        let mut seniority_bytes = vec![0u8; 8];
        let mut shard_allocations = Vec::new();

        if let Some(ref registry) = self.prover_registry {
            if let Ok(Some(info)) = registry.get_prover_info(&self.prover_address) {
                let s = info.seniority;
                seniority_bytes = s.to_be_bytes().to_vec();

                // Use the shared `current_frame.effective()` for the
                // 720-frame grace check. This is the single source
                // of truth — populated by the BlossomSub receive
                // loop, archive poller, and frame materializer, so
                // it stays fresh on any node regardless of its
                // role (archive, observer, or full prover) and
                // regardless of where the latest frame came from.
                let current_frame = self.current_frame.effective();
                for alloc in &info.allocations {
                    // Return live allocations, PLUS `ExpiredEpoch` ones. An
                    // Active data-shard allocation that missed its per-epoch
                    // re-confirm reads as `ExpiredEpoch` (recoverable — the
                    // prover re-registers leaf roots and becomes Active again),
                    // so surfacing it lets the client warn the operator instead
                    // of the allocation silently vanishing. The truly terminal
                    // states (Rejected/Kicked/ExpiredJoining/ExpiredLeaving) are
                    // still filtered out.
                    let eff = alloc.effective_status(current_frame);
                    if !(eff.is_live() || eff == EffectiveStatus::ExpiredEpoch) {
                        continue;
                    }
                    shard_allocations.push(node::ShardAllocationInfo {
                        filter: alloc.confirmation_filter.clone(),
                        status: alloc.status as u32,
                        join_frame_number: alloc.join_frame_number,
                        join_confirm_frame_number: alloc.join_confirm_frame_number,
                        leave_frame_number: alloc.leave_frame_number,
                        last_active_frame_number: alloc.last_active_frame_number,
                        epoch: alloc.epoch,
                        leave_confirm_frame_number: alloc.leave_confirm_frame_number,
                    });
                }
            }
        }

        let peer_score = match &self.peer_score_provider {
            Some(provider) => {
                let score = provider().await;
                if score.is_finite() && score >= 0.0 {
                    score as u64
                } else {
                    0
                }
            }
            None => 0,
        };

        Ok(Response::new(node::NodeInfoResponse {
            frame_cadence: self.frame_cadence_provider.as_ref().and_then(|p| p(&[])),
            peer_id: self.peer_id.clone(),
            peer_score,
            version: self.version.clone(),
            peer_seniority: seniority_bytes,
            running_workers: running,
            allocated_workers: allocated,
            patch_number: self.patch_number.clone(),
            last_received_frame: self.current_frame.effective(),
            last_global_head_frame: self.last_global_head_frame.load(Ordering::Relaxed),
            reachable: self.reachable,
            node_reachability: self.node_reachability.as_ref().map(|f| f()),
            shard_allocations,
            // Epoch is derived from the same frame the effective-status grace
            // checks above used (`current_frame.effective()`), so the client's
            // epoch matches the one the allocations were evaluated against.
            current_epoch: epoch_for_frame(self.current_frame.effective()),
            worker_capacity: self.worker_capacity.load(Ordering::Relaxed),
            halted_shards: self.halted_shards.as_ref().map(|count| count()),
            epoch_length_frames: epoch_length_frames(),
            gossip_traffic: self
                .gossip_traffic
                .as_ref()
                .map(|traffic| traffic.snapshot().to_proto()),
            store_io: quil_forest::store_io::latest().map(|report| report.to_proto()),
        }))
    }

    async fn get_worker_info(
        &self,
        _request: Request<node::GetWorkerInfoRequest>,
    ) -> Result<Response<node::WorkerInfoResponse>, Status> {
        let workers = self.workers.read().unwrap();
        let info: Vec<node::WorkerInfo> = workers
            .iter()
            .map(|w| node::WorkerInfo {
                core_id: w.core_id,
                filter: w.filter.clone(),
                available_storage: w.available_storage,
                total_storage: w.total_storage,
                manually_managed: w.manually_managed,
                execution: w.execution.clone(),
                draining: w.draining,
            })
            .collect();

        Ok(Response::new(node::WorkerInfoResponse {
            worker_info: info,
        }))
    }

    async fn send(
        &self,
        request: Request<node::SendRequest>,
    ) -> Result<Response<node::SendResponse>, Status> {
        let handler = self
            .send_handler_fn
            .as_ref()
            .ok_or_else(|| Status::unavailable("send handler not wired"))?;
        let req = request.into_inner();
        if req.authentication.is_empty() {
            return Err(Status::invalid_argument("authentication required"));
        }
        let Some(bundle) = req.request else {
            return Err(Status::invalid_argument("request required"));
        };
        // Summarise what's in the bundle so the operator can see
        // which TUI action drove the call (Join / Leave / Confirm /
        // etc.) rather than just an opaque "send".
        let action_summary = describe_message_bundle(&bundle);
        tracing::info!(
            domain_len = req.domain.len(),
            requests = bundle.requests.len(),
            actions = %action_summary,
            "Send RPC received"
        );
        // The signing payload is canonical-bytes, not prost-encoded.
        let payload =
            quil_execution::message_envelope::proto_message_bundle_to_canonical_bytes(&bundle)
                .map_err(|e| Status::internal(format!("canonicalize: {e}")))?;
        handler(req.domain, payload, req.authentication)
            .await
            .map_err(|refusal| {
                if refusal.retry {
                    Status::unavailable(format!("send not delivered: {}", refusal.reason))
                } else {
                    Status::unauthenticated(format!("send rejected: {}", refusal.reason))
                }
            })?;
        Ok(Response::new(node::SendResponse {
            delivery_data: Vec::new(),
        }))
    }

    async fn get_coin_witnesses(
        &self,
        request: Request<node::GetCoinWitnessesRequest>,
    ) -> Result<Response<node::GetCoinWitnessesResponse>, Status> {
        let req = request.into_inner();
        let domain: [u8; 32] = req
            .domain
            .try_into()
            .map_err(|_| Status::invalid_argument("domain must be 32 bytes"))?;
        if req.addresses.is_empty() || req.addresses.len() > 4 {
            return Err(Status::invalid_argument(
                "request must contain one to four addresses",
            ));
        }
        let addresses: Vec<[u8; 32]> = req
            .addresses
            .into_iter()
            .map(|address| {
                address
                    .try_into()
                    .map_err(|_| Status::invalid_argument("coin address must be 32 bytes"))
            })
            .collect::<Result<_, _>>()?;
        if addresses
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != addresses.len()
        {
            return Err(Status::invalid_argument("duplicate coin addresses"));
        }
        let expected = addresses.clone();
        // Local when this node covers the application; otherwise a node that
        // does. Either source faces the dimension and path checks below.
        let result = if self.serves_application(&domain) {
            let provider = self
                .coin_witness_provider
                .as_ref()
                .ok_or_else(|| Status::unavailable("coin witness provider not available"))?
                .clone();
            let permit = coin_read_permit(&COIN_WITNESS_WORKERS, "coin witness").await?;
            request_budget::spawn_blocking(move || {
                let _permit = permit;
                provider.coin_witnesses(&domain, &addresses)
            })
            .await
            .map_err(|e| Status::internal(format!("coin witness task: {e}")))?
            .map_err(coin_witness_status)?
            .ok_or_else(|| Status::unimplemented("coin witnesses are not enabled"))?
        } else {
            let remote = self
                .remote_coin_witnesses
                .as_ref()
                .ok_or_else(|| self.coverage_error(&domain))?;
            remote(domain, addresses).await.ok_or_else(|| {
                Status::unavailable(format!(
                    "no node serving application {} answered this node",
                    hex::encode(domain)
                ))
            })?
        };
        if !(1..=32).contains(&result.depth)
            || result.root_record.len() != ROOT_RECORD_BYTES
            || result.root_record.get(..8) != Some(b"QCT3RT\0\x02".as_slice())
            || result.root_record.get(40) != Some(&result.depth)
            || result.witnesses.len() != expected.len()
        {
            return Err(Status::internal("invalid coin witness dimensions"));
        }
        for (witness, address) in result.witnesses.iter().zip(&expected) {
            let count = if witness.found {
                usize::from(result.depth)
            } else {
                0
            };
            if &witness.address != address
                || witness.siblings.len() != count
                || witness.right.len() != count
                || witness.siblings.iter().any(|node| node.len() != NODE_BYTES)
            {
                return Err(Status::internal("invalid coin witness path"));
            }
        }
        let response = node::GetCoinWitnessesResponse {
            network: result.network.to_vec(),
            root_record: result.root_record,
            witnesses: result
                .witnesses
                .into_iter()
                .map(|witness| node::CoinWitness {
                    address: witness.address.to_vec(),
                    found: witness.found,
                    siblings: witness.siblings,
                    right: witness.right,
                })
                .collect(),
        };
        if prost::Message::encoded_len(&response) >= 1 << 20 {
            return Err(Status::resource_exhausted(
                "coin witness response exceeds size limit",
            ));
        }
        Ok(Response::new(response))
    }

    async fn list_escrows(
        &self,
        request: Request<node::ListCoinsRequest>,
    ) -> Result<Response<node::ListEscrowsResponse>, Status> {
        let req = request.into_inner();
        let domain: [u8; 32] = req
            .domain
            .try_into()
            .map_err(|_| Status::invalid_argument("domain must be 32 bytes"))?;
        let optional_address = |bytes: Vec<u8>| -> Result<Option<[u8; 32]>, Status> {
            if bytes.is_empty() {
                Ok(None)
            } else {
                bytes.try_into().map(Some).map_err(|_| {
                    Status::invalid_argument("scan identity and cursor must be empty or 32 bytes")
                })
            }
        };
        let snapshot_id = optional_address(req.snapshot_id)?;
        let after = optional_address(req.after)?;
        if after.is_some() && snapshot_id.is_none() {
            return Err(Status::invalid_argument(
                "continuation requires snapshot identity",
            ));
        }
        let entries = quil_types::store::scan_page_entries(req.max_coins);
        let page = if self.serves_application(&domain) {
            let provider = self
                .coin_witness_provider
                .as_ref()
                .ok_or_else(|| Status::unavailable("coin provider not available"))?
                .clone();
            let permit = coin_read_permit(&COIN_SCAN_WORKERS, "coin scan").await?;
            request_budget::spawn_blocking(move || {
                let _permit = permit;
                gather_scan_page(entries, snapshot_id, after, |id, after| {
                    provider.escrow_page(&domain, id, after)
                })
            })
            .await
            .map_err(|e| Status::internal(format!("escrow scan task: {e}")))?
            .map_err(coin_witness_status)?
            .ok_or_else(|| Status::unimplemented("escrow scan is not enabled"))?
        } else {
            let remote = self
                .remote_escrow_page
                .as_ref()
                .ok_or_else(|| self.coverage_error(&domain))?;
            // The clamped size: a peer allowing more would fail validation.
            remote(domain, snapshot_id, after, entries as u32)
                .await
                .ok_or_else(|| {
                    Status::unavailable(format!(
                        "no node serving application {} answered this node",
                        hex::encode(domain)
                    ))
                })?
        };
        if snapshot_id.is_some_and(|id| id != page.snapshot_id)
            || page.escrows.len() > entries
            || (page.has_more && (page.cursor.is_none() || page.cursor <= after))
            || page.cursor < after
        {
            return Err(Status::internal("invalid coin scan page"));
        }
        let mut previous = after;
        for (address, blob) in &page.escrows {
            if previous.is_some_and(|old| *address <= old)
                || page.cursor.is_none_or(|cursor| *address > cursor)
                || blob.is_empty()
                || blob.len() > 64 * 1024
            {
                return Err(Status::internal("invalid coin scan escrow"));
            }
            previous = Some(*address);
        }
        let response = node::ListEscrowsResponse {
            network: page.network.to_vec(),
            snapshot_id: page.snapshot_id.to_vec(),
            escrows: page
                .escrows
                .into_iter()
                .map(|(address, raw_data)| node::Escrow {
                    address: address.to_vec(),
                    raw_data,
                })
                .collect(),
            cursor: page
                .cursor
                .map(|cursor| cursor.to_vec())
                .unwrap_or_default(),
            has_more: page.has_more,
        };
        if prost::Message::encoded_len(&response) > quil_types::store::scan_page_bytes(entries) {
            return Err(Status::resource_exhausted(
                "coin scan response exceeds size limit",
            ));
        }
        Ok(Response::new(response))
    }

    async fn list_coins(
        &self,
        request: Request<node::ListCoinsRequest>,
    ) -> Result<Response<node::ListCoinsResponse>, Status> {
        let req = request.into_inner();
        let domain: [u8; 32] = req
            .domain
            .try_into()
            .map_err(|_| Status::invalid_argument("domain must be 32 bytes"))?;
        let optional_address = |bytes: Vec<u8>| -> Result<Option<[u8; 32]>, Status> {
            if bytes.is_empty() {
                Ok(None)
            } else {
                bytes.try_into().map(Some).map_err(|_| {
                    Status::invalid_argument("scan identity and cursor must be empty or 32 bytes")
                })
            }
        };
        let snapshot_id = optional_address(req.snapshot_id)?;
        let after = optional_address(req.after)?;
        if after.is_some() && snapshot_id.is_none() {
            return Err(Status::invalid_argument(
                "continuation requires snapshot identity",
            ));
        }
        let entries = quil_types::store::scan_page_entries(req.max_coins);
        // Local when this node covers the application; otherwise a node that
        // does. Either way the page is validated below before it is returned.
        let page = if self.serves_application(&domain) {
            let provider = self
                .coin_witness_provider
                .as_ref()
                .ok_or_else(|| Status::unavailable("coin provider not available"))?
                .clone();
            let permit = coin_read_permit(&COIN_SCAN_WORKERS, "coin scan").await?;
            request_budget::spawn_blocking(move || {
                let _permit = permit;
                gather_scan_page(entries, snapshot_id, after, |id, after| {
                    provider.coin_page(&domain, id, after)
                })
            })
            .await
            .map_err(|e| Status::internal(format!("coin scan task: {e}")))?
            .map_err(coin_witness_status)?
            .ok_or_else(|| Status::unimplemented("coin scan is not enabled"))?
        } else {
            let remote = self
                .remote_coin_page
                .as_ref()
                .ok_or_else(|| self.coverage_error(&domain))?;
            // The peers' own reasons travel with the refusal, so the wallet
            // learns why its node could not read the application. The peer is
            // asked for the clamped size: one allowing more would fail below.
            remote(domain, snapshot_id, after, entries as u32)
                .await
                .map_err(|reasons| {
                    Status::unavailable(format!(
                        "no node serving application {} answered this node: {reasons}",
                        hex::encode(domain)
                    ))
                })?
        };
        // A rootless page can advance past non-coin records. It never carries
        // coins; only a final page proves this snapshot contains none.
        let root_valid = if page.root_record.is_empty() {
            page.coins.is_empty()
        } else {
            page.root_record.len() == ROOT_RECORD_BYTES
                && page.root_record.get(..8) == Some(b"QCT3RT\0\x02".as_slice())
                && page
                    .root_record
                    .get(40)
                    .is_some_and(|depth| (1..=32).contains(depth))
        };
        if snapshot_id.is_some_and(|id| id != page.snapshot_id)
            || !root_valid
            || page.coins.len() > entries
            || (page.has_more && (page.cursor.is_none() || page.cursor <= after))
            || page.cursor < after
        {
            return Err(Status::internal("invalid coin scan page"));
        }
        let mut previous = after;
        for coin in &page.coins {
            if previous.is_some_and(|address| coin.address <= address)
                || page.cursor.is_none_or(|cursor| coin.address > cursor)
                || coin.owner.len() != IDENTITY_BYTES
                || coin.commitment.len() != 10368
                || coin.memo.len() != 1115
            {
                return Err(Status::internal("invalid coin scan coin"));
            }
            previous = Some(coin.address);
        }
        if page.change_cursor.len() > MAX_COIN_CHANGE_CURSOR_BYTES {
            return Err(Status::internal("coin change cursor exceeds size limit"));
        }
        let response = node::ListCoinsResponse {
            change_cursor: page.change_cursor,
            network: page.network.to_vec(),
            snapshot_id: page.snapshot_id.to_vec(),
            root_record: page.root_record,
            coins: page
                .coins
                .into_iter()
                .map(|coin| node::ConfidentialCoin {
                    address: coin.address.to_vec(),
                    frame_number: coin.frame_number,
                    position: coin.position,
                    owner: coin.owner,
                    commitment: coin.commitment,
                    memo: coin.memo,
                })
                .collect(),
            cursor: page
                .cursor
                .map(|cursor| cursor.to_vec())
                .unwrap_or_default(),
            has_more: page.has_more,
        };
        if prost::Message::encoded_len(&response) > quil_types::store::scan_page_bytes(entries) {
            return Err(Status::resource_exhausted(
                "coin scan response exceeds size limit",
            ));
        }
        Ok(Response::new(response))
    }

    async fn list_coin_changes(
        &self,
        request: Request<node::ListCoinChangesRequest>,
    ) -> Result<Response<node::ListCoinChangesResponse>, Status> {
        let req = request.into_inner();
        let domain: [u8; 32] = req
            .domain
            .try_into()
            .map_err(|_| Status::invalid_argument("domain must be 32 bytes"))?;
        if req.cursor.len() > MAX_COIN_CHANGE_CURSOR_BYTES {
            return Err(Status::invalid_argument(
                "coin change cursor exceeds size limit",
            ));
        }
        let entries = quil_types::store::scan_page_entries(req.max_coins);
        // A forwarded cursor stays on its original backend even if this
        // node acquired local coverage after it issued the cursor.
        let forwarded = req.cursor.first() == Some(&2);
        let page = if !self.serves_application(&domain)
            || (forwarded && self.remote_coin_changes.is_some())
        {
            self.remote_coin_changes
                .as_ref()
                .ok_or_else(|| self.coverage_error(&domain))?(
                domain,
                req.cursor.clone(),
                entries as u32,
            )
            .await?
        } else {
            let provider = self
                .coin_witness_provider
                .as_ref()
                .ok_or_else(|| Status::unimplemented("coin changes are not enabled"))?
                .clone();
            let cursor = req.cursor.clone();
            let permit = coin_read_permit(&COIN_SCAN_WORKERS, "coin changes").await?;
            request_budget::spawn_blocking(move || {
                let _permit = permit;
                provider.coin_changes(&domain, &cursor, entries)
            })
            .await
            .map_err(|e| Status::internal(format!("coin changes task: {e}")))?
            .map_err(coin_witness_status)?
            .ok_or_else(|| Status::unimplemented("coin changes are not enabled"))?
        };
        if page.coins.len() > entries
            || page.cursor.len() > MAX_COIN_CHANGE_CURSOR_BYTES
            || (page.reset && (!page.coins.is_empty() || page.has_more || !page.cursor.is_empty()))
            || (!page.reset && page.cursor.is_empty())
            || (page.has_more && page.cursor == req.cursor)
        {
            return Err(Status::internal("invalid coin changes page"));
        }
        for coin in &page.coins {
            if coin.owner.len() != IDENTITY_BYTES
                || coin.commitment.len() != 10368
                || coin.memo.len() != 1115
            {
                return Err(Status::internal("invalid coin changes coin"));
            }
        }
        let response = node::ListCoinChangesResponse {
            network: page.network.to_vec(),
            coins: page
                .coins
                .into_iter()
                .map(|coin| node::ConfidentialCoin {
                    address: coin.address.to_vec(),
                    frame_number: coin.frame_number,
                    owner: coin.owner,
                    commitment: coin.commitment,
                    memo: coin.memo,
                    position: coin.position,
                })
                .collect(),
            next_cursor: page.cursor,
            has_more: page.has_more,
            reset: page.reset,
        };
        if prost::Message::encoded_len(&response) > quil_types::store::scan_page_bytes(entries) {
            return Err(Status::resource_exhausted(
                "coin changes response exceeds size limit",
            ));
        }
        Ok(Response::new(response))
    }

    async fn list_legacy_coins(
        &self,
        request: Request<global::ListLegacyCoinsRequest>,
    ) -> Result<Response<global::ListLegacyCoinsResponse>, Status> {
        let (domain, owner, after) = legacy_coins_request(request.into_inner())?;
        let page = match self.legacy_coins_local(domain, owner, after).await? {
            Some(page) => page,
            None => {
                let remote = self.remote_legacy_coins.as_ref().ok_or_else(|| {
                    Status::unavailable("this node keeps no legacy coin index; ask an archive")
                })?;
                remote(domain, owner, after)
                    .await
                    .ok_or_else(|| Status::unavailable("no archive answered for legacy coins"))?
            }
        };
        Ok(Response::new(legacy_coins_response(page, after)?))
    }

    async fn get_mint_authorization_witness(
        &self,
        request: Request<node::GetMintAuthorizationWitnessRequest>,
    ) -> Result<Response<node::GetMintAuthorizationWitnessResponse>, Status> {
        let receipt: [u8; 32] = request
            .into_inner()
            .receipt
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("mint authorization receipt must be 32 bytes"))?;
        let provider = self
            .coin_witness_provider
            .as_ref()
            .ok_or_else(|| Status::unavailable("coin witness provider not available"))?
            .clone();
        let witness =
            request_budget::spawn_blocking(move || provider.mint_authorization_witness(&receipt))
                .await
                .map_err(|_| Status::internal("mint authorization witness worker failed"))?
                .map_err(|e| {
                    if e.is_execution_unavailable() {
                        Status::unavailable(format!("mint authorization witness: {e}"))
                    } else {
                        Status::internal(format!("mint authorization witness: {e}"))
                    }
                })?;
        if witness.forest_proof.len()
            > quil_execution::token_intrinsic::reward_witness::MAX_REWARD_PROOF_BYTES
            || (witness.found && witness.global_root.len() != 32)
        {
            return Err(Status::internal(
                "invalid mint authorization witness from provider",
            ));
        }
        Ok(Response::new(node::GetMintAuthorizationWitnessResponse {
            found: witness.found,
            forest_proof: witness.forest_proof,
            cited_frame: witness.cited_frame,
            global_root: witness.global_root,
        }))
    }

    async fn get_mint_authorization_status(
        &self,
        request: Request<node::GetMintAuthorizationStatusRequest>,
    ) -> Result<Response<node::GetMintAuthorizationStatusResponse>, Status> {
        let receipt: [u8; 32] = request
            .into_inner()
            .receipt
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("mint authorization receipt must be 32 bytes"))?;
        let provider = self
            .coin_witness_provider
            .as_ref()
            .ok_or_else(|| Status::unavailable("coin witness provider not available"))?
            .clone();
        let permit = queued_permit(
            &MINT_STATUS_WORKER,
            &MINT_STATUS_WAITERS,
            MAX_SINGLE_WORKER_WAITERS,
            &MINT_STATUS_READS,
            "mint authorization status",
        )
        .await?;
        let status = request_budget::spawn_blocking(move || {
            let _permit = permit;
            provider.mint_authorization_status(&receipt)
        })
        .await
        .map_err(|_| Status::internal("mint authorization status worker failed"))?
        .map_err(|e| {
            if e.is_execution_unavailable() {
                Status::unavailable(format!("mint authorization status: {e}"))
            } else {
                Status::internal(format!("mint authorization status: {e}"))
            }
        })?;
        Ok(Response::new(node::GetMintAuthorizationStatusResponse {
            state: status.state as i32,
            found: status.found,
            inclusion_frame: status.inclusion_frame,
            inclusion_frame_earliest: status.inclusion_frame_earliest,
            claim_cap: status.claim_cap,
            cap_from_shard_anchor: status.cap_from_shard_anchor,
            head_frame: status.head_frame,
            searched_frame: status.searched_frame,
            cited_frame: status.cited_frame,
            first_root_frame: status.first_root_frame,
            reason: status.reason,
        }))
    }

    async fn get_retro_seniority(
        &self,
        request: Request<node::GetRetroSeniorityRequest>,
    ) -> Result<Response<node::GetRetroSeniorityResponse>, Status> {
        let keys = request.into_inner().public_keys;
        if keys.len() > MAX_RETRO_SENIORITY_KEYS {
            return Err(Status::invalid_argument(format!(
                "at most {MAX_RETRO_SENIORITY_KEYS} keys per request"
            )));
        }
        // The scan keeps its slot until it ends, even when the call is
        // cancelled, so a dropped and resent request never runs beside it.
        let permit = queued_permit(
            &RETRO_SENIORITY_WORKER,
            &RETRO_SENIORITY_WAITERS,
            MAX_SINGLE_WORKER_WAITERS,
            &RETRO_SENIORITY_READS,
            "retro seniority",
        )
        .await?;
        let parts = request_budget::spawn_blocking(move || {
            let _permit = permit;
            keys.iter()
                .map(|key| {
                    quil_execution::global_intrinsic::seniority_succession::retro_parts(
                        std::slice::from_ref(key),
                    )
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(|_| Status::internal("retro seniority worker failed"))?;
        Ok(Response::new(node::GetRetroSeniorityResponse {
            keys: parts
                .into_iter()
                .map(|parts| node::RetroSeniority {
                    parts: parts.to_vec(),
                })
                .collect(),
        }))
    }

    async fn get_prover_reward_witness(
        &self,
        request: Request<node::GetProverRewardWitnessRequest>,
    ) -> Result<Response<node::GetProverRewardWitnessResponse>, Status> {
        let provider = self
            .coin_witness_provider
            .as_ref()
            .ok_or_else(|| Status::unavailable("coin witness provider not available"))?;
        let req = request.into_inner();
        let w = provider
            .prover_reward_witness(&req.domain, &req.owner_prover_address)
            .map_err(|e| {
                if e.is_execution_unavailable() {
                    Status::unavailable(format!("prover reward witness: {e}"))
                } else {
                    Status::internal(format!("prover reward witness: {e}"))
                }
            })?;
        Ok(Response::new(node::GetProverRewardWitnessResponse {
            found: w.found,
            forest_proof: w.forest_proof,
            value: w.value.to_le_bytes().to_vec(),
            cited_frame: w.cited_frame,
            reward_root: w.reward_root,
        }))
    }

    async fn get_metrics(
        &self,
        request: Request<node::GetMetricsRequest>,
    ) -> Result<Response<node::GetMetricsResponse>, Status> {
        let req = request.into_inner();
        let text = match &self.metrics_renderer {
            Some(r) => r(),
            None => String::new(),
        };
        // Optional substring filter — matches Go's NodeService::GetMetrics
        // filter arg: only lines whose metric name contains the filter.
        let filtered = if req.filter.is_empty() {
            text
        } else {
            text.lines()
                .filter(|line| line.contains(&req.filter))
                .collect::<Vec<_>>()
                .join("\n")
        };
        Ok(Response::new(node::GetMetricsResponse {
            metrics: filtered.into_bytes(),
        }))
    }

    async fn get_vertex_data(
        &self,
        request: Request<node::GetVertexDataRequest>,
    ) -> Result<Response<node::GetVertexDataResponse>, Status> {
        let req = request.into_inner();
        if req.address.len() != 64 {
            return Err(Status::invalid_argument(
                "invalid address length, expected 64 bytes",
            ));
        }
        // Vertex ID = 32-byte app address || 32-byte data address.
        // Shard derived from app address, matching Go's
        // `GetBloomFilterIndices(id[:32], 256, 3)`.
        let app_address = &req.address[..32];
        let shard = quil_types::store::ShardKey {
            l1: quil_hypergraph::addressing::get_bloom_filter_indices(app_address, 256, 3),
            l2: {
                let mut l2 = [0u8; 32];
                l2.copy_from_slice(app_address);
                l2
            },
        };
        // Both sources use the same response formatting. In particular a
        // forwarded non-full read must enumerate the tree's entries too.
        let raw = if !self.serves_application(app_address) {
            let remote = self
                .remote_vertex
                .as_ref()
                .ok_or_else(|| self.coverage_error(app_address))?;
            let (present, blob) = remote(shard.l2, req.address[32..].to_vec())
                .await
                .ok_or_else(|| {
                    Status::unavailable(format!(
                        "no node serving application {} answered this node",
                        hex::encode(app_address)
                    ))
                })?;
            present.then_some(blob)
        } else {
            let mut stores = match &self.app_hypergraph_stores {
                Some(resolve) => resolve(app_address)?,
                None => Vec::new(),
            };
            if stores.is_empty() {
                stores.push(
                    self.hypergraph_store
                        .as_ref()
                        .ok_or_else(|| Status::unavailable("hypergraph store not available"))?
                        .clone(),
                );
            }
            // A spent marker or escrow can be in any local worker store. An
            // arbitrary first store cannot establish absence. Conflicting
            // replicas are retryable, never resolved by map iteration order.
            let mut raw = None;
            for store in stores {
                if let Some(blob) = store
                    .load_vertex_underlying_raw("vertex", "adds", &shard, &req.address)
                    .map_err(|e| Status::internal(format!("load vertex underlying: {e}")))?
                {
                    if raw.as_ref().is_some_and(|previous| previous != &blob) {
                        return Err(Status::unavailable(
                            "local application stores disagree on vertex data; retry later",
                        ));
                    }
                    raw = Some(blob);
                }
            }
            raw
        };

        let present = Some(raw.is_some());
        let (entries, raw_data) = match raw {
            None => (Vec::new(), Vec::new()),
            Some(bytes) => {
                if req.full_data {
                    // Return the serialized tree bytes directly —
                    // qclient `DeserializeNonLazyTree`s them.
                    (Vec::new(), bytes)
                } else {
                    // Parse the tree and enumerate canonical leaf
                    // indices (Go reads {0},{4},{8},{12},{16},{20},
                    // {24},{28},{0xff}).
                    let root = quil_tries::deserialize_go_tree(&bytes)
                        .map_err(|e| Status::internal(format!("deserialize vertex tree: {e}")))?;
                    let tree = quil_tries::VectorCommitmentTree { root };
                    let mut entries = Vec::new();
                    for key in &[
                        &[0u8][..],
                        &[4u8][..],
                        &[8u8][..],
                        &[12u8][..],
                        &[16u8][..],
                        &[20u8][..],
                        &[24u8][..],
                        &[28u8][..],
                        &[0xffu8][..],
                    ] {
                        if let Some(val) = tree.get(key) {
                            entries.push(node::VertexDataEntry {
                                key: key.to_vec(),
                                value: val.to_vec(),
                            });
                        }
                    }
                    (entries, Vec::new())
                }
            }
        };
        Ok(Response::new(node::GetVertexDataResponse {
            present,
            entries,
            set_type: "vertex".into(),
            phase_type: "adds".into(),
            shard_l1: shard.l1.to_vec(),
            shard_l2: shard.l2.to_vec(),
            raw_data,
        }))
    }

    async fn get_hyperedge_data(
        &self,
        request: Request<node::GetHyperedgeDataRequest>,
    ) -> Result<Response<node::GetHyperedgeDataResponse>, Status> {
        let store = self
            .hypergraph_store
            .as_ref()
            .ok_or_else(|| Status::unavailable("hypergraph store not available"))?;
        let req = request.into_inner();
        if req.address.len() != 64 {
            return Err(Status::invalid_argument(
                "invalid address length, expected 64 bytes",
            ));
        }
        let app_address = &req.address[..32];
        let shard = quil_types::store::ShardKey {
            l1: quil_hypergraph::addressing::get_bloom_filter_indices(app_address, 256, 3),
            l2: {
                let mut l2 = [0u8; 32];
                l2.copy_from_slice(app_address);
                l2
            },
        };
        let raw = store
            .load_vertex_underlying_raw("hyperedge", "adds", &shard, &req.address)
            .map_err(|e| Status::internal(format!("load hyperedge underlying: {e}")))?;
        // The serialized tree itself: a prover's hyperedge keys its
        // allocations by 64-byte atom IDs, which the canonical entries below
        // do not list.
        if req.full_data {
            return Ok(Response::new(node::GetHyperedgeDataResponse {
                entries: Vec::new(),
                set_type: "hyperedge".into(),
                phase_type: "adds".into(),
                shard_l1: shard.l1.to_vec(),
                shard_l2: shard.l2.to_vec(),
                raw_data: raw.unwrap_or_default(),
            }));
        }
        let entries = match raw {
            None => Vec::new(),
            Some(bytes) => {
                let root = quil_tries::deserialize_go_tree(&bytes)
                    .map_err(|e| Status::internal(format!("deserialize hyperedge tree: {e}")))?;
                let tree = quil_tries::VectorCommitmentTree { root };
                let mut entries = Vec::new();
                for key in &[
                    &[0u8][..],
                    &[4u8][..],
                    &[8u8][..],
                    &[12u8][..],
                    &[16u8][..],
                    &[20u8][..],
                    &[24u8][..],
                    &[28u8][..],
                    &[0xffu8][..],
                ] {
                    if let Some(val) = tree.get(key) {
                        entries.push(node::VertexDataEntry {
                            key: key.to_vec(),
                            value: val.to_vec(),
                        });
                    }
                }
                entries
            }
        };
        Ok(Response::new(node::GetHyperedgeDataResponse {
            entries,
            set_type: "hyperedge".into(),
            phase_type: "adds".into(),
            shard_l1: shard.l1.to_vec(),
            shard_l2: shard.l2.to_vec(),
            raw_data: Vec::new(),
        }))
    }

    async fn create_traversal_proof(
        &self,
        request: Request<node::CreateTraversalProofRequest>,
    ) -> Result<Response<node::CreateTraversalProofResponse>, Status> {
        let generator = self
            .traversal_proof_generator
            .as_ref()
            .ok_or_else(|| Status::unavailable("traversal proof generator not wired"))?;
        let req = request.into_inner();
        if req.domain.len() != 32 {
            return Err(Status::invalid_argument("domain must be 32 bytes"));
        }
        if req.keys.is_empty() {
            return Err(Status::invalid_argument("keys must be non-empty"));
        }
        if req.atom_type != "vertex" && req.atom_type != "hyperedge" {
            return Err(Status::invalid_argument(
                "atom_type must be 'vertex' or 'hyperedge'",
            ));
        }
        if req.phase_type != "adds" && req.phase_type != "removes" {
            return Err(Status::invalid_argument(
                "phase_type must be 'adds' or 'removes'",
            ));
        }
        let mut domain_arr = [0u8; 32];
        domain_arr.copy_from_slice(&req.domain);
        let bytes = generator(domain_arr, req.atom_type, req.phase_type, req.keys)
            .map_err(|e| Status::internal(format!("create proof: {e}")))?;
        Ok(Response::new(node::CreateTraversalProofResponse {
            proof: bytes,
        }))
    }

    async fn get_token_fee_quote(
        &self,
        request: Request<node::GetTokenFeeQuoteRequest>,
    ) -> Result<Response<node::GetTokenFeeQuoteResponse>, Status> {
        let req = request.into_inner();
        let application: [u8; 32] = req
            .application
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("application must be 32 bytes"))?;
        // QUIL operations pay their own fee; any other application's writes
        // are paid by a QUIL settlement sized from that application's venue.
        if application == quil_execution::domains::GLOBAL {
            return Err(Status::invalid_argument(
                "the global intrinsic is not a fee venue",
            ));
        }
        if req.max_payload_bytes == 0 || req.max_payload_bytes >= 1 << 20 {
            return Err(Status::invalid_argument(
                "payload bound must be positive and below 1 MiB",
            ));
        }
        let provider = self
            .token_fee_provider
            .clone()
            .ok_or_else(|| Status::unavailable("execution fee snapshot not available"))?;
        let permit = TOKEN_FEE_WORKERS
            .try_acquire()
            .map_err(|_| Status::resource_exhausted("fee quote workers busy"))?;
        #[allow(clippy::result_large_err)] // the RPC answers this Status by value
        let response = request_budget::spawn_blocking(move || {
            let _permit = permit;
            let snapshot = provider(application, req.global_venue).map_err(coin_witness_status)?;
            if req.global_venue && (!snapshot.global_execution || snapshot.fee_multiplier_vote != 1)
            {
                return Err(Status::internal(
                    "global venue quote must use global execution pricing",
                ));
            }
            let network =
                quil_execution::pricing::network_selector(&snapshot.network).ok_or_else(|| {
                    Status::internal("fee snapshot has an invalid network identifier")
                })?;
            let budget = quil_execution::pricing::fee_budget_for_payload_limit(
                network,
                snapshot.difficulty,
                snapshot.world_state_bytes,
                req.max_payload_bytes,
                snapshot.fee_multiplier_vote,
            )
            .map_err(|_| Status::unavailable("fee snapshot exceeds supported pricing range"))?;
            let (_, encoded) = budget.to_bytes_be();
            if encoded.len() > 16 {
                return Err(Status::failed_precondition(
                    "fee budget exceeds token amount range",
                ));
            }
            let mut fee_budget = vec![0; 16];
            fee_budget[16 - encoded.len()..].copy_from_slice(&encoded);
            Ok(node::GetTokenFeeQuoteResponse {
                application: application.to_vec(),
                network: snapshot.network.to_vec(),
                observed_frame: snapshot.observed_frame,
                global_execution: snapshot.global_execution,
                difficulty: snapshot.difficulty,
                world_state_bytes: snapshot.world_state_bytes,
                fee_multiplier_vote: snapshot.fee_multiplier_vote,
                max_payload_bytes: req.max_payload_bytes,
                fee_budget,
            })
        })
        .await
        .map_err(|_| Status::internal("fee quote worker failed"))??;
        Ok(Response::new(response))
    }

    async fn get_shard_info(
        &self,
        request: Request<node::GetShardInfoRequest>,
    ) -> Result<Response<node::GetShardInfoResponse>, Status> {
        let provider = self
            .shard_info_provider
            .as_ref()
            .ok_or_else(|| Status::unavailable("shard info not available"))?;

        let req = request.into_inner();
        let (details, difficulty, basis, frame_number, world_bytes) = provider
            .get_shard_info(req.include_all)
            .map_err(|e| Status::internal(format!("get shard info: {e}")))?;

        let filters: Vec<_> = details.iter().map(|d| d.filter.clone()).collect();
        let global_heads = provider.get_global_app_heads(&filters).unwrap_or_default();
        let mut shards = Vec::with_capacity(details.len());
        for (i, d) in details.iter().enumerate() {
            shards.push(node::ShardRewardInfo {
                frame_cadence: self
                    .frame_cadence_provider
                    .as_ref()
                    .and_then(|p| p(&d.filter)),
                allocation_reason: d.allocation_reason.clone(),
                filter: d.filter.clone(),
                active_provers: d.active_provers,
                ring: d.ring,
                ring_known: Some(d.ring_known),
                shard_size: d.shard_size.to_signed_bytes_be(),
                estimated_reward: d.estimated_reward.to_signed_bytes_be(),
                is_allocated: d.is_allocated,
                data_shards: d.data_shards,
                materialized_frame: d.materialized_frame,
                latest_frame: d.latest_frame,
                global_head: global_heads.get(i).cloned().flatten(),
                prover_counts: d.prover_counts.map(|c| node::ShardProverCounts {
                    joining: c.joining,
                    activating: c.activating,
                    active: c.active,
                    paused: c.paused,
                    leaving: c.leaving,
                    departing: c.departing,
                }),
                certificate_share: self
                    .certificate_share_provider
                    .as_ref()
                    .and_then(|p| p(&d.filter)),
                seat_concentration: self
                    .seat_concentration_provider
                    .as_ref()
                    .and_then(|p| p(&d.filter)),
            });
        }

        let response = node::GetShardInfoResponse {
            shards,
            difficulty,
            pomw_basis: basis.to_signed_bytes_be(),
            world_state_bytes: world_bytes.to_signed_bytes_be(),
            frame_number,
            allocation_scoring_strategy: provider.allocation_scoring_strategy().into(),
        };
        if let Some(observer) = &self.shard_info_observer {
            observer(&response, &details);
        }
        Ok(Response::new(response))
    }

    async fn request_join(
        &self,
        request: Request<node::RequestJoinRequest>,
    ) -> Result<Response<node::RequestJoinResponse>, Status> {
        let ctl = self
            .worker_control
            .as_ref()
            .ok_or_else(|| Status::unavailable("worker control not wired"))?;
        let req = request.into_inner();
        if req.filters.is_empty() {
            return Err(Status::invalid_argument("filters must be non-empty"));
        }
        if !req.worker_ids.is_empty() && req.worker_ids.len() != req.filters.len() {
            return Err(Status::invalid_argument(format!(
                "worker_ids length ({}) must match filters length ({}) when provided",
                req.worker_ids.len(),
                req.filters.len()
            )));
        }
        let filter_hexes: Vec<String> = req.filters.iter().map(hex::encode).collect();
        tracing::info!(
            filter_count = req.filters.len(),
            filters = ?filter_hexes,
            worker_ids = ?req.worker_ids,
            delegate_len = req.delegate.len(),
            "RequestJoin RPC received"
        );
        ctl.request_join(req.filters, req.worker_ids, req.delegate)
            .await
            .map_err(|e| Status::internal(format!("request_join: {e}")))?;
        Ok(Response::new(node::RequestJoinResponse {}))
    }

    async fn set_manually_managed(
        &self,
        request: Request<node::SetManuallyManagedRequest>,
    ) -> Result<Response<node::SetManuallyManagedResponse>, Status> {
        let ctl = self
            .worker_control
            .as_ref()
            .ok_or_else(|| Status::unavailable("worker control not wired"))?;
        let req = request.into_inner();
        tracing::info!(
            core_id = req.core_id,
            mode = if req.manually_managed {
                "manual"
            } else {
                "auto"
            },
            "SetManuallyManaged RPC received"
        );
        ctl.set_manually_managed(req.core_id, req.manually_managed)
            .map_err(|e| Status::internal(format!("set_manually_managed: {e}")))?;
        Ok(Response::new(node::SetManuallyManagedResponse {}))
    }

    async fn get_latest_frame(
        &self,
        request: Request<global::GetGlobalFrameRequest>,
    ) -> Result<Response<global::GlobalFrameResponse>, Status> {
        let store = self
            .clock_store
            .as_ref()
            .ok_or_else(|| Status::unavailable("clock store not available"))?;
        let req = request.into_inner();
        let frame = if req.frame_number == 0 {
            store
                .get_latest_global_clock_frame()
                .map_err(|e| Status::not_found(format!("no frames: {e}")))?
        } else {
            store
                .get_global_clock_frame(req.frame_number)
                .map_err(|e| {
                    Status::not_found(format!("frame {} not found: {e}", req.frame_number))
                })?
        };
        // Its empty list would read as a frame without requests.
        if quil_store::lacks_its_requests(&frame) {
            return Err(Status::not_found(format!(
                "frame {} {}: this node stores its header alone",
                frame.header.as_ref().map_or(0, |h| h.frame_number),
                crate::REQUESTS_NOT_RETAINED,
            )));
        }
        Ok(Response::new(global::GlobalFrameResponse {
            frame: Some(frame),
            proof: Vec::new(),
        }))
    }

    async fn submit_message(
        &self,
        request: Request<node::SubmitMessageRequest>,
    ) -> Result<Response<node::SubmitMessageResponse>, Status> {
        let handler = self
            .submit_handler
            .as_ref()
            .ok_or_else(|| Status::unavailable("submit not wired — node is read-only"))?;
        let req = request.into_inner();
        if req.data.is_empty() {
            return Err(Status::invalid_argument("empty message"));
        }
        tracing::info!(byte_len = req.data.len(), "SubmitMessage RPC received");
        handler(req.data).map_err(|e| Status::invalid_argument(format!("submit rejected: {e}")))?;
        Ok(Response::new(node::SubmitMessageResponse {}))
    }
}

/// Render a brief, comma-separated tag list of the request kinds in
/// a `MessageBundle` so `Send` RPC log lines tell the operator what
/// action fired (e.g. "Join,Confirm").
fn describe_message_bundle(bundle: &global::MessageBundle) -> String {
    use global::message_request::Request as R;
    let mut tags: Vec<&'static str> = Vec::with_capacity(bundle.requests.len());
    for r in &bundle.requests {
        tags.push(match &r.request {
            None => "None",
            Some(R::Join(_)) => "Join",
            Some(R::Leave(_)) => "Leave",
            Some(R::Pause(_)) => "Pause",
            Some(R::Resume(_)) => "Resume",
            Some(R::Confirm(_)) => "Confirm",
            Some(R::Reject(_)) => "Reject",
            Some(R::Kick(_)) => "Kick",
            Some(R::Update(_)) => "Update",
            Some(R::TokenDeploy(_)) => "TokenDeploy",
            Some(R::TokenUpdate(_)) => "TokenUpdate",
            Some(R::TokenOperation(_)) => "TokenOperation",
            Some(R::HypergraphDeploy(_)) => "HypergraphDeploy",
            Some(R::HypergraphUpdate(_)) => "HypergraphUpdate",
            Some(R::VertexAdd(_)) => "VertexAdd",
            Some(R::VertexRemove(_)) => "VertexRemove",
            Some(R::HyperedgeAdd(_)) => "HyperedgeAdd",
            Some(R::HyperedgeRemove(_)) => "HyperedgeRemove",
            Some(R::ComputeDeploy(_)) => "ComputeDeploy",
            Some(R::ComputeUpdate(_)) => "ComputeUpdate",
            Some(R::CodeDeploy(_)) => "CodeDeploy",
            Some(R::CodeExecute(_)) => "CodeExecute",
            Some(R::CodeFinalize(_)) => "CodeFinalize",
            Some(R::Shard(_)) => "Shard",
            Some(R::AltShardUpdate(_)) => "AltShardUpdate",
            Some(R::SeniorityMerge(_)) => "SeniorityMerge",
            Some(R::ShardSplit(_)) => "ShardSplit",
            Some(R::ShardMerge(_)) => "ShardMerge",
            Some(R::CommitteeHandoff(_)) => "CommitteeHandoff",
            Some(R::PresenceReport(_)) => "PresenceReport",
            Some(R::StorageEpochProof(_)) => "StorageEpochProof",
        });
    }
    tags.join(",")
}

#[cfg(test)]
mod coin_witness_tests {
    use super::*;
    use quil_types::store::{CoinWitnessBundle, CoinWitnessProvider};
    use std::sync::{Condvar, Mutex};

    struct BlockingWitness {
        gate: Arc<(Mutex<bool>, Condvar)>,
        started: tokio::sync::mpsc::UnboundedSender<()>,
    }

    impl CoinWitnessProvider for BlockingWitness {
        fn coin_witnesses(
            &self,
            _: &[u8; 32],
            _: &[[u8; 32]],
        ) -> quil_types::error::Result<Option<CoinWitnessBundle>> {
            self.started.send(()).unwrap();
            let (lock, ready) = &*self.gate;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = ready.wait(released).unwrap();
            }
            Err(quil_types::error::QuilError::NotFound(
                "snapshot unavailable".into(),
            ))
        }
    }

    // Always unblock native workers, including on a failed assertion.
    struct ReleaseOnDrop(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            *self.0 .0.lock().unwrap() = true;
            self.0 .1.notify_all();
        }
    }

    fn request() -> Request<node::GetCoinWitnessesRequest> {
        Request::new(node::GetCoinWitnessesRequest {
            domain: vec![1; 32],
            addresses: vec![vec![2; 32]],
        })
    }

    #[tokio::test]
    async fn cancelled_rpc_keeps_worker_slot_until_rebuild_finishes() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let release = ReleaseOnDrop(gate.clone());
        let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let mut server = NodeRpcServer::default();
        server.coin_witness_provider = Some(Arc::new(BlockingWitness { gate, started }));
        let server = Arc::new(server);
        let first_server = server.clone();
        let first = tokio::spawn(async move { first_server.get_coin_witnesses(request()).await });
        let second_server = server.clone();
        let second = tokio::spawn(async move { second_server.get_coin_witnesses(request()).await });
        for _ in 0..2 {
            tokio::time::timeout(std::time::Duration::from_secs(5), starts.recv())
                .await
                .unwrap()
                .unwrap();
        }
        // The async runtime remains responsive while both providers block.
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let error = server.get_coin_witnesses(request()).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::ResourceExhausted);
        drop(release);
        let error = second.await.unwrap().unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
    }
}

#[cfg(test)]
mod coin_read_queue_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Semaphore;

    /// Yields until `count` reads `want`; the paused clock never moves.
    pub(super) async fn until_counted(count: &AtomicUsize, want: usize) {
        for _ in 0..1_000_000 {
            if count.load(Ordering::Relaxed) == want {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!(
            "the queue never counted {want} (counts {})",
            count.load(Ordering::Relaxed)
        );
    }

    /// The first call starts the interval; a summary is due once 300 s have
    /// passed since, and that summary starts the next interval.
    #[test]
    fn a_coin_read_summary_is_due_once_its_interval_has_passed() {
        let secs = std::time::Duration::from_secs;
        let start = std::time::Instant::now();
        let mut last = None;
        assert_eq!(
            coin_read_summary_due(&mut last, start),
            None,
            "the first call only starts the interval"
        );
        println!("REACH coin-read-queue summary gate");
        assert_eq!(
            coin_read_summary_due(&mut last, start + secs(299)),
            None,
            "no summary before 300 s"
        );
        assert_eq!(
            coin_read_summary_due(&mut last, start + secs(300)),
            Some(secs(300)),
            "a summary is due at 300 s"
        );
        assert_eq!(
            coin_read_summary_due(&mut last, start + secs(599)),
            None,
            "the summary starts the next interval"
        );
        assert_eq!(
            coin_read_summary_due(&mut last, start + secs(600)),
            Some(secs(300))
        );
    }

    /// A wallet that resets its stream while its coin read waits for a slot
    /// gives its queue place back. A place once stayed counted for the life
    /// of the process; once 128 were, a read that found every slot busy was
    /// refused at once instead of waiting.
    #[tokio::test(start_paused = true)]
    async fn a_cancelled_waiting_coin_read_gives_its_queue_place_back() {
        static NO_SLOT: Semaphore = Semaphore::const_new(0);
        let waiting: Vec<_> = (0..MAX_COIN_READ_WAITERS)
            .map(|_| tokio::spawn(coin_read_permit(&NO_SLOT, "coin scan")))
            .collect();
        until_counted(&COIN_READ_WAITERS, MAX_COIN_READ_WAITERS).await;
        let full = coin_read_permit(&NO_SLOT, "coin scan").await.unwrap_err();
        assert_eq!(full.code(), tonic::Code::ResourceExhausted);
        for read in &waiting {
            read.abort();
        }
        for read in waiting {
            assert!(read.await.unwrap_err().is_cancelled());
        }
        println!("REACH coin-read-queue cancelled waiters");
        assert_eq!(
            COIN_READ_WAITERS.load(Ordering::Relaxed),
            0,
            "cancelled coin reads still hold their queue places"
        );
        let next = tokio::spawn(coin_read_permit(&NO_SLOT, "coin scan"));
        until_counted(&COIN_READ_WAITERS, 1).await;
        NO_SLOT.add_permits(1);
        assert!(next.await.unwrap().is_ok(), "a later read waits for a slot");
    }

    /// One summary per interval: the reads by outcome, then a fresh count.
    /// Refusals warn; an idle node logs nothing.
    #[tokio::test(start_paused = true)]
    async fn coin_reads_are_summarized_per_interval_and_refusals_warn() {
        static NO_SLOT: Semaphore = Semaphore::const_new(0);
        let busy = |result: Result<tokio::sync::SemaphorePermit<'static>, Status>| {
            assert_eq!(result.unwrap_err().code(), tonic::Code::ResourceExhausted);
        };
        CoinReadInterval::take();
        let held = coin_read_permit(&COIN_SCAN_WORKERS, "coin scan")
            .await
            .unwrap();
        // The paused clock runs through the wait once the runtime idles.
        busy(coin_read_permit(&NO_SLOT, "coin scan").await);
        let cancelled = tokio::spawn(coin_read_permit(&NO_SLOT, "coin scan"));
        until_counted(&COIN_READ_WAITERS, 1).await;
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());
        let queue: Vec<_> = (0..MAX_COIN_READ_WAITERS)
            .map(|_| {
                crate::queue_place::QueuePlace::take(&COIN_READ_WAITERS, MAX_COIN_READ_WAITERS)
                    .unwrap()
            })
            .collect();
        busy(coin_read_permit(&NO_SLOT, "coin scan").await);
        drop(queue);
        let interval = CoinReadInterval::take();
        println!("REACH coin-read-queue summary {interval:?}");
        assert_eq!(
            interval,
            CoinReadInterval {
                scan_held: 1,
                peak_waiting: 1,
                at_once: 1,
                refused_queue_full: 1,
                refused_after_wait: 1,
                abandoned: 1,
                ..Default::default()
            },
            "the interval counts each outcome"
        );
        assert_eq!(
            interval.level(),
            Some(tracing::Level::WARN),
            "refusals warn"
        );

        let queued = tokio::spawn(coin_read_permit(&NO_SLOT, "coin scan"));
        until_counted(&COIN_READ_WAITERS, 1).await;
        NO_SLOT.add_permits(1);
        drop(queued.await.unwrap().unwrap());
        drop(held);
        let next = CoinReadInterval::take();
        assert_eq!(
            next,
            CoinReadInterval {
                peak_waiting: 1,
                after_wait: 1,
                ..Default::default()
            },
            "each interval counts afresh"
        );
        assert_eq!(next.level(), Some(tracing::Level::INFO));
        assert_eq!(CoinReadInterval::take().level(), None, "an idle node");
    }
}

#[cfg(test)]
mod mint_authorization_witness_tests {
    use super::*;
    use quil_types::store::*;
    struct Provider {
        proof_len: usize,
        root_len: usize,
        fail: bool,
        caller: std::thread::ThreadId,
    }
    impl CoinWitnessProvider for Provider {
        fn mint_authorization_witness(
            &self,
            receipt: &[u8; 32],
        ) -> quil_types::error::Result<MintAuthorizationWitnessData> {
            assert_eq!(receipt, &[7; 32]);
            assert_ne!(
                std::thread::current().id(),
                self.caller,
                "store work must leave the async thread"
            );
            if self.fail {
                return Err(quil_types::error::QuilError::ExecutionUnavailable(
                    "history pruned".into(),
                ));
            }
            Ok(MintAuthorizationWitnessData {
                found: true,
                cited_frame: 19,
                forest_proof: vec![1; self.proof_len],
                global_root: vec![2; self.root_len],
            })
        }
    }
    #[tokio::test]
    async fn mint_authorization_rpc_bounds_and_failure_classification() {
        let request = |len| {
            Request::new(node::GetMintAuthorizationWitnessRequest {
                receipt: vec![7; len],
            })
        };
        let server = |proof_len, root_len, fail| {
            NodeRpcServer::new().with_coin_witness_provider(Arc::new(Provider {
                proof_len,
                root_len,
                fail,
                caller: std::thread::current().id(),
            }))
        };
        let limit = quil_execution::token_intrinsic::reward_witness::MAX_REWARD_PROOF_BYTES;
        let valid = server(limit, 32, false);
        assert_eq!(
            valid
                .get_mint_authorization_witness(request(31))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let response = valid
            .get_mint_authorization_witness(request(32))
            .await
            .unwrap()
            .into_inner();
        assert!(response.found);
        assert_eq!(response.cited_frame, 19);
        assert_eq!(response.global_root, vec![2; 32]);
        assert_eq!(response.forest_proof.len(), limit);
        for bad in [server(limit + 1, 32, false), server(1, 31, false)] {
            assert_eq!(
                bad.get_mint_authorization_witness(request(32))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::Internal
            );
        }
        assert_eq!(
            server(1, 32, true)
                .get_mint_authorization_witness(request(32))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        assert_eq!(
            NodeRpcServer::new()
                .get_mint_authorization_witness(request(32))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
    }
}

#[cfg(test)]
mod mint_authorization_status_tests {
    use super::coin_read_queue_tests::until_counted;
    use super::*;
    use quil_types::store::*;
    struct Provider {
        fail: bool,
    }
    impl CoinWitnessProvider for Provider {
        fn mint_authorization_status(
            &self,
            receipt: &[u8; 32],
        ) -> quil_types::error::Result<MintAuthorizationStatusData> {
            assert_eq!(receipt, &[7; 32]);
            if self.fail {
                return Err(quil_types::error::QuilError::ExecutionUnavailable(
                    "history pruned".into(),
                ));
            }
            Ok(MintAuthorizationStatusData {
                state: node::MintAuthorizationState::AwaitingCitableRoot,
                found: true,
                inclusion_frame: 10,
                inclusion_frame_earliest: 9,
                claim_cap: 8,
                cap_from_shard_anchor: true,
                head_frame: 20,
                searched_frame: 19,
                cited_frame: 7,
                first_root_frame: 11,
                reason: "waiting".into(),
            })
        }
    }
    fn request(len: usize) -> Request<node::GetMintAuthorizationStatusRequest> {
        Request::new(node::GetMintAuthorizationStatusRequest {
            receipt: vec![7; len],
        })
    }
    fn server(fail: bool) -> NodeRpcServer {
        NodeRpcServer::new().with_coin_witness_provider(Arc::new(Provider { fail }))
    }

    /// A flood of status reads on a busy status worker leaves the coin
    /// reads' own queue free: a scan waiting for a slot gets the next one.
    #[tokio::test]
    async fn a_status_flood_leaves_coin_reads_their_queue() {
        let held_status = MINT_STATUS_WORKER.acquire().await.unwrap();
        let mut held_scans = Vec::new();
        while let Ok(permit) = COIN_SCAN_WORKERS.try_acquire() {
            held_scans.push(permit);
        }
        let server = Arc::new(server(false));
        let mut flood = tokio::task::JoinSet::new();
        for _ in 0..MAX_COIN_READ_WAITERS + 16 {
            let server = server.clone();
            flood.spawn(async move {
                server
                    .get_mint_authorization_status(request(32))
                    .await
                    .map(|_| ())
            });
        }
        // Calls refused for a full queue show it full.
        let mut refused = 0;
        while refused < 16 {
            let answered =
                tokio::time::timeout(std::time::Duration::from_secs(60), flood.join_next())
                    .await
                    .expect("status calls past a full queue are refused at once")
                    .unwrap()
                    .unwrap();
            assert_eq!(answered.unwrap_err().code(), tonic::Code::ResourceExhausted);
            refused += 1;
        }
        let scan = tokio::spawn(coin_read_permit(&COIN_SCAN_WORKERS, "coin scan"));
        for _ in 0..100 {
            if scan.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        held_scans.pop();
        let scanned = tokio::time::timeout(std::time::Duration::from_secs(60), scan)
            .await
            .expect("the scan is answered")
            .unwrap();
        eprintln!("REACH status-flood scan_ok={}", scanned.is_ok());
        assert!(
            scanned.is_ok(),
            "STATUS-FLOOD-REFUSED-COIN-READ: {:?}",
            scanned.err()
        );
        drop(held_status);
    }

    /// While the status worker is busy, a full queue of status reads waits
    /// for it and the next is answered busy at once, counted as refused for
    /// a full queue, rather than waiting behind them.
    #[tokio::test(start_paused = true)]
    async fn a_status_read_past_a_full_queue_is_refused_at_once() {
        let held_status = MINT_STATUS_WORKER.acquire().await.unwrap();
        let server = Arc::new(server(false));
        let mut queue = tokio::task::JoinSet::new();
        for _ in 0..MAX_SINGLE_WORKER_WAITERS {
            let server = server.clone();
            queue.spawn(async move {
                server
                    .get_mint_authorization_status(request(32))
                    .await
                    .map(|_| ())
            });
        }
        until_counted(&MINT_STATUS_WAITERS, MAX_SINGLE_WORKER_WAITERS).await;
        let started = tokio::time::Instant::now();
        let answered = tokio::time::timeout(
            COIN_READ_WAIT * 2,
            server.get_mint_authorization_status(request(32)),
        )
        .await;
        let waited = started.elapsed();
        let code = answered.ok().and_then(|r| r.err()).map(|s| s.code());
        let at_once = MINT_STATUS_READS.refused_queue_full.load(Ordering::Relaxed);
        eprintln!("REACH status-queue-cap code={code:?} waited={waited:?} at_once={at_once}");
        assert!(
            code == Some(tonic::Code::ResourceExhausted)
                && waited < std::time::Duration::from_secs(1)
                && at_once == 1,
            "STATUS-QUEUE-PAST-CAP: the read past {MAX_SINGLE_WORKER_WAITERS} waiting \
             was answered {code:?} after {waited:?}, {at_once} refused at once"
        );
        queue.abort_all();
        drop(held_status);
    }

    /// A status read refused for a full queue counts in the coin-read
    /// summary as a mint status refusal, which warns.
    #[tokio::test]
    async fn a_refused_status_read_is_counted_and_warns() {
        let held_status = MINT_STATUS_WORKER.acquire().await.unwrap();
        CoinReadInterval::take();
        let server = Arc::new(server(false));
        let mut queue = tokio::task::JoinSet::new();
        for _ in 0..MAX_SINGLE_WORKER_WAITERS + 1 {
            let server = server.clone();
            queue.spawn(async move {
                server
                    .get_mint_authorization_status(request(32))
                    .await
                    .map(|_| ())
            });
        }
        let answered = tokio::time::timeout(std::time::Duration::from_secs(60), queue.join_next())
            .await
            .expect("the call past a full queue is refused at once")
            .unwrap()
            .unwrap();
        assert_eq!(answered.unwrap_err().code(), tonic::Code::ResourceExhausted);
        let interval = CoinReadInterval::take();
        eprintln!("REACH status-refusal {interval:?}");
        assert!(
            interval.mint_status_refused >= 1 && interval.level() == Some(tracing::Level::WARN),
            "STATUS-REFUSAL-UNCOUNTED: {interval:?}"
        );
        assert_eq!(
            interval.refused(),
            interval.mint_status_refused,
            "counted as a mint status refusal only"
        );
        queue.abort_all();
        drop(held_status);
    }

    #[tokio::test]
    async fn status_rpc_carries_every_field_and_classifies_failures() {
        assert_eq!(
            server(false)
                .get_mint_authorization_status(request(31))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let response = server(false)
            .get_mint_authorization_status(request(32))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            response,
            node::GetMintAuthorizationStatusResponse {
                state: node::MintAuthorizationState::AwaitingCitableRoot as i32,
                found: true,
                inclusion_frame: 10,
                inclusion_frame_earliest: 9,
                claim_cap: 8,
                cap_from_shard_anchor: true,
                head_frame: 20,
                searched_frame: 19,
                cited_frame: 7,
                first_root_frame: 11,
                reason: "waiting".into(),
            }
        );
        assert_eq!(
            server(true)
                .get_mint_authorization_status(request(32))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        // The provider's default: a build that cannot answer says so.
        struct Silent;
        impl CoinWitnessProvider for Silent {}
        assert_eq!(
            NodeRpcServer::new()
                .with_coin_witness_provider(Arc::new(Silent))
                .get_mint_authorization_status(request(32))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    /// A node that does not hold an application must refuse a read for it
    /// rather than answer empty: a wallet cannot tell "no coins" from "not
    /// served here", and reads a token it owns as a zero balance.
    #[tokio::test]
    async fn a_read_for_an_unserved_application_is_refused_not_answered_empty() {
        let served = [7u8; 32];
        let server = NodeRpcServer::new().with_application_coverage({
            let served = served.to_vec();
            std::sync::Arc::new(move |app: &[u8]| app == served)
        });
        // Served: passes the gate (and then fails for want of a provider,
        // which is a different, honest answer).
        assert!(server.require_application_coverage(&served).is_ok());
        // Not served: refused, and the message says where to look.
        let status = server.require_application_coverage(&[9u8; 32]).unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert!(
            status.message().contains("does not serve"),
            "{}",
            status.message()
        );
        assert!(status.message().contains(&hex::encode([9u8; 32])));
        // A vertex read for it is refused before any store lookup.
        let mut address = vec![9u8; 32];
        address.extend_from_slice(&[1u8; 32]);
        let status = server
            .get_vertex_data(tonic::Request::new(node::GetVertexDataRequest {
                address,
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        // With no coverage hook wired, every application is served as before.
        assert!(NodeRpcServer::new()
            .require_application_coverage(&[9u8; 32])
            .is_ok());
    }
}

#[cfg(test)]
mod witness_tests {
    use super::*;
    use quil_types::store::*;
    struct Provider {
        enabled: bool,
        bad_path: bool,
        bad_root: bool,
    }
    impl CoinWitnessProvider for Provider {
        fn escrow_page(
            &self,
            _: &[u8; 32],
            id: Option<&[u8; 32]>,
            after: Option<&[u8; 32]>,
        ) -> quil_types::error::Result<Option<EscrowPageData>> {
            if !self.enabled {
                return Ok(None);
            }
            Ok(Some(EscrowPageData {
                network: [0; 32],
                snapshot_id: if self.bad_root {
                    [99; 32]
                } else {
                    id.copied().unwrap_or([7; 32])
                },
                escrows: if after.is_some() {
                    vec![]
                } else {
                    vec![([1; 32], vec![1; if self.bad_path { 65_537 } else { 64 }])]
                },
                cursor: Some([1; 32]),
                has_more: after.is_none(),
            }))
        }

        fn coin_page(
            &self,
            _: &[u8; 32],
            id: Option<&[u8; 32]>,
            after: Option<&[u8; 32]>,
        ) -> quil_types::error::Result<Option<quil_types::store::CoinPageData>> {
            use quil_types::store::{CoinData, CoinPageData};
            if !self.enabled {
                return Ok(None);
            }
            let mut root_record = vec![0; ROOT_RECORD_BYTES];
            root_record[..8].copy_from_slice(b"QCT3RT\0\x02");
            root_record[40] = 1;
            Ok(Some(CoinPageData {
                change_cursor: Vec::new(),
                network: [0; 32],
                snapshot_id: if self.bad_root {
                    [99; 32]
                } else {
                    id.copied().unwrap_or([7; 32])
                },
                root_record,
                coins: if after.is_some() {
                    Vec::new()
                } else {
                    (1..=8)
                        .map(|i| CoinData {
                            address: [i; 32],
                            frame_number: 1,
                            position: u64::from(i) - 1,
                            owner: vec![
                                0;
                                if self.bad_path {
                                    IDENTITY_BYTES - 1
                                } else {
                                    IDENTITY_BYTES
                                }
                            ],
                            commitment: vec![0; 10368],
                            memo: vec![0; 1115],
                        })
                        .collect()
                },
                cursor: if after.is_some() {
                    Some([9; 32])
                } else {
                    Some([8; 32])
                },
                has_more: true,
            }))
        }
        fn coin_witnesses(
            &self,
            _: &[u8; 32],
            addresses: &[[u8; 32]],
        ) -> quil_types::error::Result<Option<CoinWitnessBundle>> {
            if !self.enabled {
                return Ok(None);
            }
            let mut root_record = vec![0; ROOT_RECORD_BYTES];
            root_record[..8].copy_from_slice(b"QCT3RT\0\x02");
            root_record[40] = if self.bad_root { 1 } else { 32 };
            Ok(Some(CoinWitnessBundle {
                network: [0; 32],
                root_record,
                depth: 32,
                witnesses: addresses
                    .iter()
                    .map(|address| CoinWitnessData {
                        address: *address,
                        found: true,
                        siblings: vec![vec![0; if self.bad_path { 1 } else { NODE_BYTES }]; 32],
                        right: vec![false; 32],
                    })
                    .collect(),
            }))
        }
    }
    #[test]
    fn witness_index_unavailability_is_retryable() {
        assert_eq!(
            coin_witness_status(quil_types::error::QuilError::ExecutionUnavailable(
                "index building".into()
            ))
            .code(),
            tonic::Code::Unavailable
        );
        assert_eq!(
            coin_witness_status(quil_types::error::QuilError::InvalidArgument(
                "bad request".into()
            ))
            .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            coin_witness_status(quil_types::error::QuilError::Store("disk failure".into())).code(),
            tonic::Code::Internal
        );
    }

    #[tokio::test]
    async fn escrow_scan_bounds_and_continuation() {
        let request = |id: Vec<u8>, after: Vec<u8>| {
            Request::new(node::ListCoinsRequest {
                domain: vec![0; 32],
                snapshot_id: id,
                after,
                max_coins: 0,
            })
        };
        let server = |enabled, bad_path, bad_root| {
            NodeRpcServer::new().with_coin_witness_provider(Arc::new(Provider {
                enabled,
                bad_path,
                bad_root,
            }))
        };
        let valid = server(true, false, false);
        assert_eq!(
            valid
                .list_escrows(request(vec![], vec![1; 32]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            valid
                .list_escrows(request(vec![1], vec![]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let first = valid
            .list_escrows(request(vec![], vec![]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first.escrows.len(), 1);
        assert!(first.has_more);
        let last = valid
            .list_escrows(request(first.snapshot_id, first.cursor))
            .await
            .unwrap()
            .into_inner();
        assert!(last.escrows.is_empty() && !last.has_more);
        assert_eq!(
            server(true, true, false)
                .list_escrows(request(vec![], vec![]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Internal
        );
        assert_eq!(
            server(true, false, true)
                .list_escrows(request(vec![7; 32], vec![]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Internal
        );
        assert_eq!(
            server(false, false, false)
                .list_escrows(request(vec![], vec![]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unimplemented
        );
    }

    #[tokio::test]
    async fn witness_scan_bounds_and_continuation() {
        let request = |snapshot_id: Vec<u8>, after: Vec<u8>| {
            Request::new(node::ListCoinsRequest {
                domain: vec![1; 32],
                snapshot_id,
                after,
                max_coins: 0,
            })
        };
        let empty = NodeRpcServer::new();
        for (id, after) in [
            (vec![], vec![1; 32]),
            (vec![1; 31], vec![]),
            (vec![1; 32], vec![1; 31]),
        ] {
            assert_eq!(
                empty
                    .list_coins(request(id, after))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::InvalidArgument
            );
        }
        let server = NodeRpcServer::new().with_coin_witness_provider(Arc::new(Provider {
            enabled: true,
            bad_path: false,
            bad_root: false,
        }));
        let first = server
            .list_coins(request(vec![], vec![]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first.coins.len(), 8);
        assert!(prost::Message::encoded_len(&first) <= 256 * 1024);
        let next = server
            .list_coins(request(first.snapshot_id.clone(), first.cursor))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(next.snapshot_id, first.snapshot_id);
        assert!(next.coins.is_empty());
        assert!(next.has_more);
        assert_eq!(next.cursor, vec![9; 32]);
        for (bad_path, bad_root) in [(true, false), (false, true)] {
            let server = NodeRpcServer::new().with_coin_witness_provider(Arc::new(Provider {
                enabled: true,
                bad_path,
                bad_root,
            }));
            assert_eq!(
                server
                    .list_coins(request(vec![7; 32], vec![]))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::Internal
            );
        }
        let disabled = NodeRpcServer::new().with_coin_witness_provider(Arc::new(Provider {
            enabled: false,
            bad_path: false,
            bad_root: false,
        }));
        assert_eq!(
            disabled
                .list_coins(request(vec![], vec![]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unimplemented
        );
    }

    /// QUIL before its first confidential coin has no root anywhere (#698):
    /// an empty final rootless page answers the scan. Nonfinal rootless pages
    /// can also advance past non-coin records.
    #[tokio::test]
    async fn a_rootless_page_ends_a_fresh_scan_empty() {
        struct Rootless {
            coins: u8,
            has_more: bool,
        }
        impl CoinWitnessProvider for Rootless {
            fn coin_page(
                &self,
                _: &[u8; 32],
                _: Option<&[u8; 32]>,
                _: Option<&[u8; 32]>,
            ) -> quil_types::error::Result<Option<CoinPageData>> {
                Ok(Some(CoinPageData {
                    change_cursor: Vec::new(),
                    network: [0; 32],
                    snapshot_id: [7; 32],
                    root_record: Vec::new(),
                    coins: (1..=self.coins)
                        .map(|i| CoinData {
                            address: [i; 32],
                            frame_number: 1,
                            position: 0,
                            owner: vec![0; IDENTITY_BYTES],
                            commitment: vec![0; 10368],
                            memo: vec![0; 1115],
                        })
                        .collect(),
                    cursor: (self.coins > 0 || self.has_more).then_some([8; 32]),
                    has_more: self.has_more,
                }))
            }
        }
        let request = |snapshot_id: Vec<u8>, after: Vec<u8>| {
            Request::new(node::ListCoinsRequest {
                domain: vec![1; 32],
                snapshot_id,
                after,
                max_coins: 0,
            })
        };
        let server = |coins, has_more| {
            NodeRpcServer::new().with_coin_witness_provider(Arc::new(Rootless { coins, has_more }))
        };
        let page = server(0, false)
            .list_coins(request(vec![], vec![]))
            .await
            .unwrap()
            .into_inner();
        assert!(
            page.root_record.is_empty()
                && page.coins.is_empty()
                && page.cursor.is_empty()
                && !page.has_more
        );
        assert_eq!(page.snapshot_id, vec![7; 32]);
        for (coins, has_more) in [(1, false), (1, true)] {
            assert_eq!(
                server(coins, has_more)
                    .list_coins(request(vec![], vec![]))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::Internal,
                "coins={coins} has_more={has_more}"
            );
        }
        assert_eq!(
            server(0, false)
                .list_coins(request(vec![7; 32], vec![9; 32]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Internal,
            "a continuation cannot lose its root"
        );
    }

    #[tokio::test]
    async fn rootless_empty_pages_can_resume_on_the_same_snapshot() {
        struct RootlessProgress;
        impl CoinWitnessProvider for RootlessProgress {
            fn coin_page(
                &self,
                _: &[u8; 32],
                snapshot_id: Option<&[u8; 32]>,
                after: Option<&[u8; 32]>,
            ) -> quil_types::error::Result<Option<CoinPageData>> {
                assert!(snapshot_id.is_none() || snapshot_id == Some(&[7; 32]));
                let (cursor, has_more) = match after {
                    None => ([8; 32], true),
                    Some(cursor) if *cursor == [8; 32] => ([9; 32], false),
                    _ => panic!("unexpected rootless cursor"),
                };
                Ok(Some(CoinPageData {
                    change_cursor: Vec::new(),
                    network: [0; 32],
                    snapshot_id: [7; 32],
                    root_record: Vec::new(),
                    coins: Vec::new(),
                    cursor: Some(cursor),
                    has_more,
                }))
            }
        }
        let server = NodeRpcServer::new().with_coin_witness_provider(Arc::new(RootlessProgress));
        let request = |snapshot_id, after| {
            Request::new(node::ListCoinsRequest {
                domain: vec![1; 32],
                snapshot_id,
                after,
                max_coins: 8,
            })
        };
        let first = server
            .list_coins(request(Vec::new(), Vec::new()))
            .await
            .unwrap()
            .into_inner();
        assert!(first.root_record.is_empty() && first.coins.is_empty());
        assert!(first.has_more);
        assert_eq!(first.cursor, vec![8; 32]);
        let final_page = server
            .list_coins(request(first.snapshot_id, first.cursor))
            .await
            .unwrap()
            .into_inner();
        assert!(final_page.root_record.is_empty() && final_page.coins.is_empty());
        assert!(!final_page.has_more);
        assert_eq!(final_page.cursor, vec![9; 32]);
    }

    /// A node that does not hold the application forwards the scan; when
    /// every asked peer declines, their reasons reach the wallet (#698).
    #[tokio::test]
    async fn a_forwarded_scan_refusal_names_the_peers_reasons() {
        let reasons = "4 peers declined: 4x Unavailable: coin scan: no root in snapshot";
        let remote: RemoteCoinPage =
            Arc::new(move |_, _, _, _| Box::pin(async move { Err(reasons.to_string()) }));
        let server = NodeRpcServer::new()
            .with_application_coverage(Arc::new(|_: &[u8]| false))
            .with_remote_coin_page(remote);
        let status = server
            .list_coins(Request::new(node::ListCoinsRequest {
                domain: vec![1; 32],
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert!(status.message().ends_with(reasons), "{}", status.message());
    }

    /// Serves `count` coins or escrows at addresses 1..=count, eight a page
    /// as every provider does; `sparse` pages list none and pass over one
    /// address each, as a run of stale index entries does.
    struct Paged {
        count: u16,
        sparse: bool,
        reads: std::sync::atomic::AtomicUsize,
    }

    fn paged_address(i: u16) -> [u8; 32] {
        let mut address = [0; 32];
        address[..2].copy_from_slice(&i.to_be_bytes());
        address
    }

    impl Paged {
        /// The addresses a page after `after` lists, its cursor and whether
        /// the scan continues.
        fn page(
            &self,
            id: Option<&[u8; 32]>,
            after: Option<&[u8; 32]>,
        ) -> (Vec<[u8; 32]>, Option<[u8; 32]>, bool) {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert!(id.is_none() || id == Some(&[7; 32]));
            let next = after.map_or(1, |a| u16::from_be_bytes([a[0], a[1]]) + 1);
            if self.sparse {
                return (Vec::new(), Some(paged_address(next)), next < self.count);
            }
            let listed: Vec<_> = (next..=self.count).take(8).collect();
            let last = listed.last().copied();
            (
                listed.into_iter().map(paged_address).collect(),
                last.map(paged_address).or(after.copied()),
                last.is_some_and(|last| last < self.count),
            )
        }

        fn reads(&self) -> usize {
            self.reads.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl CoinWitnessProvider for Paged {
        fn coin_page(
            &self,
            _: &[u8; 32],
            id: Option<&[u8; 32]>,
            after: Option<&[u8; 32]>,
        ) -> quil_types::error::Result<Option<CoinPageData>> {
            let (addresses, cursor, has_more) = self.page(id, after);
            let mut root_record = vec![0; ROOT_RECORD_BYTES];
            root_record[..8].copy_from_slice(b"QCT3RT\0\x02");
            root_record[40] = 1;
            Ok(Some(CoinPageData {
                change_cursor: Vec::new(),
                network: [0; 32],
                snapshot_id: [7; 32],
                root_record,
                coins: addresses
                    .into_iter()
                    .map(|address| CoinData {
                        address,
                        frame_number: 1,
                        position: 0,
                        owner: vec![0; IDENTITY_BYTES],
                        commitment: vec![0; 10368],
                        memo: vec![0; 1115],
                    })
                    .collect(),
                cursor,
                has_more,
            }))
        }

        fn escrow_page(
            &self,
            _: &[u8; 32],
            id: Option<&[u8; 32]>,
            after: Option<&[u8; 32]>,
        ) -> quil_types::error::Result<Option<EscrowPageData>> {
            let (addresses, cursor, has_more) = self.page(id, after);
            Ok(Some(EscrowPageData {
                network: [0; 32],
                snapshot_id: [7; 32],
                escrows: addresses
                    .into_iter()
                    .map(|address| (address, vec![1; 64]))
                    .collect(),
                cursor,
                has_more,
            }))
        }
    }

    /// A wallet asking for pages of up to 64 coins gets the provider's pages
    /// of eight gathered from one snapshot, in order; a request without
    /// `max_coins` gets one provider page, as before. A run of pages that
    /// list nothing costs at most as many provider pages as a full page.
    #[tokio::test]
    async fn a_scan_page_gathers_provider_pages_up_to_the_requested_size() {
        let server = |count, sparse| {
            let provider = Arc::new(Paged {
                count,
                sparse,
                reads: std::sync::atomic::AtomicUsize::new(0),
            });
            (
                NodeRpcServer::new().with_coin_witness_provider(provider.clone()),
                provider,
            )
        };
        let request = |max_coins, snapshot_id: Vec<u8>, after: Vec<u8>| {
            Request::new(node::ListCoinsRequest {
                domain: vec![1; 32],
                snapshot_id,
                after,
                max_coins,
            })
        };

        let (old, provider) = server(100, false);
        let page = old
            .list_coins(request(0, vec![], vec![]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!((page.coins.len(), provider.reads()), (8, 1));
        assert!(prost::Message::encoded_len(&page) <= 256 * 1024);

        let (wide, provider) = server(100, false);
        let first = wide
            .list_coins(request(64, vec![], vec![]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!((first.coins.len(), provider.reads()), (64, 8));
        assert!(first.has_more);
        assert_eq!(first.cursor, paged_address(64).to_vec());
        assert!(prost::Message::encoded_len(&first) <= scan_page_bytes(64));
        let rest = wide
            .list_coins(request(64, first.snapshot_id.clone(), first.cursor.clone()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(rest.coins.len(), 36);
        assert!(!rest.has_more);
        let listed: Vec<_> = first
            .coins
            .iter()
            .chain(&rest.coins)
            .map(|coin| coin.address.clone())
            .collect();
        let expected: Vec<_> = (1..=100).map(|i| paged_address(i).to_vec()).collect();
        assert_eq!(listed, expected);

        let (capped, _) = server(1000, false);
        let page = capped
            .list_coins(request(u32::MAX, vec![], vec![]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(page.coins.len(), MAX_SCAN_PAGE_ENTRIES);

        let (sparse, provider) = server(1000, true);
        let page = sparse
            .list_coins(request(64, vec![], vec![]))
            .await
            .unwrap()
            .into_inner();
        assert!(page.coins.is_empty() && page.has_more);
        assert_eq!(provider.reads(), 8);
        assert_eq!(page.cursor, paged_address(8).to_vec());

        let (escrows, provider) = server(100, false);
        let page = escrows
            .list_escrows(request(64, vec![], vec![]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!((page.escrows.len(), provider.reads()), (64, 8));
        let (escrows, provider) = server(100, false);
        let page = escrows
            .list_escrows(request(0, vec![], vec![]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!((page.escrows.len(), provider.reads()), (8, 1));
    }

    fn request(addresses: Vec<Vec<u8>>) -> Request<node::GetCoinWitnessesRequest> {
        Request::new(node::GetCoinWitnessesRequest {
            domain: vec![1; 32],
            addresses,
        })
    }
    #[tokio::test]
    async fn witness_request_validation_precedes_provider_work() {
        let server = NodeRpcServer::new();
        for addresses in [
            vec![],
            vec![vec![1; 31]],
            vec![vec![1; 32]; 2],
            (0..5).map(|i| vec![i; 32]).collect(),
        ] {
            let error = server
                .get_coin_witnesses(request(addresses))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
        }
        let error = server
            .get_coin_witnesses(Request::new(node::GetCoinWitnessesRequest {
                domain: vec![],
                addresses: vec![vec![1; 32]],
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
    }
    #[tokio::test]
    async fn witness_transport_bounds_and_optional_provider() {
        let server = NodeRpcServer::new().with_coin_witness_provider(Arc::new(Provider {
            enabled: true,
            bad_path: false,
            bad_root: false,
        }));
        let response = server
            .get_coin_witnesses(request((0..4).map(|i| vec![i; 32]).collect()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.witnesses.len(), 4);
        assert_eq!(response.witnesses[3].address, vec![3; 32]);
        assert_eq!(response.root_record.len(), ROOT_RECORD_BYTES);
        assert!(prost::Message::encoded_len(&response) < 1 << 20);
        let server = NodeRpcServer::new().with_coin_witness_provider(Arc::new(Provider {
            enabled: true,
            bad_path: true,
            bad_root: false,
        }));
        assert_eq!(
            server
                .get_coin_witnesses(request(vec![vec![1; 32]]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Internal
        );
        let server = NodeRpcServer::new().with_coin_witness_provider(Arc::new(Provider {
            enabled: true,
            bad_path: false,
            bad_root: true,
        }));
        assert_eq!(
            server
                .get_coin_witnesses(request(vec![vec![1; 32]]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Internal
        );
        let server = NodeRpcServer::new().with_coin_witness_provider(Arc::new(Provider {
            enabled: false,
            bad_path: false,
            bad_root: false,
        }));
        assert_eq!(
            server
                .get_coin_witnesses(request(vec![vec![1; 32]]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unimplemented
        );
    }
}

#[cfg(test)]
mod token_fee_quote_tests {
    use super::*;

    /// The quote handler admits two concurrent workers process-wide; these
    /// tests each issue several quotes and must not contend for them.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn request(limit: u64) -> Request<node::GetTokenFeeQuoteRequest> {
        Request::new(node::GetTokenFeeQuoteRequest {
            application: quil_execution::domains::QUIL_TOKEN.to_vec(),
            max_payload_bytes: limit,
            global_venue: false,
        })
    }
    fn snapshot() -> TokenFeeSnapshot {
        TokenFeeSnapshot {
            network: [0; 32],
            observed_frame: 42,
            global_execution: false,
            difficulty: 50_000,
            world_state_bytes: 0,
            fee_multiplier_vote: 7,
        }
    }

    #[tokio::test]
    async fn token_fee_quote_preserves_snapshot_and_covers_payload_bound() {
        let _serial = SERIAL.lock().await;
        let server = NodeRpcServer::new().with_token_fee_provider(Arc::new(|application, _| {
            assert_eq!(application, quil_execution::domains::QUIL_TOKEN);
            Ok(snapshot())
        }));
        let quote = server
            .get_token_fee_quote(request(64))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(quote.network, vec![0; 32]);
        assert_eq!(
            quote.application,
            quil_execution::domains::QUIL_TOKEN.to_vec()
        );
        assert_eq!(
            (
                quote.observed_frame,
                quote.difficulty,
                quote.world_state_bytes,
                quote.fee_multiplier_vote,
                quote.max_payload_bytes
            ),
            (42, 50_000, 0, 7, 64)
        );
        assert!(!quote.global_execution);
        assert_eq!(quote.fee_budget.len(), 16);
        let budget = u128::from_be_bytes(quote.fee_budget.try_into().unwrap());
        for cost in 1..=64 {
            assert!(budget >= cost * 7);
        }
        // No compiled floor: a zero vote prices the operation at zero.
        let zero_vote = NodeRpcServer::new().with_token_fee_provider(Arc::new(|_, _| {
            Ok(TokenFeeSnapshot {
                fee_multiplier_vote: 0,
                ..snapshot()
            })
        }));
        let quote = zero_vote
            .get_token_fee_quote(request(64))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(u128::from_be_bytes(quote.fee_budget.try_into().unwrap()), 0);
    }

    #[tokio::test]
    async fn token_fee_quote_rejects_missing_invalid_or_unrepresentable_pricing() {
        let _serial = SERIAL.lock().await;
        let empty = NodeRpcServer::new();
        assert_eq!(
            empty
                .get_token_fee_quote(request(64))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        for bound in [0, 1 << 20, u64::MAX] {
            assert_eq!(
                empty
                    .get_token_fee_quote(request(bound))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::InvalidArgument
            );
        }
        let mut malformed = request(64).into_inner();
        malformed.application.pop();
        assert_eq!(
            empty
                .get_token_fee_quote(Request::new(malformed))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        // Any application is a fee venue (settlements are sized from its
        // quote); the global intrinsic is not.
        let mut custom = request(64).into_inner();
        custom.application = vec![9; 32];
        assert_eq!(
            empty
                .get_token_fee_quote(Request::new(custom))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        let mut global = request(64).into_inner();
        global.application = vec![0xff; 32];
        assert_eq!(
            empty
                .get_token_fee_quote(Request::new(global))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let overflow = NodeRpcServer::new().with_token_fee_provider(Arc::new(|_, _| {
            Ok(TokenFeeSnapshot {
                world_state_bytes: u64::MAX,
                ..snapshot()
            })
        }));
        assert_eq!(
            overflow
                .get_token_fee_quote(request(64))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        let excessive = NodeRpcServer::new().with_token_fee_provider(Arc::new(|_, _| {
            Ok(TokenFeeSnapshot {
                difficulty: 5_000,
                world_state_bytes: 1,
                ..snapshot()
            })
        }));
        assert_eq!(
            excessive
                .get_token_fee_quote(request(64))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
        let malformed_network = NodeRpcServer::new().with_token_fee_provider(Arc::new(|_, _| {
            Ok(TokenFeeSnapshot {
                network: [7; 32],
                ..snapshot()
            })
        }));
        assert_eq!(
            malformed_network
                .get_token_fee_quote(request(64))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Internal
        );
    }

    /// Non-mainnet networks quote the fixed per-byte rate, so a young test
    /// network's tiny world state does not make growth unaffordable.
    #[tokio::test]
    async fn token_fee_quote_uses_the_fixed_rate_off_mainnet() {
        let _serial = SERIAL.lock().await;
        let server = NodeRpcServer::new().with_token_fee_provider(Arc::new(|_, _| {
            let mut network = [0u8; 32];
            network[31] = 1;
            Ok(TokenFeeSnapshot {
                network,
                difficulty: 5_000,
                world_state_bytes: 1,
                ..snapshot()
            })
        }));
        let quote = server
            .get_token_fee_quote(request(64))
            .await
            .unwrap()
            .into_inner();
        let budget = u128::from_be_bytes(quote.fee_budget.try_into().unwrap());
        assert_eq!(
            budget,
            64 * quil_execution::pricing::NON_MAINNET_UNITS_PER_BYTE as u128 * 7
        );
    }
}

#[cfg(test)]
mod worker_execution_tests {
    use super::*;
    use node::node_service_server::NodeService;
    #[tokio::test]
    async fn worker_rpc_preserves_zero_height_and_unsupported_telemetry() {
        let observed = node::WorkerExecution {
            state: "blocked".into(),
            blocker: "checkpoint mismatch".into(),
            materialized_frame: Some(0),
            observed_unix_ms: 1234,
            ..Default::default()
        };
        let server =
            NodeRpcServer::new().with_workers_view(Arc::new(std::sync::RwLock::new(vec![
                WorkerEntry {
                    core_id: 1,
                    filter: vec![1],
                    available_storage: 0,
                    total_storage: 0,
                    manually_managed: false,
                    allocated: true,
                    execution: Some(observed.clone()),
                    draining: false,
                },
                WorkerEntry {
                    core_id: 2,
                    filter: vec![2],
                    available_storage: 0,
                    total_storage: 0,
                    manually_managed: false,
                    allocated: true,
                    execution: None,
                    draining: true,
                },
            ])));
        let response = server
            .get_worker_info(Request::new(node::GetWorkerInfoRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.worker_info[0].execution, Some(observed));
        assert!(response.worker_info[1].execution.is_none());
        assert_eq!(
            response
                .worker_info
                .iter()
                .map(|w| w.draining)
                .collect::<Vec<_>>(),
            vec![false, true]
        );
    }
}

#[cfg(test)]
mod shard_world_size_tests {
    use super::*;
    use num_bigint::BigInt;
    use quil_types::consensus::ShardDetail;

    struct Provider;
    impl ShardInfoProvider for Provider {
        fn get_global_app_heads(
            &self,
            filters: &[Vec<u8>],
        ) -> quil_types::error::Result<Vec<Option<node::GlobalAppFrameHead>>> {
            Ok(filters
                .iter()
                .map(|f| {
                    if f == &[1] {
                        Some(node::GlobalAppFrameHead {
                            frame: 0,
                            global_frame: 12,
                            generation: 2,
                        })
                    } else {
                        None
                    }
                })
                .collect())
        }
        fn allocation_scoring_strategy(&self) -> &'static str {
            "reward-greedy"
        }
        fn get_shard_info(
            &self,
            include_all: bool,
        ) -> quil_types::error::Result<(Vec<ShardDetail>, u64, BigInt, u64, BigInt)> {
            let count = if include_all { 2 } else { 1 };
            let details = (1..=count)
                .map(|id| ShardDetail {
                    allocation_reason: Some("$".into()),
                    filter: vec![id],
                    shard_size: BigInt::from(1000 * u32::from(id)),
                    active_provers: 8,
                    ring: 0,
                    ring_known: id == 1,
                    estimated_reward: BigInt::from(7),
                    is_allocated: id == 1,
                    data_shards: 1,
                    materialized_frame: 10,
                    latest_frame: 10,
                    reported_by: None,
                    prover_counts: None,
                    split_away: false,
                })
                .collect();
            Ok((details, 10000, BigInt::from(100), 10, BigInt::from(3000)))
        }
    }
    #[tokio::test]
    async fn owned_response_does_not_replace_world_size_with_row_subtotal() {
        let server = NodeRpcServer::new()
            .with_shard_info_provider(Arc::new(Provider))
            .with_frame_cadence_provider(Arc::new(|filter| {
                Some(node::FrameCadence {
                    last_observed_unix_seconds: 1000,
                    hour: Some(node::FrameWindow {
                        window_seconds: 3600,
                        observed_seconds: 600,
                        advanced_frames: filter[0] as u64,
                    }),
                    day: None,
                })
            }));
        for include_all in [false, true] {
            let response = server
                .get_shard_info(Request::new(node::GetShardInfoRequest { include_all }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(response.shards.len(), if include_all { 2 } else { 1 });
            assert_eq!(response.allocation_scoring_strategy, "reward-greedy");
            assert_eq!(response.shards[0].ring_known, Some(true));
            assert_eq!(
                response.shards[0]
                    .frame_cadence
                    .as_ref()
                    .unwrap()
                    .hour
                    .as_ref()
                    .unwrap()
                    .advanced_frames,
                response.shards[0].filter[0] as u64
            );
            let response = <node::GetShardInfoResponse as prost::Message>::decode(
                prost::Message::encode_to_vec(&response).as_slice(),
            )
            .unwrap();
            assert_eq!(response.shards[0].allocation_reason.as_deref(), Some("$"));
            assert_eq!(
                response.shards[0].global_head.as_ref().map(|head| (
                    head.frame,
                    head.global_frame,
                    head.generation
                )),
                Some((0, 12, 2))
            );
            if include_all {
                assert!(response.shards[1].global_head.is_none());
            }
            if include_all {
                assert_eq!(response.shards[1].ring_known, Some(false));
            }
            assert_eq!(
                BigInt::from_signed_bytes_be(&response.world_state_bytes),
                BigInt::from(3000)
            );
        }
    }

    #[tokio::test]
    async fn seat_certificate_shares_reach_their_rows_and_older_servers_send_none() {
        let share = node::CertificateShare {
            hour: Some(node::CertificateWindow {
                window_seconds: 3600,
                observed_seconds: 3600,
                frames: 340,
                signed_frames: 120,
            }),
            day: Some(node::CertificateWindow {
                window_seconds: 86400,
                observed_seconds: 7200,
                frames: 700,
                signed_frames: 260,
            }),
            committee: 24,
            quorum: 17,
        };
        let expected = share;
        let request = || Request::new(node::GetShardInfoRequest { include_all: true });
        let server = NodeRpcServer::new()
            .with_shard_info_provider(Arc::new(Provider))
            .with_certificate_share_provider(Arc::new(move |filter| {
                (filter == &[1u8][..]).then_some(share)
            }));
        let response = server.get_shard_info(request()).await.unwrap().into_inner();
        let response = <node::GetShardInfoResponse as prost::Message>::decode(
            prost::Message::encode_to_vec(&response).as_slice(),
        )
        .unwrap();
        assert_eq!(response.shards[0].certificate_share, Some(expected));
        assert!(
            response.shards[1].certificate_share.is_none(),
            "a shard without a seat has no share"
        );
        let older = NodeRpcServer::new()
            .with_shard_info_provider(Arc::new(Provider))
            .get_shard_info(request())
            .await
            .unwrap()
            .into_inner();
        assert!(older.shards.iter().all(|s| s.certificate_share.is_none()));
        // A row an older server encoded, without the field, still decodes.
        let legacy = prost::Message::encode_to_vec(&node::ShardRewardInfo {
            filter: vec![1],
            active_provers: 8,
            ..Default::default()
        });
        let decoded = <node::ShardRewardInfo as prost::Message>::decode(legacy.as_slice()).unwrap();
        assert_eq!(
            (decoded.active_provers, decoded.certificate_share),
            (8, None)
        );
    }

    #[tokio::test]
    async fn shard_rows_carry_the_seat_concentration_of_sessions_this_node_sits_in() {
        let request = || Request::new(node::GetShardInfoRequest { include_all: true });
        let server = NodeRpcServer::new()
            .with_shard_info_provider(Arc::new(Provider))
            .with_seat_concentration_provider(Arc::new(|filter| {
                (filter == [1]).then_some(node::SeatConcentration {
                    members: 17,
                    quorum: 12,
                    largest_group_seats: 5,
                    own_group_seats: 5,
                    unaddressed_members: 1,
                    concentration_seats: 4,
                    epoch: 1393,
                })
            }));
        let response = server.get_shard_info(request()).await.unwrap().into_inner();
        let response = <node::GetShardInfoResponse as prost::Message>::decode(
            prost::Message::encode_to_vec(&response).as_slice(),
        )
        .unwrap();
        let seats = response.shards[0].seat_concentration.as_ref().unwrap();
        assert_eq!(
            (
                seats.members,
                seats.own_group_seats,
                seats.concentration_seats,
                seats.epoch
            ),
            (17, 5, 4, 1393)
        );
        assert!(
            response.shards[1].seat_concentration.is_none(),
            "not a member"
        );
        let server = NodeRpcServer::new().with_shard_info_provider(Arc::new(Provider));
        let response = server.get_shard_info(request()).await.unwrap().into_inner();
        assert!(response
            .shards
            .iter()
            .all(|s| s.seat_concentration.is_none()));
    }
}

#[cfg(test)]
mod legacy_coin_tests {
    use super::*;
    use quil_types::store::{CoinWitnessProvider, LegacyCoinData, LegacyCoinPageData};

    struct Index(Option<LegacyCoinPageData>);
    impl CoinWitnessProvider for Index {
        fn legacy_coins(
            &self,
            _: &[u8; 32],
            _: &[u8; 32],
            _: Option<&[u8; 32]>,
        ) -> quil_types::error::Result<Option<LegacyCoinPageData>> {
            Ok(self.0.clone())
        }
    }

    fn coin(byte: u8) -> LegacyCoinData {
        LegacyCoinData {
            address: [byte; 32],
            amount: u128::from(byte) * 10,
            origin: [byte; 32],
            shielded: byte % 2 == 0,
        }
    }

    fn request(after: Vec<u8>) -> Request<global::ListLegacyCoinsRequest> {
        Request::new(global::ListLegacyCoinsRequest {
            domain: vec![1; 32],
            owner: vec![2; 32],
            after,
        })
    }

    fn server(page: Option<LegacyCoinPageData>) -> NodeRpcServer {
        let mut server = NodeRpcServer::default();
        server.coin_witness_provider = Some(Arc::new(Index(page)));
        server
    }

    #[tokio::test]
    async fn legacy_pages_are_served_locally_forwarded_or_refused() {
        let page = LegacyCoinPageData {
            coins: vec![coin(3), coin(4)],
            cursor: Some([4; 32]),
            has_more: true,
        };
        let served = server(Some(page.clone()))
            .list_legacy_coins(request(vec![]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(served.coins.len(), 2);
        assert_eq!(served.coins[1].amount, 40u128.to_le_bytes().to_vec());
        assert!(served.coins[1].shielded && !served.coins[0].shielded);
        assert_eq!((served.cursor, served.has_more), (vec![4; 32], true));

        // A page that does not advance past the cursor, or is out of order, is refused.
        let error = server(Some(page.clone()))
            .list_legacy_coins(request(vec![3; 32]))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Internal);
        let reversed = LegacyCoinPageData {
            coins: vec![coin(4), coin(3)],
            cursor: Some([3; 32]),
            has_more: false,
        };
        assert!(server(Some(reversed))
            .list_legacy_coins(request(vec![]))
            .await
            .is_err());
        let stalled = LegacyCoinPageData {
            coins: vec![],
            cursor: None,
            has_more: true,
        };
        assert!(server(Some(stalled))
            .list_legacy_coins(request(vec![]))
            .await
            .is_err());
        assert_eq!(
            server(Some(page.clone()))
                .list_legacy_coins(request(vec![1; 5]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        // No local index: forwarded when a forwarder is configured, else unavailable.
        assert_eq!(
            server(None)
                .list_legacy_coins(request(vec![]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        let mut forwarding = server(None);
        forwarding.remote_legacy_coins = Some(Arc::new(move |_, _, _| {
            let page = page.clone();
            Box::pin(async move { Some(page) })
        }));
        assert_eq!(
            forwarding
                .list_legacy_coins(request(vec![]))
                .await
                .unwrap()
                .into_inner()
                .coins
                .len(),
            2
        );
    }
}

#[cfg(test)]
mod frame_cadence_rpc_tests {
    use super::*;
    #[tokio::test]
    async fn node_status_exposes_provider_coverage_without_a_client_observation_history() {
        let cadence = node::FrameCadence {
            last_observed_unix_seconds: 1000,
            hour: Some(node::FrameWindow {
                window_seconds: 3600,
                observed_seconds: 600,
                advanced_frames: 30,
            }),
            day: None,
        };
        let expected = cadence.clone();
        let server = NodeRpcServer::new().with_frame_cadence_provider(Arc::new(move |filter| {
            assert!(filter.is_empty());
            Some(cadence.clone())
        }));
        let response = server
            .get_node_info(Request::new(node::GetNodeInfoRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.frame_cadence, Some(expected));
        let legacy = NodeRpcServer::new()
            .get_node_info(Request::new(node::GetNodeInfoRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(legacy.frame_cadence.is_none());
    }

    /// The count of halted shards is read at each call, and absent, not
    /// zero, from a server without it.
    #[tokio::test]
    async fn node_info_reports_the_halted_shards_it_is_given() {
        use std::sync::atomic::{AtomicU32, Ordering};
        async fn reported(server: &NodeRpcServer) -> Option<u32> {
            let request = Request::new(node::GetNodeInfoRequest {});
            let info = server.get_node_info(request).await.unwrap();
            info.into_inner().halted_shards
        }
        let halted = Arc::new(AtomicU32::new(0));
        let source = halted.clone();
        let server = NodeRpcServer::new()
            .with_halted_shards(Arc::new(move || source.load(Ordering::Relaxed)));
        assert_eq!(reported(&server).await, Some(0), "SHARDS UNREPORTED");
        halted.store(3, Ordering::Relaxed);
        assert_eq!(reported(&server).await, Some(3));
        assert_eq!(reported(&NodeRpcServer::new()).await, None);
    }
}

#[cfg(test)]
mod retro_seniority_tests {
    use super::coin_read_queue_tests::until_counted;
    use super::*;
    use node::node_service_server::NodeService;

    #[tokio::test]
    async fn answers_each_key_in_request_order() {
        let keys = vec![vec![1u8; 57], vec![2u8; 57], vec![3u8; 10]];
        let response = NodeRpcServer::new()
            .get_retro_seniority(Request::new(node::GetRetroSeniorityRequest {
                public_keys: keys.clone(),
            }))
            .await
            .unwrap()
            .into_inner();
        let expected: Vec<Vec<u64>> = keys
            .iter()
            .map(|key| {
                quil_execution::global_intrinsic::seniority_succession::retro_parts(
                    std::slice::from_ref(key),
                )
                .to_vec()
            })
            .collect();
        let parts: Vec<Vec<u64>> = response.keys.into_iter().map(|k| k.parts).collect();
        assert_eq!(parts, expected);
        assert!(parts.iter().all(|p| p.len() == 5));
    }

    #[tokio::test]
    async fn refuses_more_keys_than_a_merge_names() {
        let error = NodeRpcServer::new()
            .get_retro_seniority(Request::new(node::GetRetroSeniorityRequest {
                public_keys: vec![vec![1u8; 57]; MAX_RETRO_SENIORITY_KEYS + 1],
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
    }

    /// While the lookup worker is busy, callers past a bounded queue are
    /// answered busy at once rather than all waiting for it.
    #[tokio::test]
    async fn callers_past_the_queue_of_a_busy_lookup_are_refused() {
        let held = RETRO_SENIORITY_WORKER.acquire().await.unwrap();
        let server = Arc::new(NodeRpcServer::new());
        let mut calls = tokio::task::JoinSet::new();
        for _ in 0..64 {
            let server = server.clone();
            calls.spawn(async move {
                server
                    .get_retro_seniority(Request::new(node::GetRetroSeniorityRequest {
                        public_keys: Vec::new(),
                    }))
                    .await
                    .map(|_| ())
            });
        }
        let first = tokio::time::timeout(std::time::Duration::from_secs(60), calls.join_next())
            .await
            .map(|joined| joined.unwrap().unwrap().err().map(|status| status.code()));
        eprintln!("REACH retro-queue answered={}", first.is_ok());
        let code = first
            .expect("RETRO-QUEUE-UNBOUNDED: 64 callers waited 60 s on a busy lookup, none refused")
            .expect("RETRO-QUEUE-UNBOUNDED: a call ran while the worker was held");
        assert_eq!(
            code,
            tonic::Code::ResourceExhausted,
            "RETRO-QUEUE-UNBOUNDED"
        );
        drop(held);
    }

    /// While the lookup worker is busy, a full queue of lookups waits for
    /// it and the next is answered busy at once, counted as refused for a
    /// full queue, rather than waiting behind them.
    #[tokio::test(start_paused = true)]
    async fn a_lookup_past_a_full_queue_is_refused_at_once() {
        let held = RETRO_SENIORITY_WORKER.acquire().await.unwrap();
        let server = Arc::new(NodeRpcServer::new());
        let lookup = || {
            Request::new(node::GetRetroSeniorityRequest {
                public_keys: Vec::new(),
            })
        };
        let mut queue = tokio::task::JoinSet::new();
        for _ in 0..MAX_SINGLE_WORKER_WAITERS {
            let server = server.clone();
            queue.spawn(async move { server.get_retro_seniority(lookup()).await.map(|_| ()) });
        }
        until_counted(&RETRO_SENIORITY_WAITERS, MAX_SINGLE_WORKER_WAITERS).await;
        let started = tokio::time::Instant::now();
        let answered =
            tokio::time::timeout(COIN_READ_WAIT * 2, server.get_retro_seniority(lookup())).await;
        let waited = started.elapsed();
        let code = answered.ok().and_then(|r| r.err()).map(|s| s.code());
        let at_once = RETRO_SENIORITY_READS
            .refused_queue_full
            .load(Ordering::Relaxed);
        eprintln!("REACH retro-queue-cap code={code:?} waited={waited:?} at_once={at_once}");
        assert!(
            code == Some(tonic::Code::ResourceExhausted)
                && waited < std::time::Duration::from_secs(1)
                && at_once == 1,
            "RETRO-QUEUE-PAST-CAP: the lookup past {MAX_SINGLE_WORKER_WAITERS} waiting \
             was answered {code:?} after {waited:?}, {at_once} refused at once"
        );
        queue.abort_all();
        drop(held);
    }

    /// A lookup whose call is cancelled keeps the worker until its scan
    /// ends, so a dropped and resent request never runs beside it.
    #[tokio::test]
    async fn a_cancelled_lookup_keeps_the_worker_until_its_scan_ends() {
        let server = Arc::new(NodeRpcServer::new());
        // Distinct keys of the size a lookup reads: the first one parses
        // the retro tables, which takes far longer than the steps below.
        let keys: Vec<Vec<u8>> = (0..MAX_RETRO_SENIORITY_KEYS)
            .map(|i| vec![i as u8; 57])
            .collect();
        let call = {
            let server = server.clone();
            tokio::spawn(async move {
                server
                    .get_retro_seniority(Request::new(node::GetRetroSeniorityRequest {
                        public_keys: keys,
                    }))
                    .await
            })
        };
        while RETRO_SENIORITY_WORKER.available_permits() == 1 {
            assert!(
                !call.is_finished(),
                "the lookup ended before it was seen holding the worker"
            );
            tokio::task::yield_now().await;
        }
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        let free = RETRO_SENIORITY_WORKER.available_permits();
        eprintln!("REACH retro-cancel free={free}");
        assert_eq!(
            free, 0,
            "RETRO-SLOT-FREED-ON-CANCEL: the worker was free while the cancelled scan ran"
        );
        // Let the scan end before the runtime shuts down.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(600),
            RETRO_SENIORITY_WORKER.acquire(),
        )
        .await
        .expect("the cancelled scan ends");
    }
}

#[cfg(test)]
mod header_alone_tests {
    use super::*;
    use node::node_service_server::NodeService;

    /// A frame stored as its header alone is refused, not answered with an
    /// empty list of requests; a frame without requests is answered.
    #[tokio::test]
    async fn a_frame_held_as_its_header_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        for n in 1..=9 {
            let committing = n > 2;
            let frame = global::GlobalFrame {
                header: Some(global::GlobalFrameHeader {
                    frame_number: n,
                    requests_root: if committing { vec![7; 64] } else { Vec::new() },
                    ..Default::default()
                }),
                requests: if committing {
                    vec![Default::default()]
                } else {
                    Vec::new()
                },
            };
            clock.put_global_frame(&frame, None).unwrap();
        }
        clock.prune_global_frame_requests(3).unwrap();
        let server = NodeRpcServer::new().with_clock_store(clock);
        let ask = |frame_number| {
            server.get_latest_frame(Request::new(global::GetGlobalFrameRequest {
                frame_number,
                ..Default::default()
            }))
        };
        let refused = ask(4).await.expect_err("BARE-FRAME-SERVED");
        assert_eq!(refused.code(), tonic::Code::NotFound);
        assert!(refused.message().contains(crate::REQUESTS_NOT_RETAINED));
        for n in [2, 8] {
            let frame = ask(n).await.unwrap().into_inner().frame.unwrap();
            assert_eq!(frame.header.unwrap().frame_number, n);
        }
    }
}
