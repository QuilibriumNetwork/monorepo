//! Forwarding a state read to a node that holds the application.
//!
//! Serve from local workers when this node covers the shards; otherwise ask
//! the nodes that do, and reach for an archive only when none of them answers. A wallet talks to its own node and that node finds the
//! data, rather than the operator hunting for a node with the right coverage.
//!
//! The forwarded read rides the existing peer transport — the Falcon-mTLS
//! `:8340` listener every node already runs — as `AppShardService.ListShardCoins`,
//! so it inherits that channel's authentication instead of introducing a second
//! node-to-node path.
//!
//! What comes back is not trusted on the strength of who said it: a coin page
//! carries the accumulator root record, the wallet checks each coin against it,
//! and a spend's witness must match a root the network retains, so a peer that
//! fabricates coins is refused at admission. The residual risk is a peer that
//! omits — answered by asking a covering node first (it has the data and is
//! accountable for the shard) and by a peer refusing outright for an
//! application it does not serve, rather than returning an empty page.
//!
//! A covering node is a registered prover serving the application's shards:
//! any key can sign a PeerInfo claiming an application, so a claim counts
//! only for the shards its signer holds an allocation on, and the dial must
//! reach that signer.
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quil_rpc::ArchiveClientError;
use quil_store::coin_bodies::{BodyScan, CoinBodyCache};
use quil_store::encoding::{COIN_FEED_ROUTES_KEY, COIN_FEED_ROUTE_TAGS};
use quil_types::store::{CoinData, CoinPageData, EscrowPageData};

mod bodies;
use bodies::HeldPage;

/// Separate budgets for covering peers and archive fallback. Unreachable or
/// stale covering peers must not consume the archive attempts.
const MAX_ATTEMPTS: usize = 3;
/// Serving nodes build witnesses under a small worker limit and refuse rather
/// than queue. Five wallets spending at once on a live width run found every
/// endpoint busy within two seconds and two transfers failed, though the same
/// nodes served the other three moments later. A refused round is retried
/// within this budget.
/// How long a forwarded read keeps asking the covering nodes. A node whose
/// coin workers are all busy refuses at once, so one pass over the peers can
/// fail within seconds while several wallets prove at the same time.
const READ_RETRY_BUDGET: Duration = Duration::from_secs(60);
const READ_RETRY_DELAY: Duration = Duration::from_secs(3);
/// The most one peer gets to deliver one attempt at a coin page, its body
/// included: the 15 s request deadline ends at the answer's headers. A page
/// is 0.98 MB of 64 coins, so this asks for 24 KB/s; a slower path is cut here
/// and asked for less. Mainnet's first slow path ran at 40 KB/s (34 s a page).
const PAGE_ATTEMPT: Duration = Duration::from_secs(40);
/// The answer to a wallet comes within [`READ_RETRY_BUDGET`] (the last attempt
/// starts by then) plus [`PAGE_ATTEMPT`], under the deadline of a wallet's call
/// to its node (`qclient`'s channel timeout, 120 s).
const _: () = assert!(READ_RETRY_BUDGET.as_secs() + PAGE_ATTEMPT.as_secs() < 120);
/// A coin page's next attempt after its transfer failed asks for this share of
/// the coins, down to the page every node answers, whatever its build.
const PAGE_SHRINK: u32 = 4;
const SMALLEST_PAGE: u32 = quil_types::store::DEFAULT_SCAN_PAGE_ENTRIES as u32;

fn smaller_page(entries: u32) -> u32 {
    (entries / PAGE_SHRINK).max(SMALLEST_PAGE).min(entries)
}

/// Run `attempt` until it yields a value or `budget` would run out before the
/// next try, `delay` apart.
async fn retry_within<T, F, Fut>(budget: Duration, delay: Duration, mut attempt: F) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    retry_until_ok(budget, delay, || {
        let pending = attempt();
        async move { pending.await.ok_or(()) }
    })
    .await
    .ok()
}

/// [`retry_within`], keeping the last attempt's error.
async fn retry_until_ok<T, E, F, Fut>(
    budget: Duration,
    delay: Duration,
    mut attempt: F,
) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let deadline = Instant::now() + budget;
    loop {
        let error = match attempt().await {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        if Instant::now() + delay > deadline {
            return Err(error);
        }
        tokio::time::sleep(delay).await;
    }
}
const MAX_PINNED_SCANS: usize = 256;
const SCAN_PIN_TTL: Duration = Duration::from_secs(300);
/// Abandoned scans and listings that get a line each when one read drops
/// many; the rest share one line with their count.
const MAX_ABANDONED_LINES: usize = 4;
/// Forwarded reads keep their connection to each endpoint this long after
/// its last use. A wallet pages through an application one forwarded call
/// at a time, and a fresh PQNoise dial per page took about 0.8 s of each
/// 0.86 s page on mainnet.
const CONNECTION_IDLE: Duration = Duration::from_secs(60);
/// A kept connection that fails sooner than this was closed while unused, and
/// the call goes again at once. One failing later died under the transfer; a
/// retry of the same size at once would only take as long again.
const STALE_CONNECTION_FAILURE: Duration = Duration::from_secs(2);
/// Endpoints with a kept connection; the least recently used goes first.
const MAX_CONNECTIONS: usize = 16;
/// A forwarded page taking longer than this makes its scan or listing end with
/// a warning. The scan's total says nothing: it grows with the wallet's coins,
/// so a healthy scan of thousands takes minutes.
const SLOW_PAGE: Duration = Duration::from_secs(10);
/// A peer's decline is logged at info at most this often per endpoint.
const DECLINE_LOG_INTERVAL: Duration = Duration::from_secs(60);
/// Distinct decline reasons named in a refusal, and each reason's length.
const MAX_REASONS: usize = 4;
const MAX_REASON_CHARS: usize = 200;

fn bounded_reason(reason: &str) -> String {
    reason.chars().take(MAX_REASON_CHARS).collect()
}

/// Whether the shards' paths cover a whole application
/// ([`super::grpc::shard_paths_cover_application`]).
fn covers<'a, 'b: 'a>(shards: impl Iterator<Item = &'a (&'b [u8], Vec<bool>)>) -> bool {
    let paths: Vec<Vec<bool>> = shards.map(|(_, path)| path.clone()).collect();
    super::grpc::shard_paths_cover_application(&paths)
}

/// An error with its causes: tonic's transport error alone says only
/// "transport error", not that the connection was refused or timed out.
fn with_causes(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        let part = next.to_string();
        if !text.contains(&part) {
            text.push_str(": ");
            text.push_str(&part);
        }
        cause = next.source();
    }
    text
}

/// Why the peers asked for one forwarded read declined, for the wallet's
/// status: each distinct reason with its count, bounded.
#[derive(Default)]
struct Declines(Vec<(String, usize)>);

impl Declines {
    fn push(&mut self, reason: &str) {
        let reason = bounded_reason(reason);
        match self.0.iter_mut().find(|(known, _)| *known == reason) {
            Some((_, count)) => *count += 1,
            None => self.0.push((reason, 1)),
        }
    }

    fn summary(&self) -> String {
        let total: usize = self.0.iter().map(|(_, count)| count).sum();
        if total == 0 {
            return "no covering node or archive is known".into();
        }
        let mut parts: Vec<_> = self
            .0
            .iter()
            .take(MAX_REASONS)
            .map(|(reason, count)| format!("{count}x {reason}"))
            .collect();
        if self.0.len() > MAX_REASONS {
            parts.push(format!("and {} other reasons", self.0.len() - MAX_REASONS));
        }
        format!(
            "{total} {} declined: {}",
            if total == 1 { "peer" } else { "peers" },
            parts.join("; ")
        )
    }
}

/// Opens a connection to an endpoint for forwarded reads, which must answer
/// as the endpoint's peer when it names one.
type Dial<C> = Arc<
    dyn Fn(
            ReadEndpoint,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<C, ArchiveClientError>> + Send>,
        > + Send
        + Sync,
>;

/// Why a peer did not deliver a coin page.
struct Decline {
    reason: String,
    /// The transfer failed, ran out of time or took more than the page may,
    /// rather than the peer refusing: a smaller page can get through where
    /// this one did not.
    transfer: bool,
    /// The peer sent coins without their bodies: no later attempt is made,
    /// as each may start another scan on an archive.
    last: bool,
}

/// What one request for coins asks a peer.
#[derive(Clone, Copy)]
struct PageAsk {
    domain: [u8; 32],
    snapshot_id: Option<[u8; 32]>,
    after: Option<[u8; 32]>,
    max_coins: u32,
    /// Without the coins' bodies.
    lists: bool,
}

/// What a page's requests took.
#[derive(Default)]
struct PageMeter {
    dials: AtomicU64,
    /// Bytes of the peers' answers.
    bytes: AtomicU64,
}

/// Why nobody delivered a coin page on one attempt.
struct PageRefusal {
    reasons: String,
    transfer: bool,
    last: bool,
    /// A list some bodies of which are still to come: the next attempt goes
    /// on with it, on its snapshot.
    held: Option<HeldPage>,
}

/// A status with its causes: tonic's message for a connection lost under an
/// answer is "h2 protocol error: error reading a body from connection", and
/// what lost it is only in the source chain.
fn status_reason(status: &tonic::Status) -> String {
    let mut text = format!("{:?}: {}", status.code(), status.message());
    let mut cause = std::error::Error::source(status);
    while let Some(next) = cause {
        let part = next.to_string();
        if !text.contains(&part) {
            text.push_str(": ");
            text.push_str(&part);
        }
        cause = next.source();
    }
    text
}

/// Why a call through [`ReadConnections`] failed.
enum CallError {
    /// No connection to the endpoint could be made.
    Dial(ArchiveClientError),
    /// The call failed on a connection.
    Call(ArchiveClientError),
}

/// The connection `error` came over is no longer usable: it failed in the
/// transport (closed, reset, gone away) or the call outran its deadline.
fn connection_failed(error: &ArchiveClientError) -> bool {
    matches!(error, ArchiveClientError::Transport(_))
        || error.is_transport_failure()
        || error.is_timeout()
}

/// One connection per endpoint, shared by every forwarded read: each new one
/// costs a PQNoise handshake. A connection is dropped when a call on it fails
/// in the transport or times out, once unused for `idle` (a sweep runs while
/// any is kept), and least recently used first beyond `capacity` endpoints.
/// The lock guards only the map, never a dial or a call; clones of a client
/// share its connection. A connection is kept per [`ReadEndpoint`], the
/// address and the peer that must answer there: one dialed as a covering
/// prover never serves a read meant for another peer or for an archive at
/// that address, and an archive's keeps the identity pinned for it at its
/// dial, as a fresh dial per call did.
struct ReadConnections<C> {
    dial: Dial<C>,
    idle: Duration,
    capacity: usize,
    stale_failure: Duration,
    open: Arc<parking_lot::Mutex<OpenConnections<C>>>,
}

struct OpenConnections<C> {
    by_endpoint: HashMap<ReadEndpoint, KeptConnection<C>>,
    next_id: u64,
    sweeping: bool,
}

struct KeptConnection<C> {
    client: C,
    id: u64,
    used: Instant,
}

impl<C> OpenConnections<C> {
    fn expire(&mut self, idle: Duration) {
        self.by_endpoint
            .retain(|_, kept| kept.used.elapsed() < idle);
    }
}

impl<C: Clone + Send + 'static> ReadConnections<C> {
    fn new(dial: Dial<C>, idle: Duration, capacity: usize) -> Self {
        Self {
            dial,
            idle,
            capacity,
            stale_failure: STALE_CONNECTION_FAILURE,
            open: Arc::new(parking_lot::Mutex::new(OpenConnections {
                by_endpoint: HashMap::new(),
                next_id: 0,
                sweeping: false,
            })),
        }
    }

    /// A connection to `endpoint`, its id and whether it was kept from an
    /// earlier call. A new one counts in `dials`.
    async fn connect(
        &self,
        endpoint: &ReadEndpoint,
        dials: &AtomicU64,
    ) -> Result<(C, u64, bool), ArchiveClientError> {
        {
            let mut open = self.open.lock();
            open.expire(self.idle);
            if let Some(kept) = open.by_endpoint.get_mut(endpoint) {
                kept.used = Instant::now();
                return Ok((kept.client.clone(), kept.id, true));
            }
        }
        dials.fetch_add(1, Ordering::Relaxed);
        let client = (self.dial)(endpoint.clone()).await?;
        let mut open = self.open.lock();
        open.next_id += 1;
        let id = open.next_id;
        if open.by_endpoint.len() >= self.capacity && !open.by_endpoint.contains_key(endpoint) {
            if let Some(oldest) = open
                .by_endpoint
                .iter()
                .min_by_key(|(_, kept)| kept.used)
                .map(|(endpoint, _)| endpoint.clone())
            {
                open.by_endpoint.remove(&oldest);
            }
        }
        open.by_endpoint.insert(
            endpoint.clone(),
            KeptConnection {
                client: client.clone(),
                id,
                used: Instant::now(),
            },
        );
        self.sweep_while_kept(&mut open);
        Ok((client, id, false))
    }

    /// Drop connection `id` to `endpoint`, unless another replaced it.
    fn discard(&self, endpoint: &ReadEndpoint, id: u64) {
        let mut open = self.open.lock();
        if open
            .by_endpoint
            .get(endpoint)
            .is_some_and(|kept| kept.id == id)
        {
            open.by_endpoint.remove(endpoint);
        }
    }

    /// Expire idle connections every half `idle` while any is kept, so an
    /// unused one closes within one and a half times `idle`.
    fn sweep_while_kept(&self, open: &mut OpenConnections<C>) {
        if open.sweeping {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        open.sweeping = true;
        let (shared, idle) = (Arc::downgrade(&self.open), self.idle);
        runtime.spawn(async move {
            loop {
                tokio::time::sleep(idle / 2).await;
                let Some(shared) = shared.upgrade() else {
                    return;
                };
                let mut open = shared.lock();
                open.expire(idle);
                if open.by_endpoint.is_empty() {
                    open.sweeping = false;
                    return;
                }
            }
        });
    }

    /// `call` on a connection to `endpoint`. A kept connection that soon fails
    /// in the transport (the peer closed it while unused) is replaced and the
    /// call made once more at once; any connection that failed is dropped.
    async fn call<T, F, Fut>(
        &self,
        endpoint: &ReadEndpoint,
        dials: &AtomicU64,
        mut call: F,
    ) -> Result<T, CallError>
    where
        F: FnMut(C) -> Fut,
        Fut: std::future::Future<Output = Result<T, ArchiveClientError>>,
    {
        let (client, id, kept) = self
            .connect(endpoint, dials)
            .await
            .map_err(CallError::Dial)?;
        let started = Instant::now();
        let error = match call(client).await {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        if !connection_failed(&error) {
            return Err(CallError::Call(error));
        }
        self.discard(endpoint, id);
        if !kept || error.is_timeout() || started.elapsed() >= self.stale_failure {
            return Err(CallError::Call(error));
        }
        let (client, id, _) = self
            .connect(endpoint, dials)
            .await
            .map_err(CallError::Dial)?;
        call(client).await.map_err(|error| {
            if connection_failed(&error) {
                self.discard(endpoint, id);
            }
            CallError::Call(error)
        })
    }
}

/// One forwarded page's share of a scan's [`ScanStats`].
struct PageCost {
    started: Instant,
    entries: usize,
    asked: u32,
    has_more: bool,
    dials: u64,
    took: Duration,
    /// Attempts at this page that failed before one delivered it.
    failed_attempts: u64,
    bodies: PageBodies,
}

/// Where the bodies of a coin page, or of a scan's pages so far, came from.
#[derive(Clone, Copy, Default)]
struct PageBodies {
    from_cache: u64,
    /// Bytes the peers sent, lists and bodies.
    bytes: u64,
    scan: BodyScan,
}

/// What a forwarded scan or listing cost so far, for the line its end logs.
#[derive(Clone, Copy)]
struct ScanStats {
    started: Instant,
    pages: u64,
    entries: u64,
    asked: u32,
    /// Pages with more to follow that held fewer entries than asked.
    short_pages: u64,
    dials: u64,
    page_time: Duration,
    slowest_page: Duration,
    failed_attempts: u64,
    bodies: PageBodies,
}

impl ScanStats {
    fn start(page: &PageCost) -> Self {
        Self {
            started: page.started,
            pages: 0,
            entries: 0,
            asked: page.asked,
            short_pages: 0,
            dials: 0,
            page_time: Duration::ZERO,
            slowest_page: Duration::ZERO,
            failed_attempts: 0,
            bodies: PageBodies::default(),
        }
    }

    fn add(&mut self, page: &PageCost) {
        self.pages += 1;
        self.entries += page.entries as u64;
        self.asked = page.asked;
        if page.has_more && page.entries < page.asked as usize {
            self.short_pages += 1;
        }
        self.dials += page.dials;
        self.page_time += page.took;
        self.slowest_page = self.slowest_page.max(page.took);
        self.failed_attempts += page.failed_attempts;
        self.bodies = PageBodies {
            from_cache: self.bodies.from_cache + page.bodies.from_cache,
            bytes: self.bodies.bytes + page.bodies.bytes,
            scan: page.bodies.scan,
        };
    }
}

/// Why a forwarded scan's end is a warning.
#[derive(Debug, PartialEq, Eq)]
enum ScanAnomaly {
    ShortPages,
    Slow,
}

impl ScanStats {
    fn anomaly(&self) -> Option<ScanAnomaly> {
        if self.short_pages > 0 {
            Some(ScanAnomaly::ShortPages)
        } else if self.slowest_page > SLOW_PAGE {
            Some(ScanAnomaly::Slow)
        } else {
            None
        }
    }
}

/// The one line a forwarded scan or listing logs at its end: info, or a warn
/// when a page was slow or its pages came back smaller than asked.
fn log_scan_end(
    what: &str,
    application: &[u8; 32],
    endpoint: &str,
    served_by: &str,
    stats: &ScanStats,
) {
    let elapsed = stats.started.elapsed();
    let pages = stats.pages.max(1);
    let mean_per_page = format!("{:.1}", stats.entries as f64 / pages as f64);
    let mean_page_ms = (stats.page_time.as_millis() / u128::from(pages)) as u64;
    let slowest_page_ms = stats.slowest_page.as_millis() as u64;
    let elapsed_s = format!("{:.1}", elapsed.as_secs_f64());
    let application = hex::encode(application);
    let (pages, coins, asked_per_page, dials, failed_attempts) = (
        stats.pages,
        stats.entries,
        stats.asked,
        stats.dials,
        stats.failed_attempts,
    );
    // Only a coin scan's pages count theirs.
    let bytes = (stats.bodies.bytes > 0).then_some(stats.bodies.bytes);
    let bodies_from_cache = bytes.map(|_| stats.bodies.from_cache);
    let bodies_fetched = bodies_from_cache.map(|kept| coins.saturating_sub(kept));
    match stats.anomaly() {
        Some(ScanAnomaly::ShortPages) => tracing::warn!(
            %application, %endpoint, served_by, pages, coins, asked_per_page,
            %mean_per_page, short_pages = stats.short_pages, dials, failed_attempts,
            mean_page_ms, slowest_page_ms, %elapsed_s, bodies_from_cache, bodies_fetched, bytes,
            scope = "peer",
            "forwarded {what} got pages smaller than asked: the serving peer runs a build without full pages; nothing to fix on this node"
        ),
        Some(ScanAnomaly::Slow) => tracing::warn!(
            %application, %endpoint, served_by, pages, coins, asked_per_page,
            %mean_per_page, dials, failed_attempts, mean_page_ms, slowest_page_ms, %elapsed_s,
            bodies_from_cache, bodies_fetched, bytes,
            "forwarded {what} had a page over 10 s: a high mean_page_ms means a slow serving peer or path, a low one a single slow page; dials or failed_attempts near pages means this node's connections to it keep failing"
        ),
        None => tracing::info!(
            %application, %endpoint, served_by, pages, coins, asked_per_page,
            %mean_per_page, dials, failed_attempts, mean_page_ms, slowest_page_ms, %elapsed_s,
            bodies_from_cache, bodies_fetched, bytes,
            "forwarded {what} finished"
        ),
    }
}

/// Why a forwarded scan or listing was dropped before its last page.
#[derive(Clone, Copy)]
enum DropReason {
    /// No page asked for within [`SCAN_PIN_TTL`].
    Idle,
    /// The longest unused of [`MAX_PINNED_SCANS`], dropped for a new one.
    Evicted,
    /// Its first page was asked for again.
    Restarted,
}

/// A forwarded scan or listing dropped before its last page. It holds no
/// client, key or peer: its line names none.
struct Abandoned {
    kind: AbandonedKind,
    application: [u8; 32],
    served_by: &'static str,
    reason: DropReason,
    stats: ScanStats,
    /// Since its last page, or the last request for one.
    idle: Duration,
}

#[derive(Clone, Copy)]
enum AbandonedKind {
    Scan(ScanKind),
    Listing,
}

impl Abandoned {
    fn log(&self) {
        let (what, is_escrows) = match self.kind {
            AbandonedKind::Scan(ScanKind::Coins) => ("coin scan", false),
            AbandonedKind::Scan(ScanKind::Escrows) => ("escrow scan", true),
            AbandonedKind::Listing => ("legacy listing", false),
        };
        let (reason, why) = match (self.reason, self.kind) {
            (DropReason::Idle, _) => (
                "idle",
                "its wallet stopped asking for pages; nothing is wrong on this node",
            ),
            (DropReason::Evicted, AbandonedKind::Scan(_)) => (
                "evicted",
                "its wallet stopped asking for pages the longest ago and a new scan needed the \
                 room; nothing is wrong on this node, but the wallet must restart its scan",
            ),
            // Any archive answers a listing's next page: only its cost is
            // forgotten.
            (DropReason::Evicted, AbandonedKind::Listing) => (
                "evicted",
                "its wallet stopped asking for pages the longest ago and a new listing needed \
                 the room; nothing is wrong on this node, and the wallet can still go on",
            ),
            (DropReason::Restarted, _) => (
                "restarted",
                "its wallet stopped asking for its next page and began again; nothing is wrong \
                 on this node",
            ),
        };
        let entries = self.stats.entries;
        tracing::info!(
            application = %hex::encode(self.application), served_by = self.served_by, reason,
            pages = self.stats.pages,
            coins = (!is_escrows).then_some(entries),
            escrows = is_escrows.then_some(entries),
            elapsed_s = %format!("{:.1}", self.stats.started.elapsed().as_secs_f64()),
            idle_s = %format!("{:.1}", self.idle.as_secs_f64()),
            "forwarded {what} abandoned: {why}"
        );
    }
}

/// Log what one read dropped, in at most [`MAX_ABANDONED_LINES`] lines and
/// one count. Called once the lock of the map they were in is released.
fn log_abandoned(dropped: &[Abandoned]) {
    for scan in dropped.iter().take(MAX_ABANDONED_LINES) {
        scan.log();
    }
    let more = dropped.len().saturating_sub(MAX_ABANDONED_LINES);
    if more > 0 {
        tracing::info!(
            more,
            idle_limit_s = SCAN_PIN_TTL.as_secs(),
            "more forwarded scans or listings abandoned: their wallets stopped asking for pages; nothing is wrong on this node"
        );
    }
}

fn lost_pin() -> String {
    "the peer serving this scan is no longer pinned; restart the scan".into()
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
enum ScanKind {
    Coins,
    Escrows,
}

type ScanKey = (ScanKind, [u8; 32], [u8; 32]);

/// The endpoint serving a paged scan, and the scan's cost so far.
struct PinnedScan {
    endpoint: ReadEndpoint,
    used: Instant,
    stats: ScanStats,
}

impl PinnedScan {
    fn abandoned(&self, key: &ScanKey, reason: DropReason) -> Abandoned {
        Abandoned {
            kind: AbandonedKind::Scan(key.0),
            application: key.1,
            // Only a covering prover's endpoint names its peer.
            served_by: if self.endpoint.peer.is_some() {
                "covering"
            } else {
                "archive"
            },
            reason,
            stats: self.stats,
            idle: self.used.elapsed(),
        }
    }
}

/// Drop the pins idle past [`SCAN_PIN_TTL`] and return them, to be logged
/// once the lock is released. This runs only when a wallet's read arrives,
/// so on a quiet node a scan's `idle` can be far past the limit.
fn expire_pins(pins: &mut HashMap<ScanKey, PinnedScan>) -> Vec<Abandoned> {
    let mut dropped = Vec::new();
    pins.retain(|key, pin| {
        let live = pin.used.elapsed() < SCAN_PIN_TTL;
        if !live {
            dropped.push(pin.abandoned(key, DropReason::Idle));
        }
        live
    });
    dropped
}

fn abandoned_listing(
    application: [u8; 32],
    (stats, used): (ScanStats, Instant),
    reason: DropReason,
) -> Abandoned {
    Abandoned {
        kind: AbandonedKind::Listing,
        application,
        served_by: "archive",
        reason,
        stats,
        idle: used.elapsed(),
    }
}

type PeerInfoCache = Arc<parking_lot::RwLock<HashMap<Vec<u8>, quil_p2p::CanonicalPeerInfo>>>;

/// Where a forwarded read is sent: a covering prover's endpoint, which must
/// answer as that prover, or an archive's (`peer` unset: the pool pins the
/// archives whose identity it knows).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct ReadEndpoint {
    addr: String,
    peer: Option<quil_p2p::PeerId>,
}

impl ReadEndpoint {
    fn archive(addr: String) -> Self {
        Self { addr, peer: None }
    }
}

impl std::fmt::Display for ReadEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.addr)
    }
}

/// An archive's endpoint, for tests.
#[cfg(test)]
impl From<&str> for ReadEndpoint {
    fn from(addr: &str) -> Self {
        Self::archive(addr.into())
    }
}

// Feed cursors outlive a scan's RAM-only snapshot pin. Only server-selected
// routes are stored here; a cursor never supplies a dial address.
const MAX_COIN_FEED_ROUTES: usize = 256;
const MAX_COIN_FEED_CURSOR: usize = quil_rpc::node_service::MAX_COIN_CHANGE_CURSOR_BYTES;

#[derive(Clone, PartialEq, prost::Message)]
struct CoinFeedRoute {
    #[prost(bytes = "vec", tag = "1")]
    id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    domain: Vec<u8>,
    #[prost(string, tag = "3")]
    address: String,
    #[prost(bytes = "vec", tag = "4")]
    peer: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct CoinFeedRouteTable {
    #[prost(bytes = "vec", tag = "1")]
    issuer: Vec<u8>,
    #[prost(uint64, tag = "2")]
    serial: u64,
    #[prost(message, repeated, tag = "3")]
    routes: Vec<CoinFeedRoute>,
    #[prost(uint32, tag = "4")]
    network: u32,
    #[prost(bytes = "vec", tag = "5")]
    nonce: Vec<u8>,
}

struct CoinFeedRoutes {
    db: quil_forest::CoordinatedDb,
    seed: [u8; 32],
    network: u8,
    table: parking_lot::Mutex<CoinFeedRouteTable>,
}

impl CoinFeedRoutes {
    fn open(
        db: quil_forest::CoordinatedDb,
        issuer: Vec<u8>,
        seed: [u8; 32],
        network: u8,
    ) -> anyhow::Result<Self> {
        use prost::Message;
        anyhow::ensure!(
            !issuer.is_empty() && issuer.len() <= 128,
            "invalid feed route issuer"
        );
        let fresh = || {
            use sha2::{Digest, Sha256};
            let mut nonce = Sha256::new();
            nonce.update(b"quil/node/coin-feed-route-table/v1");
            nonce.update(seed);
            nonce.update(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
                    .to_be_bytes(),
            );
            nonce.update(std::process::id().to_be_bytes());
            CoinFeedRouteTable {
                issuer: issuer.clone(),
                serial: 0,
                routes: Vec::new(),
                network: u32::from(network),
                nonce: nonce.finalize().to_vec(),
            }
        };
        let stored = db.get(COIN_FEED_ROUTES_KEY)?;
        let mut changed = true;
        let table = match stored {
            Some(bytes) => {
                let parsed = (bytes.len() <= 256 * 1024)
                    .then(|| CoinFeedRouteTable::decode(bytes.as_slice()).ok())
                    .flatten();
                match parsed.filter(|table| {
                    table.nonce.len() == 32
                        && table.routes.len() <= MAX_COIN_FEED_ROUTES
                        && table.routes.iter().all(|route| {
                            route.id.len() == 32
                                && route.domain.len() == 32
                                && !route.address.is_empty()
                                && route.address.len() <= 512
                                && route.peer.len() <= 128
                                && (route.peer.is_empty()
                                    || quil_p2p::PeerId::from_bytes(&route.peer).is_ok())
                        })
                }) {
                    Some(table)
                        if table.issuer == issuer && table.network == u32::from(network) =>
                    {
                        changed = false;
                        table
                    }
                    Some(_) => fresh(),
                    None => {
                        tracing::warn!("discarding malformed local coin feed routing cache; existing cursors require a new snapshot");
                        fresh()
                    }
                }
            }
            None => fresh(),
        };
        let routes = Self {
            db,
            seed,
            network,
            table: parking_lot::Mutex::new(table),
        };
        if changed {
            routes.persist(&routes.table.lock())?;
        }
        Ok(routes)
    }

    fn persist(&self, table: &CoinFeedRouteTable) -> anyhow::Result<()> {
        use prost::Message;
        let mut batch = quil_forest::DisjointBatch::new(COIN_FEED_ROUTE_TAGS);
        batch.put(COIN_FEED_ROUTES_KEY, table.encode_to_vec())?;
        self.db.write_disjoint(batch, &Default::default())?;
        Ok(())
    }

    fn effective_peer(endpoint: &ReadEndpoint) -> Option<quil_p2p::PeerId> {
        endpoint
            .peer
            .or_else(|| quil_rpc::archive_client::pinned_archive_peer(&endpoint.addr))
    }

    fn wrap(
        &self,
        domain: &[u8; 32],
        endpoint: &ReadEndpoint,
        backend: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        use sha2::{Digest, Sha256};
        anyhow::ensure!(
            !backend.is_empty() && backend.len() <= MAX_COIN_FEED_CURSOR - 33,
            "invalid backend coin change cursor size"
        );
        anyhow::ensure!(
            !endpoint.addr.is_empty() && endpoint.addr.len() <= 512,
            "invalid coin feed route address"
        );
        let peer = Self::effective_peer(endpoint)
            .map(|p| p.to_bytes())
            .unwrap_or_default();
        let mut table = self.table.lock();
        let id = if let Some(route) = table.routes.iter().find(|route| {
            route.domain == domain.as_slice()
                && route.address == endpoint.addr
                && route.peer == peer
        }) {
            route.id.clone()
        } else {
            let mut next = table.clone();
            next.serial = next
                .serial
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("coin feed route serial exhausted"))?;
            let mut hash = Sha256::new();
            hash.update(b"quil/node/coin-feed-route/v1");
            hash.update(self.seed);
            hash.update([self.network]);
            hash.update(&next.issuer);
            hash.update(&next.nonce);
            hash.update(next.serial.to_be_bytes());
            hash.update(domain);
            hash.update(endpoint.addr.as_bytes());
            hash.update(&peer);
            let id = hash.finalize().to_vec();
            if next.routes.len() == MAX_COIN_FEED_ROUTES {
                next.routes.remove(0);
            }
            next.routes.push(CoinFeedRoute {
                id: id.clone(),
                domain: domain.to_vec(),
                address: endpoint.addr.clone(),
                peer,
            });
            // Publish only after the route is durable. A failed write leaves
            // the previous in-memory table intact for a safe retry.
            self.persist(&next)?;
            *table = next;
            id
        };
        let mut cursor = Vec::with_capacity(33 + backend.len());
        cursor.push(2);
        cursor.extend_from_slice(&id);
        cursor.extend_from_slice(backend);
        Ok(cursor)
    }

    fn resolve(&self, domain: &[u8; 32], cursor: &[u8]) -> Option<(ReadEndpoint, Vec<u8>)> {
        if cursor.len() <= 33 || cursor.len() > MAX_COIN_FEED_CURSOR || cursor[0] != 2 {
            return None;
        }
        let table = self.table.lock();
        let route = table.routes.iter().find(|route| {
            route.id.as_slice() == &cursor[1..33] && route.domain == domain.as_slice()
        })?;
        let peer = if route.peer.is_empty() {
            None
        } else {
            Some(quil_p2p::PeerId::from_bytes(&route.peer).ok()?)
        };
        Some((
            ReadEndpoint {
                addr: route.address.clone(),
                peer,
            },
            cursor[33..].to_vec(),
        ))
    }
}

/// Reads an application's coins from whichever node holds it.
pub struct PeerCoinReader {
    peer_info_cache: PeerInfoCache,
    archive_pool: Arc<quil_rpc::ArchiveEndpointPool>,
    /// Decides which peers count as covering nodes ([`Self::covering_endpoints`]).
    prover_registry: Option<Arc<dyn quil_types::consensus::ProverRegistry>>,
    /// Kept connections, dialed with the `:8340` mTLS identity.
    connections: ReadConnections<quil_rpc::ArchiveClient>,
    network: u8,
    coin_feed_seed: [u8; 32],
    coin_feed_routes: Option<Arc<CoinFeedRoutes>>,
    /// Scan snapshot → the endpoint that served it. A paged scan is pinned to
    /// one peer's snapshot, so continuing it anywhere else would restart the
    /// scan; the cursor means nothing to another node's store.
    served_by: parking_lot::Mutex<HashMap<ScanKey, PinnedScan>>,
    /// `(application, owner)` → the cost of a legacy listing in progress
    /// and its last page's time.
    listings: parking_lot::Mutex<HashMap<([u8; 32], [u8; 32]), (ScanStats, Instant)>>,
    /// `(budget, delay)` of each forwarded read's retries.
    read_retry: (Duration, Duration),
    /// The most one peer gets for one attempt at a coin page.
    page_attempt: Duration,
    /// Endpoint → when its last decline was logged at info.
    declines_logged: parking_lot::Mutex<HashMap<String, Instant>>,
    /// Bodies kept between scans; `None` asks for whole pages.
    coin_bodies: Option<Arc<CoinBodyCache>>,
}

impl PeerCoinReader {
    pub fn new(
        peer_info_cache: PeerInfoCache,
        archive_pool: Arc<quil_rpc::ArchiveEndpointPool>,
        falcon_key: Vec<u8>,
        network: u8,
    ) -> Self {
        use sha2::Digest;
        let coin_feed_seed: [u8; 32] = sha2::Sha256::digest(&falcon_key).into();
        let falcon_key: Arc<[u8]> = falcon_key.into();
        // A covering prover's endpoint must answer as that prover, so a
        // record cannot name another node's address and have that node
        // answer for it; an archive's is dialed as the pool pins it.
        let dial: Dial<quil_rpc::ArchiveClient> = Arc::new(move |endpoint: ReadEndpoint| {
            let falcon_key = falcon_key.clone();
            Box::pin(async move {
                let addr = endpoint.addr.as_str();
                match endpoint.peer {
                    Some(peer) => {
                        quil_rpc::ArchiveClient::connect_peer(addr, &falcon_key, peer).await
                    }
                    None => quil_rpc::ArchiveClient::connect_mtls(addr, &falcon_key).await,
                }
            })
        });
        Self {
            peer_info_cache,
            archive_pool,
            prover_registry: None,
            connections: ReadConnections::new(dial, CONNECTION_IDLE, MAX_CONNECTIONS),
            network,
            coin_feed_seed,
            coin_feed_routes: None,
            served_by: parking_lot::Mutex::new(HashMap::new()),
            listings: parking_lot::Mutex::new(HashMap::new()),
            read_retry: (READ_RETRY_BUDGET, READ_RETRY_DELAY),
            page_attempt: PAGE_ATTEMPT,
            declines_logged: parking_lot::Mutex::new(HashMap::new()),
            coin_bodies: None,
        }
    }

    /// Keep the coins' bodies in `cache`, and ask for lists once it has them.
    pub fn with_coin_bodies(mut self, cache: Option<Arc<CoinBodyCache>>) -> Self {
        self.coin_bodies = cache;
        self
    }

    /// Persist the backend routes embedded in wallet feed cursors. The table
    /// belongs to this node, outside consensus state and snapshot imports.
    pub fn with_coin_feed_routes(
        mut self,
        db: quil_forest::CoordinatedDb,
        issuer: Vec<u8>,
    ) -> anyhow::Result<Self> {
        self.coin_feed_routes = Some(Arc::new(CoinFeedRoutes::open(
            db,
            issuer,
            self.coin_feed_seed,
            self.network,
        )?));
        Ok(self)
    }

    async fn wrap_coin_feed_cursor(
        &self,
        domain: &[u8; 32],
        endpoint: &ReadEndpoint,
        backend: &[u8],
    ) -> Result<Vec<u8>, String> {
        if backend.is_empty() {
            return Ok(Vec::new());
        }
        let Some(routes) = &self.coin_feed_routes else {
            return Ok(Vec::new());
        };
        let routes = routes.clone();
        let domain = *domain;
        let endpoint = endpoint.clone();
        let backend = backend.to_vec();
        tokio::task::spawn_blocking(move || routes.wrap(&domain, &endpoint, &backend))
            .await
            .map_err(|error| format!("coin feed route task: {error}"))?
            .map_err(|error| format!("coin feed route: {error}"))
    }

    /// Continue exactly the backend selected by ListCoins. A missing route
    /// calls for bootstrap; a transport outage keeps the cursor retryable.
    pub async fn coin_changes(
        &self,
        domain: [u8; 32],
        cursor: Vec<u8>,
        max_coins: u32,
    ) -> Result<quil_types::store::CoinChangesPageData, tonic::Status> {
        use quil_types::store::{scan_page_bytes, scan_page_entries, CoinChangesPageData};
        let network = quil_execution::token_intrinsic::state::network_identifier(self.network);
        let reset = || CoinChangesPageData {
            network,
            coins: Vec::new(),
            cursor: Vec::new(),
            has_more: false,
            reset: true,
        };
        if cursor.len() > MAX_COIN_FEED_CURSOR {
            return Err(tonic::Status::invalid_argument(
                "coin change cursor exceeds size limit",
            ));
        }
        let routes = self.coin_feed_routes.as_ref().ok_or_else(|| {
            tonic::Status::unimplemented("forwarded coin changes are not enabled")
        })?;
        let Some((held, backend)) = routes.resolve(&domain, &cursor) else {
            return Ok(reset());
        };
        // Revalidate the stored address and peer against trusted coverage or
        // the full archive directory; preferred addresses do not revoke a route.
        // Sample loading first: a concurrent registry load must not turn
        // unknown trust into a cursor reset.
        let registry_loading = self
            .prover_registry
            .as_deref()
            .is_some_and(|registry| !registry.initial_load_complete());
        let trusted = self
            .covering_endpoints(&domain)
            .into_iter()
            .any(|candidate| {
                candidate.addr == held.addr
                    && CoinFeedRoutes::effective_peer(&candidate) == held.peer
            })
            || self
                .archive_pool
                .get_all()
                .await
                .into_iter()
                .any(|address| {
                    address == held.addr
                        && quil_rpc::archive_client::pinned_archive_peer(&address) == held.peer
                });
        if !trusted {
            if registry_loading {
                return Err(tonic::Status::unavailable(
                    "coin changes registry is loading",
                ));
            }
            return Ok(reset());
        }
        let entries = scan_page_entries(max_coins);
        let dials = AtomicU64::new(0);
        let call = self.connections.call(&held, &dials, |mut client| {
            let domain = domain.to_vec();
            let cursor = backend.clone();
            async move {
                client
                    .list_shard_coin_changes(domain, cursor, entries as u32)
                    .await
            }
        });
        let page = match tokio::time::timeout(self.page_attempt, call).await {
            Ok(Ok(page)) => page,
            Ok(Err(CallError::Call(ArchiveClientError::Rpc(status))))
                if status.code() == tonic::Code::Unimplemented =>
            {
                return Ok(reset());
            }
            Ok(Err(CallError::Call(ArchiveClientError::Rpc(status)))) => return Err(status),
            Ok(Err(CallError::Call(error))) => {
                return Err(tonic::Status::unavailable(format!("coin changes: {error}")))
            }
            Ok(Err(CallError::Dial(error))) => {
                return Err(tonic::Status::unavailable(format!(
                    "coin changes dial: {error}"
                )))
            }
            Err(_) => return Err(tonic::Status::unavailable("coin changes peer timed out")),
        };
        if prost::Message::encoded_len(&page) > scan_page_bytes(entries)
            || page.network != network.as_slice()
            || page.coins.len() > entries
            || page.next_cursor.len() > MAX_COIN_FEED_CURSOR - 33
            || (page.reset
                && (!page.coins.is_empty() || page.has_more || !page.next_cursor.is_empty()))
            || (!page.reset && page.next_cursor.is_empty())
            || (page.has_more && page.next_cursor == backend)
        {
            return Err(tonic::Status::internal("invalid peer coin changes page"));
        }
        if page.reset {
            return Ok(reset());
        }
        let coins =
            page.coins
                .into_iter()
                .map(|coin| {
                    let address = coin.address.try_into().map_err(|_| {
                        tonic::Status::internal("invalid peer coin changes address")
                    })?;
                    if coin.owner.len() != 3648
                        || coin.commitment.len() != 10368
                        || coin.memo.len() != 1115
                    {
                        return Err(tonic::Status::internal("invalid peer coin changes coin"));
                    }
                    Ok(CoinData {
                        address,
                        frame_number: coin.frame_number,
                        position: coin.position,
                        owner: coin.owner,
                        commitment: coin.commitment,
                        memo: coin.memo,
                    })
                })
                .collect::<Result<Vec<_>, tonic::Status>>()?;
        let cursor = self
            .wrap_coin_feed_cursor(&domain, &held, &page.next_cursor)
            .await
            .map_err(tonic::Status::internal)?;
        Ok(CoinChangesPageData {
            network,
            coins,
            cursor,
            has_more: page.has_more,
            reset: false,
        })
    }

    /// The registry that decides which peers count as covering nodes: the
    /// registered provers serving the application's shards. Without one, or
    /// until it has loaded, reads go to archives only.
    pub fn with_prover_registry(
        mut self,
        registry: Arc<dyn quil_types::consensus::ProverRegistry>,
    ) -> Self {
        self.prover_registry = Some(registry);
        self
    }

    #[cfg(test)]
    fn with_read_retry(mut self, budget: Duration, delay: Duration) -> Self {
        self.read_retry = (budget, delay);
        self
    }

    #[cfg(test)]
    fn with_page_attempt(mut self, attempt: Duration) -> Self {
        self.page_attempt = attempt;
        self
    }

    #[cfg(test)]
    fn with_dial(mut self, dial: Dial<quil_rpc::ArchiveClient>) -> Self {
        self.connections = ReadConnections::new(dial, CONNECTION_IDLE, MAX_CONNECTIONS);
        self
    }

    /// Endpoints of registered provers serving a complete partition of
    /// `domain`, each to be dialed as its prover. A child shard alone cannot
    /// answer an application-wide scan. Group by endpoint within each peer:
    /// cluster workers on different endpoints do not share stores. A shard
    /// counts only when the record's signer holds an allocation on it,
    /// confirmed and not left: any key can sign a PeerInfo claiming an
    /// application, and the endpoints sorting first used to be asked first.
    fn covering_endpoints(&self, domain: &[u8; 32]) -> Vec<ReadEndpoint> {
        let Some(registry) = self
            .prover_registry
            .as_deref()
            .filter(|registry| registry.initial_load_complete())
        else {
            return Vec::new();
        };
        let cache = self.peer_info_cache.read();
        // A record's claimed shards on one endpoint: filter and decoded path.
        type ClaimedShards<'a> = Vec<(&'a [u8], Vec<bool>)>;
        // Per record, the shards (filter and path) each endpoint names. A
        // set of paths covers no less with more paths in it, so an endpoint
        // whose every claimed shard does not cover is dropped here, before
        // the registry is asked about it.
        let mut claims = Vec::new();
        for info in cache.values() {
            let mut by_endpoint: HashMap<String, ClaimedShards<'_>> = HashMap::new();
            for reach in &info.reachability {
                // A shard partitions a 256-bit data address. Reject longer
                // advertised paths before decoding or recursive coverage work.
                if !reach.filter.starts_with(domain.as_slice()) || reach.filter.len() > 32 + 2 + 32
                {
                    continue;
                }
                let Some((_, path)) = quil_forest::decode_shard_filter_or_root(&reach.filter, 32)
                else {
                    continue;
                };
                for endpoint in reach.stream_multiaddrs.iter().filter_map(|ma| {
                    crate::util::multiaddr::peer_multiaddr_to_host_port(ma, self.network)
                }) {
                    by_endpoint
                        .entry(endpoint)
                        .or_default()
                        .push((reach.filter.as_slice(), path.clone()));
                }
            }
            by_endpoint.retain(|_, shards| covers(shards.iter()));
            if !by_endpoint.is_empty() {
                claims.push((info, by_endpoint));
            }
        }
        // Peer ID → the claimed shards its prover serves, asked once per shard.
        let filters: HashSet<&[u8]> = claims
            .iter()
            .flat_map(|(_, by_endpoint)| by_endpoint.values().flatten())
            .map(|(filter, _)| *filter)
            .collect();
        let mut served: HashMap<Vec<u8>, HashSet<&[u8]>> = HashMap::new();
        for filter in filters {
            for prover in registry.get_provers(filter).unwrap_or_default() {
                if super::peer_info_file::serves(&prover, filter) {
                    served
                        .entry(quil_p2p::peer_id_from_falcon_pubkey(&prover.public_key))
                        .or_default()
                        .insert(filter);
                }
            }
        }
        let mut endpoints = Vec::new();
        for (info, by_endpoint) in claims {
            let Some(filters) = served.get(&info.peer_id) else {
                continue;
            };
            let Ok(peer) = quil_p2p::PeerId::from_bytes(&info.peer_id) else {
                continue;
            };
            for (addr, shards) in by_endpoint {
                if covers(shards.iter().filter(|(filter, _)| filters.contains(filter))) {
                    endpoints.push(ReadEndpoint {
                        addr,
                        peer: Some(peer),
                    });
                }
            }
        }
        endpoints.sort();
        endpoints.dedup();
        endpoints
    }

    /// Bounded attempts in preference order, with room reserved for archives
    /// even when every advertised covering peer is stale or unreachable. An
    /// archive already asked as a covering node (its address, answering as
    /// the identity the pool pins for it) is not asked twice; one whose
    /// address a covering record merely names still is.
    async fn read_endpoints(&self, domain: &[u8; 32]) -> Vec<ReadEndpoint> {
        let mut endpoints: Vec<_> = self
            .covering_endpoints(domain)
            .into_iter()
            .take(MAX_ATTEMPTS)
            .collect();
        let mut seen: HashSet<String> = endpoints
            .iter()
            .filter(|endpoint| {
                let pinned = quil_rpc::archive_client::pinned_archive_peer(&endpoint.addr);
                endpoint.peer.is_some() && endpoint.peer == pinned
            })
            .map(|endpoint| endpoint.addr.clone())
            .collect();
        endpoints.extend(
            self.archive_pool
                .archives()
                .await
                .into_iter()
                .filter(|endpoint| seen.insert(endpoint.clone()))
                .take(MAX_ATTEMPTS)
                .map(ReadEndpoint::archive),
        );
        endpoints
    }

    /// The coins a scan's last page asked for: a path that could not carry
    /// more once is not asked for more until the scan ends.
    fn pinned_page_entries(&self, kind: ScanKind, domain: [u8; 32], id: [u8; 32]) -> Option<u32> {
        self.served_by
            .lock()
            .get(&(kind, domain, id))
            .map(|pin| pin.stats.asked)
    }

    /// The kept bodies' part in a scan, as its last page left it.
    fn pinned_bodies(&self, domain: [u8; 32], id: [u8; 32]) -> BodyScan {
        self.served_by
            .lock()
            .get(&(ScanKind::Coins, domain, id))
            .map_or(BodyScan::OFF, |pin| pin.stats.bodies.scan)
    }

    fn pinned_endpoint(
        &self,
        kind: ScanKind,
        domain: [u8; 32],
        id: [u8; 32],
    ) -> Option<ReadEndpoint> {
        let mut pins = self.served_by.lock();
        let dropped = expire_pins(&mut pins);
        let endpoint = pins.get_mut(&(kind, domain, id)).map(|pin| {
            pin.used = Instant::now();
            pin.endpoint.clone()
        });
        drop(pins);
        log_abandoned(&dropped);
        endpoint
    }

    /// Pin the scan a page continues to `endpoint`, or end it with the page
    /// that has no more to follow; that returns the scan's cost.
    fn remember_scan(
        &self,
        kind: ScanKind,
        domain: [u8; 32],
        id: [u8; 32],
        endpoint: ReadEndpoint,
        page: &PageCost,
    ) -> Option<ScanStats> {
        let key = (kind, domain, id);
        let mut pins = self.served_by.lock();
        let mut dropped = expire_pins(&mut pins);
        let mut stats = pins
            .get(&key)
            .map_or_else(|| ScanStats::start(page), |pin| pin.stats);
        stats.add(page);
        if !page.has_more {
            pins.remove(&key);
            drop(pins);
            log_abandoned(&dropped);
            return Some(stats);
        }
        if pins.len() >= MAX_PINNED_SCANS && !pins.contains_key(&key) {
            if let Some(oldest) = pins
                .iter()
                .min_by_key(|(_, pin)| pin.used)
                .map(|(key, _)| *key)
            {
                if let Some(pin) = pins.remove(&oldest) {
                    // First, so that its own line is always logged.
                    dropped.insert(0, pin.abandoned(&oldest, DropReason::Evicted));
                }
            }
        }
        pins.insert(
            key,
            PinnedScan {
                endpoint,
                used: Instant::now(),
                stats,
            },
        );
        drop(pins);
        log_abandoned(&dropped);
        None
    }

    /// Count a legacy listing's page; the last one returns the listing's
    /// cost. A continuation whose start this node did not see is not counted.
    fn listing_page(
        &self,
        domain: [u8; 32],
        owner: [u8; 32],
        first: bool,
        page: &PageCost,
    ) -> Option<ScanStats> {
        let key = (domain, owner);
        let mut dropped = Vec::new();
        let ended = self.count_listing_page(key, first, page, &mut dropped);
        log_abandoned(&dropped);
        ended
    }

    /// [`Self::listing_page`] under the listings' lock; the listings it
    /// drops go to `dropped`, to be logged once the lock is released.
    fn count_listing_page(
        &self,
        key: ([u8; 32], [u8; 32]),
        first: bool,
        page: &PageCost,
        dropped: &mut Vec<Abandoned>,
    ) -> Option<ScanStats> {
        let mut listings = self.listings.lock();
        listings.retain(|(domain, _), listing| {
            let live = listing.1.elapsed() < SCAN_PIN_TTL;
            if !live {
                dropped.push(abandoned_listing(*domain, *listing, DropReason::Idle));
            }
            live
        });
        let mut stats = match (listings.remove(&key), first) {
            (earlier, true) => {
                if let Some(earlier) = earlier {
                    // First, so that its own line is always logged.
                    dropped.insert(0, abandoned_listing(key.0, earlier, DropReason::Restarted));
                }
                ScanStats::start(page)
            }
            (Some((stats, _)), false) => stats,
            (None, false) => return None,
        };
        stats.add(page);
        if !page.has_more {
            return Some(stats);
        }
        if listings.len() >= MAX_PINNED_SCANS {
            if let Some(oldest) = listings
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| *key)
            {
                if let Some(listing) = listings.remove(&oldest) {
                    // First, so that its own line is always logged.
                    dropped.insert(0, abandoned_listing(oldest.0, listing, DropReason::Evicted));
                }
            }
        }
        listings.insert(key, (stats, Instant::now()));
        None
    }

    /// Log a peer's decline of a coin scan: at info once per endpoint per
    /// [`DECLINE_LOG_INTERVAL`], at debug otherwise.
    fn log_decline(&self, endpoint: &str, domain: &[u8; 32], reason: &str) {
        let now = Instant::now();
        let first = {
            let mut logged = self.declines_logged.lock();
            logged.retain(|_, at| now.duration_since(*at) < DECLINE_LOG_INTERVAL);
            match logged.entry(endpoint.to_string()) {
                std::collections::hash_map::Entry::Occupied(_) => false,
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(now);
                    true
                }
            }
        };
        let reason = bounded_reason(reason);
        if first {
            tracing::info!(
                %endpoint, application = %hex::encode(domain), %reason,
                "remote coin scan: peer declined; asking the next covering node or archive"
            );
        } else {
            tracing::debug!(%endpoint, application = %hex::encode(domain), %reason, "remote coin scan: peer declined");
        }
    }

    /// Ask one endpoint for a page, and whether it left the coins' bodies out,
    /// which a peer does only when asked. `Err` is that peer's reason for not
    /// answering (it does not serve the application, could not be reached,
    /// or sent a malformed page): try the next one. It is never read as
    /// "the application is empty". An attempt ends after `page_attempt` or at
    /// `deadline`, whichever comes first.
    async fn page_from(
        &self,
        endpoint: &ReadEndpoint,
        ask: &PageAsk,
        meter: &PageMeter,
        deadline: Instant,
    ) -> Result<(CoinPageData, bool), Decline> {
        let PageAsk {
            domain,
            max_coins,
            lists,
            ..
        } = *ask;
        let attempt = self
            .page_attempt
            .min(deadline.saturating_duration_since(Instant::now()));
        let call = self.connections.call(endpoint, &meter.dials, |mut client| {
            let request = (
                domain.to_vec(),
                ask.snapshot_id.map(|id| id.to_vec()).unwrap_or_default(),
                ask.after.map(|a| a.to_vec()).unwrap_or_default(),
            );
            async move {
                client
                    .list_shard_coins(request.0, request.1, request.2, max_coins, lists)
                    .await
            }
        });
        let page = match tokio::time::timeout(attempt, call).await {
            Ok(Ok(page)) => page,
            Ok(Err(CallError::Dial(error))) => {
                return Err(Decline {
                    reason: format!("dial failed: {}", with_causes(&error)),
                    transfer: false,
                    last: false,
                })
            }
            Ok(Err(CallError::Call(error))) => {
                // A page past what it may take is refused at its length,
                // as a cut transfer it can get through smaller.
                let transfer = connection_failed(&error) || error.is_past_reply_bound();
                let reason = match &error {
                    ArchiveClientError::Rpc(status) => status_reason(status),
                    other => with_causes(other),
                };
                return Err(Decline {
                    reason,
                    transfer,
                    last: false,
                });
            }
            Err(_) => {
                return Err(Decline {
                    reason: format!(
                        "page of {max_coins} coins not delivered in {:.0} s",
                        attempt.as_secs_f64()
                    ),
                    transfer: true,
                    last: false,
                })
            }
        };
        let bytes = prost::Message::encoded_len(&page) as u64;
        meter.bytes.fetch_add(bytes, Ordering::Relaxed);
        let listed = page.bodies_omitted;
        let malformed = || Decline {
            reason: "malformed coin page".to_string(),
            transfer: false,
            last: false,
        };
        if listed && !lists {
            return Err(Decline {
                last: true,
                ..malformed()
            });
        }
        let network: [u8; 32] = page.network.try_into().map_err(|_| malformed())?;
        let snapshot: [u8; 32] = page.snapshot_id.try_into().map_err(|_| malformed())?;
        let mut coins = page
            .coins
            .into_iter()
            .map(|c| {
                Some(CoinData {
                    address: c.address.try_into().ok()?,
                    frame_number: c.frame_number,
                    position: c.position,
                    owner: c.owner,
                    commitment: c.commitment,
                    memo: c.memo,
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(malformed)?;
        if listed {
            coins.iter_mut().for_each(bodies::clear_body);
        }
        let cursor = if page.cursor.is_empty() {
            None
        } else {
            Some(page.cursor.try_into().map_err(|_| malformed())?)
        };
        let change_cursor = match self
            .wrap_coin_feed_cursor(&domain, endpoint, &page.change_cursor)
            .await
        {
            Ok(cursor) => cursor,
            Err(reason) => {
                tracing::warn!(
                    application = %hex::encode(domain),
                    reason = %bounded_reason(&reason),
                    "forwarded Coin snapshot has no resumable change cursor"
                );
                Vec::new()
            }
        };
        let page = CoinPageData {
            change_cursor,
            network,
            snapshot_id: snapshot,
            root_record: page.root_record,
            coins,
            cursor,
            has_more: page.has_more,
        };
        Ok((page, listed))
    }

    /// Coin witnesses for `domain` from a node that holds it — the membership
    /// paths a spend needs. Same preference order as the scan. The witnesses
    /// are checked by the wallet against the returned root, and a spend's
    /// witness must match a root the network retains, so a peer cannot make
    /// one up.
    pub async fn coin_witnesses(
        &self,
        domain: [u8; 32],
        addresses: Vec<[u8; 32]>,
    ) -> Option<quil_types::store::CoinWitnessBundle> {
        let (budget, delay) = self.read_retry;
        retry_within(budget, delay, || {
            self.coin_witnesses_once(domain, &addresses)
        })
        .await
    }

    async fn coin_witnesses_once(
        &self,
        domain: [u8; 32],
        addresses: &[[u8; 32]],
    ) -> Option<quil_types::store::CoinWitnessBundle> {
        let dials = AtomicU64::new(0);
        for endpoint in self.read_endpoints(&domain).await {
            let bundle = match self
                .connections
                .call(&endpoint, &dials, |mut client| {
                    let addresses = addresses.iter().map(|a| a.to_vec()).collect();
                    async move {
                        client
                            .get_shard_coin_witnesses(domain.to_vec(), addresses)
                            .await
                    }
                })
                .await
            {
                Ok(bundle) => bundle,
                Err(CallError::Dial(_)) => continue,
                Err(CallError::Call(error)) => {
                    tracing::debug!(%endpoint, %error, "remote coin witnesses: peer declined");
                    continue;
                }
            };
            let Ok(network) = <[u8; 32]>::try_from(bundle.network) else {
                continue;
            };
            let Ok(depth) = u8::try_from(bundle.depth) else {
                continue;
            };
            let witnesses: Option<Vec<_>> = bundle
                .witnesses
                .into_iter()
                .map(|w| {
                    Some(quil_types::store::CoinWitnessData {
                        address: w.address.try_into().ok()?,
                        found: w.found,
                        siblings: w.siblings,
                        right: w.right,
                    })
                })
                .collect();
            let Some(witnesses) = witnesses else { continue };
            return Some(quil_types::store::CoinWitnessBundle {
                network,
                root_record: bundle.root_record,
                depth,
                witnesses,
            });
        }
        None
    }

    /// One vertex of `domain` from a node that holds it, as `(present, blob)`.
    /// Same preference order as the coin scan. The wallet reads spent markers
    /// this way, so a coin scan that forwards is useless without it.
    pub async fn vertex(&self, domain: [u8; 32], data_address: Vec<u8>) -> Option<(bool, Vec<u8>)> {
        let (budget, delay) = self.read_retry;
        retry_within(budget, delay, || self.vertex_once(domain, &data_address)).await
    }

    async fn vertex_once(&self, domain: [u8; 32], data_address: &[u8]) -> Option<(bool, Vec<u8>)> {
        let mut vertex_id = domain.to_vec();
        vertex_id.extend_from_slice(data_address);
        let dials = AtomicU64::new(0);
        for endpoint in self.read_endpoints(&domain).await {
            match self
                .connections
                .call(&endpoint, &dials, |mut client| {
                    let vertex_id = vertex_id.clone();
                    async move { client.get_shard_vertex(vertex_id).await }
                })
                .await
            {
                Ok(Some(blob)) => return Some((true, blob)),
                // The peer holds the application and has no such vertex: a real
                // answer (an unspent coin's marker is absent), not a miss.
                Ok(None) => return Some((false, Vec::new())),
                Err(CallError::Dial(_)) => {}
                Err(CallError::Call(error)) => {
                    tracing::debug!(%endpoint, %error, "remote vertex read: peer declined");
                }
            }
        }
        None
    }

    /// One page of up to `max_coins` of `domain`'s coins from a node that
    /// holds it: covering nodes first, an archive last. `Err` when nobody
    /// answered, with the peers' reasons; the caller then reports that this
    /// node cannot serve the application, never an empty page.
    pub async fn coin_page(
        &self,
        domain: [u8; 32],
        snapshot_id: Option<[u8; 32]>,
        after: Option<[u8; 32]>,
        max_coins: u32,
    ) -> Result<CoinPageData, String> {
        // Continuing a scan goes back to the peer whose snapshot it names; no
        // retry brings back a pin that is gone.
        if let Some(id) = snapshot_id {
            self.pinned_endpoint(ScanKind::Coins, domain, id)
                .ok_or_else(lost_pin)?;
        }
        let started = Instant::now();
        let meter = PageMeter::default();
        let mut bodies = match snapshot_id {
            Some(id) => self.pinned_bodies(domain, id),
            None => self.begin_bodies(domain).await,
        };
        let (budget, delay) = self.read_retry;
        let mut entries = snapshot_id
            .and_then(|id| self.pinned_page_entries(ScanKind::Coins, domain, id))
            .map_or(max_coins, |asked| asked.min(max_coins));
        let (attempts_until, deadline) = (started + budget, started + budget + self.page_attempt);
        let mut failed_attempts = 0;
        // A list still without some bodies, and the peers that failed twice to
        // complete theirs, the latest last.
        let (mut held, mut failed) = (None, Vec::new());
        let (page, endpoint, from_cache) = loop {
            let ask = PageAsk {
                domain,
                snapshot_id,
                after,
                max_coins: entries,
                lists: bodies.lists,
            };
            let refusal = match self
                .coin_page_once(
                    &ask,
                    (held.take(), &mut failed),
                    &mut bodies,
                    &meter,
                    deadline,
                )
                .await
            {
                Ok(page) => break page,
                Err(refusal) => refusal,
            };
            held = refusal.held;
            failed_attempts += 1;
            if refusal.transfer && smaller_page(entries) < entries {
                entries = smaller_page(entries);
                tracing::info!(
                    application = %hex::encode(domain), entries,
                    reason = %bounded_reason(&refusal.reasons),
                    "forwarded coin scan: the page did not get through (cut on the path to the \
                     serving peer, or past what it may take); asking for fewer coins a page for \
                     the rest of this scan"
                );
            }
            if refusal.last || Instant::now() + delay > attempts_until {
                return Err(self.page_given_up(
                    domain,
                    snapshot_id,
                    (failed_attempts, entries, started),
                    refusal.reasons,
                ));
            }
            tokio::time::sleep(delay).await;
        };
        // A final rootless first page needs no pin. Progress pages and all
        // continuations keep the peer snapshot pinned until completion.
        let Some(endpoint) = endpoint else {
            return Ok(page);
        };
        let cost = PageCost {
            started,
            entries: page.coins.len(),
            asked: entries,
            has_more: page.has_more,
            dials: meter.dials.load(Ordering::Relaxed),
            took: started.elapsed(),
            failed_attempts,
            bodies: PageBodies {
                from_cache,
                bytes: meter.bytes.load(Ordering::Relaxed),
                scan: bodies,
            },
        };
        if let Some(stats) = self.remember_scan(
            ScanKind::Coins,
            domain,
            page.snapshot_id,
            endpoint.clone(),
            &cost,
        ) {
            let served_by = if self.covering_endpoints(&domain).contains(&endpoint) {
                "covering"
            } else {
                "archive"
            };
            log_scan_end("coin scan", &domain, &endpoint.addr, served_by, &stats);
            self.finish_bodies(domain, bodies).await;
        }
        Ok(page)
    }

    /// The refusal for a page no attempt delivered, and the line it logs. The
    /// wallet may ask for the page again: the scan and its pin stay as they
    /// were, but for the smaller page size it should start from.
    fn page_given_up(
        &self,
        domain: [u8; 32],
        snapshot_id: Option<[u8; 32]>,
        (attempts, entries, started): (u64, u32, Instant),
        reasons: String,
    ) -> String {
        let elapsed_s = format!("{:.1}", started.elapsed().as_secs_f64());
        let pin = snapshot_id.and_then(|id| {
            self.served_by
                .lock()
                .get_mut(&(ScanKind::Coins, domain, id))
                .map(|pin| {
                    pin.stats.asked = entries;
                    (pin.endpoint.clone(), pin.stats)
                })
        });
        let application = hex::encode(domain);
        let reason = bounded_reason(&reasons);
        match pin {
            Some((endpoint, stats)) => {
                tracing::warn!(
                    %application, %endpoint, attempts, entries, %elapsed_s, %reason,
                    pages_done = stats.pages, coins_done = stats.entries,
                    scope = "peer or path",
                    "forwarded coin scan: no attempt delivered this page; its snapshot is on this peer alone, so no other is asked. The wallet may ask again: check this node's link to the peer if it recurs"
                );
                format!(
                    "{reasons} (the scan is pinned to the one peer holding its snapshot, {attempts} attempts in {elapsed_s} s, the last for {entries} coins)"
                )
            }
            None => {
                tracing::warn!(
                    %application, attempts, entries, %elapsed_s, %reason, scope = "peer or path",
                    "forwarded coin scan: no peer delivered its first page. The wallet may ask again: check this node's link to the peers if it recurs"
                );
                reasons
            }
        }
    }

    /// A page, the endpoint that served it (`None` for a final rootless
    /// first page that needs no continuation) and how many of its bodies were
    /// kept ones. A page `held` from an earlier attempt is completed first. If
    /// that fails on a scan's first page, the page is dropped for the other
    /// endpoints', and its peer, added to `failed`, is asked after them.
    async fn coin_page_once(
        &self,
        ask: &PageAsk,
        (held, failed): (Option<HeldPage>, &mut Vec<ReadEndpoint>),
        bodies: &mut BodyScan,
        meter: &PageMeter,
        deadline: Instant,
    ) -> Result<(CoinPageData, Option<ReadEndpoint>, u64), PageRefusal> {
        let PageAsk {
            domain,
            snapshot_id,
            ..
        } = *ask;
        let mut declines = Declines::default();
        let (mut transfer, mut last) = (false, false);
        if let Some(held) = held {
            let endpoint = held.endpoint.clone();
            let completed = self.whole_page(ask, held, bodies, meter, deadline).await;
            let (reason, refusal) = match completed {
                Ok(page) => return Ok(page),
                Err(refused) => refused,
            };
            // No other peer has a later page's snapshot.
            if snapshot_id.is_some() {
                return Err(refusal);
            }
            declines.push(&reason);
            (transfer, last) = (refusal.transfer, refusal.last);
            failed.retain(|earlier| *earlier != endpoint);
            failed.push(endpoint);
        }
        let mut endpoints = match snapshot_id {
            Some(id) => vec![self
                .pinned_endpoint(ScanKind::Coins, domain, id)
                .ok_or_else(|| PageRefusal {
                    reasons: lost_pin(),
                    transfer: false,
                    last: false,
                    held: None,
                })?],
            None => self.read_endpoints(&domain).await,
        };
        if last {
            // Its bodies were wrong: another list of it would start a scan
            // there for nothing.
            endpoints.retain(|endpoint| failed.last() != Some(endpoint));
        }
        endpoints.sort_by_key(|endpoint| failed.iter().position(|peer| peer == endpoint));
        // A peer's answer that the application has no coin root yet is held
        // back while another peer may still list coins: a lagging or
        // withholding peer must not hide what another can show.
        let mut rootless = None;
        for endpoint in endpoints {
            match self.page_from(&endpoint, ask, meter, deadline).await {
                Ok((page, _)) if page.root_record.is_empty() => {
                    if rootless.is_none() {
                        let pin =
                            (page.has_more || snapshot_id.is_some()).then(|| endpoint.clone());
                        rootless = Some((page, pin, 0));
                    }
                }
                Ok((page, listed)) => {
                    let held = HeldPage::new(page, endpoint, listed, ask.max_coins);
                    match self.whole_page(ask, held, bodies, meter, deadline).await {
                        Ok(page) => return Ok(page),
                        // Another peer can still have the coins.
                        Err((reason, refusal)) if refusal.last => {
                            declines.push(&reason);
                            last = true;
                        }
                        Err((_, refusal)) => return Err(refusal),
                    }
                }
                Err(decline) => {
                    self.log_decline(&endpoint.addr, &domain, &decline.reason);
                    declines.push(&decline.reason);
                    transfer |= decline.transfer;
                    last |= decline.last;
                }
            }
        }
        rootless.ok_or_else(|| PageRefusal {
            reasons: declines.summary(),
            transfer,
            last,
            held: None,
        })
    }

    /// `held` with all its bodies, or why not and the refusal that says so.
    async fn whole_page(
        &self,
        ask: &PageAsk,
        mut held: HeldPage,
        bodies: &mut BodyScan,
        meter: &PageMeter,
        deadline: Instant,
    ) -> Result<(CoinPageData, Option<ReadEndpoint>, u64), (String, PageRefusal)> {
        let completed = self.complete(ask, &mut held, bodies, meter, deadline).await;
        if let Err(decline) = completed {
            self.log_decline(&held.endpoint.addr, &ask.domain, &decline.reason);
            if ask.snapshot_id.is_none() {
                self.keep_fetched(ask, &held, bodies).await;
            }
            let mut declines = Declines::default();
            declines.push(&decline.reason);
            let refusal = PageRefusal {
                reasons: declines.summary(),
                transfer: decline.transfer,
                last: decline.last,
                held: (!decline.last).then_some(held),
            };
            return Err((decline.reason, refusal));
        }
        tracing::debug!(
            endpoint = %held.endpoint, application = %hex::encode(ask.domain),
            "served a coin page from a covering node or archive"
        );
        Ok((held.page, Some(held.endpoint), held.from_cache))
    }

    /// One page of `owner`'s legacy coins from an archive: only an archive
    /// keeps the owner index. The legacy set never changes, so a cursor means
    /// the same on every archive and no endpoint is pinned.
    pub async fn legacy_coins(
        &self,
        domain: [u8; 32],
        owner: [u8; 32],
        after: Option<[u8; 32]>,
    ) -> Option<quil_types::store::LegacyCoinPageData> {
        let started = Instant::now();
        let dials = AtomicU64::new(0);
        let (budget, delay) = self.read_retry;
        let (page, endpoint) = retry_within(budget, delay, || {
            self.legacy_coins_once(domain, owner, after, &dials)
        })
        .await?;
        let cost = PageCost {
            started,
            entries: page.coins.len(),
            asked: quil_types::store::MAX_LEGACY_COINS_PER_PAGE as u32,
            has_more: page.has_more,
            dials: dials.load(Ordering::Relaxed),
            took: started.elapsed(),
            failed_attempts: 0,
            bodies: PageBodies::default(),
        };
        if let Some(stats) = self.listing_page(domain, owner, after.is_none(), &cost) {
            log_scan_end("legacy listing", &domain, &endpoint, "archive", &stats);
        }
        Some(page)
    }

    /// A page and the archive that served it.
    async fn legacy_coins_once(
        &self,
        domain: [u8; 32],
        owner: [u8; 32],
        after: Option<[u8; 32]>,
        dials: &AtomicU64,
    ) -> Option<(quil_types::store::LegacyCoinPageData, String)> {
        for endpoint in self
            .archive_pool
            .archives()
            .await
            .into_iter()
            .take(MAX_ATTEMPTS)
            .map(ReadEndpoint::archive)
        {
            let page = match self
                .connections
                .call(&endpoint, dials, |mut client| {
                    let after = after.map(|a| a.to_vec()).unwrap_or_default();
                    async move {
                        client
                            .list_shard_legacy_coins(domain.to_vec(), owner.to_vec(), after)
                            .await
                    }
                })
                .await
            {
                Ok(page) => page,
                Err(CallError::Dial(_)) => continue,
                Err(CallError::Call(error)) => {
                    tracing::debug!(%endpoint, %error, "remote legacy coins: archive declined");
                    continue;
                }
            };
            let decoded = (|| {
                Some(quil_types::store::LegacyCoinPageData {
                    coins: page
                        .coins
                        .into_iter()
                        .map(|coin| {
                            Some(quil_types::store::LegacyCoinData {
                                address: coin.address.try_into().ok()?,
                                amount: u128::from_le_bytes(coin.amount.try_into().ok()?),
                                origin: coin.origin.try_into().ok()?,
                                shielded: coin.shielded,
                            })
                        })
                        .collect::<Option<Vec<_>>>()?,
                    cursor: if page.cursor.is_empty() {
                        None
                    } else {
                        Some(page.cursor.try_into().ok()?)
                    },
                    has_more: page.has_more,
                })
            })();
            if let Some(page) = decoded {
                return Some((page, endpoint.addr));
            }
        }
        None
    }

    pub async fn escrow_page(
        &self,
        domain: [u8; 32],
        snapshot_id: Option<[u8; 32]>,
        after: Option<[u8; 32]>,
        max_escrows: u32,
    ) -> Option<EscrowPageData> {
        if let Some(id) = snapshot_id {
            self.pinned_endpoint(ScanKind::Escrows, domain, id)?;
        }
        let (budget, delay) = self.read_retry;
        retry_within(budget, delay, || {
            self.escrow_page_once(domain, snapshot_id, after, max_escrows)
        })
        .await
    }

    async fn escrow_page_once(
        &self,
        domain: [u8; 32],
        snapshot_id: Option<[u8; 32]>,
        after: Option<[u8; 32]>,
        max_escrows: u32,
    ) -> Option<EscrowPageData> {
        let endpoints = match snapshot_id {
            Some(id) => vec![self.pinned_endpoint(ScanKind::Escrows, domain, id)?],
            None => self.read_endpoints(&domain).await,
        };
        let started = Instant::now();
        let dials = AtomicU64::new(0);
        for endpoint in endpoints {
            let page = match self
                .connections
                .call(&endpoint, &dials, |mut client| {
                    let request = (
                        snapshot_id.map(|id| id.to_vec()).unwrap_or_default(),
                        after.map(|id| id.to_vec()).unwrap_or_default(),
                    );
                    async move {
                        client
                            .list_shard_escrows(domain.to_vec(), request.0, request.1, max_escrows)
                            .await
                    }
                })
                .await
            {
                Ok(page) => page,
                Err(CallError::Dial(_)) => continue,
                Err(CallError::Call(error)) => {
                    tracing::debug!(%endpoint, %error, "remote escrow scan: peer declined");
                    continue;
                }
            };
            let decoded = (|| {
                Some(EscrowPageData {
                    network: page.network.try_into().ok()?,
                    snapshot_id: page.snapshot_id.try_into().ok()?,
                    escrows: page
                        .escrows
                        .into_iter()
                        .map(|e| Some((e.address.try_into().ok()?, e.raw_data)))
                        .collect::<Option<Vec<_>>>()?,
                    cursor: if page.cursor.is_empty() {
                        None
                    } else {
                        Some(page.cursor.try_into().ok()?)
                    },
                    has_more: page.has_more,
                })
            })();
            if let Some(page) = decoded {
                // Escrow scans keep their pin; their cost is not logged.
                let cost = PageCost {
                    started,
                    entries: page.escrows.len(),
                    asked: max_escrows,
                    has_more: page.has_more,
                    dials: dials.load(Ordering::Relaxed),
                    took: started.elapsed(),
                    failed_attempts: 0,
                    bodies: PageBodies::default(),
                };
                self.remember_scan(ScanKind::Escrows, domain, page.snapshot_id, endpoint, &cost);
                return Some(page);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::log_capture::Capture;
    use quil_types::proto::global::app_shard_service_server::{
        AppShardService, AppShardServiceServer,
    };
    use quil_types::proto::global::{
        AppShardFrameResponse, AppShardProposalResponse, GetAppShardFrameRequest,
        GetAppShardProposalRequest, GetShardCoinWitnessesRequest, GetShardCoinWitnessesResponse,
        GetShardOutgoingHistoryRequest, GetShardOutgoingHistoryResponse, GetShardVertexRequest,
        GetShardVertexResponse, ListLegacyCoinsRequest, ListLegacyCoinsResponse,
        ListShardCoinsRequest, ListShardCoinsResponse, ListShardEscrowsResponse, ShardCoin,
    };
    use std::slice::from_ref;
    use tonic::{Request, Response, Status};

    mod bodies;

    fn plaintext_dial() -> Dial<quil_rpc::ArchiveClient> {
        Arc::new(|endpoint: ReadEndpoint| {
            Box::pin(
                async move { quil_rpc::ArchiveClient::connect_plaintext(&endpoint.addr).await },
            )
        })
    }

    #[tokio::test]
    async fn a_route_write_failure_preserves_the_forwarded_coin_snapshot() {
        let (endpoint, _) = serve_peer(1).await;
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(endpoint).await;
        let directory = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(directory.path()).unwrap();
        let reader = PeerCoinReader::new(Arc::default(), pool, vec![0; 32], 1)
            .with_coin_feed_routes(db.inner(), vec![7; 32])
            .unwrap()
            .with_dial(plaintext_dial())
            .with_read_retry(Duration::ZERO, Duration::from_millis(1));
        db.inner()
            .refuse_writes("injected route persistence failure");

        let page = reader.coin_page([3; 32], None, None, 8).await.unwrap();

        assert_eq!(page.snapshot_id, [7; 32]);
        assert_eq!(page.coins.len(), 2);
        assert_eq!(page.coins[0].address, [0; 32]);
        assert_eq!(page.coins[1].address, [1; 32]);
        assert!(page.change_cursor.is_empty());
        assert!(reader
            .coin_feed_routes
            .unwrap()
            .table
            .lock()
            .routes
            .is_empty());
    }

    #[tokio::test]
    async fn forwarded_feed_survives_reader_restart_after_snapshot_finished() {
        for pages in [0, 1] {
            let (endpoint, _) = serve_peer(pages).await;
            let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
            pool.add(endpoint).await;
            let dir = tempfile::tempdir().unwrap();
            let db = quil_store::RocksDb::open(dir.path()).unwrap();
            let reader = |pool| {
                PeerCoinReader::new(Arc::default(), pool, vec![0; 32], 1)
                    .with_coin_feed_routes(db.inner(), vec![7; 32])
                    .unwrap()
                    .with_dial(plaintext_dial())
            };
            let first = reader(pool.clone());
            let page = first.coin_page([3; 32], None, None, 8).await.unwrap();
            assert!(!page.has_more);
            assert!(first.served_by.lock().is_empty());
            assert_eq!(page.change_cursor.first(), Some(&2));
            drop(first);
            let restarted = reader(pool);
            let changes = restarted
                .coin_changes([3; 32], page.change_cursor, 8)
                .await
                .unwrap();
            assert!(!changes.reset);
            assert_eq!(changes.coins.len(), 1);
            assert_eq!(changes.coins[0].frame_number, 5);
            assert_eq!(changes.cursor.first(), Some(&2));
        }
    }

    #[tokio::test]
    async fn covering_feed_resume_waits_for_registry_warmup_without_resetting_cursor() {
        let domain = [3; 32];
        let root = domain.to_vec();
        let record = registered(238, from_ref(&root), from_ref(&root), "10.0.0.238");
        let (endpoint, _) = serve_peer(0).await;
        let dials = Arc::new(AtomicU64::new(0));
        let dial: Dial<quil_rpc::ArchiveClient> = {
            let dials = dials.clone();
            Arc::new(move |held: ReadEndpoint| {
                assert_eq!(held.addr, "10.0.0.238:8340");
                assert!(held.peer.is_some());
                dials.fetch_add(1, Ordering::SeqCst);
                let endpoint = endpoint.clone();
                Box::pin(async move { quil_rpc::ArchiveClient::connect_plaintext(&endpoint).await })
            })
        };
        let dir = tempfile::tempdir().unwrap();
        let cursor = {
            let db = quil_store::RocksDb::open(dir.path()).unwrap();
            let first = reader_of(vec![record.clone()], no_archives())
                .with_coin_feed_routes(db.inner(), vec![7; 32])
                .unwrap()
                .with_dial(dial.clone());
            let page = first.coin_page(domain, None, None, 8).await.unwrap();
            assert!(!page.has_more);
            assert_eq!(page.change_cursor.first(), Some(&2));
            page.change_cursor
        };
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let warming = Arc::new(quil_execution::prover_registry::SharedProverRegistry::new());
        assert!(!warming.initial_load_complete());
        let restarted = reader_of(vec![record.clone()], no_archives())
            .with_prover_registry(warming.clone())
            .with_coin_feed_routes(db.inner(), vec![7; 32])
            .unwrap()
            .with_dial(dial);
        let before = dials.load(Ordering::SeqCst);
        let status = restarted
            .coin_changes(domain, cursor.clone(), 8)
            .await
            .err()
            .expect("registry warmup must keep the persisted feed cursor retryable");
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert_eq!(
            dials.load(Ordering::SeqCst),
            before,
            "unknown trust must not dial"
        );

        let store = quil_store::RocksHypergraphStore::new(db.inner());
        warming.refresh_from_store(&store).unwrap();
        warming.write_for_tests(|registry| registry.insert_prover_for_tests(record.1));
        assert!(warming.initial_load_complete());
        let changes = restarted
            .coin_changes(domain, cursor.clone(), 8)
            .await
            .unwrap();
        assert!(!changes.reset);
        assert_eq!(changes.coins.len(), 1);
        assert_eq!(changes.coins[0].address, [1; 32]);

        warming.refresh_from_store(&store).unwrap();
        let before = dials.load(Ordering::SeqCst);
        let removed = restarted.coin_changes(domain, cursor, 8).await.unwrap();
        assert!(removed.reset, "a loaded registry confirms route revocation");
        assert_eq!(dials.load(Ordering::SeqCst), before);
    }

    #[tokio::test]
    async fn known_archive_feed_resumes_during_registry_warmup() {
        let (endpoint, _) = serve_peer(0).await;
        let pool = no_archives();
        pool.add(endpoint).await;
        let dir = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let reader = PeerCoinReader::new(Arc::default(), pool, vec![0; 32], 1)
            .with_prover_registry(Arc::new(
                quil_execution::prover_registry::SharedProverRegistry::new(),
            ))
            .with_coin_feed_routes(db.inner(), vec![7; 32])
            .unwrap()
            .with_dial(plaintext_dial());
        let page = reader.coin_page([3; 32], None, None, 8).await.unwrap();
        let changes = reader
            .coin_changes([3; 32], page.change_cursor, 8)
            .await
            .unwrap();
        assert!(!changes.reset);
        assert_eq!(changes.coins.len(), 1);
    }

    #[tokio::test]
    async fn forwarded_feed_resets_after_old_peer_unimplemented_and_backend_reset() {
        let (endpoint, _) = serve_peer(1).await;
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(endpoint.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let reader = PeerCoinReader::new(Arc::default(), pool, vec![0; 32], 1)
            .with_coin_feed_routes(db.inner(), vec![7; 32])
            .unwrap()
            .with_dial(plaintext_dial());
        let old = reader
            .wrap_coin_feed_cursor(
                &[3; 32],
                &ReadEndpoint::archive(endpoint.clone()),
                &[1, 255],
            )
            .await
            .unwrap();
        let old_page = reader.coin_changes([3; 32], old, 8).await.unwrap();
        assert!(old_page.reset, "old peer requires a new snapshot");
        assert!(old_page.cursor.is_empty());
        assert!(old_page.coins.is_empty());
        let obsolete = reader
            .wrap_coin_feed_cursor(&[3; 32], &ReadEndpoint::archive(endpoint), &[1, 254])
            .await
            .unwrap();
        let page = reader.coin_changes([3; 32], obsolete, 8).await.unwrap();
        assert!(page.reset);
        assert!(page.cursor.is_empty());
        assert!(page.coins.is_empty());
    }

    #[tokio::test]
    async fn unknown_feed_route_resets_without_dialing_any_address() {
        let dir = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        let reader = PeerCoinReader::new(Arc::default(), pool, vec![0; 32], 1)
            .with_coin_feed_routes(db.inner(), vec![7; 32])
            .unwrap()
            .with_dial(Arc::new(|_| panic!("unknown cursor must never dial")));
        let page = reader.coin_changes([3; 32], vec![2; 64], 8).await.unwrap();
        assert!(page.reset);
    }

    #[tokio::test]
    async fn known_feed_archive_address_stays_retryable_when_another_address_is_preferred() {
        let preferred = "coin-feed-preferred.invalid:8340";
        let alternate = "coin-feed-alternate.invalid:8340";
        let peer = quil_p2p::PeerId::from_bytes(&quil_p2p::peer_id_from_falcon_pubkey(&[237; 897]))
            .unwrap();
        quil_rpc::archive_client::pin_archive_peer(preferred, peer).unwrap();
        quil_rpc::archive_client::pin_archive_peer(alternate, peer).unwrap();
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(preferred.to_string()).await;
        pool.add(alternate.to_string()).await;
        assert_eq!(pool.archives().await, vec![preferred.to_string()]);
        assert!(pool.get_all().await.contains(&alternate.to_string()));
        let dir = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let reader = PeerCoinReader::new(Arc::default(), pool, vec![0; 32], 1)
            .with_coin_feed_routes(db.inner(), vec![7; 32])
            .unwrap()
            .with_dial(Arc::new(move |endpoint| {
                assert_eq!(endpoint.addr, alternate);
                assert_eq!(endpoint.peer, Some(peer));
                Box::pin(async {
                    Err(ArchiveClientError::Rpc(Status::unavailable(
                        "temporarily offline",
                    )))
                })
            }));
        let cursor = reader
            .wrap_coin_feed_cursor(
                &[3; 32],
                &ReadEndpoint::archive(alternate.to_string()),
                &[1, 7],
            )
            .await
            .unwrap();
        let status =
            reader.coin_changes([3; 32], cursor, 8).await.err().expect(
                "a known backend outage must remain retryable, without resetting its cursor",
            );
        assert_eq!(status.code(), tonic::Code::Unavailable);
    }

    #[tokio::test]
    async fn untrusted_feed_route_resets_without_dialing_its_stored_address() {
        let dir = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        let reader = PeerCoinReader::new(Arc::default(), pool, vec![0; 32], 1)
            .with_coin_feed_routes(db.inner(), vec![7; 32])
            .unwrap()
            .with_dial(Arc::new(|_| panic!("removed route must never dial")));
        let cursor = reader
            .wrap_coin_feed_cursor(
                &[3; 32],
                &ReadEndpoint::archive("127.0.0.1:1".into()),
                &[1, 7],
            )
            .await
            .unwrap();
        let page = reader.coin_changes([3; 32], cursor, 8).await.unwrap();
        assert!(page.reset);
    }

    fn page(has_more: bool) -> PageCost {
        PageCost {
            started: Instant::now(),
            entries: 1,
            asked: 1,
            has_more,
            dials: 0,
            took: Duration::ZERO,
            failed_attempts: 0,
            bodies: PageBodies::default(),
        }
    }

    /// A peer serving one application: `pages` coin pages of two coins, a
    /// vertex and an empty legacy listing.
    struct Peer {
        pages: u8,
        rootless_pages: bool,
        /// Sizes a page by the request, with coins of this many memo bytes;
        /// zero serves pages of two empty coins as a peer without the field.
        memo_bytes: usize,
        /// The sizes asked for.
        asked: Arc<parking_lot::Mutex<Vec<u32>>>,
        /// A request for more coins than this is never answered.
        stall_above: u32,
    }

    impl Peer {
        fn of_pages(pages: u8) -> Self {
            Self {
                pages,
                rootless_pages: false,
                memo_bytes: 0,
                asked: Arc::default(),
                stall_above: u32::MAX,
            }
        }
    }

    #[tonic::async_trait]
    impl AppShardService for Peer {
        async fn get_app_shard_frame(
            &self,
            _: Request<GetAppShardFrameRequest>,
        ) -> Result<Response<AppShardFrameResponse>, Status> {
            Err(Status::unimplemented("not served"))
        }

        async fn get_app_shard_proposal(
            &self,
            _: Request<GetAppShardProposalRequest>,
        ) -> Result<Response<AppShardProposalResponse>, Status> {
            Err(Status::unimplemented("not served"))
        }

        async fn list_shard_coins(
            &self,
            request: Request<ListShardCoinsRequest>,
        ) -> Result<Response<ListShardCoinsResponse>, Status> {
            let request = request.into_inner();
            let after = request.after;
            self.asked.lock().push(request.max_coins);
            if request.max_coins > self.stall_above {
                std::future::pending::<()>().await;
            }
            if self.pages == 0 {
                return Ok(Response::new(ListShardCoinsResponse {
                    network: vec![0; 32],
                    snapshot_id: vec![7; 32],
                    change_cursor: vec![1, 0],
                    ..Default::default()
                }));
            }
            if self.rootless_pages {
                let next = after.first().map_or(0, |last| last.saturating_add(1));
                return Ok(Response::new(ListShardCoinsResponse {
                    network: vec![0; 32],
                    snapshot_id: vec![7; 32],
                    cursor: vec![next; 32],
                    has_more: next.saturating_add(1) < self.pages,
                    ..Default::default()
                }));
            }
            let start = after.first().map_or(0, |last| last + 1);
            let step = if self.memo_bytes == 0 {
                2
            } else {
                request.max_coins as u8
            };
            let end = start.saturating_add(step).min(2 * self.pages);
            Ok(Response::new(ListShardCoinsResponse {
                change_cursor: vec![1, 0],
                network: vec![0; 32],
                snapshot_id: vec![7; 32],
                root_record: vec![1],
                coins: (start..end)
                    .map(|i| ShardCoin {
                        address: vec![i; 32],
                        memo: vec![i; self.memo_bytes],
                        ..Default::default()
                    })
                    .collect(),
                cursor: vec![end - 1; 32],
                has_more: end < 2 * self.pages,
                ..Default::default()
            }))
        }

        async fn list_shard_coin_changes(
            &self,
            request: Request<quil_types::proto::global::ListShardCoinChangesRequest>,
        ) -> Result<Response<quil_types::proto::global::ListShardCoinChangesResponse>, Status>
        {
            let req = request.into_inner();
            if req.cursor == [1, 255] {
                return Err(Status::unimplemented("old peer"));
            }
            if req.cursor == [1, 254] {
                return Ok(Response::new(
                    quil_types::proto::global::ListShardCoinChangesResponse {
                        network: quil_execution::token_intrinsic::state::network_identifier(1)
                            .to_vec(),
                        reset: true,
                        ..Default::default()
                    },
                ));
            }
            let step = req.cursor.last().copied().unwrap_or(0).saturating_add(1);
            Ok(Response::new(
                quil_types::proto::global::ListShardCoinChangesResponse {
                    network: quil_execution::token_intrinsic::state::network_identifier(1).to_vec(),
                    coins: vec![ShardCoin {
                        address: vec![step; 32],
                        frame_number: 5,
                        position: 7,
                        owner: vec![0; 3648],
                        commitment: vec![0; 10368],
                        memo: vec![0; 1115],
                    }],
                    next_cursor: vec![1, step],
                    has_more: false,
                    reset: false,
                },
            ))
        }

        async fn list_shard_legacy_coins(
            &self,
            _: Request<ListLegacyCoinsRequest>,
        ) -> Result<Response<ListLegacyCoinsResponse>, Status> {
            Ok(Response::new(ListLegacyCoinsResponse::default()))
        }

        async fn get_shard_coin_witnesses(
            &self,
            _: Request<GetShardCoinWitnessesRequest>,
        ) -> Result<Response<GetShardCoinWitnessesResponse>, Status> {
            Err(Status::unimplemented("not served"))
        }

        async fn list_shard_escrows(
            &self,
            _: Request<ListShardCoinsRequest>,
        ) -> Result<Response<ListShardEscrowsResponse>, Status> {
            Err(Status::unimplemented("not served"))
        }

        async fn get_shard_vertex(
            &self,
            _: Request<GetShardVertexRequest>,
        ) -> Result<Response<GetShardVertexResponse>, Status> {
            Ok(Response::new(GetShardVertexResponse {
                found: true,
                blob: vec![1],
            }))
        }

        async fn get_shard_outgoing_history(
            &self,
            _: Request<GetShardOutgoingHistoryRequest>,
        ) -> Result<Response<GetShardOutgoingHistoryResponse>, Status> {
            Err(Status::unimplemented("not served"))
        }
    }

    /// Serve [`Peer`] over plaintext on a local port; returns its endpoint
    /// and the count of connections it accepted.
    async fn serve_peer(pages: u8) -> (String, Arc<AtomicU64>) {
        serve(Peer::of_pages(pages)).await
    }

    #[tokio::test]
    async fn forwarded_rootless_progress_keeps_its_peer_snapshot_pinned() {
        let (endpoint, _) = serve(Peer {
            rootless_pages: true,
            ..Peer::of_pages(2)
        })
        .await;
        let pool = no_archives();
        pool.add(endpoint).await;
        let reader =
            PeerCoinReader::new(Arc::default(), pool, vec![0; 32], 1).with_dial(plaintext_dial());
        let first = reader.coin_page([3; 32], None, None, 8).await.unwrap();
        assert!(first.has_more);
        assert_eq!(first.cursor, Some([0; 32]));
        let last = reader
            .coin_page([3; 32], Some(first.snapshot_id), first.cursor, 8)
            .await
            .unwrap();
        assert!(!last.has_more);
        assert_eq!(last.cursor, Some([1; 32]));
    }

    async fn serve(peer: impl AppShardService) -> (String, Arc<AtomicU64>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        let accepted = Arc::new(AtomicU64::new(0));
        let incoming = futures::stream::unfold(
            (listener, accepted.clone()),
            |(listener, accepted)| async move {
                let stream = listener.accept().await.map(|(stream, _)| {
                    accepted.fetch_add(1, Ordering::SeqCst);
                    stream
                });
                Some((stream, (listener, accepted)))
            },
        );
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(AppShardServiceServer::new(peer))
                .serve_with_incoming(Box::pin(incoming)),
        );
        (endpoint, accepted)
    }

    /// A wallet's balance on a node without coverage: every page of a coin
    /// scan, then a spent-marker vertex and a legacy listing, all forwarded
    /// to one peer. Each forwarded call dialed afresh, a PQNoise handshake
    /// per page; one connection now serves them all.
    #[tokio::test]
    async fn forwarded_reads_share_one_connection_per_endpoint() {
        let (endpoint, accepted) = serve_peer(5).await;
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(endpoint).await;
        let dials = Arc::new(AtomicU64::new(0));
        let dial: Dial<quil_rpc::ArchiveClient> = {
            let dials = dials.clone();
            Arc::new(move |endpoint: ReadEndpoint| {
                dials.fetch_add(1, Ordering::SeqCst);
                Box::pin(
                    async move { quil_rpc::ArchiveClient::connect_plaintext(&endpoint.addr).await },
                )
            })
        };
        let reader = PeerCoinReader::new(
            Arc::new(parking_lot::RwLock::new(HashMap::new())),
            pool,
            vec![0; 32],
            1,
        )
        .with_read_retry(Duration::ZERO, Duration::from_millis(1))
        .with_dial(dial);
        let domain = [3; 32];
        let (mut snapshot, mut after, mut pages, mut coins) = (None, None, 0, 0);
        loop {
            let page = reader
                .coin_page(domain, snapshot, after, 2)
                .await
                .expect("the peer serves every page");
            pages += 1;
            coins += page.coins.len();
            if !page.has_more {
                break;
            }
            snapshot = Some(page.snapshot_id);
            after = page.cursor;
        }
        assert_eq!((pages, coins), (5, 10));
        assert_eq!(
            reader.vertex(domain, vec![4; 32]).await,
            Some((true, vec![1]))
        );
        assert!(reader.legacy_coins(domain, [5; 32], None).await.is_some());
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "one dial for 7 forwarded reads"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "one connection");
        // The finished scan left no pin behind.
        assert!(reader.served_by.lock().is_empty());
    }

    fn closed() -> ArchiveClientError {
        ArchiveClientError::Rpc(Status::from_error(Box::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "connection closed",
        ))))
    }

    /// Connections numbered by dial, for the pool alone.
    fn numbered_connections(idle: Duration, capacity: usize) -> ReadConnections<Arc<u64>> {
        let dialed = AtomicU64::new(0);
        let dial: Dial<Arc<u64>> = Arc::new(move |_: ReadEndpoint| {
            let n = dialed.fetch_add(1, Ordering::SeqCst) + 1;
            Box::pin(async move { Ok(Arc::new(n)) })
        });
        ReadConnections::new(dial, idle, capacity)
    }

    #[tokio::test]
    async fn a_closed_connection_is_redialed_and_an_idle_one_dropped() {
        let idle = Duration::from_millis(300);
        let connections = numbered_connections(idle, 2);
        let dials = AtomicU64::new(0);
        let number = |client: Arc<u64>| async move { Ok::<_, ArchiveClientError>(*client) };
        assert_eq!(
            connections.call(&"a".into(), &dials, number).await.ok(),
            Some(1)
        );
        assert_eq!(
            connections.call(&"a".into(), &dials, number).await.ok(),
            Some(1)
        );
        // The peer closed connection 1 while it was kept: the call goes
        // again at once on a new one.
        let served = connections
            .call(&"a".into(), &dials, |client: Arc<u64>| async move {
                match *client {
                    1 => Err(closed()),
                    n => Ok(n),
                }
            })
            .await;
        assert_eq!(served.ok(), Some(2));
        // A refusal is the peer's answer, not a broken connection.
        let refused = connections
            .call(&"a".into(), &dials, |_| async {
                Err::<u64, _>(ArchiveClientError::Rpc(Status::not_found("no such coin")))
            })
            .await;
        assert!(matches!(refused, Err(CallError::Call(_))));
        assert_eq!(
            connections.call(&"a".into(), &dials, number).await.ok(),
            Some(2)
        );
        assert_eq!(dials.load(Ordering::SeqCst), 2);
        // Unused past the idle bound, the connection is released without
        // another call...
        let kept =
            Arc::downgrade(&connections.open.lock().by_endpoint[&ReadEndpoint::from("a")].client);
        tokio::time::sleep(idle * 3).await;
        assert!(connections.open.lock().by_endpoint.is_empty());
        assert!(kept.upgrade().is_none(), "the connection was dropped");
        // ...and the next call dials.
        assert_eq!(
            connections.call(&"a".into(), &dials, number).await.ok(),
            Some(3)
        );
        // At most `capacity` endpoints, least recently used dropped first.
        assert_eq!(
            connections.call(&"b".into(), &dials, number).await.ok(),
            Some(4)
        );
        assert_eq!(
            connections.call(&"a".into(), &dials, number).await.ok(),
            Some(3)
        );
        assert_eq!(
            connections.call(&"c".into(), &dials, number).await.ok(),
            Some(5)
        );
        let mut endpoints: Vec<_> = connections
            .open
            .lock()
            .by_endpoint
            .keys()
            .map(|endpoint| endpoint.addr.clone())
            .collect();
        endpoints.sort();
        assert_eq!(endpoints, vec!["a", "c"]);
        assert_eq!(dials.load(Ordering::SeqCst), 5);
    }

    /// The stats of a scan whose full pages took these times.
    fn stats_of_pages(pages: &[Duration]) -> ScanStats {
        let reader = PeerCoinReader::new(
            Arc::new(parking_lot::RwLock::new(HashMap::new())),
            Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO)),
            vec![],
            1,
        );
        let mut end = None;
        for (index, took) in pages.iter().enumerate() {
            end = reader.remember_scan(
                ScanKind::Coins,
                [1; 32],
                [2; 32],
                "peer".into(),
                &PageCost {
                    started: Instant::now(),
                    entries: 64,
                    asked: 64,
                    has_more: index + 1 < pages.len(),
                    dials: 0,
                    took: *took,
                    failed_attempts: 0,
                    bodies: PageBodies::default(),
                },
            );
        }
        end.expect("the last page ends the scan")
    }

    #[test]
    fn a_long_scan_of_quick_pages_ends_without_a_warning() {
        // A wallet of thousands of coins: minutes in total, under 3 s a page.
        let stats = stats_of_pages(&[Duration::from_millis(2_700); 51]);
        assert_eq!(stats.page_time, Duration::from_millis(137_700));
        assert_eq!(stats.anomaly(), None);
    }

    #[test]
    fn one_slow_page_warns_however_short_the_scan() {
        let quick = Duration::from_millis(100);
        assert_eq!(stats_of_pages(&[quick, SLOW_PAGE, quick]).anomaly(), None);
        let stats = stats_of_pages(&[quick, SLOW_PAGE + Duration::from_secs(1), quick]);
        assert_eq!(stats.slowest_page, Duration::from_secs(11));
        assert_eq!(stats.anomaly(), Some(ScanAnomaly::Slow));
    }

    #[test]
    fn a_scan_end_reports_its_cost_and_short_pages() {
        let reader = PeerCoinReader::new(
            Arc::new(parking_lot::RwLock::new(HashMap::new())),
            Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO)),
            vec![],
            1,
        );
        let cost = |entries, has_more, dials| PageCost {
            started: Instant::now(),
            entries,
            asked: 64,
            has_more,
            dials,
            took: Duration::from_millis(10),
            failed_attempts: 1,
            bodies: PageBodies::default(),
        };
        let (domain, id) = ([1; 32], [2; 32]);
        assert!(reader
            .remember_scan(
                ScanKind::Coins,
                domain,
                id,
                "peer".into(),
                &cost(8, true, 1)
            )
            .is_none());
        let stats = reader
            .remember_scan(
                ScanKind::Coins,
                domain,
                id,
                "peer".into(),
                &cost(3, false, 0),
            )
            .expect("the last page ends the scan");
        assert_eq!(
            (stats.pages, stats.entries, stats.short_pages, stats.dials),
            (2, 11, 1, 1)
        );
        assert_eq!(stats.page_time, Duration::from_millis(20));
        assert_eq!(stats.failed_attempts, 2);
        assert_eq!(stats.anomaly(), Some(ScanAnomaly::ShortPages));
        let id = [3; 32];
        reader.remember_scan(
            ScanKind::Coins,
            domain,
            id,
            "peer".into(),
            &cost(64, true, 1),
        );
        let stats = reader
            .remember_scan(
                ScanKind::Coins,
                domain,
                id,
                "peer".into(),
                &cost(5, false, 0),
            )
            .unwrap();
        assert_eq!(stats.anomaly(), None);
        // A legacy listing counts from its first page; a continuation whose
        // start this node did not see is not counted.
        let owner = [4; 32];
        assert!(reader
            .listing_page(domain, owner, false, &cost(64, false, 0))
            .is_none());
        assert!(reader
            .listing_page(domain, owner, true, &cost(64, true, 1))
            .is_none());
        let stats = reader
            .listing_page(domain, owner, false, &cost(9, false, 0))
            .unwrap();
        assert_eq!((stats.pages, stats.entries), (2, 73));
        assert!(reader.listings.lock().is_empty());
    }

    fn peer(filter: Vec<u8>, addrs: Vec<String>) -> quil_p2p::CanonicalPeerInfo {
        quil_p2p::CanonicalPeerInfo {
            reachability: vec![quil_p2p::CanonicalReachability {
                filter,
                pubsub_multiaddrs: Vec::new(),
                stream_multiaddrs: addrs,
            }],
            ..Default::default()
        }
    }

    /// A registered prover's record naming `host` for each `claimed` shard,
    /// and its registry entry, serving the `served` shards.
    fn registered(
        seed: u8,
        claimed: &[Vec<u8>],
        served: &[Vec<u8>],
        host: &str,
    ) -> (
        quil_p2p::CanonicalPeerInfo,
        quil_types::consensus::ProverInfo,
    ) {
        use crate::master_node::peer_info_file::test_prover;
        use quil_types::consensus::ProverStatus;
        let public_key = vec![seed; 897];
        let info = quil_p2p::CanonicalPeerInfo {
            peer_id: quil_p2p::peer_id_from_falcon_pubkey(&public_key),
            public_key: public_key.clone(),
            reachability: claimed
                .iter()
                .map(|filter| quil_p2p::CanonicalReachability {
                    filter: filter.clone(),
                    pubsub_multiaddrs: Vec::new(),
                    stream_multiaddrs: vec![format!("/ip4/{host}/tcp/8340")],
                })
                .collect(),
            ..Default::default()
        };
        let mut prover = test_prover(&public_key, &[], ProverStatus::Active);
        prover.allocations = served
            .iter()
            .flat_map(|filter| test_prover(&public_key, filter, ProverStatus::Active).allocations)
            .collect();
        (info, prover)
    }

    /// A devnet reader over `records`, whose provers the registry holds.
    fn reader_of(
        records: Vec<(
            quil_p2p::CanonicalPeerInfo,
            quil_types::consensus::ProverInfo,
        )>,
        pool: Arc<quil_rpc::ArchiveEndpointPool>,
    ) -> PeerCoinReader {
        reader_on(records, pool, 1)
    }

    /// [`reader_of`] on `network`.
    fn reader_on(
        records: Vec<(
            quil_p2p::CanonicalPeerInfo,
            quil_types::consensus::ProverInfo,
        )>,
        pool: Arc<quil_rpc::ArchiveEndpointPool>,
        network: u8,
    ) -> PeerCoinReader {
        let (cache, provers): (HashMap<_, _>, Vec<_>) = records
            .into_iter()
            .map(|(info, prover)| ((info.peer_id.clone(), info), prover))
            .unzip();
        PeerCoinReader::new(
            Arc::new(parking_lot::RwLock::new(cache)),
            pool,
            vec![0; 32],
            network,
        )
        .with_prover_registry(Arc::new(
            quil_engine::test_support::TestProverRegistry::with_provers(provers),
        ))
    }

    fn no_archives() -> Arc<quil_rpc::ArchiveEndpointPool> {
        Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO))
    }

    fn addrs(endpoints: Vec<ReadEndpoint>) -> Vec<String> {
        endpoints
            .into_iter()
            .map(|endpoint| endpoint.addr)
            .collect()
    }

    /// A partial holder or a peer covering a different application cannot
    /// answer an application-wide wallet read.
    #[test]
    fn covering_peers_are_selected_by_advertised_filter() {
        let domain = [0xAB; 32];
        let root = domain.to_vec();
        let other = [0xCD; 32].to_vec();
        let half = quil_forest::encode_shard_bit_path(&domain, &[false]);
        let reader = reader_of(
            vec![
                registered(1, from_ref(&root), from_ref(&root), "10.0.0.1"),
                registered(2, from_ref(&other), from_ref(&other), "10.0.0.2"),
                registered(3, from_ref(&half), from_ref(&half), "10.0.0.3"),
            ],
            no_archives(),
        );
        let endpoints = reader.covering_endpoints(&domain);
        assert_eq!(endpoints.len(), 1, "{endpoints:?}");
        assert!(endpoints[0].addr.contains("10.0.0.1"), "{endpoints:?}");
        // The dial must reach the prover whose record named the endpoint.
        let (info, _) = registered(1, &[], &[], "");
        assert_eq!(
            endpoints[0].peer,
            Some(quil_p2p::PeerId::from_bytes(&info.peer_id).unwrap())
        );
        // An application nobody advertises has no covering candidate; the
        // caller then falls back to archives, and failing those, refuses.
        assert!(reader.covering_endpoints(&[0xEE; 32]).is_empty());
    }

    /// Only a registered prover serving the shards it claims covers them:
    /// not an unregistered key, nor a prover only joining them or serving
    /// another; and without a registry, no peer covers anything.
    #[test]
    fn covering_peers_must_serve_the_claimed_shards() {
        use crate::master_node::peer_info_file::test_prover;
        use quil_types::consensus::ProverStatus;
        let domain = [0xAB; 32];
        let root = domain.to_vec();
        let (joining, _) = registered(4, from_ref(&root), &[], "10.0.0.4");
        let joining_prover = test_prover(&[4; 897], &root, ProverStatus::Joining);
        let records = vec![
            registered(1, from_ref(&root), from_ref(&root), "10.0.0.1"),
            registered(2, from_ref(&root), &[[0xCD; 32].to_vec()], "10.0.0.2"),
            (joining, joining_prover),
        ];
        let mut cache: HashMap<_, _> = records
            .iter()
            .map(|(info, _)| (info.peer_id.clone(), info.clone()))
            .collect();
        // Unregistered, and sorting first.
        cache.insert(
            vec![9],
            peer(root.clone(), vec!["/ip4/10.0.0.0/tcp/8340".into()]),
        );
        let provers = records.into_iter().map(|(_, prover)| prover).collect();
        let reader = PeerCoinReader::new(
            Arc::new(parking_lot::RwLock::new(cache)),
            no_archives(),
            vec![0; 32],
            1,
        );
        assert!(reader.covering_endpoints(&domain).is_empty());
        let reader = reader.with_prover_registry(Arc::new(
            quil_engine::test_support::TestProverRegistry::with_provers(provers),
        ));
        assert_eq!(
            addrs(reader.covering_endpoints(&domain)),
            vec!["10.0.0.1:8340"]
        );
    }

    #[test]
    fn covering_partition_must_share_an_endpoint_and_peer() {
        let domain = [0xAB; 32];
        let shard = |path: &[bool]| quil_forest::encode_shard_bit_path(&domain, path);
        let complete = [
            shard(&[false, false]),
            shard(&[false, true]),
            shard(&[true]),
        ];
        let halves = [shard(&[false]), shard(&[true])];
        let mut separate_workers = registered(2, &halves, &halves, "10.0.0.2");
        separate_workers.0.reachability[1].stream_multiaddrs =
            vec!["/ip4/10.0.0.3/tcp/8340".into()];
        let long = quil_forest::encode_shard_bit_path(&domain, &vec![false; 65535]);
        let reader = reader_of(
            vec![
                registered(1, &complete, &complete, "10.0.0.1"),
                separate_workers,
                // Even if different peers advertise the same endpoint, neither
                // individually claims it can answer a complete scan.
                registered(3, &[shard(&[false])], &[shard(&[false])], "10.0.0.4"),
                registered(4, &[shard(&[true])], &[shard(&[true])], "10.0.0.4"),
                // Malformed suffixes must not count as a root advertisement.
                registered(
                    5,
                    &[[domain.to_vec(), vec![0x01, 0x02]].concat()],
                    &[[domain.to_vec(), vec![0x01, 0x02]].concat()],
                    "10.0.0.5",
                ),
                registered(6, from_ref(&long), from_ref(&long), "10.0.0.6"),
                // A complete partition claimed, two of its shards served.
                registered(7, &complete, &complete[..2], "10.0.0.7"),
            ],
            no_archives(),
        );
        assert_eq!(
            addrs(reader.covering_endpoints(&domain)),
            vec!["10.0.0.1:8340"]
        );
    }

    /// On mainnet a covering peer is dialed only at an IP address its
    /// signed record names: a DNS name resolves at dial time, past the
    /// address rule, so a record naming `localhost` would point the read at
    /// the node's own host. A devnet, whose containers announce DNS names,
    /// still dials them.
    #[test]
    fn a_mainnet_covering_peer_is_not_dialed_at_a_dns_name() {
        let domain = [0xAB; 32];
        let root = domain.to_vec();
        let named = [
            "/dns4/localhost/tcp/8340",
            "/dns6/localhost/tcp/8341",
            "/dns/localhost/tcp/8342",
            "/ip4/8.8.8.8/tcp/8340",
        ];
        let record = || {
            let (mut info, prover) = registered(1, from_ref(&root), from_ref(&root), "8.8.8.8");
            info.reachability[0].stream_multiaddrs = named.map(String::from).to_vec();
            vec![(info, prover)]
        };
        let mut dialed = addrs(reader_on(record(), no_archives(), 0).covering_endpoints(&domain));
        dialed.sort();
        assert_eq!(
            dialed,
            vec!["8.8.8.8:8340"],
            "a mainnet read dialed a DNS name a peer named"
        );
        let mut dialed = addrs(reader_on(record(), no_archives(), 1).covering_endpoints(&domain));
        dialed.sort();
        assert_eq!(
            dialed,
            vec![
                "8.8.8.8:8340",
                "localhost:8340",
                "localhost:8341",
                "localhost:8342"
            ]
        );
    }

    #[tokio::test]
    async fn covering_peer_failures_leave_a_separate_archive_budget() {
        let domain = [0xAB; 32];
        let root = domain.to_vec();
        let records: Vec<_> = (1..=4)
            .map(|i| registered(i, from_ref(&root), from_ref(&root), &format!("10.0.0.{i}")))
            .collect();
        let peer_of = |seed: u8| {
            let (info, _) = registered(seed, &[], &[], "");
            quil_p2p::PeerId::from_bytes(&info.peer_id).unwrap()
        };
        // The archive at the first covering endpoint is that prover: it is
        // asked once. The one at the second is pinned to no one, so a
        // record naming its address does not take its place.
        quil_rpc::archive_client::pin_archive_peer("10.0.0.1:8340", peer_of(1)).unwrap();
        let pool = no_archives();
        // A duplicate must not use an archive attempt, regardless of where
        // it appears in the pool. Distinct archives still get all three.
        for endpoint in [
            "10.0.0.1:8340",
            "10.0.1.1:8340",
            "10.0.0.2:8340",
            "10.0.1.2:8340",
            "10.0.1.3:8340",
            "10.0.1.4:8340",
        ] {
            pool.add(endpoint.into()).await;
        }
        let reader = reader_of(records, pool);
        let endpoints = reader.read_endpoints(&domain).await;
        assert_eq!(
            addrs(endpoints.clone()),
            vec![
                "10.0.0.1:8340",
                "10.0.0.2:8340",
                "10.0.0.3:8340",
                "10.0.1.1:8340",
                "10.0.0.2:8340",
                "10.0.1.2:8340",
            ]
        );
        assert_eq!(
            endpoints.iter().map(|e| e.peer).collect::<Vec<_>>(),
            vec![
                Some(peer_of(1)),
                Some(peer_of(2)),
                Some(peer_of(3)),
                None,
                None,
                None,
            ]
        );
        // Model three declining peers: an archive must still be attempted.
        let successful = endpoints.iter().find(|endpoint| endpoint.peer.is_none());
        assert_eq!(
            successful.map(|endpoint| endpoint.addr.as_str()),
            Some("10.0.1.1:8340")
        );
        assert_eq!(
            addrs(reader.read_endpoints(&[0xEE; 32]).await),
            vec!["10.0.0.1:8340", "10.0.1.1:8340", "10.0.0.2:8340"]
        );
    }

    /// A covering prover's endpoint is dialed only as that prover: a node
    /// there answering with another identity is refused before any read is
    /// sent, so a record cannot name another node's address and have that
    /// node answer for the prover. A connection kept for the prover is not
    /// handed to a read meant for another peer at that address.
    #[tokio::test]
    async fn a_covering_endpoint_is_dialed_only_as_its_prover() {
        use crate::master_node::peer_info_file::{another_peer, pqnoise_listener};
        let (addr, prover) = pqnoise_listener().await;
        let reader = PeerCoinReader::new(
            Arc::new(parking_lot::RwLock::new(HashMap::new())),
            no_archives(),
            quil_p2p::generate_falcon_signing_key(),
            1,
        );
        let impostor = ReadEndpoint {
            addr: addr.clone(),
            peer: Some(another_peer()),
        };
        let dials = AtomicU64::new(0);
        let endpoint = ReadEndpoint {
            addr,
            peer: Some(prover),
        };
        // The impostor is refused before the prover's connection is kept,
        // and again after it.
        for (expected, accepted) in [(&impostor, false), (&endpoint, true), (&impostor, false)] {
            let connected = tokio::time::timeout(
                Duration::from_secs(10),
                reader.connections.connect(expected, &dials),
            )
            .await
            .expect("the dial ends");
            match connected {
                Ok(_) if accepted => {}
                Ok(_) => panic!("a node answering as another peer stood in for the prover"),
                Err(error) if accepted => {
                    panic!("the prover was refused: {}", with_causes(&error))
                }
                Err(error) => {
                    let error = with_causes(&error);
                    assert!(error.contains("identity does not match"), "{error}");
                }
            }
        }
        assert!(reader
            .connections
            .open
            .lock()
            .by_endpoint
            .contains_key(&endpoint));
        assert_eq!(
            dials.load(Ordering::SeqCst),
            3,
            "the impostor was dialed again"
        );
    }

    #[tokio::test]
    async fn a_refused_witness_round_is_retried_within_its_budget() {
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let served = retry_within(Duration::from_millis(500), Duration::from_millis(5), || {
            let n = attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move { (n >= 2).then_some(n) }
        })
        .await;
        assert_eq!(served, Some(2), "busy twice, then served");

        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let started = Instant::now();
        let refused: Option<()> =
            retry_within(Duration::from_millis(50), Duration::from_millis(10), || {
                attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { None }
            })
            .await;
        assert!(refused.is_none());
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "the budget bounds the wait"
        );
        assert!((2..=6).contains(&attempts.load(std::sync::atomic::Ordering::SeqCst)));
    }

    // wallet-k4: two of five concurrent load transfers failed three seconds
    // in, "no node serving application answered this node", in the coin scan
    // before proving: covering nodes whose coin workers were busy refuse at
    // once, and only witnesses retried. Scans and marker reads keep asking
    // for the budget now; a continuation whose pinned peer is gone does not.
    #[tokio::test]
    async fn forwarded_scans_and_vertex_reads_retry_within_the_budget() {
        let reader = PeerCoinReader::new(
            Arc::new(parking_lot::RwLock::new(HashMap::new())),
            Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO)),
            vec![],
            1,
        )
        .with_read_retry(Duration::from_millis(60), Duration::from_millis(10));
        let domain = [3; 32];
        let started = Instant::now();
        assert!(reader.coin_page(domain, None, None, 0).await.is_err());
        assert!(reader.escrow_page(domain, None, None, 0).await.is_none());
        assert!(reader.vertex(domain, vec![4; 32]).await.is_none());
        assert!(
            started.elapsed() >= Duration::from_millis(150),
            "each read kept asking"
        );
        let started = Instant::now();
        assert!(reader
            .coin_page(domain, Some([5; 32]), Some([6; 32]), 0)
            .await
            .is_err());
        assert!(reader
            .escrow_page(domain, Some([5; 32]), None, 0)
            .await
            .is_none());
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "a lost pin fails at once"
        );
    }

    /// When no peer answers a forwarded scan, the wallet's status says why
    /// (#698: the archives' "no root in snapshot" was lost behind a generic
    /// refusal): each distinct reason with its count, bounded.
    #[test]
    fn declines_are_counted_by_reason_and_bounded() {
        let mut declines = Declines::default();
        assert_eq!(declines.summary(), "no covering node or archive is known");
        declines.push("Unavailable: coin scan: no root in snapshot");
        assert_eq!(
            declines.summary(),
            "1 peer declined: 1x Unavailable: coin scan: no root in snapshot"
        );
        for _ in 0..2 {
            declines.push("Unavailable: coin scan: no root in snapshot");
        }
        declines.push("dial failed: transport error");
        assert_eq!(declines.summary(),
            "4 peers declined: 3x Unavailable: coin scan: no root in snapshot; 1x dial failed: transport error");
        declines.push(&"x".repeat(10_000));
        for i in 0..8 {
            declines.push(&format!("reason {i}"));
        }
        let summary = declines.summary();
        assert!(
            summary.starts_with("13 peers declined: 3x Unavailable"),
            "{summary}"
        );
        assert!(summary.ends_with("; and 7 other reasons"), "{summary}");
        assert!(
            summary.len() < 4 * (MAX_REASON_CHARS + 16) + 64,
            "{summary}"
        );
    }

    #[tokio::test]
    async fn a_forwarded_scan_nobody_answers_reports_each_peers_reason() {
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        // Nothing listens on these ports.
        for endpoint in ["127.0.0.1:1", "127.0.0.1:2"] {
            pool.add(endpoint.into()).await;
        }
        let reader = PeerCoinReader::new(
            Arc::new(parking_lot::RwLock::new(HashMap::new())),
            pool,
            vec![0; 32],
            1,
        )
        .with_read_retry(Duration::ZERO, Duration::from_millis(1));
        let Err(reasons) = reader.coin_page([3; 32], None, None, 0).await else {
            panic!("nobody serves the application");
        };
        assert!(reasons.starts_with("2 peers declined: "), "{reasons}");
        assert!(reasons.contains("dial failed"), "{reasons}");
    }

    #[test]
    fn scan_pins_are_scoped_bounded_and_expire() {
        let reader = PeerCoinReader::new(
            Arc::new(parking_lot::RwLock::new(HashMap::new())),
            Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO)),
            vec![],
            1,
        );
        let domain = [1; 32];
        let id = [2; 32];
        reader.remember_scan(ScanKind::Coins, domain, id, "coins".into(), &page(true));
        reader.remember_scan(ScanKind::Escrows, domain, id, "escrows".into(), &page(true));
        assert_eq!(
            reader.pinned_endpoint(ScanKind::Coins, domain, id),
            Some(ReadEndpoint::from("coins"))
        );
        assert_eq!(
            reader.pinned_endpoint(ScanKind::Escrows, domain, id),
            Some(ReadEndpoint::from("escrows"))
        );
        assert!(reader
            .pinned_endpoint(ScanKind::Coins, [3; 32], id)
            .is_none());
        reader.remember_scan(ScanKind::Coins, domain, id, "coins".into(), &page(false));
        assert!(reader
            .pinned_endpoint(ScanKind::Coins, domain, id)
            .is_none());
        reader
            .served_by
            .lock()
            .get_mut(&(ScanKind::Escrows, domain, id))
            .unwrap()
            .used = Instant::now() - SCAN_PIN_TTL;
        assert!(reader
            .pinned_endpoint(ScanKind::Escrows, domain, id)
            .is_none());
        for i in 0..=MAX_PINNED_SCANS {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            reader.remember_scan(ScanKind::Coins, domain, id, "peer".into(), &page(true));
        }
        assert_eq!(reader.served_by.lock().len(), MAX_PINNED_SCANS);
        assert!(reader
            .pinned_endpoint(ScanKind::Coins, domain, [0; 32])
            .is_none());
    }

    fn empty_reader() -> PeerCoinReader {
        PeerCoinReader::new(Arc::default(), no_archives(), vec![], 1)
    }

    /// Make every pin and listing `idle` older than it is, and its scan
    /// begin 100 s before that.
    fn age(reader: &PeerCoinReader, idle: Duration) {
        let begun = idle + Duration::from_secs(100);
        for pin in reader.served_by.lock().values_mut() {
            pin.used -= idle;
            pin.stats.started -= begun;
        }
        for (stats, used) in reader.listings.lock().values_mut() {
            *used -= idle;
            stats.started -= begun;
        }
    }

    /// A page of `entries` with more to follow.
    fn page_of(entries: usize) -> PageCost {
        PageCost {
            entries,
            ..page(true)
        }
    }

    /// A read that drops what is past its time and pins nothing.
    fn any_read(reader: &PeerCoinReader) {
        assert!(reader
            .pinned_endpoint(ScanKind::Coins, [0xEE; 32], [0xEE; 32])
            .is_none());
    }

    fn seconds(line: &str, field: &str) -> f64 {
        line.split_whitespace()
            .find_map(|part| part.strip_prefix(field)?.strip_prefix('='))
            .unwrap_or_else(|| panic!("no {field}: {line}"))
            .parse()
            .unwrap()
    }

    /// The one line captured on an abandoned scan or listing, which must
    /// hold each of `parts` and the times [`age`] set for `idle`.
    fn abandoned_line(logs: &Capture, idle: Duration, parts: &[&str]) -> String {
        let lines = logs.lines_with("abandoned");
        assert_eq!(lines.len(), 1, "one line per abandoned scan: {lines:?}");
        let line = lines[0].clone();
        assert!(line.contains(" INFO "), "{line}");
        for part in parts {
            assert!(line.contains(part), "no {part:?}: {line}");
        }
        let (idle_s, elapsed_s) = (seconds(&line, "idle_s"), seconds(&line, "elapsed_s"));
        assert!(idle_s >= idle.as_secs_f64(), "{line}");
        assert!(elapsed_s >= idle_s + 99.0, "{line}");
        line
    }

    #[test]
    fn an_idle_scan_logs_why_it_ended_and_no_peer() {
        let (reader, logs) = (empty_reader(), Capture::default());
        let _guard = logs.install();
        let peer =
            quil_p2p::PeerId::from_bytes(&quil_p2p::peer_id_from_falcon_pubkey(&[7; 897])).unwrap();
        let covering = ReadEndpoint {
            addr: "covering-host:8340".into(),
            peer: Some(peer),
        };
        let (domain, id) = ([1; 32], [2; 32]);
        for entries in [5, 6] {
            reader.remember_scan(
                ScanKind::Coins,
                domain,
                id,
                covering.clone(),
                &page_of(entries),
            );
        }
        any_read(&reader);
        assert!(logs.lines_with("abandoned").is_empty(), "still in progress");
        // The line gives the true time, not the limit, when no read came.
        let idle = 3 * SCAN_PIN_TTL;
        age(&reader, idle);
        any_read(&reader);
        let line = abandoned_line(
            &logs,
            idle,
            &[
                "forwarded coin scan abandoned",
                "stopped asking",
                "nothing is wrong on this node",
                "reason=\"idle\"",
                "served_by=\"covering\"",
                " pages=2 ",
                " coins=11 ",
            ],
        );
        for private in ["covering-host", &peer.to_string(), &hex::encode(id)] {
            assert!(!line.contains(private), "names {private}: {line}");
        }
        any_read(&reader);
        assert_eq!(logs.lines_with("abandoned").len(), 1, "logged once");
    }

    #[test]
    fn a_scan_evicted_for_room_logs_that_its_wallet_must_restart() {
        let (reader, logs) = (empty_reader(), Capture::default());
        let _guard = logs.install();
        let domain = [1; 32];
        let pin = |kind, i: usize, entries| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            reader.remember_scan(kind, domain, id, "archive-host".into(), &page_of(entries));
        };
        pin(ScanKind::Escrows, 0, 9);
        let idle = Duration::from_secs(20);
        age(&reader, idle);
        for i in 1..MAX_PINNED_SCANS {
            pin(ScanKind::Coins, i, 1);
        }
        assert!(logs.lines_with("abandoned").is_empty(), "all fit");
        pin(ScanKind::Coins, MAX_PINNED_SCANS, 1);
        let line = abandoned_line(
            &logs,
            idle,
            &[
                "forwarded escrow scan abandoned",
                "the wallet must restart its scan",
                "reason=\"evicted\"",
                "served_by=\"archive\"",
                " pages=1 ",
                " escrows=9 ",
            ],
        );
        assert!(!line.contains("coins="), "{line}");
        assert!(!line.contains("archive-host"), "{line}");
    }

    #[test]
    fn an_idle_listing_logs_why_it_ended() {
        let (reader, logs) = (empty_reader(), Capture::default());
        let _guard = logs.install();
        let (domain, owner) = ([1; 32], [4; 32]);
        reader.listing_page(domain, owner, true, &page_of(64));
        reader.listing_page(domain, owner, false, &page_of(3));
        age(&reader, SCAN_PIN_TTL);
        // Another owner's continuation, which this node did not see begin.
        assert!(reader
            .listing_page(domain, [5; 32], false, &page_of(1))
            .is_none());
        let line = abandoned_line(
            &logs,
            SCAN_PIN_TTL,
            &[
                "forwarded legacy listing abandoned",
                "stopped asking",
                "reason=\"idle\"",
                "served_by=\"archive\"",
                " pages=2 ",
                " coins=67 ",
            ],
        );
        assert!(!line.contains(&hex::encode(owner)), "{line}");
    }

    #[test]
    fn a_listing_evicted_for_room_logs_that_its_wallet_can_go_on() {
        let (reader, logs) = (empty_reader(), Capture::default());
        let _guard = logs.install();
        let list = |i: usize, entries| {
            let mut owner = [0; 32];
            owner[..8].copy_from_slice(&(i as u64).to_be_bytes());
            reader.listing_page([1; 32], owner, true, &page_of(entries));
        };
        list(0, 9);
        let idle = Duration::from_secs(20);
        age(&reader, idle);
        for i in 1..=MAX_PINNED_SCANS {
            list(i, 1);
        }
        let line = abandoned_line(
            &logs,
            idle,
            &[
                "the wallet can still go on",
                "reason=\"evicted\"",
                " coins=9 ",
            ],
        );
        assert!(!line.contains("must restart"), "{line}");
    }

    /// A listing's first page asked for again replaces the listing begun
    /// before, as a scan's begins a new snapshot and leaves the old one idle.
    #[test]
    fn a_listing_begun_again_logs_the_one_it_replaces() {
        let (reader, logs) = (empty_reader(), Capture::default());
        let _guard = logs.install();
        let (domain, owner) = ([1; 32], [4; 32]);
        reader.listing_page(domain, owner, true, &page_of(64));
        let idle = Duration::from_secs(20);
        age(&reader, idle);
        reader.listing_page(domain, owner, true, &page_of(8));
        abandoned_line(
            &logs,
            idle,
            &["began again", "reason=\"restarted\"", " coins=64 "],
        );
        let stats = reader
            .listing_page(domain, owner, false, &page(false))
            .expect("the listing begun again ends");
        assert_eq!((stats.pages, stats.entries), (2, 9));
    }

    #[tokio::test]
    async fn a_finished_scan_logs_its_end_and_is_not_abandoned() {
        let (endpoint, _) = serve_peer(3).await;
        let reader = plaintext_reader(&endpoint, Duration::ZERO).await;
        let logs = Capture::default();
        let _guard = logs.install();
        read_scan(&reader, None, None).await.expect("the scan ends");
        assert_eq!(logs.lines_with("forwarded coin scan").len(), 1);
        age(&reader, SCAN_PIN_TTL);
        any_read(&reader);
        let lines = logs.lines_with("abandoned");
        assert!(lines.is_empty(), "a finished scan is abandoned: {lines:?}");
    }

    #[test]
    fn many_scans_abandoned_at_once_share_a_bounded_number_of_lines() {
        let (reader, logs) = (empty_reader(), Capture::default());
        let _guard = logs.install();
        for i in 0..40 {
            reader.remember_scan(
                ScanKind::Coins,
                [1; 32],
                [i; 32],
                "archive-host".into(),
                &page(true),
            );
        }
        age(&reader, SCAN_PIN_TTL);
        any_read(&reader);
        assert!(reader.served_by.lock().is_empty());
        let own = logs.lines_with("forwarded coin scan abandoned").len();
        assert_eq!(own, MAX_ABANDONED_LINES, "lines of their own");
        let rest = logs.lines_with("more forwarded scans");
        assert_eq!(rest.len(), 1, "{rest:?}");
        assert_eq!(seconds(&rest[0], "more") as usize, 40 - MAX_ABANDONED_LINES);
    }

    /// A path to `target` that closes each connection once it has carried
    /// `limit` bytes of answers: what a peer or this node does when keepalive
    /// pings go unanswered behind a slow transfer, so the call fails with the
    /// real tonic error, not a stand-in.
    async fn cutting_path(target: String, limit: Arc<AtomicU64>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let (client, _) = listener.accept().await.unwrap();
                let upstream = tokio::net::TcpStream::connect(&target).await.unwrap();
                let limit = limit.clone();
                tokio::spawn(async move {
                    let (mut client_read, mut client_write) = client.into_split();
                    let (mut upstream_read, mut upstream_write) = upstream.into_split();
                    let requests = tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut client_read, &mut upstream_write).await;
                    });
                    let mut carried = 0;
                    let mut buffer = vec![0; 16 * 1024];
                    while let Ok(read) = upstream_read.read(&mut buffer).await {
                        carried += read as u64;
                        if read == 0
                            || carried > limit.load(Ordering::SeqCst)
                            || client_write.write_all(&buffer[..read]).await.is_err()
                        {
                            break;
                        }
                    }
                    requests.abort();
                });
            }
        });
        address
    }

    async fn plaintext_reader(endpoint: &str, budget: Duration) -> PeerCoinReader {
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(Duration::ZERO));
        pool.add(endpoint.to_string()).await;
        let dial: Dial<quil_rpc::ArchiveClient> = Arc::new(|endpoint: ReadEndpoint| {
            Box::pin(
                async move { quil_rpc::ArchiveClient::connect_plaintext(&endpoint.addr).await },
            )
        });
        PeerCoinReader::new(
            Arc::new(parking_lot::RwLock::new(HashMap::new())),
            pool,
            vec![0; 32],
            1,
        )
        .with_read_retry(budget, Duration::from_millis(5))
        .with_dial(dial)
    }

    /// Page through a scan from `snapshot`/`after`, returning the coin bytes.
    async fn read_scan(
        reader: &PeerCoinReader,
        mut snapshot: Option<[u8; 32]>,
        mut after: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, String> {
        let mut coins = Vec::new();
        loop {
            let page = reader.coin_page([3; 32], snapshot, after, 64).await?;
            coins.extend(page.coins.iter().map(|coin| coin.address[0]));
            if !page.has_more {
                return Ok(coins);
            }
            snapshot = Some(page.snapshot_id);
            after = page.cursor;
        }
    }

    struct NoFrames;

    #[tonic::async_trait]
    impl quil_rpc::stub_services::AppShardFrameProvider for NoFrames {
        async fn get_app_shard_frame(
            &self,
            _: Vec<u8>,
            _: u64,
        ) -> Result<Option<quil_types::proto::global::AppShardFrame>, Status> {
            Err(Status::unimplemented("not served"))
        }
    }

    /// An archive's store of 200 coins in one snapshot.
    struct Coins;

    impl quil_types::store::CoinWitnessProvider for Coins {
        fn coin_page(
            &self,
            _: &[u8; 32],
            _: Option<&[u8; 32]>,
            after: Option<&[u8; 32]>,
        ) -> quil_types::error::Result<Option<CoinPageData>> {
            let first = after.map_or(1, |after| after[0] + 1);
            let listed: Vec<u8> = (first..=200).take(8).collect();
            let mut root_record = vec![0; 8 + 32 + 1 + 8 + 4 * 1216];
            root_record[..8].copy_from_slice(b"QCT3RT\0\x02");
            root_record[40] = 1;
            root_record[41] = 200;
            let last = listed.last().copied().unwrap_or(200);
            Ok(Some(CoinPageData {
                change_cursor: Vec::new(),
                network: [0; 32],
                snapshot_id: [7; 32],
                root_record,
                coins: listed
                    .iter()
                    .map(|coin| CoinData {
                        address: [*coin; 32],
                        frame_number: 1,
                        position: u64::from(*coin),
                        owner: vec![0; 3648],
                        commitment: vec![0; 10368],
                        memo: vec![0; 1115],
                    })
                    .collect(),
                cursor: Some([last; 32]),
                has_more: last < 200,
            }))
        }

        fn coin_scan_remaining(&self, _: &[u8; 32], _: &[u8; 32]) -> Option<Duration> {
            Some(Duration::from_secs(3600))
        }
    }

    /// A node forwarding its wallet's scan gets the same coins from an
    /// archive that paces it, counts it or does neither.
    #[tokio::test]
    async fn a_forwarded_scan_reads_the_same_coins_paced_and_unpaced() {
        use quil_config::ScanPacing;
        for mode in [ScanPacing::Off, ScanPacing::Count, ScanPacing::On] {
            // No burst, and a refill of a 64-coin page in about 2 s.
            let pacer = quil_rpc::scan_pacer::ScanPacer::new(mode, 1, 1_750_000_000);
            let archive =
                quil_rpc::stub_services::AppShardRpcServer::with_provider(Arc::new(NoFrames))
                    .with_coin_scan(Arc::new(Coins), Arc::new(|_| true))
                    .with_scan_pacer(pacer.clone());
            let (endpoint, _) = serve(archive).await;
            let reader = plaintext_reader(&endpoint, Duration::from_secs(20)).await;
            let coins = read_scan(&reader, None, None).await.expect("the scan ends");
            assert_eq!(
                coins,
                (1..=200).collect::<Vec<u8>>(),
                "other coins with pacing {mode:?}"
            );
            let traffic = quil_rpc::rpc_traffic::Traffic::new();
            let report = pacer.and_then(|pacer| pacer.take(&traffic));
            assert_eq!(
                report.map(|report| (report.pages_wait, report.delayed_pages)),
                match mode {
                    ScanPacing::Off => None,
                    ScanPacing::Count => Some((false, 3)),
                    ScanPacing::On => Some((true, 3)),
                },
                "{mode:?}"
            );
        }
    }

    /// neon, Nov 2: a 0.98 MB page over a 40 KB/s path was cut, and every
    /// attempt asked for the same size until a wallet's scan died on one h2
    /// body error, minutes in. A cut transfer now asks for less, for the rest
    /// of the scan, and the scan goes on from its cursor on the same peer.
    #[tokio::test]
    async fn a_page_cut_on_the_path_is_asked_again_smaller_and_the_scan_finishes() {
        let asked: Arc<parking_lot::Mutex<Vec<u32>>> = Arc::default();
        let (peer, _) = serve(Peer {
            pages: 96,
            rootless_pages: false,
            memo_bytes: 4 * 1024,
            asked: asked.clone(),
            stall_above: u32::MAX,
        })
        .await;
        // 256 KiB for 64 coins does not fit a connection; 64 KiB for 16 does.
        let path = cutting_path(peer, Arc::new(AtomicU64::new(100 * 1024))).await;
        let reader = plaintext_reader(&path, Duration::from_secs(20)).await;
        let coins = read_scan(&reader, None, None).await.expect("the scan ends");
        assert_eq!(coins, (0..192).map(|i| i as u8).collect::<Vec<_>>());
        let asked = asked.lock().clone();
        assert_eq!(asked[..2], [64, 16], "a quarter after the cut: {asked:?}");
        // A connection that later dies between 16-coin pages fails at once as
        // a kept one and is replaced at the same size: no smaller page needed.
        assert!(
            asked[1..].iter().all(|size| *size <= 16),
            "a smaller page stays smaller for the scan: {asked:?}"
        );
        assert!(
            reader.served_by.lock().is_empty(),
            "the finished scan left no pin"
        );
    }

    /// A page past what the page asked may take (32 KiB a coin) is refused
    /// at its length, before it is read, and asked again smaller, as a page
    /// cut on the path is. Coins of 32 KiB and 100 bytes put a page of 64
    /// just past its bound and a page of 16 within it.
    #[tokio::test]
    async fn a_page_past_its_asked_bytes_is_refused_and_asked_again_smaller() {
        let asked: Arc<parking_lot::Mutex<Vec<u32>>> = Arc::default();
        let (peer, _) = serve(Peer {
            pages: 96,
            rootless_pages: false,
            memo_bytes: 32 * 1024 + 100,
            asked: asked.clone(),
            stall_above: u32::MAX,
        })
        .await;
        let reader = plaintext_reader(&peer, Duration::from_secs(20)).await;
        let coins = read_scan(&reader, None, None).await.expect("the scan ends");
        eprintln!("REACH scan-reply-bound");
        assert_eq!(coins, (0..192).map(|i| i as u8).collect::<Vec<_>>());
        let asked = asked.lock().clone();
        assert_eq!(
            asked[..2],
            [64, 16],
            "a page past its bound is asked again smaller: {asked:?}"
        );
        assert!(
            asked[1..].iter().all(|size| *size == 16),
            "a smaller page stays smaller for the scan: {asked:?}"
        );
    }

    /// The first bound: a peer that never finishes answering a large page is
    /// cut after the attempt's time, which the request deadline does not do
    /// once headers came, and a smaller page gets through.
    #[tokio::test]
    async fn a_stalled_page_attempt_is_cut_and_asked_again_smaller() {
        let asked: Arc<parking_lot::Mutex<Vec<u32>>> = Arc::default();
        let (peer, _) = serve(Peer {
            pages: 8,
            rootless_pages: false,
            memo_bytes: 1024,
            asked: asked.clone(),
            stall_above: 8,
        })
        .await;
        let reader = plaintext_reader(&peer, Duration::from_secs(5))
            .await
            .with_page_attempt(Duration::from_millis(100));
        let scan = tokio::time::timeout(Duration::from_secs(20), read_scan(&reader, None, None));
        let coins = scan.await.expect("the attempts are bounded").unwrap();
        assert_eq!(coins, (0..16).map(|i| i as u8).collect::<Vec<_>>());
        assert_eq!(
            asked.lock()[..3],
            [64, 16, 8],
            "each step a quarter, then 8"
        );
    }

    /// The second bound: every attempt failing ends within the budget plus
    /// one attempt, which stays under the wallet's own call deadline.
    #[tokio::test]
    async fn a_page_nobody_delivers_ends_within_the_page_bound() {
        let (peer, _) = serve(Peer {
            pages: 8,
            rootless_pages: false,
            memo_bytes: 1024,
            asked: Arc::default(),
            stall_above: 0,
        })
        .await;
        let reader = plaintext_reader(&peer, Duration::from_millis(250))
            .await
            .with_page_attempt(Duration::from_millis(100));
        let page = tokio::time::timeout(
            Duration::from_secs(5),
            reader.coin_page([3; 32], None, None, 64),
        );
        let Err(reasons) = page.await.expect("the attempts are bounded") else {
            panic!("the peer never answers");
        };
        assert!(reasons.contains("not delivered in"), "{reasons}");
    }

    /// The third bound and its recovery: a continuation whose every attempt
    /// is cut says which page it could not get and why, keeps the scan's pin,
    /// and the wallet asking again goes on from its cursor.
    #[tokio::test]
    async fn a_cut_continuation_names_its_attempts_and_cause_and_can_be_asked_again() {
        let asked: Arc<parking_lot::Mutex<Vec<u32>>> = Arc::default();
        let (peer, _) = serve(Peer {
            pages: 16,
            rootless_pages: false,
            memo_bytes: 8 * 1024,
            asked: asked.clone(),
            stall_above: u32::MAX,
        })
        .await;
        let limit = Arc::new(AtomicU64::new(u64::MAX));
        let path = cutting_path(peer, limit.clone()).await;
        let reader = plaintext_reader(&path, Duration::from_millis(300)).await;
        let first = reader.coin_page([3; 32], None, None, 16).await.unwrap();
        // Room for an answer's headers and a part of its body: 8 coins' 64 KiB
        // is cut.
        limit.store(30 * 1024, Ordering::SeqCst);
        let (id, cursor) = (Some(first.snapshot_id), first.cursor);
        let Err(reasons) = reader.coin_page([3; 32], id, cursor, 8).await else {
            panic!("no attempt fits the path");
        };
        assert!(
            reasons.starts_with(
                "1 peer declined: 1x Unknown: h2 protocol error: error reading a body from connection"
            ),
            "{reasons}"
        );
        assert!(reasons.contains("pinned"), "{reasons}");
        assert!(reasons.contains("attempts"), "{reasons}");
        limit.store(u64::MAX, Ordering::SeqCst);
        asked.lock().clear();
        let rest = read_scan(&reader, id, cursor).await.expect("asked again");
        assert_eq!(rest, (16..32).map(|i| i as u8).collect::<Vec<_>>());
        assert_eq!(
            *asked.lock(),
            [8, 8],
            "the wallet's next asking keeps the size the path could carry"
        );
    }

    /// A reason keeps the causes under tonic's message, or a body error reads
    /// the same whatever ended the connection.
    #[test]
    fn a_status_reason_names_the_causes_under_it() {
        let mut status = Status::unknown("h2 protocol error: error reading a body");
        status.set_source(Arc::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "connection closed",
        )));
        assert_eq!(
            status_reason(&status),
            "Unknown: h2 protocol error: error reading a body: connection closed"
        );
        assert_eq!(
            status_reason(&Status::unavailable("busy")),
            "Unavailable: busy"
        );
    }

    #[test]
    fn a_page_shrinks_by_a_quarter_down_to_what_every_node_answers() {
        assert_eq!(smaller_page(64), 16);
        assert_eq!(smaller_page(16), 8);
        assert_eq!(smaller_page(8), 8);
        assert_eq!(smaller_page(2), 2, "never asks for more than it did");
    }

    /// A connection dying under a transfer is not a stale kept one: the same
    /// request again at once would only cost the same time again.
    #[tokio::test]
    async fn a_kept_connection_failing_late_is_not_called_again_at_once() {
        let mut connections = numbered_connections(Duration::from_secs(60), 2);
        connections.stale_failure = Duration::from_millis(20);
        let dials = AtomicU64::new(0);
        let number = |client: Arc<u64>| async move { Ok::<_, ArchiveClientError>(*client) };
        assert_eq!(
            connections.call(&"a".into(), &dials, number).await.ok(),
            Some(1)
        );
        let calls = AtomicU64::new(0);
        let late = connections
            .call(&"a".into(), &dials, |_: Arc<u64>| {
                calls.fetch_add(1, Ordering::SeqCst);
                async {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    Err::<u64, _>(closed())
                }
            })
            .await;
        assert!(matches!(late, Err(CallError::Call(_))));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            connections.call(&"a".into(), &dials, number).await.ok(),
            Some(2),
            "the failed connection is gone"
        );
    }

    /// Unregistered records claiming an application, sorting before every
    /// archive, were the first three peers a wallet read asked.
    #[tokio::test]
    async fn reproduces_unregistered_covering_peers_asked_for_wallet_reads() {
        let domain = [0xAB; 32];
        let cache = (1..=3)
            .map(|i| {
                (
                    vec![i],
                    peer(domain.to_vec(), vec![format!("/ip4/10.0.0.{i}/tcp/8340")]),
                )
            })
            .collect();
        let pool = Arc::new(quil_rpc::ArchiveEndpointPool::new(
            std::time::Duration::ZERO,
        ));
        pool.add("10.0.1.1:8340".into()).await;
        let reader = PeerCoinReader::new(
            Arc::new(parking_lot::RwLock::new(cache)),
            pool,
            vec![0; 32],
            1,
        );
        let asked: Vec<String> = reader
            .read_endpoints(&domain)
            .await
            .iter()
            .map(|endpoint| endpoint.to_string())
            .collect();
        let unregistered: Vec<&String> = asked
            .iter()
            .filter(|endpoint| endpoint.starts_with("10.0.0."))
            .collect();
        assert!(
            unregistered.is_empty(),
            "unregistered peers asked for a wallet read: {unregistered:?} (in order {asked:?})"
        );
    }
}

#[cfg(test)]
mod coin_feed_route_tests {
    use super::*;

    #[test]
    fn reopening_valid_coin_feed_routes_does_not_write_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let database = db.inner();
        let endpoint = ReadEndpoint::archive("trusted.example:8340".into());
        let routes = CoinFeedRoutes::open(database.clone(), vec![7; 32], [9; 32], 1).unwrap();
        let cursor = routes.wrap(&[3; 32], &endpoint, &[1, 7]).unwrap();
        drop(routes);
        let sequence = database.latest_sequence_number();

        let reopened = CoinFeedRoutes::open(database.clone(), vec![7; 32], [9; 32], 1).unwrap();

        assert_eq!(database.latest_sequence_number(), sequence);
        let (held, backend) = reopened.resolve(&[3; 32], &cursor).unwrap();
        assert_eq!(held, endpoint);
        assert_eq!(backend, [1, 7]);
    }

    #[test]
    fn coin_feed_route_cache_write_does_not_invalidate_canonical_execution() {
        use quil_forest::{ExecutionOverlay, OverlayLimits, OverlayMutation};
        let dir = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let database = db.inner();
        let routes = CoinFeedRoutes::open(database.clone(), vec![7; 32], [9; 32], 1).unwrap();
        let overlay = ExecutionOverlay::capture(
            database.clone(),
            OverlayLimits {
                max_delta_bytes: 4096,
                max_delta_entries: 8,
                max_record_bytes: 4096,
                max_read_bytes: 4096,
                max_read_operations: 16,
                max_cursors: 1,
            },
        )
        .unwrap();
        let canonical_key = b"\0\x09cursor";
        overlay
            .apply(&[OverlayMutation::Put(
                canonical_key.to_vec(),
                b"committed".to_vec(),
            )])
            .unwrap();
        routes
            .wrap(
                &[3; 32],
                &ReadEndpoint::archive("trusted.example:8340".into()),
                &[1, 7],
            )
            .unwrap();
        overlay
            .prepare_commit()
            .unwrap()
            .commit(&database)
            .expect("wallet routing cache writes must not stale unrelated GLOBAL execution");
        assert_eq!(
            database.get(canonical_key).unwrap().as_deref(),
            Some(b"committed".as_slice())
        );
    }

    #[test]
    fn feed_route_survives_database_reopen_and_binds_domain_and_issuer() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = ReadEndpoint::archive("127.0.0.1:8340".into());
        let cursor = {
            let db = quil_store::RocksDb::open(dir.path()).unwrap();
            let routes = CoinFeedRoutes::open(db.inner(), vec![7; 32], [9; 32], 1).unwrap();
            let cursor = routes.wrap(&[3; 32], &endpoint, &[1, 5, 9]).unwrap();
            assert_eq!(
                routes.wrap(&[3; 32], &endpoint, &[1, 5, 9]).unwrap(),
                cursor
            );
            cursor
        };
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let routes = CoinFeedRoutes::open(db.inner(), vec![7; 32], [9; 32], 1).unwrap();
        let (held, backend) = routes.resolve(&[3; 32], &cursor).unwrap();
        assert_eq!(held, endpoint);
        assert_eq!(backend, [1, 5, 9]);
        assert!(routes.resolve(&[4; 32], &cursor).is_none());
        let changed = CoinFeedRoutes::open(db.inner(), vec![8; 32], [10; 32], 1).unwrap();
        assert!(changed.resolve(&[3; 32], &cursor).is_none());
    }

    #[test]
    fn feed_route_network_change_resets_and_client_bytes_never_select_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let routes = CoinFeedRoutes::open(db.inner(), vec![7; 32], [9; 32], 1).unwrap();
        let endpoint = ReadEndpoint::archive("trusted.example:8340".into());
        let cursor = routes
            .wrap(&[3; 32], &endpoint, b"http://169.254.169.254/latest")
            .unwrap();
        let (held, _) = routes.resolve(&[3; 32], &cursor).unwrap();
        assert_eq!(held.addr, "trusted.example:8340");
        let mut forged = cursor.clone();
        forged[1] ^= 1;
        assert!(routes.resolve(&[3; 32], &forged).is_none());
        let changed = CoinFeedRoutes::open(db.inner(), vec![7; 32], [9; 32], 2).unwrap();
        assert!(changed.resolve(&[3; 32], &cursor).is_none());
    }

    #[test]
    fn feed_route_table_is_bounded_and_eviction_explicitly_loses_old_route() {
        let dir = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let routes = CoinFeedRoutes::open(db.inner(), vec![7; 32], [9; 32], 1).unwrap();
        let endpoint = ReadEndpoint::archive("trusted.example:8340".into());
        let first = routes.wrap(&[3; 32], &endpoint, &[1]).unwrap();
        for i in 0..MAX_COIN_FEED_ROUTES {
            let mut domain = [0; 32];
            domain[..8].copy_from_slice(&(i as u64).to_be_bytes());
            routes.wrap(&domain, &endpoint, &[1]).unwrap();
        }
        assert_eq!(routes.table.lock().routes.len(), MAX_COIN_FEED_ROUTES);
        assert!(routes.resolve(&[3; 32], &first).is_none());
    }
    #[test]
    fn corrupt_cache_recovers_with_new_handles_without_reusing_old_routes() {
        let dir = tempfile::tempdir().unwrap();
        let db = quil_store::RocksDb::open(dir.path()).unwrap();
        let endpoint = ReadEndpoint::archive("trusted.example:8340".into());
        let old = CoinFeedRoutes::open(db.inner(), vec![7; 32], [9; 32], 1)
            .unwrap()
            .wrap(&[3; 32], &endpoint, &[1])
            .unwrap();
        db.inner().put(COIN_FEED_ROUTES_KEY, [255]).unwrap();
        let recovered = CoinFeedRoutes::open(db.inner(), vec![7; 32], [9; 32], 1).unwrap();
        assert!(recovered.resolve(&[3; 32], &old).is_none());
        let fresh = recovered.wrap(&[3; 32], &endpoint, &[1]).unwrap();
        assert_ne!(old, fresh);
        assert!(recovered.resolve(&[3; 32], &old).is_none());
    }
}
