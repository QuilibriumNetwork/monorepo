//! Forward global-frame poller for non-archive nodes.
//!
//! Mirrors `node/consensus/global/message_processors.go:pollFramesFromArchive`:
//! a non-archive master does NOT walk the chain backwards. Instead it picks
//! one archive node (one that advertises `ArchiveServiceCapabilityID = 0x00050001`
//! in its PeerInfo capabilities) and polls `GlobalService.GetGlobalFrame(0)`
//! every second. When the head advances, any missed frames in between are
//! pulled forward in order, then the new head is processed.
//!
//! What this module is *not*:
//! - Not a backward chain walker. Non-archive nodes don't store full history.
//! - Not the prover tree syncer. That's `HypergraphComparisonService.PerformSync`,
//! which is a 4-phase CRDT walk and lives in a separate module (TBD).
//!
//! Architecture mirror:
//! - Go: `pollFramesFromArchive` (lines 2161-2231)
//! - Go discovery: `tryDiscoverArchiveEndpoint` (lines 2237-2335)

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::sync::{Mutex, Notify};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use quil_engine::frame_validator::GlobalFrameVerifier;
use quil_engine::off_runtime::checked;
use quil_engine::outage::{Outage, OutageEvent, OUTAGE_LOG_EVERY};
use quil_engine::poller_poke::PollerPoke;
use quil_store::RocksClockStore;
use quil_types::proto::global::GlobalFrame;
use quil_types::thread_probe::{self as probe, Section as ProbeSection};

use crate::archive_client::{error_chain, ArchiveClient, ArchiveClientError};

/// Frames one poller connection fetched, for telling a slow archive from a
/// connection that dies: on 2026-10-03 every catch-up fetch one archive made
/// failed about 30 s after connecting, against each of seven peers.
struct ConnectionTraffic {
    opened: Instant,
    frames: u64,
    bytes: u64,
    slowest_ms: u64,
}

/// A fetch slower than this is logged at info; every fetch is at debug.
const SLOW_FRAME_FETCH: Duration = Duration::from_secs(2);

impl ConnectionTraffic {
    fn new() -> Self {
        Self {
            opened: Instant::now(),
            frames: 0,
            bytes: 0,
            slowest_ms: 0,
        }
    }

    fn age_ms(&self) -> u64 {
        self.opened.elapsed().as_millis() as u64
    }

    /// Record a fetched frame (`requested` 0: the head).
    fn fetched(&mut self, addr: &str, requested: u64, frame: &GlobalFrame, started: Instant) {
        let elapsed = started.elapsed();
        let ms = elapsed.as_millis() as u64;
        let bytes = prost::Message::encoded_len(frame) as u64;
        self.frames += 1;
        self.bytes += bytes;
        self.slowest_ms = self.slowest_ms.max(ms);
        let frame_number = frame.header.as_ref().map_or(0, |h| h.frame_number);
        if elapsed >= SLOW_FRAME_FETCH {
            info!(
                addr,
                requested,
                frame = frame_number,
                ms,
                bytes,
                connection_age_ms = self.age_ms(),
                "slow archive frame fetch"
            );
        } else {
            debug!(
                addr,
                requested,
                frame = frame_number,
                ms,
                bytes,
                connection_age_ms = self.age_ms(),
                "archive frame fetched"
            );
        }
    }
}

#[derive(Debug, Error)]
pub enum FrameSyncError {
    #[error("no working archive endpoint")]
    NoEndpoint,
}

/// Cooperative pool of *archive-capable* peer endpoints. The poller picks
/// one as its current source and only switches when that source fails.
///
/// Endpoints are added by the BlossomSub PeerInfo handler whenever it
/// decodes a record whose `capabilities` list contains
/// `ARCHIVE_SERVICE_CAPABILITY_ID`. Plain "stream multiaddr" entries from
/// non-archive peers must NOT be added here — they will reject every
/// `GetGlobalFrame` call with "not currently syncable".
pub struct ArchiveEndpointPool {
    /// Held for a lookup or a change only, never while a pick's `take` runs.
    inner: std::sync::Mutex<ArchiveEndpointPoolInner>,
    /// Index into the endpoints for the next pick, held throughout one.
    cursor: Mutex<usize>,
    notify: Notify,
    /// How long a blacklisted endpoint stays banned before becoming
    /// eligible again. Short enough that transient network blips don't
    /// permanently drain the pool, long enough that we don't hammer a
    /// struggling endpoint into the ground. A value of `Duration::ZERO`
    /// disables blacklisting entirely: a failed endpoint's entry is
    /// instantly expired, so it is restored on the very next `next()` and
    /// re-accepted by `add()` — used where instant partition recovery
    /// matters more than backing off a struggling peer.
    blacklist_ttl: Duration,
}

struct ArchiveEndpointPoolInner {
    /// ALL known archive endpoints, in arrival order — once added, an
    /// endpoint is NEVER removed. This is the set the consensus publisher
    /// fans out to (`get_all`), so dropping an endpoint here would silently
    /// stop delivering consensus to a committee member on a transient
    /// connect failure (which, with a flaky :8340 mesh, collapses the
    /// quorum). The poller's "next" pointer rotates through this list,
    /// skipping currently-blacklisted entries for frame-polling only.
    endpoints: Vec<String>,
    /// Endpoints that have failed recently — a SKIP HINT for the poller's
    /// round-robin only; it does NOT remove them from `endpoints`. Each
    /// entry records the instant of the most recent failure; entries older
    /// than `blacklist_ttl` are eligible to be retried.
    blacklist: HashMap<String, Instant>,
    /// Endpoints that answered with this node's own identity: the mainnet
    /// archive list names every archive, this one included. They stay in
    /// `endpoints` (the directory names this node too); `next` skips them.
    own: std::collections::HashSet<String>,
    /// Endpoints that gave no answer when last tried, since an archive last
    /// served this node.
    unanswered: std::collections::HashSet<String>,
    /// Endpoints that answered with an error when last tried, since an
    /// archive last served this node.
    erring: std::collections::HashSet<String>,
    /// Every endpoint but `own` in `unanswered`: no archive answers.
    unreachable: Outage,
    /// Every endpoint but `own` in `unanswered` or `erring`, and one at least
    /// in `erring`: archives answer, and none serves this node.
    unserved: Outage,
}

/// Whether `error` is what an archive answered, so that this node's path to
/// it works, and not a failed dial, a lost connection or no answer in time.
fn is_archive_answer(error: &ArchiveClientError) -> bool {
    match error {
        ArchiveClientError::Rpc(status) => {
            !error.is_transport_failure()
                && !error.is_timeout()
                // The client's own status for a connection that is gone,
                // which carries no cause.
                && !status.message().starts_with("Service was not ready")
        }
        ArchiveClientError::FrameRefused(_) | ArchiveClientError::MissingField(_) => true,
        _ => false,
    }
}

/// [`ArchiveEndpointPool::archives`] over `endpoints`.
fn one_per_archive(endpoints: &[String]) -> Vec<String> {
    use crate::archive_client::{endpoint_failure_order, pinned_archive_peer};
    // Per archive: its endpoint on offer and when that one last failed.
    let mut chosen: Vec<(Option<quil_p2p::PeerId>, String, Option<u64>)> = Vec::new();
    for endpoint in endpoints {
        let peer = pinned_archive_peer(endpoint);
        let failed = endpoint_failure_order(endpoint);
        match peer.and_then(|peer| chosen.iter().position(|(held, ..)| *held == Some(peer))) {
            None => chosen.push((peer, endpoint.clone(), failed)),
            Some(index) => {
                let offered = &mut chosen[index];
                // An endpoint that did not fail beats one that did; of two that
                // failed, the one that failed first is retried first.
                let better = match (offered.2, failed) {
                    (Some(_), None) => true,
                    (Some(offered_at), Some(at)) => at < offered_at,
                    (None, _) => false,
                };
                if better {
                    offered.1 = endpoint.clone();
                    offered.2 = failed;
                }
            }
        }
    }
    chosen
        .into_iter()
        .map(|(_, endpoint, _)| endpoint)
        .collect()
}

impl ArchiveEndpointPool {
    /// Build a pool with the given blacklist TTL. `Duration::ZERO` disables
    /// blacklisting (see the `blacklist_ttl` field). The production default
    /// lives in `quil-config` (`EngineConfig::archive_blacklist_ttl_secs`),
    /// not here — every caller passes an explicit TTL.
    pub fn new(blacklist_ttl: Duration) -> Self {
        Self {
            inner: std::sync::Mutex::new(ArchiveEndpointPoolInner {
                endpoints: Vec::new(),
                blacklist: HashMap::new(),
                own: std::collections::HashSet::new(),
                unanswered: std::collections::HashSet::new(),
                erring: std::collections::HashSet::new(),
                unreachable: Outage::default(),
                unserved: Outage::default(),
            }),
            cursor: Mutex::new(0),
            notify: Notify::new(),
            blacklist_ttl,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ArchiveEndpointPoolInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Add an archive endpoint if it isn't already known or currently
    /// blacklisted. An endpoint whose blacklist entry has expired is
    /// accepted (the entry is dropped) — that's how recovery from a
    /// transient outage flows back through `add()` after PeerInfo
    /// re-advertises the same address.
    pub async fn add(&self, endpoint: String) {
        let mut inner = self.lock();
        if let Some(ts) = inner.blacklist.get(&endpoint) {
            if ts.elapsed() < self.blacklist_ttl {
                return;
            }
            inner.blacklist.remove(&endpoint);
        }
        if inner.endpoints.contains(&endpoint) {
            return;
        }
        info!(%endpoint, total = inner.endpoints.len() + 1, "archive endpoint added");
        inner.endpoints.push(endpoint);
        drop(inner);
        self.notify.notify_waiters();
    }

    pub async fn len(&self) -> usize {
        self.lock().endpoints.len()
    }

    /// Every known archive endpoint, each address family of an archive
    /// apart: the set callers check membership in (an endpoint
    /// [`ArchiveEndpointPool::next`] gave, the archive directory).
    pub async fn get_all(&self) -> Vec<String> {
        self.lock().endpoints.clone()
    }

    /// One endpoint per known archive, for callers that fan out to archives
    /// (submitting prover messages, picking distinct anchors): endpoints
    /// pinned to the same peer are one archive, at the place of its first
    /// endpoint. Of an archive's endpoints the first whose last connection
    /// did not fail is offered, so an archive this node reaches on one
    /// address only is sent to once, there; when all of them failed, the one
    /// that failed first is offered, so they are retried in turn.
    pub async fn archives(&self) -> Vec<String> {
        let endpoints = self.lock().endpoints.clone();
        one_per_archive(&endpoints)
    }

    /// Pick the next non-blacklisted endpoint round-robin. Returns `None` if
    /// the pool is empty. Endpoints whose blacklist entry has aged past
    /// `blacklist_ttl` are eligible again ([`Self::takes`]), so a temporarily
    /// dead archive can be retried without waiting for PeerInfo
    /// re-discovery. With a zero TTL every entry is immediately eligible,
    /// so a failed endpoint returns to rotation on the next call.
    pub async fn next(&self) -> Option<String> {
        self.pick(|ep| self.takes(ep).then_some(()))
            .await
            .map(|(ep, ())| ep)
    }

    /// The next known endpoint round-robin, including one the poller has
    /// passed over after a failed frame poll, but never this node's own.
    /// `None` only while no other archive is known. A reader that must not
    /// stall for the blacklist TTL takes this once [`Self::next`] has none.
    pub async fn any_known(&self) -> Option<String> {
        self.pick(|_| Some(())).await.map(|(ep, ())| ep)
    }

    /// The first endpoint in rotation, this node's own apart, that `take`
    /// accepts, with what it returned. Picks run one at a time, so every
    /// endpoint is offered once whoever else picks meanwhile, and what `take`
    /// reserves is taken with the pick.
    pub async fn pick<T>(&self, take: impl FnMut(&str) -> Option<T>) -> Option<(String, T)> {
        let mut cursor = self.cursor.lock().await;
        self.pick_from(&mut cursor, take)
    }

    /// [`Self::pick`], for a request that keeps its own place: from `cursor`
    /// on, whatever its value, which is then set just past the endpoint
    /// picked. The rotation is neither followed nor moved.
    pub fn pick_from<T>(
        &self,
        cursor: &mut usize,
        mut take: impl FnMut(&str) -> Option<T>,
    ) -> Option<(String, T)> {
        let endpoints = self.lock().endpoints.clone();
        let len = endpoints.len();
        for i in 0..len {
            let idx = (*cursor % len + i) % len;
            let candidate = &endpoints[idx];
            if self.lock().own.contains(candidate) {
                continue;
            }
            if let Some(taken) = take(candidate) {
                *cursor = (idx + 1) % len;
                return Some((candidate.clone(), taken));
            }
        }
        None
    }

    /// Whether [`Self::next`] hands out `endpoint` now: known, not this
    /// node's own, and no failed frame poll within [`Self::blacklist_ttl`].
    pub fn takes(&self, endpoint: &str) -> bool {
        let inner = self.lock();
        inner.endpoints.iter().any(|known| known == endpoint)
            && !inner.own.contains(endpoint)
            && inner
                .blacklist
                .get(endpoint)
                .is_none_or(|failed| failed.elapsed() >= self.blacklist_ttl)
    }

    /// `endpoint` is this node: [`Self::next`] never hands it out again.
    pub async fn mark_own(&self, endpoint: &str) {
        if self.lock().own.insert(endpoint.to_string()) {
            info!(%endpoint, "archive endpoint is this node; the poller skips it");
        }
    }

    /// Test hook: record a failed frame poll of `endpoint`, as the poller
    /// does.
    #[doc(hidden)]
    pub async fn blacklist_for_tests(&self, endpoint: &str) {
        self.blacklist(endpoint).await;
    }

    pub(crate) async fn blacklist(&self, endpoint: &str) {
        let mut inner = self.lock();
        // Record the failure so the poller's `next()` round-robin skips this
        // endpoint for frame-polling until the TTL expires. Do NOT remove it
        // from `endpoints`: it stays in the consensus fan-out set (`get_all`)
        // and is never pruned — a transient poll failure must not drop a
        // committee member from consensus delivery.
        inner.blacklist.insert(endpoint.to_string(), Instant::now());
        debug!(%endpoint, "blacklisted archive endpoint");
    }

    /// `endpoint` could not be dialed or did not serve its head: `error`, or
    /// `None` for no answer in time. Once each known endpoint but this
    /// node's own has failed since an archive last served it, the node
    /// reaches none, or, when one of them answered with an error, is served
    /// by none: each is logged when it begins and at most every
    /// [`OUTAGE_LOG_EVERY`] while it lasts. One archive's failures are logged
    /// where it is dialed.
    pub fn note_unanswered(&self, endpoint: &str, error: Option<&ArchiveClientError>) {
        let answered = error.is_some_and(is_archive_answer);
        let (endpoints, erring, reached, event) = {
            let mut guard = self.lock();
            let inner = &mut *guard;
            let now = Instant::now();
            let reached = if answered {
                inner.unanswered.remove(endpoint);
                inner.erring.insert(endpoint.to_string());
                inner.unreachable.observe(now, true)
            } else {
                inner.erring.remove(endpoint);
                inner.unanswered.insert(endpoint.to_string());
                None
            };
            let others = inner.endpoints.iter().filter(|e| !inner.own.contains(*e));
            let (mut known, mut unanswered, mut erring) = (0usize, 0usize, 0usize);
            for other in others {
                known += 1;
                unanswered += usize::from(inner.unanswered.contains(other));
                erring += usize::from(inner.erring.contains(other));
            }
            let event = if unanswered + erring < known {
                None
            } else if erring == 0 {
                inner.unserved.observe(now, true);
                inner.unreachable.observe(now, false)
            } else if answered {
                inner.unserved.observe(now, false)
            } else {
                // Logged with an archive's own error, when one is next asked.
                None
            };
            (known, erring, reached, event)
        };
        if let Some(OutageEvent::Ended { secs, failures }) = reached {
            info!(%endpoint, secs, failures, "an archive answers this node again");
        }
        let (secs, failures) = match event {
            Some(OutageEvent::Began) => (0, 1),
            Some(OutageEvent::Continues { secs, failures }) => (secs, failures),
            Some(OutageEvent::Ended { .. }) | None => return,
        };
        let (error, cause) = error.map_or_else(
            || ("no answer in time".to_string(), String::new()),
            |e| (e.to_string(), error_chain(e)),
        );
        if answered {
            warn!(
                scope = "peer",
                endpoints,
                answering_with_errors = erring,
                secs,
                failures,
                %endpoint,
                error,
                cause,
                repeats_every_s = OUTAGE_LOG_EVERY.as_secs(),
                action = "this node reaches the archives that answer, so its network is not \
                          the cause; the error is theirs to fix unless it names this node's \
                          key or request. Expected for a while when archives restart. \
                          Retried until an archive serves its head, which is logged",
                "no known archive serves this node: those that answer return errors"
            );
            return;
        }
        warn!(
            scope = "local",
            endpoints,
            secs,
            failures,
            %endpoint,
            error,
            cause,
            repeats_every_s = OUTAGE_LOG_EVERY.as_secs(),
            action = "if other nodes reach the archives, check this node's outbound TCP \
                      connections (port 8340 unless an endpoint names another), firewall, DNS \
                      and route; expected for a moment while the host's network starts. \
                      Retried until an archive answers, which is logged",
            "no known archive answers this node: each one failed when last tried"
        );
    }

    /// An archive served this node: the end of what
    /// [`Self::note_unanswered`] logs.
    pub fn note_answered(&self, endpoint: &str) {
        let (reached, served) = {
            let mut inner = self.lock();
            let now = Instant::now();
            inner.unanswered.clear();
            inner.erring.clear();
            (
                inner.unreachable.observe(now, true),
                inner.unserved.observe(now, true),
            )
        };
        if let Some(OutageEvent::Ended { secs, failures }) = reached {
            info!(%endpoint, secs, failures, "an archive answers this node again");
        }
        if let Some(OutageEvent::Ended { secs, failures }) = served {
            info!(%endpoint, secs, failures, "an archive serves this node again");
        }
    }

    /// Wait until at least one endpoint is available. Used at startup so the
    /// poller can block instead of spinning until PeerInfo discovery feeds
    /// it — and by the far-behind state-jump (in `quil-node`) so it never
    /// no-ops on an empty pool during early-boot discovery.
    pub async fn wait_nonempty(&self, cancel: &CancellationToken) {
        loop {
            if self.len().await > 0 {
                return;
            }
            tokio::select! {
                _ = self.notify.notified() => {}
                _ = cancel.cancelled() => return,
            }
        }
    }
}

/// Callback invoked for each frame after it's stored. The poller
/// calls this with the `GlobalFrame` proto — wiring the execution
/// pipeline in here enables a read-only node to process frames as
/// they arrive.
pub type OnFrameCallback = Arc<dyn Fn(&GlobalFrame) + Send + Sync>;

/// Validates a frame BEFORE it is persisted. Returns `true` to accept
/// (store + fire `on_frame`), `false` to drop. Wired from the node's
/// genesis-prover allowlist + VDF/BLS `GlobalFrameVerifier` so the
/// archive-poll path gates identically to the gossip `GLOBAL_FRAME`
/// handler — a forged frame served by a peer archive is dropped, never
/// stored and never fired to `on_frame`. `None` disables the gate
/// (e.g. a trusted/test caller).
pub type FrameValidator = Arc<dyn Fn(&GlobalFrame) -> bool + Send + Sync>;

/// Optional durable store for validated frames, tried before the canonical
/// `put_global_frame`. It receives a certified frame preceded by the
/// uncertified ancestors it links down to (see [`FrameCertified`]), lowest
/// first. True when it took all of them (an archive keeps them as candidates
/// for publication together with their execution state); false stores them
/// canonically as before. `on_frame` fires either way.
pub type FrameStoreHook = Arc<dyn Fn(&[GlobalFrame]) -> bool + Send + Sync>;

/// Whether a validated frame carries its own finalization certificate.
///
/// Validation (VDF, genesis-prover allowlist, a certificate when present) does
/// not establish that a frame was finalized: the VDF is publicly computable, the
/// allowlist names an unsigned header field, and a proposal from a view that was
/// then nullified passes it. A frame with no certificate of its own is on the
/// finalized chain only if a certified frame links down to it by parent
/// selector, as Simplex finalizes ancestors through a descendant. With this set,
/// the poller holds such a frame and stores it only once a certified frame it
/// stores links to it.
pub type FrameCertified = Arc<dyn Fn(&GlobalFrame) -> bool + Send + Sync>;

/// Whether the canonical record already holds a frame's block, so storing
/// it changes nothing but the store's sequence. The node's poller runs
/// [`GlobalFrameVerifier::holds_global_block`].
pub(crate) type BlockHeld = Arc<dyn Fn(&RocksClockStore, &GlobalFrame) -> bool + Send + Sync>;

/// Uncertified frames held per poller at most; the lowest go first.
const MAX_HELD_UNCERTIFIED: usize = 256;

/// Bytes the uncertified frames a poller holds may take decoded: 128 MiB,
/// eight times the largest encoding a committee proposes. The lowest go
/// first; the highest is kept whatever it takes, as a certified frame links to
/// it next and it would else never be stored. One frame can take more alone:
/// a fetched one is bounded by its encoding, not by what it takes decoded.
const MAX_HELD_UNCERTIFIED_BYTES: u64 = 128 << 20;

/// The validated frames without a certificate a poller holds until a
/// certified frame links down to them. A frame let go leaves a gap in the
/// record, which the backfill fills.
#[derive(Default)]
struct HeldUncertified {
    /// Each frame with the bytes it takes decoded.
    frames: std::collections::BTreeMap<u64, (GlobalFrame, u64)>,
    bytes: u64,
}

impl HeldUncertified {
    /// Holds `frame`, letting the lowest go past either bound.
    fn hold(&mut self, number: u64, frame: GlobalFrame) {
        self.remove(number);
        let bytes = quil_engine::frame_bound::decoded_global_frame(&frame);
        self.bytes = self.bytes.saturating_add(bytes);
        self.frames.insert(number, (frame, bytes));
        while self.frames.len() > MAX_HELD_UNCERTIFIED
            || (self.bytes > MAX_HELD_UNCERTIFIED_BYTES && self.frames.len() > 1)
        {
            let Some((dropped, (_, bytes))) = self.frames.pop_first() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(bytes);
            let reason = "uncertified GLOBAL frames past what the poller holds";
            if let Some(attempts) = quil_engine::bounded_warn::due(reason, &[], &[]) {
                warn!(
                    attempts,
                    dropped,
                    held = self.frames.len(),
                    held_bytes = self.bytes,
                    until = "a certified frame links to the held ones; the backfill \
                             fetches the dropped",
                    "{reason}; the lowest is dropped"
                );
            }
        }
    }

    fn get(&self, number: u64) -> Option<&GlobalFrame> {
        self.frames.get(&number).map(|(frame, _)| frame)
    }

    fn remove(&mut self, number: u64) -> Option<GlobalFrame> {
        let (frame, bytes) = self.frames.remove(&number)?;
        self.bytes = self.bytes.saturating_sub(bytes);
        Some(frame)
    }

    /// Drops the frames at or below `number`.
    fn drop_through(&mut self, number: u64) {
        self.frames.retain(|&held, _| held > number);
        self.bytes = self.frames.values().map(|(_, bytes)| bytes).sum();
    }
}

/// Time [`store_chain`] spent persisting frames and in `on_frame`.
#[derive(Default)]
struct StoreTiming {
    store: Duration,
    on_frame: Duration,
    /// The highest frame [`store_chain`] wrote canonically, if any.
    written: Option<u64>,
}

/// The duty of storing a catch-up poll's fetched frames canonically.
const CATCHUP_FRAME_STORE: &str = "store catch-up GLOBAL frame";
/// The duty of storing a head poll's frame canonically.
const HEAD_FRAME_STORE: &str = "store polled head GLOBAL frame";

/// [`store_chain`] for `duty` at `frame`, its outcome logged bounded: a store
/// that refuses writes fails every polled frame. A write ends the condition
/// at the highest frame it wrote; a chain the hook took, or that the clock
/// already held, ends nothing. None when the chain failed.
fn store_chain_noted(
    duty: &'static str,
    frame: u64,
    config: &ArchivePollerConfig,
    block_held: &BlockHeld,
    clock_store: &RocksClockStore,
    chain: &[GlobalFrame],
) -> Option<StoreTiming> {
    match store_chain(config, block_held, clock_store, chain) {
        Ok(stored) => {
            if let Some(written) = stored.written {
                quil_engine::bounded_warn::note_retry::<quil_types::error::QuilError>(
                    duty, written, None,
                );
            }
            Some(stored)
        }
        Err(error) => {
            quil_engine::bounded_warn::note_retry(duty, frame, Some(&error));
            None
        }
    }
}

/// Store an admitted chain (lowest first) through the store hook, else
/// canonically unless the record already `held` the frame's block, and fire
/// `on_frame` for each stored frame in order. A failed canonical write stops
/// at that frame, so no later frame is stored above it.
fn store_chain(
    config: &ArchivePollerConfig,
    block_held: &BlockHeld,
    clock_store: &RocksClockStore,
    chain: &[GlobalFrame],
) -> quil_types::error::Result<StoreTiming> {
    let mut timing = StoreTiming::default();
    if chain.is_empty() {
        return Ok(timing);
    }
    let started = Instant::now();
    let taken = {
        let _store = probe::section(ProbeSection::GlobalFrameStore);
        config.store_hook.as_ref().is_some_and(|store| store(chain))
    };
    timing.store += started.elapsed();
    for frame in chain {
        let started = Instant::now();
        if !taken {
            let _store = probe::section(ProbeSection::GlobalFrameStore);
            if !block_held(clock_store, frame) {
                clock_store
                    .put_global_frame(frame, None)
                    .map_err(quil_store::StoreFrameError::into_failure)?;
                timing.written = frame.header.as_ref().map(|h| h.frame_number);
            }
        }
        timing.store += started.elapsed();
        let started = Instant::now();
        fire_on_frame(config, frame);
        timing.on_frame += started.elapsed();
    }
    Ok(timing)
}

/// Fire `on_frame` for `frame`, first raising the head target to the
/// newest frame gossip has validated and stored, so a frame the tick
/// replays behind that head never reads as the head.
fn fire_on_frame(config: &ArchivePollerConfig, frame: &GlobalFrame) {
    let Some(ref cb) = config.on_frame else {
        return;
    };
    if let (Some(target), Some(gossip)) = (
        config.head_target.as_ref(),
        config.gossip_freshness.as_ref(),
    ) {
        target.fetch_max(gossip.head(), std::sync::atomic::Ordering::Relaxed);
    }
    cb(frame);
}

/// Work after a fetch slower than this is logged by step. Between two
/// fetches on one connection the poller spent 25-30 s (2026-10-03), long
/// enough for the archive to close the idle connection.
const SLOW_FRAME_PROCESSING: Duration = Duration::from_secs(1);

fn log_slow_processing(
    addr: &str,
    frame: u64,
    validate: Duration,
    admit: Duration,
    stored: &StoreTiming,
    total: Duration,
) {
    if total >= SLOW_FRAME_PROCESSING {
        let ms = |d: Duration| d.as_millis() as u64;
        info!(
            addr,
            frame,
            total_ms = ms(total),
            validate_ms = ms(validate),
            admit_ms = ms(admit),
            store_ms = ms(stored.store),
            on_frame_ms = ms(stored.on_frame),
            "slow archive frame processing"
        );
    }
}

/// Ask `client` for frame `number`, or for the head (`0`), whole only when
/// it is newer than `newer_than`.
async fn request_frame<S: PollerFrameSource>(
    client: &mut S,
    number: u64,
    newer_than: u64,
) -> Result<GlobalFrame, ArchiveClientError> {
    if number == 0 {
        client.get_global_head(newer_than).await
    } else {
        client.get_global_frame(number).await
    }
}

/// Fetch frame `number` (0: the head, whole only when newer than
/// `newer_than`, which a numbered frame ignores). An archive closes a
/// connection its client leaves idle; a request that finds its connection
/// gone goes once more on a fresh connection to the same archive instead of
/// counting against it.
async fn fetch_frame<S, F, C>(
    client: &mut S,
    addr: &str,
    number: u64,
    newer_than: u64,
    connect: &C,
    call_timeout: Duration,
    connection: &mut ConnectionTraffic,
) -> Result<Result<GlobalFrame, ArchiveClientError>, tokio::time::error::Elapsed>
where
    S: PollerFrameSource,
    C: Fn(String) -> F,
    F: std::future::Future<Output = Result<S, ArchiveClientError>>,
{
    let started = Instant::now();
    let mut result =
        tokio::time::timeout(call_timeout, request_frame(client, number, newer_than)).await;
    if let Ok(Err(error)) = &result {
        if error.is_transport_failure() {
            info!(
                addr,
                frame = number,
                cause = %error_chain(error),
                connection_age_ms = connection.age_ms(),
                fetched_on_connection = connection.frames,
                "archive connection gone under the poller; reconnecting"
            );
            probe::step(ProbeSection::PollerReconnect);
            let Ok(fresh) = connect(addr.to_owned()).await else {
                return result;
            };
            *client = fresh;
            *connection = ConnectionTraffic::new();
            probe::step(ProbeSection::PollerRefetch);
            let started = Instant::now();
            result =
                tokio::time::timeout(call_timeout, request_frame(client, number, newer_than)).await;
            if let Ok(Ok(frame)) = &result {
                connection.fetched(addr, number, frame, started);
            }
            return result;
        }
    }
    if let Ok(Ok(frame)) = &result {
        connection.fetched(addr, number, frame, started);
    }
    result
}

fn frame_identity(frame: &GlobalFrame) -> Option<[u8; 32]> {
    quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref()?.output).ok()
}

/// What the poller's gates say of a frame.
struct Judged {
    valid: bool,
    /// Time from `began` to `valid`, the wait for a thread included.
    validated: Duration,
    /// Whether the valid frame certifies itself; `None` without a
    /// certification predicate.
    certified: Option<bool>,
}

/// `frame` and what the configured gates say of it, from a blocking thread:
/// they verify its VDF and its certificate.
async fn judge_frame(
    config: &ArchivePollerConfig,
    frame: GlobalFrame,
    began: Instant,
) -> (GlobalFrame, Judged) {
    let (validate, certified) = (
        config.frame_validator.clone(),
        config.frame_certified.clone(),
    );
    checked(frame, move |frame| {
        let valid = validate.is_none_or(|validate| validate(frame));
        let validated = began.elapsed();
        Judged {
            valid,
            validated,
            certified: certified
                .filter(|_| valid)
                .map(|certified| certified(frame)),
        }
    })
    .await
}

/// What to store now for a validated `frame`, lowest first: nothing while it is
/// not `certified` (it is held), else the held ancestors it links down to by parent
/// selector and then the frame. Held frames at or below a certified frame that
/// it does not link to are dropped: they are not on its chain. Without a
/// certification predicate (`None`) every frame is stored.
fn admit_frame(
    certified: Option<bool>,
    held: &mut HeldUncertified,
    frame: GlobalFrame,
) -> Vec<GlobalFrame> {
    let Some(certified) = certified else {
        return vec![frame];
    };
    let Some(number) = frame.header.as_ref().map(|h| h.frame_number) else {
        return Vec::new();
    };
    if !certified {
        held.hold(number, frame);
        return Vec::new();
    }
    let mut chain = Vec::new();
    let mut selector = frame
        .header
        .as_ref()
        .map(|h| h.parent_selector.clone())
        .unwrap_or_default();
    let mut below = number;
    while let Some(parent_number) = below.checked_sub(1) {
        let links = held
            .get(parent_number)
            .and_then(frame_identity)
            .is_some_and(|identity| identity.as_slice() == selector.as_slice());
        if !links {
            break;
        }
        let parent = held.remove(parent_number).expect("checked above");
        selector = parent
            .header
            .as_ref()
            .map(|h| h.parent_selector.clone())
            .unwrap_or_default();
        chain.push(parent);
        below = parent_number;
    }
    held.drop_through(number);
    chain.reverse();
    chain.push(frame);
    chain
}

/// Async hook the poller invokes when a NON-ARCHIVE node finds itself far behind
/// an endpoint's head at RUNTIME (gap ≥ [`STATE_JUMP_RUNTIME_GAP`]). The argument
/// is the network head just observed; the hook runs a best-effort state-jump
/// (hypersync to a recent target) and returns the synced frame number, or `None`
/// if no jump completed. On `Some(n)` the poller fast-forwards `last_frame` to `n`
/// instead of forward-filling (and re-materializing) the whole gap. Boot-time
/// far-behind is handled separately by [`ArchivePollerConfig::startup_barrier`].
pub type FarBehindJump = Arc<
    dyn Fn(
            u64,
            CancellationToken,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<u64>> + Send>>
        + Send
        + Sync,
>;

/// Runtime far-behind threshold: when a non-archive poller sees an endpoint whose
/// head is at least this many frames beyond the poller's `last_frame` MID-RUN, it
/// invokes [`FarBehindJump`] to snapshot-jump near head rather than forward-fill
/// the entire gap. Set comfortably above `STATE_JUMP_MIN_GAP` (the boot gate) so
/// normal small lag never triggers a jump — and a jump lands near head, so the
/// post-jump gap is small and cannot immediately re-trigger.
pub const STATE_JUMP_RUNTIME_GAP: u64 = 2_000;

/// Shared "gossip is delivering the head" signal, written by the gossip
/// `GLOBAL_FRAME` receive path and read by the poller.
///
/// Once regular nodes subscribe to the `GLOBAL_FRAME` gossip topic, finalized
/// frames arrive over the mesh — the same frames the RPC poller fetches. When
/// gossip keeps the head current, the poller's per-second `GetGlobalFrame(0)`
/// call is pure redundant RPC. This tracker lets the poller *back off* while
/// gossip is fresh and resume polling (as a gap-filler) only when the mesh goes
/// quiet, which is the whole point of the gossip-for-global-frames path.
///
/// Non-archive only: archives forward-fill contiguous history and cannot trust
/// unordered/lossy gossip to fill gaps, so their poller ignores this signal.
pub struct GossipFreshness {
    base: Instant,
    /// Millis-since-`base` of the last gossip-delivered frame; 0 = none yet.
    last_millis: std::sync::atomic::AtomicU64,
    /// Highest frame number seen over gossip.
    last_frame: std::sync::atomic::AtomicU64,
    /// Highest global head advertised by a signed, genesis-verified archive
    /// PeerInfo. This is an AUTHENTICATED "network head" hint (PeerInfo is signed
    /// by the archive) that lets the poller answer "am I behind?" for free — the
    /// reconcile only re-pulls when an archive advertises a head above ours,
    /// instead of fetching a full head frame over RPC every interval. 0 = none
    /// seen yet (⇒ don't trust it; fall back to an RPC head-poll).
    network_head: std::sync::atomic::AtomicU64,
}

impl GossipFreshness {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            base: Instant::now(),
            last_millis: std::sync::atomic::AtomicU64::new(0),
            last_frame: std::sync::atomic::AtomicU64::new(0),
            network_head: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Record that a frame was just delivered over gossip. Called from the
    /// `GLOBAL_FRAME` receive path after a successful store.
    ///
    /// Freshness tracks head ADVANCEMENT, not mere arrival: we only refresh the
    /// timestamp when this frame raises the gossip head. Otherwise an attacker
    /// re-broadcasting a single valid, already-finalized OLD frame could keep
    /// `fresh_within` permanently true without the head moving — pinning the
    /// poller in its gossip-paused branch and (combined with a stale
    /// `network_head` under eclipse) suppressing the RPC reconcile indefinitely.
    /// Tying freshness to advancement means a stalled/replayed head lets
    /// `fresh_within` lapse after the window, and the poller falls back to RPC.
    pub fn stamp(&self, frame_number: u64) {
        let prev = self
            .last_frame
            .fetch_max(frame_number, std::sync::atomic::Ordering::Relaxed);
        if frame_number > prev {
            // Store 1-based millis so a stamp at elapsed==0 is distinguishable
            // from the "never stamped" sentinel (0).
            self.last_millis.store(
                (self.base.elapsed().as_millis() as u64).saturating_add(1),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
    }

    /// Highest frame number ever delivered over gossip.
    pub fn head(&self) -> u64 {
        self.last_frame.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Record a network head advertised by a signed, genesis-verified archive
    /// PeerInfo. Called from the PeerInfo receive path.
    pub fn note_network_head(&self, frame_number: u64) {
        self.network_head
            .fetch_max(frame_number, std::sync::atomic::Ordering::Relaxed);
    }

    /// Highest authenticated network head seen via archive PeerInfo (0 = none).
    pub fn network_head(&self) -> u64 {
        self.network_head.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// True if a gossip frame landed within the last `window`.
    pub fn fresh_within(&self, window: Duration) -> bool {
        let last = self.last_millis.load(std::sync::atomic::Ordering::Relaxed);
        if last == 0 {
            return false; // never stamped
        }
        let last = last - 1; // undo the 1-based offset from `stamp`
        let now = self.base.elapsed().as_millis() as u64;
        now.saturating_sub(last) < window.as_millis() as u64
    }
}

/// Poller configuration. Defaults match Go's `pollFramesFromArchive`.
pub struct ArchivePollerConfig {
    pub poll_interval: Duration,
    pub call_timeout: Duration,
    /// When set (non-archive nodes), the poller skips its RPC head-fetch while
    /// gossip is keeping the head fresh, polling only as a gap-filler when the
    /// mesh goes quiet — plus a periodic reconcile poll as a safety net. `None`
    /// (the default / archives) → always poll.
    pub gossip_freshness: Option<Arc<GossipFreshness>>,
    /// Optional callback fired for each frame after storage.
    pub on_frame: Option<OnFrameCallback>,
    /// Optional genesis-prover + VDF/BLS gate applied to every frame
    /// BEFORE it is stored. Frames failing this check are dropped
    /// (not stored, `on_frame` not fired), mirroring the gossip
    /// `GLOBAL_FRAME` handler's drop-before-store semantics.
    pub frame_validator: Option<FrameValidator>,
    /// See [`FrameStoreHook`]. `None` always stores canonically.
    pub store_hook: Option<FrameStoreHook>,
    /// See [`FrameCertified`]. `None` stores every validated frame.
    pub frame_certified: Option<FrameCertified>,
    /// When true, the poller forward-fills every missed frame
    /// between the previously-seen head and the current head — the
    /// archive case where retaining full history is the point.
    /// When false (typical operator), the poller jumps straight to
    /// `head` on each tick: catching up on hundreds of thousands of
    /// genesis-to-tip frames just to start processing the latest
    /// state is wasted bandwidth, and the prover-tree sync provides
    /// the registry view we actually need.
    pub forward_fill: bool,
    /// Optional one-shot barrier the poller awaits (after endpoint discovery,
    /// before reading its starting cursor). Used by the far-behind archive
    /// state-jump: the jump fast-forwards the clock head, and the poller must
    /// not read its `last_frame` — nor start forward-filling — until the jump
    /// has committed, or it would replay (re-materialize) frames the jump
    /// already synced. `None` = no wait.
    pub startup_barrier: Option<tokio::sync::oneshot::Receiver<()>>,
    /// Optional runtime far-behind rescue (non-archive). When the poller falls
    /// ≥ [`STATE_JUMP_RUNTIME_GAP`] behind an endpoint's head AFTER startup, it
    /// invokes this hook to snapshot-jump near head instead of forward-filling
    /// the whole gap. `None` (default / archives) → always forward-fill. See
    /// [`FarBehindJump`].
    pub far_behind_jump: Option<FarBehindJump>,
    /// Set to the head each tick catches up to before `on_frame` fires for
    /// its frames, so `on_frame` can tell a backlog frame from the head.
    /// Stored at each tick, then raised before each frame to a newer head
    /// gossip delivered meanwhile: one tick's fill can run for minutes
    /// while GLOBAL moves on (18 min and 84 frames after a restart,
    /// 2026-11-13). With gossip quiet too, a fill older than
    /// `HEAD_POLL_STALE_AFTER` polls the head again before its last frames.
    pub head_target: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// Set where GLOBAL may be followed by header. While this node is off the
    /// GLOBAL topic the stored headers count as the frames gossip delivered,
    /// so the head is asked for whole only above them.
    pub header_follow: Option<Arc<crate::header_follow::HeaderFollow>>,
    /// Set while GLOBAL proposals and votes wait for a certified frame this
    /// node has not published: a poll that found nothing new is then followed
    /// by one of the next endpoint, without its backoff, at most one every
    /// [`POKED_POLL_FLOOR`]. `None` never cuts a backoff short.
    pub poke: Option<Arc<PollerPoke>>,
}

impl Default for ArchivePollerConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(1),
            call_timeout: Duration::from_secs(30),
            gossip_freshness: None,
            on_frame: None,
            frame_validator: None,
            store_hook: None,
            frame_certified: None,
            forward_fill: false,
            startup_barrier: None,
            far_behind_jump: None,
            head_target: None,
            header_follow: None,
            poke: None,
        }
    }
}

/// The least time between two polls made for a poke. The poke is set again at
/// every recheck of a waiting proposal or vote, each 0.2 to 1 s, and each poll
/// made for it dials another archive and fetches its head: without a floor a
/// wait that polling cannot end would dial the committee once a second for as
/// long as it lasts. At 2 s a vote's 20 s of patience still sees about ten
/// polls, each other archive of a small committee asked several times, where
/// the 5 s backoff allows four, all of one or two archives.
const POKED_POLL_FLOOR: Duration = Duration::from_secs(2);

/// Wait out `backoff`, or until `poke` is set and [`POKED_POLL_FLOOR`] passed
/// since `poked`, the last time a poke ended a backoff: `true`, the poke taken,
/// when it did. Without a poke set a backoff is what it was.
async fn back_off(
    backoff: Duration,
    poke: Option<&PollerPoke>,
    poked: &mut Option<tokio::time::Instant>,
) -> bool {
    let set = async {
        let Some(poke) = poke else {
            return std::future::pending().await;
        };
        poke.wait().await;
        if let Some(last) = *poked {
            tokio::time::sleep_until(last + POKED_POLL_FLOOR).await;
        }
        poke.take()
    };
    tokio::select! {
        taken = set => {
            *poked = Some(tokio::time::Instant::now());
            taken
        }
        _ = tokio::time::sleep(backoff) => false,
    }
}

/// Age at which the head a fill is catching up to is polled again before the
/// fill's last frames: about one GLOBAL frame, the lag `on_frame` still takes
/// for the head.
const HEAD_POLL_STALE_AFTER: Duration = Duration::from_secs(10);

/// Whether `on_frame` would take `frame` for the head while `head` is the
/// newest known: it is the head or the frame below it.
fn reads_as_head(frame: u64, head: u64) -> bool {
    frame.saturating_add(1) >= head
}

/// Whether `frame` would read as the head although the head polled at
/// `polled`, numbered `head`, is too old to say so. Gossip raises that head
/// meanwhile, unless it is quiet; never `network_head`, which one archive's
/// PeerInfo sets for good. Archives have no gossip signal and plan nothing at
/// the head.
fn polled_head_is_stale(
    gossip: Option<&GossipFreshness>,
    frame: u64,
    head: u64,
    polled: tokio::time::Instant,
) -> bool {
    gossip.is_some_and(|gossip| reads_as_head(frame, head.max(gossip.head())))
        && polled.elapsed() >= HEAD_POLL_STALE_AFTER
}

/// How long after its last new frame gossip still carries the head.
const GOSSIP_FRESH_WINDOW: Duration = Duration::from_secs(30);
/// How often the frames gossip stored are handed on while it does.
const GOSSIP_IDLE_BACKOFF: Duration = Duration::from_secs(5);

/// Hands on the contiguous frames above `last_frame` that gossip stored, up
/// to its head, as the RPC path would but without a network round-trip.
/// False when it stopped below that head: at a frame gossip missed, or
/// because gossip went quiet and its head may be old, so that an archive's is
/// polled before the frames that would read as the head.
fn follow_gossip(
    config: &ArchivePollerConfig,
    clock_store: &RocksClockStore,
    gossip: &GossipFreshness,
    last_frame: &mut u64,
) -> bool {
    probe::step(ProbeSection::PollerGossipFollow);
    let target = gossip.head();
    if let Some(head_target) = config.head_target.as_ref() {
        head_target.store(target, std::sync::atomic::Ordering::Relaxed);
    }
    while *last_frame < target {
        // Each executed frame is progress.
        probe::beat();
        probe::step(ProbeSection::PollerGossipFollow);
        let next = *last_frame + 1;
        if reads_as_head(next, gossip.head()) && !gossip.fresh_within(GOSSIP_FRESH_WINDOW) {
            return false;
        }
        let Ok(frame) = clock_store.get_global_frame(next) else {
            return false;
        };
        fire_on_frame(config, &frame);
        *last_frame = next;
    }
    true
}

/// Waits for `work`, a dial or a head fetch in `step`, handing on the frames
/// gossip stores meanwhile: an archive that does not answer holds it for as
/// long as its timeout.
async fn following_gossip<T>(
    config: &ArchivePollerConfig,
    clock_store: &RocksClockStore,
    last_frame: &mut u64,
    step: ProbeSection,
    work: impl std::future::Future<Output = T>,
) -> T {
    probe::step(step);
    let Some(gossip) = config.gossip_freshness.as_ref() else {
        return work.await;
    };
    tokio::pin!(work);
    loop {
        tokio::select! {
            biased;
            done = &mut work => return done,
            _ = tokio::time::sleep(GOSSIP_IDLE_BACKOFF) => {
                if gossip.fresh_within(GOSSIP_FRESH_WINDOW) {
                    follow_gossip(config, clock_store, gossip, last_frame);
                    probe::step(step);
                }
            }
        }
    }
}

/// When the poller last heard from an archive, and the round of dials a due
/// head poll opens. The round ends when an archive answers or no known
/// endpoint is left that it has not tried; the next poll is due an interval
/// after that. An endpoint the pool learns meanwhile joins the round, and one
/// found to be this node's own leaves it.
struct Reconcile {
    /// The end of the last round, answer, or poll PeerInfo made needless.
    last_poll: tokio::time::Instant,
    /// The end of the last round or answer.
    last_rpc: tokio::time::Instant,
    /// The endpoints the open round has tried.
    tried: Option<std::collections::HashSet<String>>,
}

impl Reconcile {
    fn is_open(&self) -> bool {
        self.tried.is_some()
    }

    fn open(&mut self) {
        self.tried.get_or_insert_default();
    }

    fn note_tried(&mut self, endpoint: &str) {
        if let Some(tried) = self.tried.as_mut() {
            tried.insert(endpoint.to_string());
        }
    }

    /// An archive answered, or the open round has none left to try.
    fn end(&mut self) {
        self.tried = None;
        self.last_poll = tokio::time::Instant::now();
        self.last_rpc = self.last_poll;
    }

    /// The next endpoint to dial. An open round skips those it has tried,
    /// and, as any poll does, those that failed within the blacklist TTL.
    async fn next(&self, pool: &ArchiveEndpointPool) -> Option<String> {
        let Some(tried) = self.tried.as_ref() else {
            return pool.next().await;
        };
        pool.pick(|ep| (!tried.contains(ep) && pool.takes(ep)).then_some(()))
            .await
            .map(|(ep, ())| ep)
    }
}

/// Whether the forward-fill fetches every frame between the local head and
/// `head`. A store holding only genesis fills from frame 1: an archive that
/// started as frame 1 was finalized stored frame 2 first, never fetched 1,
/// and could execute nothing until it was restarted. A store with no record
/// at all is the far-behind state-jump's to fill.
fn forward_fill_due(last_frame: u64, has_genesis: bool, head: u64) -> bool {
    (last_frame > 0 || has_genesis) && head > last_frame + 1
}

/// The single fetch surface [`run_archive_poller`] needs from its remote
/// source: `GetGlobalFrame(n)`, and the head, whole only if newer. Extracted
/// from [`ArchiveClient`] so tests can inject an in-process fake source and
/// drive the poller loop deterministically (see the `forward_fill_tests`
/// tests); production goes through the impl below over the real mTLS client.
#[tonic::async_trait]
pub(crate) trait PollerFrameSource: Send {
    async fn get_global_frame(
        &mut self,
        frame_number: u64,
    ) -> Result<GlobalFrame, ArchiveClientError>;

    /// The latest frame: whole when it is numbered above `newer_than`, else
    /// possibly its header alone (a server predating the request sends it
    /// whole).
    async fn get_global_head(&mut self, newer_than: u64)
        -> Result<GlobalFrame, ArchiveClientError>;
}

#[tonic::async_trait]
impl PollerFrameSource for ArchiveClient {
    async fn get_global_frame(
        &mut self,
        frame_number: u64,
    ) -> Result<GlobalFrame, ArchiveClientError> {
        ArchiveClient::get_global_frame(self, frame_number).await
    }

    async fn get_global_head(
        &mut self,
        newer_than: u64,
    ) -> Result<GlobalFrame, ArchiveClientError> {
        ArchiveClient::get_global_head(self, newer_than).await
    }
}

/// The head this node followed by header while it is off the GLOBAL topic, 0
/// on it: its record is stored, so an archive need not send it whole.
pub(crate) fn followed_head(config: &ArchivePollerConfig) -> u64 {
    config
        .header_follow
        .as_ref()
        .filter(|follow| follow.off_topic())
        .and(config.gossip_freshness.as_ref())
        .map_or(0, |gossip| gossip.head())
}

/// The poller's held check: the canonical record holds a fetched frame's
/// block as `verifier` judges it ([`GlobalFrameVerifier::holds_global_block`]).
pub(crate) fn verifier_block_held(verifier: Arc<GlobalFrameVerifier>) -> BlockHeld {
    Arc::new(move |clock, frame| verifier.holds_global_block(clock, frame))
}

/// Long-running task that polls a chosen archive endpoint for the current
/// head, and forward-fills any gap from the previously seen head. The
/// returned future runs until `cancel` fires; callers register it with
/// their supervisor (e.g. `sup.spawn(...)`) so a panic propagates. A fetched
/// frame whose block the canonical record already holds is not written
/// again ([`GlobalFrameVerifier::holds_global_block`] over `verifier`).
pub async fn run_archive_poller(
    pool: Arc<ArchiveEndpointPool>,
    clock_store: Arc<RocksClockStore>,
    falcon_signing_key: Vec<u8>,
    config: ArchivePollerConfig,
    verifier: Arc<GlobalFrameVerifier>,
    cancel: CancellationToken,
) {
    run_archive_poller_with_connector(
        pool,
        clock_store,
        config,
        verifier_block_held(verifier),
        cancel,
        move |addr: String| {
            let key = falcon_signing_key.clone();
            async move { ArchiveClient::connect_archive(&addr, &key).await }
        },
    )
    .await
}

/// The highest stored GLOBAL frame, 0 for a fresh store: what a poller goes on
/// from. A failed read is read again, a warning with it at most once a minute:
/// taken for a fresh store, every frame would be fetched from the first.
/// `None` once cancelled.
pub(crate) async fn stored_head(
    clock_store: &RocksClockStore,
    cancel: &CancellationToken,
) -> Option<u64> {
    const RETRY: Duration = Duration::from_secs(1);
    let mut attempts = 0u64;
    loop {
        let error = match clock_store.latest_frame_number() {
            Ok(head) => return Some(head.unwrap_or(0)),
            Err(error) => error,
        };
        if attempts.is_multiple_of(60) {
            warn!(
                %error,
                attempts = attempts + 1,
                scope = "this node",
                action = "none: it is read again every second; if it repeats, check this node's disk",
                "archive poller: this node's latest GLOBAL frame number could not be read; no \
                 frame is fetched until it is"
            );
        }
        attempts += 1;
        tokio::select! {
            _ = cancel.cancelled() => return None,
            _ = tokio::time::sleep(RETRY) => {}
        }
    }
}

/// Generic core of [`run_archive_poller`]: identical loop, with the remote
/// source injectable via `connect` (production passes a closure over
/// `ArchiveClient::connect_archive`; tests pass an in-process fake). Kept
/// crate-private — the mTLS wrapper above is the public entry point.
pub(crate) async fn run_archive_poller_with_connector<S, F, C>(
    pool: Arc<ArchiveEndpointPool>,
    clock_store: Arc<RocksClockStore>,
    mut config: ArchivePollerConfig,
    block_held: BlockHeld,
    cancel: CancellationToken,
    connect: C,
) where
    S: PollerFrameSource,
    C: Fn(String) -> F,
    F: std::future::Future<Output = Result<S, ArchiveClientError>>,
{
    info!("archive frame poller started");
    // No deadline on an endpoint or the state-jump barrier.
    probe::idle();
    pool.wait_nonempty(&cancel).await;
    if cancel.is_cancelled() {
        return;
    }
    // Wait for the far-behind state-jump (if any) to commit its fast-forward
    // before reading our starting cursor — otherwise we'd forward-fill from the
    // pre-jump head and re-materialize frames the jump already synced.
    if let Some(barrier) = config.startup_barrier.take() {
        info!("archive poller: waiting for state-jump barrier before forward-fill");
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = barrier => {}
        }
    }

    if let Some(follow) = config.header_follow.as_ref() {
        follow.start();
    }

    // Reuse a single client for as long as it works AND it keeps us moving
    // forward. Switch endpoints on an RPC failure OR when an endpoint stops
    // being ahead of us (see the no-progress handling below).
    let mut current_client: Option<(String, S)> = None;
    let mut connection = ConnectionTraffic::new();
    // Use the local store's latest as our starting "last seen", so a
    // restart doesn't re-fetch frames we already have.
    let Some(mut last_frame) = stored_head(&clock_store, &cancel).await else {
        return;
    };
    let has_genesis = clock_store.get_global_frame(0).is_ok();
    // Consecutive ticks where the current endpoint was not ahead of us. The
    // pool can contain endpoints that are behind, at our height, or even THIS
    // node itself (the mainnet genesis static-IP pool includes self). Latching
    // onto such an endpoint used to wedge catch-up silently forever — we never
    // rotated on no-progress, only on error. After a few no-progress ticks we
    // rotate to keep searching for an endpoint that IS ahead.
    let mut no_progress: u32 = 0;
    const NO_PROGRESS_ROTATE_THRESHOLD: u32 = 3;
    // Back off between no-progress polls. `poll_interval` is 1s (tuned for
    // catch-up throughput while advancing); hammering the head every 1s — and
    // reconnecting on every rotation — when there's nothing new would be a
    // reconnect storm onto the shared :8340 path. When not advancing, poll far
    // more slowly.
    const NO_PROGRESS_BACKOFF: Duration = Duration::from_secs(5);
    // Throttled liveness heartbeat so a not-advancing poller is diagnosable
    // without enabling debug logs (previously it was completely silent).
    let mut last_heartbeat = tokio::time::Instant::now();
    // When a poke last ended a backoff.
    let mut poked: Option<tokio::time::Instant> = None;
    const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

    // Unfillable-gap detection for forward-fill. A single frame that NO
    // committee archive will ever serve — e.g. a hole left when the whole
    // archive fleet was restarted together and the re-bootstrapped chain
    // never produced that number — otherwise wedges catch-up FOREVER: the
    // loop breaks at `bad`, rotates endpoints, and retries `bad` every 5s
    // against peer after peer, all returning NotFound, never advancing past
    // it. We track the stuck frame and the DISTINCT endpoints that have
    // returned NotFound for it; once enough distinct archives agree it's
    // missing AND the network head is well beyond it (so it's not merely
    // "not produced yet"), we abandon it — advance `last_frame` past the
    // hole so catch-up proceeds to the frames that DO exist. Only a genuine
    // `NotFound` counts; transient errors/timeouts never trip the skip.
    let mut stall_frame: Option<u64> = None;
    // Validated frames with no certificate of their own, until a certified frame
    // links down to them (see `FrameCertified`).
    let mut held = HeldUncertified::default();
    let mut stall_endpoints: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Distinct archives that served a frame at the stuck height which FAILED
    // validation (forged, or — the real case — a legacy pre-migration frame
    // whose VDF/allowlist can never pass under the new chain) or was refused
    // before its decode (`ArchiveClientError::FrameRefused`). Tracked apart
    // from `stall_endpoints` (NotFound) because it's a different failure mode,
    // but it trips the same skip: if enough distinct honest archives all serve
    // an unvalidatable frame at the same height with the head far past, no peer
    // will ever serve a valid one, so the gap must be abandoned to make
    // progress rather than looping "failed validation — rotating" forever.
    let mut stall_invalid_endpoints: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    // Distinct archives that must independently report NotFound for the same
    // frame before we treat it as a permanent hole.
    const UNFILLABLE_DISTINCT_ENDPOINTS: usize = 3;
    // The head must be at least this far past the stuck frame before we skip
    // it — a recently-produced frame that's briefly unavailable is served by
    // its producer within a few frames, so a large lag means "permanent".
    const UNFILLABLE_HEAD_MARGIN: u64 = 16;
    const MAX_FORWARD_FILL_PER_TICK: u64 = 512;

    let mut ticker = tokio::time::interval(config.poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // Gossip-driven RPC reduction (wired on non-archive nodes only — the caller
    // passes `gossip_freshness: Some` there and `None` for archives). While the
    // `GLOBAL_FRAME` mesh keeps delivering the head, the receive path has
    // already stored (and processed) each finalized frame, so the poller sources
    // those frames from the LOCAL STORE instead of re-fetching them over RPC, and
    // skips its `GetGlobalFrame(0)` head-poll entirely. It still fills genuine
    // holes (frames gossip dropped) over RPC — contiguity is preserved for the
    // ρ_N storage anchors — and forces a reconcile head-poll every
    // `GOSSIP_RECONCILE_INTERVAL` so a silently-diverged node re-anchors. When
    // gossip goes quiet for `GOSSIP_FRESH_WINDOW` (a few frame intervals) the
    // poller resumes full RPC polling as the fallback.
    const GOSSIP_RECONCILE_INTERVAL: Duration = Duration::from_secs(120);
    // Hard wall-clock bound on authenticated archive contact: even when gossip
    // looks fresh AND PeerInfo says we're current, force a real RPC head-poll at
    // least this often. Defense-in-depth so no combination of a stalled/replayed
    // gossip head and a stale/withheld `network_head` (an eclipse) can suppress
    // archive contact indefinitely — the poller re-verifies against the mTLS
    // source on a fixed cadence regardless.
    const HARD_RECONCILE_INTERVAL: Duration = Duration::from_secs(600);
    // Start "due" so the first tick always polls (establishes the endpoint and a
    // baseline head before ceding to gossip).
    let now = tokio::time::Instant::now();
    let mut reconcile = Reconcile {
        last_poll: now.checked_sub(GOSSIP_RECONCILE_INTERVAL).unwrap_or(now),
        last_rpc: now.checked_sub(HARD_RECONCILE_INTERVAL).unwrap_or(now),
        tried: None,
    };

    loop {
        // Each pass, and each catch-up frame, beats: the stall watchdog
        // reports a pass that does not return.
        probe::beat();
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = ticker.tick() => {}
        }

        // Gossip is carrying the head: drain the frames it already stored, over
        // the local store (zero RPC), and only drop into the RPC path below if a
        // hole is found or a reconcile is due. Checked before client acquisition
        // so a fully-gossip-fed poller never even connects to :8340.
        if let Some(gf) = config.gossip_freshness.clone() {
            let reconcile_due = reconcile.last_poll.elapsed() >= GOSSIP_RECONCILE_INTERVAL;
            // Cheap, RPC-free "am I behind?" check. `network_head` is the highest
            // head advertised by a signed, genesis-verified archive PeerInfo, so
            // it authenticates the network height without fetching a full head
            // frame. When it confirms we're not behind, a reconcile poll would
            // only re-confirm what PeerInfo already told us — so satisfy the
            // reconcile from PeerInfo instead of an RPC. Only when PeerInfo is
            // unavailable (0) or shows an archive genuinely ahead do we spend the
            // RPC. (Gossip going quiet is handled below — `fresh_within` fails and
            // we fall through to a real poll, preserving the partition backstop.)
            let net_head = gf.network_head();
            let current_per_peerinfo = net_head > 0 && net_head <= last_frame;
            // Hard bound overrides the cheap PeerInfo skip: guarantees periodic
            // authenticated archive contact even under an eclipse.
            let hard_due = reconcile.last_rpc.elapsed() >= HARD_RECONCILE_INTERVAL;
            if (reconcile_due && !current_per_peerinfo) || hard_due {
                reconcile.open();
            }
            if gf.fresh_within(GOSSIP_FRESH_WINDOW) {
                // If we hit the reconcile point but PeerInfo already confirms
                // we're current, treat it as reconciled: reset the timer so we
                // don't re-check every tick, and stay paused with no RPC.
                if reconcile_due && !reconcile.is_open() {
                    reconcile.last_poll = tokio::time::Instant::now();
                }
                // Also between the dials of an open round. Below gossip's
                // head, fall through and let the RPC head-poll + forward-fill
                // below fetch the missing frame(s).
                let followed = follow_gossip(&config, &clock_store, &gf, &mut last_frame);
                if followed && !reconcile.is_open() {
                    if last_heartbeat.elapsed() >= HEARTBEAT_INTERVAL {
                        info!(
                            local_frame = last_frame,
                            gossip_head = gf.head(),
                            "archive poller: gossip is carrying the head — RPC head-poll paused",
                        );
                        last_heartbeat = tokio::time::Instant::now();
                    }
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(GOSSIP_IDLE_BACKOFF) => {}
                    }
                    continue;
                }
            }
        }

        // Acquire a working client.
        if current_client.is_none() {
            if let Some(addr) = reconcile.next(&pool).await {
                reconcile.note_tried(&addr);
                let dialed = following_gossip(
                    &config,
                    &clock_store,
                    &mut last_frame,
                    ProbeSection::PollerConnect,
                    connect(addr.clone()),
                )
                .await;
                match dialed {
                    Ok(c) => {
                        info!(%addr, "archive poller connected");
                        current_client = Some((addr, c));
                        connection = ConnectionTraffic::new();
                    }
                    Err(e) if e.is_own_endpoint() => {
                        pool.mark_own(&addr).await;
                        continue;
                    }
                    Err(e) => {
                        debug!(%addr, error = %e, "poller connect failed");
                        pool.blacklist(&addr).await;
                        pool.note_unanswered(&addr, Some(&e));
                        continue;
                    }
                }
            } else {
                // None left to try in the open round, all of them failed
                // lately, or the pool is empty: then wait for PeerInfo
                // discovery to feed us.
                if reconcile.is_open() {
                    reconcile.end();
                }
                probe::idle();
                pool.wait_nonempty(&cancel).await;
                continue;
            }
        }

        let Some((addr, client)) = current_client.as_mut().map(|(a, c)| (a.clone(), c)) else {
            continue;
        };

        // 1. Fetch the latest frame, whole only if it is newer than ours: an
        // archive that is not ahead sends its header, and the no-progress
        // path below reads nothing else.
        reconcile.note_tried(&addr);
        let fetch_started = Instant::now();
        let followed_head = followed_head(&config);
        let newer_than = last_frame.max(followed_head);
        let fetched = following_gossip(
            &config,
            &clock_store,
            &mut last_frame,
            ProbeSection::PollerHeadFetch,
            fetch_frame(
                client,
                &addr,
                0,
                newer_than,
                &connect,
                config.call_timeout,
                &mut connection,
            ),
        )
        .await;
        let head = match fetched {
            Ok(Ok(frame)) => {
                reconcile.end();
                pool.note_answered(&addr);
                if let Some(follow) = config.header_follow.as_ref() {
                    follow.note_filled(&frame);
                }
                frame
            }
            Ok(Err(ArchiveClientError::Rpc(s)))
                if s.message().contains("not currently syncable") =>
            {
                // This is an archive node that isn't currently syncable
                // (the operator may have flipped serving off). Try the
                // next endpoint, but don't blacklist — leave it for
                // future polls.
                debug!(%addr, "endpoint not currently syncable, rotating");
                reconcile.end();
                pool.note_answered(&addr);
                current_client = None;
                continue;
            }
            Ok(Err(e)) => {
                warn!(
                    %addr,
                    error = %e,
                    cause = %error_chain(&e),
                    fetch_ms = fetch_started.elapsed().as_millis() as u64,
                    connection_age_ms = connection.age_ms(),
                    fetched_on_connection = connection.frames,
                    bytes_on_connection = connection.bytes,
                    "archive head fetch failed"
                );
                if is_archive_answer(&e) {
                    reconcile.end();
                }
                pool.blacklist(&addr).await;
                pool.note_unanswered(&addr, Some(&e));
                current_client = None;
                continue;
            }
            Err(_elapsed) => {
                warn!(
                    %addr,
                    connection_age_ms = connection.age_ms(),
                    fetched_on_connection = connection.frames,
                    "archive head fetch timed out"
                );
                pool.blacklist(&addr).await;
                pool.note_unanswered(&addr, None);
                current_client = None;
                continue;
            }
        };
        let head_polled = tokio::time::Instant::now();
        let new_number = head.header.as_ref().map(|h| h.frame_number).unwrap_or(0);
        if new_number == 0 || new_number <= last_frame {
            // This endpoint is not ahead of us. It may be genuinely behind, at
            // our exact height, or this node's own endpoint. Do NOT silently
            // latch onto it forever (the old behavior — an extremely-behind
            // archive whose poller happened to grab a non-advancing endpoint
            // would sit here with zero log output). Count consecutive
            // no-progress ticks and, past a small threshold, rotate to a
            // different endpoint to keep looking for one that IS ahead. This is
            // NOT a blacklist: the endpoint isn't broken, just not useful now.
            no_progress = no_progress.saturating_add(1);
            if last_heartbeat.elapsed() >= HEARTBEAT_INTERVAL {
                info!(
                    %addr,
                    local_frame = last_frame,
                    endpoint_head = new_number,
                    no_progress,
                    "archive poller: not advancing — current endpoint is not ahead of us",
                );
                last_heartbeat = tokio::time::Instant::now();
            }
            if no_progress >= NO_PROGRESS_ROTATE_THRESHOLD {
                debug!(
                    %addr,
                    local_frame = last_frame,
                    endpoint_head = new_number,
                    "archive poller: rotating off non-advancing endpoint",
                );
                current_client = None;
                no_progress = 0;
            }
            // Back off (cancel-aware) so a not-advancing poller neither hot-loops
            // the head nor reconnect-storms :8340 on rotation.
            tokio::select! {
                _ = cancel.cancelled() => break,
                taken = back_off(NO_PROGRESS_BACKOFF, config.poke.as_deref(), &mut poked) => {
                    if taken {
                        // This endpoint has nothing new: ask another.
                        current_client = None;
                        no_progress = 0;
                    }
                }
            }
            continue;
        }
        // The endpoint is ahead — we're going to make progress this tick.
        no_progress = 0;
        // It answers any poke set by now; a wait it does not end sets another.
        if let Some(poke) = config.poke.as_ref() {
            poke.take();
        }
        if let Some(head_target) = config.head_target.as_ref() {
            head_target.store(new_number, std::sync::atomic::Ordering::Relaxed);
        }

        // 1b. Runtime far-behind rescue (non-archive): if we've fallen a long way
        // behind the network head mid-run, snapshot-jump to a recent target
        // instead of forward-filling (and re-materializing) the entire gap — the
        // same rescue the startup barrier gives at boot. Without it a node that
        // drops far behind at runtime (e.g. a long partition, or a restart onto a
        // stale/legacy local head) grinds forward one frame at a time — across the
        // pre-migration LEGACY range it can hit frames it can never validate and
        // crawl a single frame per multi-archive stall. A successful jump advances
        // the clock head + materialized cursor + registry, and lands near head, so
        // the post-jump gap is small and this cannot immediately re-fire.
        if let Some(ref jump) = config.far_behind_jump {
            if config.gossip_freshness.is_some()
                && new_number.saturating_sub(last_frame) >= STATE_JUMP_RUNTIME_GAP
            {
                info!(
                    local_frame = last_frame,
                    head = new_number,
                    "archive poller: far behind at runtime — attempting state-jump",
                );
                // A state jump takes as long as the snapshot does.
                probe::idle();
                let jumped = jump(new_number, cancel.clone()).await;
                probe::beat();
                if let Some(n) = jumped {
                    if n > last_frame {
                        last_frame = n;
                    }
                    info!(
                        target = n,
                        "archive poller: runtime state-jump landed — resuming near head"
                    );
                    continue;
                }
                warn!(
                    local_frame = last_frame,
                    head = new_number,
                    "archive poller: runtime state-jump did not complete — forward-filling",
                );
            }
        }

        // 2. Forward-fill any missed frames in (last_frame, new_number).
        //    Archive nodes need the full history; everyone else
        //    just wants to start from the current head.
        if config.forward_fill && forward_fill_due(last_frame, has_genesis, new_number) {
            // Keep the cursor below an unfinished gap and resume next tick.
            let fill_end = new_number.min(
                last_frame
                    .saturating_add(1)
                    .saturating_add(MAX_FORWARD_FILL_PER_TICK),
            );
            // Track partial progress: every frame we successfully store
            // advances `last_frame`, so a failure midway does NOT throw
            // away the frames we already pulled. The previous design left
            // `last_frame` untouched on any failure and retried the WHOLE
            // gap against the SAME endpoint forever — a single unfetchable
            // frame (e.g. one the source archive never persisted) wedged
            // catch-up permanently, which is exactly the "far-behind node
            // never catches up" symptom.
            let mut failed_frame: Option<u64> = None;
            // Whether the failure was a genuine gRPC NotFound (the peer
            // affirmatively has no such frame), as opposed to a transient
            // transport error / timeout. Only NotFound counts toward
            // declaring a frame permanently unfillable.
            let mut failed_not_found = false;
            // Whether the failure was a served-but-unvalidatable frame, or one
            // refused before its decode (as opposed to NotFound / transport).
            // Counts toward the same skip via its own distinct-endpoint tally.
            let mut failed_validation = false;
            let mut head_stale = false;
            for fn_ in (last_frame + 1)..fill_end {
                probe::beat();
                if cancel.is_cancelled() {
                    return;
                }
                // The head was polled before this fill, which can run for
                // minutes: end the pass before the first frame that would
                // read as the head, and the next pass polls it again.
                if polled_head_is_stale(
                    config.gossip_freshness.as_deref(),
                    fn_,
                    new_number,
                    head_polled,
                ) {
                    head_stale = true;
                    break;
                }
                // Store-first (non-archive): if gossip already delivered this
                // frame, use the local copy and skip the RPC. Only frames gossip
                // missed cost a network fetch. Fire on_frame just as the RPC arm
                // does, so processing is identical regardless of source.
                if config.gossip_freshness.is_some() {
                    if let Ok(frame) = clock_store.get_global_frame(fn_) {
                        fire_on_frame(&config, &frame);
                        last_frame = fn_;
                        continue;
                    }
                }
                probe::step(ProbeSection::PollerFillFetch);
                let fetch_started = Instant::now();
                let fetched = tokio::select! {
                    _ = cancel.cancelled() => return,
                    result = fetch_frame(
                        client,
                        &addr,
                        fn_,
                        0,
                        &connect,
                        config.call_timeout,
                        &mut connection,
                    ) => result,
                };
                match fetched {
                    Ok(Ok(frame)) => {
                        if let Some(follow) = config.header_follow.as_ref() {
                            follow.note_filled(&frame);
                        }
                        probe::step(ProbeSection::PollerFillFrame);
                        let processing = Instant::now();
                        // Gate BEFORE persist — genesis-prover allowlist +
                        // VDF/BLS, mirroring the gossip GLOBAL_FRAME handler.
                        // A frame that fails validation is never stored and
                        // never fired to on_frame. Treat it like an
                        // unavailable frame: rotate to another endpoint (an
                        // honest archive may serve the real record at this
                        // height) rather than persisting forged data.
                        let (frame, judged) = judge_frame(&config, frame, processing).await;
                        if !judged.valid {
                            debug!(%addr, frame = fn_, "catchup frame failed validation — rotating endpoint");
                            failed_frame = Some(fn_);
                            failed_validation = true;
                            break;
                        }
                        let validated = judged.validated;
                        let chain = admit_frame(judged.certified, &mut held, frame);
                        let admitted = processing.elapsed();
                        let stored = store_chain_noted(
                            CATCHUP_FRAME_STORE,
                            fn_,
                            &config,
                            &block_held,
                            &clock_store,
                            &chain,
                        )
                        .unwrap_or_default();
                        log_slow_processing(
                            &addr,
                            fn_,
                            validated,
                            admitted - validated,
                            &stored,
                            processing.elapsed(),
                        );
                        // Advance over each fetched frame (stored, or held until a
                        // certified frame links to it) so progress is durable.
                        last_frame = fn_;
                    }
                    Ok(Err(e)) => {
                        warn!(
                            %addr,
                            frame = fn_,
                            error = %e,
                            cause = %error_chain(&e),
                            fetch_ms = fetch_started.elapsed().as_millis() as u64,
                            connection_age_ms = connection.age_ms(),
                            fetched_on_connection = connection.frames,
                            bytes_on_connection = connection.bytes,
                            slowest_fetch_ms = connection.slowest_ms,
                            "catchup fetch error"
                        );
                        failed_not_found = matches!(
                            &e,
                            ArchiveClientError::Rpc(s) if s.code() == tonic::Code::NotFound
                        );
                        failed_validation = matches!(&e, ArchiveClientError::FrameRefused(_));
                        failed_frame = Some(fn_);
                        break;
                    }
                    Err(_) => {
                        warn!(
                            %addr,
                            frame = fn_,
                            connection_age_ms = connection.age_ms(),
                            fetched_on_connection = connection.frames,
                            bytes_on_connection = connection.bytes,
                            slowest_fetch_ms = connection.slowest_ms,
                            "catchup timeout"
                        );
                        failed_frame = Some(fn_);
                        break;
                    }
                }
            }
            if let Some(bad) = failed_frame {
                // Track distinct archives that report this exact frame as a
                // genuine NotFound OR serve an unvalidatable or refused frame at
                // it. A new stuck frame resets both tallies.
                if stall_frame != Some(bad) {
                    stall_frame = Some(bad);
                    stall_endpoints.clear();
                    stall_invalid_endpoints.clear();
                }
                if failed_not_found {
                    stall_endpoints.insert(addr.clone());
                }
                if failed_validation {
                    stall_invalid_endpoints.insert(addr.clone());
                }

                // Abandon a permanently-unfillable gap. When enough DISTINCT
                // archives have each affirmatively returned NotFound for the
                // same frame — OR each served a frame at it that fails
                // validation (a legacy pre-migration height the new chain can
                // never validate) — and the network head sits well beyond it,
                // no peer will ever serve a valid record. Retrying forever
                // wedges catch-up at `bad` and never reaches the frames that DO
                // exist. Skip it: advance `last_frame` past the hole so the
                // poller resumes at `bad + 1`. The separate record-gap
                // backfill/scan still tracks the hole for any later fill; this
                // only unblocks forward progress.
                let head_far_past = new_number >= bad.saturating_add(UNFILLABLE_HEAD_MARGIN);
                let notfound_unfillable = stall_endpoints.len() >= UNFILLABLE_DISTINCT_ENDPOINTS;
                let invalid_unfillable =
                    stall_invalid_endpoints.len() >= UNFILLABLE_DISTINCT_ENDPOINTS;
                if (notfound_unfillable || invalid_unfillable) && head_far_past {
                    warn!(
                        failed_frame = bad,
                        head = new_number,
                        distinct_notfound = stall_endpoints.len(),
                        distinct_invalid = stall_invalid_endpoints.len(),
                        skip_to = bad + 1,
                        "catchup: frame is unfillable (NotFound or unvalidatable across multiple archives, head far past) — abandoning gap and skipping past it"
                    );
                    last_frame = bad;
                    stall_frame = None;
                    stall_endpoints.clear();
                    stall_invalid_endpoints.clear();
                    // Keep the current endpoint (it IS ahead and serving) and
                    // continue straight into head processing / next fill.
                    continue;
                }

                // `last_frame` already sits at the last good frame, so we
                // resume from `bad` next tick — never redoing work. Rotate
                // to a DIFFERENT endpoint (a mere missing/slow frame is not
                // grounds to blacklist a committee member: another archive
                // may well have it). Back off briefly so that if EVERY
                // endpoint is missing `bad` (a genuine data hole) we cycle
                // them at a sane cadence instead of a once-a-second mTLS
                // reconnect storm onto the :8340 path consensus shares.
                warn!(
                    %addr,
                    failed_frame = bad,
                    resume_from = bad,
                    head = new_number,
                    not_found = failed_not_found,
                    validation_failed = failed_validation,
                    distinct_notfound = stall_endpoints.len(),
                    distinct_invalid = stall_invalid_endpoints.len(),
                    "catchup stalled at frame; rotating endpoint and retrying from last good frame"
                );
                current_client = None;
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = back_off(Duration::from_secs(5), config.poke.as_deref(), &mut poked) => {}
                }
                continue;
            }

            if !head_stale && fill_end < new_number {
                continue;
            }
            // The fill's last fetch may have outlasted the polled head too.
            if head_stale
                || polled_head_is_stale(
                    config.gossip_freshness.as_deref(),
                    new_number,
                    new_number,
                    head_polled,
                )
            {
                info!(
                    %addr,
                    local_frame = last_frame,
                    head = new_number,
                    head_age_ms = head_polled.elapsed().as_millis() as u64,
                    "archive poller: polling the head again before the last frames of a slow catch-up"
                );
                continue;
            }
        }

        // A head this node followed by header came without its requests: the
        // stored record is handed on, as for a gossiped frame.
        if new_number <= followed_head {
            if let Ok(frame) = clock_store.get_global_frame(new_number) {
                fire_on_frame(&config, &frame);
                last_frame = new_number;
            }
            continue;
        }

        // 3. Process the new head.
        // Gate BEFORE persist, same as the forward-fill path above and the
        // gossip GLOBAL_FRAME handler. A head frame failing validation is
        // dropped: don't store, don't fire on_frame, and don't advance
        // last_frame (the next tick re-polls the head).
        probe::step(ProbeSection::PollerHeadFrame);
        let processing = Instant::now();
        let (head, judged) = judge_frame(&config, head, processing).await;
        if !judged.valid {
            debug!(%addr, frame = new_number, "head frame failed validation — dropping");
            continue;
        }
        let validated = judged.validated;
        let admitted = admit_frame(judged.certified, &mut held, head);
        if admitted.is_empty() {
            debug!(frame = new_number, "head frame carries no certificate of its own — held until a certified frame links to it");
            last_frame = new_number;
            continue;
        }
        let admit = processing.elapsed() - validated;
        let Some(stored) = store_chain_noted(
            HEAD_FRAME_STORE,
            new_number,
            &config,
            &block_held,
            &clock_store,
            &admitted,
        ) else {
            continue;
        };
        log_slow_processing(
            &addr,
            new_number,
            validated,
            admit,
            &stored,
            processing.elapsed(),
        );
        info!(
            head = new_number,
            gap = new_number.saturating_sub(last_frame),
            "advanced head"
        );
        last_frame = new_number;
    }

    info!("archive frame poller stopped");
}

#[cfg(test)]
mod pool_tests {
    use super::*;

    /// Default TTL used by the pool tests that aren't specifically about
    /// the disabled (zero-TTL) path.
    const TEST_TTL: Duration = Duration::from_secs(60);

    /// A pool with a normal (non-zero) blacklist TTL.
    fn pool() -> ArchiveEndpointPool {
        ArchiveEndpointPool::new(TEST_TTL)
    }

    #[tokio::test]
    async fn add_then_get_all_returns_endpoints_in_order() {
        let pool = pool();
        pool.add("a.example.com:443".into()).await;
        pool.add("b.example.com:443".into()).await;
        let all = pool.get_all().await;
        assert_eq!(all, vec!["a.example.com:443", "b.example.com:443"]);
    }

    /// An archive announcing an IPv4 and an IPv6 endpoint is one archive
    /// to fan-out callers: the family that last connected is offered, and
    /// three archives give three distinct anchors.
    #[tokio::test]
    async fn archives_offers_one_endpoint_per_archive() {
        use crate::archive_client::pin_archive_peer;
        let p = pool();
        let dual = quil_p2p::PeerId::random();
        let (v6, v4) = ("[2001:db8::41]:8340", "192.0.2.41:8340");
        pin_archive_peer(v6, dual).unwrap();
        pin_archive_peer(v4, dual).unwrap();
        for endpoint in [v6, v4, "192.0.2.42:8340", "192.0.2.43:8340"] {
            p.add(endpoint.to_string()).await;
        }
        assert_eq!(p.get_all().await.len(), 4, "every family stays known");
        let all = p.archives().await;
        assert_eq!(
            all,
            vec![v6, "192.0.2.42:8340", "192.0.2.43:8340"],
            "archive_offered_per_family: one endpoint per archive"
        );
        crate::archive_client::record_connect_for_tests(v4, true);
        crate::archive_client::record_connect_for_tests(v6, false);
        assert_eq!(
            p.archives().await,
            vec![v4, "192.0.2.42:8340", "192.0.2.43:8340"],
            "the family that connects is offered"
        );
    }

    /// Callers that check membership (a shard list's reporter, the endpoint
    /// `next` gave) find every family of an archive in `get_all`, the one
    /// whose last connection failed included.
    #[tokio::test]
    async fn get_all_keeps_every_endpoint_of_a_dual_stack_archive() {
        use crate::archive_client::{pin_archive_peer, record_connect_for_tests};
        let p = pool();
        let dual = quil_p2p::PeerId::random();
        let (v6, v4) = ("[2001:db8::44]:8340", "192.0.2.44:8340");
        pin_archive_peer(v6, dual).unwrap();
        pin_archive_peer(v4, dual).unwrap();
        for endpoint in [v6, v4, "192.0.2.45:8340"] {
            p.add(endpoint.to_string()).await;
        }
        record_connect_for_tests(v4, true);
        record_connect_for_tests(v6, false);
        let all = p.get_all().await;
        for _ in 0..3 {
            let next = p.next().await.unwrap();
            assert!(
                all.contains(&next),
                "endpoint_missing_from_get_all: {next} not in {all:?}"
            );
        }
    }

    /// When every endpoint of an archive last failed, the one that failed
    /// first is offered, so its endpoints are retried in turn rather than
    /// the first in pool order forever.
    #[test]
    fn an_archive_failing_on_every_endpoint_alternates() {
        use crate::archive_client::{pin_archive_peer, record_connect_for_tests};
        let dual = quil_p2p::PeerId::random();
        let (v6, v4) = ("[2001:db8::46]:8340", "192.0.2.46:8340");
        pin_archive_peer(v6, dual).unwrap();
        pin_archive_peer(v4, dual).unwrap();
        let endpoints = [v6.to_string(), v4.to_string()];
        record_connect_for_tests(v6, false);
        record_connect_for_tests(v4, false);
        assert_eq!(one_per_archive(&endpoints), vec![v6], "failed first");
        record_connect_for_tests(v6, false);
        assert_eq!(
            one_per_archive(&endpoints),
            vec![v4],
            "both_failed_first_forever: the endpoint that failed first is retried"
        );
        record_connect_for_tests(v4, false);
        assert_eq!(one_per_archive(&endpoints), vec![v6]);
    }

    #[tokio::test]
    async fn add_dedups_existing_endpoint() {
        let pool = pool();
        pool.add("a.example.com:443".into()).await;
        pool.add("a.example.com:443".into()).await;
        assert_eq!(pool.len().await, 1);
    }

    #[tokio::test]
    async fn next_rotates_round_robin() {
        let pool = pool();
        for ep in ["a:1", "b:1", "c:1"] {
            pool.add(ep.into()).await;
        }
        let picks: Vec<_> = vec![
            pool.next().await,
            pool.next().await,
            pool.next().await,
            pool.next().await,
        ];
        // First three should hit every endpoint once.
        let mut sorted = picks
            .iter()
            .take(3)
            .map(|o| o.clone().unwrap())
            .collect::<Vec<_>>();
        sorted.sort();
        assert_eq!(sorted, vec!["a:1", "b:1", "c:1"]);
        // Fourth wraps to "a:1" again.
        assert_eq!(picks[3].as_deref(), Some("a:1"));
    }

    /// With every endpoint passed over by the poller, a reader still gets
    /// one in rotation, but never this node's own, and nothing when empty.
    #[tokio::test]
    async fn any_known_ignores_the_blacklist_but_not_own_endpoints() {
        let pool = pool();
        assert_eq!(pool.any_known().await, None);
        for ep in ["a:1", "b:1", "c:1"] {
            pool.add(ep.into()).await;
            pool.blacklist(ep).await;
        }
        pool.mark_own("c:1").await;
        assert_eq!(pool.next().await, None);
        let picks = [
            pool.any_known().await,
            pool.any_known().await,
            pool.any_known().await,
        ];
        assert_eq!(
            picks,
            [Some("a:1".into()), Some("b:1".into()), Some("a:1".into())]
        );
        pool.mark_own("a:1").await;
        pool.mark_own("b:1").await;
        assert_eq!(pool.any_known().await, None);
    }

    /// A pick from a request's cursor goes on past endpoints refused and this
    /// node's own, moves that cursor past the one picked, and leaves the
    /// rotation where it was.
    #[tokio::test]
    async fn a_pick_from_a_cursor_leaves_the_rotation() {
        let pool = pool();
        let take = |ep: &str| (ep != "c:1").then_some(());
        let mut cursor = usize::MAX - 1;
        assert_eq!(pool.pick_from(&mut cursor, take), None);
        for ep in ["a:1", "b:1", "c:1", "d:1"] {
            pool.add(ep.into()).await;
        }
        pool.mark_own("d:1").await;
        assert_eq!(pool.next().await.as_deref(), Some("a:1"));
        assert_eq!(pool.next().await.as_deref(), Some("b:1"));
        // Falls on the third of four.
        let picked = pool.pick_from(&mut cursor, take);
        assert_eq!(picked, Some(("a:1".into(), ())), "PICK-FROM: picked");
        assert_eq!(cursor, 1, "PICK-FROM: cursor");
        let next = pool.next().await;
        assert_eq!(next.as_deref(), Some("c:1"), "PICK-FROM: next in rotation");
    }

    #[tokio::test]
    async fn blacklist_skips_rotation_but_never_prunes() {
        let pool = pool();
        pool.add("a:1".into()).await;
        pool.add("b:1".into()).await;
        pool.blacklist("a:1").await;
        // Blacklist skips "a:1" in the poller's round-robin...
        assert_eq!(pool.next().await.as_deref(), Some("b:1"));
        assert_eq!(pool.next().await.as_deref(), Some("b:1"));
        // ...but it is NEVER removed from the pool. `get_all()` (the
        // consensus fan-out set) must always include every known archive,
        // so a transient poll failure can't drop a committee member from
        // consensus delivery.
        let mut all = pool.get_all().await;
        all.sort();
        assert_eq!(
            all,
            vec!["a:1", "b:1"],
            "blacklist must not prune endpoints from get_all"
        );
    }

    #[tokio::test]
    async fn an_own_endpoint_is_skipped_but_still_listed() {
        let pool = pool();
        pool.add("self:1".into()).await;
        pool.add("b:1".into()).await;
        pool.mark_own("self:1").await;
        assert_eq!(pool.next().await.as_deref(), Some("b:1"));
        assert_eq!(pool.next().await.as_deref(), Some("b:1"));
        let mut all = pool.get_all().await;
        all.sort();
        assert_eq!(
            all,
            vec!["b:1", "self:1"],
            "the directory still names this node"
        );
    }

    /// Regression: prior to the TTL fix a single timeout permanently
    /// removed an endpoint and `add()` rejected re-adds for the rest of
    /// the process lifetime. Over hours of uptime the pool drained and
    /// every archive call surfaced as `connect_mtls failed: transport
    /// error: deadline has expired`. After the fix an expired
    /// blacklist entry is dropped and the endpoint becomes eligible
    /// again — both via opportunistic restoration in `next()` and via
    /// PeerInfo's re-`add()`.
    #[tokio::test]
    async fn blacklist_expires_after_ttl() {
        let pool = pool();
        pool.add("a:1".into()).await;
        pool.blacklist("a:1").await;
        assert!(pool.next().await.is_none(), "still blacklisted within TTL");

        // Backdate the blacklist entry past the TTL by mutating the
        // inner state directly. Real time would take 60s — too long
        // for a unit test.
        {
            let mut inner = pool.lock();
            let past = Instant::now() - (TEST_TTL + Duration::from_secs(1));
            inner.blacklist.insert("a:1".to_string(), past);
        }

        // `next()` opportunistically restores the expired endpoint.
        assert_eq!(
            pool.next().await.as_deref(),
            Some("a:1"),
            "expired-blacklist endpoint must be restored"
        );
        assert_eq!(pool.get_all().await, vec!["a:1"]);
    }

    /// A blacklisted endpoint is never pruned from the pool — it stays in
    /// `get_all()` (consensus fan-out) the whole time, is merely skipped by
    /// the poller's `next()` round-robin while fresh, and becomes eligible
    /// for `next()` again once the TTL expires.
    #[tokio::test]
    async fn blacklisted_endpoint_never_pruned_retried_after_ttl() {
        let pool = pool();
        pool.add("a:1".into()).await;
        pool.blacklist("a:1").await;
        // Never pruned: still in the consensus fan-out set while blacklisted.
        assert_eq!(
            pool.get_all().await,
            vec!["a:1"],
            "blacklisted endpoint must remain in get_all"
        );
        // Skipped by the poller's rotation while the blacklist is fresh.
        assert!(
            pool.next().await.is_none(),
            "blacklisted-within-TTL endpoint is skipped by next()"
        );

        // Backdate the blacklist entry past the TTL.
        {
            let mut inner = pool.lock();
            let past = Instant::now() - (TEST_TTL + Duration::from_secs(1));
            inner.blacklist.insert("a:1".to_string(), past);
        }

        // After the TTL, the poller retries it; it was in get_all all along.
        assert_eq!(
            pool.next().await.as_deref(),
            Some("a:1"),
            "retried after TTL"
        );
        assert_eq!(pool.get_all().await, vec!["a:1"]);
    }

    #[tokio::test]
    async fn an_answer_restarts_the_count_of_unanswering_archives() {
        let pool = pool();
        for ep in ["a:1", "b:1", "own:1"] {
            pool.add(ep.into()).await;
        }
        pool.mark_own("own:1").await;
        let warned = |failing: &[&str]| {
            crate::health_conditions::tests::logged(|| {
                failing.iter().for_each(|ep| pool.note_unanswered(ep, None));
            })
            .len()
        };
        assert_eq!(warned(&["a:1", "a:1"]), 0, "warned_with_an_archive_untried");
        pool.note_answered("b:1");
        assert_eq!(warned(&["b:1"]), 0, "counted_a_failure_before_the_answer");
        assert_eq!(warned(&["a:1", "b:1"]), 1, "own_endpoint_awaited");
    }

    /// While one archive answers, if only with errors, this node's path works:
    /// the archives that cannot be reached are no sign that it is blocked. It
    /// is once that archive cannot be reached either.
    #[tokio::test]
    async fn an_archive_answering_with_errors_is_not_an_unreachable_one() {
        let pool = pool();
        for ep in ["a:1", "b:1"] {
            pool.add(ep.into()).await;
        }
        let error = ArchiveClientError::Rpc(tonic::Status::internal("no head"));
        let logged = |failures: &[(&str, Option<&ArchiveClientError>)]| -> Vec<String> {
            crate::health_conditions::tests::logged(|| {
                for (ep, error) in failures {
                    pool.note_unanswered(ep, *error);
                }
            })
            .iter()
            .map(|line| line["message"].clone())
            .collect()
        };
        let lines = logged(&[("a:1", Some(&error)), ("b:1", None), ("a:1", Some(&error))]);
        assert_eq!(lines.len(), 1, "error_status_mix_lines: {lines:?}");
        assert!(
            lines[0].contains("no known archive serves this node"),
            "error_status_counted_as_unreachable: {lines:?}"
        );
        let lines = logged(&[("a:1", None)]);
        assert_eq!(lines.len(), 1, "unreachable_after_errors_lines: {lines:?}");
        assert!(lines[0].contains("no known archive answers this node"));
    }

    #[tokio::test]
    async fn next_returns_none_on_empty_pool() {
        let pool = pool();
        assert!(pool.next().await.is_none());
    }

    /// A zero TTL disables blacklisting: a failed endpoint is restored on
    /// the very next `next()` (its entry is instantly expired), so it never
    /// leaves rotation for more than a single pick. This is the devnet
    /// configuration where partition recovery must be instantaneous.
    #[tokio::test]
    async fn blacklist_disabled_when_ttl_zero() {
        let pool = ArchiveEndpointPool::new(Duration::ZERO);
        pool.add("a:1".into()).await;
        pool.add("b:1".into()).await;
        pool.blacklist("a:1").await;

        // `next()` immediately restores "a:1" (entry expired at TTL 0), so
        // both endpoints come back into rotation without any wait.
        let mut seen = vec![pool.next().await, pool.next().await]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        seen.sort();
        assert_eq!(
            seen,
            vec!["a:1", "b:1"],
            "zero TTL must restore a blacklisted endpoint on the next pick"
        );
        let mut all = pool.get_all().await;
        all.sort();
        assert_eq!(all, vec!["a:1", "b:1"]);
    }

    /// `wait_nonempty` must release as soon as an endpoint arrives,
    /// without spinning. Models the poller's startup ordering: spawn
    /// poller → PeerInfo discovery feeds endpoint → poller resumes.
    #[tokio::test]
    async fn wait_nonempty_releases_on_add() {
        let pool = Arc::new(pool());
        let cancel = CancellationToken::new();
        let waiter_pool = pool.clone();
        let waiter_cancel = cancel.clone();
        let waiter = tokio::spawn(async move {
            waiter_pool.wait_nonempty(&waiter_cancel).await;
            std::time::Instant::now()
        });
        // Give the waiter time to park.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let added_at = std::time::Instant::now();
        pool.add("x:1".into()).await;
        let released_at = waiter.await.expect("waiter join");
        // Should release within a few ms after add.
        let gap = released_at.saturating_duration_since(added_at);
        assert!(
            gap < Duration::from_millis(200),
            "wait_nonempty took {gap:?} to release after add — expected <200ms"
        );
    }

    /// Cancellation must unblock `wait_nonempty` even with no
    /// endpoints — otherwise shutdown hangs.
    #[tokio::test]
    async fn wait_nonempty_respects_cancellation() {
        let pool = Arc::new(pool());
        let cancel = CancellationToken::new();
        let waiter_pool = pool.clone();
        let waiter_cancel = cancel.clone();
        let waiter = tokio::spawn(async move {
            waiter_pool.wait_nonempty(&waiter_cancel).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_millis(500), waiter)
            .await
            .expect("cancellation must unblock wait_nonempty")
            .expect("waiter join");
    }

    /// Poller config defaults must match Go's behavior: 1s tick,
    /// 30s call timeout, no forward-fill on a fresh non-archive node.
    /// A drift here silently changes catch-up semantics in production.
    #[test]
    fn default_config_matches_go_poll_frames_from_archive() {
        let cfg = ArchivePollerConfig::default();
        assert_eq!(cfg.poll_interval, Duration::from_secs(1));
        assert_eq!(cfg.call_timeout, Duration::from_secs(30));
        assert!(cfg.on_frame.is_none());
        assert!(cfg.store_hook.is_none());
        assert!(!cfg.forward_fill);
        // Gossip backoff is opt-in — off by default (archives, and any caller
        // that doesn't wire it) so the poller always RPC-polls.
        assert!(cfg.gossip_freshness.is_none());
    }

    #[test]
    fn gossip_freshness_starts_stale_and_tracks_head() {
        let gf = GossipFreshness::new();
        // Never stamped → not fresh, head 0.
        assert!(!gf.fresh_within(Duration::from_secs(30)));
        assert_eq!(gf.head(), 0);

        gf.stamp(41);
        gf.stamp(42);
        // Just stamped → fresh within any reasonable window.
        assert!(gf.fresh_within(Duration::from_secs(30)));
        // Head is the max seen; an out-of-order older stamp never regresses it.
        assert_eq!(gf.head(), 42);
        gf.stamp(7);
        assert_eq!(gf.head(), 42);
    }

    #[test]
    fn gossip_freshness_network_head_tracks_max_only() {
        let gf = GossipFreshness::new();
        assert_eq!(gf.network_head(), 0, "unset ⇒ 0 (poller falls back to RPC)");
        gf.note_network_head(500);
        gf.note_network_head(742);
        assert_eq!(gf.network_head(), 742);
        // An older/lower advertisement never regresses the head.
        gf.note_network_head(100);
        assert_eq!(gf.network_head(), 742);
    }

    #[test]
    fn gossip_freshness_window_expires() {
        let gf = GossipFreshness::new();
        gf.stamp(100);
        // A zero-length window is never satisfied by a stamp in the past.
        assert!(!gf.fresh_within(Duration::from_millis(0)));
        // A generous window is.
        assert!(gf.fresh_within(Duration::from_secs(60)));
    }
}

#[cfg(test)]
mod admit_tests {
    use super::*;
    use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};

    /// The poller's held check over a stored certificate `verified` accepts.
    fn held_if(verified: fn(&GlobalFrameHeader) -> bool) -> BlockHeld {
        Arc::new(move |clock: &RocksClockStore, frame: &GlobalFrame| {
            clock.holds_global_block(frame, verified)
        })
    }

    #[test]
    fn an_archive_holding_only_genesis_fills_from_frame_one() {
        // A localnet archive that started as frame 1 was finalized: its first
        // poll saw head 2 and must fetch frame 1 rather than store 2 alone.
        assert!(forward_fill_due(0, true, 2));
        assert!(
            !forward_fill_due(0, true, 1),
            "the head itself is stored directly"
        );
        // No record at all: the state-jump fills a far-behind store.
        assert!(!forward_fill_due(0, false, 2));
        assert!(forward_fill_due(5, false, 7));
        assert!(!forward_fill_due(5, false, 6));
    }

    fn frame(
        number: u64,
        output: u8,
        parent: Option<&GlobalFrame>,
        certified: bool,
    ) -> GlobalFrame {
        GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: number,
                output: vec![output; 516],
                parent_selector: parent
                    .and_then(frame_identity)
                    .map(|id| id.to_vec())
                    .unwrap_or_default(),
                // The test predicate reads certification off the rank.
                rank: if certified { 1 } else { 0 },
                ..Default::default()
            }),
            requests: Vec::new(),
        }
    }

    /// [`admit_frame`] with `certified`'s answer.
    fn admit(
        certified: Option<&FrameCertified>,
        held: &mut HeldUncertified,
        frame: GlobalFrame,
    ) -> Vec<GlobalFrame> {
        admit_frame(certified.map(|certified| certified(&frame)), held, frame)
    }

    fn certified() -> FrameCertified {
        Arc::new(|frame: &GlobalFrame| frame.header.as_ref().is_some_and(|h| h.rank == 1))
    }

    fn numbers(chain: &[GlobalFrame]) -> Vec<u64> {
        chain
            .iter()
            .map(|f| f.header.as_ref().unwrap().frame_number)
            .collect()
    }

    /// Without a predicate every validated frame is stored, as before.
    #[test]
    fn without_a_predicate_every_frame_is_stored() {
        let mut held = HeldUncertified::default();
        let one = frame(1, 1, None, false);
        assert_eq!(numbers(&admit(None, &mut held, one)), vec![1]);
        assert!(held.frames.is_empty());
    }

    /// An uncertified frame waits, and is stored with the certified frame that
    /// links down to it, lowest first.
    #[test]
    fn an_uncertified_frame_waits_for_a_certified_descendant_that_links_to_it() {
        let predicate = certified();
        let mut held = HeldUncertified::default();
        let four = frame(4, 4, None, true);
        let five = frame(5, 5, Some(&four), false);
        let six = frame(6, 6, Some(&five), false);
        let seven = frame(7, 7, Some(&six), true);
        assert_eq!(numbers(&admit(Some(&predicate), &mut held, four)), vec![4]);
        assert!(admit(Some(&predicate), &mut held, five).is_empty());
        assert!(admit(Some(&predicate), &mut held, six).is_empty());
        assert_eq!(
            numbers(&admit(Some(&predicate), &mut held, seven)),
            vec![5, 6, 7]
        );
        assert!(held.frames.is_empty());
    }

    /// A validated frame from another view (a nullified proposal) that no
    /// certified frame links to is never stored.
    #[test]
    fn an_uncertified_frame_off_the_certified_chain_is_dropped() {
        let predicate = certified();
        let mut held = HeldUncertified::default();
        let four = frame(4, 4, None, true);
        let honest = frame(5, 5, Some(&four), false);
        let nullified = frame(5, 9, Some(&four), false);
        let six = frame(6, 6, Some(&honest), true);
        admit(Some(&predicate), &mut held, four);
        assert!(admit(Some(&predicate), &mut held, nullified).is_empty());
        assert_eq!(
            numbers(&admit(Some(&predicate), &mut held, six)),
            vec![6],
            "the certified frame does not link to the held one"
        );
        assert!(
            held.frames.is_empty(),
            "held frames at or below a certified frame are dropped"
        );
    }

    /// A frame the canonical clock already holds unchanged is not rewritten
    /// (the store's sequence stays put, so an in-flight atomic execution plan
    /// survives), yet still reaches `on_frame`; a different frame at that
    /// height is written as before.
    #[test]
    fn an_identical_canonical_frame_is_not_rewritten() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = RocksClockStore::new(db.inner());
        let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = fired.clone();
        let config = ArchivePollerConfig {
            on_frame: Some(Arc::new(move |_: &GlobalFrame| {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })),
            ..Default::default()
        };
        let stored = frame(6, 6, None, true);
        clock.put_global_frame(&stored, None).unwrap();
        let sequence = db.inner().latest_sequence_number();
        store_chain(
            &config,
            &held_if(|_| false),
            &clock,
            std::slice::from_ref(&stored),
        )
        .unwrap();
        assert_eq!(
            db.inner().latest_sequence_number(),
            sequence,
            "not rewritten"
        );
        assert_eq!(fired.load(std::sync::atomic::Ordering::SeqCst), 1);

        let other = frame(6, 7, None, true);
        store_chain(
            &config,
            &held_if(|_| false),
            &clock,
            std::slice::from_ref(&other),
        )
        .unwrap();
        assert_ne!(db.inner().latest_sequence_number(), sequence);
        assert_eq!(clock.get_global_frame(6).unwrap(), other);
        assert_eq!(fired.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// The executed parent's canonical record carries this archive's own
    /// finalization certificate; a peer archive serves the same block under
    /// its own. Polling that copy is no write (an in-flight atomic execution
    /// plan survives), yet still reaches `on_frame`; a different block at
    /// that height still replaces the record.
    #[test]
    fn a_canonical_block_under_another_certificate_is_not_rewritten() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = RocksClockStore::new(db.inner());
        let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = fired.clone();
        let config = ArchivePollerConfig {
            on_frame: Some(Arc::new(move |_: &GlobalFrame| {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })),
            ..Default::default()
        };
        let signed = |output: u8, certificate: &[u8]| {
            let mut frame = frame(6, output, None, true);
            frame.header.as_mut().unwrap().public_key_signature_bls48581 =
                Some(quil_types::proto::keys::Bls48581AggregateSignature {
                    signature: certificate.to_vec(),
                    ..Default::default()
                });
            frame
        };
        let stored = signed(6, b"local");
        clock.put_global_frame(&stored, None).unwrap();
        let sequence = db.inner().latest_sequence_number();
        store_chain(&config, &held_if(|_| true), &clock, &[signed(6, b"peer")]).unwrap();
        eprintln!("REACH global-block checked");
        assert_eq!(
            db.inner().latest_sequence_number(),
            sequence,
            "same block rewritten"
        );
        assert_eq!(clock.get_global_frame(6).unwrap(), stored);
        assert_eq!(fired.load(std::sync::atomic::Ordering::SeqCst), 1);

        let other = signed(7, b"peer");
        store_chain(
            &config,
            &held_if(|_| true),
            &clock,
            std::slice::from_ref(&other),
        )
        .unwrap();
        assert_ne!(
            db.inner().latest_sequence_number(),
            sequence,
            "other block kept out"
        );
        assert_eq!(clock.get_global_frame(6).unwrap(), other);
        assert_eq!(fired.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// A node that did not know the committee stored a block under a
    /// certificate nobody checked. A later copy under a certificate that
    /// verifies replaces it; from then on the record holds the block.
    #[test]
    fn an_unverified_stored_certificate_is_replaced_by_a_later_copy() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = RocksClockStore::new(db.inner());
        let config = ArchivePollerConfig::default();
        let held = held_if(|header| {
            header
                .public_key_signature_bls48581
                .as_ref()
                .is_some_and(|s| s.signature == b"valid")
        });
        let signed = |certificate: &[u8]| {
            let mut frame = frame(6, 6, None, true);
            frame.header.as_mut().unwrap().public_key_signature_bls48581 =
                Some(quil_types::proto::keys::Bls48581AggregateSignature {
                    signature: certificate.to_vec(),
                    ..Default::default()
                });
            frame
        };
        clock.put_global_frame(&signed(b"forged"), None).unwrap();
        let valid = signed(b"valid");
        store_chain(&config, &held, &clock, std::slice::from_ref(&valid)).unwrap();
        eprintln!("REACH global-block checked");
        assert_eq!(
            clock.get_global_frame(6).unwrap(),
            valid,
            "unverified record kept"
        );

        let sequence = db.inner().latest_sequence_number();
        store_chain(&config, &held, &clock, &[signed(b"peer")]).unwrap();
        assert_eq!(
            db.inner().latest_sequence_number(),
            sequence,
            "verified record rewritten"
        );
    }

    /// The poller's held check is the verifier's: a peer archive's copy of
    /// the block a member finalized at its own view is no write; a record
    /// finalized at another view (the gossip check passes it, execution
    /// refuses it) is replaced by the copy.
    #[test]
    fn a_polled_copy_is_held_only_by_a_record_at_its_own_view() {
        use quil_engine::test_support::{global_committee_verifier, global_frame_finalized_at};
        use quil_types::crypto::Signer as _;
        let member = quil_crypto::FalconSigner::generate();
        let peer = quil_crypto::FalconSigner::generate();
        let committee = vec![member.public_key().to_vec()];
        let verifier = Arc::new(global_committee_verifier(committee));
        let gossip_check = |stored: &GlobalFrame| {
            verifier.verify_global_finalization_cert(stored.header.as_ref().unwrap())
        };
        let config = ArchivePollerConfig::default();
        let copy = global_frame_finalized_at(&peer, 9, 9);
        for (stored, rewritten) in [
            (global_frame_finalized_at(&member, 9, 9), false),
            (global_frame_finalized_at(&member, 9, 10), true),
        ] {
            assert!(gossip_check(&stored), "premise: the gossip check passes");
            let db = quil_store::RocksDb::open_in_memory().unwrap();
            let clock = RocksClockStore::new(db.inner());
            clock.put_global_frame(&stored, None).unwrap();
            let sequence = db.inner().latest_sequence_number();
            store_chain(
                &config,
                &verifier_block_held(verifier.clone()),
                &clock,
                std::slice::from_ref(&copy),
            )
            .unwrap();
            eprintln!("REACH global-block checked");
            if rewritten {
                assert_eq!(
                    clock.get_global_frame(9).unwrap(),
                    copy,
                    "held at another view"
                );
            } else {
                assert_eq!(
                    db.inner().latest_sequence_number(),
                    sequence,
                    "same block rewritten"
                );
                assert_eq!(clock.get_global_frame(9).unwrap(), stored);
            }
        }
    }

    /// A store that refuses writes fails every polled frame's canonical
    /// write. Each poll duty counts its refused frames as one bounded
    /// condition; a frame the clock already holds is no write and ends
    /// nothing; the next write at the highest failed frame ends it.
    #[test]
    fn a_store_refusing_writes_bounds_each_poll_duty() {
        use quil_engine::bounded_warn::failing_attempts;
        let config = ArchivePollerConfig::default();
        let unverified = held_if(|_| false);
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = RocksClockStore::new(db.inner());
        db.inner().refuse_writes(
            "Corruption: block checksum mismatch: stored = 0, computed = 1, type = 4 in 000001.sst",
        );
        let held = frame(3, 3, None, true);
        for duty in [CATCHUP_FRAME_STORE, HEAD_FRAME_STORE] {
            // Each duty its own healthy store: a frame another duty wrote
            // is already canonical there, which is no write.
            let healthy_db = quil_store::RocksDb::open_in_memory().unwrap();
            let healthy = RocksClockStore::new(healthy_db.inner());
            healthy.put_global_frame(&held, None).unwrap();
            for number in 10..60u64 {
                let chain = [frame(number, number as u8, None, true)];
                assert!(
                    store_chain_noted(duty, number, &config, &unverified, &clock, &chain).is_none(),
                    "premise: {duty}: frame {number} refused"
                );
            }
            assert_eq!(
                failing_attempts(duty),
                Some(50),
                "poll_store_unbounded: {duty}"
            );
            let skipped = store_chain_noted(
                duty,
                3,
                &config,
                &unverified,
                &healthy,
                std::slice::from_ref(&held),
            )
            .expect("an identical frame is not rewritten");
            assert_eq!(skipped.written, None, "{duty}: an identical frame");
            assert_eq!(
                failing_attempts(duty),
                Some(50),
                "{duty}: ended by no write"
            );
            let written = store_chain_noted(
                duty,
                59,
                &config,
                &unverified,
                &healthy,
                &[frame(59, 59, None, true)],
            )
            .expect("a healthy store writes");
            assert_eq!(written.written, Some(59), "{duty}: a healthy write");
            assert_eq!(
                failing_attempts(duty),
                None,
                "poll_store_end_missing: {duty}"
            );
        }
    }

    /// `frame` carrying empty requests of `bytes` decoded, two bytes each
    /// encoded.
    fn filled(mut frame: GlobalFrame, bytes: usize) -> GlobalFrame {
        use quil_types::proto::global::{MessageBundle, MessageRequest};
        frame.requests = vec![MessageBundle {
            requests: vec![
                MessageRequest::default();
                bytes / std::mem::size_of::<MessageRequest>() + 1
            ],
            timestamp: 0,
        }];
        frame
    }

    /// Held frames are bounded by what they take decoded, not by their count
    /// alone; the lowest go first, and the rest is stored with the certified
    /// frame above.
    #[test]
    fn held_frames_are_bounded_by_their_decoded_bytes() {
        const EACH: usize = 32 << 20;
        let predicate = certified();
        let mut held = Default::default();
        let mut below = frame(1, 1, None, true);
        for number in 2..=7 {
            let next = frame(number, number as u8, Some(&below), false);
            below = next.clone();
            assert!(admit(Some(&predicate), &mut held, filled(next, EACH)).is_empty());
        }
        let top = frame(8, 8, Some(&below), true);
        let chain = numbers(&admit(Some(&predicate), &mut held, top));
        eprintln!("MEASURE held frames of 32 MiB kept: {chain:?}");
        assert!(
            (chain.len() - 1) * EACH <= 128 << 20,
            "HELD-BYTES: frames {chain:?} of {EACH} bytes each were held"
        );
        assert!(
            chain.ends_with(&[7, 8]),
            "HELD-LOWEST: the lowest go first, kept {chain:?}"
        );
    }

    /// One frame past the byte bound alone is held until the certified frame
    /// above links to it: letting it go would leave it unstored each time it
    /// is fetched.
    #[test]
    fn a_held_frame_past_the_byte_bound_alone_is_kept() {
        let predicate = certified();
        let mut held = Default::default();
        let one = frame(1, 1, None, false);
        let two = frame(2, 2, Some(&one), false);
        let three = frame(3, 3, Some(&two), true);
        assert!(admit(Some(&predicate), &mut held, one).is_empty());
        assert!(admit(Some(&predicate), &mut held, filled(two, 129 << 20)).is_empty());
        let chain = numbers(&admit(Some(&predicate), &mut held, three));
        assert!(
            chain.ends_with(&[2, 3]),
            "HELD-ALONE: the frame past the bound was let go, stored {chain:?}"
        );
    }

    /// The held set is bounded; the lowest go first.
    #[test]
    fn held_frames_are_bounded() {
        let predicate = certified();
        let mut held = HeldUncertified::default();
        for number in 1..=(MAX_HELD_UNCERTIFIED as u64 + 10) {
            assert!(admit(
                Some(&predicate),
                &mut held,
                frame(number, number as u8, None, false)
            )
            .is_empty());
        }
        assert_eq!(held.frames.len(), MAX_HELD_UNCERTIFIED);
        assert_eq!(*held.frames.keys().next().unwrap(), 11);

        // What is held is counted, whatever way a frame leaves.
        let counted = |held: &HeldUncertified| {
            let bytes: u64 = held.frames.values().map(|(_, bytes)| bytes).sum();
            assert_eq!(held.bytes, bytes, "HELD-COUNT");
        };
        counted(&held);
        held.hold(20, frame(20, 21, None, false));
        counted(&held);
        held.remove(20);
        counted(&held);
        held.drop_through(100);
        counted(&held);
        assert_eq!(*held.frames.keys().next().unwrap(), 101);
    }
}

// In-process poller harness adapted from Daz's regression in #587.
#[cfg(test)]
mod forward_fill_tests {
    use super::*;
    use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader, MessageBundle};
    use std::collections::BTreeMap;

    /// Minimal frame that satisfies `RocksClockStore::put_global_frame`
    /// (header present; requests empty).
    fn mk_frame(n: u64) -> GlobalFrame {
        GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: n,
                output: vec![n as u8; 32],
                ..Default::default()
            }),
            requests: vec![],
        }
    }

    /// In-process archive: serves `0` as "latest" and exact frame numbers
    /// otherwise, with a real gRPC `NotFound` status for absent frames so the
    /// poller's NotFound-detection paths behave as in production.
    #[derive(Clone)]
    struct FakeArchive {
        frames: Arc<std::sync::Mutex<BTreeMap<u64, GlobalFrame>>>,
        requests: Arc<std::sync::Mutex<Vec<u64>>>,
        block_at: Option<u64>,
        /// Answer this frame with this error.
        fail_at: Option<(u64, fn() -> ArchiveClientError)>,
        /// Each head request's `newer_than`, and whether the head went whole.
        head_answers: Arc<std::sync::Mutex<Vec<(u64, bool)>>>,
        /// Answer every head request whole, as a server predating
        /// `if_newer_than` does.
        legacy: bool,
        /// Runs at each request by number, before the answer.
        on_fetch: Option<Arc<dyn Fn(u64) + Send + Sync>>,
        /// Time each request by number takes; a head request takes none.
        fetch_time: Duration,
        /// Runs as the poller hands on each frame, whatever its source.
        on_frame: Option<Arc<dyn Fn(u64) + Send + Sync>>,
    }

    impl FakeArchive {
        fn serving(range: std::ops::RangeInclusive<u64>) -> Self {
            let frames = range.map(|n| (n, mk_frame(n))).collect();
            Self {
                frames: Arc::new(std::sync::Mutex::new(frames)),
                requests: Arc::new(std::sync::Mutex::new(Vec::new())),
                block_at: None,
                fail_at: None,
                head_answers: Arc::new(std::sync::Mutex::new(Vec::new())),
                legacy: false,
                on_fetch: None,
                fetch_time: Duration::ZERO,
                on_frame: None,
            }
        }
    }

    #[tonic::async_trait]
    impl PollerFrameSource for FakeArchive {
        async fn get_global_frame(
            &mut self,
            frame_number: u64,
        ) -> Result<GlobalFrame, ArchiveClientError> {
            self.requests.lock().unwrap().push(frame_number);
            if let Some(on_fetch) = self.on_fetch.as_ref() {
                on_fetch(frame_number);
            }
            if frame_number != 0 && !self.fetch_time.is_zero() {
                tokio::time::sleep(self.fetch_time).await;
            }
            if self.block_at == Some(frame_number) {
                std::future::pending::<()>().await;
            }
            if let Some((_, error)) = self.fail_at.filter(|(at, _)| *at == frame_number) {
                return Err(error());
            }
            let frames = self.frames.lock().unwrap();
            let found = if frame_number == 0 {
                frames.values().next_back().cloned()
            } else {
                frames.get(&frame_number).cloned()
            };
            found.ok_or_else(|| {
                ArchiveClientError::Rpc(tonic::Status::not_found(format!(
                    "frame {frame_number} not found"
                )))
            })
        }

        async fn get_global_head(
            &mut self,
            newer_than: u64,
        ) -> Result<GlobalFrame, ArchiveClientError> {
            let mut head = self.get_global_frame(0).await?;
            let newer = head
                .header
                .as_ref()
                .is_some_and(|h| h.frame_number > newer_than);
            let whole = self.legacy || newer_than == 0 || newer;
            if !whole {
                head.requests.clear();
            }
            self.head_answers.lock().unwrap().push((newer_than, whole));
            Ok(head)
        }
    }

    #[tokio::test]
    async fn fetch_reconnects_only_for_transport_failures() {
        struct BrokenSource(bool);
        #[tonic::async_trait]
        impl PollerFrameSource for BrokenSource {
            async fn get_global_frame(
                &mut self,
                number: u64,
            ) -> Result<GlobalFrame, ArchiveClientError> {
                if self.0 {
                    Err(ArchiveClientError::Rpc(tonic::Status::from_error(
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "connection closed",
                        )),
                    )))
                } else {
                    Ok(mk_frame(number))
                }
            }
            async fn get_global_head(
                &mut self,
                _newer_than: u64,
            ) -> Result<GlobalFrame, ArchiveClientError> {
                self.get_global_frame(0).await
            }
        }
        let reconnects = std::sync::atomic::AtomicUsize::new(0);
        let connect = |_| {
            reconnects.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            async { Ok(BrokenSource(false)) }
        };
        let mut source = BrokenSource(true);
        let mut traffic = ConnectionTraffic::new();
        let frame = fetch_frame(
            &mut source,
            "archive:1",
            7,
            0,
            &connect,
            Duration::from_secs(1),
            &mut traffic,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(frame.header.unwrap().frame_number, 7);
        assert_eq!(reconnects.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(traffic.frames, 1);

        let mut missing = FakeArchive::serving(1..=1);
        let connect = |_| {
            reconnects.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            async { Ok(FakeArchive::serving(1..=7)) }
        };
        assert!(
            matches!(fetch_frame(&mut missing, "archive:1", 7, 0, &connect, Duration::from_secs(1), &mut traffic)
            .await.unwrap(), Err(ArchiveClientError::Rpc(status)) if status.code() == tonic::Code::NotFound)
        );
        assert_eq!(
            reconnects.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "an application status must not reconnect or bypass endpoint rotation"
        );
    }

    /// The dial of an archive this node cannot reach.
    fn refused() -> ArchiveClientError {
        ArchiveClientError::Rpc(tonic::Status::from_error(Box::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        ))))
    }

    /// An archive that answers each head request with an error status.
    fn erring() -> FakeArchive {
        let mut archive = FakeArchive::serving(1..=1);
        archive.fail_at = Some((0, || {
            ArchiveClientError::Rpc(tonic::Status::internal("no head"))
        }));
        archive
    }

    /// A poller run in paused time.
    #[derive(Default)]
    struct Polling<'a> {
        endpoints: &'a [&'a str],
        secs: u64,
        /// Time each dial takes.
        dial: Duration,
        /// Gossip delivers and stores a frame every 7 s, from frame 2 on.
        gossip: bool,
        /// An endpoint added after this many seconds.
        learned: Option<(u64, &'a str)>,
        /// The store holds the genesis frame, so the poller fills from it.
        genesis: bool,
        /// The poller's poke, and the seconds that set it.
        poke: Option<(Arc<PollerPoke>, std::ops::RangeInclusive<u64>)>,
    }

    /// What a [`Polling`] did.
    struct Polled {
        lines: Vec<BTreeMap<String, String>>,
        /// Each dial's start and endpoint.
        dials: Vec<(Duration, String)>,
        /// Each frame gossip stored that was handed on, with its wait.
        waits: Vec<(u64, Duration)>,
    }

    impl Polling<'_> {
        /// Runs the poller: `answer(endpoint, n)` is what dial number `n`
        /// (from 1, over all endpoints) reaches; none refuses it.
        fn run(
            self,
            answer: impl Fn(&str, usize) -> Option<FakeArchive> + Send + Sync + 'static,
        ) -> Polled {
            let dials: Arc<std::sync::Mutex<Vec<(Duration, String)>>> = Default::default();
            let waits: Arc<std::sync::Mutex<Vec<(u64, Duration)>>> = Default::default();
            let (dialed, waited) = (dials.clone(), waits.clone());
            let lines = crate::health_conditions::tests::logged(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .start_paused(true)
                    .build()
                    .unwrap();
                runtime.block_on(self.polled(answer, dialed, waited));
            });
            let dials = dials.lock().unwrap().clone();
            let waits = waits.lock().unwrap().clone();
            Polled {
                lines,
                dials,
                waits,
            }
        }

        async fn polled(
            self,
            answer: impl Fn(&str, usize) -> Option<FakeArchive> + Send + Sync + 'static,
            dials: Arc<std::sync::Mutex<Vec<(Duration, String)>>>,
            waits: Arc<std::sync::Mutex<Vec<(u64, Duration)>>>,
        ) {
            const GOSSIP_EVERY: u64 = 7;
            let started = tokio::time::Instant::now();
            let tmp = tempfile::TempDir::new().unwrap();
            let db = quil_store::RocksDb::open(tmp.path()).unwrap();
            let store = Arc::new(RocksClockStore::new(db.inner()));
            if self.genesis {
                store.put_global_frame(&mk_frame(0), None).unwrap();
            }
            // No time out of the rotation: every tick may try each endpoint.
            let pool = Arc::new(ArchiveEndpointPool::new(Duration::ZERO));
            for endpoint in self.endpoints {
                pool.add(endpoint.to_string()).await;
            }
            // Its clock is the host's, so a stamp stays fresh in paused time.
            let gossip = self.gossip.then(GossipFreshness::new);
            if let Some(gossip) = &gossip {
                for n in [0, 1] {
                    store.put_global_frame(&mk_frame(n), None).unwrap();
                }
                gossip.stamp(1);
            }
            let on_frame: OnFrameCallback = Arc::new(move |frame: &GlobalFrame| {
                let number = frame.header.as_ref().unwrap().frame_number;
                let stored = Duration::from_secs(number.saturating_sub(1) * GOSSIP_EVERY);
                let wait = started.elapsed().saturating_sub(stored);
                waits.lock().unwrap().push((number, wait));
            });
            let cancel = CancellationToken::new();
            let dial = self.dial;
            let poller = tokio::spawn(run_archive_poller_with_connector(
                pool.clone(),
                store.clone(),
                ArchivePollerConfig {
                    forward_fill: true,
                    gossip_freshness: gossip.clone(),
                    on_frame: Some(on_frame),
                    poke: self.poke.as_ref().map(|(poke, _)| poke.clone()),
                    ..Default::default()
                },
                Arc::new(|_: &RocksClockStore, _: &GlobalFrame| false),
                cancel.clone(),
                move |addr: String| {
                    let number = {
                        let mut dials = dials.lock().unwrap();
                        dials.push((started.elapsed(), addr.clone()));
                        dials.len()
                    };
                    let answer = answer(&addr, number).ok_or_else(refused);
                    async move {
                        tokio::time::sleep(dial).await;
                        answer
                    }
                },
            ));
            for second in 1..=self.secs {
                tokio::time::sleep_until(started + Duration::from_secs(second)).await;
                if let Some((_, endpoint)) = self.learned.filter(|(at, _)| *at == second) {
                    pool.add(endpoint.to_string()).await;
                }
                if let Some((poke, set)) = &self.poke {
                    if set.contains(&second) {
                        poke.set();
                    }
                }
                if let Some(gossip) = gossip.as_ref().filter(|_| second % GOSSIP_EVERY == 0) {
                    let number = second / GOSSIP_EVERY + 1;
                    store.put_global_frame(&mk_frame(number), None).unwrap();
                    gossip.stamp(number);
                }
            }
            cancel.cancel();
            poller.await.unwrap();
        }
    }

    /// A poke ends the poller's backoff, whether its endpoint had nothing new
    /// or lacked a frame, and the next poll asks the next endpoint: the frame
    /// a proposal or vote waits for comes from another archive than the one
    /// last asked. The poke is answered once.
    #[test]
    fn a_poke_ends_the_backoff_and_asks_the_next_endpoint() {
        for (what, at, lacks) in [
            ("an endpoint with nothing new", 7, 6),
            ("an endpoint lacking a frame", 2, 4),
        ] {
            let poke = Arc::new(PollerPoke::default());
            let polled = Polling {
                endpoints: &SIX_ARCHIVES[..2],
                secs: 11,
                genesis: true,
                poke: Some((poke.clone(), at..=at)),
                ..Default::default()
            }
            .run(move |_, number| {
                let archive = FakeArchive::serving(1..=6);
                if number == 1 {
                    archive.frames.lock().unwrap().remove(&lacks);
                }
                Some(archive)
            });
            let dials = &polled.dials;
            assert!(
                dials
                    .get(1)
                    .is_some_and(|(dialed, _)| *dialed <= Duration::from_secs(at + 1)),
                "POKE IGNORED: {what}: the backoff ran out first: {dials:?}"
            );
            assert_eq!(dials.len(), 2, "{what}: one poke, one dial: {dials:?}");
            assert_ne!(dials[0].1, dials[1].1, "{what}: the next endpoint");
            let handed_on: std::collections::BTreeSet<_> =
                polled.waits.iter().map(|(number, _)| *number).collect();
            assert_eq!(handed_on, (1..=6).collect(), "{what}");
            assert!(!poke.is_set(), "{what}: the poll took the poke");
        }
    }

    /// A wait that no poll ends sets the poke again at each recheck. The
    /// polls it brings are still [`POKED_POLL_FLOOR`] apart.
    #[test]
    fn polls_made_for_a_standing_poke_keep_their_floor() {
        let poke = Arc::new(PollerPoke::default());
        let polled = Polling {
            endpoints: &SIX_ARCHIVES,
            secs: 70,
            poke: Some((poke, 10..=70)),
            ..Default::default()
        }
        .run(|_, _| Some(FakeArchive::serving(1..=5)));
        let dials: Vec<_> = polled
            .dials
            .iter()
            .filter(|(at, _)| *at >= Duration::from_secs(10))
            .collect();
        assert!(dials.len() >= 20, "setup: the poke brings polls: {dials:?}");
        assert!(
            dials
                .windows(2)
                .all(|pair| pair[1].0 - pair[0].0 >= POKED_POLL_FLOOR),
            "NO FLOOR: {} dials in a minute: {dials:?}",
            dials.len()
        );
    }

    /// What the poller logs over `secs` of paused time on a pool of
    /// `endpoints`: `connects(endpoint, attempt)` says whether attempt number
    /// `attempt` (from 1, over all endpoints) connects, to an archive serving
    /// frames 1 to 5. With the lines, each attempt's endpoint.
    fn polled_lines(
        endpoints: &[&str],
        secs: u64,
        connects: impl Fn(&str, usize) -> bool + Send + Sync + 'static,
    ) -> (Vec<BTreeMap<String, String>>, Vec<String>) {
        let polled = Polling {
            endpoints,
            secs,
            ..Default::default()
        }
        .run(move |addr, attempt| connects(addr, attempt).then(|| FakeArchive::serving(1..=5)));
        let attempts = polled.dials.into_iter().map(|(_, addr)| addr).collect();
        (polled.lines, attempts)
    }

    /// The places in `lines` of those whose message contains `text`.
    fn places(lines: &[BTreeMap<String, String>], text: &str) -> Vec<usize> {
        (0..lines.len())
            .filter(|&i| lines[i].get("message").is_some_and(|m| m.contains(text)))
            .collect()
    }

    /// A node that reaches no archive warns once, when the last of them has
    /// failed, not at each retry, and says when one answers again.
    #[test]
    fn a_node_reaching_no_archive_warns_once_and_logs_the_end() {
        const FAILING: usize = 10;
        let (lines, attempts) = polled_lines(
            &["192.0.2.1:8340", "192.0.2.2:8340", "192.0.2.3:8340"],
            600,
            |_, attempt| attempt > FAILING,
        );
        assert!(attempts.len() > FAILING, "setup: {} tries", attempts.len());
        let warned = places(&lines, "no known archive answers this node");
        assert_eq!(warned.len(), 1, "all_archives_unreachable_lines");
        let warning = &lines[warned[0]];
        assert_eq!(warning["level"], "WARN");
        assert_eq!(warning["endpoints"], "3");
        assert!(warning["error"].contains("connection refused"));
        assert!(warning["action"].contains("firewall"));
        assert_eq!(
            places(&lines[..warned[0]], "blacklisted archive endpoint").len(),
            3,
            "warned_before_each_archive_failed"
        );
        let ended = places(&lines, "an archive answers this node again");
        assert_eq!(ended.len(), 1, "archives_answer_again_lines");
        assert!(ended[0] > warned[0]);
        assert_eq!(lines[ended[0]]["level"], "INFO");
    }

    /// Archives that stay down while another answers are no such outage.
    #[test]
    fn a_node_reaching_one_archive_does_not_warn_of_all() {
        let (lines, attempts) = polled_lines(
            &["192.0.2.1:8340", "192.0.2.2:8340", "192.0.2.3:8340"],
            600,
            |addr, _| addr == "192.0.2.3:8340",
        );
        let down = |addr: &str| attempts.iter().filter(|a| *a == addr).count();
        assert!(
            down("192.0.2.1:8340") > 1 && down("192.0.2.2:8340") > 1,
            "setup: {attempts:?}"
        );
        let warned = places(&lines, "no known archive answers this node");
        assert!(warned.is_empty(), "warned_while_an_archive_answers");
    }

    const SIX_ARCHIVES: [&str; 6] = [
        "192.0.2.1:8340",
        "192.0.2.2:8340",
        "192.0.2.3:8340",
        "192.0.2.4:8340",
        "192.0.2.5:8340",
        "192.0.2.6:8340",
    ];

    /// The endpoints of `dials` started in `secs`, sorted.
    fn dialed_in(dials: &[(Duration, String)], secs: std::ops::Range<u64>) -> Vec<&str> {
        let mut dialed: Vec<&str> = dials
            .iter()
            .filter(|(at, _)| secs.contains(&at.as_secs()))
            .map(|(_, addr)| addr.as_str())
            .collect();
        dialed.sort_unstable();
        dialed
    }

    /// A node that gossip feeds but whose dials all fail tries each archive
    /// once when a head poll is due, says that none answers, and waits the
    /// usual interval before it tries them again. The frames gossip stores
    /// are handed on meanwhile, as soon as between two polls.
    #[test]
    fn a_due_poll_tries_every_archive_while_gossip_carries_the_head() {
        let polled = Polling {
            endpoints: &SIX_ARCHIVES,
            secs: 260,
            dial: Duration::from_secs(10),
            gossip: true,
            ..Default::default()
        }
        .run(|_, _| None);
        let dials = &polled.dials;
        assert_eq!(
            dialed_in(dials, 0..100),
            SIX_ARCHIVES,
            "due_poll_left_an_archive_untried: {dials:?}"
        );
        assert!(
            dialed_in(dials, 100..175).is_empty(),
            "round_repeated_before_the_interval: {dials:?}"
        );
        assert_eq!(
            dialed_in(dials, 175..260),
            SIX_ARCHIVES,
            "second_round_incomplete: {dials:?}"
        );
        let warned = places(&polled.lines, "no known archive answers this node");
        assert_eq!(warned.len(), 1, "blocked_path_lines");
        assert_eq!(polled.lines[warned[0]]["scope"], "local");
        let waits = &polled.waits;
        assert!(waits.len() > 30, "setup: {waits:?}");
        let longest = waits.iter().map(|(_, wait)| *wait).max().unwrap();
        assert!(
            longest <= Duration::from_secs(6),
            "stored_frame_waited_for_a_dial: {waits:?}"
        );
    }

    /// The first archive to answer ends the round, and dials that fail at
    /// once are no closer together than the poller's ticks.
    #[test]
    fn a_due_poll_ends_at_the_first_archive_that_answers() {
        let polled = Polling {
            endpoints: &SIX_ARCHIVES,
            secs: 200,
            gossip: true,
            ..Default::default()
        }
        .run(|addr, _| (addr == SIX_ARCHIVES[2]).then(|| FakeArchive::serving(1..=1)));
        let dials = &polled.dials;
        assert_eq!(
            dialed_in(dials, 0..200),
            SIX_ARCHIVES[..3],
            "round_did_not_end_at_the_answer: {dials:?}"
        );
        assert!(
            dials
                .windows(2)
                .all(|pair| pair[1].0 - pair[0].0 >= Duration::from_secs(1)),
            "dialed_faster_than_the_ticker: {dials:?}"
        );
        assert!(places(&polled.lines, "no known archive answers this node").is_empty());
    }

    /// An error status is an answer: it ends the round too, so archives that
    /// return errors are asked no more often than ones that serve.
    #[test]
    fn a_due_poll_ends_at_an_archive_answering_with_an_error() {
        let polled = Polling {
            endpoints: &SIX_ARCHIVES,
            secs: 100,
            gossip: true,
            ..Default::default()
        }
        .run(|_, _| Some(erring()));
        assert_eq!(
            polled.dials.len(),
            1,
            "error_status_did_not_end_the_round: {:?}",
            polled.dials
        );
    }

    /// An archive learned during a round is tried in that round.
    #[test]
    fn an_archive_learned_during_a_round_is_tried_in_it() {
        let polled = Polling {
            endpoints: &SIX_ARCHIVES[..2],
            secs: 100,
            dial: Duration::from_secs(10),
            gossip: true,
            learned: Some((15, SIX_ARCHIVES[2])),
            ..Default::default()
        }
        .run(|_, _| None);
        assert_eq!(
            dialed_in(&polled.dials, 0..100),
            SIX_ARCHIVES[..3],
            "learned_archive_left_out: {:?}",
            polled.dials
        );
    }

    /// Archives that answer with nothing but errors are reached: the node
    /// does not report its own path, it says that none serves it, once, and
    /// when one does again.
    #[test]
    fn archives_answering_only_with_errors_are_not_reported_as_unreachable() {
        const FAILING: usize = 10;
        let polled = Polling {
            endpoints: &SIX_ARCHIVES[..3],
            secs: 60,
            ..Default::default()
        }
        .run(|_, number| {
            Some(if number > FAILING {
                FakeArchive::serving(1..=5)
            } else {
                erring()
            })
        });
        let lines = &polled.lines;
        assert!(
            places(lines, "no known archive answers this node").is_empty(),
            "error_status_reported_as_a_blocked_path"
        );
        let warned = places(lines, "no known archive serves this node");
        assert_eq!(warned.len(), 1, "error_status_lines");
        let warning = &lines[warned[0]];
        assert_eq!(warning["level"], "WARN");
        assert_eq!(warning["scope"], "peer");
        assert_eq!(warning["endpoints"], "3");
        assert_eq!(warning["answering_with_errors"], "3");
        assert!(warning["error"].contains("no head"));
        let ended = places(lines, "an archive serves this node again");
        assert_eq!(ended.len(), 1, "archives_serve_again_lines");
        assert!(ended[0] > warned[0]);
    }

    type CheckedOn = Arc<std::sync::Mutex<Vec<(u64, &'static str, std::thread::ThreadId)>>>;

    /// A `gate` that passes every frame and notes where it ran.
    fn passing(
        gate: &'static str,
        checked_on: &CheckedOn,
    ) -> Arc<dyn Fn(&GlobalFrame) -> bool + Send + Sync> {
        let checked_on = checked_on.clone();
        Arc::new(move |frame| {
            let number = frame.header.as_ref().map_or(0, |h| h.frame_number);
            let thread = std::thread::current().id();
            checked_on.lock().unwrap().push((number, gate, thread));
            true
        })
    }

    struct Rig {
        _tmp: tempfile::TempDir,
        store: Arc<RocksClockStore>,
        seen: Arc<std::sync::Mutex<Vec<u64>>>,
        /// The head target each `on_frame` saw.
        targets: Arc<std::sync::Mutex<Vec<u64>>>,
        /// The gate and thread of each check of a frame, by its number.
        checked_on: CheckedOn,
        cancel: CancellationToken,
        poller: tokio::task::JoinHandle<()>,
    }

    /// Spawn the real poller loop (forward_fill on — every node role runs
    /// with it) against `fake`, over a fresh Rocks
    /// store optionally pre-seeded with frames. `gossip` selects the role:
    /// `None` = archive mode (always RPC-polls); `Some` = regular-node mode
    /// (the poller consults the freshness signal first — an unstamped signal
    /// models a client whose gossip mesh has delivered nothing, so it falls
    /// through to the same RPC head-poll + forward-fill path).
    async fn spawn_poller(
        fake: FakeArchive,
        seed_frames: &[u64],
        gossip: Option<Arc<GossipFreshness>>,
    ) -> Rig {
        spawn_poller_with_jump(fake, seed_frames, gossip, None).await
    }

    /// As `spawn_poller`, but able to wire the runtime far-behind rescue hook —
    /// the branch that decides whether a regular node state-jumps or crawls.
    async fn spawn_poller_with_jump(
        fake: FakeArchive,
        seed_frames: &[u64],
        gossip: Option<Arc<GossipFreshness>>,
        far_behind_jump: Option<FarBehindJump>,
    ) -> Rig {
        let archives = ["fake-archive:8340"];
        spawn_poller_over(&archives, fake, seed_frames, gossip, far_behind_jump).await
    }

    /// As `spawn_poller_with_jump`, over several `archives` answering alike.
    async fn spawn_poller_over(
        archives: &[&str],
        fake: FakeArchive,
        seed_frames: &[u64],
        gossip: Option<Arc<GossipFreshness>>,
        far_behind_jump: Option<FarBehindJump>,
    ) -> Rig {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = quil_store::RocksDb::open(tmp.path()).unwrap();
        let store = Arc::new(RocksClockStore::new(db.inner()));
        for n in seed_frames {
            store.put_global_frame(&mk_frame(*n), None).unwrap();
        }

        let pool = Arc::new(ArchiveEndpointPool::new(Duration::from_secs(60)));
        for archive in archives {
            pool.add((*archive).into()).await;
        }

        let seen: Arc<std::sync::Mutex<Vec<u64>>> = Arc::new(std::sync::Mutex::new(vec![]));
        let seen_cb = seen.clone();
        let targets: Arc<std::sync::Mutex<Vec<u64>>> = Arc::new(std::sync::Mutex::new(vec![]));
        let targets_cb = targets.clone();
        let head_target = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let head_cb = head_target.clone();
        let frame_hook = fake.on_frame.clone();
        let checked_on = CheckedOn::default();
        let config = ArchivePollerConfig {
            frame_validator: Some(passing("valid", &checked_on)),
            frame_certified: Some(passing("certified", &checked_on)),
            poll_interval: Duration::from_millis(20),
            call_timeout: Duration::from_secs(1),
            forward_fill: true,
            gossip_freshness: gossip,
            far_behind_jump,
            head_target: Some(head_target),
            on_frame: Some(Arc::new(move |f: &GlobalFrame| {
                if let Some(h) = f.header.as_ref() {
                    seen_cb.lock().unwrap().push(h.frame_number);
                    targets_cb
                        .lock()
                        .unwrap()
                        .push(head_cb.load(std::sync::atomic::Ordering::Relaxed));
                    if let Some(hook) = frame_hook.as_ref() {
                        hook(h.frame_number);
                    }
                }
            })),
            ..Default::default()
        };

        let cancel = CancellationToken::new();
        let poller = tokio::spawn(run_archive_poller_with_connector(
            pool,
            store.clone(),
            config,
            Arc::new(|clock: &RocksClockStore, frame: &GlobalFrame| {
                clock.holds_global_block(frame, |_| false)
            }),
            cancel.clone(),
            move |_addr: String| {
                let f = fake.clone();
                async move { Ok::<_, ArchiveClientError>(f) }
            },
        ));
        Rig {
            _tmp: tmp,
            store,
            seen,
            targets,
            checked_on,
            cancel,
            poller,
        }
    }

    /// Wait (bounded) until the store's latest-frame cursor reaches `head`,
    /// then stop the poller. Returns whether the head was reached at all.
    async fn await_head_then_stop(rig: &Rig, head: u64) -> bool {
        await_head_within(rig, head, Duration::from_secs(5)).await
    }

    /// As `await_head_then_stop`, waiting up to `limit`.
    async fn await_head_within(rig: &Rig, head: u64, limit: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        let mut reached = false;
        while tokio::time::Instant::now() < deadline {
            if rig.store.get_latest_frame_number() == Some(head) {
                reached = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        rig.cancel.cancel();
        reached
    }

    /// Both gates check frame `number` of a poller over `seeded` whose
    /// archive serves up to 5, in order, and not on the runtime's thread.
    async fn assert_polled_off_the_runtime(seeded: &[u64], number: u64) {
        let rig = spawn_poller(FakeArchive::serving(1..=5), seeded, None).await;
        assert!(await_head_then_stop(&rig, 5).await, "premise: head 5");
        rig.poller.await.unwrap();
        let checked = rig.checked_on.lock().unwrap();
        let checks: Vec<_> = checked.iter().filter(|check| check.0 == number).collect();
        let gates: Vec<_> = checks.iter().map(|check| check.1).collect();
        assert_eq!(gates, ["valid", "certified"], "premise: frame {number}");
        let runtime = std::thread::current().id();
        assert!(
            checks.iter().all(|check| check.2 != runtime),
            "CHECKED-ON-THE-RUNTIME: frame {number}: {checks:?}"
        );
    }

    #[tokio::test]
    async fn a_catch_up_frame_is_checked_off_the_runtime() {
        assert_polled_off_the_runtime(&[0, 1, 2], 3).await;
    }

    #[tokio::test]
    async fn a_polled_head_is_checked_off_the_runtime() {
        assert_polled_off_the_runtime(&[0, 1, 2, 3, 4], 5).await;
    }

    /// The poller asks for the head whole only when it is newer than its own:
    /// an archive that is not ahead answers with the header, which is all the
    /// poller reads then, while a newer head still arrives whole and is
    /// stored with its bundles. A server that ignores the request sends the
    /// whole head each time, and the poller makes the same progress.
    #[tokio::test]
    async fn head_polls_ask_for_the_whole_head_only_when_it_is_newer() {
        for legacy in [false, true] {
            let mut fake = FakeArchive::serving(1..=5);
            fake.legacy = legacy;
            for (n, frame) in fake.frames.lock().unwrap().iter_mut() {
                frame.requests.push(MessageBundle {
                    timestamp: *n as i64,
                    ..Default::default()
                });
            }
            let answers = fake.head_answers.clone();
            let rig = spawn_poller(fake, &[0, 1, 2, 3, 4], None).await;
            tokio::time::timeout(Duration::from_secs(5), async {
                while answers.lock().unwrap().len() < 2 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the poller polls the head twice");
            rig.cancel.cancel();
            rig.poller.await.unwrap();
            assert_eq!(
                answers.lock().unwrap()[..2],
                [(4, true), (5, legacy)],
                "head 5 whole for a poller at 4, then whole again only from a legacy server ({legacy})",
            );
            assert_eq!(*rig.seen.lock().unwrap(), vec![5]);
            assert_eq!(
                rig.store.get_global_frame(5).unwrap().requests.len(),
                1,
                "the newer head is stored whole"
            );
        }
    }

    /// A poller that cannot read its stored head waits for it: taken for a
    /// fresh store, it fetched every frame from the first again.
    #[tokio::test]
    async fn a_failed_read_of_the_stored_head_does_not_restart_the_poller_from_one() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = quil_store::RocksDb::open(tmp.path()).unwrap();
        let store = Arc::new(RocksClockStore::new(db.inner()));
        for n in 0..=4 {
            store.put_global_frame(&mk_frame(n), None).unwrap();
        }
        let index = quil_store::encoding::clock_global_latest_index();
        let unreadable = quil_store::testing::UnreadableValue::new(&db.inner(), &index);
        let cancel = CancellationToken::new();
        let read = tokio::spawn({
            let (store, cancel) = (store.clone(), cancel.clone());
            async move { stored_head(&store, &cancel).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        unreadable.repair();
        assert_eq!(read.await.unwrap(), Some(4), "POLLER-FROM-ONE");

        // Shutdown ends the wait.
        let unreadable = quil_store::testing::UnreadableValue::new(&db.inner(), &index);
        cancel.cancel();
        assert_eq!(stored_head(&store, &cancel).await, None);
        unreadable.repair();
    }

    /// A poller over a store without frames starts at 0 at once.
    #[tokio::test]
    async fn a_poller_over_a_fresh_store_starts_at_zero() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = quil_store::RocksDb::open(tmp.path()).unwrap();
        let store = RocksClockStore::new(db.inner());
        assert_eq!(
            stored_head(&store, &CancellationToken::new()).await,
            Some(0)
        );
    }

    #[tokio::test]
    async fn genesis_only_archive_fills_from_frame_one() {
        let rig = spawn_poller(FakeArchive::serving(1..=5), &[0], None).await;
        assert!(await_head_then_stop(&rig, 5).await);
        rig.poller.await.unwrap();
        assert_eq!(*rig.seen.lock().unwrap(), vec![1, 2, 3, 4, 5]);
    }

    /// The frames an archive poller replays over `archives`, all answering
    /// alike and failing at frame 5 of 30: once it reaches the head, or has
    /// asked for frame 5 eight times.
    async fn filled_past_frame_five(archives: &[&str], fake: FakeArchive) -> Vec<u64> {
        let requests = fake.requests.clone();
        let rig = spawn_poller_over(archives, fake, &[0], None, None).await;
        tokio::time::timeout(Duration::from_secs(600), async {
            while rig.store.get_latest_frame_number() != Some(30)
                && requests.lock().unwrap().iter().filter(|n| **n == 5).count() < 8
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the poller fills to the head or keeps asking");
        rig.cancel.cancel();
        rig.poller.await.unwrap();
        let seen = rig.seen.lock().unwrap().clone();
        seen
    }

    const THREE_ARCHIVES: [&str; 3] = ["archive-1:8340", "archive-2:8340", "archive-3:8340"];

    /// A frame each archive's answer for is refused before its decode is
    /// passed over as one that fails validation is: no archive will serve
    /// another, and the frames past it would never be fetched. One archive
    /// refused again and again does not end the wait: another may serve the
    /// genuine frame.
    #[tokio::test(start_paused = true)]
    async fn a_frame_refused_from_three_archives_is_passed_over() {
        let mut fake = FakeArchive::serving(1..=30);
        fake.fail_at = Some((5, || ArchiveClientError::FrameRefused("too large".into())));
        let seen = filled_past_frame_five(&THREE_ARCHIVES, fake.clone()).await;
        assert_eq!(
            seen,
            (1..=30).filter(|n| *n != 5).collect::<Vec<u64>>(),
            "FILL-REFUSED: a frame every archive's answer for is refused holds the fill"
        );

        fake.requests.lock().unwrap().clear();
        let seen = filled_past_frame_five(&THREE_ARCHIVES[..1], fake).await;
        assert_eq!(
            seen,
            [1, 2, 3, 4],
            "FILL-REFUSED-ALONE: one archive ended the wait"
        );
    }

    /// An archive that cannot be asked says nothing about the frame: neither
    /// a transport error nor a timeout from three archives ends the wait.
    #[tokio::test(start_paused = true)]
    async fn a_frame_no_archive_could_be_asked_for_is_not_passed_over() {
        let mut broken = FakeArchive::serving(1..=30);
        broken.fail_at = Some((5, || {
            ArchiveClientError::Rpc(tonic::Status::unavailable("connection closed"))
        }));
        let mut silent = FakeArchive::serving(1..=30);
        silent.block_at = Some(5);
        for (name, fake) in [("transport errors", broken), ("timeouts", silent)] {
            let seen = filled_past_frame_five(&THREE_ARCHIVES, fake).await;
            assert_eq!(seen, [1, 2, 3, 4], "FILL-UNASKED: {name} ended the wait");
        }
    }

    /// Each frame a tick replays sees the head the tick catches up to, so
    /// only the head itself reads as caught up (the node's prover lifecycle
    /// proposes nothing at a replayed frame).
    #[tokio::test]
    async fn a_replayed_frame_sees_the_head_its_tick_catches_up_to() {
        let rig = spawn_poller(
            FakeArchive::serving(1..=5),
            &[0],
            Some(GossipFreshness::new()),
        )
        .await;
        assert!(await_head_then_stop(&rig, 5).await);
        rig.poller.await.unwrap();
        assert_eq!(*rig.seen.lock().unwrap(), vec![1, 2, 3, 4, 5]);
        assert_eq!(*rig.targets.lock().unwrap(), vec![5; 5]);
    }

    /// GLOBAL moves on while a tick replays its backlog: a frame gossip
    /// delivers meanwhile raises the head the later frames see, so the
    /// frame just below the tick's own target does not read as the head
    /// (a node's prover lifecycle planned a join 84 frames behind GLOBAL
    /// at the end of an 18-minute catch-up, 2026-11-13).
    #[tokio::test]
    async fn a_replayed_frame_sees_a_head_gossip_delivered_during_its_tick() {
        let gossip = GossipFreshness::new();
        let during = gossip.clone();
        let mut fake = FakeArchive::serving(1..=5);
        fake.on_fetch = Some(Arc::new(move |n| {
            if n == 3 {
                during.stamp(9);
            }
        }));
        let rig = spawn_poller(fake, &[0], Some(gossip)).await;
        assert!(await_head_then_stop(&rig, 5).await);
        rig.poller.await.unwrap();
        assert_eq!(*rig.seen.lock().unwrap(), vec![1, 2, 3, 4, 5]);
        assert_eq!(
            *rig.targets.lock().unwrap(),
            vec![5, 5, 9, 9, 9],
            "replayed_frame_read_as_head: a frame behind the gossip head saw the tick's stale target"
        );
    }

    /// GLOBAL moves on during a slow fill while gossip delivers nothing: the
    /// fill's last frames see the head as it is by then, not the one polled
    /// before the fill, so neither reads as the head.
    #[tokio::test(start_paused = true)]
    async fn a_slow_fill_sees_a_head_that_moved_while_gossip_was_quiet() {
        let mut fake = FakeArchive::serving(1..=20);
        fake.fetch_time = Duration::from_millis(900);
        let frames = fake.frames.clone();
        fake.on_fetch = Some(Arc::new(move |n| {
            if n == 15 {
                frames
                    .lock()
                    .unwrap()
                    .extend((21..=24).map(|n| (n, mk_frame(n))));
            }
        }));
        let rig = spawn_poller(fake, &[0], Some(GossipFreshness::new())).await;
        assert!(await_head_within(&rig, 24, Duration::from_secs(60)).await);
        rig.poller.await.unwrap();
        assert_eq!(*rig.seen.lock().unwrap(), (1..=24).collect::<Vec<_>>());
        assert_eq!(
            *rig.targets.lock().unwrap(),
            [vec![20; 18], vec![24; 6]].concat(),
            "stale_fill_head_read_as_head: the last frames of a slow fill saw the head polled before it"
        );
    }

    /// Gossip delivers the frame above the polled head during a slow fill:
    /// the polled head is as old as the fill by its end, so it is polled again
    /// and not handed on as the current one.
    #[tokio::test(start_paused = true)]
    async fn a_polled_head_gossip_passed_during_the_fill_is_polled_again() {
        let mut fake = FakeArchive::serving(1..=20);
        fake.fetch_time = Duration::from_millis(900);
        let frames = fake.frames.clone();
        let gossip = GossipFreshness::new();
        let during = gossip.clone();
        fake.on_fetch = Some(Arc::new(move |n| {
            if n == 15 {
                let newer = (21..=24).map(|n| (n, mk_frame(n)));
                frames.lock().unwrap().extend(newer);
                during.stamp(21);
            }
        }));
        let rig = spawn_poller(fake, &[0], Some(gossip)).await;
        assert!(await_head_within(&rig, 24, Duration::from_secs(60)).await);
        rig.poller.await.unwrap();
        assert_eq!(*rig.seen.lock().unwrap(), (1..=24).collect::<Vec<_>>());
        assert_eq!(
            *rig.targets.lock().unwrap(),
            [vec![20; 14], vec![21; 5], vec![24; 5]].concat(),
            "stale_polled_head_read_as_head: the polled head was handed on after gossip passed it"
        );
    }

    /// A slow fill polls the head again once, before its last frames, and
    /// goes on when the head has not moved.
    #[tokio::test(start_paused = true)]
    async fn a_slow_fill_polls_the_head_again_once_and_finishes() {
        let mut fake = FakeArchive::serving(1..=20);
        fake.fetch_time = Duration::from_millis(900);
        let answers = fake.head_answers.clone();
        let rig = spawn_poller(fake, &[0], Some(GossipFreshness::new())).await;
        assert!(
            await_head_within(&rig, 20, Duration::from_secs(60)).await,
            "slow_fill_never_ends: head 20 not reached"
        );
        rig.poller.await.unwrap();
        assert_eq!(*rig.seen.lock().unwrap(), (1..=20).collect::<Vec<_>>());
        let mut behind = answers.lock().unwrap().clone();
        behind.retain(|&(newer_than, _)| newer_than < 20);
        assert_eq!(
            behind,
            vec![(0, true), (18, true)],
            "one head poll before the fill and one before its last frames"
        );
    }

    /// Gossip stops while the poller drains the frames it stored: the last of
    /// them see the head an archive reports, not the last one gossip
    /// delivered.
    #[tokio::test(start_paused = true)]
    async fn a_drain_gossip_went_quiet_under_sees_the_archive_head() {
        let started = Instant::now()
            .checked_sub(Duration::from_secs(60))
            .expect("the host has been up a minute");
        let gossip = Arc::new(GossipFreshness {
            base: started,
            last_millis: Default::default(),
            last_frame: Default::default(),
            network_head: Default::default(),
        });
        let quiet = gossip.clone();
        let mut fake = FakeArchive::serving(1..=1);
        let frames = fake.frames.clone();
        let answers = fake.head_answers.clone();
        fake.on_frame = Some(Arc::new(move |n| {
            if n == 2 {
                // The last delivery is now a minute old.
                quiet
                    .last_millis
                    .store(1, std::sync::atomic::Ordering::Relaxed);
                frames
                    .lock()
                    .unwrap()
                    .extend((2..=10).map(|n| (n, mk_frame(n))));
            }
        }));
        let rig = spawn_poller(fake, &[0, 1], Some(gossip.clone())).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while answers.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first pass polls the head");
        for n in 2..=6 {
            rig.store.put_global_frame(&mk_frame(n), None).unwrap();
        }
        gossip.stamp(6);
        assert!(await_head_within(&rig, 10, Duration::from_secs(60)).await);
        rig.poller.await.unwrap();
        assert_eq!(*rig.seen.lock().unwrap(), (2..=10).collect::<Vec<_>>());
        assert_eq!(
            *rig.targets.lock().unwrap(),
            [vec![6; 3], vec![10; 6]].concat(),
            "stale_gossip_head_read_as_head: a drained frame saw the last head gossip delivered as current"
        );
    }

    #[tokio::test]
    async fn genesis_only_regular_fills_from_frame_one() {
        let rig = spawn_poller(
            FakeArchive::serving(1..=5),
            &[0],
            Some(GossipFreshness::new()),
        )
        .await;
        assert!(await_head_then_stop(&rig, 5).await);
        rig.poller.await.unwrap();
        assert_eq!(*rig.seen.lock().unwrap(), vec![1, 2, 3, 4, 5]);
    }

    #[tokio::test]
    async fn truly_empty_store_preserves_upstream_head_first_policy() {
        let rig = spawn_poller(FakeArchive::serving(1..=5), &[], None).await;
        assert!(await_head_then_stop(&rig, 5).await);
        rig.poller.await.unwrap();
        assert_eq!(*rig.seen.lock().unwrap(), vec![5]);
        assert!(rig.store.get_global_frame(1).is_err());
    }

    /// A chunk must resume below head instead of skipping its remainder.
    #[tokio::test]
    async fn gap_wider_than_one_chunk_fills_contiguously_across_ticks() {
        const HEAD: u64 = 600; // > MAX_FORWARD_FILL_PER_TICK
        let fake = FakeArchive::serving(1..=HEAD);
        let requests = fake.requests.clone();
        let rig = spawn_poller(fake, &[0], None).await;
        assert!(
            await_head_then_stop(&rig, HEAD).await,
            "poller did not reach head {HEAD} across multiple fill chunks"
        );
        rig.poller.await.unwrap();

        assert!(
            requests.lock().unwrap().iter().filter(|n| **n == 0).count() >= 2,
            "a gap exceeding 512 frames must span multiple head polls"
        );
        let requested = requests.lock().unwrap();
        let next_head_poll = requested
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, n)| **n == 0)
            .unwrap()
            .0;
        assert_eq!(
            next_head_poll, 513,
            "first tick fetches exactly 512 gap frames"
        );
        drop(requested);
        let missing: Vec<u64> = (1..=HEAD)
            .filter(|n| rig.store.get_global_frame(*n).is_err())
            .collect();
        assert!(
            missing.is_empty(),
            "frames {missing:?} missing — a bounded chunk must resume below the head, \
             never latch the cursor past the frames it has not fetched yet",
        );
        assert_eq!(
            *rig.seen.lock().unwrap(),
            (1..=HEAD).collect::<Vec<u64>>(),
            "on_frame must fire once per frame, in order, across the chunk boundary",
        );
    }

    /// Preserve the existing far-behind jump before forward-fill.
    #[tokio::test]
    async fn regular_node_far_behind_state_jumps_instead_of_crawling_from_genesis() {
        const HEAD: u64 = STATE_JUMP_RUNTIME_GAP + 500; // far enough to trigger
        const JUMP_TO: u64 = HEAD - 100;

        let jumped: Arc<std::sync::Mutex<Vec<u64>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let jump_log = jumped.clone();
        let jump: FarBehindJump = Arc::new(move |head: u64, _cancel: CancellationToken| {
            jump_log.lock().unwrap().push(head);
            Box::pin(async move { Some(JUMP_TO) })
        });

        let rig = spawn_poller_with_jump(
            FakeArchive::serving(1..=HEAD),
            &[],
            Some(GossipFreshness::new()),
            Some(jump),
        )
        .await;
        assert!(
            await_head_then_stop(&rig, HEAD).await,
            "poller never reached head {HEAD} after the state-jump"
        );
        rig.poller.await.unwrap();

        assert!(
            !jumped.lock().unwrap().is_empty(),
            "the far-behind rescue never fired — an empty store is the whole chain \
             behind, so a regular node must state-jump rather than crawl",
        );
        // The jump landed at JUMP_TO, so the poller fills only above it. Nothing
        // below may have been fetched: that crawl is exactly what the rescue exists
        // to avoid.
        let crawled: Vec<u64> = (1..=JUMP_TO)
            .filter(|n| rig.store.get_global_frame(*n).is_ok())
            .collect();
        assert!(
            crawled.is_empty(),
            "frames {crawled:?} were fetched below the state-jump target — the \
             poller crawled from genesis instead of resuming at the jump",
        );
        // Above the jump it still forward-fills contiguously to the head.
        let missing: Vec<u64> = (JUMP_TO + 1..=HEAD)
            .filter(|n| rig.store.get_global_frame(*n).is_err())
            .collect();
        assert!(
            missing.is_empty(),
            "frames {missing:?} missing above the jump target — the post-jump gap \
             must still be forward-filled",
        );
    }
    #[tokio::test]
    async fn cancellation_interrupts_a_pending_forward_fill_fetch() {
        let mut fake = FakeArchive::serving(1..=5);
        fake.block_at = Some(2);
        let requests = fake.requests.clone();
        let rig = spawn_poller(fake, &[0], None).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if requests.lock().unwrap().contains(&2) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        rig.cancel.cancel();
        tokio::time::timeout(Duration::from_millis(200), rig.poller)
            .await
            .expect("cancellation must interrupt an in-flight fetch")
            .unwrap();
        assert_eq!(*rig.seen.lock().unwrap(), vec![1]);
        assert!(rig.store.get_global_frame(5).is_err());
    }
}
