use std::sync::Arc;

use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tonic::{Request, Response, Status};
use tracing::{debug, info};

use quil_types::proto::global;
use quil_types::proto::global::global_service_server::GlobalService;
use quil_types::store::ShardsStore;

use crate::forest_readers::ForestReaders;
use crate::request_budget;

/// The longest shard key a peer asks `GetAppShards` for: this node's own
/// callers send 35 bytes, and older nodes their whole filter.
pub(crate) const MAX_SHARD_KEY_BYTES: usize =
    quil_execution::global_intrinsic::prover_ops::MAX_FILTER_LEN;
/// The longest shard prefix, as [`quil_forest::bit_path_to_prefix`] builds
/// it: a sentinel, then one level for each bit of a 32-byte address.
pub(crate) const MAX_SHARD_PREFIX_LEVELS: usize = 1 + 256;
/// Channel capacity for the global-messages broadcast. Slow
/// subscribers get `Lagged` errors (which the stream wrapper
/// surfaces but doesn't drop the connection), matching Go's
/// `make(chan *...StreamGlobalMessagesResponse, 256)`.
pub const GLOBAL_MESSAGE_BROADCAST_CAPACITY: usize = 256;

/// What a [`FrameLookup`] says of a frame it holds only as a header: its
/// error text contains this, and callers tell the refusal by it.
pub const REQUESTS_NOT_RETAINED: &str = "requests are not retained";

/// Frame lookup trait — abstracts over the concrete clock store.
pub trait FrameLookup: Send + Sync {
    fn get_latest_frame(&self) -> Result<global::GlobalFrame, String>;
    fn get_frame(&self, frame_number: u64) -> Result<global::GlobalFrame, String>;

    /// Assemble the full `GlobalProposal` for `frame_number` — the state plus
    /// its certifying parent QC, prior-rank TC, and proposer vote — so a peer
    /// can sync proposals into its consensus engine (not just mirror frames).
    /// Mirrors Go `GlobalConsensusEngine.GetGlobalProposal`. The default errors;
    /// the concrete clock-store-backed impl overrides it.
    fn get_global_proposal(&self, _frame_number: u64) -> Result<global::GlobalProposal, String> {
        Err("get_global_proposal not supported by this FrameLookup".into())
    }

    /// Frame `frame_number` as this node holds it, for its own worker's
    /// historical anchor (`GetGlobalFrame` with `historical_anchor`), which
    /// needs only the header: unlike [`Self::get_frame`], a frame whose
    /// request bodies were pruned is returned as its header. `Ok(None)` when
    /// the frame is not held. Never cached and never served to a peer. The
    /// default holds none.
    fn get_anchor_frame(&self, _frame_number: u64) -> Result<Option<global::GlobalFrame>, String> {
        Ok(None)
    }

    /// The header of frame `frame_number` (`0`: the latest), for a peer that
    /// asks for headers alone (`GetGlobalFrame` with `header_only`). The
    /// default takes it from [`Self::get_frame`]; the clock-store lookup
    /// reads the header alone, never the request bundles, and has one even
    /// for a frame whose bundles were pruned.
    fn get_frame_header(&self, frame_number: u64) -> Result<global::GlobalFrameHeader, String> {
        let frame = if frame_number == 0 {
            self.get_latest_frame()?
        } else {
            self.get_frame(frame_number)?
        };
        frame
            .header
            .ok_or_else(|| format!("frame {frame_number} has no header"))
    }
}

/// Read-through, bounded in-memory cache in front of a [`FrameLookup`].
///
/// Why: the peer-facing `GlobalService` (`:8340`) serves `get_global_frame`
/// and `get_global_proposal` to the whole network. With hundreds of nodes
/// polling the same recent frames once a second, the inner clock-store impl
/// hits RocksDB on *every* request — and `get_global_proposal` additionally
/// re-assembles the proposal (parent QC + prior TC + proposer vote, several
/// decodes) per call. That re-read storm is what overwhelms a handful of
/// archives.
///
/// Safety: a finalized frame is **immutable by number** — the canonical
/// chain never rewrites a committed height — so caching `get_frame(n)` /
/// `get_global_proposal(n)` by frame number can never serve a stale-but-wrong
/// value. The only entry that legitimately changes is the chain head, so
/// `get_latest_frame` is cached under a short TTL rather than by key.
///
/// Both maps are bounded; eviction drops the *lowest* frame number, because
/// the hot set is always the recent tip that everyone is polling.
pub struct CachingFrameLookup<F: FrameLookup> {
    inner: F,
    frames: std::sync::RwLock<std::collections::BTreeMap<u64, Arc<global::GlobalFrame>>>,
    proposals: std::sync::RwLock<std::collections::BTreeMap<u64, Arc<global::GlobalProposal>>>,
    latest: std::sync::RwLock<Option<(std::time::Instant, Arc<global::GlobalFrame>)>>,
    // Separate miss locks keep cache hits independent of storage latency.
    // Stripes bound bookkeeping while allowing unrelated heights to load.
    frame_loads: [std::sync::Mutex<()>; 32],
    proposal_loads: [std::sync::Mutex<()>; 32],
    latest_load: std::sync::Mutex<()>,
    capacity: usize,
    frame_capacity: usize,
    latest_ttl: std::time::Duration,
}

impl<F: FrameLookup> CachingFrameLookup<F> {
    /// `capacity` is the per-map ceiling (frames and proposals are bounded
    /// independently); `latest_ttl` bounds how stale the served chain head
    /// may be. A 1s TTL collapses N pollers/second into ~1 store read while
    /// staying well inside the frame cadence.
    pub fn new(inner: F, capacity: usize, latest_ttl: std::time::Duration) -> Self {
        Self {
            inner,
            frames: std::sync::RwLock::new(std::collections::BTreeMap::new()),
            proposals: std::sync::RwLock::new(std::collections::BTreeMap::new()),
            latest: std::sync::RwLock::new(None),
            frame_loads: std::array::from_fn(|_| std::sync::Mutex::new(())),
            proposal_loads: std::array::from_fn(|_| std::sync::Mutex::new(())),
            latest_load: std::sync::Mutex::new(()),
            capacity,
            frame_capacity: capacity,
            latest_ttl,
        }
    }

    /// Disable the duplicate frame map when the backing clock store already
    /// retains finalized frames. Proposal caching remains independently bounded.
    pub fn with_frame_capacity(mut self, capacity: usize) -> Self {
        self.frame_capacity = capacity;
        self
    }

    fn insert_frame(&self, n: u64, frame: Arc<global::GlobalFrame>) {
        if self.frame_capacity == 0 {
            return;
        }
        let mut w = self.frames.write().unwrap();
        w.insert(n, frame);
        while w.len() > self.frame_capacity {
            // Drop the lowest frame number — the tip is the hot set.
            let lowest = match w.keys().next().copied() {
                Some(k) => k,
                None => break,
            };
            w.remove(&lowest);
        }
    }

    fn insert_proposal(&self, n: u64, proposal: Arc<global::GlobalProposal>) {
        let mut w = self.proposals.write().unwrap();
        w.insert(n, proposal);
        while w.len() > self.capacity {
            let lowest = match w.keys().next().copied() {
                Some(k) => k,
                None => break,
            };
            w.remove(&lowest);
        }
    }

    /// The chain head under the TTL, shared rather than copied: a caller
    /// that needs only its number does not copy a frame of several MB.
    fn latest_shared(&self) -> Result<Arc<global::GlobalFrame>, String> {
        if let Some((at, frame)) = self.latest.read().unwrap().as_ref() {
            if at.elapsed() < self.latest_ttl {
                return Ok(frame.clone());
            }
        }
        let _load = self.latest_load.lock().unwrap();
        if let Some((at, frame)) = self.latest.read().unwrap().as_ref() {
            if at.elapsed() < self.latest_ttl {
                return Ok(frame.clone());
            }
        }
        let frame = Arc::new(self.inner.get_latest_frame()?);
        // Opportunistically populate the by-number cache too: the head is
        // the single most-requested frame.
        if let Some(n) = frame.header.as_ref().map(|h| h.frame_number) {
            if n != 0 {
                self.insert_frame(n, frame.clone());
            }
        }
        *self.latest.write().unwrap() = Some((std::time::Instant::now(), frame.clone()));
        Ok(frame)
    }
}

impl<F: FrameLookup> FrameLookup for CachingFrameLookup<F> {
    fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
        self.latest_shared().map(|frame| (*frame).clone())
    }

    fn get_frame(&self, frame_number: u64) -> Result<global::GlobalFrame, String> {
        if self.frame_capacity == 0 {
            return self.inner.get_frame(frame_number);
        }
        if let Some(frame) = self.frames.read().unwrap().get(&frame_number).cloned() {
            return Ok((*frame).clone());
        }
        let _load = self.frame_loads[(frame_number % 32) as usize]
            .lock()
            .unwrap();
        if let Some(frame) = self.frames.read().unwrap().get(&frame_number).cloned() {
            return Ok((*frame).clone());
        }
        let frame = self.inner.get_frame(frame_number)?;
        if self.frame_capacity > 0 {
            self.insert_frame(frame_number, Arc::new(frame.clone()));
        }
        Ok(frame)
    }

    fn get_global_proposal(&self, frame_number: u64) -> Result<global::GlobalProposal, String> {
        if let Some(p) = self.proposals.read().unwrap().get(&frame_number).cloned() {
            return Ok((*p).clone());
        }
        let _load = self.proposal_loads[(frame_number % 32) as usize]
            .lock()
            .unwrap();
        if let Some(p) = self.proposals.read().unwrap().get(&frame_number).cloned() {
            return Ok((*p).clone());
        }
        let proposal = self.inner.get_global_proposal(frame_number)?;
        // Only cache *settled* proposals. Near the head a proposal's
        // best-effort parts (proposer vote, prior-rank TC) may not be
        // persisted yet at first request and fill in moments later;
        // caching the head would pin that incomplete view. Once a frame is
        // a few ranks below the head, every cert it carries is long since
        // formed and immutable, so it is safe to cache permanently.
        // Catch-up — the dominant repeated-read workload — pulls exactly
        // these settled, well-below-head proposals.
        const PROPOSAL_SETTLE_MARGIN: u64 = 4;
        // Proposal-only catchup must refresh the head itself; it cannot rely
        // on another RPC having populated (and kept refreshing) latest.
        let head = self.get_frame_header(0).ok().map(|h| h.frame_number);
        if frame_number == 0
            || head.is_some_and(|h| h.saturating_sub(frame_number) >= PROPOSAL_SETTLE_MARGIN)
        {
            self.insert_proposal(frame_number, Arc::new(proposal.clone()));
        }
        Ok(proposal)
    }

    /// Uncached: a header-only frame must never reach the by-number cache
    /// the peer-facing `get_frame` reads.
    fn get_anchor_frame(&self, frame_number: u64) -> Result<Option<global::GlobalFrame>, String> {
        self.inner.get_anchor_frame(frame_number)
    }

    /// Uncached: the inner lookup reads a header cheaply, and a header must
    /// never stand in for a frame in the by-number cache. The head's header
    /// is read from the shared head, without copying its bundles; a head
    /// refused for want of its bundles still has a header to give.
    fn get_frame_header(&self, frame_number: u64) -> Result<global::GlobalFrameHeader, String> {
        if frame_number == 0 {
            match self.latest_shared() {
                Ok(frame) => {
                    return frame
                        .header
                        .clone()
                        .ok_or_else(|| "the latest frame has no header".to_string())
                }
                Err(e) if !e.contains(REQUESTS_NOT_RETAINED) => return Err(e),
                Err(_) => {}
            }
        }
        self.inner.get_frame_header(frame_number)
    }
}

/// Peer frame reads (`GetGlobalFrame`, `GetGlobalProposal`,
/// `GetAppShardFrame`) running at once. Each holds a blocking thread and a
/// copy of a frame of up to several MB; unbounded, a catch-up burst held
/// hundreds of them at once on the few archives every node syncs from.
const FRAME_READ_SLOTS: usize = 8;
/// Frame reads waiting for a slot beyond which further reads are refused at
/// once.
const MAX_FRAME_READ_WAITERS: usize = 64;
/// How long a frame read waits for a slot before the server answers busy. A
/// catching-up poller pauses and asks another archive, without passing over
/// this one.
const FRAME_READ_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
/// How often refused frame reads are summarized in the log.
const FRAME_READ_REPORT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// The bound on peer frame reads, shared by every peer-facing service.
pub(crate) static FRAME_READS: FrameReadBound =
    FrameReadBound::new(FRAME_READ_SLOTS, MAX_FRAME_READ_WAITERS, FRAME_READ_WAIT);

/// Peer reads of the latest GLOBAL or app-shard frame, or of a GLOBAL
/// header, running at once. They take no frame read slot, since a poller
/// whose head read fails passes over the archive, but unbounded any peer
/// could start them by the thousand on the blocking pool, each holding a copy
/// of a frame of up to several MB. Each takes milliseconds, so these slots
/// serve thousands of reads a second, far above every node polling the head.
const HEAD_READ_SLOTS: usize = 32;
/// Head reads waiting for a slot beyond which further ones are refused.
const MAX_HEAD_READ_WAITERS: usize = 1024;
/// How long a head read waits for a slot before the server answers busy.
const HEAD_READ_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The bound on peers' head and header reads, shared by every peer-facing
/// service. This node's own workers do not take it.
pub(crate) static HEAD_READS: FrameReadBound =
    FrameReadBound::new(HEAD_READ_SLOTS, MAX_HEAD_READ_WAITERS, HEAD_READ_WAIT);

/// Numbered header reads (a historical anchor and the frames certifying it)
/// one peer may run or queue at once: twice what a node keeps in flight. It
/// reads an anchor run 4 at a time and its historical committees one at a
/// time beside it, and a read keeps its slot until it finishes here, so a
/// read the node gave up on and asked again holds two for a while.
pub const HEADER_READ_SLOTS_PER_PEER: usize = 8;
/// Head read slots that numbered header reads may hold together, queued or
/// running, so head polls always find the rest free of them.
const HEADER_READ_SHARE: usize = HEAD_READ_SLOTS - 8;
static HEADER_READ_ADMITTED: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(HEADER_READ_SHARE);
/// Numbered header reads waiting for a slot of the share beyond which
/// further ones are refused at once.
const MAX_HEADER_READ_WAITERS: usize = 1024;
/// How long a numbered header read waits for a slot of the share before the
/// server answers busy. A node gives one archive 3 s for an anchor, its
/// connection and the headers above it included: it must hear "busy" with
/// time left, not give up on a read still queued here.
pub const HEADER_READ_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
static HEADER_READ_WAITERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static HEADER_READ_PEER_SLOTS: std::sync::LazyLock<
    parking_lot::Mutex<std::collections::HashMap<Vec<u8>, usize>>,
> = std::sync::LazyLock::new(Default::default);
/// Header reads refused because their peer was at its own limit.
static HEADER_READS_PEER_REFUSED: RefusalCount = RefusalCount::new();
/// Header reads refused because the share stayed taken for the whole wait,
/// or its queue was full.
static HEADER_READS_SHARE_REFUSED: RefusalCount = RefusalCount::new();

/// One of a peer's [`HEADER_READ_SLOTS_PER_PEER`], released on drop. A read
/// without an authenticated peer counts against none.
struct HeaderReadPeer(Option<Vec<u8>>);

impl HeaderReadPeer {
    /// `None` when the peer is at its limit.
    fn take(peer: Option<Vec<u8>>) -> Option<Self> {
        if let Some(peer) = &peer {
            let mut slots = HEADER_READ_PEER_SLOTS.lock();
            let held = slots.entry(peer.clone()).or_insert(0);
            if *held >= HEADER_READ_SLOTS_PER_PEER {
                return None;
            }
            *held += 1;
        }
        Some(Self(peer))
    }
}

impl Drop for HeaderReadPeer {
    fn drop(&mut self) {
        let Some(peer) = self.0.take() else { return };
        let mut slots = HEADER_READ_PEER_SLOTS.lock();
        if let Some(held) = slots.get_mut(&peer) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                slots.remove(&peer);
            }
        }
    }
}

/// A numbered header read's place among its peer's reads and in
/// [`HEADER_READ_SHARE`]; released on drop, once the read has finished.
struct HeaderReadSlot {
    _peer: HeaderReadPeer,
    _share: tokio::sync::SemaphorePermit<'static>,
}

impl HeaderReadSlot {
    /// The peer's own slot first: a peer at its limit is refused at once and
    /// never queues for the share. Then a slot of the share, waited for in
    /// turn, so peers that fill it delay the others instead of shutting them
    /// out. A caller that goes away drops this future, and its places with it.
    async fn take(peer: Option<Vec<u8>>) -> Result<Self, Status> {
        let Some(peer) = HeaderReadPeer::take(peer) else {
            return Err(Self::peer_at_limit());
        };
        let share = match HEADER_READ_ADMITTED.try_acquire() {
            Ok(share) => share,
            Err(_) => {
                let Some(place) = crate::queue_place::QueuePlace::take(
                    &HEADER_READ_WAITERS,
                    MAX_HEADER_READ_WAITERS,
                ) else {
                    return Err(Self::share_busy());
                };
                let acquired =
                    tokio::time::timeout(HEADER_READ_WAIT, HEADER_READ_ADMITTED.acquire()).await;
                place.leave();
                match acquired {
                    Ok(Ok(share)) => share,
                    _ => return Err(Self::share_busy()),
                }
            }
        };
        Ok(Self {
            _peer: peer,
            _share: share,
        })
    }

    fn peer_at_limit() -> Status {
        HEADER_READS_PEER_REFUSED.count(|refused, refused_total| {
            info!(
                refused,
                refused_total,
                per_peer = HEADER_READ_SLOTS_PER_PEER,
                "header reads for peers refused: the asking peer is at its own limit of header reads; it retries once its earlier reads end"
            );
        });
        Status::resource_exhausted("header reads for this peer at their limit; retry later")
    }

    fn share_busy() -> Status {
        HEADER_READS_SHARE_REFUSED.count(|refused, refused_total| {
            info!(
                refused,
                refused_total,
                slots = HEADER_READ_SHARE,
                max_waiting = MAX_HEADER_READ_WAITERS,
                wait_ms = HEADER_READ_WAIT.as_millis() as u64,
                "header reads for peers refused: all slots header reads share stayed busy for the whole wait, or their queue was full; peers retry later or ask another archive"
            );
        });
        Status::resource_exhausted("header reads busy; retry later")
    }
}

/// Refusals of one kind, logged at most once per
/// [`FRAME_READ_REPORT_INTERVAL`], so an operator sees how often peers were
/// turned away.
struct RefusalCount {
    refused: std::sync::atomic::AtomicU64,
    /// When refusals were last logged, and the count then.
    reported: std::sync::Mutex<(Option<std::time::Instant>, u64)>,
}

impl RefusalCount {
    const fn new() -> Self {
        Self {
            refused: std::sync::atomic::AtomicU64::new(0),
            reported: std::sync::Mutex::new((None, 0)),
        }
    }

    /// Count a refusal. When a line is due, `log` gets the refusals since the
    /// last one and in total.
    fn count(&self, log: impl FnOnce(u64, u64)) {
        use std::sync::atomic::Ordering;
        self.refused.fetch_add(1, Ordering::Relaxed);
        let mut reported = self.reported.lock().unwrap_or_else(|e| e.into_inner());
        if reported
            .0
            .is_none_or(|at| at.elapsed() >= FRAME_READ_REPORT_INTERVAL)
        {
            let refused = self.refused.load(Ordering::Relaxed);
            log(refused - reported.1, refused);
            *reported = (Some(std::time::Instant::now()), refused);
        }
    }
}

/// Slots for blocking frame reads and a bounded queue for them. A read keeps
/// its slot until its storage work and copy finish, even when its caller has
/// gone.
pub(crate) struct FrameReadBound {
    slots: usize,
    workers: tokio::sync::Semaphore,
    /// Reads running or waiting for a slot.
    admitted: tokio::sync::Semaphore,
    wait: std::time::Duration,
    refused: RefusalCount,
}

impl FrameReadBound {
    pub(crate) const fn new(slots: usize, waiters: usize, wait: std::time::Duration) -> Self {
        Self {
            slots,
            workers: tokio::sync::Semaphore::const_new(slots),
            admitted: tokio::sync::Semaphore::const_new(slots + waiters),
            wait,
            refused: RefusalCount::new(),
        }
    }

    /// Start `read` on the blocking pool once a slot is free. Past the wait,
    /// or with the queue full, answer busy: the caller retries later or asks
    /// another archive.
    pub(crate) async fn spawn<T: Send + 'static>(
        &'static self,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Result<tokio::task::JoinHandle<T>, Status> {
        let Ok(admitted) = self.admitted.try_acquire() else {
            return Err(self.busy());
        };
        let slot = match self.workers.try_acquire() {
            Ok(slot) => slot,
            Err(_) => match tokio::time::timeout(self.wait, self.workers.acquire()).await {
                Ok(Ok(slot)) => slot,
                _ => return Err(self.busy()),
            },
        };
        Ok(request_budget::spawn_blocking(move || {
            let _held = (admitted, slot);
            read()
        }))
    }

    fn busy(&self) -> Status {
        self.refused.count(|refused, refused_total| {
            info!(
                refused,
                refused_total,
                slots = self.slots,
                "frame reads for peers refused: all frame read slots busy; peers retry later or ask another archive"
            );
        });
        Status::resource_exhausted("frame reads busy; retry later")
    }
}

/// Handler invoked when a peer submits a message bundle via gRPC
/// (`submit_global_message`). The handler owns the decision about
/// what to do with the payload — typically it's routed into the same
/// pipeline that processes GLOBAL_PROVER / GLOBAL_CONSENSUS
/// BlossomSub messages.
///
/// Takes the full request so the handler can inspect the
/// [`crate::peer_auth_middleware::AuthenticatedPeer`] extension and
/// gate writes on peer identity.
///
/// Resolves to `Ok(())` to acknowledge acceptance, or a [`SubmitRefusal`].
/// Asynchronous, so a handler can verify off the RPC runtime.
pub type SubmitHandler = Arc<
    dyn Fn(
            Request<global::SubmitGlobalMessageRequest>,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SubmitRefusal>> + Send>>
        + Send
        + Sync,
>;

/// Why a submission was refused, and whether to retry it. A retryable
/// refusal (the receiver's mempool is full, or it cannot verify the message
/// yet) is `Status::resource_exhausted`; it was `invalid_argument` like any
/// other until 2026-10-15, so submitters dropped messages a full archive
/// would have taken later.
#[derive(Debug, Clone)]
pub struct SubmitRefusal {
    pub reason: String,
    pub retry: bool,
    /// For a retryable refusal, how long until the receiver expects room
    /// for the message, sent as [`RETRY_AFTER_KEY`] beside the status.
    /// `None` when it has no estimate, as from every receiver before
    /// 2026-12-05: its sender keeps its own pace.
    pub retry_after: Option<std::time::Duration>,
}

/// The status metadata key carrying [`SubmitRefusal::retry_after`], in whole
/// milliseconds. A sender that does not read it sees the same status code
/// and message as before it was sent ([`retry_after`]).
pub const RETRY_AFTER_KEY: &str = "quil-retry-after-ms";

/// The wait a refused submit's `status` carries ([`RETRY_AFTER_KEY`]), or
/// `None` from a receiver that sends none or an unreadable one.
pub fn retry_after(status: &Status) -> Option<std::time::Duration> {
    let value = status.metadata().get(RETRY_AFTER_KEY)?.to_str().ok()?;
    value
        .parse::<u64>()
        .ok()
        .map(std::time::Duration::from_millis)
}

impl SubmitRefusal {
    pub fn invalid(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            retry: false,
            retry_after: None,
        }
    }

    pub fn retry_later(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            retry: true,
            retry_after: None,
        }
    }

    /// The status a submitter gets for this refusal: retryable ones are
    /// `resource_exhausted`, carrying [`Self::retry_after`] when known.
    pub fn status(&self) -> Status {
        let message = format!("submit rejected: {}", self.reason);
        if !self.retry {
            return Status::invalid_argument(message);
        }
        let mut status = Status::resource_exhausted(message);
        if let Some(after) = self.retry_after {
            let ms = u64::try_from(after.as_millis()).unwrap_or(u64::MAX);
            if let Ok(value) = ms.to_string().parse() {
                status.metadata_mut().insert(RETRY_AFTER_KEY, value);
            }
        }
        status
    }
}

impl From<String> for SubmitRefusal {
    fn from(reason: String) -> Self {
        Self::invalid(reason)
    }
}

impl From<&str> for SubmitRefusal {
    fn from(reason: &str) -> Self {
        Self::invalid(reason)
    }
}

/// Handler for `submit_global_consensus`: a directly-delivered global
/// consensus message (proposal / vote / timeout) from a peer archive.
/// The handler routes `(bitmask, data)` into the node's consensus
/// receive path — the same one the BlossomSub GLOBAL_FRAME /
/// GLOBAL_CONSENSUS arms feed — so global consensus runs point-to-point
/// instead of over gossip (which can't carry a full-coverage proposal).
/// Receives the full `Request` so the handler can read the authenticated
/// peer identity. Returns `Ok(())` on accept or an error string.
pub type ConsensusDeliveryHandler =
    Arc<dyn Fn(Request<global::SubmitGlobalConsensusRequest>) -> Result<(), String> + Send + Sync>;

/// Delivers a standalone worker's shard CW message to the committee members
/// it names, directly over this node's peer connections:
/// `(filter, channel, data, recipient committee keys)` → taken: each member
/// took it, or gets a topic copy sent by this node.
pub type ShardDirectRelay = Arc<
    dyn Fn(
            Vec<u8>,
            u64,
            Vec<u8>,
            Vec<Vec<u8>>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>
        + Send
        + Sync,
>;

/// This node's answer to its worker's relay request: `delivered` ([`ShardDirectRelay`]),
/// and that it relays votes, certificates and blocks
/// ([`quil_p2p::direct::ANSWERS_TAKEN`]).
pub fn shard_direct_relay_answer(delivered: bool) -> global::SendShardConsensusDirectResponse {
    global::SendShardConsensusDirectResponse {
        delivered,
        relays_consensus: quil_p2p::direct::ANSWERS_TAKEN,
    }
}

/// Sends one of a standalone worker's GLOBAL requests on through this node's
/// archive transport: `(core_id, canonical request)` → queued (`Ok(false)`:
/// held back by a coverage halt; `Err`: why it was refused, which the worker
/// logs).
pub type WorkerProverSubmitter = Arc<
    dyn Fn(
            u32,
            Vec<u8>,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, String>> + Send>>
        + Send
        + Sync,
>;

/// Snapshot function for workers — called by `GetWorkerInfo`.
pub type WorkerSnapshotFn =
    Arc<dyn Fn() -> Vec<global::GlobalGetWorkerInfoResponseItem> + Send + Sync>;

/// Per-phase root info returned by [`GlobalShardsProvider::phase_root_info`]:
/// `(commitment, size_bigint_be, leaf_count)`. Returns 64 zero bytes and
/// zero size/count if the phase tree doesn't exist.
pub type GlobalShardsProvider =
    Arc<dyn Fn(&[u8; 3], &[u8; 32]) -> [(Vec<u8>, Vec<u8>, u64); 4] + Send + Sync>;

/// Per-shard metadata provider used by [`GlobalRpcServer::get_app_shards`]:
/// given a 35-byte `shard_key` (L1[3]||L2[32]) and a `prefix` path,
/// returns `(size_be, data_shards, commitments[4], materialized_frame,
/// latest_frame)` derived from the local archive state. The latter two values
/// distinguish a committed app state from a stored-but-unmaterialized frame.
/// local hypergraph CRDT's VertexAdds tree. Returns `None` for malformed
/// keys; entries with no data return zero size/count and 64-byte zero
/// commitments. Mirrors Go's `services.go:GetAppShards` which fills
/// these from the engine-side shard metadata.
pub type AppShardsProvider =
    Arc<dyn Fn(&[u8], &[u32]) -> Option<(Vec<u8>, u64, [Vec<u8>; 4], u64, u64)> + Send + Sync>;

/// Serves forest-sync data (JMT nodes/values of a shard/phase tree) from the
/// local CRDT's forest, for [`GlobalRpcServer::get_forest_node`] /
/// `get_forest_value`. A pure read proxy: the diff client authenticates every
/// node against the trusted header root, so nothing served here is trusted on
/// its own. Installed by the node (which owns the CRDT).
pub trait ForestServer: Send + Sync {
    fn global_vertex_proof(&self, _root: [u8; 32], _address: [u8; 32]) -> Option<Vec<u8>> {
        None
    }
    /// `borsh(NodeKey)` → `borsh(Node)` (None if absent / malformed key).
    fn serve_node(&self, shard_id: &[u8], phase: u32, node_key: &[u8]) -> Option<Vec<u8>>;
    /// `(version, key_hash)` → leaf value (None if absent).
    fn serve_value(
        &self,
        shard_id: &[u8],
        phase: u32,
        version: u64,
        key_hash: [u8; 32],
    ) -> Option<Vec<u8>>;
    /// Head `(version, root)` of a shard/phase tree, for the client's
    /// version-discovery step. None if the tree was never committed.
    fn serve_head(&self, shard_id: &[u8], phase: u32) -> Option<(u64, [u8; 32])>;
    /// The raw l3 key (`vertex_id ‖ field_key`) a `key_hash` was committed from.
    fn serve_preimage(&self, shard_id: &[u8], phase: u32, key_hash: [u8; 32]) -> Option<Vec<u8>>;
    /// A vertex's committed blob (the readable data), keyed under the app
    /// ShardKey bytes (`l1[3] ‖ l2[32]`). `version` MVCC-pins the read to the
    /// tree version the diff addressed (`None` means latest).
    fn serve_vertex_blob(
        &self,
        shard_key: &[u8],
        phase: u32,
        id: &[u8],
        version: Option<u64>,
    ) -> Option<Vec<u8>>;
    /// Leaves of a shard/phase tree with keys in `[first, last]` after `after`,
    /// each at its newest value at or below `version`, in key order, at most
    /// [`MAX_FOREST_LEAVES`] and about [`MAX_FOREST_BATCH_BYTES`], and whether
    /// more may follow. `None` when this server cannot list leaves.
    #[allow(clippy::too_many_arguments)]
    fn serve_leaves(
        &self,
        _shard_id: &[u8],
        _phase: u32,
        _version: u64,
        _first: &[u8; 32],
        _last: &[u8; 32],
        _after: Option<&[u8; 32]>,
    ) -> Option<(Vec<([u8; 32], Vec<u8>)>, bool)> {
        None
    }
    /// Sync-by-hash: authenticated tree `root` → local `(version, global_frame)`
    /// for a `(shard_id, phase)` tree. None if never committed here or pruned.
    fn resolve_root(&self, shard_id: &[u8], phase: u32, root: [u8; 32]) -> Option<(u64, u64)>;
    /// Sync-by-hash (split apps): the sub-shard manifest folding into an
    /// aggregate `app_root` — `[(prefix_words, sub_root, sub_version)]`.
    #[allow(clippy::type_complexity)]
    fn serve_app_manifest(
        &self,
        app_address: &[u8],
        phase: u32,
        app_root: [u8; 32],
    ) -> Option<Vec<(Vec<u8>, [u8; 32], u64)>>;
}

/// The committed GLOBAL frame the node's state is at, if known. Shard
/// topology and pending changes are written only by GLOBAL commits, so rows
/// read at one value stay current until it changes.
pub type AppShardsVersion = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// Distinct requests whose shard rows are kept; prefixes are caller-chosen.
const APP_SHARD_TOPOLOGY_ENTRIES: usize = 256;

/// Callers waiting for a shard-row read of their request in progress.
static APP_SHARDS_WAITING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One request's shard rows and whether a pending split or merge freezes each.
type ShardTopology = Vec<(quil_types::store::ShardInfo, bool)>;
/// A request's rows and the committed frame they were read at. Each request
/// has its own lock: callers of one request share its read, and never wait
/// for another request's.
type KeptTopology = Arc<tokio::sync::Mutex<Option<(u64, Arc<ShardTopology>)>>>;
type AppShardTopologies = std::collections::HashMap<(Vec<u8>, Vec<u32>), KeptTopology>;

/// The shard rows a `GetAppShards` request names: one application's when
/// `shard_key` is a full 35-byte key, otherwise every application's.
fn read_shard_topology(
    store: &dyn ShardsStore,
    shard_key: &[u8],
    prefix: &[u32],
) -> Result<ShardTopology, String> {
    let shards = if shard_key.len() == 35 {
        store
            .get_app_shards(shard_key, prefix)
            .map_err(|e| format!("get_app_shards: {e}"))?
    } else {
        store
            .range_app_shards()
            .map_err(|e| format!("range_app_shards: {e}"))?
    };
    let pending = store
        .all_pending_shard_changes()
        .map_err(|e| format!("all_pending_shard_changes: {e}"))?;
    Ok(shards
        .into_iter()
        .map(|s| {
            let frozen = frozen_by_pending_change(&s.shard_key, &s.prefix, &pending);
            (s, frozen)
        })
        .collect())
}

/// The rows kept for request `key`, added if new. A full table first drops
/// the requests no caller is reading whose rows are not from `version`, then
/// every request no caller is reading.
fn kept_topology(
    topologies: &parking_lot::Mutex<AppShardTopologies>,
    key: &(Vec<u8>, Vec<u32>),
    version: Option<u64>,
) -> KeptTopology {
    let mut kept = topologies.lock();
    if let Some(slot) = kept.get(key) {
        return slot.clone();
    }
    if kept.len() >= APP_SHARD_TOPOLOGY_ENTRIES {
        kept.retain(|_, slot| match slot.try_lock() {
            Ok(rows) => version.is_some() && rows.as_ref().map(|(at, _)| *at) == version,
            Err(_) => true,
        });
        if kept.len() >= APP_SHARD_TOPOLOGY_ENTRIES {
            kept.retain(|_, slot| slot.try_lock().is_err());
        }
    }
    kept.entry(key.clone()).or_default().clone()
}

/// gRPC GlobalService implementation. Serves frames from the clock
/// store so other nodes can sync from us.
pub struct GlobalRpcServer {
    /// `GetAppShards` shard rows, read once per committed GLOBAL frame (see
    /// [`AppShardsVersion`]): every prover polls them.
    app_shard_topologies: Arc<parking_lot::Mutex<AppShardTopologies>>,
    app_shards_version: Option<AppShardsVersion>,
    frames: Arc<dyn FrameLookup>,
    /// Bounds peers' frame and proposal reads ([`FRAME_READS`]).
    frame_reads: &'static FrameReadBound,
    submit_handler: Option<SubmitHandler>,
    consensus_delivery: Option<ConsensusDeliveryHandler>,
    shards_store: Option<Arc<dyn ShardsStore>>,
    worker_snapshot: Option<WorkerSnapshotFn>,
    global_shards: Option<GlobalShardsProvider>,
    app_shards: Option<AppShardsProvider>,
    forest_server: Option<Arc<dyn ForestServer>>,
    global_vertex_proof_source: Option<quil_engine::storage_history::GlobalVertexProofSource>,
    /// Authenticated archive copies of GLOBAL frames this node never held,
    /// for its own workers' historical anchors; `None` answers "not found".
    global_anchor_source: Option<quil_engine::global_anchor::GlobalAnchorSource>,
    archive_directory: Option<Arc<crate::ArchiveEndpointPool>>,
    /// Broadcast channel for `StreamGlobalMessages`. Producers
    /// (BlossomSub recv loop) send each received message; every
    /// connected streamer gets a `Receiver` clone.
    message_broadcast: Option<broadcast::Sender<global::StreamGlobalMessagesResponse>>,
    /// The node's OWN peer id (`PeerId::to_bytes()`). When set, worker-privileged
    /// RPCs (`StreamGlobalMessages`, `GetWorkerInfo`, `GetAppShards`) require the
    /// authenticated caller to present THIS identity — i.e. only the node's own
    /// data-worker processes (which dial with the node's Ed448 seed) may invoke
    /// them, mirroring Go's `bytes.Equal(GetPeerID(), peerID)` self-gate. A remote
    /// machine handshakes as a different peer_id and is denied. `None` ⇒ no gate
    /// (single-machine/thread mode, where there is no gRPC boundary).
    self_peer_id: Option<Vec<u8>>,
    /// See [`ShardDirectRelay`]; `None` answers "not delivered".
    shard_direct_relay: Option<ShardDirectRelay>,
    /// See [`WorkerProverSubmitter`]; `None` answers "unimplemented".
    worker_prover_submitter: Option<WorkerProverSubmitter>,
    /// Rebuilds legacy committees for the node's own workers; `None` answers
    /// "unimplemented".
    historical_committees: Option<quil_engine::historical_committee::HistoricalCommitteeSource>,
    /// Authorizer for prover-gated RPCs (`GetGlobalProposal`): returns `true` iff
    /// the authenticated caller is the node's own identity OR resolves to an
    /// ACTIVE prover (Go `authenticateProverFromContext`). `None` ⇒ no gate.
    #[allow(clippy::type_complexity)]
    prover_authorizer:
        Option<Arc<dyn Fn(&crate::peer_auth_middleware::AuthenticatedPeer) -> bool + Send + Sync>>,
}

// Shared across peer-facing server instances. A cancelled RPC keeps its
// permit inside the blocking closure until the storage read in progress
// finishes; a batch then stops (`BatchDeadline`).
// `QUIL_FOREST_READ_SLOTS` concurrent storage reads (default
// `default_forest_read_slots`); a batched request reads up to
// `MAX_FOREST_BATCH_KEYS` keys under one slot, and cached nodes, values and
// prover-tree blobs (`forest_read_cache`) take no slot at all.
static FOREST_READ_WORKERS: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| {
        let slots = std::env::var("QUIL_FOREST_READ_SLOTS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|n| (1..=1024).contains(n))
            .unwrap_or_else(|| {
                default_forest_read_slots(
                    std::thread::available_parallelism().map_or(4, |n| n.get()),
                )
            });
        tokio::sync::Semaphore::new(slots)
    });

/// A quarter of `cores`, from 1 to 32. Each slot is a blocking storage read
/// that can hold a core: 32 of them on a 32-core archive, decompressing
/// blocks for peers, left its own GLOBAL execution and votes nothing, and
/// GLOBAL halted (2026-10-13). A refused peer retries another archive.
fn default_forest_read_slots(cores: usize) -> usize {
    (cores / 4).clamp(1, 32)
}
static HISTORY_FORWARD_WORKERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
/// Concurrent own-worker GLOBAL anchor fetches from archives.
static GLOBAL_ANCHOR_WORKERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

/// How long a read of a [`ReadQueue`] waits for a storage slot before the
/// node answers busy. A syncing client retries; a long queue would only hold
/// its connection open.
pub(crate) const FOREST_READ_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
/// Reads waiting for a slot beyond which further reads are refused at once.
const MAX_FOREST_READ_WAITERS: usize = 64;
/// Storage slots one authenticated peer may hold at once, so a single syncing
/// client cannot occupy all of them. A node's workers all reach the archive
/// under its identity, so this is shared by every worker bootstrapping at
/// once (4 starved a node of 15 after the committee-handoff flag day).
const FOREST_READ_SLOTS_PER_PEER: usize = 8;
/// Keys one batched forest read may name.
pub const MAX_FOREST_BATCH_KEYS: usize = 512;
/// Leaves one leaf listing returns (vertex leaves are 40 bytes, so about
/// 4.7 MB of keys and values).
pub const MAX_FOREST_LEAVES: usize = 65_536;
/// A batched response stops (answering a prefix) once it carries this many
/// bytes; the client asks again for the rest.
pub const MAX_FOREST_BATCH_BYTES: usize = 8 * 1024 * 1024;

/// One kind of read that waits for its own storage slots: the reads waiting,
/// at most `MAX_FOREST_READ_WAITERS`, and each peer's, at most
/// `FOREST_READ_SLOTS_PER_PEER` queued or running.
pub(crate) struct ReadQueue {
    what: &'static str,
    waiters: std::sync::atomic::AtomicUsize,
    peers: parking_lot::Mutex<std::collections::BTreeMap<Vec<u8>, usize>>,
    refused: std::sync::atomic::AtomicU64,
    queued: std::sync::atomic::AtomicU64,
}

impl ReadQueue {
    pub(crate) const fn new(what: &'static str) -> Self {
        Self {
            what,
            waiters: std::sync::atomic::AtomicUsize::new(0),
            peers: parking_lot::Mutex::new(std::collections::BTreeMap::new()),
            refused: std::sync::atomic::AtomicU64::new(0),
            queued: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

static FOREST_READS: ReadQueue = ReadQueue::new("forest");
static FOREST_LEAVES_LISTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Forest reads this process has served, refused and queued, and its read
/// cache, since start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForestReadStats {
    pub cache: crate::forest_read_cache::ForestReadCacheStats,
    pub refused: u64,
    pub queued: u64,
    /// Leaves served by bootstrap listings (no per-node reads).
    pub listed: u64,
}

pub fn forest_read_stats() -> ForestReadStats {
    ForestReadStats {
        cache: crate::forest_read_cache::ForestReadCache::process().stats(),
        refused: FOREST_READS
            .refused
            .load(std::sync::atomic::Ordering::Relaxed),
        queued: FOREST_READS
            .queued
            .load(std::sync::atomic::Ordering::Relaxed),
        listed: FOREST_LEAVES_LISTED.load(std::sync::atomic::Ordering::Relaxed),
    }
}

/// The authenticated caller, for the per-peer slot limit.
pub(crate) fn forest_reader(extensions: &tonic::Extensions) -> Option<Vec<u8>> {
    extensions
        .get::<crate::peer_auth_middleware::AuthenticatedPeer>()
        .map(|auth| auth.peer_id.to_bytes())
}

/// One of a peer's storage slots of a queue, released on drop.
struct PeerSlot {
    queue: &'static ReadQueue,
    peer: Option<Vec<u8>>,
}

impl PeerSlot {
    #[allow(clippy::result_large_err)] // the RPC answers this Status by value
    fn take(
        queue: &'static ReadQueue,
        peer: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<Self, Status> {
        if let Some(peer) = &peer {
            let mut slots = queue.peers.lock();
            let held = slots.entry(peer.clone()).or_insert(0);
            if *held >= limit {
                queue
                    .refused
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Err(Status::resource_exhausted(format!(
                    "{} reads for this peer at their limit; retry later",
                    queue.what
                )));
            }
            *held += 1;
        }
        Ok(Self { queue, peer })
    }
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let Some(peer) = self.peer.take() else {
            return;
        };
        let mut slots = self.queue.peers.lock();
        if let Some(held) = slots.get_mut(&peer) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                slots.remove(&peer);
            }
        }
    }
}

async fn forest_read<T: Send + 'static>(
    server: Option<Arc<dyn ForestServer>>,
    peer: Option<Vec<u8>>,
    read: impl FnOnce(&dyn ForestServer) -> Option<T> + Send + 'static,
) -> Result<Option<T>, Status> {
    let Some(server) = server else {
        return Ok(None);
    };
    bounded_forest_read(&*FOREST_READ_WORKERS, FOREST_READ_WAIT, peer, move || {
        read(server.as_ref())
    })
    .await
}

/// [`bounded_read`] in the forest reads' queue.
async fn bounded_forest_read<T: Send + 'static>(
    workers: &'static tokio::sync::Semaphore,
    wait: std::time::Duration,
    peer: Option<Vec<u8>>,
    read: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Status> {
    bounded_read(&FOREST_READS, workers, wait, peer, read).await
}

/// Run `read` on a storage slot. A free slot is taken at once; otherwise the
/// read waits up to `wait` in the bounded `queue`, and is refused as busy past
/// that or when the queue is full. A peer holds at most
/// `FOREST_READ_SLOTS_PER_PEER` slots, queued or running.
pub(crate) async fn bounded_read<T: Send + 'static>(
    queue: &'static ReadQueue,
    workers: &'static tokio::sync::Semaphore,
    wait: std::time::Duration,
    peer: Option<Vec<u8>>,
    read: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Status> {
    use std::sync::atomic::Ordering;
    let busy = || {
        queue.refused.fetch_add(1, Ordering::Relaxed);
        Status::resource_exhausted(format!("{} read workers busy; retry later", queue.what))
    };
    let peer_slot = PeerSlot::take(queue, peer, FOREST_READ_SLOTS_PER_PEER)?;
    let permit = match workers.try_acquire() {
        Ok(permit) => permit,
        Err(_) if wait.is_zero() => return Err(busy()),
        Err(_) => {
            // A cancelled RPC drops this future mid-wait; the place still
            // leaves.
            let Some(place) =
                crate::queue_place::QueuePlace::take(&queue.waiters, MAX_FOREST_READ_WAITERS)
            else {
                return Err(busy());
            };
            queue.queued.fetch_add(1, Ordering::Relaxed);
            let acquired = tokio::time::timeout(wait, workers.acquire()).await;
            place.leave();
            match acquired {
                Ok(Ok(permit)) => permit,
                _ => return Err(busy()),
            }
        }
    };
    request_budget::spawn_blocking(move || {
        let _permit = permit;
        let _peer_slot = peer_slot;
        read()
    })
    .await
    .map_err(|e| Status::internal(format!("{} read task failed: {e}", queue.what)))
}

/// How long a batched read may go on reading storage from its arrival, slot
/// wait included, before it answers the keys read so far. A syncing client
/// gives up after 15 s and sends the whole batch again, so storage reads past
/// that served no one: at an epoch boundary every regular node syncs the
/// prover tree, and timed-out batches kept the slots of the 4 archives busy
/// for over an hour (GLOBAL 925,920). The client asks again for the rest of
/// a prefix answer.
const FOREST_BATCH_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// When a batched read stops reading storage: past its budget, or once its
/// caller has gone (the RPC was cancelled or timed out, and its handler
/// dropped).
struct BatchDeadline {
    ends: std::time::Instant,
    abandoned: Arc<std::sync::atomic::AtomicBool>,
}

/// Held by a request handler; dropping it marks its batch abandoned.
struct BatchCaller(Arc<std::sync::atomic::AtomicBool>);

impl Drop for BatchCaller {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

impl BatchDeadline {
    /// A deadline `budget` from now, and the guard its handler holds.
    fn start(budget: std::time::Duration) -> (Self, BatchCaller) {
        let abandoned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ends = std::time::Instant::now() + budget;
        (
            Self {
                ends,
                abandoned: abandoned.clone(),
            },
            BatchCaller(abandoned),
        )
    }

    fn passed(&self) -> bool {
        self.abandoned.load(std::sync::atomic::Ordering::Relaxed)
            || std::time::Instant::now() >= self.ends
    }
}

/// Answer a batched read: each key from `hits` when cached, else through
/// `read` (which may cache it), stopping after `MAX_FOREST_BATCH_BYTES`, or
/// at the first key to read from storage once `deadline` has passed. The
/// first key is always answered.
fn answer_batch<K>(
    keys: Vec<K>,
    hits: Vec<Option<Arc<Vec<u8>>>>,
    deadline: &BatchDeadline,
    mut read: impl FnMut(&K) -> Option<Vec<u8>>,
) -> Vec<global::ForestReadResult> {
    let mut out = Vec::with_capacity(keys.len());
    let mut bytes = 0usize;
    for (key, hit) in keys.iter().zip(hits) {
        if !out.is_empty() && bytes >= MAX_FOREST_BATCH_BYTES {
            break;
        }
        let data = match hit {
            Some(data) => Some(data.as_ref().clone()),
            None if !out.is_empty() && deadline.passed() => break,
            None => read(key),
        };
        bytes += data.as_ref().map_or(0, Vec::len);
        out.push(global::ForestReadResult {
            found: data.is_some(),
            data: data.unwrap_or_default(),
        });
    }
    out
}

/// The leading cached entries of a batch.
fn cached_prefix(hits: &[Option<Arc<Vec<u8>>>]) -> Vec<Arc<Vec<u8>>> {
    hits.iter().map_while(Option::clone).collect()
}

/// A batched read's answer; when no storage slot was free, its leading
/// cached keys (`prefix`) if there are any, within `MAX_FOREST_BATCH_BYTES`,
/// and the client asks again for the rest.
fn or_cached_prefix(
    read: Result<Option<Vec<global::ForestReadResult>>, Status>,
    prefix: Vec<Arc<Vec<u8>>>,
    unserved: usize,
) -> Result<Vec<global::ForestReadResult>, Status> {
    match read {
        Ok(answered) => {
            Ok(answered.unwrap_or_else(|| vec![global::ForestReadResult::default(); unserved]))
        }
        Err(busy) if busy.code() == tonic::Code::ResourceExhausted && !prefix.is_empty() => {
            let mut bytes = 0usize;
            Ok(prefix
                .into_iter()
                .take_while(|data| {
                    let room = bytes < MAX_FOREST_BATCH_BYTES;
                    bytes += data.len();
                    room
                })
                .map(|data| global::ForestReadResult {
                    found: true,
                    data: data.as_ref().clone(),
                })
                .collect())
        }
        Err(status) => Err(status),
    }
}

/// The GLOBAL prover tree's id, also the app part of its blobs' ShardKey.
pub(crate) const PROVER_TREE: [u8; 32] = [0xff; 32];

/// Whether `shard_key` keys the GLOBAL prover tree's blobs. That tree is
/// never split, so a blob version names one tree's version, whose head says
/// whether a read is final; a split app's blobs carry its sub-shards'
/// versions instead.
fn prover_blobs(shard_key: &[u8]) -> bool {
    shard_key.len() == 35 && shard_key[3..] == PROVER_TREE
}

impl GlobalRpcServer {
    pub fn new(frames: Arc<dyn FrameLookup>) -> Self {
        Self {
            app_shard_topologies: Arc::new(parking_lot::Mutex::new(AppShardTopologies::new())),
            app_shards_version: None,
            frames,
            frame_reads: &FRAME_READS,
            submit_handler: None,
            consensus_delivery: None,
            shards_store: None,
            worker_snapshot: None,
            global_shards: None,
            app_shards: None,
            forest_server: None,
            global_vertex_proof_source: None,
            global_anchor_source: None,
            archive_directory: None,
            message_broadcast: None,
            self_peer_id: None,
            shard_direct_relay: None,
            worker_prover_submitter: None,
            historical_committees: None,
            prover_authorizer: None,
        }
    }

    /// Install the source for `GetHistoricalCommittees`.
    pub fn with_historical_committees(
        mut self,
        source: quil_engine::historical_committee::HistoricalCommitteeSource,
    ) -> Self {
        self.historical_committees = Some(source);
        self
    }

    /// Install the submitter for `SubmitWorkerProverMessage`.
    pub fn with_worker_prover_submitter(mut self, submitter: WorkerProverSubmitter) -> Self {
        self.worker_prover_submitter = Some(submitter);
        self
    }

    /// Install the relay for `SendShardConsensusDirect`.
    pub fn with_shard_direct_relay(mut self, relay: ShardDirectRelay) -> Self {
        self.shard_direct_relay = Some(relay);
        self
    }

    /// Install the prover authorizer for `GetGlobalProposal` (self OR active
    /// prover). See [`prover_authorizer`](Self::prover_authorizer).
    #[allow(clippy::type_complexity)]
    pub fn with_prover_authorizer(
        mut self,
        f: Arc<dyn Fn(&crate::peer_auth_middleware::AuthenticatedPeer) -> bool + Send + Sync>,
    ) -> Self {
        self.prover_authorizer = Some(f);
        self
    }

    /// Strictly the node's own workers, for calls that act as the node (they
    /// send under its identity). Unlike the other worker-privileged calls, no
    /// configured identity is no access.
    fn is_own_identity(&self, ext: &tonic::Extensions) -> bool {
        self.self_peer_id.as_ref().is_some_and(|me| {
            ext.get::<crate::peer_auth_middleware::AuthenticatedPeer>()
                .is_some_and(|auth| auth.peer_id.to_bytes() == *me)
        })
    }

    /// Guard a prover-gated RPC (`GetGlobalProposal`): the authenticated caller
    /// must be the node's own identity OR an active prover. No-op when no
    /// authorizer is configured.
    fn require_prover(&self, ext: &tonic::Extensions) -> Result<(), tonic::Status> {
        let Some(ref authz) = self.prover_authorizer else {
            return Ok(());
        };
        match ext.get::<crate::peer_auth_middleware::AuthenticatedPeer>() {
            Some(auth) if authz(auth) => Ok(()),
            _ => Err(tonic::Status::permission_denied(
                "GetGlobalProposal: caller is not this node's identity or an active prover",
            )),
        }
    }

    /// Set the node's own peer id so worker-privileged RPCs are gated to the
    /// node's own identity (see [`self_peer_id`](Self::self_peer_id)).
    pub fn with_self_peer_id(mut self, peer_id: Vec<u8>) -> Self {
        self.self_peer_id = Some(peer_id);
        self
    }

    /// Guard a worker-privileged RPC: the authenticated caller must be the node's
    /// OWN identity. Returns `PermissionDenied` otherwise. No-op when no self
    /// peer id is configured (thread mode). `ext` is the request's extensions.
    fn require_self_identity(&self, ext: &tonic::Extensions) -> Result<(), tonic::Status> {
        let Some(ref me) = self.self_peer_id else {
            return Ok(());
        };
        match ext.get::<crate::peer_auth_middleware::AuthenticatedPeer>() {
            Some(auth) if auth.peer_id.to_bytes() == *me => Ok(()),
            _ => Err(tonic::Status::permission_denied(
                crate::request_limits::NOT_A_WORKER,
            )),
        }
    }

    /// This server as the master serves it, with the limits its workers and
    /// archive clients share ([`quil_p2p::protocol::MAX_GRPC_MESSAGE_SIZE`];
    /// tonic defaults to 4 MiB). The GLOBAL_* messages it streams to workers
    /// and the full global-frame / app-shard responses it encodes can exceed
    /// 4 MiB; the default truncated them, surfacing as `h2 protocol error:
    /// error reading a body` on the client. A request from anyone but the
    /// node itself takes its method's limit ([`crate::request_limits`]).
    pub fn into_service(
        self,
    ) -> crate::request_limits::Limited<global::global_service_server::GlobalServiceServer<Self>>
    {
        use global::global_service_server::GlobalServiceServer;
        let own_peer_id = self.self_peer_id.clone();
        crate::request_limits::Limited::new(
            GlobalServiceServer::new(self)
                .max_encoding_message_size(quil_p2p::protocol::MAX_GRPC_MESSAGE_SIZE),
            GlobalServiceServer::max_decoding_message_size,
            own_peer_id.as_deref(),
            quil_p2p::protocol::MAX_GRPC_MESSAGE_SIZE,
        )
    }

    pub fn with_global_shards_provider(mut self, p: GlobalShardsProvider) -> Self {
        self.global_shards = Some(p);
        self
    }

    /// Install the forest-sync server (serves JMT nodes/values). Without it, the
    /// `GetForestNode`/`GetForestValue` RPCs report "not found".
    pub fn with_forest_server(mut self, s: Arc<dyn ForestServer>) -> Self {
        self.forest_server = Some(s);
        self
    }

    pub fn with_global_vertex_proof_source(
        mut self,
        source: Option<quil_engine::storage_history::GlobalVertexProofSource>,
    ) -> Self {
        self.global_vertex_proof_source = source;
        self
    }

    /// Install the archive fallback for own-worker historical anchors (see
    /// [`Self::own_worker_anchor`]).
    pub fn with_global_anchor_source(
        mut self,
        source: Option<quil_engine::global_anchor::GlobalAnchorSource>,
    ) -> Self {
        self.global_anchor_source = source;
        self
    }

    /// A historical GLOBAL frame for this node's own worker, which validates
    /// an app frame anchored to it and needs only its header: the stored
    /// frame even when its request bodies were pruned, else an authenticated
    /// archive copy from `global_anchor_source`. A peer asking the
    /// same is served by `get_frame`, which refuses both.
    async fn own_worker_anchor(&self, frame_number: u64) -> Result<global::GlobalFrame, Status> {
        let frames = self.frames.clone();
        let held = request_budget::spawn_blocking(move || frames.get_anchor_frame(frame_number))
            .await
            .map_err(|e| Status::internal(format!("get_global_frame task panicked: {e}")))?
            .map_err(|e| Status::unavailable(format!("frame {frame_number} unreadable: {e}")))?;
        if let Some(frame) = held {
            return Ok(frame);
        }
        let Some(source) = self.global_anchor_source.as_ref() else {
            return Err(Status::not_found(format!("frame {frame_number} not found")));
        };
        let _permit = GLOBAL_ANCHOR_WORKERS
            .try_acquire()
            .map_err(|_| Status::resource_exhausted("GLOBAL anchor fetches busy"))?;
        tokio::time::timeout(std::time::Duration::from_secs(10), source(frame_number))
            .await
            .map_err(|_| Status::unavailable("GLOBAL anchor archive fetch timed out"))?
            .map_err(|e| Status::unavailable(e.to_string()))
    }

    pub fn with_archive_directory(mut self, pool: Arc<crate::ArchiveEndpointPool>) -> Self {
        self.archive_directory = Some(pool);
        self
    }

    #[cfg(test)]
    fn with_frame_reads(mut self, reads: &'static FrameReadBound) -> Self {
        self.frame_reads = reads;
        self
    }

    pub fn with_app_shards_provider(mut self, p: AppShardsProvider) -> Self {
        self.app_shards = Some(p);
        self
    }

    /// Keep `GetAppShards` shard rows until the committed GLOBAL frame moves.
    /// Without it they are read for every request.
    pub fn with_app_shards_version(mut self, version: AppShardsVersion) -> Self {
        self.app_shards_version = Some(version);
        self
    }

    /// Install the broadcast sender for `StreamGlobalMessages`.
    /// The caller (main.rs) holds the sender and pumps decoded
    /// `StreamGlobalMessagesResponse`s into it from the recv loop.
    pub fn with_message_broadcast(
        mut self,
        sender: broadcast::Sender<global::StreamGlobalMessagesResponse>,
    ) -> Self {
        self.message_broadcast = Some(sender);
        self
    }

    /// Install a handler for `submit_global_message`. Without this,
    /// gRPC submissions silently succeed but do nothing — useful for
    /// read-only archive nodes that don't relay.
    pub fn with_submit_handler(mut self, handler: SubmitHandler) -> Self {
        self.submit_handler = Some(handler);
        self
    }

    /// Install a handler for `submit_global_consensus` — direct
    /// point-to-point delivery of global consensus messages between
    /// genesis archives (replaces gossip for global consensus).
    pub fn with_consensus_delivery(mut self, handler: ConsensusDeliveryHandler) -> Self {
        self.consensus_delivery = Some(handler);
        self
    }

    pub fn with_shards_store(mut self, store: Arc<dyn ShardsStore>) -> Self {
        self.shards_store = Some(store);
        self
    }

    pub fn with_worker_snapshot(mut self, snap: WorkerSnapshotFn) -> Self {
        self.worker_snapshot = Some(snap);
        self
    }
}

#[tonic::async_trait]
impl GlobalService for GlobalRpcServer {
    async fn get_archive_endpoints(
        &self,
        request: Request<global::GetArchiveEndpointsRequest>,
    ) -> Result<Response<global::GetArchiveEndpointsResponse>, Status> {
        self.require_self_identity(request.extensions())?;
        let pool = self
            .archive_directory
            .as_ref()
            .ok_or_else(|| Status::unavailable("archive directory unavailable"))?;
        let endpoints: Vec<String> = pool
            .get_all()
            .await
            .into_iter()
            .filter(|entry| !entry.is_empty() && entry.len() <= 512)
            .take(32)
            .collect();
        // Each endpoint's pin goes with it: pins are per process, and a
        // worker dialing an endpoint must reach the archive this master
        // pinned it to.
        let peer_ids = endpoints
            .iter()
            .map(|endpoint| {
                crate::archive_client::pinned_archive_peer(endpoint)
                    .map(|peer| peer.to_bytes())
                    .unwrap_or_default()
            })
            .collect();
        Ok(Response::new(global::GetArchiveEndpointsResponse {
            endpoints,
            peer_ids,
        }))
    }
    async fn get_global_vertex_proof(
        &self,
        request: Request<global::GetGlobalVertexProofRequest>,
    ) -> Result<Response<global::GetGlobalVertexProofResponse>, Status> {
        use quil_engine::storage_history::verify_global_vertex_proof;
        // Only this node's own worker may have a proof fetched from an
        // archive; from anyone else the flag is ignored, so a peer can take
        // none of the few forwards this node's workers share.
        let own = self.is_own_identity(request.extensions());
        let peer = forest_reader(request.extensions());
        let req = request.into_inner();
        let root: [u8; 32] = req
            .root
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("GLOBAL root must be 32 bytes"))?;
        let address: [u8; 32] = req
            .address
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("GLOBAL address must be 32 bytes"))?;
        let mut proof = forest_read(self.forest_server.clone(), peer, move |s| {
            s.global_vertex_proof(root, address)
        })
        .await?;
        if proof.is_none() && req.allow_forward && own {
            if let Some(source) = self.global_vertex_proof_source.as_ref() {
                let _permit = HISTORY_FORWARD_WORKERS
                    .try_acquire()
                    .map_err(|_| Status::resource_exhausted("history forwarding busy"))?;
                proof =
                    tokio::time::timeout(std::time::Duration::from_secs(10), source(root, address))
                        .await
                        .map_err(|_| Status::unavailable("historical proof forwarding timed out"))?
                        .map_err(|e| Status::unavailable(e.to_string()))?;
            }
        }
        if let Some(bytes) = proof.as_ref() {
            verify_global_vertex_proof(&root, &address, bytes)
                .map_err(|e| Status::data_loss(e.to_string()))?;
        }
        Ok(Response::new(global::GetGlobalVertexProofResponse {
            found: proof.is_some(),
            proof: proof.unwrap_or_default(),
        }))
    }
    async fn get_global_frame(
        &self,
        request: Request<global::GetGlobalFrameRequest>,
    ) -> Result<Response<global::GlobalFrameResponse>, Status> {
        // Only this node's own worker may ask for an anchor; from anyone else
        // the flag is ignored. The latest-frame alias is never an anchor.
        let own = self.is_own_identity(request.extensions());
        let peer = forest_reader(request.extensions());
        let anchor =
            request.get_ref().historical_anchor && request.get_ref().frame_number != 0 && own;
        let req = request.into_inner();
        let frame_number = req.frame_number;
        if anchor {
            let frame = self.own_worker_anchor(frame_number).await?;
            return Ok(Response::new(global::GlobalFrameResponse {
                frame: Some(frame),
                proof: Vec::new(),
            }));
        }
        // A peer that checks only headers and their links (a historical
        // anchor and the frames certifying it) asks for the header alone:
        // the bundles are never read or sent, which keeps the answer small
        // enough for its short deadline.
        // A numbered header takes a head read slot within the peer's limit
        // and the share, waiting for the share if it is taken; the head's
        // header, a poll, takes one as before.
        if req.header_only {
            let frames = self.frames.clone();
            let read = move || frames.get_frame_header(frame_number);
            let task = if own {
                request_budget::spawn_blocking(read)
            } else if frame_number != 0 {
                let held = HeaderReadSlot::take(peer).await?;
                HEAD_READS
                    .spawn(move || {
                        let _held = held;
                        read()
                    })
                    .await?
            } else {
                HEAD_READS.spawn(read).await?
            };
            let header = task
                .await
                .map_err(|e| Status::internal(format!("get_global_frame task panicked: {e}")))?
                .map_err(|e| {
                    Status::not_found(format!("frame {frame_number} header not found: {e}"))
                })?;
            let frame = global::GlobalFrame {
                header: Some(header),
                requests: Vec::new(),
            };
            return Ok(Response::new(global::GlobalFrameResponse {
                frame: Some(frame),
                proof: Vec::new(),
            }));
        }
        // A poller asks for the head whole only if it is newer than its own.
        // While it is not, the header tells the poller this archive's height
        // without the request bundles it already holds.
        if frame_number == 0 && req.if_newer_than > 0 {
            let frames = self.frames.clone();
            let read = move || frames.get_frame_header(0);
            let task = if own {
                request_budget::spawn_blocking(read)
            } else {
                HEAD_READS.spawn(read).await?
            };
            let header = task
                .await
                .map_err(|e| Status::internal(format!("get_global_frame task panicked: {e}")))?
                .map_err(|e| Status::not_found(format!("no frames: {e}")))?;
            if header.frame_number <= req.if_newer_than {
                let frame = global::GlobalFrame {
                    header: Some(header),
                    requests: Vec::new(),
                };
                return Ok(Response::new(global::GlobalFrameResponse {
                    frame: Some(frame),
                    proof: Vec::new(),
                }));
            }
        }

        // Store read runs on the blocking pool, NOT inline on a peer-gRPC
        // runtime worker. This is the hottest serving RPC on the network
        // (every archive poller + proposal catch-up hits it in a loop) and
        // a global frame record can be multi-MB — a burst of inline
        // synchronous RocksDB reads occupies the runtime's workers and
        // starves the latency-critical consensus delivery (votes/proposals)
        // sharing them. Same treatment as `get_app_shards` below.
        let frames = self.frames.clone();
        let read = move || {
            if frame_number == 0 {
                frames
                    .get_latest_frame()
                    .map_err(|e| format!("no frames: {}", e))
            } else {
                frames
                    .get_frame(frame_number)
                    .map_err(|e| format!("frame {} not found: {}", frame_number, e))
            }
        };
        // A peer's numbered frame takes a frame read slot. The head takes a
        // head read slot instead: it is one cached frame, and a poller whose
        // head read fails passes over the archive for a minute. This node's
        // own workers take neither: they must not wait behind peers.
        let task = if own {
            request_budget::spawn_blocking(read)
        } else if frame_number != 0 {
            self.frame_reads.spawn(read).await?
        } else {
            HEAD_READS.spawn(read).await?
        };
        let frame = task
            .await
            .map_err(|e| Status::internal(format!("get_global_frame task panicked: {e}")))?
            .map_err(Status::not_found)?;

        Ok(Response::new(global::GlobalFrameResponse {
            frame: Some(frame),
            proof: Vec::new(),
        }))
    }

    async fn get_global_proposal(
        &self,
        request: Request<global::GetGlobalProposalRequest>,
    ) -> Result<Response<global::GlobalProposalResponse>, Status> {
        // Prover-gated (Go `authenticateProverFromContext`, services.go:95): the
        // global proposal is served only to this node's own identity or an ACTIVE
        // prover.
        self.require_prover(request.extensions())?;
        let own = self.is_own_identity(request.extensions());
        let req = request.into_inner();
        // Assemble state + parent QC + prior TC + vote from the clock store
        // (see `FrameLookup::get_global_proposal`). Mirrors Go
        // `GlobalConsensusEngine.GetGlobalProposal`; on any lookup miss Go
        // returns an empty response rather than an error (qclient shows
        // "no proposal at frame N"), so we do the same. A frame held only as
        // a header is refused instead: an empty answer would say that there
        // is no such proposal.
        //
        // Offloaded to the blocking pool for the same reason as
        // `get_global_frame`: multiple synchronous store reads (frame,
        // parent frame, QC, TC, vote) that must not hold a peer-gRPC
        // runtime worker while catch-up peers hammer this in a loop.
        // A peer's read takes a frame read slot, as in `get_global_frame`.
        let frames = self.frames.clone();
        let frame_number = req.frame_number;
        let read = move || frames.get_global_proposal(frame_number);
        let task = if own {
            request_budget::spawn_blocking(read)
        } else {
            self.frame_reads.spawn(read).await?
        };
        let result = task
            .await
            .map_err(|e| Status::internal(format!("get_global_proposal task panicked: {e}")))?;
        match result {
            Ok(proposal) => Ok(Response::new(global::GlobalProposalResponse {
                proposal: Some(proposal),
            })),
            Err(e) if e.contains(REQUESTS_NOT_RETAINED) => Err(Status::not_found(e)),
            Err(e) => {
                debug!(frame_number = req.frame_number, error = %e, "get_global_proposal: returning empty");
                Ok(Response::new(global::GlobalProposalResponse {
                    proposal: None,
                }))
            }
        }
    }

    async fn get_app_shards(
        &self,
        request: Request<global::GetAppShardsRequest>,
    ) -> Result<Response<global::GetAppShardsResponse>, Status> {
        let Some(shards_store) = self.shards_store.clone() else {
            // Shards store not wired yet — return empty list so
            // qclient displays "no shards yet" rather than erroring.
            return Ok(Response::new(global::GetAppShardsResponse {
                info: Vec::new(),
            }));
        };
        let app_shards = self.app_shards.clone();
        let req = request.into_inner();
        // Checked before the detached read copies and keeps them.
        if req.shard_key.len() > MAX_SHARD_KEY_BYTES || req.prefix.len() > MAX_SHARD_PREFIX_LEVELS {
            return Err(Status::invalid_argument(
                "shard key or prefix longer than any shard's",
            ));
        }
        let include_shard_key = req.shard_key.len() != 35;
        let key = (req.shard_key, req.prefix);
        let topologies = self.app_shard_topologies.clone();
        let version = self.app_shards_version.clone();
        // Detached so a caller that gives up still leaves its read behind: the
        // blocking work cannot be cancelled, and the next caller must not
        // start a second copy of it.
        let task = request_budget::spawn(async move {
            let started = std::time::Instant::now();
            // Where a slow call's time went: waiting for the shared rows,
            // reading them (None: kept from this frame), waiting for a blocking
            // thread, and the per-shard reads by section.
            let lock_wait;
            let mut rows_read = None;
            // Rows change only with a committed GLOBAL frame: one caller reads
            // them per frame, and callers of the same request arriving
            // meanwhile wait and share it.
            let topology = {
                let version = version.as_ref().and_then(|version| version());
                let slot = kept_topology(&topologies, &key, version);
                let place = crate::queue_place::QueuePlace::take(&APP_SHARDS_WAITING, usize::MAX);
                let mut kept = slot.lock_owned().await;
                drop(place);
                lock_wait = started.elapsed();
                match (version, kept.as_ref()) {
                    (Some(version), Some((at, rows))) if *at == version => rows.clone(),
                    _ => {
                        let read_started = std::time::Instant::now();
                        let (store, (shard_key, prefix)) = (shards_store, key.clone());
                        let rows = Arc::new(
                            request_budget::spawn_blocking(move || {
                                read_shard_topology(store.as_ref(), &shard_key, &prefix)
                            })
                            .await
                            .map_err(|e| {
                                Status::internal(format!("get_app_shards task panicked: {e}"))
                            })?
                            .map_err(Status::internal)?,
                        );
                        rows_read = Some(read_started.elapsed());
                        if let Some(version) = version {
                            *kept = Some((version, rows.clone()));
                        }
                        rows
                    }
                }
            };
            // Sizes, executed and latest frames move with every application
            // frame: read now, from memory and per-shard indexes. `RocksShardsStore`
            // persists only the prefix path; without the provider every entry
            // would report `size=0` and `build_proposal_descriptors` would
            // filter it out → no ProposeJoin.
            let shard_reads_started = std::time::Instant::now();
            let (info, shard_reads, sections) = request_budget::spawn_blocking(move || {
                let started = std::time::Instant::now();
                let sections = quil_execution::step_timing::collect();
                let info: Vec<global::AppShardInfo> = topology
                    .iter()
                    .map(|(s, pending_change)| {
                        let (size, data_shards, commitment, materialized_frame, latest_frame) =
                            match &app_shards {
                                Some(p) => match p(&s.shard_key, &s.prefix) {
                                    Some((sz, ds, cm, mat, latest)) => {
                                        (sz, ds, cm.to_vec(), mat, latest)
                                    }
                                    None => (
                                        Vec::new(),
                                        0,
                                        (0..4).map(|_| vec![0u8; 64]).collect(),
                                        0,
                                        0,
                                    ),
                                },
                                None => (s.size.clone(), s.data_shards, s.commitment.clone(), 0, 0),
                            };
                        global::AppShardInfo {
                            shard_key: if include_shard_key {
                                s.shard_key.clone()
                            } else {
                                Vec::new()
                            },
                            prefix: s.prefix.clone(),
                            size,
                            data_shards,
                            commitment,
                            materialized_frame,
                            latest_frame,
                            pending_change: *pending_change,
                        }
                    })
                    .collect();
                (info, started.elapsed(), sections.finish())
            })
            .await
            .map_err(|e| Status::internal(format!("get_app_shards task panicked: {e}")))?;
            let blocking_queue = shard_reads_started.elapsed().saturating_sub(shard_reads);
            if started.elapsed() >= std::time::Duration::from_secs(1) {
                let ms = |d: std::time::Duration| d.as_millis() as u64;
                let mut sections = sections;
                sections.sort_by(|a, b| b.2.cmp(&a.2));
                tracing::warn!(
                    ms = ms(started.elapsed()),
                    shards = info.len(),
                    waiting = APP_SHARDS_WAITING.load(std::sync::atomic::Ordering::Relaxed),
                    lock_wait_ms = ms(lock_wait),
                    rows_kept = rows_read.is_none(),
                    rows_read_ms = rows_read.map_or(0, ms),
                    blocking_queue_ms = ms(blocking_queue),
                    shard_reads_ms = ms(shard_reads),
                    sections = %sections
                        .iter()
                        .map(|(name, n, total)| format!("{name}: {n}× {} ms", total.as_millis()))
                        .collect::<Vec<_>>()
                        .join(" | "),
                    "slow GetAppShards computation",
                );
            }
            Result::<_, Status>::Ok(info)
        });
        let info = task
            .await
            .map_err(|e| Status::internal(format!("get_app_shards task failed: {e}")))??;
        Ok(Response::new(global::GetAppShardsResponse { info }))
    }

    async fn get_global_shards(
        &self,
        request: Request<global::GetGlobalShardsRequest>,
    ) -> Result<Response<global::GetGlobalShardsResponse>, Status> {
        let req = request.into_inner();
        if req.l1.len() != 3 || req.l2.len() != 32 {
            return Err(Status::invalid_argument("invalid shard key"));
        }
        let mut l1 = [0u8; 3];
        l1.copy_from_slice(&req.l1);
        let mut l2 = [0u8; 32];
        l2.copy_from_slice(&req.l2);

        // If a provider is installed, walk the four phase trees and
        // collect per-phase root commitments + sizes. Matches Go's
        // `services.go:313-368` exactly. Without a provider, fall
        // back to the zero-commitment response (structured but empty)
        // so qclient doesn't error out. The walk is heavy synchronous
        // work → offload to the blocking pool so it doesn't hold an async
        // worker on the dedicated peer-gRPC runtime.
        let global_shards = self.global_shards.clone();
        let (size, commitment) = request_budget::spawn_blocking(move || match &global_shards {
            Some(p) => {
                let entries = p(&l1, &l2);
                let mut total = num_bigint::BigInt::from(0u64);
                let mut commits: Vec<Vec<u8>> = Vec::with_capacity(4);
                for (commit, size_be, _leaf_count) in entries.iter() {
                    total += num_bigint::BigInt::from_signed_bytes_be(size_be);
                    commits.push(commit.clone());
                }
                (total.to_signed_bytes_be(), commits)
            }
            None => (Vec::new(), (0..4).map(|_| vec![0u8; 64]).collect()),
        })
        .await
        .map_err(|e| Status::internal(format!("get_global_shards task panicked: {e}")))?;
        Ok(Response::new(global::GetGlobalShardsResponse {
            size,
            commitment,
        }))
    }

    async fn get_locked_addresses(
        &self,
        _request: Request<global::GetLockedAddressesRequest>,
    ) -> Result<Response<global::GetLockedAddressesResponse>, Status> {
        // Tx-lock map is in-memory on the Go engine; Rust doesn't
        // maintain an equivalent yet. Archives answer "no locks" until
        // the mempool tx-lock subsystem lands.
        Ok(Response::new(global::GetLockedAddressesResponse {
            transactions: Vec::new(),
        }))
    }

    async fn get_worker_info(
        &self,
        request: Request<global::GlobalGetWorkerInfoRequest>,
    ) -> Result<Response<global::GlobalGetWorkerInfoResponse>, Status> {
        // Worker-privileged: only the node's own data-worker processes may read
        // the worker roster (Go `services.go:413` self-gate). A remote peer is
        // denied.
        self.require_self_identity(request.extensions())?;
        let workers = match &self.worker_snapshot {
            Some(s) => s(),
            None => Vec::new(),
        };
        Ok(Response::new(global::GlobalGetWorkerInfoResponse {
            workers,
        }))
    }

    type StreamGlobalMessagesStream = std::pin::Pin<
        Box<
            dyn tokio_stream::Stream<Item = Result<global::StreamGlobalMessagesResponse, Status>>
                + Send,
        >,
    >;

    async fn stream_global_messages(
        &self,
        request: Request<global::StreamGlobalMessagesRequest>,
    ) -> Result<Response<Self::StreamGlobalMessagesStream>, Status> {
        // Worker-privileged: the full global dispatch stream is for this node's
        // OWN data-workers only — "only local workers may stream global messages"
        // (Go `services.go:452`). A remote machine that completes the handshake as
        // a different peer_id must NOT be able to subscribe to our dispatch.
        self.require_self_identity(request.extensions())?;
        let sender = self
            .message_broadcast
            .as_ref()
            .ok_or_else(|| Status::unavailable("global message broadcast not wired"))?;
        let rx = sender.subscribe();
        // Map broadcast Receiver → Stream, discarding Lagged errors
        // (they signal a slow subscriber but shouldn't kill the
        // connection — Go uses a buffered channel that just drops
        // when full).
        let stream = BroadcastStream::new(rx).filter_map(|r| match r {
            Ok(msg) => Some(Ok(msg)),
            Err(_lag) => None,
        });
        Ok(Response::new(
            Box::pin(stream) as Self::StreamGlobalMessagesStream
        ))
    }

    async fn submit_global_message(
        &self,
        request: Request<global::SubmitGlobalMessageRequest>,
    ) -> Result<Response<global::SubmitGlobalMessageResponse>, Status> {
        match &self.submit_handler {
            Some(handler) => match handler(request).await {
                Ok(()) => Ok(Response::new(global::SubmitGlobalMessageResponse {})),
                Err(refusal) => {
                    tracing::debug!(error = %refusal.reason, retry = refusal.retry, "global message submit rejected by collector");
                    Err(refusal.status())
                }
            },
            None => {
                tracing::warn!(
                    "global message submit received but no handler installed — dropping"
                );
                Ok(Response::new(global::SubmitGlobalMessageResponse {}))
            }
        }
    }

    async fn submit_global_consensus(
        &self,
        request: Request<global::SubmitGlobalConsensusRequest>,
    ) -> Result<Response<global::SubmitGlobalConsensusResponse>, Status> {
        match &self.consensus_delivery {
            Some(handler) => {
                handler(request).map_err(|e| {
                    Status::invalid_argument(format!("consensus delivery rejected: {}", e))
                })?;
                Ok(Response::new(global::SubmitGlobalConsensusResponse {}))
            }
            None => {
                debug!("submit_global_consensus called with no handler installed — dropping");
                Ok(Response::new(global::SubmitGlobalConsensusResponse {}))
            }
        }
    }

    async fn send_shard_consensus_direct(
        &self,
        request: Request<global::SendShardConsensusDirectRequest>,
    ) -> Result<Response<global::SendShardConsensusDirectResponse>, Status> {
        if !self.is_own_identity(request.extensions()) {
            return Err(Status::permission_denied(
                crate::request_limits::NOT_OWN_CONSENSUS,
            ));
        }
        let req = request.into_inner();
        let Some(relay) = &self.shard_direct_relay else {
            return Ok(Response::new(
                global::SendShardConsensusDirectResponse::default(),
            ));
        };
        // A request naming no recipient asks only whether this node relays
        // votes, certificates and blocks.
        let delivered = req.recipients.is_empty()
            || relay(req.filter, req.channel, req.data, req.recipients).await;
        Ok(Response::new(shard_direct_relay_answer(delivered)))
    }

    async fn get_historical_committees(
        &self,
        request: Request<global::GetHistoricalCommitteesRequest>,
    ) -> Result<Response<global::GetHistoricalCommitteesResponse>, Status> {
        if !self.is_own_identity(request.extensions()) {
            return Err(Status::permission_denied(
                crate::request_limits::NOT_OWN_COMMITTEES,
            ));
        }
        let Some(source) = &self.historical_committees else {
            return Err(Status::unimplemented(
                "GetHistoricalCommittees: not available",
            ));
        };
        let req = request.into_inner();
        let committees = source(req.filter, req.anchor)
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?;
        Ok(Response::new(global::GetHistoricalCommitteesResponse {
            committees: committees
                .into_iter()
                .map(|members| global::HistoricalCommittee { members })
                .collect(),
        }))
    }

    async fn submit_worker_prover_message(
        &self,
        request: Request<global::SubmitWorkerProverMessageRequest>,
    ) -> Result<Response<global::SubmitWorkerProverMessageResponse>, Status> {
        if !self.is_own_identity(request.extensions()) {
            return Err(Status::permission_denied(
                crate::request_limits::NOT_OWN_PROVER_MESSAGE,
            ));
        }
        let Some(submitter) = &self.worker_prover_submitter else {
            return Err(Status::unimplemented(
                "SubmitWorkerProverMessage: no prover transport",
            ));
        };
        let req = request.into_inner();
        match submitter(req.core_id, req.request).await {
            Ok(accepted) => Ok(Response::new(global::SubmitWorkerProverMessageResponse {
                accepted,
            })),
            Err(error) => Err(Status::invalid_argument(error)),
        }
    }

    async fn get_forest_node(
        &self,
        request: Request<global::GetForestNodeRequest>,
    ) -> Result<Response<global::GetForestNodeResponse>, Status> {
        use crate::forest_read_cache::{CacheKey, ForestReadCache, Origin};
        let peer = forest_reader(request.extensions());
        let req = request.into_inner();
        let Some(origin) = self.forest_server.as_ref().map(Origin::of) else {
            return Ok(Response::new(global::GetForestNodeResponse {
                found: false,
                node: Vec::new(),
            }));
        };
        let cache = ForestReadCache::process();
        let key = CacheKey::node(origin, &req.shard_id, req.phase, &req.node_key);
        let node = match cache.get(&key) {
            Some(node) => Some(node.as_ref().clone()),
            None => {
                forest_read(self.forest_server.clone(), peer, move |s| {
                    let node = s.serve_node(&req.shard_id, req.phase, &req.node_key);
                    if let Some(node) = &node {
                        cache.put(key, node.clone());
                    }
                    node
                })
                .await?
            }
        };
        Ok(Response::new(global::GetForestNodeResponse {
            found: node.is_some(),
            node: node.unwrap_or_default(),
        }))
    }

    async fn get_forest_value(
        &self,
        request: Request<global::GetForestValueRequest>,
    ) -> Result<Response<global::GetForestValueResponse>, Status> {
        let peer = forest_reader(request.extensions());
        let req = request.into_inner();
        let key_hash: [u8; 32] = req
            .key_hash
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("key_hash must be 32 bytes"))?;
        let value = forest_read(self.forest_server.clone(), peer, move |s| {
            s.serve_value(&req.shard_id, req.phase, req.version, key_hash)
        })
        .await?;
        Ok(Response::new(global::GetForestValueResponse {
            found: value.is_some(),
            value: value.unwrap_or_default(),
        }))
    }

    async fn get_forest_head(
        &self,
        request: Request<global::GetForestHeadRequest>,
    ) -> Result<Response<global::GetForestHeadResponse>, Status> {
        let peer = forest_reader(request.extensions());
        let req = request.into_inner();
        let head = forest_read(self.forest_server.clone(), peer, move |s| {
            s.serve_head(&req.shard_id, req.phase)
        })
        .await?;
        Ok(Response::new(match head {
            Some((version, root)) => global::GetForestHeadResponse {
                found: true,
                version,
                root: root.to_vec(),
            },
            None => global::GetForestHeadResponse {
                found: false,
                version: 0,
                root: Vec::new(),
            },
        }))
    }

    async fn get_forest_preimage(
        &self,
        request: Request<global::GetForestPreimageRequest>,
    ) -> Result<Response<global::GetForestPreimageResponse>, Status> {
        let peer = forest_reader(request.extensions());
        let req = request.into_inner();
        let key_hash: [u8; 32] = req
            .key_hash
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("key_hash must be 32 bytes"))?;
        let raw = forest_read(self.forest_server.clone(), peer, move |s| {
            s.serve_preimage(&req.shard_id, req.phase, key_hash)
        })
        .await?;
        Ok(Response::new(global::GetForestPreimageResponse {
            found: raw.is_some(),
            raw_key: raw.unwrap_or_default(),
        }))
    }

    async fn get_vertex_blob(
        &self,
        request: Request<global::GetVertexBlobRequest>,
    ) -> Result<Response<global::GetVertexBlobResponse>, Status> {
        let peer = forest_reader(request.extensions());
        let req = request.into_inner();
        let version = (req.exact_version || req.version != 0).then_some(req.version);
        let blob = forest_read(self.forest_server.clone(), peer, move |s| {
            s.serve_vertex_blob(&req.shard_key, req.phase, &req.id, version)
        })
        .await?;
        Ok(Response::new(global::GetVertexBlobResponse {
            found: blob.is_some(),
            blob: blob.unwrap_or_default(),
        }))
    }

    async fn get_forest_nodes(
        &self,
        request: Request<global::GetForestNodesRequest>,
    ) -> Result<Response<global::GetForestNodesResponse>, Status> {
        use crate::forest_read_cache::{CacheKey, ForestReadCache, Origin};
        let peer = forest_reader(request.extensions());
        let req = request.into_inner();
        if req.node_keys.len() > MAX_FOREST_BATCH_KEYS {
            return Err(Status::invalid_argument(format!(
                "at most {MAX_FOREST_BATCH_KEYS} keys per request"
            )));
        }
        let Some(origin) = self.forest_server.as_ref().map(Origin::of) else {
            let nodes = vec![global::ForestReadResult::default(); req.node_keys.len()];
            return Ok(Response::new(global::GetForestNodesResponse { nodes }));
        };
        let cache = ForestReadCache::process();
        let hits: Vec<_> = req
            .node_keys
            .iter()
            .map(|key| cache.get(&CacheKey::node(origin, &req.shard_id, req.phase, key)))
            .collect();
        let (deadline, _caller) = BatchDeadline::start(FOREST_BATCH_BUDGET);
        let (shard_id, phase, keys) = (req.shard_id, req.phase, req.node_keys);
        let readers = ForestReaders::process();
        let (reader, tree) = (peer.clone(), readers.tree(&shard_id));
        let nodes = if hits.iter().all(Option::is_some) {
            answer_batch(keys, hits, &deadline, |_| None)
        } else {
            let (unserved, prefix) = (keys.len(), cached_prefix(&hits));
            or_cached_prefix(
                forest_read(self.forest_server.clone(), peer, move |s| {
                    Some(answer_batch(keys, hits, &deadline, |key| {
                        let cached = CacheKey::node(origin, &shard_id, phase, key);
                        if let Some(node) = cache.recheck(&cached) {
                            return Some(node.as_ref().clone());
                        }
                        let node = s.serve_node(&shard_id, phase, key);
                        if let Some(node) = &node {
                            cache.put(cached, node.clone());
                        }
                        node
                    }))
                })
                .await,
                prefix,
                unserved,
            )?
        };
        readers.served_nodes(reader.as_deref(), tree, &nodes);
        Ok(Response::new(global::GetForestNodesResponse { nodes }))
    }

    async fn get_forest_values(
        &self,
        request: Request<global::GetForestValuesRequest>,
    ) -> Result<Response<global::GetForestValuesResponse>, Status> {
        use crate::forest_read_cache::{CacheKey, ForestReadCache, Origin};
        let peer = forest_reader(request.extensions());
        let req = request.into_inner();
        if req.keys.len() > MAX_FOREST_BATCH_KEYS {
            return Err(Status::invalid_argument(format!(
                "at most {MAX_FOREST_BATCH_KEYS} keys per request"
            )));
        }
        let keys = req
            .keys
            .into_iter()
            .map(|key| {
                <[u8; 32]>::try_from(key.key_hash.as_slice())
                    .map(|hash| (key.version, hash))
                    .map_err(|_| Status::invalid_argument("key_hash must be 32 bytes"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let Some(origin) = self.forest_server.as_ref().map(Origin::of) else {
            let values = vec![global::ForestReadResult::default(); keys.len()];
            return Ok(Response::new(global::GetForestValuesResponse { values }));
        };
        let cache = ForestReadCache::process();
        let hits: Vec<_> = keys
            .iter()
            .map(|(version, hash)| {
                cache.get(&CacheKey::value(
                    origin,
                    &req.shard_id,
                    req.phase,
                    *version,
                    hash,
                ))
            })
            .collect();
        let (deadline, _caller) = BatchDeadline::start(FOREST_BATCH_BUDGET);
        let (shard_id, phase) = (req.shard_id, req.phase);
        let values = if hits.iter().all(Option::is_some) {
            answer_batch(keys, hits, &deadline, |_| None)
        } else {
            let (unserved, prefix) = (keys.len(), cached_prefix(&hits));
            or_cached_prefix(
                forest_read(self.forest_server.clone(), peer, move |s| {
                    // A value read above the tree's head could change when that
                    // version commits, so only reads at or below it are kept.
                    let head = s.serve_head(&shard_id, phase).map(|(version, _)| version);
                    Some(answer_batch(keys, hits, &deadline, |(version, hash)| {
                        let cached = CacheKey::value(origin, &shard_id, phase, *version, hash);
                        if let Some(value) = cache.recheck(&cached) {
                            return Some(value.as_ref().clone());
                        }
                        let value = s.serve_value(&shard_id, phase, *version, *hash);
                        if let Some(value) = value
                            .as_ref()
                            .filter(|_| head.is_some_and(|head| *version <= head))
                        {
                            cache.put(cached, value.clone());
                        }
                        value
                    }))
                })
                .await,
                prefix,
                unserved,
            )?
        };
        Ok(Response::new(global::GetForestValuesResponse { values }))
    }

    async fn get_forest_leaves(
        &self,
        request: Request<global::GetForestLeavesRequest>,
    ) -> Result<Response<global::GetForestLeavesResponse>, Status> {
        let peer = forest_reader(request.extensions());
        let req = request.into_inner();
        let key = |bytes: &[u8], name: &str| -> Result<[u8; 32], Status> {
            bytes
                .try_into()
                .map_err(|_| Status::invalid_argument(format!("{name} must be 32 bytes")))
        };
        let (first, last) = (key(&req.first, "first")?, key(&req.last, "last")?);
        let after = if req.after.is_empty() {
            None
        } else {
            Some(key(&req.after, "after")?)
        };
        let (shard_id, phase, version) = (req.shard_id, req.phase, req.version);
        let readers = ForestReaders::process();
        let (reader, tree) = (peer.clone(), readers.tree(&shard_id));
        let from_start = after.is_none() && first == [0; 32];
        let listed = forest_read(self.forest_server.clone(), peer, move |s| {
            s.serve_leaves(&shard_id, phase, version, &first, &last, after.as_ref())
        })
        .await?;
        let Some((leaves, more)) = listed else {
            return Err(Status::unimplemented(
                "this archive does not list forest leaves",
            ));
        };
        FOREST_LEAVES_LISTED.fetch_add(leaves.len() as u64, std::sync::atomic::Ordering::Relaxed);
        let bytes = leaves
            .iter()
            .map(|(key, value)| (key.len() + value.len()) as u64)
            .sum();
        readers.served_leaves(
            reader.as_deref(),
            tree,
            version,
            from_start,
            leaves.len(),
            bytes,
        );
        Ok(Response::new(global::GetForestLeavesResponse {
            leaves: leaves
                .into_iter()
                .map(|(key_hash, value)| global::ForestLeaf {
                    key_hash: key_hash.to_vec(),
                    value,
                })
                .collect(),
            more,
        }))
    }

    async fn get_vertex_blobs(
        &self,
        request: Request<global::GetVertexBlobsRequest>,
    ) -> Result<Response<global::GetVertexBlobsResponse>, Status> {
        use crate::forest_read_cache::{CacheKey, ForestReadCache, Origin};
        let peer = forest_reader(request.extensions());
        let req = request.into_inner();
        if req.blobs.len() > MAX_FOREST_BATCH_KEYS {
            return Err(Status::invalid_argument(format!(
                "at most {MAX_FOREST_BATCH_KEYS} keys per request"
            )));
        }
        let Some(origin) = self.forest_server.as_ref().map(Origin::of) else {
            let blobs = vec![global::ForestReadResult::default(); req.blobs.len()];
            return Ok(Response::new(global::GetVertexBlobsResponse { blobs }));
        };
        let cache = ForestReadCache::process();
        let cached = prover_blobs(&req.shard_key);
        let hits: Vec<_> = req
            .blobs
            .iter()
            .map(|key| {
                cached
                    .then(|| {
                        cache.get(&CacheKey::blob(
                            origin,
                            &req.shard_key,
                            req.phase,
                            key.version,
                            &key.id,
                        ))
                    })
                    .flatten()
            })
            .collect();
        let (deadline, _caller) = BatchDeadline::start(FOREST_BATCH_BUDGET);
        let (shard_key, phase, keys) = (req.shard_key, req.phase, req.blobs);
        let readers = ForestReaders::process();
        let (reader, asked) = (peer.clone(), readers.asked_blobs(&shard_key, phase, &keys));
        let blobs = if hits.iter().all(Option::is_some) {
            answer_batch(keys, hits, &deadline, |_| None)
        } else {
            let (unserved, prefix) = (keys.len(), cached_prefix(&hits));
            or_cached_prefix(
                forest_read(self.forest_server.clone(), peer, move |s| {
                    // As for values: only reads at or below the tree's head are
                    // kept.
                    let head = cached
                        .then(|| {
                            s.serve_head(&PROVER_TREE, phase)
                                .map(|(version, _)| version)
                        })
                        .flatten();
                    Some(answer_batch(keys, hits, &deadline, |key| {
                        let entry = CacheKey::blob(origin, &shard_key, phase, key.version, &key.id);
                        if let Some(blob) = cached.then(|| cache.recheck(&entry)).flatten() {
                            return Some(blob.as_ref().clone());
                        }
                        let blob =
                            s.serve_vertex_blob(&shard_key, phase, &key.id, Some(key.version));
                        if let Some(blob) = blob
                            .as_ref()
                            .filter(|_| head.is_some_and(|head| key.version <= head))
                        {
                            cache.put(entry, blob.clone());
                        }
                        blob
                    }))
                })
                .await,
                prefix,
                unserved,
            )?
        };
        readers.served_blobs(reader.as_deref(), &asked, &blobs);
        Ok(Response::new(global::GetVertexBlobsResponse { blobs }))
    }

    async fn resolve_root(
        &self,
        request: Request<global::ResolveRootRequest>,
    ) -> Result<Response<global::ResolveRootResponse>, Status> {
        let peer = forest_reader(request.extensions());
        let req = request.into_inner();
        let root: [u8; 32] = req
            .root
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("root must be 32 bytes"))?;
        let resolved = forest_read(self.forest_server.clone(), peer, move |s| {
            s.resolve_root(&req.shard_id, req.phase, root)
        })
        .await?;
        Ok(Response::new(match resolved {
            Some((version, global_frame)) => global::ResolveRootResponse {
                found: true,
                version,
                global_frame,
            },
            None => global::ResolveRootResponse {
                found: false,
                version: 0,
                global_frame: 0,
            },
        }))
    }

    async fn get_app_manifest(
        &self,
        request: Request<global::GetAppManifestRequest>,
    ) -> Result<Response<global::GetAppManifestResponse>, Status> {
        let peer = forest_reader(request.extensions());
        let req = request.into_inner();
        let app_root: [u8; 32] = req
            .app_root
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("app_root must be 32 bytes"))?;
        let manifest = forest_read(self.forest_server.clone(), peer, move |s| {
            s.serve_app_manifest(&req.app_address, req.phase, app_root)
        })
        .await?;
        Ok(Response::new(match manifest {
            Some(entries) => global::GetAppManifestResponse {
                found: true,
                entries: entries
                    .into_iter()
                    .map(|(prefix, root, version)| global::AppManifestEntry {
                        prefix,
                        root: root.to_vec(),
                        version,
                    })
                    .collect(),
            },
            None => global::GetAppManifestResponse {
                found: false,
                entries: Vec::new(),
            },
        }))
    }
}

/// Whether a recorded split or merge that has not applied yet names the shard
/// at `(shard_key, prefix)`. The chain refuses a join that includes such a
/// shard, so a regular node leaves it out of its join candidates.
fn frozen_by_pending_change(
    shard_key: &[u8],
    prefix: &[u32],
    pending: &[quil_types::store::PendingShardChange],
) -> bool {
    let Some(app) = shard_key.get(3..35) else {
        return false;
    };
    let filter = quil_forest::shard_prefix_to_filter(app, prefix);
    pending.iter().any(|change| change.affects_shard(&filter))
}

#[cfg(test)]
mod pending_change_tests {
    use quil_types::store::{PendingShardChange, ShardChangeKind};

    // A live width run: three shards were staged to split at frame 247 and
    // flipped at 304. Every join the regular nodes proposed in between named
    // one of them, and the chain refused each whole join.
    #[test]
    fn a_shard_named_by_a_pending_split_is_reported_frozen() {
        let app = [0x21u8; 32];
        let shard_key: Vec<u8> = [0u8, 0, 0].into_iter().chain(app).collect();
        let prefix = quil_forest::bit_path_to_prefix;
        let parent = quil_forest::encode_shard_bit_path(&app, &[false, true]);
        let split = PendingShardChange {
            kind: ShardChangeKind::Split,
            parent,
            children: vec![
                quil_forest::encode_shard_bit_path(&app, &[false, true, false]),
                quil_forest::encode_shard_bit_path(&app, &[false, true, true]),
            ],
            effective_epoch: 10,
            proposed_frame: 247,
        };
        let pending = [split];
        assert!(super::frozen_by_pending_change(
            &shard_key,
            &prefix(&[false, true]),
            &pending
        ));
        assert!(!super::frozen_by_pending_change(
            &shard_key,
            &prefix(&[false, false]),
            &pending
        ));
        assert!(!super::frozen_by_pending_change(
            &shard_key,
            &prefix(&[false, true]),
            &[]
        ));
    }
}

#[cfg(test)]
mod identity_gate_tests {
    use super::*;
    use crate::peer_auth_middleware::AuthenticatedPeer;

    struct NoopLookup;
    impl FrameLookup for NoopLookup {
        fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
            Err("n/a".into())
        }
        fn get_frame(&self, _: u64) -> Result<global::GlobalFrame, String> {
            Err("n/a".into())
        }
        fn get_global_proposal(&self, _: u64) -> Result<global::GlobalProposal, String> {
            Err("n/a".into())
        }
    }

    fn auth_ext(peer_id: quil_p2p::PeerId) -> tonic::Extensions {
        let mut ext = tonic::Extensions::new();
        ext.insert(AuthenticatedPeer {
            peer_id,
            falcon_public_key: Vec::new(),
        });
        ext
    }

    #[tokio::test]
    async fn archive_directory_is_bounded_and_only_served_to_own_workers() {
        let me = quil_p2p::PeerId::random();
        let pool = Arc::new(crate::ArchiveEndpointPool::new(std::time::Duration::ZERO));
        let server = GlobalRpcServer::new(Arc::new(NoopLookup))
            .with_self_peer_id(me.to_bytes())
            .with_archive_directory(pool.clone());
        let request = |peer| {
            let mut request = Request::new(global::GetArchiveEndpointsRequest {});
            if let Some(peer) = peer {
                *request.extensions_mut() = auth_ext(peer);
            }
            request
        };
        for peer in [None, Some(quil_p2p::PeerId::random())] {
            assert_eq!(
                server
                    .get_archive_endpoints(request(peer))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::PermissionDenied
            );
        }
        assert!(server
            .get_archive_endpoints(request(Some(me)))
            .await
            .unwrap()
            .into_inner()
            .endpoints
            .is_empty());
        pool.add(String::new()).await;
        pool.add("x".repeat(513)).await;
        for index in 0..40 {
            pool.add(format!("192.0.2.{}:8340", index + 1)).await;
        }
        let endpoints = server
            .get_archive_endpoints(request(Some(me)))
            .await
            .unwrap()
            .into_inner()
            .endpoints;
        assert_eq!(endpoints.len(), 32);
        assert_eq!(endpoints[0], "192.0.2.1:8340");
        assert_eq!(endpoints[31], "192.0.2.32:8340");
    }

    /// R112-D-2: the master's archive directory carries the peer each
    /// endpoint is pinned to, and a worker reads it back; a directory from
    /// a master that predates it reads as all unpinned, and a malformed one
    /// is refused.
    #[tokio::test]
    async fn r112_d2_the_master_directory_carries_each_endpoint_pin() {
        let me = quil_p2p::PeerId::random();
        let archive =
            quil_p2p::Keypair::falcon_from_bytes(&quil_p2p::generate_falcon_signing_key())
                .unwrap()
                .public()
                .to_peer_id();
        let (pinned, unpinned) = ("203.0.113.41:8340", "203.0.113.42:8340");
        crate::archive_client::pin_archive_peer(pinned, archive).unwrap();
        let pool = Arc::new(crate::ArchiveEndpointPool::new(std::time::Duration::ZERO));
        pool.add(pinned.to_string()).await;
        pool.add(unpinned.to_string()).await;
        let server = GlobalRpcServer::new(Arc::new(NoopLookup))
            .with_self_peer_id(me.to_bytes())
            .with_archive_directory(pool);
        let mut request = Request::new(global::GetArchiveEndpointsRequest {});
        *request.extensions_mut() = auth_ext(me);
        let response = server
            .get_archive_endpoints(request)
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            crate::archive_client::archive_directory(response.clone()).unwrap(),
            vec![
                (pinned.to_string(), Some(archive)),
                (unpinned.to_string(), None)
            ],
            "R112-D-2: the master's archive directory does not carry its pins"
        );
        let old = global::GetArchiveEndpointsResponse {
            endpoints: response.endpoints.clone(),
            peer_ids: Vec::new(),
        };
        assert!(crate::archive_client::archive_directory(old)
            .unwrap()
            .iter()
            .all(|(_, peer)| peer.is_none()));
        let short = global::GetArchiveEndpointsResponse {
            endpoints: response.endpoints.clone(),
            peer_ids: vec![Vec::new()],
        };
        assert!(crate::archive_client::archive_directory(short).is_err());
        let garbage = global::GetArchiveEndpointsResponse {
            endpoints: vec![pinned.to_string()],
            peer_ids: vec![vec![0xFF; 7]],
        };
        assert!(crate::archive_client::archive_directory(garbage).is_err());
    }

    #[test]
    fn self_gate_allows_self_denies_others_and_missing() {
        let me = quil_p2p::PeerId::random();
        let other = quil_p2p::PeerId::random();
        let server = GlobalRpcServer::new(Arc::new(NoopLookup)).with_self_peer_id(me.to_bytes());
        // The node's own identity (its data-workers) → allowed.
        assert!(server.require_self_identity(&auth_ext(me)).is_ok());
        // A different machine's identity → denied (the security fix).
        assert!(server.require_self_identity(&auth_ext(other)).is_err());
        // Unauthenticated (no handshake identity) → denied.
        assert!(server
            .require_self_identity(&tonic::Extensions::new())
            .is_err());
    }

    #[test]
    fn no_self_peer_id_configured_is_ungated() {
        // Thread mode (workers in-process, no gRPC boundary): no gate installed,
        // so the check is a no-op.
        let server = GlobalRpcServer::new(Arc::new(NoopLookup));
        assert!(server
            .require_self_identity(&auth_ext(quil_p2p::PeerId::random()))
            .is_ok());
        assert!(server
            .require_self_identity(&tonic::Extensions::new())
            .is_ok());
    }

    #[test]
    fn require_prover_honors_authorizer_and_presence() {
        // Authorizer that only accepts one specific peer (the "active prover").
        let prover = quil_p2p::PeerId::random();
        let prover_bytes = prover.to_bytes();
        let authz: Arc<dyn Fn(&AuthenticatedPeer) -> bool + Send + Sync> =
            Arc::new(move |a: &AuthenticatedPeer| a.peer_id.to_bytes() == prover_bytes);
        let server = GlobalRpcServer::new(Arc::new(NoopLookup)).with_prover_authorizer(authz);
        // active prover → allowed
        assert!(server.require_prover(&auth_ext(prover)).is_ok());
        // non-prover → denied
        assert!(server
            .require_prover(&auth_ext(quil_p2p::PeerId::random()))
            .is_err());
        // unauthenticated → denied
        assert!(server.require_prover(&tonic::Extensions::new()).is_err());
        // no authorizer configured → ungated
        let ungated = GlobalRpcServer::new(Arc::new(NoopLookup));
        assert!(ungated.require_prover(&tonic::Extensions::new()).is_ok());
    }

    /// The relay sends as the node, so only the node's own identity may use
    /// it, and without a configured identity nobody may.
    #[tokio::test]
    async fn only_the_nodes_own_workers_may_relay_shard_consensus() {
        let me = quil_p2p::PeerId::random();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let relay: ShardDirectRelay = {
            let seen = seen.clone();
            Arc::new(move |filter, channel, data, recipients| {
                seen.lock()
                    .unwrap()
                    .push((filter, channel, data, recipients));
                Box::pin(async { true })
            })
        };
        let request = |caller: Option<quil_p2p::PeerId>| {
            let mut request = Request::new(global::SendShardConsensusDirectRequest {
                filter: vec![1; 32],
                channel: 2,
                data: b"response".to_vec(),
                recipients: vec![vec![5; 897]],
            });
            if let Some(caller) = caller {
                *request.extensions_mut() = auth_ext(caller);
            }
            request
        };
        let server = GlobalRpcServer::new(Arc::new(NoopLookup))
            .with_self_peer_id(me.to_bytes())
            .with_shard_direct_relay(relay.clone());
        for caller in [None, Some(quil_p2p::PeerId::random())] {
            let denied = server
                .send_shard_consensus_direct(request(caller))
                .await
                .unwrap_err();
            assert_eq!(denied.code(), tonic::Code::PermissionDenied);
        }
        let response = server
            .send_shard_consensus_direct(request(Some(me)))
            .await
            .unwrap();
        assert!(response.get_ref().delivered);
        assert!(
            response.get_ref().relays_consensus,
            "its workers relay votes, certificates and blocks through it"
        );
        let mut probe = request(Some(me));
        probe.get_mut().recipients.clear();
        let probed = server.send_shard_consensus_direct(probe).await.unwrap();
        assert!(probed.get_ref().relays_consensus && probed.get_ref().delivered);
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            &[(vec![1; 32], 2, b"response".to_vec(), vec![vec![5; 897]])]
        );
        let unconfigured =
            GlobalRpcServer::new(Arc::new(NoopLookup)).with_shard_direct_relay(relay);
        let denied = unconfigured
            .send_shard_consensus_direct(request(Some(me)))
            .await
            .unwrap_err();
        assert_eq!(
            denied.code(),
            tonic::Code::PermissionDenied,
            "no identity configured: no access"
        );
    }

    /// Historical committees go only to the node's own workers.
    #[tokio::test]
    async fn only_the_nodes_own_workers_may_ask_for_historical_committees() {
        let me = quil_p2p::PeerId::random();
        let source: quil_engine::historical_committee::HistoricalCommitteeSource =
            Arc::new(|filter, anchor| {
                Box::pin(async move { Ok(vec![vec![filter, anchor.to_be_bytes().to_vec()]]) })
            });
        let request = |caller: Option<quil_p2p::PeerId>| {
            let mut request = Request::new(global::GetHistoricalCommitteesRequest {
                filter: b"shard".to_vec(),
                anchor: 9,
            });
            if let Some(caller) = caller {
                *request.extensions_mut() = auth_ext(caller);
            }
            request
        };
        let server = GlobalRpcServer::new(Arc::new(NoopLookup))
            .with_self_peer_id(me.to_bytes())
            .with_historical_committees(source);
        for caller in [None, Some(quil_p2p::PeerId::random())] {
            let denied = server
                .get_historical_committees(request(caller))
                .await
                .unwrap_err();
            assert_eq!(denied.code(), tonic::Code::PermissionDenied);
        }
        let answer = server
            .get_historical_committees(request(Some(me)))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(answer.committees.len(), 1);
        assert_eq!(
            answer.committees[0].members,
            vec![b"shard".to_vec(), 9u64.to_be_bytes().to_vec()]
        );
        let without = GlobalRpcServer::new(Arc::new(NoopLookup)).with_self_peer_id(me.to_bytes());
        assert_eq!(
            without
                .get_historical_committees(request(Some(me)))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unimplemented
        );
    }

    /// A worker's GLOBAL submission goes out as the node, so only the node's
    /// own identity may hand one in; the node's answer (queued, held back, or
    /// refused) reaches the worker, and a node without a transport says so.
    #[tokio::test]
    async fn only_the_nodes_own_workers_may_submit_prover_messages() {
        let me = quil_p2p::PeerId::random();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let submitter: WorkerProverSubmitter = {
            let seen = seen.clone();
            Arc::new(move |core_id, request: Vec<u8>| {
                seen.lock().unwrap().push((core_id, request.clone()));
                Box::pin(async move {
                    match request.as_slice() {
                        b"halted" => Ok(false),
                        b"junk" => Err("not a worker submission".to_string()),
                        _ => Ok(true),
                    }
                })
            })
        };
        let request = |caller: Option<quil_p2p::PeerId>, body: &[u8]| {
            let mut request = Request::new(global::SubmitWorkerProverMessageRequest {
                core_id: 3,
                request: body.to_vec(),
            });
            if let Some(caller) = caller {
                *request.extensions_mut() = auth_ext(caller);
            }
            request
        };
        let server = GlobalRpcServer::new(Arc::new(NoopLookup))
            .with_self_peer_id(me.to_bytes())
            .with_worker_prover_submitter(submitter.clone());
        for caller in [None, Some(quil_p2p::PeerId::random())] {
            let denied = server
                .submit_worker_prover_message(request(caller, b"header"))
                .await
                .unwrap_err();
            assert_eq!(denied.code(), tonic::Code::PermissionDenied);
        }
        assert!(
            seen.lock().unwrap().is_empty(),
            "a stranger's submission never reaches the transport"
        );
        let queued = server
            .submit_worker_prover_message(request(Some(me), b"header"))
            .await
            .unwrap();
        assert!(queued.get_ref().accepted);
        let held = server
            .submit_worker_prover_message(request(Some(me), b"halted"))
            .await
            .unwrap();
        assert!(!held.get_ref().accepted);
        let refused = server
            .submit_worker_prover_message(request(Some(me), b"junk"))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::InvalidArgument);
        assert_eq!(seen.lock().unwrap()[0], (3, b"header".to_vec()));

        let without = GlobalRpcServer::new(Arc::new(NoopLookup)).with_self_peer_id(me.to_bytes());
        let missing = without
            .submit_worker_prover_message(request(Some(me), b"header"))
            .await
            .unwrap_err();
        assert_eq!(missing.code(), tonic::Code::Unimplemented);
        let unconfigured =
            GlobalRpcServer::new(Arc::new(NoopLookup)).with_worker_prover_submitter(submitter);
        let denied = unconfigured
            .submit_worker_prover_message(request(Some(me), b"header"))
            .await
            .unwrap_err();
        assert_eq!(
            denied.code(),
            tonic::Code::PermissionDenied,
            "no identity configured: no access"
        );
    }
}

#[cfg(test)]
mod caching_lookup_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn frame(n: u64) -> global::GlobalFrame {
        global::GlobalFrame {
            header: Some(global::GlobalFrameHeader {
                frame_number: n,
                ..Default::default()
            }),
            requests: Vec::new(),
        }
    }

    /// Counts inner calls so we can assert cache hits vs. store reads.
    struct CountingLookup {
        head: u64,
        get_frame_calls: AtomicU64,
        get_latest_calls: AtomicU64,
        get_proposal_calls: AtomicU64,
    }

    impl CountingLookup {
        fn new(head: u64) -> Self {
            Self {
                head,
                get_frame_calls: AtomicU64::new(0),
                get_latest_calls: AtomicU64::new(0),
                get_proposal_calls: AtomicU64::new(0),
            }
        }
    }

    impl FrameLookup for CountingLookup {
        fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
            self.get_latest_calls.fetch_add(1, Ordering::SeqCst);
            Ok(frame(self.head))
        }
        fn get_frame(&self, n: u64) -> Result<global::GlobalFrame, String> {
            self.get_frame_calls.fetch_add(1, Ordering::SeqCst);
            Ok(frame(n))
        }
        fn get_global_proposal(&self, n: u64) -> Result<global::GlobalProposal, String> {
            self.get_proposal_calls.fetch_add(1, Ordering::SeqCst);
            Ok(global::GlobalProposal {
                state: Some(frame(n)),
                parent_quorum_certificate: None,
                prior_rank_timeout_certificate: None,
                vote: None,
            })
        }
    }

    /// A node that stores headers alone, its head no longer whole in memory.
    struct HeadersAlone;

    impl FrameLookup for HeadersAlone {
        fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
            self.get_frame(9)
        }
        fn get_frame(&self, n: u64) -> Result<global::GlobalFrame, String> {
            Err(format!("frame {n} {REQUESTS_NOT_RETAINED}"))
        }
        fn get_frame_header(&self, n: u64) -> Result<global::GlobalFrameHeader, String> {
            Ok(frame(if n == 0 { 9 } else { n }).header.unwrap())
        }
        fn get_global_proposal(&self, n: u64) -> Result<global::GlobalProposal, String> {
            match n {
                0..=9 => Err(format!("frame {n} {REQUESTS_NOT_RETAINED}")),
                _ => Err(format!("frame {n} not found")),
            }
        }
    }

    /// Its head is refused to whoever asks for the frame, each time, and
    /// given to whoever asks for the header. A proposal it holds only as a
    /// header is refused by name; one it never had stays an empty answer.
    #[tokio::test]
    async fn a_head_held_as_its_header_is_refused_whole_and_served_as_header() {
        let cache = CachingFrameLookup::new(HeadersAlone, 16, std::time::Duration::from_secs(1));
        for _ in 0..2 {
            let refused = cache.get_latest_frame().expect_err("HEAD-BARE-SERVED");
            assert!(refused.contains(REQUESTS_NOT_RETAINED), "{refused}");
            let header = cache.get_frame_header(0).expect("HEAD-HEADER-REFUSED");
            assert_eq!(header.frame_number, 9);
        }
        let me = quil_p2p::PeerId::random();
        let server = GlobalRpcServer::new(Arc::new(cache)).with_self_peer_id(me.to_bytes());
        let ask = |frame_number| {
            let mut request = Request::new(global::GetGlobalProposalRequest { frame_number });
            request
                .extensions_mut()
                .insert(crate::peer_auth_middleware::AuthenticatedPeer {
                    peer_id: me,
                    falcon_public_key: Vec::new(),
                });
            server.get_global_proposal(request)
        };
        let refused = ask(5).await.expect_err("PROPOSAL-REFUSAL-EMPTY");
        assert_eq!(refused.code(), tonic::Code::NotFound);
        assert!(refused.message().contains(REQUESTS_NOT_RETAINED));
        assert!(ask(12).await.unwrap().into_inner().proposal.is_none());
    }

    #[test]
    fn proposal_only_catchup_populates_cache_and_handles_max_height() {
        let cache = CachingFrameLookup::new(
            CountingLookup::new(100),
            16,
            std::time::Duration::from_secs(1),
        );
        cache.get_global_proposal(50).unwrap();
        cache.get_global_proposal(50).unwrap();
        assert_eq!(cache.inner.get_proposal_calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.inner.get_latest_calls.load(Ordering::SeqCst), 1);
        cache.get_global_proposal(u64::MAX).unwrap();
        cache.get_global_proposal(u64::MAX).unwrap();
        assert_eq!(cache.inner.get_proposal_calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn concurrent_cold_reads_share_store_loads() {
        struct SlowLookup(CountingLookup);
        impl FrameLookup for SlowLookup {
            fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
                std::thread::sleep(std::time::Duration::from_millis(20));
                self.0.get_latest_frame()
            }
            fn get_frame(&self, n: u64) -> Result<global::GlobalFrame, String> {
                std::thread::sleep(std::time::Duration::from_millis(20));
                self.0.get_frame(n)
            }
            fn get_global_proposal(&self, n: u64) -> Result<global::GlobalProposal, String> {
                std::thread::sleep(std::time::Duration::from_millis(20));
                self.0.get_global_proposal(n)
            }
        }
        let cache = CachingFrameLookup::new(
            SlowLookup(CountingLookup::new(100)),
            16,
            std::time::Duration::from_secs(10),
        );
        let start = std::sync::Barrier::new(12);
        std::thread::scope(|scope| {
            for _ in 0..12 {
                scope.spawn(|| {
                    start.wait();
                    cache.get_latest_frame().unwrap();
                    cache.get_frame(42).unwrap();
                    cache.get_global_proposal(50).unwrap();
                });
            }
        });
        assert_eq!(cache.inner.0.get_latest_calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.inner.0.get_frame_calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.inner.0.get_proposal_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn frames_cached_by_number_immutable() {
        let cache = CachingFrameLookup::new(
            CountingLookup::new(100),
            8,
            std::time::Duration::from_secs(1),
        );
        for _ in 0..5 {
            let f = cache.get_frame(42).unwrap();
            assert_eq!(f.header.unwrap().frame_number, 42);
        }
        // Only the first read hit the inner store.
        assert_eq!(cache.inner.get_frame_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn latest_cached_under_ttl_then_refetched() {
        let cache = CachingFrameLookup::new(
            CountingLookup::new(100),
            8,
            std::time::Duration::from_millis(40),
        );
        cache.get_latest_frame().unwrap();
        cache.get_latest_frame().unwrap();
        assert_eq!(
            cache.inner.get_latest_calls.load(Ordering::SeqCst),
            1,
            "within TTL → cached"
        );
        std::thread::sleep(std::time::Duration::from_millis(60));
        cache.get_latest_frame().unwrap();
        assert_eq!(
            cache.inner.get_latest_calls.load(Ordering::SeqCst),
            2,
            "after TTL → refetch"
        );
    }

    #[test]
    fn eviction_drops_lowest_frame_number() {
        let cache = CachingFrameLookup::new(
            CountingLookup::new(100),
            2,
            std::time::Duration::from_secs(1),
        );
        cache.get_frame(10).unwrap();
        cache.get_frame(11).unwrap();
        cache.get_frame(12).unwrap(); // evicts 10 (lowest)
        let before = cache.inner.get_frame_calls.load(Ordering::SeqCst);
        cache.get_frame(11).unwrap(); // still cached
        cache.get_frame(12).unwrap(); // still cached
        assert_eq!(
            cache.inner.get_frame_calls.load(Ordering::SeqCst),
            before,
            "tip stays resident"
        );
        cache.get_frame(10).unwrap(); // re-reads (was evicted)
        assert_eq!(
            cache.inner.get_frame_calls.load(Ordering::SeqCst),
            before + 1
        );
    }

    #[test]
    fn settled_proposal_cached_but_head_not() {
        let cache = CachingFrameLookup::new(
            CountingLookup::new(100),
            16,
            std::time::Duration::from_secs(1),
        );
        // Prime the head so the settle-margin check has a head to compare to.
        cache.get_latest_frame().unwrap();
        // Settled (well below head=100): cached.
        cache.get_global_proposal(50).unwrap();
        cache.get_global_proposal(50).unwrap();
        assert_eq!(
            cache.inner.get_proposal_calls.load(Ordering::SeqCst),
            1,
            "settled proposal cached"
        );
        // Head (== 100, within the 4-rank settle margin): NOT cached.
        cache.get_global_proposal(100).unwrap();
        cache.get_global_proposal(100).unwrap();
        assert_eq!(
            cache.inner.get_proposal_calls.load(Ordering::SeqCst),
            3,
            "in-flux head proposal re-assembled each call (not pinned)"
        );
        // Genesis is always cacheable (fully static).
        cache.get_global_proposal(0).unwrap();
        let after_genesis = cache.inner.get_proposal_calls.load(Ordering::SeqCst);
        cache.get_global_proposal(0).unwrap();
        assert_eq!(
            cache.inner.get_proposal_calls.load(Ordering::SeqCst),
            after_genesis
        );
    }
}

#[cfg(test)]
mod app_shards_cache_tests {
    use super::*;
    use quil_types::store::ShardInfo;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    struct NoFrames;
    impl FrameLookup for NoFrames {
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

    /// One shard; counts its reads, and holds each until released when gated.
    struct OneShard {
        reads: AtomicUsize,
        gate: Option<std::sync::Mutex<std::sync::mpsc::Receiver<()>>>,
    }
    impl ShardsStore for OneShard {
        fn range_app_shards(&self) -> quil_types::error::Result<Vec<ShardInfo>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if let Some(gate) = &self.gate {
                let _ = gate.lock().unwrap().recv();
            }
            Ok(vec![ShardInfo {
                shard_key: vec![0; 35],
                prefix: vec![1],
                size: Vec::new(),
                data_shards: 0,
                commitment: Vec::new(),
            }])
        }
        fn get_app_shards(&self, _: &[u8], _: &[u32]) -> quil_types::error::Result<Vec<ShardInfo>> {
            self.range_app_shards()
        }
        fn put_app_shard(
            &self,
            _: &dyn quil_types::store::Transaction,
            _: &ShardInfo,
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

    async fn ask(server: Arc<GlobalRpcServer>) -> Result<Vec<global::AppShardInfo>, Status> {
        server
            .get_app_shards(Request::new(global::GetAppShardsRequest {
                shard_key: vec![0; 35],
                prefix: vec![1],
            }))
            .await
            .map(|r| r.into_inner().info)
    }

    /// Reports `size` as the shard's size; the test moves it between calls.
    fn sized(size: Arc<AtomicU64>) -> AppShardsProvider {
        Arc::new(move |_, _| {
            let size = size.load(Ordering::SeqCst);
            Some((
                size.to_be_bytes().to_vec(),
                1,
                std::array::from_fn(|_| vec![0; 64]),
                3,
                4,
            ))
        })
    }

    // Every prover polls GetAppShards. Its shard rows change only when a
    // GLOBAL frame commits, so they are read once per committed frame; sizes
    // and frame progress move with every application frame and are read for
    // every request.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shard_rows_are_read_once_per_committed_frame_and_sizes_every_time() {
        let store = Arc::new(OneShard {
            reads: AtomicUsize::new(0),
            gate: None,
        });
        let (committed, size) = (Arc::new(AtomicU64::new(5)), Arc::new(AtomicU64::new(10)));
        let version = committed.clone();
        let server = Arc::new(
            GlobalRpcServer::new(Arc::new(NoFrames))
                .with_shards_store(store.clone())
                .with_app_shards_provider(sized(size.clone()))
                .with_app_shards_version(Arc::new(move || Some(version.load(Ordering::SeqCst)))),
        );
        for expected in [10u64, 11, 12] {
            size.store(expected, Ordering::SeqCst);
            assert_eq!(
                ask(server.clone()).await.unwrap()[0].size,
                expected.to_be_bytes().to_vec()
            );
        }
        assert_eq!(store.reads.load(Ordering::SeqCst), 1);
        committed.store(6, Ordering::SeqCst);
        ask(server.clone()).await.unwrap();
        ask(server.clone()).await.unwrap();
        assert_eq!(
            store.reads.load(Ordering::SeqCst),
            2,
            "read again once the committed frame moves"
        );

        let unversioned = Arc::new(OneShard {
            reads: AtomicUsize::new(0),
            gate: None,
        });
        let server = Arc::new(
            GlobalRpcServer::new(Arc::new(NoFrames))
                .with_shards_store(unversioned.clone())
                .with_app_shards_provider(sized(size)),
        );
        ask(server.clone()).await.unwrap();
        ask(server).await.unwrap();
        assert_eq!(
            unversioned.reads.load(Ordering::SeqCst),
            2,
            "no committed frame known: read every time"
        );
    }

    // Post-split, each answer took minutes and every prover kept asking; each
    // retry started another copy of the work until the archives' CPUs were
    // spent and GLOBAL stopped proposing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_and_abandoned_callers_share_one_read() {
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let store = Arc::new(OneShard {
            reads: AtomicUsize::new(0),
            gate: Some(std::sync::Mutex::new(release_rx)),
        });
        let server = Arc::new(
            GlobalRpcServer::new(Arc::new(NoFrames))
                .with_shards_store(store.clone())
                .with_app_shards_provider(sized(Arc::new(AtomicU64::new(7))))
                .with_app_shards_version(Arc::new(|| Some(9))),
        );
        let first = tokio::spawn(ask(server.clone()));
        while store.reads.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let waiting: Vec<_> = (0..8).map(|_| tokio::spawn(ask(server.clone()))).collect();
        release_tx.send(()).unwrap();
        for caller in waiting {
            let info = tokio::time::timeout(std::time::Duration::from_secs(5), caller)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(info[0].size, 7u64.to_be_bytes().to_vec());
        }
        assert_eq!(store.reads.load(Ordering::SeqCst), 1);
    }

    type Server = crate::request_limits::Limited<
        global::global_service_server::GlobalServiceServer<GlobalRpcServer>,
    >;

    /// A server behind its request budget, whose first read of the shard
    /// rows waits until `release` is dropped.
    struct Listener {
        server: Server,
        budget: Arc<crate::request_budget::PeerBudget>,
        store: Arc<OneShard>,
        release: std::sync::mpsc::Sender<()>,
    }

    fn listener() -> Listener {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let store = Arc::new(OneShard {
            reads: AtomicUsize::new(0),
            gate: Some(std::sync::Mutex::new(held)),
        });
        let server = GlobalRpcServer::new(Arc::new(NoFrames))
            .with_self_peer_id(quil_p2p::PeerId::random().to_bytes())
            .with_shards_store(store.clone())
            .with_app_shards_provider(sized(Arc::new(AtomicU64::new(7))))
            .with_app_shards_version(Arc::new(|| Some(9)))
            .with_submit_handler(Arc::new(|_| Box::pin(async { Ok(()) })))
            .into_service();
        let budget = crate::request_budget::PeerBudget::new(
            Default::default(),
            Arc::new(|_: &[u8]| Default::default()),
        );
        Listener {
            server,
            budget: Arc::new(budget),
            store,
            release,
        }
    }

    impl Listener {
        fn client(&self) -> global::global_service_client::GlobalServiceClient<Server> {
            global::global_service_client::GlobalServiceClient::new(self.server.clone())
        }

        /// `message` from a stranger at `address`.
        fn request<T>(&self, address: [u8; 4], message: T) -> Request<T> {
            let peer_id = quil_p2p::PeerId::random();
            let mut request = Request::new(message);
            let extensions = request.extensions_mut();
            extensions.insert(crate::peer_auth_middleware::AuthenticatedPeer {
                peer_id,
                falcon_public_key: Vec::new(),
            });
            extensions.insert(crate::pqnoise_channel::PqConnectInfo {
                peer_id,
                source: Some(address.into()),
                budget: Some(self.budget.clone()),
                standing: Default::default(),
                own: false,
                closer: Default::default(),
            });
            request
        }

        /// Asks for the shards of the longest key and prefix, and cancels
        /// while the answer is read; or why it was refused.
        async fn ask_and_cancel(&self) -> Result<(), Status> {
            let longest = global::GetAppShardsRequest {
                shard_key: vec![1; 64],
                prefix: vec![1; 257],
            };
            let request = self.request([198, 51, 100, 1], longest);
            let mut client = self.client();
            let mut call = Box::pin(client.get_app_shards(request));
            // One poll runs the handler up to its wait for the answer.
            let answer = futures::poll!(call.as_mut());
            drop(call);
            tokio::task::yield_now().await;
            match answer {
                std::task::Poll::Pending => Ok(()),
                std::task::Poll::Ready(answer) => answer.map(|_| ()),
            }
        }

        /// Ends the parked read and waits until nothing is charged.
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

    /// A caller that resets its request leaves the read behind, which owns
    /// the key and prefix: they stay charged until it ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_shard_read_stays_charged_until_it_ends() {
        let listener = listener();
        listener.ask_and_cancel().await.unwrap();
        while listener.store.reads.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let held = listener.budget.charged();
        assert!(
            held > crate::request_budget::FLOOR,
            "CANCELLED_READ: {held} bytes charged while the read holds its request"
        );
        assert!(
            listener.released().await,
            "CANCELLED_READ: bytes stayed charged after the read ended"
        );
    }

    /// One network that asks and resets in turn is refused past its part of
    /// the lane, and another network's join is taken.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn one_networks_cancelled_shard_reads_are_refused_past_its_part() {
        let listener = listener();
        // The whole lane holds 16,384 floors.
        let mut refused = None;
        for _ in 0..16_384 {
            if let Err(status) = listener.ask_and_cancel().await {
                refused = Some(status.code());
                break;
            }
        }
        assert_eq!(
            refused,
            Some(tonic::Code::ResourceExhausted),
            "CANCELLED_READS: one network's cancelled reads passed its part"
        );
        let join = global::SubmitGlobalMessageRequest {
            data: vec![1; 32 << 10],
        };
        let join = listener.request([203, 0, 113, 1], join);
        assert!(
            listener.client().submit_global_message(join).await.is_ok(),
            "CANCELLED_READS: another network's join was refused"
        );
        assert!(
            listener.released().await,
            "CANCELLED_READS: bytes stayed charged after the reads ended"
        );
    }

    /// A prefix holds a sentinel and at most one level for each bit of an
    /// application's address, and a key is at most a filter: a longer one
    /// names no shard, and is refused before it is copied or read.
    #[tokio::test]
    async fn a_shard_key_or_prefix_longer_than_a_real_one_is_refused() {
        let store = Arc::new(OneShard {
            reads: AtomicUsize::new(0),
            gate: None,
        });
        let server = Arc::new(GlobalRpcServer::new(Arc::new(NoFrames)).with_shards_store(store));
        let ask = |key: usize, prefix: Vec<u32>| {
            let request = global::GetAppShardsRequest {
                shard_key: vec![1; key],
                prefix,
            };
            let server = server.clone();
            async move { server.get_app_shards(Request::new(request)).await }
        };
        let deepest = quil_forest::bit_path_to_prefix(&[true; 256]);
        for key in [0, 32, 35, 64] {
            for prefix in [Vec::new(), deepest.clone()] {
                assert!(
                    ask(key, prefix).await.is_ok(),
                    "SHARD_BOUND: a real request of a {key}-byte key was refused"
                );
            }
        }
        let over = [deepest, vec![1]].concat();
        for (what, key, prefix) in [("prefix", 35, over), ("key", 65, vec![1])] {
            let refused = ask(key, prefix).await.err().map(|status| status.code());
            assert_eq!(
                refused,
                Some(tonic::Code::InvalidArgument),
                "SHARD_BOUND: a {what} no shard has was read"
            );
        }
    }

    /// Two applications' shards; a read of the first is held until released.
    struct TwoApps {
        held: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        reads: AtomicUsize,
    }
    impl ShardsStore for TwoApps {
        fn range_app_shards(&self) -> quil_types::error::Result<Vec<ShardInfo>> {
            Ok(Vec::new())
        }
        fn get_app_shards(
            &self,
            shard_key: &[u8],
            prefix: &[u32],
        ) -> quil_types::error::Result<Vec<ShardInfo>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if shard_key[0] == 0 {
                let _ = self.held.lock().unwrap().recv();
            }
            Ok(vec![ShardInfo {
                shard_key: shard_key.to_vec(),
                prefix: prefix.to_vec(),
                size: Vec::new(),
                data_shards: 0,
                commitment: Vec::new(),
            }])
        }
        fn put_app_shard(
            &self,
            _: &dyn quil_types::store::Transaction,
            _: &ShardInfo,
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

    // Every prover polls its own applications' shards. A slow read of one
    // application's rows held every other application's callers too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_read_of_one_application_holds_up_no_other() {
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let store = Arc::new(TwoApps {
            held: std::sync::Mutex::new(release_rx),
            reads: AtomicUsize::new(0),
        });
        let server = Arc::new(
            GlobalRpcServer::new(Arc::new(NoFrames))
                .with_shards_store(store.clone())
                .with_app_shards_version(Arc::new(|| Some(9))),
        );
        let ask_app = |first: u8| {
            let server = server.clone();
            async move {
                server
                    .get_app_shards(Request::new(global::GetAppShardsRequest {
                        shard_key: vec![first; 35],
                        prefix: vec![1],
                    }))
                    .await
                    .map(|r| r.into_inner().info)
            }
        };
        let slow = tokio::spawn(ask_app(0));
        while store.reads.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let other = tokio::time::timeout(std::time::Duration::from_secs(5), ask_app(1))
            .await
            .expect("another application's rows are not held up")
            .unwrap();
        assert_eq!(other[0].prefix, vec![1]);
        release_tx.send(()).unwrap();
        assert_eq!(slow.await.unwrap().unwrap().len(), 1);
    }

    /// A full table keeps the rows read at the current frame and those being
    /// read, and makes room by dropping the rest.
    #[test]
    fn a_full_table_drops_rows_of_older_frames_first() {
        let topologies = parking_lot::Mutex::new(AppShardTopologies::new());
        let key = |n: usize| (vec![0; 35], vec![n as u32]);
        for n in 0..APP_SHARD_TOPOLOGY_ENTRIES {
            let slot = kept_topology(&topologies, &key(n), Some(1));
            *slot.try_lock().unwrap() = Some((if n == 0 { 2 } else { 1 }, Arc::new(Vec::new())));
        }
        let reading = kept_topology(&topologies, &key(1), Some(1));
        let _held = reading.try_lock().unwrap();
        kept_topology(&topologies, &key(APP_SHARD_TOPOLOGY_ENTRIES), Some(2));
        let kept = topologies.lock();
        assert_eq!(
            kept.len(),
            3,
            "the current frame's rows, the read in progress and the new request"
        );
        assert!(kept.contains_key(&key(0)) && kept.contains_key(&key(1)));
    }
}

#[cfg(test)]
mod forest_read_tests {
    use super::*;

    #[test]
    fn peers_read_storage_on_a_quarter_of_the_cores() {
        assert_eq!(default_forest_read_slots(32), 8);
        assert_eq!(default_forest_read_slots(8), 2);
        assert_eq!(default_forest_read_slots(2), 1);
        assert_eq!(default_forest_read_slots(256), 32);
        for cores in 2..=256 {
            assert!(default_forest_read_slots(cores) < cores, "{cores} cores");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancellation_keeps_storage_slot_and_runtime_responsive() {
        static WORKERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        // Dropping release_tx also releases the worker on assertion failure.
        let caller = tokio::spawn(bounded_forest_read(
            &WORKERS,
            std::time::Duration::ZERO,
            None,
            move || {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
            },
        ));
        tokio::time::timeout(std::time::Duration::from_secs(5), started_rx)
            .await
            .unwrap()
            .unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert_eq!(
            bounded_forest_read(&WORKERS, std::time::Duration::ZERO, None, || ())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::ResourceExhausted
        );
        release_tx.send(()).unwrap();
        let permit = tokio::time::timeout(std::time::Duration::from_secs(5), WORKERS.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
        assert_eq!(
            bounded_forest_read(&WORKERS, std::time::Duration::ZERO, None, || 42)
                .await
                .unwrap(),
            42
        );
    }

    /// A syncing peer that resets its stream while its forest read waits for
    /// a slot gives its queue place back. A place once stayed counted; once
    /// 64 were, a read that found every slot busy was refused at once
    /// instead of waiting.
    #[tokio::test(start_paused = true)]
    async fn a_cancelled_waiting_forest_read_gives_its_queue_place_back() {
        use std::sync::atomic::Ordering;
        static NO_SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(0);
        let wait = std::time::Duration::from_secs(60);
        let until_counted = |want: usize| async move {
            for _ in 0..1_000_000 {
                if FOREST_READS.waiters.load(Ordering::Relaxed) == want {
                    return;
                }
                tokio::task::yield_now().await;
            }
            panic!(
                "the queue never counted {want} (counts {})",
                FOREST_READS.waiters.load(Ordering::Relaxed)
            );
        };
        let waiting: Vec<_> = (0..MAX_FOREST_READ_WAITERS)
            .map(|_| tokio::spawn(bounded_forest_read(&NO_SLOT, wait, None, || ())))
            .collect();
        until_counted(MAX_FOREST_READ_WAITERS).await;
        let full = bounded_forest_read(&NO_SLOT, wait, None, || ()).await;
        assert_eq!(full.unwrap_err().code(), tonic::Code::ResourceExhausted);
        for read in &waiting {
            read.abort();
        }
        for read in waiting {
            assert!(read.await.unwrap_err().is_cancelled());
        }
        println!("REACH forest-read-queue cancelled waiters");
        assert_eq!(
            FOREST_READS.waiters.load(Ordering::Relaxed),
            0,
            "cancelled forest reads still hold their queue places"
        );
        let next = tokio::spawn(bounded_forest_read(&NO_SLOT, wait, None, || 7));
        until_counted(1).await;
        NO_SLOT.add_permits(1);
        assert_eq!(
            next.await.unwrap().unwrap(),
            7,
            "a later read waits for a slot"
        );
    }

    /// A read waits briefly for a slot instead of being refused at once, and
    /// one peer holds at most its share of the slots.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::result_large_err)] // the RPC answers this Status by value
    async fn reads_queue_briefly_and_each_peer_holds_a_bounded_share() {
        static WORKERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = tokio::spawn(bounded_forest_read(
            &WORKERS,
            std::time::Duration::ZERO,
            None,
            move || {
                let _ = release_rx.recv();
            },
        ));
        while WORKERS.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        let queued = tokio::spawn(bounded_forest_read(
            &WORKERS,
            std::time::Duration::from_secs(5),
            None,
            || 7,
        ));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        release_tx.send(()).unwrap();
        holder.await.unwrap().unwrap();
        assert_eq!(
            queued.await.unwrap().unwrap(),
            7,
            "a queued read runs once a slot frees"
        );
        let timed_out =
            bounded_forest_read(&WORKERS, std::time::Duration::from_millis(1), None, || ());
        let held = WORKERS.try_acquire().unwrap();
        assert_eq!(
            timed_out.await.unwrap_err().code(),
            tonic::Code::ResourceExhausted
        );
        drop(held);

        let peer = b"one syncing peer".to_vec();
        let take = |peer: &[u8]| {
            PeerSlot::take(
                &FOREST_READS,
                Some(peer.to_vec()),
                FOREST_READ_SLOTS_PER_PEER,
            )
        };
        let slots: Vec<_> = (0..FOREST_READ_SLOTS_PER_PEER)
            .map(|_| take(&peer).unwrap())
            .collect();
        assert_eq!(
            take(&peer).err().unwrap().code(),
            tonic::Code::ResourceExhausted,
        );
        assert!(take(b"another peer").is_ok());
        drop(slots);
        assert!(take(&peer).is_ok(), "released on drop");
    }

    /// A batch answers a prefix in order, stopping at the byte budget, with
    /// cached entries served as found.
    #[test]
    fn a_batch_answers_a_prefix_within_its_byte_budget() {
        let keys: Vec<u32> = (0..5).collect();
        let hits = vec![None, Some(Arc::new(vec![1u8; 3])), None, None, None];
        let (deadline, _caller) = BatchDeadline::start(std::time::Duration::from_secs(600));
        let out = answer_batch(keys, hits, &deadline, |key| match key {
            2 => None,
            _ => Some(vec![0u8; MAX_FOREST_BATCH_BYTES / 2]),
        });
        assert_eq!(out.len(), 4, "the fifth key is past the budget");
        assert!(out[0].found && out[1].found && !out[2].found && out[3].found);
        assert_eq!(out[1].data, vec![1u8; 3]);
        let one = answer_batch(vec![0u32], vec![None], &deadline, |_| {
            Some(vec![0u8; MAX_FOREST_BATCH_BYTES * 2])
        });
        assert_eq!(one.len(), 1, "a single oversized entry is still answered");
    }

    /// Past its deadline, or once its caller has gone, a batch reads no
    /// further key from storage: it answers what it has, cached keys
    /// included, and always at least its first key.
    #[test]
    fn a_batch_stops_reading_storage_past_its_deadline_or_once_its_caller_has_gone() {
        let reads = std::cell::Cell::new(0);
        let read = |_: &u32| {
            reads.set(reads.get() + 1);
            Some(vec![1u8])
        };
        let (passed, _caller) = BatchDeadline::start(std::time::Duration::ZERO);
        let out = answer_batch(
            vec![0, 1, 2],
            vec![None, Some(Arc::new(vec![2u8])), None],
            &passed,
            read,
        );
        assert_eq!(
            (out.len(), reads.get()),
            (2, 1),
            "the first key and the cached one"
        );
        assert_eq!(out[1].data, vec![2u8]);

        let (deadline, caller) = BatchDeadline::start(std::time::Duration::from_secs(600));
        let out = answer_batch(vec![0, 1, 2], vec![None; 3], &deadline, read);
        assert_eq!(
            (out.len(), reads.get()),
            (3, 4),
            "a live caller within budget gets every key"
        );
        drop(caller);
        let out = answer_batch(vec![0, 1, 2], vec![None; 3], &deadline, read);
        assert_eq!(
            (out.len(), reads.get()),
            (1, 5),
            "an abandoned batch stops after its first key"
        );
    }

    struct NoFrames;
    impl FrameLookup for NoFrames {
        fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
            Err("n/a".into())
        }
        fn get_frame(&self, _: u64) -> Result<global::GlobalFrame, String> {
            Err("n/a".into())
        }
        fn get_global_proposal(&self, _: u64) -> Result<global::GlobalProposal, String> {
            Err("n/a".into())
        }
    }

    type ReadHook = Box<dyn Fn(&[u8]) + Send>;

    /// Serves every node and blob it is asked for, counting storage reads;
    /// each tree's head is `head`.
    struct CountingForest {
        reads: std::sync::atomic::AtomicUsize,
        head: u64,
        /// Runs on each node read, as a concurrent request's read would.
        on_node_read: std::sync::Mutex<Option<ReadHook>>,
    }

    impl CountingForest {
        fn new(head: u64) -> Arc<Self> {
            Arc::new(Self {
                reads: Default::default(),
                head,
                on_node_read: Default::default(),
            })
        }
        fn reads(&self) -> usize {
            self.reads.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl ForestServer for CountingForest {
        fn serve_node(&self, _: &[u8], _: u32, node_key: &[u8]) -> Option<Vec<u8>> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(hook) = self.on_node_read.lock().unwrap().as_ref() {
                hook(node_key);
            }
            Some(node_key.to_vec())
        }
        fn serve_value(&self, _: &[u8], _: u32, _: u64, _: [u8; 32]) -> Option<Vec<u8>> {
            None
        }
        fn serve_head(&self, _: &[u8], _: u32) -> Option<(u64, [u8; 32])> {
            Some((self.head, [0; 32]))
        }
        fn serve_preimage(&self, _: &[u8], _: u32, _: [u8; 32]) -> Option<Vec<u8>> {
            None
        }
        fn serve_vertex_blob(
            &self,
            _: &[u8],
            _: u32,
            id: &[u8],
            version: Option<u64>,
        ) -> Option<Vec<u8>> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some([id, &version.unwrap_or(0).to_be_bytes()].concat())
        }
        fn serve_leaves(
            &self,
            _: &[u8],
            _: u32,
            _: u64,
            _: &[u8; 32],
            _: &[u8; 32],
            _: Option<&[u8; 32]>,
        ) -> Option<(Vec<([u8; 32], Vec<u8>)>, bool)> {
            Some((vec![([1; 32], vec![9; 68]); 2], true))
        }
        fn resolve_root(&self, _: &[u8], _: u32, _: [u8; 32]) -> Option<(u64, u64)> {
            None
        }
        fn serve_app_manifest(
            &self,
            _: &[u8],
            _: u32,
            _: [u8; 32],
        ) -> Option<Vec<(Vec<u8>, [u8; 32], u64)>> {
            None
        }
    }

    fn blob_request(
        shard_key: Vec<u8>,
        keys: &[(&[u8], u64)],
    ) -> Request<global::GetVertexBlobsRequest> {
        let blobs = keys
            .iter()
            .map(|(id, version)| global::VertexBlobKey {
                id: id.to_vec(),
                version: *version,
            })
            .collect();
        Request::new(global::GetVertexBlobsRequest {
            shard_key,
            phase: 0,
            blobs,
        })
    }

    /// Every node syncing the prover tree after an epoch asks for the same
    /// blobs: one read at or below the tree's head is final and served to
    /// the next asker from memory. Reads above the head, and blobs of other
    /// shards (whose versions may be a split app's sub-shards'), are read
    /// from storage each time.
    #[tokio::test]
    async fn prover_tree_blobs_at_or_below_its_head_are_read_from_storage_once() {
        let forest = CountingForest::new(7);
        let server = GlobalRpcServer::new(Arc::new(NoFrames)).with_forest_server(forest.clone());
        let prover: Vec<u8> = [0x51, 0x52, 0x53].into_iter().chain(PROVER_TREE).collect();
        let keys: [(&[u8], u64); 2] = [(b"blob kept a", 5), (b"blob kept b", 9)];
        let first = server
            .get_vertex_blobs(blob_request(prover.clone(), &keys))
            .await
            .unwrap()
            .into_inner()
            .blobs;
        assert_eq!(forest.reads(), 2);
        let again = server
            .get_vertex_blobs(blob_request(prover, &keys))
            .await
            .unwrap()
            .into_inner()
            .blobs;
        assert_eq!(again, first, "the same answer");
        assert_eq!(
            forest.reads(),
            3,
            "only the read above the head is repeated"
        );

        let app: Vec<u8> = [0x51, 0x52, 0x53].into_iter().chain([7u8; 32]).collect();
        for _ in 0..2 {
            server
                .get_vertex_blobs(blob_request(app.clone(), &[(b"blob of an app", 5)]))
                .await
                .unwrap();
        }
        assert_eq!(forest.reads(), 5, "another shard's blobs are not kept");
    }

    /// A key cached by another peer's read while this batch waited is
    /// served from memory when the batch reaches it.
    #[tokio::test]
    async fn a_node_cached_while_its_batch_waited_takes_no_storage_read() {
        use crate::forest_read_cache::{CacheKey, ForestReadCache, Origin};
        let forest = CountingForest::new(7);
        let origin = Origin::of(&forest);
        let shard: Vec<u8> = vec![0x61; 32];
        let late: &[u8] = b"node cached late";
        let shard_for_hook = shard.clone();
        *forest.on_node_read.lock().unwrap() = Some(Box::new(move |_| {
            ForestReadCache::process().put(
                CacheKey::node(origin, &shard_for_hook, 0, late),
                b"from memory".to_vec(),
            );
        }));
        let server = GlobalRpcServer::new(Arc::new(NoFrames)).with_forest_server(forest.clone());
        let request = Request::new(global::GetForestNodesRequest {
            shard_id: shard,
            phase: 0,
            node_keys: vec![b"node read first".to_vec(), late.to_vec()],
        });
        let nodes = server
            .get_forest_nodes(request)
            .await
            .unwrap()
            .into_inner()
            .nodes;
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[1].data, b"from memory".to_vec());
        assert_eq!(forest.reads(), 1);
    }

    /// A peer refused a storage slot still gets the leading keys of its
    /// batch that are cached; with none cached it is told to retry.
    #[tokio::test]
    async fn a_busy_archive_answers_the_cached_leading_keys() {
        use crate::forest_read_cache::{CacheKey, ForestReadCache, Origin};
        use crate::peer_auth_middleware::AuthenticatedPeer;
        let forest = CountingForest::new(7);
        let shard: Vec<u8> = vec![0x71; 32];
        let warm: &[u8] = b"node already cached";
        ForestReadCache::process().put(
            CacheKey::node(Origin::of(&forest), &shard, 0, warm),
            warm.to_vec(),
        );
        let server = GlobalRpcServer::new(Arc::new(NoFrames)).with_forest_server(forest.clone());
        let peer = quil_p2p::PeerId::random();
        let _held: Vec<_> = (0..FOREST_READ_SLOTS_PER_PEER)
            .map(|_| {
                let peer = Some(peer.to_bytes());
                PeerSlot::take(&FOREST_READS, peer, FOREST_READ_SLOTS_PER_PEER).unwrap()
            })
            .collect();
        let request = |node_keys: Vec<Vec<u8>>| {
            let mut request = Request::new(global::GetForestNodesRequest {
                shard_id: shard.clone(),
                phase: 0,
                node_keys,
            });
            request.extensions_mut().insert(AuthenticatedPeer {
                peer_id: peer,
                falcon_public_key: Vec::new(),
            });
            request
        };
        let nodes = server
            .get_forest_nodes(request(vec![warm.to_vec(), b"node not cached".to_vec()]))
            .await
            .unwrap()
            .into_inner()
            .nodes;
        assert_eq!(nodes.len(), 1, "the cached prefix");
        assert_eq!(nodes[0].data, warm.to_vec());
        let refused = server
            .get_forest_nodes(request(vec![b"node not cached".to_vec(), warm.to_vec()]))
            .await;
        assert_eq!(refused.unwrap_err().code(), tonic::Code::ResourceExhausted);
        assert_eq!(forest.reads(), 0);
    }

    /// Listings, node reads and blob reads of one caller, of the GLOBAL tree
    /// and of an application's, all count for it.
    #[tokio::test]
    async fn every_batched_forest_read_counts_for_its_reader() {
        use crate::peer_auth_middleware::AuthenticatedPeer;
        let peer = quil_p2p::PeerId::random();
        fn from<T>(peer: quil_p2p::PeerId, mut request: Request<T>) -> Request<T> {
            request.extensions_mut().insert(AuthenticatedPeer {
                peer_id: peer,
                falcon_public_key: Vec::new(),
            });
            request
        }
        let server =
            GlobalRpcServer::new(Arc::new(NoFrames)).with_forest_server(CountingForest::new(7));
        for after in [Vec::new(), vec![1; 32]] {
            let listing = Request::new(global::GetForestLeavesRequest {
                shard_id: PROVER_TREE.to_vec(),
                phase: 0,
                version: 7,
                first: vec![0; 32],
                last: vec![0xff; 32],
                after,
            });
            server.get_forest_leaves(from(peer, listing)).await.unwrap();
        }
        let nodes = Request::new(global::GetForestNodesRequest {
            shard_id: vec![0x62; 32],
            phase: 0,
            node_keys: vec![vec![3; 40]; 3],
        });
        server.get_forest_nodes(from(peer, nodes)).await.unwrap();
        let prover: Vec<u8> = [0x51, 0x52, 0x53].into_iter().chain(PROVER_TREE).collect();
        for _ in 0..2 {
            let blobs = blob_request(prover.clone(), &[(&[4; 32], 6), (&[5; 32], 6)]);
            server.get_vertex_blobs(from(peer, blobs)).await.unwrap();
        }
        let busiest = ForestReaders::process().take().unwrap();
        assert_eq!(
            busiest,
            crate::forest_readers::BusiestReader {
                readers: 1,
                more_readers: false,
                percent_of_bytes: 100,
                same_as_before: None,
                blob_keys: 4,
                blob_bytes: 4 * 40,
                repeated_blob_keys: Some(2),
                node_keys: 3,
                leaves: 4,
                listings_from_start: 1,
                shards: 2,
                // 400 bytes of leaves and 160 of blobs, beside 120 of nodes.
                global_percent: 82,
                versions: 2,
            },
            "what its listings, node reads and blob reads took"
        );
    }
}

#[cfg(test)]
mod historical_proof_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct EmptyLookup;
    impl FrameLookup for EmptyLookup {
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

    type ProofAnswer = std::pin::Pin<
        Box<dyn std::future::Future<Output = quil_types::error::Result<Option<Vec<u8>>>> + Send>,
    >;

    /// A request from `peer`, or from a caller without an identity.
    fn request_from(
        peer: Option<quil_p2p::PeerId>,
        root: Vec<u8>,
        address: Vec<u8>,
        allow_forward: bool,
    ) -> Request<global::GetGlobalVertexProofRequest> {
        let mut request = Request::new(global::GetGlobalVertexProofRequest {
            root,
            address,
            allow_forward,
        });
        if let Some(peer_id) = peer {
            request
                .extensions_mut()
                .insert(crate::peer_auth_middleware::AuthenticatedPeer {
                    peer_id,
                    falcon_public_key: Vec::new(),
                });
        }
        request
    }

    /// A GLOBAL root, an address under it and the proof of that address.
    fn proven_vertex() -> ([u8; 32], [u8; 32], Vec<u8>) {
        let address = [9; 32];
        let tree = quil_execution::global_intrinsic::materialize::create_leaf_root_vertex_tree(
            &[7; 32],
            &[8; 32],
            &[],
            11,
            &[1; 74],
            1,
            330,
        )
        .unwrap();
        let blob = quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap();
        let forest = quil_forest::Forest::in_memory();
        let root = forest
            .commit_shard_phase_raw(
                &[0xff; 32],
                quil_forest::Phase::VertexAdds,
                0,
                vec![(
                    address.to_vec(),
                    quil_tries::vertex_leaf_value(&blob).unwrap(),
                )],
            )
            .unwrap();
        let vertex: Vec<_> = [0xff; 32].into_iter().chain(address).collect();
        let bytes = quil_forest::MembershipProof {
            inputs: vec![forest
                .build_vertex_membership_proof(
                    &[0xff; 32],
                    quil_forest::Phase::VertexAdds,
                    0,
                    &vertex,
                    &blob,
                )
                .unwrap()],
        }
        .to_bytes();
        (root, address, bytes)
    }

    /// Answers every request with `bytes`, counting them in `calls`.
    fn counting_source(
        calls: Arc<AtomicUsize>,
        bytes: Vec<u8>,
    ) -> quil_engine::storage_history::GlobalVertexProofSource {
        Arc::new(move |_: [u8; 32], _: [u8; 32]| {
            calls.fetch_add(1, Ordering::SeqCst);
            let bytes = bytes.clone();
            Box::pin(async move { Ok(Some(bytes)) }) as ProofAnswer
        })
    }

    /// A peer asking for a forward, and a caller without an identity, get
    /// the answer they get without the flag: no archive is asked, and none
    /// of the forwards this node's workers share is taken.
    #[tokio::test]
    async fn a_foreign_request_is_never_forwarded() {
        let (root, address, bytes) = proven_vertex();
        let calls = Arc::new(AtomicUsize::new(0));
        let server = GlobalRpcServer::new(Arc::new(EmptyLookup))
            .with_self_peer_id(quil_p2p::PeerId::random().to_bytes())
            .with_global_vertex_proof_source(Some(counting_source(calls.clone(), bytes)));
        let ask = |peer, allow_forward| {
            let request = request_from(peer, root.to_vec(), address.to_vec(), allow_forward);
            let server = &server;
            async move {
                server
                    .get_global_vertex_proof(request)
                    .await
                    .map(Response::into_inner)
                    .map_err(|status| status.code())
            }
        };
        for peer in [Some(quil_p2p::PeerId::random()), None] {
            let unflagged = ask(peer, false).await;
            assert_eq!(
                unflagged,
                Ok(global::GetGlobalVertexProofResponse {
                    found: false,
                    proof: Vec::new(),
                })
            );
            let flagged = ask(peer, true).await;
            assert_eq!(
                calls.load(Ordering::SeqCst),
                0,
                "FOREIGN-FORWARDED: an archive was asked for {peer:?}"
            );
            assert_eq!(flagged, unflagged);
            let held = HISTORY_FORWARD_WORKERS.try_acquire_many(4).unwrap();
            assert_eq!(
                ask(peer, true).await,
                unflagged,
                "FOREIGN-NEEDS-A-FORWARD: with none free, {peer:?} got another answer"
            );
            drop(held);
        }
    }

    /// With as many foreign requests under way as there are forwards, each
    /// for a proof no archive answers, this node's own request is forwarded.
    #[tokio::test]
    async fn our_own_request_is_forwarded_beside_foreign_ones() {
        let (root, address, bytes) = proven_vertex();
        let me = quil_p2p::PeerId::random();
        let unanswered = [1; 32];
        // One message for each foreign request that reached an archive or
        // was answered.
        let (seen, mut settled) = tokio::sync::mpsc::unbounded_channel();
        let source: quil_engine::storage_history::GlobalVertexProofSource = {
            let (seen, bytes) = (seen.clone(), bytes.clone());
            Arc::new(move |root: [u8; 32], _: [u8; 32]| {
                if root == unanswered {
                    seen.send(()).unwrap();
                    return Box::pin(std::future::pending()) as ProofAnswer;
                }
                let bytes = bytes.clone();
                Box::pin(async move { Ok(Some(bytes)) }) as ProofAnswer
            })
        };
        let server = Arc::new(
            GlobalRpcServer::new(Arc::new(EmptyLookup))
                .with_self_peer_id(me.to_bytes())
                .with_global_vertex_proof_source(Some(source)),
        );
        for _ in 0..4 {
            let (server, seen) = (server.clone(), seen.clone());
            let request = request_from(
                Some(quil_p2p::PeerId::random()),
                unanswered.to_vec(),
                address.to_vec(),
                true,
            );
            tokio::spawn(async move {
                let _ = server.get_global_vertex_proof(request).await;
                let _ = seen.send(());
            });
        }
        for _ in 0..4 {
            settled.recv().await.unwrap();
        }
        let own = server
            .get_global_vertex_proof(request_from(
                Some(me),
                root.to_vec(),
                address.to_vec(),
                true,
            ))
            .await
            .map(|response| response.into_inner().proof)
            .map_err(|status| status.code());
        assert_eq!(
            own,
            Ok(bytes),
            "OWN-PROOF-REFUSED: foreign requests kept this node's own one out"
        );
    }

    #[tokio::test]
    async fn historical_proof_forwarding_is_bounded_one_hop_and_root_verified() {
        let (root, address, bytes) = proven_vertex();
        let me = quil_p2p::PeerId::random();
        let calls = Arc::new(AtomicUsize::new(0));
        let server = GlobalRpcServer::new(Arc::new(EmptyLookup))
            .with_self_peer_id(me.to_bytes())
            .with_global_vertex_proof_source(Some(counting_source(calls.clone(), bytes.clone())));
        let request = |root: Vec<u8>, address: Vec<u8>, allow_forward| {
            request_from(Some(me), root, address, allow_forward)
        };
        let missing = server
            .get_global_vertex_proof(request(root.to_vec(), address.to_vec(), false))
            .await
            .unwrap()
            .into_inner();
        assert!(!missing.found);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            server
                .get_global_vertex_proof(request(vec![0; 31], address.to_vec(), true))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let valid = server
            .get_global_vertex_proof(request(root.to_vec(), address.to_vec(), true))
            .await
            .unwrap()
            .into_inner();
        assert!(
            valid.found,
            "OWN-NOT-FORWARDED: no archive was asked for this node's own request"
        );
        assert_eq!(valid.proof, bytes);
        assert_eq!(
            server
                .get_global_vertex_proof(request(vec![0; 32], address.to_vec(), true))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::DataLoss
        );
        assert_eq!(
            server
                .get_global_vertex_proof(request(root.to_vec(), vec![0; 32], true))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::DataLoss
        );
        let held: Vec<_> = (0..4)
            .map(|_| HISTORY_FORWARD_WORKERS.try_acquire().unwrap())
            .collect();
        let before = calls.load(Ordering::SeqCst);
        assert_eq!(
            server
                .get_global_vertex_proof(request(root.to_vec(), address.to_vec(), true))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::ResourceExhausted
        );
        assert_eq!(calls.load(Ordering::SeqCst), before);
        drop(held);
        let unavailable = GlobalRpcServer::new(Arc::new(EmptyLookup))
            .with_self_peer_id(me.to_bytes())
            .with_global_vertex_proof_source(Some(Arc::new(|_, _| {
                Box::pin(async {
                    Err(quil_types::error::QuilError::ExecutionUnavailable(
                        "pruned".into(),
                    ))
                })
            })));
        assert_eq!(
            unavailable
                .get_global_vertex_proof(request(root.to_vec(), address.to_vec(), true))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
    }
}

#[cfg(test)]
mod global_anchor_tests {
    use super::*;
    use crate::peer_auth_middleware::AuthenticatedPeer;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn frame(number: u64) -> global::GlobalFrame {
        global::GlobalFrame {
            header: Some(global::GlobalFrameHeader {
                frame_number: number,
                ..Default::default()
            }),
            requests: vec![],
        }
    }

    /// Holds frame 5 only as its header, its request bodies pruned, and
    /// refuses it to `get_frame` as the clock-store lookup does.
    struct PrunedLookup;
    impl FrameLookup for PrunedLookup {
        fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
            Ok(frame(9))
        }
        fn get_frame(&self, n: u64) -> Result<global::GlobalFrame, String> {
            Err(format!("frame {n} requests are not retained (kept from 8)"))
        }
        fn get_anchor_frame(&self, n: u64) -> Result<Option<global::GlobalFrame>, String> {
            Ok((n == 5).then(|| frame(5)))
        }
    }

    /// The node's own worker asking for an anchor gets a pruned frame's
    /// header, and an archive copy of a frame the node never held. A peer,
    /// even setting the flag, and a request without it keep the refusal and
    /// cause no archive fetch; the latest-frame alias is never an anchor.
    #[tokio::test]
    async fn only_own_workers_get_pruned_headers_and_archive_anchors() {
        let me = quil_p2p::PeerId::random();
        let calls = Arc::new(AtomicUsize::new(0));
        let source: quil_engine::global_anchor::GlobalAnchorSource = {
            let calls = calls.clone();
            Arc::new(move |n| {
                calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    if n == 6 {
                        Ok(frame(6))
                    } else {
                        Err(quil_types::error::QuilError::ExecutionUnavailable(
                            "no archive served it".into(),
                        ))
                    }
                })
            })
        };
        let lookup = CachingFrameLookup::new(PrunedLookup, 16, std::time::Duration::from_secs(1));
        let server = GlobalRpcServer::new(Arc::new(lookup))
            .with_self_peer_id(me.to_bytes())
            .with_global_anchor_source(Some(source));
        let request = |frame_number, historical_anchor, peer: Option<quil_p2p::PeerId>| {
            let mut request = Request::new(global::GetGlobalFrameRequest {
                frame_number,
                historical_anchor,
                header_only: false,
                if_newer_than: 0,
            });
            if let Some(peer_id) = peer {
                request.extensions_mut().insert(AuthenticatedPeer {
                    peer_id,
                    falcon_public_key: Vec::new(),
                });
            }
            request
        };
        let served = |result: Result<Response<global::GlobalFrameResponse>, Status>| {
            result
                .map(|response| {
                    response
                        .into_inner()
                        .frame
                        .and_then(|f| f.header)
                        .map_or(u64::MAX, |h| h.frame_number)
                })
                .map_err(|status| status.code())
        };
        assert_eq!(
            served(server.get_global_frame(request(5, true, Some(me))).await),
            Ok(5)
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "a held header needs no archive"
        );
        assert_eq!(
            served(server.get_global_frame(request(6, true, Some(me))).await),
            Ok(6)
        );
        assert_eq!(
            served(server.get_global_frame(request(7, true, Some(me))).await),
            Err(tonic::Code::Unavailable)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        for (anchor, peer) in [
            (true, Some(quil_p2p::PeerId::random())),
            (true, None),
            (false, Some(me)),
        ] {
            assert_eq!(
                served(server.get_global_frame(request(5, anchor, peer)).await),
                Err(tonic::Code::NotFound)
            );
            assert_eq!(
                served(server.get_global_frame(request(6, anchor, peer)).await),
                Err(tonic::Code::NotFound)
            );
        }
        assert_eq!(
            served(server.get_global_frame(request(0, true, Some(me))).await),
            Ok(9)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// Holds frame 3 with a request bundle, counting the frames read whole;
    /// its header is read alone, as the clock store does.
    struct BundledLookup(Arc<AtomicUsize>);
    impl FrameLookup for BundledLookup {
        fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
            self.get_frame(3)
        }
        fn get_frame(&self, n: u64) -> Result<global::GlobalFrame, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            if n != 3 {
                return Err(format!("frame {n} not held"));
            }
            let mut whole = frame(3);
            whole.requests.push(global::MessageBundle {
                timestamp: 3,
                ..Default::default()
            });
            Ok(whole)
        }
        fn get_frame_header(&self, n: u64) -> Result<global::GlobalFrameHeader, String> {
            frame(n)
                .header
                .filter(|_| n == 3)
                .ok_or_else(|| format!("frame {n} not held"))
        }
    }

    /// Any peer asking for a frame's header alone gets it without the
    /// request bundles, which are not even read; asked without the flag, it
    /// gets the whole frame as before.
    #[tokio::test]
    async fn header_only_requests_are_answered_without_request_bundles() {
        let whole = Arc::new(AtomicUsize::new(0));
        let lookup = CachingFrameLookup::new(
            BundledLookup(whole.clone()),
            16,
            std::time::Duration::from_secs(1),
        );
        let server = GlobalRpcServer::new(Arc::new(lookup));
        let ask = |frame_number, header_only| {
            let mut request = Request::new(global::GetGlobalFrameRequest {
                frame_number,
                historical_anchor: false,
                header_only,
                if_newer_than: 0,
            });
            request.extensions_mut().insert(AuthenticatedPeer {
                peer_id: quil_p2p::PeerId::random(),
                falcon_public_key: Vec::new(),
            });
            request
        };
        let header = server
            .get_global_frame(ask(3, true))
            .await
            .unwrap()
            .into_inner()
            .frame
            .unwrap();
        assert_eq!(header, frame(3), "the header, without the bundle");
        assert_eq!(whole.load(Ordering::SeqCst), 0, "no bundle is read");
        assert_eq!(
            server
                .get_global_frame(ask(4, true))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::NotFound
        );
        let full = server
            .get_global_frame(ask(3, false))
            .await
            .unwrap()
            .into_inner()
            .frame
            .unwrap();
        assert_eq!(full.requests.len(), 1);
        assert_eq!(full.header, frame(3).header);
        assert_eq!(whole.load(Ordering::SeqCst), 1);
    }

    /// A peer holding its numbered header reads is refused another, while
    /// another peer's header read and the first peer's head poll are served:
    /// header reads cannot take the slots head polls need.
    #[tokio::test]
    async fn one_peer_cannot_hold_the_header_read_slots() {
        const _: () = assert!(HEADER_READ_SHARE < HEAD_READ_SLOTS);
        const _: () = assert!(HEADER_READ_SLOTS_PER_PEER < HEADER_READ_SHARE);
        let lookup = CachingFrameLookup::new(
            BundledLookup(Arc::new(AtomicUsize::new(0))),
            16,
            std::time::Duration::from_secs(1),
        );
        let server = GlobalRpcServer::new(Arc::new(lookup));
        let busy = quil_p2p::PeerId::random();
        let ask = |peer, frame_number, header_only, if_newer_than| {
            let mut request = Request::new(global::GetGlobalFrameRequest {
                frame_number,
                historical_anchor: false,
                header_only,
                if_newer_than,
            });
            request.extensions_mut().insert(AuthenticatedPeer {
                peer_id: peer,
                falcon_public_key: Vec::new(),
            });
            request
        };
        let mut held = Vec::new();
        for _ in 0..HEADER_READ_SLOTS_PER_PEER {
            held.push(HeaderReadSlot::take(Some(busy.to_bytes())).await.unwrap());
        }
        let refused = server.get_global_frame(ask(busy, 3, true, 0)).await;
        let code = match refused {
            Ok(_) => panic!("a peer past its header reads is refused another: it was served"),
            Err(status) => status.code(),
        };
        assert_eq!(
            code,
            tonic::Code::ResourceExhausted,
            "a peer past its header reads is refused another"
        );
        let other = server
            .get_global_frame(ask(quil_p2p::PeerId::random(), 3, true, 0))
            .await
            .unwrap();
        assert_eq!(other.into_inner().frame.unwrap(), frame(3));
        let poll = server
            .get_global_frame(ask(busy, 0, false, 3))
            .await
            .unwrap();
        assert_eq!(poll.into_inner().frame.unwrap(), frame(3), "head poll");
        // Released slots serve the peer again.
        drop(held);
        server
            .get_global_frame(ask(busy, 3, true, 0))
            .await
            .unwrap();
    }

    /// A node reads an anchor run 4 headers at a time and its historical
    /// committees one at a time beside it: with a run's 4 held, the
    /// committee's read is served.
    #[tokio::test]
    async fn a_run_and_a_committee_read_are_served_together() {
        let lookup = CachingFrameLookup::new(
            BundledLookup(Arc::new(AtomicUsize::new(0))),
            16,
            std::time::Duration::from_secs(1),
        );
        let server = GlobalRpcServer::new(Arc::new(lookup));
        let node = quil_p2p::PeerId::random();
        let mut run = Vec::new();
        for _ in 0..4 {
            run.push(HeaderReadSlot::take(Some(node.to_bytes())).await.unwrap());
        }
        let mut request = Request::new(global::GetGlobalFrameRequest {
            frame_number: 3,
            historical_anchor: false,
            header_only: true,
            if_newer_than: 0,
        });
        request.extensions_mut().insert(AuthenticatedPeer {
            peer_id: node,
            falcon_public_key: Vec::new(),
        });
        let served = server.get_global_frame(request).await;
        assert!(
            served.is_ok(),
            "a node's fifth header read is refused: {:?}",
            served.err().map(|status| status.code())
        );
    }

    /// A peer asking for the head whole only if it is newer than its own gets
    /// the header alone while the head is not newer, taken from the shared
    /// head without copying its bundles, and the whole head once it is newer.
    /// A request without the field gets the whole head as before.
    #[tokio::test]
    async fn head_requests_get_the_whole_head_only_when_it_is_newer() {
        let whole = Arc::new(AtomicUsize::new(0));
        let lookup = CachingFrameLookup::new(
            BundledLookup(whole.clone()),
            16,
            std::time::Duration::from_secs(60),
        );
        let server = GlobalRpcServer::new(Arc::new(lookup));
        let ask = |if_newer_than| {
            let mut request = Request::new(global::GetGlobalFrameRequest {
                frame_number: 0,
                if_newer_than,
                ..Default::default()
            });
            request.extensions_mut().insert(AuthenticatedPeer {
                peer_id: quil_p2p::PeerId::random(),
                falcon_public_key: Vec::new(),
            });
            request
        };
        for known in [3, 4] {
            let head = server
                .get_global_frame(ask(known))
                .await
                .unwrap()
                .into_inner()
                .frame
                .unwrap();
            assert_eq!(
                head,
                frame(3),
                "head 3 is not newer than {known}: the header alone"
            );
        }
        for known in [0, 2] {
            let head = server
                .get_global_frame(ask(known))
                .await
                .unwrap()
                .into_inner()
                .frame
                .unwrap();
            assert_eq!(
                (head.header, head.requests.len()),
                (frame(3).header, 1),
                "the whole head for {known}"
            );
        }
        assert_eq!(
            whole.load(Ordering::SeqCst),
            1,
            "the head is read once and shared"
        );
    }
}

#[cfg(test)]
mod frame_read_bound_tests {
    use super::*;
    use crate::peer_auth_middleware::AuthenticatedPeer;
    use std::time::Duration;

    fn frame(number: u64) -> global::GlobalFrame {
        global::GlobalFrame {
            header: Some(global::GlobalFrameHeader {
                frame_number: number,
                ..Default::default()
            }),
            requests: vec![],
        }
    }

    struct Frames;
    impl FrameLookup for Frames {
        fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
            Ok(frame(9))
        }
        fn get_frame(&self, n: u64) -> Result<global::GlobalFrame, String> {
            Ok(frame(n))
        }
        fn get_global_proposal(&self, n: u64) -> Result<global::GlobalProposal, String> {
            Ok(global::GlobalProposal {
                state: Some(frame(n)),
                ..Default::default()
            })
        }
    }

    /// A read waits in the queue while the slots are taken, a read past a
    /// full queue is refused at once, and a queued read runs once a slot
    /// frees.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn frame_reads_past_the_bound_are_refused_until_a_slot_frees() {
        static READS: FrameReadBound = FrameReadBound::new(1, 1, Duration::from_secs(5));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let running = READS
            .spawn(move || {
                let _ = release_rx.recv();
            })
            .await
            .unwrap();
        let queued = tokio::spawn(READS.spawn(|| 7));
        tokio::time::timeout(Duration::from_secs(5), async {
            while READS.admitted.available_permits() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the second read queues for the slot");
        let started = std::time::Instant::now();
        assert_eq!(
            READS.spawn(|| 0).await.unwrap_err().code(),
            tonic::Code::ResourceExhausted
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "a full queue refuses at once"
        );
        release_tx.send(()).unwrap();
        running.await.unwrap();
        assert_eq!(
            queued.await.unwrap().unwrap().await.unwrap(),
            7,
            "a queued read runs once the slot frees"
        );
        assert_eq!(READS.spawn(|| 8).await.unwrap().await.unwrap(), 8);

        static SHORT: FrameReadBound = FrameReadBound::new(1, 1, Duration::from_millis(20));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let running = SHORT
            .spawn(move || {
                let _ = release_rx.recv();
            })
            .await
            .unwrap();
        assert_eq!(
            SHORT.spawn(|| 0).await.unwrap_err().code(),
            tonic::Code::ResourceExhausted,
            "the wait is bounded"
        );
        release_tx.send(()).unwrap();
        running.await.unwrap();
        assert_eq!(SHORT.spawn(|| 1).await.unwrap().await.unwrap(), 1);
    }

    /// While every frame read slot is busy, a peer asking for a numbered
    /// GLOBAL frame or proposal is answered busy. The head, which every
    /// poller reads and whose failure makes it pass over the archive, and
    /// the node's own workers are still served.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn busy_frame_reads_refuse_only_peers_numbered_frames() {
        static READS: FrameReadBound = FrameReadBound::new(1, 0, Duration::from_millis(20));
        let me = quil_p2p::PeerId::random();
        let peer = quil_p2p::PeerId::random();
        let server = GlobalRpcServer::new(Arc::new(Frames))
            .with_self_peer_id(me.to_bytes())
            .with_frame_reads(&READS);
        fn request_from<T>(message: T, peer_id: quil_p2p::PeerId) -> Request<T> {
            let mut request = Request::new(message);
            request.extensions_mut().insert(AuthenticatedPeer {
                peer_id,
                falcon_public_key: Vec::new(),
            });
            request
        }
        let frame_from = |frame_number, peer_id| {
            request_from(
                global::GetGlobalFrameRequest {
                    frame_number,
                    historical_anchor: false,
                    ..Default::default()
                },
                peer_id,
            )
        };
        let proposal_from = |frame_number, peer_id| {
            request_from(global::GetGlobalProposalRequest { frame_number }, peer_id)
        };
        let frame_served = |result: Result<Response<global::GlobalFrameResponse>, Status>| {
            result
                .map(|response| {
                    response
                        .into_inner()
                        .frame
                        .and_then(|f| f.header)
                        .map_or(u64::MAX, |h| h.frame_number)
                })
                .map_err(|status| status.code())
        };
        let proposal_served = |result: Result<Response<global::GlobalProposalResponse>, Status>| {
            result
                .map(|response| response.into_inner().proposal.is_some())
                .map_err(|status| status.code())
        };

        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let held = READS
            .spawn(move || {
                let _ = release_rx.recv();
            })
            .await
            .unwrap();
        assert_eq!(
            frame_served(server.get_global_frame(frame_from(5, peer)).await),
            Err(tonic::Code::ResourceExhausted)
        );
        assert_eq!(
            proposal_served(server.get_global_proposal(proposal_from(5, peer)).await),
            Err(tonic::Code::ResourceExhausted)
        );
        assert_eq!(
            frame_served(server.get_global_frame(frame_from(0, peer)).await),
            Ok(9),
            "the head is never refused"
        );
        assert_eq!(
            frame_served(server.get_global_frame(frame_from(5, me)).await),
            Ok(5),
            "own workers take no slot"
        );
        assert_eq!(
            proposal_served(server.get_global_proposal(proposal_from(5, me)).await),
            Ok(true)
        );
        release_tx.send(()).unwrap();
        held.await.unwrap();
        assert_eq!(
            frame_served(server.get_global_frame(frame_from(5, peer)).await),
            Ok(5)
        );
        assert_eq!(
            proposal_served(server.get_global_proposal(proposal_from(5, peer)).await),
            Ok(true)
        );
    }
}

#[cfg(test)]
mod retry_after_tests {
    use super::*;
    use std::time::Duration;

    /// A retryable refusal carries its wait beside the status a sender of
    /// any release reads: the same code and message with or without it, so
    /// a sender that does not read the wait sees the refusal it saw before.
    /// A refusal without one, as from an archive before it was sent, or not
    /// retryable, carries none, and an unreadable one reads as none.
    #[test]
    fn a_retry_wait_rides_beside_an_unchanged_status() {
        let reason = "rank buffer full: active provers' storage epoch proof share";
        let mut hinted = SubmitRefusal::retry_later(reason);
        hinted.retry_after = Some(Duration::from_millis(37_250));
        let (hinted, plain) = (hinted.status(), SubmitRefusal::retry_later(reason).status());
        eprintln!(
            "REACH retry-after status hinted={:?} plain={:?}",
            hinted.metadata().get(RETRY_AFTER_KEY),
            plain.metadata().get(RETRY_AFTER_KEY)
        );
        assert_eq!(
            (hinted.code(), hinted.message()),
            (plain.code(), plain.message()),
            "RETRY-AFTER-COMPAT: the hint changed what an older sender reads"
        );
        assert_eq!(
            (plain.code(), plain.message()),
            (
                tonic::Code::ResourceExhausted,
                "submit rejected: rank buffer full: active provers' storage epoch proof share"
            ),
            "RETRY-AFTER-COMPAT: a retryable refusal's status"
        );
        assert_eq!(
            (retry_after(&hinted), retry_after(&plain)),
            (Some(Duration::from_millis(37_250)), None),
            "RETRY-AFTER-WIRE: the wait read back"
        );
        let mut invalid = SubmitRefusal::invalid("bad");
        invalid.retry_after = Some(Duration::from_secs(5));
        let mut garbled = Status::resource_exhausted("submit rejected: full");
        garbled
            .metadata_mut()
            .insert(RETRY_AFTER_KEY, "soon".parse().unwrap());
        assert_eq!(
            (retry_after(&invalid.status()), retry_after(&garbled)),
            (None, None),
            "RETRY-AFTER-WIRE: a wait for a refusal not to retry, or unreadable"
        );
    }
}

#[cfg(test)]
mod header_read_wait_tests {
    use super::*;
    use crate::peer_auth_middleware::AuthenticatedPeer;
    use std::sync::mpsc::{channel, Receiver, Sender};
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

    /// The frame whose header read lasts until the test ends it; every other
    /// header is read at once.
    const HELD_FRAME: u64 = 1;

    fn header(frame_number: u64) -> global::GlobalFrameHeader {
        global::GlobalFrameHeader {
            frame_number,
            ..Default::default()
        }
    }

    struct HeldReads {
        started: UnboundedSender<()>,
        end: std::sync::Mutex<Receiver<()>>,
    }

    impl HeldReads {
        /// The lookup, a message for each held read that started, and the
        /// sender ending one held read per message (all of them once it is
        /// dropped).
        fn new() -> (Self, UnboundedReceiver<()>, Sender<()>) {
            let (started, starts) = unbounded_channel();
            let (end_one, end) = channel();
            let end = std::sync::Mutex::new(end);
            (Self { started, end }, starts, end_one)
        }
    }

    impl FrameLookup for HeldReads {
        fn get_latest_frame(&self) -> Result<global::GlobalFrame, String> {
            Err("not asked for".into())
        }
        fn get_frame(&self, _: u64) -> Result<global::GlobalFrame, String> {
            Err("not asked for".into())
        }
        fn get_frame_header(&self, n: u64) -> Result<global::GlobalFrameHeader, String> {
            if n == HELD_FRAME {
                let _ = self.started.send(());
                let _ = self.end.lock().unwrap().recv();
            }
            Ok(header(n))
        }
    }

    fn ask(peer_id: quil_p2p::PeerId, frame_number: u64) -> Request<global::GetGlobalFrameRequest> {
        let mut request = Request::new(global::GetGlobalFrameRequest {
            frame_number,
            header_only: true,
            ..Default::default()
        });
        request.extensions_mut().insert(AuthenticatedPeer {
            peer_id,
            falcon_public_key: Vec::new(),
        });
        request
    }

    /// Three peers at their limit hold every slot numbered header reads
    /// share. A fourth peer's read waits, and is served once one of theirs
    /// ends. The paused clock stands still while a held read runs, so the
    /// wait cannot end first.
    #[tokio::test(start_paused = true)]
    async fn a_fourth_peers_header_read_is_served_once_a_slot_frees() {
        const _: () = assert!(3 * HEADER_READ_SLOTS_PER_PEER == HEADER_READ_SHARE);
        let (reads, mut started, end_one) = HeldReads::new();
        let server = Arc::new(GlobalRpcServer::new(Arc::new(reads)));
        for _ in 0..3 {
            let peer = quil_p2p::PeerId::random();
            for _ in 0..HEADER_READ_SLOTS_PER_PEER {
                let server = server.clone();
                tokio::spawn(async move { server.get_global_frame(ask(peer, HELD_FRAME)).await });
            }
        }
        for _ in 0..HEADER_READ_SHARE {
            started.recv().await.expect("a held read starts");
        }

        let mut fourth = server.get_global_frame(ask(quil_p2p::PeerId::random(), 5));
        if let std::task::Poll::Ready(answer) = futures::poll!(fourth.as_mut()) {
            panic!(
                "a fourth peer's header read did not wait for a slot: {:?}",
                answer.map(|_| "served").map_err(|status| status.code())
            );
        }
        end_one.send(()).unwrap();
        let served = fourth.await.expect("served once a slot frees");
        assert_eq!(served.into_inner().frame.unwrap().header, Some(header(5)));
    }

    /// Peer `n`'s identity, as the slot map keys it.
    fn peer(n: usize) -> Option<Vec<u8>> {
        Some(n.to_be_bytes().to_vec())
    }

    fn waiting() -> usize {
        HEADER_READ_WAITERS.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn peer_holds(n: usize) -> usize {
        let slots = HEADER_READ_PEER_SLOTS.lock();
        slots.get(&peer(n).unwrap()).copied().unwrap_or(0)
    }

    /// Every slot of the share, held by peers 0, 1 and 2 at their limits.
    async fn full_share() -> Vec<HeaderReadSlot> {
        let mut held = Vec::new();
        for n in 0..HEADER_READ_SHARE {
            let slot = HeaderReadSlot::take(peer(n / HEADER_READ_SLOTS_PER_PEER)).await;
            held.push(slot.expect("a free slot"));
        }
        assert_eq!(HEADER_READ_ADMITTED.available_permits(), 0);
        held
    }

    /// The message a read was refused with.
    fn refusal(answer: Result<HeaderReadSlot, Status>) -> String {
        let status = answer.err().expect("the read is refused");
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
        status.message().to_string()
    }

    const SHARE_BUSY: &str = "header reads busy; retry later";
    const PEER_AT_LIMIT: &str = "header reads for this peer at their limit; retry later";

    /// With no slot freed, a waiting read is answered busy at the end of its
    /// wait and holds nothing after; the next one is served once a slot is
    /// free.
    #[tokio::test(start_paused = true)]
    async fn a_header_reads_wait_ends_at_its_bound() {
        let mut held = full_share().await;
        let asked = tokio::time::Instant::now();
        let answer = tokio::time::timeout(2 * HEADER_READ_WAIT, HeaderReadSlot::take(peer(3)))
            .await
            .expect("a header read waits past its bound");
        assert_eq!(refusal(answer), SHARE_BUSY);
        assert!(asked.elapsed() >= HEADER_READ_WAIT, "refused before it");
        assert_eq!((waiting(), peer_holds(3)), (0, 0));
        held.pop();
        assert!(HeaderReadSlot::take(peer(3)).await.is_ok());
    }

    /// A read past a full queue is refused at once. The queue moves on: a
    /// freed slot serves the read that waited longest, and its place takes
    /// another read.
    #[tokio::test(start_paused = true)]
    async fn a_full_header_read_queue_refuses_at_once() {
        let mut held = full_share().await;
        let mut queue = std::collections::VecDeque::new();
        for n in 0..MAX_HEADER_READ_WAITERS {
            let asking = peer(3 + n / HEADER_READ_SLOTS_PER_PEER);
            let mut read = Box::pin(HeaderReadSlot::take(asking));
            assert!(futures::poll!(read.as_mut()).is_pending(), "read {n} waits");
            queue.push_back(read);
        }
        assert_eq!(waiting(), MAX_HEADER_READ_WAITERS);

        let late = 3 + MAX_HEADER_READ_WAITERS;
        let mut read = Box::pin(HeaderReadSlot::take(peer(late)));
        match futures::poll!(read.as_mut()) {
            std::task::Poll::Ready(answer) => assert_eq!(refusal(answer), SHARE_BUSY),
            std::task::Poll::Pending => panic!("a header read joined a full queue"),
        }
        assert_eq!(peer_holds(late), 0);

        held.pop();
        let first = queue.pop_front().unwrap().await;
        assert!(first.is_ok(), "the longest waiting read is served");
        let mut read = Box::pin(HeaderReadSlot::take(peer(late)));
        assert!(futures::poll!(read.as_mut()).is_pending(), "a place freed");
        assert_eq!(waiting(), MAX_HEADER_READ_WAITERS);
    }

    /// A peer at its limit is refused at once, by its own limit, while the
    /// share is full, and takes no slot of the share when one is free.
    #[tokio::test(start_paused = true)]
    async fn a_peer_at_its_header_read_limit_takes_no_share() {
        let mut held = full_share().await;
        let mut read = Box::pin(HeaderReadSlot::take(peer(0)));
        match futures::poll!(read.as_mut()) {
            std::task::Poll::Ready(answer) => assert_eq!(refusal(answer), PEER_AT_LIMIT),
            std::task::Poll::Pending => panic!("a peer at its limit waits for the share"),
        }
        assert_eq!(waiting(), 0);

        // The last slot is peer 2's.
        held.pop();
        assert_eq!(refusal(HeaderReadSlot::take(peer(0)).await), PEER_AT_LIMIT);
        assert_eq!(HEADER_READ_ADMITTED.available_permits(), 1);
        assert_eq!(peer_holds(0), HEADER_READ_SLOTS_PER_PEER);
    }

    /// A caller that goes away while its read waits gives back its place in
    /// the queue, its peer's slot and its turn for the share.
    #[tokio::test(start_paused = true)]
    async fn a_cancelled_header_read_leaves_nothing_held() {
        let mut held = full_share().await;
        let mut read = Box::pin(HeaderReadSlot::take(peer(3)));
        assert!(futures::poll!(read.as_mut()).is_pending());
        assert_eq!((waiting(), peer_holds(3)), (1, 1), "the read waits");
        drop(read);
        assert_eq!(
            (waiting(), peer_holds(3)),
            (0, 0),
            "a cancelled header read still holds a place"
        );
        held.pop();
        assert_eq!(HEADER_READ_ADMITTED.available_permits(), 1);
    }

    /// Each refusal is counted and logged under its own limit, once for
    /// several refusals within the interval.
    #[test]
    fn header_read_refusals_are_logged_apart_by_their_limit() {
        let lines = crate::health_conditions::tests::logged(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(async {
                let _held = full_share().await;
                for _ in 0..3 {
                    assert_eq!(refusal(HeaderReadSlot::take(peer(0)).await), PEER_AT_LIMIT);
                }
                for _ in 0..2 {
                    assert_eq!(refusal(HeaderReadSlot::take(peer(3)).await), SHARE_BUSY);
                }
            });
        });
        let naming = |limit: &str| {
            lines
                .iter()
                .filter(|line| line["message"].contains(limit))
                .count()
        };
        assert_eq!(
            (
                naming("the asking peer is at its own limit"),
                naming("all slots header reads share stayed busy")
            ),
            (1, 1),
            "each limit's refusals have one line of their own: {lines:?}"
        );
        let total = |count: &RefusalCount| count.refused.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            (
                total(&HEADER_READS_PEER_REFUSED),
                total(&HEADER_READS_SHARE_REFUSED)
            ),
            (3, 2),
            "refusals counted by their limit"
        );
    }
}
