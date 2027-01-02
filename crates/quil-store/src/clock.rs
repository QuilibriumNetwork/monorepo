use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use prost::Message;

use quil_types::error::{QuilError, Result};
use quil_types::proto::global;
use quil_types::store;
use quil_types::thread_probe::{self, Section};

use crate::encoding;

/// Why a GLOBAL frame's record was not stored.
///
/// There is no conversion into [`QuilError`] on purpose: a caller says what a
/// frame without its requests means to it, with [`header_is_enough`] or
/// [`Self::into_failure`], or by matching.
#[derive(Debug)]
pub enum StoreFrameError {
    /// The frame arrived without the requests its header commits to, at a
    /// height whose requests this store keeps ([`lacks_its_requests`]). No
    /// record was written and the height stays a hole, unless one already
    /// stood there; the header is kept for header reads.
    HeaderOnly,
    /// The store failed.
    Store(QuilError),
}

impl StoreFrameError {
    /// The error of a caller to which a frame without its requests is no
    /// frame at all.
    pub fn into_failure(self) -> QuilError {
        match self {
            Self::HeaderOnly => QuilError::InvalidArgument(self.to_string()),
            Self::Store(error) => error,
        }
    }
}

impl std::fmt::Display for StoreFrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HeaderOnly => f.write_str(
                "the GLOBAL frame came without the requests its header commits to: \
                 its header is kept, its record is not stored",
            ),
            Self::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for StoreFrameError {}

impl From<QuilError> for StoreFrameError {
    fn from(error: QuilError) -> Self {
        Self::Store(error)
    }
}

/// The outcome of a store for a caller that needs no more than the header:
/// a frame kept as its header alone is stored.
pub fn header_is_enough(stored: std::result::Result<(), StoreFrameError>) -> Result<()> {
    match stored {
        Ok(()) | Err(StoreFrameError::HeaderOnly) => Ok(()),
        Err(StoreFrameError::Store(error)) => Err(error),
    }
}

/// Whether `frame` carries no request bundle while its header commits to
/// some: a `requests_root` with a byte that is not zero (the root of no
/// request is all zero).
pub fn lacks_its_requests(frame: &global::GlobalFrame) -> bool {
    frame.requests.is_empty()
        && frame
            .header
            .as_ref()
            .is_some_and(|h| h.requests_root.iter().any(|&byte| byte != 0))
}

/// Whether a store that strips GLOBAL request bundles
/// ([`RocksClockStore::strip_global_requests`]) leaves out those of `height`:
/// only where committee sessions govern. Before that a node executes GLOBAL
/// frames from its stored records.
pub(crate) fn strips_requests_at(stripping: bool, height: u64) -> bool {
    stripping && quil_types::consensus::committee_handoff_active(height)
}

// Run by `forget_served_shard_frame` between its check of the stored copy
// and its delete, by a test racing a write against it.
#[cfg(test)]
thread_local! {
    static FORGET_SERVED_CHECKED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Finalized global frames retained by an enabled frame cache.
pub const GLOBAL_FRAME_CACHE_CAPACITY: usize = 720;
/// Bytes an archive's cache may hold (see [`held_size`]). A frame carries its
/// request bundles, and a confidential token operation is about 200 KB, so an
/// entry bound alone lets a busy epoch hold gigabytes. When the budget binds,
/// the OLDEST frames go first and fewer than 720 stay resident; the newest
/// frame always stays.
pub const GLOBAL_FRAME_CACHE_MAX_BYTES: usize = 512 << 20;
/// Bytes a regular node's cache may hold. Peers sync history from archives;
/// a regular node's own readers follow the head and read older frames from
/// the store. Frames of committee handoffs (~875 KiB each, Oct27) filled the
/// archive budget on every node; this keeps the newest ~70 such frames,
/// about 15 minutes of them.
pub const REGULAR_GLOBAL_FRAME_CACHE_MAX_BYTES: usize = 64 << 20;

/// Heap a cached frame holds: its encoded bytes, which its byte fields
/// dominate, plus the decoded bundles and requests, which the encoding does
/// not count. Allocator size classes add up to a few percent more.
fn held_size(frame: &global::GlobalFrame) -> usize {
    let requests: usize = frame.requests.iter().map(|b| b.requests.capacity()).sum();
    frame.encoded_len()
        + std::mem::size_of::<global::GlobalFrame>()
        + frame.requests.capacity() * std::mem::size_of::<global::MessageBundle>()
        + requests * std::mem::size_of::<global::MessageRequest>()
}

/// What the cache holds now, for the master's memory snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GlobalFrameCacheStats {
    pub frames: usize,
    pub held_bytes: usize,
    pub budget_bytes: usize,
}

#[derive(Default)]
struct GlobalFrameCache {
    enabled: bool,
    generation: u64,
    /// Frame and its held size, which is what `bytes` sums.
    frames: BTreeMap<u64, (Arc<global::GlobalFrame>, usize)>,
    bytes: usize,
    max_bytes: Option<usize>,
    /// Since when the byte budget, not the frame bound, sets what stays.
    binding_since: Option<std::time::Instant>,
}

impl GlobalFrameCache {
    fn publish(&mut self, frame: Arc<global::GlobalFrame>) {
        self.generation = self.generation.wrapping_add(1);
        let frame = self.with_held_requests(frame);
        self.insert(frame);
    }

    /// `frame`, with the bundles the cache holds for it where it came
    /// without: they are those of the same `requests_root`, and a store that
    /// keeps headers only has them nowhere else.
    fn with_held_requests(&self, frame: Arc<global::GlobalFrame>) -> Arc<global::GlobalFrame> {
        if !lacks_its_requests(&frame) {
            return frame;
        }
        let root = |f: &global::GlobalFrame| f.header.as_ref().map(|h| h.requests_root.clone());
        let held = frame
            .header
            .as_ref()
            .and_then(|h| self.frames.get(&h.frame_number))
            .map(|(held, _)| held)
            .filter(|held| !held.requests.is_empty() && root(held) == root(&frame));
        match held {
            Some(held) => Arc::new(global::GlobalFrame {
                header: frame.header.clone(),
                requests: held.requests.clone(),
            }),
            None => frame,
        }
    }

    fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.frames.clear();
        self.bytes = 0;
    }

    /// An upsert can leave stored request rows beyond its supplied body.
    /// Let the next reader fill this height from the complete durable frame.
    fn invalidate_height(&mut self, height: u64) {
        self.generation = self.generation.wrapping_add(1);
        if let Some((_, size)) = self.frames.remove(&height) {
            self.bytes -= size;
        }
    }

    fn get(&self, frame_number: u64) -> Option<Arc<global::GlobalFrame>> {
        self.frames
            .get(&frame_number)
            .map(|(frame, _)| frame.clone())
    }

    fn budget(&self) -> usize {
        self.max_bytes.unwrap_or(GLOBAL_FRAME_CACHE_MAX_BYTES)
    }

    /// Whether a frame read from the store would stay once inserted: while
    /// the budget binds, only frames newer than the oldest one held do.
    fn admits(&self, frame_number: u64) -> bool {
        (self.binding_since.is_none() && self.frames.len() < GLOBAL_FRAME_CACHE_CAPACITY)
            || self
                .frames
                .first_key_value()
                .is_none_or(|(oldest, _)| frame_number > *oldest)
    }

    fn insert(&mut self, frame: Arc<global::GlobalFrame>) {
        if !self.enabled {
            return;
        }
        let Some(header) = frame.header.as_ref() else {
            return;
        };
        let frame_number = header.frame_number;
        let size = held_size(&frame);
        if let Some((_, replaced)) = self.frames.insert(frame_number, (frame, size)) {
            self.bytes -= replaced;
        }
        self.bytes += size;
        let budget = self.budget();
        let mut by_bytes = false;
        while self.frames.len() > GLOBAL_FRAME_CACHE_CAPACITY
            || (self.bytes > budget && self.frames.len() > 1)
        {
            by_bytes |= self.frames.len() <= GLOBAL_FRAME_CACHE_CAPACITY;
            if let Some((_, (_, evicted))) = self.frames.pop_first() {
                self.bytes -= evicted;
            }
        }
        self.note_binding(by_bytes || self.bytes > budget, frame_number, size);
    }

    /// Log when the byte budget starts to set what stays and when it stops:
    /// once the frame bound takes over again, or the cache falls to half
    /// its budget (after an invalidation), so a run of frames near the
    /// budget does not flap.
    fn note_binding(&mut self, binds: bool, frame_number: u64, size: usize) {
        let budget = self.budget();
        match self.binding_since {
            None if binds => {
                self.binding_since = Some(std::time::Instant::now());
                tracing::info!(
                    scope = "this node",
                    frames = self.frames.len(),
                    oldest = self.frames.first_key_value().map(|(n, _)| *n),
                    frame = frame_number,
                    frame_kib = size >> 10,
                    held_mb = self.bytes >> 20,
                    budget_mb = budget >> 20,
                    "GLOBAL frame cache byte budget binding: recent frames are large, so \
                     fewer than 720 stay in memory and older ones are read from the \
                     store. Expected while GLOBAL frames carry large requests; no action \
                     needed (QUIL_GLOBAL_FRAME_CACHE_MB sets the budget)"
                );
            }
            Some(since)
                if !binds
                    && (self.frames.len() >= GLOBAL_FRAME_CACHE_CAPACITY
                        || self.bytes <= budget / 2) =>
            {
                self.binding_since = None;
                tracing::info!(
                    scope = "this node",
                    frames = self.frames.len(),
                    held_mb = self.bytes >> 20,
                    budget_mb = budget >> 20,
                    binding_secs = since.elapsed().as_secs(),
                    "GLOBAL frame cache byte budget no longer binding: the frames held \
                     fit within it again"
                );
            }
            _ => {}
        }
    }
}

#[derive(Default)]
struct GlobalFrameMemory {
    cache: RwLock<GlobalFrameCache>,
    duplicate_writes: std::sync::atomic::AtomicU64,
    // Cache hits take neither lock. Separate heights can load concurrently;
    // generations prevent a fill racing a commit/reset from caching old data.
    loads: [Mutex<()>; 32],
    writes: Mutex<()>,
    writer_hold: Mutex<WriterHoldLog>,
    /// Heights whose record did not read after
    /// [`RocksClockStore::fill_global_frame`] replaced it.
    unrepaired: Mutex<std::collections::BTreeSet<u64>>,
    /// Whether a request prune pass since this store opened has reclaimed
    /// what a store that strips GLOBAL requests still held of them.
    backlog_reclaimed: std::sync::atomic::AtomicBool,
    /// The dead bytes in blob files at the last request prune pass, while
    /// it has RocksDB collect them; `None` while it does not.
    blob_garbage_collecting: Mutex<Option<u64>>,
    /// What holds back a request prune pass's rewrite of the store.
    rewrite_wait: Mutex<retention::RewriteWait>,
    #[cfg(test)]
    rewrite_test: Mutex<retention::RewriteTest>,
}

/// A hold of the GLOBAL frame writer lock this long is reported, as it stalls
/// every other GLOBAL frame store: past a worker thread's 6 s budget, with a
/// margin below it.
const LONG_WRITER_HOLD: std::time::Duration = std::time::Duration::from_secs(5);

/// How often long writer holds are reported, as one line.
const WRITER_HOLD_REPORT_EVERY: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Who holds the GLOBAL frame writer lock, and the long holds since the last
/// report, per holder: its count, total and longest.
#[derive(Default)]
struct WriterHoldLog {
    current: Option<(&'static str, std::time::Instant)>,
    long: BTreeMap<&'static str, (u64, std::time::Duration, std::time::Duration)>,
    reported: Option<std::time::Instant>,
}

impl WriterHoldLog {
    /// `holder` released the lock after `held`, at `now`. The report due
    /// now, if one is: the first long hold at once, then at most every
    /// [`WRITER_HOLD_REPORT_EVERY`].
    fn released(
        &mut self,
        holder: &'static str,
        held: std::time::Duration,
        now: std::time::Instant,
    ) -> Option<String> {
        self.current = None;
        if held >= LONG_WRITER_HOLD {
            let entry = self.long.entry(holder).or_default();
            entry.0 += 1;
            entry.1 += held;
            entry.2 = entry.2.max(held);
        }
        if self.long.is_empty()
            || self.reported.is_some_and(|reported| {
                now.saturating_duration_since(reported) < WRITER_HOLD_REPORT_EVERY
            })
        {
            return None;
        }
        self.reported = Some(now);
        Some(
            std::mem::take(&mut self.long)
                .into_iter()
                .map(|(name, (count, total, longest))| {
                    format!(
                        "{name}: {count} holds, {}s in all, longest {}s",
                        total.as_secs(),
                        longest.as_secs()
                    )
                })
                .collect::<Vec<_>>()
                .join("; "),
        )
    }
}

/// The GLOBAL frame writer lock, held by a named writer.
struct WriterHold<'a> {
    memory: &'a GlobalFrameMemory,
    holder: &'static str,
    since: std::time::Instant,
    _writes: MutexGuard<'a, ()>,
}

impl Drop for WriterHold<'_> {
    fn drop(&mut self) {
        let now = std::time::Instant::now();
        let held = now.saturating_duration_since(self.since);
        let report = self
            .memory
            .writer_hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .released(self.holder, held, now);
        if let Some(holders) = report {
            tracing::warn!(holders = %holders, bound_secs = LONG_WRITER_HOLD.as_secs(),
                scope = "this node",
                action = "every other GLOBAL frame store waits while one of these holds the lock: compare the 'store latency' line's fsync_probe_ms and max_write_ms; slow there is this node's disk, fast there means the named holder's own work: report this line",
                "GLOBAL frame writer lock held for seconds");
        }
    }
}

// Each lock is tried first: only a contended wait is marked, so that a
// blocked master task or worker thread names the lock it waits for.
impl GlobalFrameMemory {
    fn read_cache(&self) -> RwLockReadGuard<'_, GlobalFrameCache> {
        if let Ok(cache) = self.cache.try_read() {
            return cache;
        }
        let _wait = thread_probe::section(Section::ClockCacheWait);
        self.cache.read().unwrap()
    }

    fn write_cache(&self) -> RwLockWriteGuard<'_, GlobalFrameCache> {
        if let Ok(cache) = self.cache.try_write() {
            return cache;
        }
        let _wait = thread_probe::section(Section::ClockCacheWait);
        self.cache.write().unwrap()
    }

    /// Take the writer lock as `holder`, the name reports give it. A wait
    /// names who holds it now in what a blocked master task reports.
    fn lock_writes(&self, holder: &'static str) -> WriterHold<'_> {
        let writes = match self.writes.try_lock() {
            Ok(writes) => writes,
            Err(_) => {
                let _wait = thread_probe::section(Section::ClockWriterWait);
                let _holder = self
                    .writer_hold
                    .lock()
                    .unwrap()
                    .current
                    .map(|(name, since)| {
                        thread_probe::detail(format_args!(
                            "held by {name} since {}s ago",
                            since.elapsed().as_secs()
                        ))
                    });
                self.writes.lock().unwrap()
            }
        };
        self.hold_writes(writes, holder)
    }

    /// Record `holder` as holding the writer lock from now.
    fn hold_writes<'a>(
        &'a self,
        writes: MutexGuard<'a, ()>,
        holder: &'static str,
    ) -> WriterHold<'a> {
        let since = std::time::Instant::now();
        self.writer_hold.lock().unwrap().current = Some((holder, since));
        WriterHold {
            memory: self,
            holder,
            since,
            _writes: writes,
        }
    }

    fn lock_load(&self, frame_number: u64) -> MutexGuard<'_, ()> {
        let load = &self.loads[(frame_number % 32) as usize];
        if let Ok(held) = load.try_lock() {
            return held;
        }
        let _wait = thread_probe::section(Section::ClockLoadWait);
        load.lock().unwrap()
    }
}

/// RocksDB-backed clock/frame store.
pub struct RocksClockStore {
    db: quil_forest::CoordinatedDb,
    global_memory: Arc<GlobalFrameMemory>,
}

/// Keeps the GLOBAL frame writers out of an execution publication. Readers of
/// the cache go on until its commit is done.
struct ClockPublication<'a> {
    memory: &'a GlobalFrameMemory,
    _writes: WriterHold<'a>,
}

impl store::ExecutionPublicationObserver for ClockPublication<'_> {
    /// The frame is stored, so this cannot give up: it waits for the readers,
    /// who only copy from the cache, and empties a cache left half changed.
    fn adopt(&mut self) {
        quil_types::lock_wait::write("GLOBAL frame cache", &self.memory.cache)
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .invalidate();
        self.memory.cache.clear_poison();
    }
}

/// An end of the stored GLOBAL frames.
#[derive(Clone, Copy, Debug)]
enum GlobalEnd {
    Latest,
    Earliest,
}

impl GlobalEnd {
    /// The key of the frame number at this end.
    fn index(self) -> Vec<u8> {
        match self {
            Self::Latest => encoding::clock_global_latest_index(),
            Self::Earliest => encoding::clock_global_earliest_index(),
        }
    }
}

impl RocksClockStore {
    pub fn new(db: quil_forest::CoordinatedDb) -> Self {
        Self {
            db,
            global_memory: Arc::new(GlobalFrameMemory::default()),
        }
    }

    /// The database this store reads.
    pub fn database(&self) -> &quil_forest::CoordinatedDb {
        &self.db
    }

    /// Store GLOBAL frames from here on as their headers alone: every frame
    /// that arrives stays whole in the frame cache, its request bundles are
    /// never written. For a node that neither executes GLOBAL frames nor
    /// serves their history. Call before its first frame write.
    ///
    /// Each write moves the request-retention boundary
    /// ([`Self::global_requests_retained_from`]) past its frame, so what the
    /// store holds reads as it does after a request prune: an older build or
    /// a later start without this keeps bodies from the boundary up again.
    pub fn strip_global_requests(&self) {
        self.db.strip_global_requests();
    }

    /// Whether this store strips GLOBAL request bundles.
    pub fn strips_global_requests(&self) -> bool {
        self.db.strips_global_requests()
    }

    /// Whether this store keeps the GLOBAL frame at `height` as its header
    /// alone: it strips request bundles and committee sessions govern there.
    pub fn strips_at(&self, height: u64) -> bool {
        strips_requests_at(self.strips_global_requests(), height)
    }

    /// Whether the header is all this store holds of the frame at `height`:
    /// it is below the request-retention boundary. No where that does not
    /// read: both callers then store the frame they have again.
    fn keeps_header_alone_at(&self, height: u64) -> bool {
        matches!(self.global_requests_boundary(), Ok(Some(from)) if height < from)
    }

    /// Whether `stored`, read from this store, is `frame` as far as the
    /// store keeps it.
    fn reads_as(&self, stored: &global::GlobalFrame, frame: &global::GlobalFrame) -> bool {
        stored == frame
            || (stored.header == frame.header
                && frame
                    .header
                    .as_ref()
                    .is_some_and(|h| self.keeps_header_alone_at(h.frame_number)))
    }

    /// Cap the frame cache at `GLOBAL_FRAME_CACHE_MAX_BYTES` on an archive,
    /// which serves frame history to every node, else at
    /// `REGULAR_GLOBAL_FRAME_CACHE_MAX_BYTES`; `QUIL_GLOBAL_FRAME_CACHE_MB`
    /// overrides either. Call before [`Self::warm_global_frame_cache`].
    /// Returns the budget in bytes.
    pub fn set_global_frame_cache_budget(&self, archive: bool) -> usize {
        let default = if archive {
            GLOBAL_FRAME_CACHE_MAX_BYTES
        } else {
            REGULAR_GLOBAL_FRAME_CACHE_MAX_BYTES
        };
        let budget = std::env::var("QUIL_GLOBAL_FRAME_CACHE_MB")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map_or(default, |mb| mb.saturating_mul(1024 * 1024));
        let _writes = self.global_memory.lock_writes("GLOBAL frame cache setup");
        self.global_memory.write_cache().max_bytes = Some(budget);
        budget
    }

    /// Frames and bytes the cache holds, and its byte budget.
    pub fn global_frame_cache_stats(&self) -> GlobalFrameCacheStats {
        let cache = self.global_memory.read_cache();
        GlobalFrameCacheStats {
            frames: cache.frames.len(),
            held_bytes: cache.bytes,
            budget_bytes: cache.budget(),
        }
    }

    /// Enable frame retention and restore up to the latest 720 stored frames,
    /// as many as the byte budget keeps.
    /// Run on a blocking worker at startup. Live commits populate the same
    /// cache; candidates and aborted transactions never enter it.
    pub fn warm_global_frame_cache(&self) -> Result<usize> {
        {
            let _writes = self.global_memory.lock_writes("GLOBAL frame cache setup");
            self.global_memory.write_cache().enabled = true;
        }
        let Some(head) = self.get_latest_frame_number() else {
            return Ok(0);
        };
        // Walk stored headers rather than assuming contiguous heights: a node
        // recovering a gap should still restore 720 frames when available.
        let mut numbers = Vec::with_capacity(GLOBAL_FRAME_CACHE_CAPACITY);
        {
            let mut it = self.db.raw_iterator();
            it.seek_for_prev(encoding::clock_global_frame_key(head));
            while it.valid() && numbers.len() < GLOBAL_FRAME_CACHE_CAPACITY {
                let Some(key) = it.key() else { break };
                if key.len() != 10
                    || !key.starts_with(&[encoding::CLOCK_FRAME, encoding::CLOCK_GLOBAL_FRAME])
                {
                    break;
                }
                numbers.push(u64::from_be_bytes(key[2..10].try_into().unwrap()));
                it.prev();
            }
            it.status().map_err(|e| QuilError::Store(e.to_string()))?;
        }
        for n in numbers {
            // Descending: once the budget keeps no older frame, stop reading.
            if !self.global_memory.read_cache().admits(n) {
                break;
            }
            match self.get_global_frame(n) {
                Ok(_) | Err(QuilError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(self.global_memory.read_cache().frames.len())
    }

    // ---------------------------------------------------------------
    // Global frames
    // ---------------------------------------------------------------

    /// Get a global frame by frame number.
    pub fn get_global_frame(&self, frame_number: u64) -> Result<global::GlobalFrame> {
        let (enabled, cached) = {
            let cache = self.global_memory.read_cache();
            (cache.enabled, cache.get(frame_number))
        };
        if !enabled {
            return self.read_global_frame(frame_number);
        }
        if let Some(frame) = cached {
            return Ok((*frame).clone());
        }
        let _load = self.global_memory.lock_load(frame_number);
        let (generation, cached, admits) = {
            let cache = self.global_memory.read_cache();
            (
                cache.generation,
                cache.get(frame_number),
                cache.admits(frame_number),
            )
        };
        if let Some(frame) = cached {
            return Ok((*frame).clone());
        }
        // A miss reads the store, which holds every frame the cache dropped.
        let frame = self.read_global_frame(frame_number)?;
        // An older frame than the cache keeps would be evicted at once.
        if !admits {
            return Ok(frame);
        }
        // Only writers change the cache. One at work now may take as long as
        // the disk, and its commit can end this generation: leave the frame
        // uncached rather than wait.
        if let Ok(_writes) = self.global_memory.writes.try_lock() {
            let cached = Arc::new(frame.clone());
            let mut cache = self.global_memory.write_cache();
            if cache.generation == generation {
                cache.insert(cached);
            }
        }
        Ok(frame)
    }

    /// Whether the canonical record at `frame`'s height already holds its
    /// block: the frame itself, or the same header and requests under
    /// another finalization certificate while the stored record carries one
    /// that `verified` accepts. Each committee member aggregates its own
    /// certificate of a block and any of them authenticates it, so storing
    /// another changes no state; it only advances the store's sequence under
    /// an in-flight atomic GLOBAL execution, which then falls back and
    /// executes again. A record stored without checking its certificate (no
    /// committee known then, or a legacy signature) is not held, so a later
    /// copy still replaces it. Below the request-retention boundary the
    /// header, which commits to the requests, is the whole record and is all
    /// that is compared. `verified` sees the stored header only.
    pub fn holds_global_block(
        &self,
        frame: &global::GlobalFrame,
        verified: impl FnOnce(&global::GlobalFrameHeader) -> bool,
    ) -> bool {
        let Some(header) = frame.header.as_ref() else {
            return false;
        };
        let Ok(stored) = self.get_global_frame(header.frame_number) else {
            return false;
        };
        if self.reads_as(&stored, frame) {
            return true;
        }
        let Some(stored_header) = stored.header.as_ref() else {
            return false;
        };
        let certified = stored_header
            .public_key_signature_bls48581
            .as_ref()
            .is_some_and(|s| !s.signature.is_empty());
        let uncertified = |h: &global::GlobalFrameHeader| global::GlobalFrameHeader {
            public_key_signature_bls48581: None,
            ..h.clone()
        };
        certified
            && (stored.requests == frame.requests
                || self.keeps_header_alone_at(header.frame_number))
            && uncertified(stored_header) == uncertified(header)
            && verified(stored_header)
    }

    /// The canonical global frame's header alone: from the frame cache when
    /// it holds the frame, else the header key, else a header kept apart
    /// (one whose frame's body this store never received), never its
    /// request bundles.
    pub fn get_global_frame_header(&self, frame_number: u64) -> Result<global::GlobalFrameHeader> {
        if let Some(header) = self.cached_global_header(frame_number) {
            return Ok(header);
        }
        let read = |key: Vec<u8>| {
            self.db
                .get(key)
                .map_err(|e| QuilError::Store(e.to_string()))
        };
        let header_bytes = match read(encoding::clock_global_frame_key(frame_number))? {
            Some(bytes) => bytes,
            None => read(encoding::clock_global_frame_header_only_key(frame_number))?.ok_or_else(
                || QuilError::NotFound(format!("global frame {} not found", frame_number)),
            )?,
        };
        global::GlobalFrameHeader::decode(header_bytes.as_slice())
            .map_err(|e| QuilError::Serialization(e.to_string()))
    }

    fn read_global_frame(&self, frame_number: u64) -> Result<global::GlobalFrame> {
        // Read header
        let header_key = encoding::clock_global_frame_key(frame_number);
        let snapshot = self.db.snapshot();
        let header_bytes = snapshot
            .get(&header_key)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| {
                QuilError::NotFound(format!("global frame {} not found", frame_number))
            })?;

        let header = global::GlobalFrameHeader::decode(header_bytes.as_slice())
            .map_err(|e| QuilError::Serialization(e.to_string()))?;

        // Read requests
        let requests = self.read_frame_requests(&snapshot, frame_number)?;

        Ok(global::GlobalFrame {
            header: Some(header),
            requests,
        })
    }

    /// Store a global frame via a `RocksClockTxn` batch — grouping
    /// header + all request keys + latest/earliest indices into a
    /// single atomic Rocks write. Mirrors Go's batched
    /// `PutGlobalClockFrame`. Falls back to direct writes for
    /// transactions without a clock batch (including the consensus no-op transaction).
    #[track_caller]
    pub fn put_global_frame_via_txn(
        &self,
        frame: &global::GlobalFrame,
        txn: &dyn store::Transaction,
    ) -> std::result::Result<(), StoreFrameError> {
        self.put_global_frame(frame, txn.as_any().is::<RocksClockTxn>().then_some(txn))
    }

    /// Store `header`, which its caller authenticated and found final, as the
    /// whole record of its GLOBAL frame. A store that strips request bundles
    /// keeps no more than this of a frame that arrives whole, so the header
    /// alone moves the head as that frame does. Where this store keeps the
    /// bundles the header is held apart from the record and the answer is
    /// [`StoreFrameError::HeaderOnly`].
    #[track_caller]
    pub fn put_final_global_header(
        &self,
        header: &global::GlobalFrameHeader,
    ) -> std::result::Result<(), StoreFrameError> {
        let frame = global::GlobalFrame {
            header: Some(header.clone()),
            requests: Vec::new(),
        };
        let header = Self::storable_header(&frame)?;
        if !self.strips_at(header.frame_number) {
            self.put_global_header_apart(header)?;
            return Err(StoreFrameError::HeaderOnly);
        }
        Ok(self.put_global_record(&frame, header.frame_number, &header.encode_to_vec())?)
    }

    /// Write `frame` as the canonical record of `height` in a commit of its
    /// own, past a damaged neighbour if the height is new.
    #[track_caller]
    fn put_global_record(
        &self,
        frame: &global::GlobalFrame,
        height: u64,
        header: &[u8],
    ) -> Result<()> {
        match self.put_standalone_global_frame(frame, height, header) {
            Err(QuilError::Store(error)) if self.is_new_beside_damage(height, &error) => {
                self.replace_global_frame(frame)
            }
            stored => stored,
        }
    }

    /// Store a global frame.
    ///
    /// When called with a caller-supplied `RocksClockTxn`, writes are
    /// staged into that batch (letting the caller group frame + QC +
    /// other writes into a single atomic commit — see Go's
    /// `addCertifiedState`). When called with `None`, a local batch
    /// is used so the 2+N+2 keys (header, N requests, latest index,
    /// earliest index) still land in one atomic Rocks write.
    ///
    /// Success means that the whole record was stored: a frame without the
    /// requests its header commits to is [`StoreFrameError::HeaderOnly`].
    #[track_caller]
    pub fn put_global_frame(
        &self,
        frame: &global::GlobalFrame,
        txn: Option<&dyn store::Transaction>,
    ) -> std::result::Result<(), StoreFrameError> {
        let header = Self::storable_header(frame)?;
        let frame_number = header.frame_number;
        if self.lacks_kept_body(frame)? {
            self.put_global_header_apart(header)?;
            return Err(StoreFrameError::HeaderOnly);
        }
        let header_bytes = header.encode_to_vec();
        let Some(t) = txn else {
            return Ok(self.put_global_record(frame, frame_number, &header_bytes)?);
        };
        let header_key = encoding::clock_global_frame_key(frame_number);

        // Pre-compute all writes.
        let mut ends = Vec::with_capacity(2);
        for end in [GlobalEnd::Latest, GlobalEnd::Earliest] {
            let key = end.index();
            if let Some(number) = self.global_end_after(end, self.db.get(&key), frame_number)? {
                ends.push((key, number.to_be_bytes()));
            }
        }

        // If the caller provided a RocksClockTxn, stage into it so the
        // whole frame + any sibling writes (QC, certified state, etc.)
        // commit atomically as one batch.
        let apart = self.header_apart_key(frame_number)?;
        let strip = self.strips_at(frame_number);
        if let Some(rt) = t.as_any().downcast_ref::<RocksClockTxn>() {
            let mut batch = rt.batch.lock().unwrap();
            if let Some(apart) = &apart {
                batch.delete(apart);
            }
            batch.put(&header_key, &header_bytes);
            if strip {
                batch.delete_range(
                    encoding::clock_global_frame_request_key(frame_number, 0),
                    Self::request_rows_end(frame_number),
                );
                // The boundary joins the batch at its commit, under the
                // writer lock: another writer may move it until then.
                rt.requests_stripped_below.fetch_max(
                    frame_number.saturating_add(1),
                    std::sync::atomic::Ordering::Relaxed,
                );
            } else {
                for (i, request) in frame.requests.iter().enumerate() {
                    let req_key = encoding::clock_global_frame_request_key(frame_number, i as u16);
                    batch.put(&req_key, request.encode_to_vec());
                }
            }
            for (key, number) in &ends {
                batch.put(key, number);
            }
            rt.global_frames
                .lock()
                .unwrap()
                .push((self.global_memory.clone(), Arc::new(frame.clone())));
            return Ok(());
        }
        // Non-Rocks txn (test stub). Fall through to the `set`
        // interface — this preserves the old behavior for test
        // impls while still being self-atomic on real DBs.
        if let Some(apart) = &apart {
            t.delete(apart)?;
        }
        t.set(&header_key, &header_bytes)?;
        if strip {
            t.delete_range(
                &encoding::clock_global_frame_request_key(frame_number, 0),
                &Self::request_rows_end(frame_number),
            )?;
            let retained = encoding::clock_global_requests_retained_index();
            if let Some(from) = Self::raised_boundary(self.read_u64_index(&retained)?, frame_number)
            {
                t.set(&retained, &from.to_be_bytes())?;
            }
        } else {
            for (i, request) in frame.requests.iter().enumerate() {
                let req_key = encoding::clock_global_frame_request_key(frame_number, i as u16);
                t.set(&req_key, &request.encode_to_vec())?;
            }
        }
        for (key, number) in &ends {
            t.set(key, number)?;
        }
        Ok(())
    }

    /// Store `frame`, whole and checked by the caller, where its record is
    /// missing or does not read. An upsert reads the stored request rows and
    /// keeps those beyond the frame's own, so damaged ones would outlive it:
    /// the record is replaced instead. One that reads is upserted.
    ///
    /// Success means that the record reads. Where it still does not, as a
    /// damaged table block can hold rows of its neighbours too, the height is
    /// kept for [`Self::unrepaired_global_frame`]. A frame without the
    /// requests its header commits to fills nothing
    /// ([`StoreFrameError::HeaderOnly`]).
    pub fn fill_global_frame(
        &self,
        frame: &global::GlobalFrame,
    ) -> std::result::Result<(), StoreFrameError> {
        let header = Self::storable_header(frame)?;
        if self.lacks_kept_body(frame)? {
            self.put_global_header_apart(header)?;
            return Err(StoreFrameError::HeaderOnly);
        }
        let height = header.frame_number;
        match self.read_global_frame(height) {
            Ok(_) => return self.put_global_frame(frame, None),
            // Request rows can outlive their header.
            Err(QuilError::NotFound(_)) => {
                if self.put_global_frame(frame, None).is_ok()
                    && self
                        .read_global_frame(height)
                        .is_ok_and(|stored| self.reads_as(&stored, frame))
                {
                    return Ok(());
                }
            }
            Err(_) => {}
        }
        self.replace_global_frame(frame)?;
        let read = self.read_global_frame(height);
        let mut unrepaired = self.global_memory.unrepaired.lock().unwrap();
        match read {
            Ok(_) => {
                unrepaired.remove(&height);
                Ok(())
            }
            Err(error) => {
                unrepaired.insert(height);
                Err(StoreFrameError::Store(QuilError::Store(format!(
                    "the record of GLOBAL frame {height} was replaced and still does not read: \
                     {error}"
                ))))
            }
        }
    }

    /// The lowest GLOBAL frame from `from` up whose record
    /// [`Self::fill_global_frame`] replaced and that still does not read, and
    /// why: another fill will not help.
    pub fn unrepaired_global_frame(&self, from: u64) -> Option<(u64, QuilError)> {
        let mut unrepaired = self.global_memory.unrepaired.lock().unwrap();
        while let Some(&height) = unrepaired.range(from..).next() {
            match self.read_global_frame(height) {
                Err(error) if !matches!(error, QuilError::NotFound(_)) => {
                    return Some((height, error));
                }
                _ => unrepaired.remove(&height),
            };
        }
        None
    }

    /// Replace all that is stored of `frame`'s record, its header and every
    /// request row of its height, in one write that reads none of it. The
    /// caller has checked that `frame` is the one of its height and whole.
    pub fn replace_global_frame(&self, frame: &global::GlobalFrame) -> Result<()> {
        let header = Self::storable_header(frame)?;
        let height = header.frame_number;
        let _writes = self.global_memory.lock_writes("GLOBAL frame replacement");
        let mut batch = rocksdb::WriteBatch::default();
        batch.delete_range(
            encoding::clock_global_frame_request_key(height, 0),
            Self::request_rows_end(height),
        );
        if self.strips_at(height) {
            // Read or fail: a boundary lowered here would have the records
            // above it read as whole.
            let retained = encoding::clock_global_requests_retained_index();
            if let Some(from) = Self::raised_boundary(self.read_u64_index(&retained)?, height) {
                batch.put(retained, from.to_be_bytes());
            }
        } else {
            for (i, request) in frame.requests.iter().enumerate() {
                let key = encoding::clock_global_frame_request_key(height, i as u16);
                batch.put(key, request.encode_to_vec());
            }
        }
        batch.put(
            encoding::clock_global_frame_key(height),
            header.encode_to_vec(),
        );
        batch.delete(encoding::clock_global_frame_header_only_key(height));
        // An index that does not read stays as it is.
        for end in [GlobalEnd::Latest, GlobalEnd::Earliest] {
            let key = end.index();
            if let Ok(Some(number)) = self.global_end_after(end, self.db.get(&key), height) {
                batch.put(key, number.to_be_bytes());
            }
        }
        self.db
            .lock_writes()
            .and_then(|mut guard| guard.write_global_frame(batch, height))
            .map_err(|e| QuilError::Store(e.to_string()))?;
        self.global_memory.write_cache().invalidate_height(height);
        Ok(())
    }

    /// Whether `error`, of storing the frame at `height`, is damage on disk
    /// next to a frame that has no record yet. The scan for its request rows
    /// then met the block of another key, an index of the frames say, and
    /// would at every attempt; there is no row of its own to keep.
    fn is_new_beside_damage(&self, height: u64, error: &str) -> bool {
        let record = || self.db.get(encoding::clock_global_frame_key(height));
        let new = self.db.read_damage(error) && matches!(record(), Ok(None));
        static SAID: std::sync::Once = std::sync::Once::new();
        if new {
            SAID.call_once(|| {
                tracing::warn!(
                    height,
                    error,
                    scope = "this node",
                    action = "none: the frame is stored without reading that block; if it repeats after a restart, \
                              check this node's disk",
                    "a table block next to a new GLOBAL frame's records is damaged (said once)"
                );
            });
        }
        new
    }

    /// The request-retention boundary to record with the header alone of the
    /// frame at `height`, where `stored` is not past it already.
    fn raised_boundary(stored: Option<u64>, height: u64) -> Option<u64> {
        let from = height.saturating_add(1);
        stored.is_none_or(|stored| stored < from).then_some(from)
    }

    /// `frame`'s header, if its record can be stored.
    fn storable_header(frame: &global::GlobalFrame) -> Result<&global::GlobalFrameHeader> {
        let header = frame
            .header
            .as_ref()
            .ok_or_else(|| QuilError::InvalidArgument("frame has no header".into()))?;
        if frame.requests.len() > usize::from(u16::MAX) + 1 {
            return Err(QuilError::InvalidArgument(
                "too many GLOBAL request bundles".into(),
            ));
        }
        Ok(header)
    }

    /// Whether `frame` lacks a body this store keeps: it
    /// [`lacks_its_requests`] at a height where the store keeps bodies: from
    /// the request-retention boundary up, or at every height without one. Only a writer that
    /// never received the bundles stores such a frame. A body only partly
    /// present is the frame validators' to refuse: the store cannot
    /// recompute the root.
    fn lacks_kept_body(&self, frame: &global::GlobalFrame) -> Result<bool> {
        let Some(header) = frame.header.as_ref().filter(|_| lacks_its_requests(frame)) else {
            return Ok(false);
        };
        // A damaged boundary counts as none: the header is kept apart, which
        // claims no body.
        Ok(self
            .requests_boundary_to_write()?
            .is_none_or(|from| header.frame_number >= from))
    }

    /// Keep `header`, of a frame whose body this store keeps but never
    /// received, apart from the frame records: header reads find it, while
    /// whole-frame reads, the record-gap scan and peers do not, so a
    /// backfill still fetches the frame. A record already stored at its
    /// height stays as it is. The write touches only the header-only
    /// family, so only an execution plan that read that family, for a frame
    /// with no record, goes stale.
    fn put_global_header_apart(&self, header: &global::GlobalFrameHeader) -> Result<()> {
        let height = header.frame_number;
        let _writes = self.global_memory.lock_writes("GLOBAL header kept apart");
        let stored = self
            .db
            .get(encoding::clock_global_frame_key(height))
            .map_err(|e| QuilError::Store(e.to_string()))?;
        if stored.is_some() {
            return Ok(());
        }
        let mut batch = quil_forest::DisjointBatch::new(encoding::GLOBAL_HEADER_ONLY_PREFIXES);
        batch
            .put(
                encoding::clock_global_frame_header_only_key(height),
                header.encode_to_vec(),
            )
            .map_err(|e| QuilError::Store(e.to_string()))?;
        self.db
            .write_disjoint(batch, &rocksdb::WriteOptions::default())
            .map_err(|e| QuilError::Store(e.to_string()))?;
        tracing::debug!(
            frame = height,
            "kept a GLOBAL header apart: its frame's body is not held"
        );
        Ok(())
    }

    /// The key of the header kept apart at `height`, if one is.
    fn header_apart_key(&self, height: u64) -> Result<Option<Vec<u8>>> {
        let key = encoding::clock_global_frame_header_only_key(height);
        let held = self
            .db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?;
        Ok(held.map(|_| key))
    }

    /// Record that this store keeps no GLOBAL request body at any height,
    /// as a standalone worker's store does, which holds the GLOBAL headers
    /// its worker reads: its request-retention boundary is set above every
    /// frame, so a header stored there is the frame's record and every
    /// reader that would hand a frame on refuses it. A boundary the
    /// request pruner recorded (a worker store written before the mark
    /// existed) is raised, and the bodies still held go in the same write.
    /// For a caller that does not know whose store this is: refused for an
    /// unmarked store with a GLOBAL materialization cursor, which may be one
    /// that executes GLOBAL frames and keeps their bodies. A worker's open
    /// uses [`Self::keep_worker_global_headers_only`].
    pub fn keep_global_headers_only(&self) -> Result<()> {
        let _writes = self.global_memory.lock_writes("GLOBAL headers-only mark");
        if self.requests_boundary_to_write()? == Some(u64::MAX) {
            return Ok(());
        }
        // A cursor that does not read is no mark's leave to delete bodies.
        if let Some(cursor) = self.global_materialized_cursor()? {
            return Err(QuilError::InvalidArgument(format!(
                "this store executes GLOBAL frames (materialized to {cursor})"
            )));
        }
        self.mark_global_headers_only()
    }

    /// [`Self::keep_global_headers_only`] for a store the caller knows to be
    /// a standalone worker's, never a master's: the bodies it holds go. Such
    /// a store executes no GLOBAL frame, yet can hold a GLOBAL
    /// materialization cursor: `--migrate-db` seeds one, and the worker
    /// records one at each GLOBAL root it verified. The cursor stays, as
    /// committee session reads need it.
    pub fn keep_worker_global_headers_only(&self) -> Result<()> {
        let _writes = self.global_memory.lock_writes("GLOBAL headers-only mark");
        if self.requests_boundary_to_write()? == Some(u64::MAX) {
            return Ok(());
        }
        self.mark_global_headers_only()
    }

    /// Delete every GLOBAL request body and set the boundary above every
    /// frame, in one write. The caller holds the GLOBAL write lock.
    fn mark_global_headers_only(&self) -> Result<()> {
        let mut batch = quil_forest::DisjointBatch::new(encoding::GLOBAL_REQUEST_PREFIXES);
        batch
            .delete_range(
                encoding::clock_global_frame_request_key(0, 0),
                encoding::clock_global_frame_request_key(u64::MAX, 0),
            )
            .map_err(|e| QuilError::Store(e.to_string()))?;
        batch
            .put(
                encoding::clock_global_requests_retained_index(),
                u64::MAX.to_be_bytes(),
            )
            .map_err(|e| QuilError::Store(e.to_string()))?;
        self.db
            .write_disjoint(batch, &rocksdb::WriteOptions::default())
            .map_err(|e| QuilError::Store(e.to_string()))?;
        // Cached frames may hold the bodies just deleted.
        self.global_memory.write_cache().invalidate();
        Ok(())
    }

    #[track_caller]
    fn put_standalone_global_frame(
        &self,
        frame: &global::GlobalFrame,
        height: u64,
        header: &[u8],
    ) -> Result<()> {
        let _writes = self.global_memory.lock_writes("GLOBAL frame store");
        let requests = (!self.strips_at(height)).then_some(frame.requests.as_slice());
        let changes = |snapshot: &rocksdb::Snapshot<'_>| {
            let latest = snapshot.get(GlobalEnd::Latest.index());
            let earliest = snapshot.get(GlobalEnd::Earliest.index());
            let latest = self.global_end_after(GlobalEnd::Latest, latest, height)?;
            let earliest = self.global_end_after(GlobalEnd::Earliest, earliest, height)?;
            Self::canonical_frame_changes(snapshot, height, [latest, earliest], header, requests)
                .map_err(|e| QuilError::Store(e.to_string()))
        };
        // Read large request bodies outside the database-wide write barrier.
        // A second store handle, publication or pruning batch may race this
        // snapshot. In that case compare the current rows under the barrier.
        let (snapshot, point) = self.db.snapshot_with_scan_point();
        let (mut batch, mut retained_requests) = changes(&snapshot)?;
        drop(snapshot);
        let mut guard = self
            .db
            .lock_writes()
            .map_err(|e| QuilError::Store(e.to_string()))?;
        if self.db.latest_sequence_number() != point.from {
            (batch, retained_requests) = changes(&self.db.snapshot())?;
        }
        let changed_keys = batch.len();
        let duplicate = changed_keys == 0;
        guard
            .write_global_frame(batch, height)
            .map_err(|e| QuilError::Store(e.to_string()))?;
        drop(guard);

        if duplicate {
            let skipped = self
                .global_memory
                .duplicate_writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            if skipped % 64 == 1 {
                tracing::info!(incoming_frame = height, caller = %std::panic::Location::caller(), skipped, retained_requests, "skipped identical canonical GLOBAL frame write");
            }
        } else {
            tracing::debug!(incoming_frame = height, caller = %std::panic::Location::caller(), changed_keys, retained_requests, "stored canonical GLOBAL frame");
        }
        let mut cache = self.global_memory.write_cache();
        if retained_requests {
            cache.invalidate_height(height);
        } else if !duplicate || (cache.enabled && cache.get(height).as_deref() != Some(frame)) {
            cache.publish(Arc::new(frame.clone()));
        }
        Ok(())
    }

    /// Diff the header (including its certificate) and supplied request rows
    /// at one sequence, with `ends`, what the latest and the earliest index
    /// change to. Omitted rows survive an upsert. Report any such rows
    /// so a partial input cannot replace a full frame in the read cache.
    ///
    /// `None` stores the header alone: any request rows of the height go, and
    /// the request-retention boundary moves past it.
    fn canonical_frame_changes(
        snapshot: &rocksdb::Snapshot<'_>,
        height: u64,
        ends: [Option<u64>; 2],
        header: &[u8],
        requests: Option<&[global::MessageBundle]>,
    ) -> std::result::Result<(rocksdb::WriteBatch, bool), rocksdb::Error> {
        let mut batch = rocksdb::WriteBatch::default();
        for (end, number) in [GlobalEnd::Latest, GlobalEnd::Earliest]
            .into_iter()
            .zip(ends)
        {
            if let Some(number) = number {
                batch.put(end.index(), number.to_be_bytes());
            }
        }
        let header_key = encoding::clock_global_frame_key(height);
        if snapshot.get_pinned(&header_key)?.as_deref() != Some(header) {
            batch.put(header_key, header);
        }
        // The whole frame replaces a header kept apart.
        let apart = encoding::clock_global_frame_header_only_key(height);
        if snapshot.get_pinned(&apart)?.is_some() {
            batch.delete(apart);
        }
        let mut rows = snapshot.raw_iterator_opt(Self::request_read_options(height));
        rows.seek_to_first();
        let Some(requests) = requests else {
            if rows.valid() {
                batch.delete_range(
                    encoding::clock_global_frame_request_key(height, 0),
                    Self::request_rows_end(height),
                );
            }
            rows.status()?;
            let boundary = encoding::clock_global_requests_retained_index();
            let stored = Self::decode_u64_index(snapshot.get(&boundary)?);
            if let Some(from) = Self::raised_boundary(stored, height) {
                batch.put(boundary, from.to_be_bytes());
            }
            return Ok((batch, false));
        };
        let mut retained = false;
        let mut encoded = Vec::new();
        for (i, request) in requests.iter().enumerate() {
            let key = encoding::clock_global_frame_request_key(height, i as u16);
            // An interleaved key of another width also survives this upsert.
            if rows.key().is_some_and(|k| k < key.as_slice()) {
                retained = true;
                rows.seek(&key);
            }
            encoded.clear();
            request
                .encode(&mut encoded)
                .expect("encoding into a Vec cannot fail");
            if rows.key() == Some(key.as_slice()) {
                if rows.value() != Some(encoded.as_slice()) {
                    batch.put(&key, &encoded);
                }
                rows.next();
            } else {
                batch.put(&key, &encoded);
            }
        }
        rows.status()?;
        Ok((batch, retained || rows.valid()))
    }

    /// Get the latest global frame.
    pub fn get_latest_global_frame(&self) -> Result<global::GlobalFrame> {
        self.get_global_frame(self.latest_global_number()?)
    }

    /// The header of [`Self::get_latest_global_frame`], without reading the
    /// frame's requests. A header kept apart, whose frame this store lacks,
    /// is not the latest frame's. `NotFound` only while no frame is stored: an
    /// index whose frame has no record is damage, not an empty clock.
    pub fn get_latest_global_frame_header(&self) -> Result<global::GlobalFrameHeader> {
        let frame_number = self.latest_global_number()?;
        if let Some(header) = self.cached_global_header(frame_number) {
            return Ok(header);
        }
        let header_bytes = self
            .db
            .get(encoding::clock_global_frame_key(frame_number))
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| {
                QuilError::Store(format!(
                    "the latest global frame {frame_number} has no record"
                ))
            })?;
        global::GlobalFrameHeader::decode(header_bytes.as_slice())
            .map_err(|e| QuilError::Serialization(e.to_string()))
    }

    /// The latest global frame's number. `NotFound` only while no frame is
    /// stored: a failed read is its own error, and so is a damaged index where
    /// no stored frame answers for it ([`Self::read_global_end`]), so a caller
    /// that takes `NotFound` for an empty clock never takes a failing one for
    /// it. The next canonical write replaces a damaged index; one that names a
    /// frame without a record stays until a higher frame is stored.
    fn latest_global_number(&self) -> Result<u64> {
        let key = GlobalEnd::Latest.index();
        match self.read_global_end(GlobalEnd::Latest, self.db.get(key))? {
            (Some(number), _) => Ok(number),
            (None, true) => Err(QuilError::NotFound("no global frames stored".into())),
            (None, false) => Err(QuilError::Store(
                "the latest global frame index is damaged and no frame is stored".into(),
            )),
        }
    }

    /// The header of the global frame `frame_number` if the cache holds it.
    fn cached_global_header(&self, frame_number: u64) -> Option<global::GlobalFrameHeader> {
        let cached = {
            let cache = self.global_memory.read_cache();
            cache.enabled.then(|| cache.get(frame_number)).flatten()
        };
        cached.and_then(|frame| frame.header.clone())
    }

    /// Get the earliest global frame.
    pub fn get_earliest_global_frame(&self) -> Result<global::GlobalFrame> {
        let key = GlobalEnd::Earliest.index();
        let (earliest, _) = self.read_global_end(GlobalEnd::Earliest, self.db.get(key))?;
        let earliest =
            earliest.ok_or_else(|| QuilError::NotFound("no global frames stored".into()))?;
        self.get_global_frame(earliest)
    }

    /// Delete global frames in a range.
    pub fn delete_global_frame_range(&self, min_frame: u64, max_frame: u64) -> Result<()> {
        let _writes = self.global_memory.lock_writes("GLOBAL frame range delete");
        let mut batch = rocksdb::WriteBatch::default();

        let start = encoding::clock_global_frame_key(min_frame);
        let end = encoding::clock_global_frame_key(max_frame + 1);
        batch.delete_range(&start, &end);

        // Also delete requests in range
        let req_start = encoding::clock_global_frame_request_key(min_frame, 0);
        let req_end = encoding::clock_global_frame_request_key(max_frame + 1, 0);
        batch.delete_range(&req_start, &req_end);
        batch.delete_range(
            encoding::clock_global_frame_header_only_key(min_frame),
            encoding::clock_global_frame_header_only_key(max_frame + 1),
        );

        self.db
            .write(batch)
            .map_err(|e| QuilError::Store(e.to_string()))?;
        let mut cache = self.global_memory.write_cache();
        cache.generation = cache.generation.wrapping_add(1);
        cache.frames.retain(|n, _| *n < min_frame || *n > max_frame);
        cache.bytes = cache.frames.values().map(|(_, size)| *size).sum();
        Ok(())
    }

    // ---------------------------------------------------------------
    // Quorum certificates
    // ---------------------------------------------------------------

    /// Store a quorum certificate.
    pub fn put_quorum_certificate(
        &self,
        qc: &global::QuorumCertificate,
        filter: &[u8],
        txn: Option<&dyn store::Transaction>,
    ) -> Result<()> {
        let key = encoding::clock_quorum_certificate_key(qc.rank, filter);
        let data = qc.encode_to_vec();
        let latest_key = encoding::clock_quorum_certificate_latest_index(filter);
        let current = self.read_u64_index_to_write(&latest_key)?;

        if let Some(txn) = txn {
            txn.set(&key, &data)?;
        } else {
            self.db
                .put(&key, &data)
                .map_err(|e| QuilError::Store(e.to_string()))?;
        }

        // Update latest index. Must use `is_none() ||` form so that
        // the very first stored QC (genesis at rank 0) actually sets
        // the index — `> unwrap_or(0)` collapses "no QC yet" to "rank
        // is 0" and silently drops the update for rank-0 genesis.
        if current.is_none() || qc.rank > current.unwrap() {
            let val = qc.rank.to_be_bytes();
            if let Some(txn) = txn {
                txn.set(&latest_key, &val)?;
            } else {
                self.db
                    .put(&latest_key, &val)
                    .map_err(|e| QuilError::Store(e.to_string()))?;
            }
        }

        Ok(())
    }

    /// Get the latest quorum certificate for a filter.
    pub fn get_latest_quorum_certificate(
        &self,
        filter: &[u8],
    ) -> Result<global::QuorumCertificate> {
        let latest_key = encoding::clock_quorum_certificate_latest_index(filter);
        let rank = self
            .read_u64_index(&latest_key)?
            .ok_or_else(|| QuilError::NotFound("no quorum certificates stored".into()))?;

        let key = encoding::clock_quorum_certificate_key(rank, filter);
        let data = self
            .db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| QuilError::NotFound(format!("QC at rank {} not found", rank)))?;

        global::QuorumCertificate::decode(data.as_slice())
            .map_err(|e| QuilError::Serialization(e.to_string()))
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    /// Highest stored global frame number, or `None` if the store is empty.
    /// A failed read is an error, which the next attempt may not meet; a
    /// damaged index is answered from the stored frames
    /// ([`Self::read_global_end`]).
    pub fn latest_frame_number(&self) -> Result<Option<u64>> {
        let key = GlobalEnd::Latest.index();
        self.read_global_end(GlobalEnd::Latest, self.db.get(key))
            .map(|(latest, _)| latest)
    }

    /// [`Self::latest_frame_number`], with a failed read as `None`: for a
    /// display or a pass that repeats, never to decide where to start.
    pub fn get_latest_frame_number(&self) -> Option<u64> {
        self.latest_frame_number().ok().flatten()
    }

    /// Lowest stored global frame number, or `None` if the store is empty or
    /// the read fails.
    pub fn get_earliest_frame_number(&self) -> Option<u64> {
        let key = GlobalEnd::Earliest.index();
        let read = self.read_global_end(GlobalEnd::Earliest, self.db.get(key));
        read.ok().and_then(|(earliest, _)| earliest)
    }

    /// The frame number at `end` of the stored GLOBAL frames, `None` where
    /// none is stored, and whether `read`, the read of its index, gave it. A
    /// failed read is an error, which the next attempt may not meet. An index
    /// in a damaged block, or one that is no number, would refuse every frame
    /// for good, as only a stored frame writes it: the stored frames answer
    /// instead, until the next one rewrites the index
    /// ([`Self::global_end_after`]).
    fn read_global_end(
        &self,
        end: GlobalEnd,
        read: std::result::Result<Option<Vec<u8>>, rocksdb::Error>,
    ) -> Result<(Option<u64>, bool)> {
        let damage = match read {
            Ok(None) => return Ok((None, true)),
            Ok(Some(value)) => {
                let bytes = value.len();
                if let Some(number) = Self::decode_u64_index(Some(value)) {
                    return Ok((Some(number), true));
                }
                format!("its value has {bytes} bytes, not 8")
            }
            Err(error) => {
                let error = error.to_string();
                if !self.db.read_damage(&error) {
                    return Err(QuilError::Store(error));
                }
                error
            }
        };
        let stored = self.outermost_global_frame_record(end)?;
        static SAID: [std::sync::Once; 2] = [std::sync::Once::new(), std::sync::Once::new()];
        SAID[end as usize].call_once(|| {
            tracing::warn!(
                index = ?end,
                ?stored,
                damage,
                scope = "this node",
                action = "none: the next stored GLOBAL frame rewrites it; if it repeats after a restart, check this \
                          node's disk",
                "an index of the stored GLOBAL frames is damaged; the frames themselves are used (said once)"
            );
        });
        Ok((stored, false))
    }

    /// The number the index of `end` takes once frame `height` is stored,
    /// `None` where it stays; `read` is the read of that index. It only moves
    /// outward; a damaged one is rewritten by whichever frame comes next.
    fn global_end_after(
        &self,
        end: GlobalEnd,
        read: std::result::Result<Option<Vec<u8>>, rocksdb::Error>,
        height: u64,
    ) -> Result<Option<u64>> {
        let (stored, sound) = self.read_global_end(end, read)?;
        let next = stored.map_or(height, |stored| match end {
            GlobalEnd::Latest => stored.max(height),
            GlobalEnd::Earliest => stored.min(height),
        });
        Ok((!sound || stored != Some(next)).then_some(next))
    }

    /// The GLOBAL frame number at `end`, read from the frame records.
    fn outermost_global_frame_record(&self, end: GlobalEnd) -> Result<Option<u64>> {
        let last = encoding::clock_global_frame_key(u64::MAX);
        // Bounded on both sides: the damaged index may be what sorts next.
        let mut options = rocksdb::ReadOptions::default();
        options.set_iterate_lower_bound(encoding::clock_global_frame_key(0));
        // The upper bound is exclusive.
        options.set_iterate_upper_bound([last.as_slice(), &[0]].concat());
        let mut frames = self.db.raw_iterator_opt(options);
        match end {
            GlobalEnd::Latest => frames.seek_for_prev(&last),
            GlobalEnd::Earliest => frames.seek_to_first(),
        }
        let Some(key) = frames.key() else {
            return frames
                .status()
                .map(|()| None)
                .map_err(|e| QuilError::Store(e.to_string()));
        };
        let height = key[2..]
            .try_into()
            .map_err(|_| QuilError::Store("malformed GLOBAL frame record key".into()))?;
        Ok(Some(u64::from_be_bytes(height)))
    }

    /// Missing global frame-record ranges, including below the first record
    /// down to frame 1. Callers must clamp to their network history floor.
    /// Key-only: frame values are not decoded. No range is reported above the
    /// highest stored record, or for an empty store.
    pub fn find_global_frame_record_gaps(&self) -> Vec<(u64, u64)> {
        self.find_global_frame_record_gaps_from(0)
    }

    /// Seek the first canonical GLOBAL frame record at or above `from`.
    /// This also finds the upper anchor of a hole without scanning the
    /// intervening history or decoding any frame bodies.
    pub fn global_frame_record_at_or_after(&self, from: u64) -> Result<Option<u64>> {
        let start = encoding::clock_global_frame_key(from);
        let mut it = self.db.raw_iterator();
        it.seek(&start);
        it.status().map_err(|e| QuilError::Store(e.to_string()))?;
        let Some(key) = it.key().filter(|k| k.starts_with(&start[..2])) else {
            return Ok(None);
        };
        let height = key[2..]
            .try_into()
            .map_err(|_| QuilError::Store("malformed GLOBAL frame record key".into()))?;
        Ok(Some(u64::from_be_bytes(height)))
    }

    /// Missing ranges at or above `from`, including below the first record
    /// found. No range is reported above the last record. Key-only.
    pub fn find_global_frame_record_gaps_from(&self, from: u64) -> Vec<(u64, u64)> {
        self.find_global_frame_record_gaps_within(from, u64::MAX, u64::MAX)
    }

    /// Missing ranges that start in `from..until`, lowest first, each reported
    /// whole. The scan ends at `until`, or with the range that brings the
    /// missing records found to `enough`. Key-only.
    pub fn find_global_frame_record_gaps_within(
        &self,
        from: u64,
        until: u64,
        enough: u64,
    ) -> Vec<(u64, u64)> {
        // Frame record key = [CLOCK_FRAME, CLOCK_GLOBAL_FRAME, frame(8 BE)];
        // take the 2-byte type prefix so the scan covers exactly the frame
        // records (request/candidate keys use different second bytes).
        let start = encoding::clock_global_frame_key(from);
        let prefix = &start[..2];
        let mut gaps = Vec::new();
        let mut next = from.max(1);
        let mut missing = 0;
        let mut it = self.db.raw_iterator();
        it.seek(&start);
        while next < until && missing < enough {
            let Some(k) = it.key() else { break };
            if !k.starts_with(prefix) || k.len() < 10 {
                break;
            }
            let n = u64::from_be_bytes(k[2..10].try_into().unwrap());
            if n > next {
                gaps.push((next, n - 1));
                missing += n - next;
            }
            next = n.saturating_add(1).max(next);
            it.next();
        }
        gaps
    }

    /// Durable GLOBAL materialization cursor: the highest global frame whose
    /// `requests` have been committed into the hypergraph CRDT. `None` when
    /// absent (fresh store → treat as 0). This key is written atomically
    /// inside the CRDT commit batch (see
    /// [`crate::encoding::global_materialized_cursor_key`]); the global store
    /// (clock + hypergraph) shares one RocksDB, so the write staged by the
    /// hypergraph txn is visible here. Read at startup to seed the
    /// materializer and drive the crash-gap re-materialize `[cursor+1..=head]`.
    ///
    /// A cursor that does not read, or is no number, is an error: nothing
    /// else in the store tells which frame the state is at, and one taken for
    /// absent would have frames replayed or skipped.
    pub fn global_materialized_cursor(&self) -> Result<Option<u64>> {
        let stored = self
            .db
            .get(encoding::global_materialized_cursor_key())
            .map_err(|e| QuilError::Store(e.to_string()))?;
        let Some(value) = stored else {
            return Ok(None);
        };
        let bytes = value.len();
        Self::decode_u64_index(Some(value))
            .map(Some)
            .ok_or_else(|| {
                QuilError::Store(format!(
                    "the GLOBAL materialization cursor has {bytes} bytes, not 8"
                ))
            })
    }

    /// [`Self::global_materialized_cursor`], with one that does not read as
    /// `None`: for a caller that repeats and takes `None` for "not yet".
    pub fn get_global_materialized_cursor(&self) -> Option<u64> {
        self.global_materialized_cursor().ok().flatten()
    }

    /// Whether the cursor moves to `frame_number`, whose state the caller has
    /// just put in place whole. A failed read is an error, which the next
    /// attempt may not meet. A damaged cursor is overwritten: the state in
    /// place is `frame_number`'s, whatever it named.
    fn cursor_moves_to(&self, frame_number: u64) -> Result<bool> {
        let damage = match self.db.get(encoding::global_materialized_cursor_key()) {
            Ok(None) => return Ok(true),
            Ok(Some(value)) => {
                let bytes = value.len();
                if let Some(existing) = Self::decode_u64_index(Some(value)) {
                    return Ok(existing < frame_number);
                }
                format!("its value has {bytes} bytes, not 8")
            }
            Err(error) => {
                let error = error.to_string();
                if !self.db.read_damage(&error) {
                    return Err(QuilError::Store(error));
                }
                error
            }
        };
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| {
            tracing::warn!(
                frame_number,
                damage,
                scope = "this node",
                action = "none: it is rewritten with the frame of the state just put in place; if it repeats after \
                          a restart, check this node's disk",
                "the GLOBAL materialization cursor is damaged and is replaced (said once)"
            );
        });
        Ok(true)
    }

    /// Advance the durable global materialized cursor to `frame_number`.
    /// Normally the cursor is written atomically inside the CRDT commit batch
    /// (one frame at a time); a migration builds the state at its head
    /// WHOLESALE, so it uses this to move the cursor straight there. A state
    /// jump uses [`Self::put_state_jump_cursor`].
    /// Monotonic: never regresses the cursor (a stale/lower value is ignored),
    /// mirroring the `update_latest` guard on the frame index.
    pub fn put_global_materialized_cursor(&self, frame_number: u64) -> Result<()> {
        if !self.cursor_moves_to(frame_number)? {
            return Ok(());
        }
        let key = encoding::global_materialized_cursor_key();
        self.db
            .put(&key, frame_number.to_be_bytes())
            .map_err(|e| QuilError::Store(e.to_string()))
    }

    /// Advance the durable global materialized cursor to `frame_number`, the
    /// frame a state jump synced the CRDT state to from a peer — otherwise
    /// the startup re-materialize would try (and fail) to replay
    /// `[old_cursor+1..=synced]` — and, in the same batch, delete the
    /// unfinished-execution marker: it names a frame of the state the jump
    /// replaced, and past it no recovery would match it to the cursor, so
    /// GLOBAL execution would stay refused. Monotonic, as
    /// [`Self::put_global_materialized_cursor`]; a jump that moves nothing
    /// leaves the marker too. The jump's own mark ([`Self::state_jump_mark`])
    /// goes either way, as its state is whole.
    pub fn put_state_jump_cursor(&self, frame_number: u64) -> Result<()> {
        let mut batch = rocksdb::WriteBatch::default();
        batch.delete(encoding::state_jump_unfinished_key());
        if self.cursor_moves_to(frame_number)? {
            batch.put(
                encoding::global_materialized_cursor_key(),
                frame_number.to_be_bytes(),
            );
            batch.delete(encoding::global_execution_pending_key());
        }
        self.db
            .write(batch)
            .map_err(|e| QuilError::Store(e.to_string()))
    }

    /// The mark of a state jump that has not completed, `None` without one.
    /// See [`encoding::CONSENSUS_STATE_JUMP_UNFINISHED`].
    pub fn state_jump_mark(&self) -> Result<Option<Vec<u8>>> {
        self.db
            .get(encoding::state_jump_unfinished_key())
            .map_err(|e| QuilError::Store(e.to_string()))
    }

    /// Put [`Self::state_jump_mark`], or delete it with `None`.
    pub fn set_state_jump_mark(&self, mark: Option<&[u8]>) -> Result<()> {
        let key = encoding::state_jump_unfinished_key();
        match mark {
            Some(mark) => self.db.put(&key, mark),
            None => self.db.delete(&key),
        }
        .map_err(|e| QuilError::Store(e.to_string()))
    }

    /// The number `key` holds, `None` where it holds none. A failed read is
    /// an error: taken for none, a reader answered as from a fresh store and
    /// a writer put a lower number over the stored one.
    fn read_u64_index(&self, key: &[u8]) -> Result<Option<u64>> {
        self.db
            .get(key)
            .map(Self::decode_u64_index)
            .map_err(|e| QuilError::Store(e.to_string()))
    }

    /// [`Self::read_u64_index`] for a caller that writes the index next. One
    /// damaged on disk, which no retry reads, counts as none: that write puts
    /// it anew.
    fn read_u64_index_to_write(&self, key: &[u8]) -> Result<Option<u64>> {
        match self.db.get(key) {
            Ok(value) => Ok(Self::decode_u64_index(value)),
            Err(error) if self.db.read_damage(error.as_ref()) => Ok(None),
            Err(error) => Err(QuilError::Store(error.to_string())),
        }
    }

    fn decode_u64_index(value: Option<Vec<u8>>) -> Option<u64> {
        Some(u64::from_be_bytes(value?.as_slice().try_into().ok()?))
    }

    /// The number of `filter`'s latest shard frame, `None` where none is
    /// stored ([`Self::read_latest_shard_frame_number`]).
    fn latest_shard_frame_number(&self, filter: &[u8]) -> Result<Option<u64>> {
        self.read_latest_shard_frame_number(filter)
            .map(|(latest, _)| latest)
    }

    /// The number of `filter`'s latest shard frame, `None` where none is
    /// stored, and whether its index gave it. A failed read is an error,
    /// which the next attempt may not meet. An index in a damaged block, or
    /// one that is no number, would refuse every start of the shard's worker
    /// for good, as only a running one writes it: the highest stored frame
    /// answers instead, until the next commit rewrites the index
    /// ([`Self::latest_index_after`]).
    fn read_latest_shard_frame_number(&self, filter: &[u8]) -> Result<(Option<u64>, bool)> {
        let damage = match self.db.get(encoding::clock_shard_latest_index(filter)) {
            Ok(None) => return Ok((None, true)),
            Ok(Some(value)) => {
                let bytes = value.len();
                if let Some(number) = Self::decode_u64_index(Some(value)) {
                    return Ok((Some(number), true));
                }
                format!("its value has {bytes} bytes, not 8")
            }
            Err(error) => {
                let error = error.to_string();
                if !self.db.read_damage(&error) {
                    return Err(QuilError::Store(error));
                }
                error
            }
        };
        let highest = self
            .highest_shard_frame_number(filter)
            .inspect_err(|error| self.report_unreadable_shard_head(filter, &damage, error))?;
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| {
            tracing::warn!(
                filter = hex::encode(filter),
                ?highest,
                damage,
                scope = "this node",
                action = "none: the shard's next frame rewrites it; if it repeats after a restart, check this \
                          node's disk",
                "a shard's latest-frame index is damaged; its highest stored frame is used (said once)"
            );
        });
        Ok((highest, false))
    }

    /// Tell the operator, once a shard, that a damaged block hides `filter`'s
    /// head from its latest-frame index and from its frames. The block is not
    /// passed over: it may hold the highest finalized frame, which a head
    /// taken from below it would undo. Only a sound store ends the refusals.
    fn report_unreadable_shard_head(&self, filter: &[u8], damage: &str, error: &QuilError) {
        static SAID: std::sync::Mutex<std::collections::BTreeSet<Vec<u8>>> =
            std::sync::Mutex::new(std::collections::BTreeSet::new());
        let QuilError::Store(frames) = error else {
            return;
        };
        if !self.db.read_damage(frames) {
            return;
        }
        let mut said = SAID
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !said.insert(filter.to_vec()) {
            return;
        }
        drop(said);
        tracing::error!(
            filter = hex::encode(filter),
            index = damage,
            frames,
            scope = "this node",
            action = quil_forest::storage_health::damaged_state_next_step(self.db.store_role()),
            "a shard's latest-frame index and its frames are both damaged: its reads and \
             commits are refused, as a lower head could undo a finalized frame (said once \
             per shard)"
        );
    }

    /// The number `filter`'s latest-frame index takes once frame `number` is
    /// stored, `None` where it stays. It only advances; a damaged one is
    /// rewritten by whichever frame comes next, a lower one included.
    fn latest_index_after(&self, filter: &[u8], number: u64) -> Result<Option<u64>> {
        let (latest, sound) = self.read_latest_shard_frame_number(filter)?;
        let next = latest.map_or(number, |latest| latest.max(number));
        Ok((!sound || latest != Some(next)).then_some(next))
    }

    /// The highest frame number stored for `filter`, read from the frames.
    fn highest_shard_frame_number(&self, filter: &[u8]) -> Result<Option<u64>> {
        let first = encoding::clock_shard_frame_key(filter, 0);
        let last = encoding::clock_shard_frame_key(filter, u64::MAX);
        let mut options = rocksdb::ReadOptions::default();
        options.set_iterate_lower_bound(first.clone());
        // The upper bound is exclusive.
        options.set_iterate_upper_bound([last.as_slice(), &[0]].concat());
        let mut frames = self.db.raw_iterator_opt(options);
        frames.seek_for_prev(&last);
        loop {
            let Some(key) = frames.key() else {
                return frames
                    .status()
                    .map(|()| None)
                    .map_err(|e| QuilError::Store(e.to_string()));
            };
            match key.len().cmp(&first.len()) {
                std::cmp::Ordering::Equal => {
                    let number = key[key.len() - 8..].try_into().expect("8 bytes");
                    return Ok(Some(u64::from_be_bytes(number)));
                }
                // A frame of a shorter filter that this one starts with.
                std::cmp::Ordering::Less => frames.prev(),
                // A frame of a longer filter that starts with this one: go on
                // from the highest key of this filter that sorts below it.
                std::cmp::Ordering::Greater => {
                    let below = key[..first.len()].to_vec();
                    frames.seek_for_prev(below);
                }
            }
        }
    }

    /// The deletes of `filter`'s frames `from..to` and what is kept by frame
    /// with them, for the caller to write.
    fn shard_frame_range_deletes(
        &self,
        filter: &[u8],
        from: u64,
        to: u64,
    ) -> Result<rocksdb::WriteBatch> {
        let zeros = [0u8; 32];
        let ones = [0xffu8; 32];
        let mut batch = rocksdb::WriteBatch::default();
        for i in from..to {
            // Shard parent index entries — delete the entire selector
            // range for this frame.
            let parent_lo = encoding::clock_shard_parent_index_key(filter, i, &zeros);
            let parent_hi = encoding::clock_shard_parent_index_key(filter, i, &ones);
            batch.delete_range(&parent_lo, &parent_hi);

            // The shard frame itself.
            batch.delete(encoding::clock_shard_frame_key(filter, i));

            // Prover-trie keys are not contiguous in `frame_number`
            // order — scan the per-ring entries and delete each.
            for ring in 0..=u16::MAX {
                let trie_key = encoding::clock_prover_trie_key(filter, ring, i);
                match self.db.get(&trie_key) {
                    Ok(Some(_)) => batch.delete(&trie_key),
                    Ok(None) => break,
                    Err(e) => {
                        let error = e.to_string();
                        if !self.db.read_damage(&error) {
                            return Err(QuilError::Store(error));
                        }
                        // No later read would pass: the delete goes on
                        // without it.
                        batch.delete(&trie_key);
                        break;
                    }
                }
            }

            // Total-distance entries — same selector-range form.
            let td_lo = encoding::clock_data_total_distance_key(filter, i, &zeros);
            let td_hi = encoding::clock_data_total_distance_key(filter, i, &ones);
            batch.delete_range(&td_lo, &td_hi);
        }
        Ok(batch)
    }

    fn request_read_options(height: u64) -> rocksdb::ReadOptions {
        let mut options = rocksdb::ReadOptions::default();
        options.set_iterate_lower_bound(encoding::clock_global_frame_request_key(height, 0));
        options.set_iterate_upper_bound(Self::request_rows_end(height));
        options
    }

    /// The exclusive end of the request rows of `height`.
    fn request_rows_end(height: u64) -> Vec<u8> {
        let mut end = encoding::clock_global_frame_request_key(height, u16::MAX);
        // RocksDB excludes the upper bound. Include the last u16 index, even
        // at height u64::MAX where advancing the height would overflow.
        end.push(0);
        end
    }

    fn read_frame_requests(
        &self,
        snapshot: &rocksdb::Snapshot<'_>,
        frame_number: u64,
    ) -> Result<Vec<global::MessageBundle>> {
        let mut requests = Vec::new();
        let iter = snapshot.iterator_opt(
            rocksdb::IteratorMode::Start,
            Self::request_read_options(frame_number),
        );
        for item in iter {
            match item {
                Ok((_key, value)) => {
                    let bundle = global::MessageBundle::decode(value.as_ref())
                        .map_err(|e| QuilError::Serialization(e.to_string()))?;
                    requests.push(bundle);
                }
                Err(e) => {
                    return Err(QuilError::Store(e.to_string()));
                }
            }
        }

        Ok(requests)
    }
}

#[path = "clock_retention.rs"]
mod retention;
pub use retention::{CandidatePrune, RequestPrune, StagedFrameCleanup};
#[path = "shard_frame_retention.rs"]
mod shard_retention;
pub use shard_retention::{
    KeptShard, PrunedShard, ServedWindow, ShardFramePrune, ShardNow, ShardView, TipLag,
};

#[cfg(test)]
mod writer_hold_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// A long hold is reported at once by name; further ones gather until
    /// the next report, per holder; a short one is never named.
    #[test]
    fn long_writer_holds_are_named_and_bounded() {
        let mut log = WriterHoldLog::default();
        let start = Instant::now();
        assert_eq!(log.released("short", Duration::from_secs(1), start), None);
        let first = log
            .released("publication", Duration::from_secs(991), start)
            .expect("the first long hold is reported");
        assert_eq!(first, "publication: 1 holds, 991s in all, longest 991s");
        let later = start + Duration::from_secs(60);
        assert_eq!(log.released("store", Duration::from_secs(7), later), None);
        assert_eq!(log.released("store", Duration::from_secs(9), later), None);
        assert_eq!(log.released("short", Duration::from_secs(1), later), None);
        let due = start + WRITER_HOLD_REPORT_EVERY;
        assert_eq!(
            log.released("short", Duration::from_secs(1), due)
                .as_deref(),
            Some("store: 2 holds, 16s in all, longest 9s")
        );
    }

    /// While a writer holds the lock the log names it; it is gone after.
    #[test]
    fn the_writer_lock_knows_its_holder() {
        let memory = GlobalFrameMemory::default();
        let hold = memory.lock_writes("GLOBAL frame store");
        let current = memory.writer_hold.lock().unwrap().current;
        assert_eq!(current.map(|(name, _)| name), Some("GLOBAL frame store"));
        drop(hold);
        assert!(memory.writer_hold.lock().unwrap().current.is_none());
    }

    /// A master task waiting for the lock says who holds it.
    #[test]
    fn a_wait_for_the_writer_lock_names_its_holder() {
        use quil_types::thread_probe::{install, ThreadProbe};
        let memory = GlobalFrameMemory::default();
        let probe = ThreadProbe::new();
        let hold = memory.lock_writes("execution publication");
        std::thread::scope(|scope| {
            let waiter = probe.clone();
            let memory = &memory;
            scope.spawn(move || {
                let _installed = install(waiter);
                drop(memory.lock_writes("GLOBAL frame store"));
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            while !probe.detail().contains("execution publication") {
                assert!(Instant::now() < deadline, "the wait never named its holder");
                std::thread::sleep(Duration::from_millis(5));
            }
            drop(hold);
        });
    }
}

#[cfg(test)]
mod tests {
    /// Serving cost of application frames without a decoded-frame cache:
    /// every stored shard frame of a copied store (`QUIL_SERVE_STORE`), read
    /// and decoded twice (cold, then warm in RocksDB's block cache).
    /// Recovery tool for a STOPPED localnet store: remove the GLOBAL execution
    /// receipt, reproducing a store executed before receipts existed. Never
    /// point it at a running node or a production database.
    #[test]
    #[ignore = "drill over a stopped localnet store"]
    fn drill_remove_global_execution_receipt() {
        let Ok(path) = std::env::var("QUIL_DRILL_STORE") else {
            return;
        };
        let db = crate::RocksDb::open(std::path::Path::new(&path)).unwrap();
        let inner = db.inner();
        let key = crate::encoding::global_execution_checkpoint_key();
        let pending = crate::encoding::global_execution_pending_key();
        let receipt = inner.get(&key).unwrap();
        assert!(
            inner.get(&pending).unwrap().is_none(),
            "unfinished execution; not a receipt-only drill"
        );
        inner.delete(&key).unwrap();
        inner.flush_wal(true).unwrap();
        eprintln!(
            "removed receipt: {}",
            receipt.map_or("none".into(), |r| hex::encode(&r[..9.min(r.len())]))
        );
    }

    /// Read-only listing of GLOBAL candidates above the canonical head, and
    /// whether each carries a finalization certificate (non-empty signature).
    /// Safe beside a running node: the store is opened read-only.
    #[test]
    #[ignore = "inspection of a localnet store"]
    fn inspect_global_candidates() {
        use quil_types::store::ClockStore as _;
        let Ok(path) = std::env::var("QUIL_INSPECT_STORE") else {
            return;
        };
        let db = crate::RocksDb::open_for_read_only(std::path::Path::new(&path)).unwrap();
        let store = super::RocksClockStore::new(db.inner());
        let head = store
            .get_latest_global_clock_frame()
            .ok()
            .and_then(|f| f.header.map(|h| h.frame_number))
            .unwrap_or(0);
        eprintln!("canonical head {head}");
        for frame in store
            .range_global_clock_frame_candidates(head + 1, head + 64, 512)
            .unwrap()
        {
            let header = frame.header.unwrap_or_default();
            let certified = header
                .public_key_signature_bls48581
                .as_ref()
                .is_some_and(|s| !s.signature.is_empty());
            eprintln!(
                "candidate {} rank {} certified {certified}",
                header.frame_number, header.rank
            );
        }
    }

    #[test]
    #[ignore = "measurement over a copied node store"]
    fn measure_app_frame_serving_cost() {
        use quil_types::store::ClockStore as _;
        let Ok(path) = std::env::var("QUIL_SERVE_STORE") else {
            return;
        };
        let db = crate::RocksDb::open(std::path::Path::new(&path)).unwrap();
        let store = super::RocksClockStore::new(db.inner());
        let mut keys = Vec::new();
        let inner = db.inner();
        let mut it = inner.raw_iterator();
        it.seek([
            crate::encoding::CLOCK_FRAME,
            crate::encoding::CLOCK_SHARD_FRAME,
        ]);
        while let Some(key) = it.key() {
            if !key.starts_with(&[
                crate::encoding::CLOCK_FRAME,
                crate::encoding::CLOCK_SHARD_FRAME,
            ]) || key.len() < 10
            {
                break;
            }
            let (filter, number) = key[2..].split_at(key.len() - 10);
            keys.push((
                filter.to_vec(),
                u64::from_be_bytes(number.try_into().unwrap()),
            ));
            it.next();
        }
        // Forest serving: the full diff a new member's sync asks for, the QUIL
        // application's vertex tree against an empty one.
        let forest = quil_forest::Forest::with_namespace(db.inner(), crate::FOREST_NAMESPACE);
        let app: [u8; 32] =
            hex::decode("11558584af7017a9bfd1ff1864302d643fbe58c62dcf90cbcd8fde74a26794d9")
                .unwrap()
                .try_into()
                .unwrap();
        if let Some(version) = forest
            .read_head_version(&app, quil_forest::Phase::VertexAdds)
            .unwrap()
        {
            let reader = forest.shard_phase_reader(&app, quil_forest::Phase::VertexAdds);
            for pass in ["cold", "warm"] {
                let started = std::time::Instant::now();
                let leaves = quil_forest::diff_leaves(
                    &reader,
                    version,
                    &quil_forest::MemTreeStore::default(),
                    0,
                )
                .unwrap();
                let elapsed = started.elapsed();
                eprintln!(
                    "forest {pass}: {} leaves at version {version}, {:?}",
                    leaves.len(),
                    elapsed
                );
            }
        }
        for pass in ["cold", "warm"] {
            let started = std::time::Instant::now();
            let mut bytes = 0usize;
            for (filter, number) in &keys {
                let frame = store.get_shard_clock_frame(filter, *number, false).unwrap();
                bytes += prost::Message::encoded_len(&frame);
            }
            let elapsed = started.elapsed();
            eprintln!(
                "{pass}: {} frames, {} bytes, {:?} total, {:.1} us/frame",
                keys.len(),
                bytes,
                elapsed,
                elapsed.as_secs_f64() * 1e6 / keys.len().max(1) as f64
            );
        }
    }

    use super::*;

    fn test_db() -> RocksClockStore {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        let db = rocksdb::DB::open(&opts, tmp.path()).unwrap();
        // Leak to keep temp dir alive
        std::mem::forget(tmp);
        RocksClockStore::new(quil_forest::CoordinatedDb::new(db))
    }

    /// Serve frame `number` of `filter`.
    fn serve_shard_frame(s: &RocksClockStore, filter: &[u8], number: u64) {
        use store::ClockStore;
        let frame = global::AppShardFrame {
            header: Some(global::FrameHeader {
                address: filter.to_vec(),
                frame_number: number,
                output: vec![number as u8; 516],
                ..Default::default()
            }),
            ..Default::default()
        };
        s.store_shard_clock_frame_for_serving(&[], &frame).unwrap();
    }

    fn latest_shard_frame(s: &RocksClockStore, filter: &[u8]) -> Result<u64> {
        use store::ClockStore;
        let frame = s.get_latest_shard_clock_frame(filter)?;
        Ok(frame.header.unwrap().frame_number)
    }

    /// A failed read of the latest-frame index is no shard without frames:
    /// taken for one, its worker started over from the genesis, or put an
    /// archive's checkpoint in place of its own frames.
    #[test]
    fn a_failed_read_of_a_shards_latest_frame_is_not_an_empty_shard() {
        let s = test_db();
        let filter = [3; 32];
        serve_shard_frame(&s, &filter, 9);
        let index = encoding::clock_shard_latest_index(&filter);
        let unreadable = crate::testing::UnreadableValue::new(&s.db, &index);
        let read = latest_shard_frame(&s, &filter);
        assert!(
            matches!(read, Err(QuilError::Store(_))),
            "FAILED-READ-AS-EMPTY: {read:?}"
        );
        unreadable.repair();
        assert_eq!(latest_shard_frame(&s, &filter).unwrap(), 9);
    }

    /// A commit that cannot read the latest-frame index leaves it: a frame
    /// below the head took its place.
    #[test]
    fn a_failed_read_of_a_shards_latest_frame_does_not_lower_it() {
        use store::ClockStore;
        let s = test_db();
        let filter = [3; 32];
        for number in [4, 9] {
            serve_shard_frame(&s, &filter, number);
        }
        let index = encoding::clock_shard_latest_index(&filter);
        let unreadable = crate::testing::UnreadableValue::new(&s.db, &index);
        let commit = || {
            let txn = s.new_transaction(false).unwrap();
            let committed = s.commit_shard_clock_frame(&filter, 4, &[4; 32], txn.as_ref(), false);
            txn.commit().unwrap();
            committed
        };
        let committed = commit();
        unreadable.repair();
        assert_eq!(
            latest_shard_frame(&s, &filter).unwrap(),
            9,
            "LOWERED-HEAD: a commit of frame 4 returned {committed:?}"
        );
        assert!(committed.is_err());
        commit().expect("the read passes again");
        assert_eq!(latest_shard_frame(&s, &filter).unwrap(), 9);
    }

    /// Where the latest-frame index is no number, the highest stored frame
    /// of exactly that shard is its latest, and its next commit rewrites the
    /// index: an error would have refused every start of its worker.
    #[test]
    fn a_damaged_latest_shard_frame_index_gives_the_highest_stored_frame() {
        use store::ClockStore;
        let s = test_db();
        let filter = [3u8; 32];
        for number in [4, 9] {
            serve_shard_frame(&s, &filter, number);
        }
        // Longer filters that start with this one sort among its frames.
        for (tail, number) in [
            (&[0u8][..], 70),
            (&[0; 8][..], 71),
            (&[0, 0, 0, 0, 0, 0, 0, 5, 1][..], 72),
            (&[0xff][..], 73),
        ] {
            serve_shard_frame(&s, &[&filter[..], tail].concat(), number);
        }
        let index = encoding::clock_shard_latest_index(&filter);
        s.db.put(&index, [0; 7]).unwrap();
        let read = latest_shard_frame(&s, &filter);
        assert!(matches!(read, Ok(9)), "DAMAGED-INDEX: {read:?}");
        assert_eq!(
            s.get_latest_shard_clock_frame_number(&filter).unwrap(),
            Some(9)
        );
        assert!(
            !s.forget_served_shard_frame(&filter, 9, &[9; 516]).unwrap(),
            "the latest frame stays"
        );

        for (number, latest) in [(5, 9u64), (10, 10)] {
            serve_shard_frame(&s, &filter, number);
            assert_eq!(
                s.db.get(&index).unwrap().as_deref(),
                Some(&latest.to_be_bytes()[..]),
                "UNHEALED-INDEX: frame {number} rewrites it"
            );
        }
    }

    /// Where the index and the block of the highest frame are both damaged,
    /// the shard has no head this node can tell: every read and commit is
    /// refused rather than a lower one taken, and the operator is told once.
    #[test]
    fn a_shard_whose_highest_frame_is_damaged_too_takes_no_lower_head() {
        use store::ClockStore;
        let s = test_db();
        let filter = [3u8; 32];
        for number in [4, 9] {
            let key = encoding::clock_shard_frame_key(&filter, number);
            s.db.put(key, b"frame").unwrap();
        }
        crate::testing::damage_value(&s.db, &encoding::clock_shard_frame_key(&filter, 9));
        let index = encoding::clock_shard_latest_index(&filter);
        s.db.put(&index, [0; 7]).unwrap();
        let logged = ErrorLines::default();
        tracing::subscriber::with_default(logged.clone(), || {
            for _ in 0..2 {
                let read = s.get_latest_shard_clock_frame_number(&filter);
                assert!(
                    matches!(read, Err(QuilError::Store(_))),
                    "LOWERED-SHARD-HEAD: {read:?}"
                );
                let txn = s.new_transaction(false).unwrap();
                let commit = s.commit_shard_clock_frame(&filter, 4, &[4; 32], txn.as_ref(), false);
                assert!(commit.is_err(), "LOWERED-SHARD-HEAD: a commit of frame 4");
            }
        });
        let lines = logged.0.lock().unwrap();
        assert_eq!(lines.len(), 1, "UNTOLD-SHARD-DAMAGE: {lines:?}");
        assert!(lines[0].contains("action="), "{lines:?}");
        assert!(lines[0].contains("start the node"), "{lines:?}");
    }

    /// The `error!` lines logged under it, each as its fields.
    #[derive(Clone, Default)]
    struct ErrorLines(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl tracing::Subscriber for ErrorLines {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() == tracing::Level::ERROR
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Fields(String);
            impl tracing::field::Visit for Fields {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    use std::fmt::Write as _;
                    let _ = write!(self.0, "{field}={value:?} ");
                }
            }
            let mut fields = Fields(String::new());
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields.0);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// The latest-frame index in a damaged block, which no retry reads, is
    /// answered as one that is no number: every read gives the highest
    /// stored frame, and the next commit, of a lower frame here, writes the
    /// index anew. A refusal ended only with the store.
    #[test]
    fn a_damaged_block_of_a_shards_latest_frame_index_is_healed_by_the_next_commit() {
        use store::ClockStore;
        let s = test_db();
        let filter = [3u8; 32];
        for number in [4, 9] {
            serve_shard_frame(&s, &filter, number);
        }
        // Another shard's, after this one's in their table.
        let other = encoding::clock_shard_frame_key(&[4; 32], 1);
        s.db.put(other, b"frame").unwrap();
        let index = encoding::clock_shard_latest_index(&filter);
        crate::testing::damage_value(&s.db, &index);
        for read in [
            latest_shard_frame(&s, &filter).map(Some),
            s.get_latest_shard_clock_frame_number(&filter),
        ] {
            assert!(matches!(read, Ok(Some(9))), "DAMAGED-BLOCK: {read:?}");
        }
        assert!(
            !s.forget_served_shard_frame(&filter, 9, &[9; 516]).unwrap(),
            "the latest frame stays"
        );

        let txn = s.new_transaction(false).unwrap();
        s.commit_shard_clock_frame(&filter, 4, &[4; 32], txn.as_ref(), false)
            .unwrap();
        txn.commit().unwrap();
        let healed = s.db.get(&index);
        assert!(
            matches!(&healed, Ok(Some(value)) if value == &9u64.to_be_bytes()),
            "UNHEALED-BLOCK: {healed:?}"
        );
        assert_eq!(latest_shard_frame(&s, &filter).unwrap(), 9);
    }

    /// Frames of a filter this one starts with sort among its own: the scan
    /// for its highest frame steps past their shorter keys.
    #[test]
    fn a_shards_highest_stored_frame_is_found_among_a_shorter_filters() {
        use store::ClockStore;
        let s = test_db();
        let shorter = [3u8; 32];
        let filter = [&shorter[..], &[0]].concat();
        for number in [4, 9] {
            serve_shard_frame(&s, &shorter, number);
        }
        let index = encoding::clock_shard_latest_index(&filter);
        s.db.put(&index, [0; 7]).unwrap();
        let read = s.get_latest_shard_clock_frame_number(&filter);
        assert!(matches!(read, Ok(None)), "SHORTER-KEY: {read:?}");
        for number in [5, 7] {
            serve_shard_frame(&s, &filter, number);
        }
        s.db.put(&index, [0; 7]).unwrap();
        let read = s.get_latest_shard_clock_frame_number(&filter);
        assert!(matches!(read, Ok(Some(7))), "SHORTER-KEY: {read:?}");
    }

    /// A delete of a shard's frames goes on over a damaged block of the
    /// prover-trie keys it looks for: it refused the start that asked for it
    /// for good.
    #[test]
    fn a_damaged_prover_trie_block_does_not_keep_a_shards_frames() {
        use store::ClockStore;
        let s = test_db();
        let filter = [3u8; 32];
        let trie = encoding::clock_prover_trie_key(&filter, 0, 5);
        s.db.put(&trie, b"trie").unwrap();
        crate::testing::damage_value(&s.db, &trie);
        for number in [4, 5] {
            serve_shard_frame(&s, &filter, number);
        }
        let deleted = s.delete_shard_clock_frame_range(&filter, 5, 6);
        assert!(deleted.is_ok(), "TRIE-REFUSED: {deleted:?}");
        assert!(s.get_shard_clock_frame(&filter, 4, false).is_ok());
        assert!(matches!(
            s.get_shard_clock_frame(&filter, 5, false),
            Err(QuilError::NotFound(_))
        ));
        assert_eq!(s.db.get(&trie).unwrap(), None);
    }

    /// A shard with no stored frame is still empty, its index damaged or
    /// not, whatever a longer filter that starts with it holds.
    #[test]
    fn a_shard_without_a_stored_frame_is_empty() {
        use store::ClockStore;
        let s = test_db();
        let filter = [3u8; 32];
        serve_shard_frame(&s, &[&filter[..], &[0; 8]].concat(), 70);
        let empty = || {
            let read = latest_shard_frame(&s, &filter);
            assert!(
                matches!(read, Err(QuilError::NotFound(_))),
                "EMPTY-SHARD: {read:?}"
            );
            let number = s.get_latest_shard_clock_frame_number(&filter).unwrap();
            assert_eq!(number, None);
        };
        empty();
        let index = encoding::clock_shard_latest_index(&filter);
        s.db.put(&index, [0; 7]).unwrap();
        empty();
    }

    /// A shard frame's header is read without decoding its requests: one
    /// whose requests do not decode still gives its header.
    #[test]
    fn a_shard_frame_header_reads_without_its_requests() {
        use store::ClockStore;
        let s = test_db();
        let header = global::FrameHeader {
            address: vec![3; 32],
            frame_number: 9,
            output: vec![1; 516],
            ..Default::default()
        };
        let mut data = global::AppShardFrame {
            header: Some(header.clone()),
            ..Default::default()
        }
        .encode_to_vec();
        // A request bundle (tag 2) whose bytes end inside a varint.
        data.extend_from_slice(&[0x12, 2, 0xff, 0xff]);
        s.db.put(encoding::clock_shard_frame_key(&header.address, 9), &data)
            .unwrap();
        assert!(
            s.get_shard_clock_frame(&header.address, 9, false).is_err(),
            "the planted requests do not decode"
        );
        assert_eq!(
            s.get_shard_clock_frame_header(&header.address, 9).ok(),
            Some(header.clone()),
            "HEADER-DECODES-ALL: reading a shard frame's header decoded its requests"
        );
        assert!(matches!(
            s.get_shard_clock_frame_header(&header.address, 10),
            Err(QuilError::NotFound(_))
        ));
    }

    /// A shard frame's record that is no frame, and a fee total of another
    /// length, are errors: neither reads as one that is not held.
    /// Controls: `QUIL_MUTATION_FEE_TOTAL_LENGTH_IS_NOT_HELD`,
    /// `QUIL_MUTATION_HEADERLESS_ROW_IS_NOT_HELD`.
    #[test]
    fn a_malformed_shard_record_does_not_read_as_not_held() {
        use quil_types::store::ClockStore as _;
        let s = test_db();
        let filter = [3; 32];
        let fee_key = encoding::clock_shard_frame_fee_total_key(&filter, 9);
        assert_eq!(s.get_shard_frame_fee_total(&filter, 9).unwrap(), None);
        for row in [&[][..], &[7; 15], &[7; 17]] {
            s.db.put(&fee_key, row).unwrap();
            let read = s.get_shard_frame_fee_total(&filter, 9);
            assert!(
                matches!(read, Err(QuilError::Serialization(_))),
                "FEE-NOT-HELD: {} bytes read as {read:?}",
                row.len()
            );
        }
        s.put_shard_frame_fee_total(&filter, 9, 7).unwrap();
        assert_eq!(s.get_shard_frame_fee_total(&filter, 9).unwrap(), Some(7));

        assert!(matches!(
            s.get_shard_clock_frame_header(&filter, 9),
            Err(QuilError::NotFound(_))
        ));
        let headerless = global::AppShardFrame::default().encode_to_vec();
        s.db.put(encoding::clock_shard_frame_key(&filter, 9), &headerless)
            .unwrap();
        let read = s.get_shard_clock_frame_header(&filter, 9);
        assert!(
            matches!(read, Err(QuilError::Serialization(_))),
            "HEADER-NOT-HELD: {read:?}"
        );
    }

    fn cached_frame(n: u64) -> global::GlobalFrame {
        global::GlobalFrame {
            header: Some(global::GlobalFrameHeader {
                frame_number: n,
                ..Default::default()
            }),
            requests: vec![global::MessageBundle::default()],
        }
    }

    /// Request row `index` of `height`, as stored.
    fn request_row(s: &RocksClockStore, height: u64, index: u16) -> Option<Vec<u8>> {
        let key = encoding::clock_global_frame_request_key(height, index);
        s.db.get(key).unwrap()
    }

    fn set_request_row(s: &RocksClockStore, height: u64, index: u16, row: &[u8]) {
        let key = encoding::clock_global_frame_request_key(height, index);
        s.db.put(key, row).unwrap();
    }

    /// A record that does not read is replaced whole, whatever is stored of
    /// it, and no other height's rows are.
    #[test]
    fn a_fill_replaces_a_record_that_does_not_read() {
        for header_stored in [true, false] {
            let s = test_db();
            s.warm_global_frame_cache().unwrap();
            for n in 1..=3 {
                s.put_global_frame(&cached_frame(n), None).unwrap();
            }
            for surplus in [1, 7, u16::MAX] {
                set_request_row(&s, 2, surplus, &[0xff; 12]);
            }
            s.global_memory.write_cache().invalidate_height(2);
            if !header_stored {
                s.db.delete(encoding::clock_global_frame_key(2)).unwrap();
            }
            let others = [request_row(&s, 1, 0), request_row(&s, 3, 0)];
            assert!(s.get_global_frame(2).is_err(), "setup: frame 2 reads");
            s.fill_global_frame(&cached_frame(2))
                .expect("fill_kept_the_surplus_rows");
            assert_eq!(s.get_global_frame(2).unwrap(), cached_frame(2));
            assert_eq!(request_row(&s, 2, u16::MAX), None);
            assert_eq!([request_row(&s, 1, 0), request_row(&s, 3, 0)], others);
            assert!(s.unrepaired_global_frame(0).is_none());
            assert_eq!(s.get_latest_frame_number(), Some(3));
            assert_eq!(s.get_earliest_frame_number(), Some(1));
        }
    }

    /// Filled where a record reads, the rows beyond the frame's own stay, as
    /// any upsert leaves them.
    #[test]
    fn a_fill_leaves_the_rows_of_a_record_that_reads() {
        let s = test_db();
        s.put_global_frame(&cached_frame(2), None).unwrap();
        let row = global::MessageBundle::default().encode_to_vec();
        set_request_row(&s, 2, 5, &row);
        s.fill_global_frame(&cached_frame(2)).unwrap();
        assert_eq!(
            request_row(&s, 2, 5),
            Some(row),
            "fill_dropped_a_readable_row"
        );
    }

    /// A damaged table block that holds only the record's own rows is out of
    /// the replaced record's way. One that holds a row of the next height too
    /// is not: the fill says so, until the record reads.
    #[test]
    fn a_fill_says_whether_the_record_reads_over_a_damaged_block() {
        use crate::test_damage::{flip_in_table, noise};
        for shared in [false, true] {
            let s = test_db();
            let row = noise(57, 64);
            s.put_global_frame(&cached_frame(2), None).unwrap();
            s.db.flush().unwrap();
            set_request_row(&s, 2, 1, &row);
            if shared {
                set_request_row(&s, 3, 0, &noise(58, 64));
            }
            s.db.flush().unwrap();
            flip_in_table(s.db.path(), &row);
            assert!(s.get_global_frame(2).is_err(), "setup: frame 2 reads");
            let filled = s.fill_global_frame(&cached_frame(2));
            assert_eq!(filled.is_err(), shared, "fill_misreports: {filled:?}");
            let named = s.unrepaired_global_frame(1).map(|(height, _)| height);
            assert_eq!(named, shared.then_some(2));
            assert!(s.unrepaired_global_frame(3).is_none());
            flip_in_table(s.db.path(), &row);
            assert_eq!(s.get_global_frame(2).unwrap(), cached_frame(2));
            assert!(s.unrepaired_global_frame(1).is_none(), "kept once it reads");
        }
    }

    #[test]
    fn archive_cache_publishes_only_committed_frames() {
        use store::ClockStore;
        let s = test_db();
        s.warm_global_frame_cache().unwrap();
        let txn = s.new_transaction(false).unwrap();
        s.put_global_clock_frame(&cached_frame(1), txn.as_ref())
            .unwrap();
        assert!(s.get_global_frame(1).is_err());
        assert!(s.global_memory.cache.read().unwrap().frames.is_empty());
        txn.abort().unwrap();
        assert!(s.get_global_frame(1).is_err());
        let txn = s.new_transaction(false).unwrap();
        s.put_global_frame(&cached_frame(2), Some(txn.as_ref()))
            .unwrap();
        txn.commit().unwrap();
        assert!(s
            .global_memory
            .cache
            .read()
            .unwrap()
            .frames
            .contains_key(&2));
        assert_eq!(s.get_global_frame(2).unwrap(), cached_frame(2));
        let txn = s.new_transaction(false).unwrap();
        s.put_global_clock_frame(&cached_frame(4), txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        assert!(s
            .global_memory
            .cache
            .read()
            .unwrap()
            .frames
            .contains_key(&4));
        let txn = s.new_transaction(false).unwrap();
        s.put_global_clock_frame_candidate(&cached_frame(3), txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        assert!(!s
            .global_memory
            .cache
            .read()
            .unwrap()
            .frames
            .contains_key(&3));
        let txn = s.new_transaction(false).unwrap();
        txn.delete(&encoding::clock_global_frame_key(2)).unwrap();
        txn.commit().unwrap();
        assert!(
            s.get_global_frame(2).is_err(),
            "raw transaction must invalidate cached frames"
        );
    }

    /// The committee-handoff flag day discards every application frame chain
    /// and keeps GLOBAL frames, GLOBAL cursors and application state.
    #[test]
    fn discarding_app_frame_history_keeps_global_frames_and_state() {
        use store::ClockStore;
        let s = test_db();
        let app = vec![0x55u8; 32];
        let child = [app.clone(), vec![0x01]].concat();
        for filter in [&app, &child] {
            for n in [1u64, 2, 300_000] {
                let frame = global::AppShardFrame {
                    header: Some(global::FrameHeader {
                        address: filter.to_vec(),
                        frame_number: n,
                        output: vec![n as u8; 516],
                        ..Default::default()
                    }),
                    ..Default::default()
                };
                let selector = vec![n as u8; 32];
                let txn = s.new_transaction(false).unwrap();
                s.stage_shard_clock_frame(&selector, &frame, txn.as_ref())
                    .unwrap();
                txn.commit().unwrap();
                let txn = s.new_transaction(false).unwrap();
                s.commit_shard_clock_frame(filter, n, &selector, txn.as_ref(), true)
                    .unwrap();
                txn.commit().unwrap();
                s.put_shard_frame_fee_total(filter, n, 7).unwrap();
                s.put_shard_frame_settlements(filter, n, &[1, 2]).unwrap();
            }
            s.db.put(
                encoding::consensus_materialized_cursor_key(filter),
                300_000u64.to_be_bytes(),
            )
            .unwrap();
            s.db.put(encoding::consensus_liveness_key(filter), [1])
                .unwrap();
        }
        s.put_global_frame(&cached_frame(9), None).unwrap();
        s.db.put(
            encoding::global_materialized_cursor_key(),
            9u64.to_be_bytes(),
        )
        .unwrap();
        s.db.put(encoding::consensus_liveness_key(&[]), [1])
            .unwrap();
        let state_key = [encoding::HYPERGRAPH_SHARD, 0x30, 0x01].to_vec();
        s.db.put(&state_key, [1]).unwrap();
        assert_eq!(s.app_frame_history_discarded().unwrap(), None);

        s.discard_app_frame_history(861_840).unwrap();
        for filter in [&app, &child] {
            assert!(s.get_latest_shard_clock_frame(filter).is_err());
            for n in [1u64, 2, 300_000] {
                assert!(s.get_shard_clock_frame(filter, n, false).is_err());
                assert_eq!(s.get_shard_frame_fee_total(filter, n).unwrap(), None);
                assert_eq!(s.get_shard_frame_settlements(filter, n).unwrap(), None);
            }
            assert!(s
                .db
                .get(encoding::consensus_materialized_cursor_key(filter))
                .unwrap()
                .is_none());
            assert!(s
                .db
                .get(encoding::consensus_liveness_key(filter))
                .unwrap()
                .is_none());
        }
        let mut staged = s.db.raw_iterator();
        staged.seek([encoding::CLOCK_FRAME, encoding::CLOCK_SHARD_STAGED]);
        assert!(staged.key().is_none_or(
            |key| !key.starts_with(&[encoding::CLOCK_FRAME, encoding::CLOCK_SHARD_STAGED])
        ));
        assert_eq!(s.get_global_frame(9).unwrap(), cached_frame(9));
        assert!(s
            .db
            .get(encoding::global_materialized_cursor_key())
            .unwrap()
            .is_some());
        assert!(
            s.db.get(encoding::consensus_liveness_key(&[]))
                .unwrap()
                .is_some(),
            "a GLOBAL row has no filter"
        );
        assert!(s.db.get(&state_key).unwrap().is_some());
        assert_eq!(s.app_frame_history_discarded().unwrap(), Some(861_840));
        s.discard_app_frame_history(861_848).unwrap();
        assert_eq!(s.app_frame_history_discarded().unwrap(), Some(861_848));
    }

    /// Holes between stored GLOBAL frame records, over the whole range or from
    /// a height, which a regular's periodic scan uses.
    #[test]
    fn frame_record_gaps_are_found_from_any_height() {
        let s = test_db();
        assert_eq!(s.global_frame_record_at_or_after(1).unwrap(), None);
        for n in [1u64, 2, 3, 5, 6, 9, 10] {
            s.put_global_frame(&cached_frame(n), None).unwrap();
        }
        assert_eq!(s.global_frame_record_at_or_after(0).unwrap(), Some(1));
        assert_eq!(s.global_frame_record_at_or_after(5).unwrap(), Some(5));
        assert_eq!(s.global_frame_record_at_or_after(7).unwrap(), Some(9));
        assert_eq!(s.global_frame_record_at_or_after(11).unwrap(), None);
        assert_eq!(s.global_frame_record_at_or_after(u64::MAX).unwrap(), None);
        assert_eq!(s.find_global_frame_record_gaps(), vec![(4, 4), (7, 8)]);
        assert_eq!(s.find_global_frame_record_gaps_from(5), vec![(7, 8)]);
        assert_eq!(
            s.find_global_frame_record_gaps_from(4),
            vec![(4, 4), (7, 8)],
            "the scan includes the hole at its lower boundary"
        );
        assert!(s.find_global_frame_record_gaps_from(9).is_empty());
        assert!(s.find_global_frame_record_gaps_from(11).is_empty());
        // A range that starts below the end is whole; one that starts at it
        // is left out, and `enough` ends the scan with the range reaching it.
        let within =
            |from, until, enough| s.find_global_frame_record_gaps_within(from, until, enough);
        assert_eq!(within(1, 8, 9), vec![(4, 4), (7, 8)]);
        assert_eq!(within(1, 7, 9), vec![(4, 4)]);
        assert_eq!(within(1, 11, 1), vec![(4, 4)]);
        assert_eq!(within(1, 11, 2), vec![(4, 4), (7, 8)]);
        assert!(within(4, 4, 9).is_empty());
    }

    #[test]
    fn archive_cache_byte_budget_evicts_oldest_and_tracks_every_removal() {
        let s = test_db();
        s.warm_global_frame_cache().unwrap();
        let size = held_size(&cached_frame(1));
        // Room for three frames and part of a fourth.
        s.global_memory.cache.write().unwrap().max_bytes = Some(size * 3 + size / 2);
        for n in 1..=6 {
            s.put_global_frame(&cached_frame(n), None).unwrap();
        }
        let resident = |s: &RocksClockStore| {
            let cache = s.global_memory.cache.read().unwrap();
            assert_eq!(
                cache.bytes,
                cache.frames.values().map(|(_, size)| *size).sum::<usize>()
            );
            (
                cache.frames.keys().copied().collect::<Vec<_>>(),
                cache.bytes,
            )
        };
        let (frames, bytes) = resident(&s);
        assert_eq!(frames, vec![4, 5, 6], "the oldest frames leave first");
        assert!(bytes <= size * 3 + size / 2);
        // Evicted frames are still served, from disk, without re-entering ahead
        // of the tip (an older frame is the first to be evicted again).
        assert_eq!(s.get_global_frame(1).unwrap(), cached_frame(1));
        assert_eq!(resident(&s).0, vec![4, 5, 6]);
        // Re-publishing a height replaces its accounting instead of adding to it.
        s.put_global_frame(&cached_frame(6), None).unwrap();
        assert_eq!(resident(&s).0, vec![4, 5, 6]);
        // Range pruning and invalidation keep the byte count exact.
        s.delete_global_frame_range(4, 4).unwrap();
        assert_eq!(resident(&s).0, vec![5, 6]);
        s.global_memory.cache.write().unwrap().invalidate();
        assert_eq!(resident(&s), (vec![], 0));
        // A single frame larger than the whole budget still stays resident.
        s.global_memory.cache.write().unwrap().max_bytes = Some(1);
        s.put_global_frame(&cached_frame(7), None).unwrap();
        assert_eq!(resident(&s).0, vec![7]);
    }

    #[test]
    fn archive_cache_retains_720_and_restores_after_restart() {
        use store::ClockStore;
        let s = test_db();
        s.warm_global_frame_cache().unwrap();
        for n in 0..725 {
            s.put_global_frame(&cached_frame(n), None).unwrap();
        }
        {
            let cache = s.global_memory.cache.read().unwrap();
            assert_eq!(cache.frames.len(), 720);
            assert_eq!(cache.frames.first_key_value().unwrap().0, &5);
        }
        // An old catchup read succeeds from disk without displacing the tip.
        assert_eq!(s.get_global_frame(0).unwrap(), cached_frame(0));
        assert!(!s
            .global_memory
            .cache
            .read()
            .unwrap()
            .frames
            .contains_key(&0));
        s.delete_global_frame_range(0, 4).unwrap();
        assert_eq!(
            s.global_memory.cache.read().unwrap().frames.len(),
            720,
            "pruning old history must preserve the hot window"
        );
        let reopened = RocksClockStore::new(s.db.clone());
        assert_eq!(reopened.warm_global_frame_cache().unwrap(), 720);
        assert_eq!(reopened.get_global_frame(724).unwrap(), cached_frame(724));
        // Remove backing bytes directly to demonstrate that a hot read needs no
        // DB access. Production mutations use store APIs, which invalidate.
        reopened
            .db
            .delete(encoding::clock_global_frame_key(724))
            .unwrap();
        assert_eq!(reopened.get_global_frame(724).unwrap(), cached_frame(724));
        reopened.delete_global_frame_range(723, 724).unwrap();
        assert!(reopened.get_global_frame(723).is_err());
        assert!(reopened.get_global_frame(724).is_err());
        reopened.get_global_frame(722).unwrap();
        reopened.reset_global_clock_frames().unwrap();
        assert!(reopened.get_global_frame(722).is_err());
        assert!(reopened
            .global_memory
            .cache
            .read()
            .unwrap()
            .frames
            .is_empty());
    }

    /// A frame carrying one committee handoff of `kib` KiB.
    fn handoff_frame(n: u64, kib: usize) -> global::GlobalFrame {
        use quil_types::proto::global::message_request::Request;
        global::GlobalFrame {
            header: Some(global::GlobalFrameHeader {
                frame_number: n,
                ..Default::default()
            }),
            requests: vec![global::MessageBundle {
                requests: vec![global::MessageRequest {
                    request: Some(Request::CommitteeHandoff(vec![n as u8; kib << 10])),
                    timestamp: n as i64,
                }],
                timestamp: n as i64,
            }],
        }
    }

    fn cached_numbers(s: &RocksClockStore) -> Vec<u64> {
        s.global_memory
            .cache
            .read()
            .unwrap()
            .frames
            .keys()
            .copied()
            .collect()
    }

    #[test]
    fn cache_budget_defaults_by_role() {
        if std::env::var_os("QUIL_GLOBAL_FRAME_CACHE_MB").is_some() {
            return;
        }
        let s = test_db();
        assert_eq!(
            s.set_global_frame_cache_budget(true),
            GLOBAL_FRAME_CACHE_MAX_BYTES
        );
        assert_eq!(
            s.set_global_frame_cache_budget(false),
            REGULAR_GLOBAL_FRAME_CACHE_MAX_BYTES
        );
        assert_eq!(
            s.global_frame_cache_stats().budget_bytes,
            REGULAR_GLOBAL_FRAME_CACHE_MAX_BYTES
        );
    }

    /// Large request bodies past the budget: the cache holds only the newest
    /// frames within it, live and after a restart, and every evicted frame is
    /// still served whole from the store without re-entering the cache.
    #[test]
    fn cache_budget_bounds_large_frames_and_store_serves_evicted_ones() {
        let s = test_db();
        s.warm_global_frame_cache().unwrap();
        let big = held_size(&handoff_frame(1, 96));
        assert!(big > 96 << 10, "the body is counted");
        let budget = 8 * big + big / 2;
        s.global_memory.cache.write().unwrap().max_bytes = Some(budget);
        for n in 1..=40 {
            s.put_global_frame(&handoff_frame(n, 96), None).unwrap();
            let stats = s.global_frame_cache_stats();
            assert!(stats.held_bytes <= budget, "frame {n}: {stats:?}");
        }
        let stats = s.global_frame_cache_stats();
        assert_eq!((stats.frames, stats.held_bytes), (8, 8 * big));
        assert_eq!(cached_numbers(&s), (33..=40).collect::<Vec<_>>());
        for n in [1, 20, 32] {
            assert_eq!(s.get_global_frame(n).unwrap(), handoff_frame(n, 96));
            assert_eq!(
                s.get_global_frame_header(n).unwrap(),
                handoff_frame(n, 96).header.unwrap()
            );
        }
        assert_eq!(cached_numbers(&s), (33..=40).collect::<Vec<_>>());
        assert_eq!(s.get_global_frame(40).unwrap(), handoff_frame(40, 96));

        // A restart restores the newest frames the budget keeps, then stops.
        let reopened = RocksClockStore::new(s.db.clone());
        reopened.global_memory.cache.write().unwrap().max_bytes = Some(budget);
        assert_eq!(reopened.warm_global_frame_cache().unwrap(), 8);
        assert_eq!(cached_numbers(&reopened), (33..=40).collect::<Vec<_>>());
        assert_eq!(reopened.get_global_frame(5).unwrap(), handoff_frame(5, 96));
    }

    /// The budget starts binding when large frames leave fewer than 720
    /// resident and stops once the frame bound sets what stays again, or the
    /// cache falls to half its budget after an invalidation. Small frames
    /// arriving while it binds do not flap it.
    #[test]
    fn cache_budget_binding_starts_and_stops_once_per_transition() {
        let s = test_db();
        s.warm_global_frame_cache().unwrap();
        let small = held_size(&cached_frame(1));
        // Large frames each hold about as much as 720 small ones.
        let kib = (GLOBAL_FRAME_CACHE_CAPACITY * small / 1024).max(64);
        let big = held_size(&handoff_frame(1, kib));
        s.global_memory.cache.write().unwrap().max_bytes = Some(4 * big + big / 2);
        let binding = |s: &RocksClockStore| {
            s.global_memory
                .cache
                .read()
                .unwrap()
                .binding_since
                .is_some()
        };

        for n in 1..=4 {
            s.put_global_frame(&handoff_frame(n, kib), None).unwrap();
            assert!(!binding(&s), "frame {n} fits");
        }
        s.put_global_frame(&handoff_frame(5, kib), None).unwrap();
        assert!(
            binding(&s),
            "the fifth large frame evicts the first by bytes"
        );
        assert_eq!(cached_numbers(&s), vec![2, 3, 4, 5]);

        // Small frames until the cache holds 720 again: one transition back.
        let mut transitions = 0;
        for n in 6..=760 {
            let before = binding(&s);
            s.put_global_frame(&cached_frame(n), None).unwrap();
            transitions += usize::from(before != binding(&s));
        }
        assert_eq!(transitions, 1, "binding stops once and stays stopped");
        assert!(!binding(&s));
        assert_eq!(
            s.global_frame_cache_stats().frames,
            GLOBAL_FRAME_CACHE_CAPACITY
        );

        // Large frames again bind it; an invalidation alone does not end
        // that, the next frame held under half the budget does.
        for n in 761..=770 {
            s.put_global_frame(&handoff_frame(n, kib), None).unwrap();
            if binding(&s) {
                break;
            }
        }
        assert!(binding(&s));
        s.global_memory.cache.write().unwrap().invalidate();
        assert!(binding(&s));
        s.put_global_frame(&cached_frame(771), None).unwrap();
        assert!(!binding(&s));
    }

    #[test]
    fn test_global_materialized_cursor_getter() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        let db = quil_forest::CoordinatedDb::new(rocksdb::DB::open(&opts, tmp.path()).unwrap());
        let store = RocksClockStore::new(db.clone());

        // Absent → None (fresh store; materializer treats as 0).
        assert_eq!(store.get_global_materialized_cursor(), None);

        // A raw 8-byte BE value at the single global key round-trips. In
        // production this value is staged into the hypergraph CRDT commit's
        // own batch (same shared DB); here we write it directly to isolate
        // the getter.
        let key = encoding::global_materialized_cursor_key();
        db.put(&key, 1234u64.to_be_bytes()).unwrap();
        assert_eq!(store.get_global_materialized_cursor(), Some(1234));

        // Overwrite reflects the latest value (single global key).
        db.put(&key, 5678u64.to_be_bytes()).unwrap();
        assert_eq!(store.get_global_materialized_cursor(), Some(5678));

        // A malformed (wrong-length) value is ignored (treated as absent).
        db.put(&key, [0u8; 3]).unwrap();
        assert_eq!(store.get_global_materialized_cursor(), None);
    }

    /// A state jump's cursor takes the unfinished-execution marker of the
    /// state it replaced with it; one that moves nothing replaced none.
    #[test]
    fn a_state_jump_cursor_clears_the_execution_marker_only_when_it_moves() {
        let s = test_db();
        let pending = encoding::global_execution_pending_key();
        s.put_global_materialized_cursor(5).unwrap();
        s.db.put(&pending, [1]).unwrap();
        for reached in [4, 5] {
            s.put_state_jump_cursor(reached).unwrap();
            assert_eq!(s.get_global_materialized_cursor(), Some(5));
            assert!(s.db.get(&pending).unwrap().is_some(), "at {reached}");
        }
        s.put_state_jump_cursor(9).unwrap();
        assert_eq!(s.get_global_materialized_cursor(), Some(9));
        assert_eq!(s.db.get(&pending).unwrap(), None);
    }

    #[test]
    fn test_put_get_global_frame() {
        let store = test_db();

        let frame = global::GlobalFrame {
            header: Some(global::GlobalFrameHeader {
                frame_number: 42,
                rank: 1,
                timestamp: 1000,
                difficulty: 200000,
                output: vec![0u8; 516],
                parent_selector: vec![0u8; 32],
                global_commitments: Vec::new(),
                prover_tree_commitment: Vec::new(),
                prover_tree_aux_roots: Vec::new(),
                world_state_size: 0,
                requests_root: Vec::new(),
                prover: vec![0u8; 32],
                public_key_signature_bls48581: None,
            }),
            requests: Vec::new(),
        };

        store.put_global_frame(&frame, None).unwrap();

        let loaded = store.get_global_frame(42).unwrap();
        assert_eq!(loaded.header.as_ref().unwrap().frame_number, 42);
        assert_eq!(loaded.header.as_ref().unwrap().difficulty, 200000);
    }

    /// The committed head must SURVIVE a restart. Mimics the CW `on_finalized`
    /// durable write (`put_global_clock_frame(&frame, &NoopTxn)` → falls to
    /// `put_global_frame(frame, None)` → `self.db.write` + `latest_index`),
    /// then closes and reopens the DB at the SAME path (a node restart). If the
    /// head reverts to the migration frame, the write path is not durable; if
    /// it survives here, the field revert-to-669975 is a STARTUP reset, not the
    /// write.
    #[test]
    fn committed_head_survives_reopen() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().to_path_buf();
        let make_frame = |n: u64| global::GlobalFrame {
            header: Some(global::GlobalFrameHeader {
                frame_number: n,
                output: vec![0u8; 516],
                parent_selector: vec![0u8; 32],
                prover: vec![0u8; 32],
                ..Default::default()
            }),
            requests: Vec::new(),
        };

        // Session 1: migration head 669975, then finalize 669976 + 669977.
        {
            let mut opts = rocksdb::Options::default();
            opts.create_if_missing(true);
            let db = quil_forest::CoordinatedDb::new(rocksdb::DB::open(&opts, &path).unwrap());
            let store = RocksClockStore::new(db.clone());
            store.put_global_frame(&make_frame(669975), None).unwrap();
            assert_eq!(store.get_latest_frame_number(), Some(669975));
            store.put_global_frame(&make_frame(669976), None).unwrap();
            store.put_global_frame(&make_frame(669977), None).unwrap();
            assert_eq!(store.get_latest_frame_number(), Some(669977));
            drop(store);
            drop(db); // close (shutdown)
        }

        // Session 2: reopen SAME path (restart). Head must still be 669977.
        {
            let mut opts = rocksdb::Options::default();
            opts.create_if_missing(true);
            let db = quil_forest::CoordinatedDb::new(rocksdb::DB::open(&opts, &path).unwrap());
            let store = RocksClockStore::new(db);
            assert_eq!(
                store.get_latest_frame_number(),
                Some(669977),
                "committed head must survive restart (not revert to migration head)"
            );
        }
    }

    #[test]
    fn frame_outcomes_round_trip() {
        use store::{ClockStore, RequestOutcome, RequestStatus};
        let s = test_db();
        // Absent → empty.
        assert!(s.get_global_clock_frame_outcomes(7).unwrap().is_empty());
        let outcomes = vec![
            RequestOutcome {
                status: RequestStatus::Succeeded,
                error: String::new(),
            },
            RequestOutcome {
                status: RequestStatus::Rejected,
                error: "bad signature".into(),
            },
            RequestOutcome {
                status: RequestStatus::Failed,
                error: "insufficient balance".into(),
            },
            RequestOutcome {
                status: RequestStatus::Skipped,
                error: "encoded payload < 4 bytes (no type prefix)".into(),
            },
        ];
        s.put_global_clock_frame_outcomes(7, &outcomes).unwrap();
        assert_eq!(s.get_global_clock_frame_outcomes(7).unwrap(), outcomes);
        // Distinct frames are independent.
        assert!(s.get_global_clock_frame_outcomes(8).unwrap().is_empty());
        // Overwrite replaces.
        let one = vec![RequestOutcome {
            status: RequestStatus::Succeeded,
            error: String::new(),
        }];
        s.put_global_clock_frame_outcomes(7, &one).unwrap();
        assert_eq!(s.get_global_clock_frame_outcomes(7).unwrap(), one);
    }

    /// Production stages an application frame and commits it in the next
    /// transaction. The commit keeps only the canonical copy, and committing
    /// the same frame again (after a restart) still finds it.
    #[test]
    fn a_committed_shard_frame_keeps_only_its_canonical_copy() {
        use store::ClockStore;
        let dir = tempfile::tempdir().unwrap();
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        let s = RocksClockStore::new(quil_forest::CoordinatedDb::new(
            rocksdb::DB::open(&opts, dir.path()).unwrap(),
        ));
        let filter = vec![3u8; 35];
        let selector = vec![6u8; 32];
        let frame = global::AppShardFrame {
            header: Some(global::FrameHeader {
                address: filter.clone(),
                frame_number: 6,
                ..Default::default()
            }),
            ..Default::default()
        };
        let staged = encoding::clock_shard_staged_key(&selector, 6);
        let txn = s.new_transaction(false).unwrap();
        s.stage_shard_clock_frame(&selector, &frame, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        assert!(s.db.get(&staged).unwrap().is_some());

        let txn = s.new_transaction(false).unwrap();
        s.commit_shard_clock_frame(&filter, 6, &selector, txn.as_ref(), false)
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(s.get_shard_clock_frame(&filter, 6, false).unwrap(), frame);
        assert_eq!(s.get_latest_shard_clock_frame(&filter).unwrap(), frame);
        assert!(
            s.db.get(&staged).unwrap().is_none(),
            "the staged copy outlived its commit"
        );

        let txn = s.new_transaction(false).unwrap();
        s.commit_shard_clock_frame(&filter, 6, &selector, txn.as_ref(), false)
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(s.get_latest_shard_clock_frame(&filter).unwrap(), frame);
    }

    /// A staged frame is keyed by its selector only; the durable commit, like
    /// the overlay's, installs it only at the shard and height its header names.
    #[test]
    fn a_staged_shard_frame_is_committed_only_at_its_own_destination() {
        use store::ClockStore;
        let dir = tempfile::tempdir().unwrap();
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        let s = RocksClockStore::new(quil_forest::CoordinatedDb::new(
            rocksdb::DB::open(&opts, dir.path()).unwrap(),
        ));
        let filter = vec![3u8; 35];
        let other = vec![4u8; 35];
        let selector = vec![6u8; 32];
        let frame = global::AppShardFrame {
            header: Some(global::FrameHeader {
                address: filter.clone(),
                frame_number: 6,
                ..Default::default()
            }),
            ..Default::default()
        };
        let staged = encoding::clock_shard_staged_key(&selector, 6);
        let txn = s.new_transaction(false).unwrap();
        s.stage_shard_clock_frame(&selector, &frame, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();

        let txn = s.new_transaction(false).unwrap();
        assert!(
            s.commit_shard_clock_frame(&other, 6, &selector, txn.as_ref(), false)
                .is_err(),
            "another shard"
        );
        txn.commit().unwrap();
        assert!(s.get_shard_clock_frame(&other, 6, false).is_err());
        assert!(s.get_latest_shard_clock_frame(&other).is_err());
        assert!(
            s.db.get(&staged).unwrap().is_some(),
            "a refused commit keeps the staged copy"
        );

        let txn = s.new_transaction(false).unwrap();
        s.commit_shard_clock_frame(&filter, 6, &selector, txn.as_ref(), false)
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(s.get_shard_clock_frame(&filter, 6, false).unwrap(), frame);
    }

    #[test]
    fn global_candidates_are_atomic_resumable_and_range_bounded() {
        use store::ClockStore;
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            let mut opts = rocksdb::Options::default();
            opts.create_if_missing(true);
            RocksClockStore::new(quil_forest::CoordinatedDb::new(
                rocksdb::DB::open(&opts, dir.path()).unwrap(),
            ))
        };
        let s = open();
        let mut frame = cached_frame(12);
        frame.header.as_mut().unwrap().output = vec![12; 516];
        frame.requests = vec![global::MessageBundle::default(); 3];
        let digest =
            quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output)
                .unwrap();
        let txn = s.new_transaction(false).unwrap();
        s.put_global_clock_frame_candidate(&frame, txn.as_ref())
            .unwrap();
        assert!(s.get_global_clock_frame_candidate(12, &digest).is_err());
        txn.abort().unwrap();
        assert!(s
            .range_global_clock_frame_candidates(0, u64::MAX, 1)
            .unwrap()
            .is_empty());
        let txn = s.new_transaction(false).unwrap();
        s.put_global_clock_frame_candidate(&frame, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(
            s.get_global_clock_frame_candidate(12, &digest).unwrap(),
            frame
        );
        drop(s);
        let s = open();
        assert_eq!(
            s.range_global_clock_frame_candidates(12, 12, 1).unwrap(),
            vec![frame.clone()]
        );
        assert!(s
            .range_global_clock_frame_candidates(13, u64::MAX, 1)
            .unwrap()
            .is_empty());
        assert!(s
            .range_global_clock_frame_candidates(0, 11, 1)
            .unwrap()
            .is_empty());
        assert!(s
            .range_global_clock_frame_candidates(0, u64::MAX, 0)
            .unwrap()
            .is_empty());
        // A replacement cannot retain trailing requests from its previous body.
        frame.requests.truncate(1);
        let txn = s.new_transaction(false).unwrap();
        s.put_global_clock_frame_candidate(&frame, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(
            s.get_global_clock_frame_candidate(12, &digest).unwrap(),
            frame
        );
        assert!(
            s.get_latest_global_clock_frame().is_err(),
            "candidates cannot advance the canonical head"
        );
    }

    /// The highest certified candidate in a range, found from headers alone:
    /// candidates without a certificate (proposals and votes) above it are
    /// passed over, the range bounds it, and none in range answers `None`.
    #[test]
    fn the_highest_certified_candidate_passes_over_uncertified_ones() {
        use store::ClockStore;
        let s = test_db();
        let candidate = |n: u64, certified: bool| {
            let mut frame = cached_frame(n);
            let header = frame.header.as_mut().unwrap();
            header.output = vec![n as u8; 516];
            header.public_key_signature_bls48581 =
                certified.then(|| quil_types::proto::keys::Bls48581AggregateSignature {
                    signature: vec![7; 74],
                    ..Default::default()
                });
            frame.requests = vec![global::MessageBundle::default(); 2];
            frame
        };
        assert_eq!(
            s.highest_certified_global_clock_frame_candidate(0, u64::MAX)
                .unwrap(),
            None
        );
        for (n, certified) in [(10, true), (11, true), (12, false), (13, false)] {
            let txn = s.new_transaction(false).unwrap();
            s.put_global_clock_frame_candidate(&candidate(n, certified), txn.as_ref())
                .unwrap();
            txn.commit().unwrap();
        }
        let highest = |min, max| {
            s.highest_certified_global_clock_frame_candidate(min, max)
                .unwrap()
                .and_then(|frame| frame.header.map(|h| h.frame_number))
        };
        assert_eq!(highest(0, u64::MAX), Some(11));
        assert_eq!(highest(10, 10), Some(10));
        assert_eq!(highest(12, 13), None, "uncertified candidates only");
        assert_eq!(highest(0, 9), None);
        assert_eq!(highest(11, 10), None);
        // The whole frame, its requests included.
        assert_eq!(
            s.highest_certified_global_clock_frame_candidate(0, 12)
                .unwrap(),
            Some(candidate(11, true))
        );
    }

    #[test]
    fn a_certificate_less_rewrite_keeps_the_stored_finalization_certificate() {
        use store::ClockStore;
        let s = test_db();
        let mut plain = cached_frame(7);
        plain.header.as_mut().unwrap().output = vec![7; 516];
        let digest =
            quil_crypto::poseidon::hash_bytes_to_32(&plain.header.as_ref().unwrap().output)
                .unwrap();
        let mut certified = plain.clone();
        certified
            .header
            .as_mut()
            .unwrap()
            .public_key_signature_bls48581 = Some(proto::keys::Bls48581AggregateSignature {
            signature: b"CWCT-finalization".to_vec(),
            ..Default::default()
        });
        struct Direct;
        impl store::Transaction for Direct {
            fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn set(&self, _: &[u8], _: &[u8]) -> Result<()> {
                Ok(())
            }
            fn commit(self: Box<Self>) -> Result<()> {
                Ok(())
            }
            fn delete(&self, _: &[u8]) -> Result<()> {
                Ok(())
            }
            fn abort(self: Box<Self>) -> Result<()> {
                Ok(())
            }
            fn new_iter(&self, _: &[u8], _: &[u8]) -> Result<Box<dyn store::Iterator>> {
                Err(QuilError::Store("unused".into()))
            }
            fn delete_range(&self, _: &[u8], _: &[u8]) -> Result<()> {
                Ok(())
            }
            fn as_any(&self) -> &dyn std::any::Any {
                self
            }
        }
        // A notarized, certificate-less candidate is upgraded by finalization.
        s.put_global_clock_frame_candidate(&plain, &Direct).unwrap();
        assert_eq!(
            s.get_global_clock_frame_candidate(7, &digest).unwrap(),
            plain
        );
        s.put_global_clock_frame_candidate(&certified, &Direct)
            .unwrap();
        assert_eq!(
            s.get_global_clock_frame_candidate(7, &digest).unwrap(),
            certified
        );
        // Later ancestor persistence, direct or transactional, keeps it.
        s.put_global_clock_frame_candidate(&plain, &Direct).unwrap();
        let txn = s.new_transaction(false).unwrap();
        s.put_global_clock_frame_candidate(&plain, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(
            s.get_global_clock_frame_candidate(7, &digest).unwrap(),
            certified
        );
        assert_eq!(
            s.range_global_clock_frame_candidates(7, 7, 4).unwrap(),
            vec![certified]
        );
    }

    #[test]
    fn test_latest_earliest() {
        let store = test_db();

        let make_frame = |n: u64| global::GlobalFrame {
            header: Some(global::GlobalFrameHeader {
                frame_number: n,
                ..Default::default()
            }),
            requests: Vec::new(),
        };

        store.put_global_frame(&make_frame(10), None).unwrap();
        store.put_global_frame(&make_frame(20), None).unwrap();
        store.put_global_frame(&make_frame(5), None).unwrap();

        let latest = store.get_latest_global_frame().unwrap();
        assert_eq!(latest.header.unwrap().frame_number, 20);

        let earliest = store.get_earliest_global_frame().unwrap();
        assert_eq!(earliest.header.unwrap().frame_number, 5);
    }

    /// The latest header read alone is the latest whole frame's, whether the
    /// cache holds that frame or only the store does.
    #[test]
    fn the_latest_global_header_is_the_latest_frames() {
        use store::ClockStore;
        let written = test_db();
        for n in [10, 20, 5] {
            let mut frame = cached_frame(n);
            frame.header.as_mut().unwrap().output = vec![n as u8; 516];
            written.put_global_frame(&frame, None).unwrap();
        }
        let reopened = RocksClockStore::new(written.db.clone());
        for (store, name) in [(&reopened, "store"), (&written, "cache")] {
            let header = store.get_latest_global_clock_frame_header().unwrap();
            assert_eq!(header.frame_number, 20, "NOT-THE-LATEST-HEADER: {name}");
            let frame = store.get_latest_global_clock_frame().unwrap();
            assert_eq!(Some(header), frame.header, "{name}");
        }
    }

    /// The latest header read alone reads no request row: a row that does
    /// not decode fails the whole frame's read only.
    #[test]
    fn the_latest_global_header_is_read_without_its_requests() {
        use store::ClockStore;
        let written = test_db();
        written.put_global_frame(&cached_frame(7), None).unwrap();
        set_request_row(&written, 7, 0, &[0xff]);
        let reopened = RocksClockStore::new(written.db.clone());
        assert!(
            reopened.get_latest_global_clock_frame().is_err(),
            "premise: the row does not decode"
        );
        let header = reopened.get_latest_global_clock_frame_header();
        assert_eq!(
            header.ok().map(|header| header.frame_number),
            Some(7),
            "READ-THE-REQUESTS: the header's own record is whole"
        );
    }

    /// Where nothing is stored, neither read finds a latest frame.
    #[test]
    fn the_latest_global_header_is_not_found_where_nothing_is_stored() {
        use store::ClockStore;
        let s = test_db();
        let frame = s.get_latest_global_clock_frame().map(|frame| frame.header);
        assert!(matches!(frame, Err(QuilError::NotFound(_))), "{frame:?}");
        let header = s.get_latest_global_clock_frame_header();
        assert!(
            matches!(header, Err(QuilError::NotFound(_))),
            "HEADER-OF-NO-FRAME: {header:?}"
        );
    }

    /// A latest index that is damaged, or whose frame has no record, is no
    /// empty clock: the header read fails with another error than `NotFound`,
    /// until the next canonical frame repairs the index.
    #[test]
    fn a_latest_index_without_its_frame_is_not_an_empty_clock() {
        use store::ClockStore;
        let nine = 9u64.to_be_bytes();
        let apart = cached_frame(9).header.unwrap();
        for (case, index, kept_apart) in [
            ("no record", &nine[..], false),
            ("a header kept apart", &nine[..], true),
            ("a short index", &nine[..3], false),
            ("an empty index", &nine[..0], false),
        ] {
            let s = test_db();
            if kept_apart {
                s.put_global_header_apart(&apart).unwrap();
                assert_eq!(s.get_global_clock_frame_header(9).unwrap(), apart);
            }
            s.db.put(encoding::clock_global_latest_index(), index)
                .unwrap();
            let header = s.get_latest_global_clock_frame_header();
            assert!(
                matches!(&header, Err(error) if !matches!(error, QuilError::NotFound(_))),
                "DAMAGE-READ-AS-EMPTY: {case}: {header:?}"
            );
            s.put_global_frame(&cached_frame(10), None).unwrap();
            let header = s.get_latest_global_clock_frame_header();
            assert_eq!(
                header.ok().map(|header| header.frame_number),
                Some(10),
                "NOT-REPAIRED: {case}"
            );
        }
    }

    /// Frame records used by the gap-scan tests: only the frame number
    /// matters, but `put_global_frame` needs a well-formed header.
    fn gap_test_frame(n: u64) -> global::GlobalFrame {
        global::GlobalFrame {
            header: Some(global::GlobalFrameHeader {
                frame_number: n,
                output: vec![0u8; 516],
                parent_selector: vec![0u8; 32],
                prover: vec![0u8; 32],
                ..Default::default()
            }),
            requests: Vec::new(),
        }
    }

    /// A hole BELOW the lowest stored record is a gap like any other, and the
    /// scan must report it.
    ///
    /// It used to anchor every hole on a present record on BOTH sides (it only
    /// emitted `(prev+1, n-1)` between two iterated keys), so the range under
    /// the floor was structurally invisible — no amount of rescanning could
    /// ever surface it, and nothing else revisits frames below the store's
    /// lowest record, so the hole was permanent.
    ///
    /// The scan is the only layer that can see the keyspace, so it is the
    /// layer that has to report this — but on a bootstrapped node the range it
    /// reports is fictional (genesis is a record, so `earliest` is genesis),
    /// and the caller is required to clamp it to the network floor.
    #[test]
    fn hole_below_the_lowest_stored_frame_is_reported_as_a_gap() {
        let store = test_db();
        // Floor at 500, plus an ordinary internal hole at 503..=504 so the
        // two kinds of gap are distinguished by the same call.
        for n in [500, 501, 502, 505] {
            store.put_global_frame(&gap_test_frame(n), None).unwrap();
        }

        assert_eq!(
            store.find_global_frame_record_gaps(),
            vec![(1, 499), (503, 504)],
            "the range below the lowest stored record must be reported \
             alongside the internal holes",
        );
    }

    /// Contrast: a store whose records start at the lowest backfillable height
    /// has no floor gap. Frame 0 is the store's empty sentinel (`unwrap_or(0)`
    /// on the latest/earliest indices), so 1 is the floor, not 0.
    #[test]
    fn no_floor_gap_when_records_start_at_the_lowest_height() {
        let store = test_db();
        for n in 1..=4 {
            store.put_global_frame(&gap_test_frame(n), None).unwrap();
        }
        assert_eq!(
            store.find_global_frame_record_gaps(),
            Vec::<(u64, u64)>::new()
        );
    }

    /// Contrast: an EMPTY store has no floor gap either. There is no record to
    /// anchor a descent on, and the poller's forward-fill owns this case
    /// (#587) — reporting `(1, head-1)` here would duplicate that work against
    /// a head this scan cannot see.
    #[test]
    fn empty_store_reports_no_gaps() {
        let store = test_db();
        assert_eq!(
            store.find_global_frame_record_gaps(),
            Vec::<(u64, u64)>::new()
        );
    }
}

// =====================================================================
// ClockStore trait implementation — bridges RocksClockStore to the
// generic ClockStore trait used by consensus components.
// =====================================================================

// ClockStore trait adapter. Only global frame read/write is backed by
// RocksDB; everything else stubs out for now.
use num_bigint::BigInt;
use quil_types::proto;

/// A real RocksDB-backed `Transaction` for ClockStore writes. Wraps a
/// `WriteBatch` so multi-write operations (frame header + requests +
/// latest/earliest indices, or frame + QC) commit atomically.
pub(crate) struct RocksClockTxn {
    pub(crate) batch: std::sync::Mutex<rocksdb::WriteBatch>,
    db: quil_forest::CoordinatedDb,
    global_memory: Arc<GlobalFrameMemory>,
    global_frames: Mutex<Vec<(Arc<GlobalFrameMemory>, Arc<global::GlobalFrame>)>>,
    /// The request-retention boundary the headers-only frames staged here
    /// need: one past the highest. `0` without one.
    requests_stripped_below: std::sync::atomic::AtomicU64,
    invalidate_global_cache: std::sync::atomic::AtomicBool,
}

impl RocksClockTxn {
    fn note_raw_global_key(&self, key: &[u8]) {
        if key.starts_with(&[encoding::CLOCK_FRAME, encoding::CLOCK_GLOBAL_FRAME])
            || key.starts_with(&[encoding::CLOCK_FRAME, encoding::CLOCK_GLOBAL_FRAME_REQUEST])
        {
            self.invalidate_global_cache
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl store::Transaction for RocksClockTxn {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.db
            .get(key)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn set(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.batch.lock().unwrap().put(key, value);
        self.note_raw_global_key(key);
        Ok(())
    }
    fn commit(self: Box<Self>) -> Result<()> {
        let _writes = self.global_memory.lock_writes("clock transaction commit");
        let mut batch = self.batch.into_inner().unwrap();
        if let Some(highest) = self.requests_stripped_below.into_inner().checked_sub(1) {
            let retained = encoding::clock_global_requests_retained_index();
            let stored = self
                .db
                .get(&retained)
                .map_err(|e| QuilError::Store(e.to_string()))?;
            let stored = RocksClockStore::decode_u64_index(stored);
            if let Some(from) = RocksClockStore::raised_boundary(stored, highest) {
                batch.put(retained, from.to_be_bytes());
            }
        }
        self.db
            .write(batch)
            .map_err(|e| QuilError::Store(e.to_string()))?;
        let invalidate = self.invalidate_global_cache.into_inner();
        if invalidate {
            self.global_memory.write_cache().invalidate();
        }
        for (memory, frame) in self.global_frames.into_inner().unwrap() {
            if invalidate {
                memory.write_cache().invalidate();
            } else {
                memory.write_cache().publish(frame);
            }
        }
        Ok(())
    }
    fn delete(&self, key: &[u8]) -> Result<()> {
        self.batch.lock().unwrap().delete(key);
        self.note_raw_global_key(key);
        Ok(())
    }
    fn abort(self: Box<Self>) -> Result<()> {
        Ok(())
    }
    fn new_iter(&self, _: &[u8], _: &[u8]) -> Result<Box<dyn store::Iterator>> {
        Err(QuilError::Internal(
            "RocksClockTxn iterator not implemented".into(),
        ))
    }
    fn delete_range(&self, lower: &[u8], upper: &[u8]) -> Result<()> {
        self.batch.lock().unwrap().delete_range(lower, upper);
        // Raw range operations are uncommon maintenance operations; invalidate
        // conservatively because a range can span both frame key namespaces.
        self.invalidate_global_cache
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// If `txn` is a `RocksClockTxn`, stage `op` into its write batch and
/// return `true`; else return `false` so the caller can fall back to
/// a direct DB write.
#[inline]
fn with_clock_batch<F>(txn: &dyn store::Transaction, op: F) -> bool
where
    F: FnOnce(&mut rocksdb::WriteBatch),
{
    if let Some(rt) = txn.as_any().downcast_ref::<RocksClockTxn>() {
        let mut guard = rt.batch.lock().unwrap();
        op(&mut *guard);
        true
    } else {
        false
    }
}

/// A stored `AppShardFrame` read for its header only: the requests (tag 2)
/// and the storage attestation are skipped undecoded.
#[derive(Clone, PartialEq, prost::Message)]
struct StoredShardFrameHeader {
    #[prost(message, optional, tag = "1")]
    header: Option<global::FrameHeader>,
}

impl store::ClockStore for RocksClockStore {
    fn backing_store_identity(&self) -> Option<store::BackingStoreIdentity> {
        Some(self.db.backing_store_identity())
    }
    fn prepare_execution_publication(
        &self,
    ) -> Result<Box<dyn store::ExecutionPublicationObserver + '_>> {
        // Clock writers hold this briefly; a conflict here discards an
        // executed frame, so wait them out within a deadline.
        let patience = quil_types::lock_patience::Patience::new();
        let holder = || {
            let hold = self.global_memory.writer_hold.lock().ok()?;
            hold.current.map(|(name, _)| name.to_owned())
        };
        let writes = patience
            .lock_held_by("GLOBAL frame writer", &self.global_memory.writes, holder)
            .ok_or_else(|| {
                QuilError::ExecutionUnavailable(
                    "clock publication writer is busy or poisoned".into(),
                )
            })?;
        if self.global_memory.cache.is_poisoned() {
            return Err(QuilError::ExecutionUnavailable(
                "clock publication cache is poisoned".into(),
            ));
        }
        Ok(Box::new(ClockPublication {
            memory: &self.global_memory,
            _writes: self
                .global_memory
                .hold_writes(writes, "execution publication"),
        }))
    }
    fn new_transaction(&self, _: bool) -> Result<Box<dyn store::Transaction>> {
        Ok(Box::new(RocksClockTxn {
            batch: std::sync::Mutex::new(rocksdb::WriteBatch::default()),
            db: self.db.clone(),
            global_memory: self.global_memory.clone(),
            global_frames: Mutex::new(Vec::new()),
            requests_stripped_below: std::sync::atomic::AtomicU64::new(0),
            invalidate_global_cache: std::sync::atomic::AtomicBool::new(false),
        }))
    }
    fn get_latest_global_clock_frame(&self) -> Result<proto::global::GlobalFrame> {
        self.get_latest_global_frame()
    }
    fn get_latest_global_clock_frame_header(&self) -> Result<proto::global::GlobalFrameHeader> {
        self.get_latest_global_frame_header()
    }
    fn get_earliest_global_clock_frame(&self) -> Result<proto::global::GlobalFrame> {
        self.get_earliest_global_frame()
    }
    fn get_global_clock_frame(&self, n: u64) -> Result<proto::global::GlobalFrame> {
        self.get_global_frame(n)
    }
    fn get_global_clock_frame_header(&self, n: u64) -> Result<proto::global::GlobalFrameHeader> {
        self.get_global_frame_header(n)
    }
    fn put_global_clock_frame(
        &self,
        f: &proto::global::GlobalFrame,
        t: &dyn store::Transaction,
    ) -> Result<()> {
        header_is_enough(self.put_global_frame_via_txn(f, t))
    }
    fn put_global_clock_frame_header(
        &self,
        header: &proto::global::GlobalFrameHeader,
    ) -> Result<()> {
        self.keep_global_headers_only()?;
        let frame = proto::global::GlobalFrame {
            header: Some(header.clone()),
            requests: Vec::new(),
        };
        header_is_enough(self.put_global_frame(&frame, None))
    }
    fn put_global_clock_frame_candidate(
        &self,
        frame: &proto::global::GlobalFrame,
        t: &dyn store::Transaction,
    ) -> Result<()> {
        // Store the candidate keyed by (frame_number, identity).
        // Identity = Poseidon(output) — same derivation as
        // `GlobalState::compute_identity` in quil-engine. Without this
        // entry, `prove_next_state` for rank N+1 cannot resolve its
        // unfinalized prior frame, and the leader's event loop exits
        // with "building on fork or needs sync" the moment its own
        // QC arrives.
        //
        // Layout mirrors Go's `PebbleClockStore.PutGlobalClockFrameCandidate`
        // (`node/store/clock.go:1143`): the header is stored alone at the
        // candidate key, and each request bundle goes to its own
        // `clockGlobalFrameRequestCandidateKey`. Storing the whole
        // GlobalFrame at the candidate key produces decode errors on
        // read (the getter expects a GlobalFrameHeader).
        use prost::Message as _;
        let header = match frame.header.as_ref() {
            Some(h) => h,
            None => return Ok(()),
        };
        let identity = quil_crypto::poseidon::hash_bytes_to_32(&header.output)
            .map(|h| h.to_vec())
            .unwrap_or_default();
        let frame_number = header.frame_number;

        if frame.requests.len() > usize::from(u16::MAX) + 1 {
            return Err(QuilError::InvalidArgument(
                "too many candidate requests".into(),
            ));
        }
        let header_bytes = header.encode_to_vec();
        let key = encoding::clock_global_frame_candidate_key(frame_number, &identity);
        // A finalization certificate rides in the header's signature field,
        // and restart recovery needs it. A later certificate-less write of the
        // same frame (a proposal or vote persisting it as an ancestor) keeps
        // the stored header: the key binds the VDF output, which binds the
        // header fields and body commitment.
        let certified = |h: &proto::global::GlobalFrameHeader| {
            h.public_key_signature_bls48581
                .as_ref()
                .is_some_and(|s| !s.signature.is_empty())
        };
        let keep_header = !certified(header)
            && self
                .db
                .get(&key)
                .map_err(|e| QuilError::Store(e.to_string()))?
                .and_then(|stored| proto::global::GlobalFrameHeader::decode(stored.as_slice()).ok())
                .is_some_and(|stored| stored.frame_number == frame_number && certified(&stored));
        let start = encoding::clock_global_frame_request_candidate_key(&identity, frame_number, 0);
        let mut end = start[..start.len() - 2].to_vec();
        end.extend_from_slice(&[0xff; 3]);
        let requests: Vec<(Vec<u8>, Vec<u8>)> = frame
            .requests
            .iter()
            .enumerate()
            .map(|(i, request)| {
                (
                    encoding::clock_global_frame_request_candidate_key(
                        &identity,
                        frame_number,
                        i as u16,
                    ),
                    request.encode_to_vec(),
                )
            })
            .collect();
        let write = |batch: &mut rocksdb::WriteBatch| {
            if !keep_header {
                batch.put(&key, &header_bytes);
            }
            batch.delete_range(&start, &end);
            for (key, request) in &requests {
                batch.put(key, request);
            }
        };
        if !with_clock_batch(t, write) {
            // Candidates are outside every execution footprint. Declaring them
            // lets a concurrent finalization publish unless it read them.
            let store = |e: quil_forest::DatabaseCommitError| QuilError::Store(e.to_string());
            let mut batch = quil_forest::DisjointBatch::new(encoding::GLOBAL_CANDIDATE_PREFIXES);
            if !keep_header {
                batch.put(&key, &header_bytes).map_err(store)?;
            }
            batch.delete_range(&start, &end).map_err(store)?;
            for (key, request) in &requests {
                batch.put(key, request).map_err(store)?;
            }
            // Consensus must not emit a vote before the complete body survives
            // a crash. Header and requests share one synced WAL batch.
            let mut options = rocksdb::WriteOptions::default();
            options.set_sync(true);
            self.db.write_disjoint(batch, &options).map_err(store)?;
        }
        Ok(())
    }
    fn get_global_clock_frame_candidate(
        &self,
        frame_number: u64,
        selector: &[u8],
    ) -> Result<proto::global::GlobalFrame> {
        // Mirror Go's `PebbleClockStore.GetGlobalClockFrameCandidate`
        // (`node/store/clock.go:1193`). Go stores the candidate as
        // `proto.Marshal(frame.Header)` at the candidate key — i.e.
        // just the `GlobalFrameHeader` — and the request bundles
        // separately under `clockGlobalFrameRequestCandidateKey`.
        // Reading the candidate key as a `GlobalFrame` directly was a
        // silent bug: prost decoded zero-valued defaults for the
        // non-matching fields and the caller proceeded with an empty
        // frame, which the forks tree quietly rejected.
        let key = encoding::clock_global_frame_candidate_key(frame_number, selector);
        let snapshot = self.db.snapshot();
        let header_bytes = match snapshot
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?
        {
            Some(b) => b,
            None => return self.get_global_frame(frame_number),
        };
        let mut recovered_bytes = header_bytes.len();
        if recovered_bytes > 64 * 1024 * 1024 {
            return Err(QuilError::Store(
                "global candidate header exceeds 64 MiB".into(),
            ));
        }
        // Read as GlobalFrameHeader (Go's format). If that fails, an
        // older Rust build wrote the whole GlobalFrame at this key —
        // try that fallback and extract the header. Recovers stores
        // touched by the pre-fix put_global_clock_frame_candidate.
        let (header, embedded_requests) =
            match proto::global::GlobalFrameHeader::decode(header_bytes.as_slice()) {
                Ok(h) if h.frame_number != 0 || frame_number == 0 => (h, Vec::new()),
                _ => {
                    // The header-as-GlobalFrame decode either errored or
                    // produced a frame_number=0 header that doesn't match
                    // our lookup, which is the prost signature of a
                    // wire-type mismatch. Try the full GlobalFrame layout.
                    let frame = proto::global::GlobalFrame::decode(header_bytes.as_slice())
                        .map_err(|e| {
                            QuilError::Serialization(format!(
                                "candidate decode at frame {}: {}",
                                frame_number, e
                            ))
                        })?;
                    let h = frame.header.ok_or_else(|| {
                        QuilError::NotFound(format!(
                            "candidate at frame {} has no header",
                            frame_number
                        ))
                    })?;
                    (h, frame.requests)
                }
            };

        // Reassemble the per-frame request bundles. Each request is
        // stored at a separate `[0x00, 0xF8, selector, frame, idx]`
        // key; iterate by index until the first miss.
        let mut requests: Vec<proto::global::MessageBundle> = embedded_requests;
        if requests.is_empty() {
            for i in 0u16..=u16::MAX {
                let req_key =
                    encoding::clock_global_frame_request_candidate_key(selector, frame_number, i);
                let req_bytes = match snapshot
                    .get(&req_key)
                    .map_err(|e| QuilError::Store(e.to_string()))?
                {
                    Some(b) => b,
                    None => break,
                };
                recovered_bytes = recovered_bytes.saturating_add(req_bytes.len());
                if recovered_bytes > 64 * 1024 * 1024 {
                    return Err(QuilError::Store(
                        "global candidate body exceeds 64 MiB".into(),
                    ));
                }
                let bundle =
                    proto::global::MessageBundle::decode(req_bytes.as_slice()).map_err(|e| {
                        QuilError::Serialization(format!(
                            "candidate request {} decode at frame {}: {}",
                            i, frame_number, e
                        ))
                    })?;
                requests.push(bundle);
            }
        }

        Ok(proto::global::GlobalFrame {
            header: Some(header),
            requests,
        })
    }
    fn range_global_clock_frame_candidates(
        &self,
        min: u64,
        max: u64,
        limit: usize,
    ) -> Result<Vec<proto::global::GlobalFrame>> {
        let mut frames = Vec::new();
        if min > max || limit == 0 {
            return Ok(frames);
        }
        let mut it = self.db.raw_iterator();
        it.seek(encoding::clock_global_frame_candidate_key(min, &[]));
        let mut bytes = 0usize;
        while it.valid() && frames.len() < limit {
            let key = it
                .key()
                .ok_or_else(|| QuilError::Store("candidate iterator missing key".into()))?;
            if !key.starts_with(&[
                encoding::CLOCK_FRAME,
                encoding::CLOCK_GLOBAL_FRAME_CANDIDATE,
            ]) {
                break;
            }
            if key.len() != 42 {
                return Err(QuilError::Store("malformed global candidate key".into()));
            }
            let number = u64::from_be_bytes(key[2..10].try_into().unwrap());
            if number > max {
                break;
            }
            let frame = self.get_global_clock_frame_candidate(number, &key[10..])?;
            bytes = bytes.saturating_add(frame.encoded_len());
            if bytes > 64 * 1024 * 1024 {
                return Err(QuilError::Store(
                    "global candidate recovery exceeds 64 MiB".into(),
                ));
            }
            frames.push(frame);
            it.next();
        }
        it.status().map_err(|e| QuilError::Store(e.to_string()))?;
        Ok(frames)
    }
    fn highest_certified_global_clock_frame_candidate(
        &self,
        min: u64,
        max: u64,
    ) -> Result<Option<proto::global::GlobalFrame>> {
        use prost::Message as _;
        // Proposals and votes kept as candidates above a certified frame are
        // passed over one header each; past this many the answer is `None`.
        const SCAN: usize = 256;
        if min > max {
            return Ok(None);
        }
        let prefix = [
            encoding::CLOCK_FRAME,
            encoding::CLOCK_GLOBAL_FRAME_CANDIDATE,
        ];
        let mut it = self.db.raw_iterator();
        it.seek_for_prev(encoding::clock_global_frame_candidate_key(max, &[0xff; 32]));
        for _ in 0..SCAN {
            if !it.valid() {
                break;
            }
            let (Some(key), Some(value)) = (it.key(), it.value()) else {
                break;
            };
            if !key.starts_with(&prefix) {
                break;
            }
            if key.len() != 42 {
                return Err(QuilError::Store("malformed global candidate key".into()));
            }
            let number = u64::from_be_bytes(key[2..10].try_into().unwrap());
            if number < min {
                break;
            }
            // The certificate rides in the header's signature field, as
            // `put_global_clock_frame_candidate` keeps it.
            let certified = proto::global::GlobalFrameHeader::decode(value).is_ok_and(|header| {
                header.frame_number == number
                    && header
                        .public_key_signature_bls48581
                        .as_ref()
                        .is_some_and(|s| !s.signature.is_empty())
            });
            if certified {
                let selector = key[10..].to_vec();
                return self
                    .get_global_clock_frame_candidate(number, &selector)
                    .map(Some);
            }
            it.prev();
        }
        it.status().map_err(|e| QuilError::Store(e.to_string()))?;
        Ok(None)
    }
    fn put_shard_frame_fee_total(
        &self,
        filter: &[u8],
        frame_number: u64,
        fee_total: u128,
    ) -> Result<()> {
        let key = encoding::clock_shard_frame_fee_total_key(filter, frame_number);
        self.db
            .put(&key, &fee_total.to_be_bytes())
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn put_shard_frame_settlements(
        &self,
        filter: &[u8],
        frame_number: u64,
        entries: &[u8],
    ) -> Result<()> {
        let key = encoding::clock_shard_frame_settlements_key(filter, frame_number);
        self.db
            .put(&key, entries)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn get_shard_frame_settlements(
        &self,
        filter: &[u8],
        frame_number: u64,
    ) -> Result<Option<Vec<u8>>> {
        let key = encoding::clock_shard_frame_settlements_key(filter, frame_number);
        self.db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn put_shard_frame_accumulator(
        &self,
        filter: &[u8],
        frame_number: u64,
        digest: &[u8],
        report: &[u8],
    ) -> Result<()> {
        // The report is stored once per distinct digest, so a shard whose part
        // of the accumulator did not change costs one small record per frame.
        if !digest.is_empty() {
            let report_key = encoding::clock_shard_accumulator_report_key(filter, digest);
            if self
                .db
                .get(&report_key)
                .map_err(|e| QuilError::Store(e.to_string()))?
                .is_none()
            {
                self.db
                    .put(&report_key, report)
                    .map_err(|e| QuilError::Store(e.to_string()))?;
            }
        }
        let key = encoding::clock_shard_frame_accumulator_key(filter, frame_number);
        self.db
            .put(&key, digest)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn get_shard_frame_accumulator(
        &self,
        filter: &[u8],
        frame_number: u64,
    ) -> Result<Option<Vec<u8>>> {
        let key = encoding::clock_shard_frame_accumulator_key(filter, frame_number);
        self.db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn put_shard_frame_spends(
        &self,
        filter: &[u8],
        frame_number: u64,
        entries: &[u8],
    ) -> Result<()> {
        let key = encoding::clock_shard_frame_spends_key(filter, frame_number);
        self.db
            .put(&key, entries)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn get_shard_frame_spends(&self, filter: &[u8], frame_number: u64) -> Result<Option<Vec<u8>>> {
        let key = encoding::clock_shard_frame_spends_key(filter, frame_number);
        self.db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn get_shard_accumulator_report(
        &self,
        filter: &[u8],
        digest: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let key = encoding::clock_shard_accumulator_report_key(filter, digest);
        self.db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn get_shard_frame_fee_total(&self, filter: &[u8], frame_number: u64) -> Result<Option<u128>> {
        let key = encoding::clock_shard_frame_fee_total_key(filter, frame_number);
        let row = self
            .db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?;
        row.map(|bytes| {
            <[u8; 16]>::try_from(bytes.as_slice())
                .map(u128::from_be_bytes)
                .map_err(|_| {
                    QuilError::Serialization(format!(
                        "shard frame {frame_number}'s fee total is {} bytes, not 16",
                        bytes.len()
                    ))
                })
        })
        .transpose()
    }
    fn put_global_clock_frame_outcomes(
        &self,
        frame_number: u64,
        outcomes: &[store::RequestOutcome],
    ) -> Result<()> {
        let bytes = crate::clock_codec::encode_outcomes(outcomes, usize::MAX)?;
        self.db
            .put(
                encoding::clock_global_frame_outcomes_key(frame_number),
                bytes,
            )
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn get_global_clock_frame_outcomes(
        &self,
        frame_number: u64,
    ) -> Result<Vec<store::RequestOutcome>> {
        let snapshot = self.db.snapshot();
        match snapshot
            .get(encoding::clock_global_frame_outcomes_key(frame_number))
            .map_err(|e| QuilError::Store(e.to_string()))?
        {
            Some(bytes) => crate::clock_codec::decode_outcomes(&bytes),
            None => crate::clock_codec::decode_legacy_outcomes(
                snapshot
                    .get(encoding::clock_global_certified_state_key(frame_number))
                    .map_err(|e| QuilError::Store(e.to_string()))?,
            ),
        }
    }
    fn delete_global_clock_frame_range(&self, min_frame: u64, max_frame: u64) -> Result<()> {
        let lower = encoding::clock_global_frame_key(min_frame);
        let upper = encoding::clock_global_frame_key(max_frame);
        let _writes = self.global_memory.lock_writes("GLOBAL frame range delete");
        let mut batch = rocksdb::WriteBatch::default();
        batch.delete_range(&lower, &upper);
        self.db
            .write(batch)
            .map_err(|e| QuilError::Store(e.to_string()))?;
        let mut cache = self.global_memory.write_cache();
        cache.generation = cache.generation.wrapping_add(1);
        cache
            .frames
            .retain(|n, _| *n < min_frame || *n >= max_frame);
        cache.bytes = cache.frames.values().map(|(_, size)| *size).sum();
        Ok(())
    }
    fn reset_global_clock_frames(&self) -> Result<()> {
        let lo = encoding::clock_global_frame_key(0);
        let hi = encoding::clock_global_frame_key(20_000_000);
        let earliest = encoding::clock_global_earliest_index();
        let latest = encoding::clock_global_latest_index();
        let _writes = self.global_memory.lock_writes("GLOBAL frame reset");
        let mut batch = rocksdb::WriteBatch::default();
        batch.delete_range(&lo, &hi);
        batch.delete(&earliest);
        batch.delete(&latest);
        self.db
            .write(batch)
            .map_err(|e| QuilError::Store(e.to_string()))?;
        self.global_memory.write_cache().invalidate();
        Ok(())
    }
    fn get_latest_certified_global_state(&self) -> Result<proto::global::GlobalProposal> {
        let key = encoding::clock_global_certified_state_latest_index();
        let rank = self
            .read_u64_index(&key)?
            .ok_or_else(|| QuilError::NotFound("no certified global state".into()))?;
        <Self as store::ClockStore>::get_certified_global_state(self, rank)
    }
    fn get_earliest_certified_global_state(&self) -> Result<proto::global::GlobalProposal> {
        let key = encoding::clock_global_certified_state_earliest_index();
        let rank = self
            .read_u64_index(&key)?
            .ok_or_else(|| QuilError::NotFound("no certified global state".into()))?;
        <Self as store::ClockStore>::get_certified_global_state(self, rank)
    }
    fn get_certified_global_state(&self, rank: u64) -> Result<proto::global::GlobalProposal> {
        let key = encoding::clock_global_certified_state_key(rank);
        let data = self
            .db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| {
                QuilError::NotFound(format!("certified global state at rank {} not found", rank))
            })?;
        if data.len() != 24 {
            return Err(QuilError::Serialization(format!(
                "certified global state at rank {} has unexpected length {} (want 24)",
                rank,
                data.len(),
            )));
        }
        let frame_number = u64::from_be_bytes(data[..8].try_into().unwrap());
        let qc_rank = u64::from_be_bytes(data[8..16].try_into().unwrap());
        let tc_rank = u64::from_be_bytes(data[16..24].try_into().unwrap());

        // Mirror Go: assemble GlobalProposal from individually-stored
        // sub-records. Missing sub-records are tolerated (sentinel
        // 0xFFFFFFFFFFFFFFFF means "no QC/TC was recorded"), so the
        // proposal can still be returned with whatever's present.
        let mut proposal = proto::global::GlobalProposal::default();

        if frame_number != u64::MAX {
            if let Ok(frame) = self.get_global_frame(frame_number) {
                if let Some(header) = frame.header.as_ref() {
                    if let Ok(vote) = <Self as store::ClockStore>::get_proposal_vote(
                        self,
                        &[],
                        header.rank,
                        &header.prover,
                    ) {
                        proposal.vote = Some(vote);
                    }
                }
                proposal.state = Some(frame);
            }
        }
        if qc_rank != u64::MAX {
            if let Ok(qc) = <Self as store::ClockStore>::get_quorum_certificate(self, &[], qc_rank)
            {
                proposal.parent_quorum_certificate = Some(qc);
            }
        }
        if tc_rank != u64::MAX {
            if let Ok(tc) = <Self as store::ClockStore>::get_timeout_certificate(self, &[], tc_rank)
            {
                proposal.prior_rank_timeout_certificate = Some(tc);
            }
        }
        Ok(proposal)
    }
    fn put_certified_global_state(
        &self,
        state: &proto::global::GlobalProposal,
        txn: &dyn store::Transaction,
    ) -> Result<()> {
        let mut rank: u64 = 0;
        let mut frame_number: u64 = u64::MAX;
        let mut qc_rank: u64 = u64::MAX;
        let mut tc_rank: u64 = u64::MAX;

        if let Some(frame) = state.state.as_ref() {
            if let Some(header) = frame.header.as_ref() {
                if header.rank > rank {
                    rank = header.rank;
                }
                frame_number = header.frame_number;
            }
            header_is_enough(self.put_global_frame(frame, Some(txn)))?;
            if let Some(vote) = state.vote.as_ref() {
                <Self as store::ClockStore>::put_proposal_vote(self, txn, vote)?;
            }
        }
        if let Some(qc) = state.parent_quorum_certificate.as_ref() {
            if qc.rank > rank {
                rank = qc.rank;
            }
            qc_rank = qc.rank;
            <Self as store::ClockStore>::put_quorum_certificate(self, qc, txn)?;
        }
        if let Some(tc) = state.prior_rank_timeout_certificate.as_ref() {
            if tc.rank > rank {
                rank = tc.rank;
            }
            tc_rank = tc.rank;
            <Self as store::ClockStore>::put_timeout_certificate(self, tc, txn)?;
        }

        let key = encoding::clock_global_certified_state_key(rank);
        let mut value = Vec::with_capacity(24);
        value.extend_from_slice(&frame_number.to_be_bytes());
        value.extend_from_slice(&qc_rank.to_be_bytes());
        value.extend_from_slice(&tc_rank.to_be_bytes());

        let earliest_key = encoding::clock_global_certified_state_earliest_index();
        let latest_key = encoding::clock_global_certified_state_latest_index();
        let current_earliest = self.read_u64_index_to_write(&earliest_key)?;
        let current_latest = self.read_u64_index_to_write(&latest_key)?;
        let update_earliest = current_earliest.is_none() || rank < current_earliest.unwrap();
        let update_latest = current_latest.is_none() || rank > current_latest.unwrap();

        let staged = with_clock_batch(txn, |b| {
            b.put(&key, &value);
            if update_earliest {
                b.put(&earliest_key, rank.to_be_bytes());
            }
            if update_latest {
                b.put(&latest_key, rank.to_be_bytes());
            }
        });
        if staged {
            return Ok(());
        }

        // Non-Rocks txn: fall through to direct writes.
        txn.set(&key, &value)?;
        if update_earliest {
            txn.set(&earliest_key, &rank.to_be_bytes())?;
        }
        if update_latest {
            txn.set(&latest_key, &rank.to_be_bytes())?;
        }
        Ok(())
    }
    fn get_latest_quorum_certificate(&self, f: &[u8]) -> Result<proto::global::QuorumCertificate> {
        let key = encoding::clock_quorum_certificate_latest_index(f);
        let rank = self
            .read_u64_index(&key)?
            .ok_or_else(|| QuilError::NotFound("no QC".into()))?;
        let qc_key = encoding::clock_quorum_certificate_key(rank, f);
        let data = self
            .db
            .get(&qc_key)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| QuilError::NotFound("QC not found".into()))?;
        proto::global::QuorumCertificate::decode(data.as_slice())
            .map_err(|e| QuilError::Serialization(e.to_string()))
    }
    fn get_quorum_certificate(
        &self,
        filter: &[u8],
        rank: u64,
    ) -> Result<proto::global::QuorumCertificate> {
        let qc_key = encoding::clock_quorum_certificate_key(rank, filter);
        let data = self
            .db
            .get(&qc_key)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| QuilError::NotFound(format!("QC not found at rank {}", rank)))?;
        proto::global::QuorumCertificate::decode(data.as_slice())
            .map_err(|e| QuilError::Serialization(e.to_string()))
    }
    fn put_quorum_certificate(
        &self,
        qc: &proto::global::QuorumCertificate,
        t: &dyn store::Transaction,
    ) -> Result<()> {
        // Empty filter = global; the existing inherent method writes
        // both the QC row and the latest-index marker, and now honors
        // a RocksClockTxn batch when provided so the QC lands in the
        // same atomic commit as the frame it certifies.
        let key = encoding::clock_quorum_certificate_key(qc.rank, &[]);
        let data = qc.encode_to_vec();
        let latest_key = encoding::clock_quorum_certificate_latest_index(&[]);
        let current = self.read_u64_index_to_write(&latest_key)?;
        if with_clock_batch(t, |b| b.put(&key, &data)) {
            // `is_none() ||` form so genesis QC at rank 0 actually
            // sets the index. The `> unwrap_or(0)` form silently
            // dropped the index update for rank-0 — see line 249 for
            // the matching fix on the inherent path.
            if current.is_none() || qc.rank > current.unwrap() {
                let _ = with_clock_batch(t, |b| b.put(&latest_key, qc.rank.to_be_bytes()));
            }
            return Ok(());
        }
        self.put_quorum_certificate(qc, &[], None)
    }
    fn get_latest_timeout_certificate(
        &self,
        filter: &[u8],
    ) -> Result<proto::global::TimeoutCertificate> {
        let idx = encoding::clock_timeout_certificate_latest_index(filter);
        let rank = self
            .read_u64_index(&idx)?
            .ok_or_else(|| QuilError::NotFound("no timeout certificates stored".into()))?;
        <Self as store::ClockStore>::get_timeout_certificate(self, filter, rank)
    }
    fn get_timeout_certificate(
        &self,
        filter: &[u8],
        rank: u64,
    ) -> Result<proto::global::TimeoutCertificate> {
        let key = encoding::clock_timeout_certificate_key(rank, filter);
        let data = self
            .db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| QuilError::NotFound(format!("TC not found at rank {}", rank)))?;
        proto::global::TimeoutCertificate::decode(data.as_slice())
            .map_err(|e| QuilError::Serialization(e.to_string()))
    }
    fn put_timeout_certificate(
        &self,
        tc: &proto::global::TimeoutCertificate,
        txn: &dyn store::Transaction,
    ) -> Result<()> {
        let filter = tc.filter.as_slice();
        let key = encoding::clock_timeout_certificate_key(tc.rank, filter);
        let data = tc.encode_to_vec();
        let earliest_key = encoding::clock_timeout_certificate_earliest_index(filter);
        let latest_key = encoding::clock_timeout_certificate_latest_index(filter);
        let current_earliest = self.read_u64_index_to_write(&earliest_key)?;
        let current_latest = self.read_u64_index_to_write(&latest_key)?;
        let update_earliest = current_earliest.is_none() || tc.rank < current_earliest.unwrap();
        let update_latest = current_latest.is_none() || tc.rank > current_latest.unwrap();

        let staged = with_clock_batch(txn, |b| {
            b.put(&key, &data);
            if update_earliest {
                b.put(&earliest_key, tc.rank.to_be_bytes());
            }
            if update_latest {
                b.put(&latest_key, tc.rank.to_be_bytes());
            }
        });
        if staged {
            return Ok(());
        }
        // Non-Rocks txn fallback: direct DB writes.
        self.db
            .put(&key, &data)
            .map_err(|e| QuilError::Store(e.to_string()))?;
        if update_earliest {
            self.db
                .put(&earliest_key, tc.rank.to_be_bytes())
                .map_err(|e| QuilError::Store(e.to_string()))?;
        }
        if update_latest {
            self.db
                .put(&latest_key, tc.rank.to_be_bytes())
                .map_err(|e| QuilError::Store(e.to_string()))?;
        }
        Ok(())
    }
    fn get_latest_shard_clock_frame_number(&self, filter: &[u8]) -> Result<Option<u64>> {
        // The index only advances to a frame whose body is stored (see
        // `commit_shard_clock_frame`), and retention keeps each shard's latest
        // body, so it names the frame `get_latest_shard_clock_frame` reads.
        self.latest_shard_frame_number(filter)
    }
    fn get_latest_shard_clock_frame(&self, filter: &[u8]) -> Result<proto::global::AppShardFrame> {
        // `NotFound` only where none is stored: read as "no frame", a failed
        // read restarted the shard from its genesis.
        let fn_ = self
            .latest_shard_frame_number(filter)?
            .ok_or_else(|| QuilError::NotFound("no shard frame".into()))?;
        self.get_shard_clock_frame(filter, fn_, false)
    }
    fn get_shard_clock_frame(
        &self,
        filter: &[u8],
        frame_number: u64,
        _truncate: bool,
    ) -> Result<proto::global::AppShardFrame> {
        let key = encoding::clock_shard_frame_key(filter, frame_number);
        let data = self
            .db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| QuilError::NotFound("shard frame not found".into()))?;
        proto::global::AppShardFrame::decode(data.as_slice())
            .map_err(|e| QuilError::Serialization(e.to_string()))
    }
    fn get_shard_clock_frame_header(
        &self,
        filter: &[u8],
        frame_number: u64,
    ) -> Result<global::FrameHeader> {
        let key = encoding::clock_shard_frame_key(filter, frame_number);
        let data = self
            .db
            .get_pinned(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| QuilError::NotFound("shard frame not found".into()))?;
        StoredShardFrameHeader::decode(&*data)
            .map_err(|e| QuilError::Serialization(e.to_string()))?
            .header
            .ok_or_else(|| QuilError::Serialization("shard frame without a header".into()))
    }
    fn commit_shard_clock_frame(
        &self,
        filter: &[u8],
        frame_number: u64,
        selector: &[u8],
        t: &dyn store::Transaction,
        backfill: bool,
    ) -> Result<()> {
        // Copy the staged frame to the canonical key so subsequent
        // `get_shard_clock_frame` / `get_latest_shard_clock_frame`
        // calls can find it. Without this, the leader at rank N+1
        // would never see rank N's frame: stage writes to the staged
        // key only, and commit previously only bumped the latest
        // index pointer — leaving the canonical key empty.
        //
        // Mirrors Go's `PebbleClockStore.CommitShardClockFrame`
        // (`node/store/clock.go:1475`), which writes the parent-index
        // key as the VALUE at the canonical frame key. We instead
        // write the frame proto directly to keep `get_shard_clock_frame`
        // single-hop; Go's legacy frame format is the same shape, and
        // Go's GetShardClockFrame already accepts a non-pointer value
        // at the canonical key (the `else` branch at clock.go:1290).
        let staged_key = encoding::clock_shard_staged_key(selector, frame_number);
        let have_frame;
        if let Some(staged_bytes) = self
            .db
            .get(&staged_key)
            .map_err(|e| QuilError::Store(e.to_string()))?
        {
            // A staged frame is keyed by its selector alone; only its header
            // names the shard and height it belongs to. Mirrors the overlay
            // store: never install one at another destination.
            let staged = proto::global::AppShardFrame::decode(staged_bytes.as_slice())
                .map_err(|e| QuilError::Serialization(e.to_string()))?;
            if !staged
                .header
                .as_ref()
                .is_some_and(|h| h.frame_number == frame_number && h.address == filter)
            {
                return Err(QuilError::Serialization(
                    "staged shard frame does not match its destination".into(),
                ));
            }
            // The staged copy is read only by this commit. Keeping it stored
            // every application frame twice, about half an archive's store.
            let canonical_key = encoding::clock_shard_frame_key(filter, frame_number);
            if !with_clock_batch(t, |b| {
                b.put(&canonical_key, &staged_bytes);
                b.delete(&staged_key);
            }) {
                let mut batch = rocksdb::WriteBatch::default();
                batch.put(&canonical_key, &staged_bytes);
                batch.delete(&staged_key);
                self.db
                    .write(batch)
                    .map_err(|e| QuilError::Store(e.to_string()))?;
            }
            have_frame = true;
        } else {
            // Staged frame absent (e.g. a re-commit after restart where the
            // frame is already canonical). Only treat this frame_number as
            // real if the canonical frame actually exists on disk.
            let canonical_key = encoding::clock_shard_frame_key(filter, frame_number);
            have_frame = self
                .db
                .get(&canonical_key)
                .map_err(|e| QuilError::Store(e.to_string()))?
                .is_some();
        }

        // Update the latest-index pointer (skipped during backfill,
        // matching Go). SECURITY: `frame_number` comes from the QC's wire
        // field, which is NOT covered by the aggregate signature (the vote
        // binds filter‖state_id‖rank only). A malicious peer can take a valid
        // QC and set frame_number = u64::MAX; without the `have_frame` guard
        // that would bump the index past every real frame and permanently
        // wedge the shard (no future commit can exceed MAX). Only advance the
        // index to a frame_number for which a frame actually exists.
        if !backfill && have_frame {
            let idx_key = encoding::clock_shard_latest_index(filter);
            if let Some(latest) = self.latest_index_after(filter, frame_number)? {
                if !with_clock_batch(t, |b| b.put(&idx_key, latest.to_be_bytes())) {
                    self.db
                        .put(&idx_key, latest.to_be_bytes())
                        .map_err(|e| QuilError::Store(e.to_string()))?;
                }
            }
        }
        Ok(())
    }
    fn stage_shard_clock_frame(
        &self,
        selector: &[u8],
        frame: &proto::global::AppShardFrame,
        t: &dyn store::Transaction,
    ) -> Result<()> {
        let fn_ = frame.header.as_ref().map(|h| h.frame_number).unwrap_or(0);
        let key = encoding::clock_shard_staged_key(selector, fn_);
        let data = frame.encode_to_vec();
        if with_clock_batch(t, |b| b.put(&key, &data)) {
            return Ok(());
        }
        let mut batch = quil_forest::DisjointBatch::new(encoding::CLOCK_SHARD_STAGED_PREFIXES);
        batch
            .put(key, data)
            .and_then(|()| {
                self.db
                    .write_disjoint(batch, &rocksdb::WriteOptions::default())
            })
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn store_shard_clock_frame_for_serving(
        &self,
        _selector: &[u8],
        frame: &proto::global::AppShardFrame,
    ) -> Result<()> {
        let header = frame
            .header
            .as_ref()
            .ok_or_else(|| QuilError::InvalidArgument("shard frame has no header".into()))?;
        let canonical_key = encoding::clock_shard_frame_key(&header.address, header.frame_number);
        let index_key = encoding::clock_shard_latest_index(&header.address);
        let latest = self.latest_index_after(&header.address, header.frame_number)?;
        // The state `commit_shard_clock_frame` leaves after staging, in one
        // batch confined to the frames and their index: a concurrent atomic
        // GLOBAL execution conflicts at commit only if it touched them. Stored
        // as ordinary writes, an archive's frames for about a hundred shards
        // made its atomic attempts stale ("execution base changed").
        let store = |e: quil_forest::DatabaseCommitError| QuilError::Store(e.to_string());
        let mut batch = quil_forest::DisjointBatch::new(encoding::CLOCK_SHARD_SERVING_PREFIXES);
        batch
            .put(&canonical_key, frame.encode_to_vec())
            .map_err(store)?;
        if let Some(latest) = latest {
            batch.put(&index_key, latest.to_be_bytes()).map_err(store)?;
        }
        self.db
            .write_disjoint(batch, &rocksdb::WriteOptions::default())
            .map_err(store)
    }
    fn forget_served_shard_frame(
        &self,
        filter: &[u8],
        frame_number: u64,
        output: &[u8],
    ) -> Result<bool> {
        let store = |e: quil_forest::DatabaseCommitError| QuilError::Store(e.to_string());
        // Checked and deleted under the write barrier: a copy stored for
        // serving between the check and the delete was deleted with it.
        let mut guard = self.db.lock_writes().map_err(store)?;
        let header = match self.get_shard_clock_frame_header(filter, frame_number) {
            Ok(header) => header,
            Err(QuilError::NotFound(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        if header.output != output {
            return Ok(false);
        }
        if self.latest_shard_frame_number(filter)? == Some(frame_number) {
            return Ok(false);
        }
        #[cfg(test)]
        if let Some(hook) = FORGET_SERVED_CHECKED.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
        // The retention pass's own delete: confined to the shard-frame
        // keys, so no concurrent atomic GLOBAL plan goes stale.
        let mut batch = quil_forest::DisjointBatch::new(encoding::CLOCK_SHARD_SERVING_PREFIXES);
        batch
            .delete(encoding::clock_shard_frame_key(filter, frame_number))
            .map_err(store)?;
        guard
            .write_disjoint(batch, &rocksdb::WriteOptions::default())
            .map_err(store)?;
        Ok(true)
    }
    fn get_staged_shard_clock_frame(
        &self,
        _filter: &[u8],
        frame_number: u64,
        parent_selector: &[u8],
        _truncate: bool,
    ) -> Result<proto::global::AppShardFrame> {
        let key = encoding::clock_shard_staged_key(parent_selector, frame_number);
        let data = self
            .db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| QuilError::NotFound("staged shard frame not found".into()))?;
        proto::global::AppShardFrame::decode(data.as_slice())
            .map_err(|e| QuilError::Serialization(e.to_string()))
    }
    fn set_latest_shard_clock_frame_number(&self, filter: &[u8], n: u64) -> Result<()> {
        let key = encoding::clock_shard_latest_index(filter);
        self.db
            .put(&key, &n.to_be_bytes())
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn delete_shard_clock_frame_range(
        &self,
        filter: &[u8],
        from_frame: u64,
        to_frame: u64,
    ) -> Result<()> {
        self.db
            .write(self.shard_frame_range_deletes(filter, from_frame, to_frame)?)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn move_shard_clock_head_back(
        &self,
        filter: &[u8],
        head: u64,
        from_frame: u64,
        to_frame: u64,
    ) -> Result<()> {
        let mut batch = self.shard_frame_range_deletes(filter, from_frame, to_frame)?;
        batch.put(
            encoding::clock_shard_latest_index(filter),
            head.to_be_bytes(),
        );
        self.db
            .write(batch)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn discard_app_frame_history(&self, global_frame: u64) -> Result<()> {
        let mut batch = rocksdb::WriteBatch::default();
        for (start, end) in encoding::app_frame_history_ranges() {
            batch.delete_range(&start, &end);
        }
        batch.put(
            encoding::app_history_discarded_key(),
            global_frame.to_be_bytes(),
        );
        self.db
            .write(batch)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn app_frame_history_discarded(&self) -> Result<Option<u64>> {
        self.read_u64_index(&encoding::app_history_discarded_key())
    }
    fn reset_shard_clock_frames(&self, filter: &[u8]) -> Result<()> {
        let lo = encoding::clock_shard_frame_key(filter, 0);
        let hi = encoding::clock_shard_frame_key(filter, 200_000);
        // Go's reset deletes both the earliest (clockDataEarliestIndex)
        // and the latest (clockShardLatestIndex). The Rust port doesn't
        // distinguish a separate "data earliest" index — the shard
        // store's earliest is implicit on the first frame written. We
        // only need to clear the latest-index marker.
        let latest = encoding::clock_shard_latest_index(filter);
        let mut batch = rocksdb::WriteBatch::default();
        batch.delete_range(&lo, &hi);
        batch.delete(&latest);
        self.db
            .write(batch)
            .map_err(|e| QuilError::Store(e.to_string()))?;
        Ok(())
    }
    fn get_latest_certified_app_shard_state(
        &self,
        filter: &[u8],
    ) -> Result<proto::global::AppShardProposal> {
        let idx_key = encoding::clock_app_certified_state_latest_index(filter);
        let rank = self
            .read_u64_index(&idx_key)?
            .ok_or_else(|| QuilError::NotFound("no app state".into()))?;
        let key = encoding::clock_app_certified_state_key(filter, rank);
        let data = self
            .db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| QuilError::NotFound("app state not found".into()))?;
        proto::global::AppShardProposal::decode(data.as_slice())
            .map_err(|e| QuilError::Serialization(e.to_string()))
    }
    fn put_certified_app_shard_state(
        &self,
        state: &proto::global::AppShardProposal,
        t: &dyn store::Transaction,
    ) -> Result<()> {
        let header = state.state.as_ref().and_then(|s| s.header.as_ref());
        let filter = header.map(|h| h.address.as_slice()).unwrap_or(&[]);
        let rank = header.map(|h| h.frame_number).unwrap_or(0);
        let key = encoding::clock_app_certified_state_key(filter, rank);
        let idx_key = encoding::clock_app_certified_state_latest_index(filter);
        let data = state.encode_to_vec();
        let rank_bytes = rank.to_be_bytes();
        if let Some(rt) = t.as_any().downcast_ref::<RocksClockTxn>() {
            let mut batch = rt.batch.lock().unwrap();
            batch.put(&key, &data);
            batch.put(&idx_key, rank_bytes);
            return Ok(());
        }
        // Fallback: local batch so the row + index land atomically.
        let mut batch = rocksdb::WriteBatch::default();
        batch.put(&key, &data);
        batch.put(&idx_key, rank_bytes);
        self.db
            .write(batch)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn put_proposal_vote(
        &self,
        t: &dyn store::Transaction,
        vote: &proto::global::ProposalVote,
    ) -> Result<()> {
        let key = encoding::clock_proposal_vote_key(&vote.filter, vote.rank, &vote.selector);
        let data = vote.encode_to_vec();
        if with_clock_batch(t, |b| b.put(&key, &data)) {
            return Ok(());
        }
        self.db
            .put(&key, &data)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn get_proposal_vote(
        &self,
        filter: &[u8],
        rank: u64,
        identity: &[u8],
    ) -> Result<proto::global::ProposalVote> {
        let key = encoding::clock_proposal_vote_key(filter, rank, identity);
        let data = self
            .db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| QuilError::NotFound("vote not found".into()))?;
        proto::global::ProposalVote::decode(data.as_slice())
            .map_err(|e| QuilError::Serialization(e.to_string()))
    }
    fn get_proposal_votes(
        &self,
        filter: &[u8],
        rank: u64,
    ) -> Result<Vec<proto::global::ProposalVote>> {
        let prefix = encoding::clock_proposal_vote_prefix(filter, rank);
        let mut votes = Vec::new();
        let iter = self.db.prefix_iterator(&prefix);
        for item in iter {
            let (k, v) = item.map_err(|e| QuilError::Store(e.to_string()))?;
            if !k.starts_with(&prefix) {
                break;
            }
            if let Ok(vote) = proto::global::ProposalVote::decode(v.as_ref()) {
                votes.push(vote);
            }
        }
        Ok(votes)
    }
    fn put_timeout_vote(
        &self,
        t: &dyn store::Transaction,
        vote: &proto::global::TimeoutState,
    ) -> Result<()> {
        let filter = vote
            .latest_quorum_certificate
            .as_ref()
            .map(|qc| qc.filter.as_slice())
            .unwrap_or(&[]);
        let key = encoding::clock_timeout_vote_key(
            filter,
            vote.timeout_tick,
            &vote
                .vote
                .as_ref()
                .map(|v| v.selector.as_slice())
                .unwrap_or(&[]),
        );
        let data = vote.encode_to_vec();
        if with_clock_batch(t, |b| b.put(&key, &data)) {
            return Ok(());
        }
        self.db
            .put(&key, &data)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn get_timeout_vote(
        &self,
        filter: &[u8],
        rank: u64,
        identity: &[u8],
    ) -> Result<proto::global::TimeoutState> {
        let key = encoding::clock_timeout_vote_key(filter, rank, identity);
        let data = self
            .db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .ok_or_else(|| QuilError::NotFound("timeout vote not found".into()))?;
        proto::global::TimeoutState::decode(data.as_slice())
            .map_err(|e| QuilError::Serialization(e.to_string()))
    }
    fn get_timeout_votes(
        &self,
        filter: &[u8],
        rank: u64,
    ) -> Result<Vec<proto::global::TimeoutState>> {
        let prefix = encoding::clock_timeout_vote_prefix(filter, rank);
        let mut votes = Vec::new();
        let iter = self.db.prefix_iterator(&prefix);
        for item in iter {
            let (k, v) = item.map_err(|e| QuilError::Store(e.to_string()))?;
            if !k.starts_with(&prefix) {
                break;
            }
            if let Ok(vote) = proto::global::TimeoutState::decode(v.as_ref()) {
                votes.push(vote);
            }
        }
        Ok(votes)
    }
    fn get_total_distance(
        &self,
        filter: &[u8],
        frame_number: u64,
        selector: &[u8],
    ) -> Result<BigInt> {
        use num_bigint::Sign;
        let key = encoding::clock_total_distance_key(filter, frame_number, selector);
        match self
            .db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?
        {
            // Go stores as big.Int.Bytes() — unsigned big-endian.
            Some(data) if !data.is_empty() => Ok(BigInt::from_bytes_be(Sign::Plus, &data)),
            _ => Ok(BigInt::from(0)),
        }
    }
    fn set_total_distance(
        &self,
        filter: &[u8],
        frame_number: u64,
        selector: &[u8],
        distance: &BigInt,
    ) -> Result<()> {
        let key = encoding::clock_total_distance_key(filter, frame_number, selector);
        // Match Go's big.Int.Bytes() — unsigned big-endian.
        let (_, data) = distance.to_bytes_be();
        self.db
            .put(&key, &data)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn get_peer_seniority_map(
        &self,
        filter: &[u8],
    ) -> Result<std::collections::HashMap<String, u64>> {
        let key = encoding::clock_peer_seniority_key(filter);
        match self
            .db
            .get(&key)
            .map_err(|e| QuilError::Store(e.to_string()))?
        {
            Some(data) => {
                // Stored as JSON for simplicity
                serde_json::from_slice(&data).map_err(|e| QuilError::Serialization(e.to_string()))
            }
            None => Ok(std::collections::HashMap::new()),
        }
    }
    fn put_peer_seniority_map(
        &self,
        t: &dyn store::Transaction,
        filter: &[u8],
        seniority: &std::collections::HashMap<String, u64>,
    ) -> Result<()> {
        let key = encoding::clock_peer_seniority_key(filter);
        let data =
            serde_json::to_vec(seniority).map_err(|e| QuilError::Serialization(e.to_string()))?;
        if with_clock_batch(t, |b| b.put(&key, &data)) {
            return Ok(());
        }
        self.db
            .put(&key, &data)
            .map_err(|e| QuilError::Store(e.to_string()))
    }
    fn compact_data(&self, _filter: &[u8]) -> Result<()> {
        // RocksDB handles compaction automatically; manual trigger not needed
        Ok(())
    }
}

#[cfg(test)]
mod serving_tests {
    use quil_types::proto::global::{AppShardFrame, FrameHeader};
    use quil_types::store::ClockStore as _;

    fn limits() -> quil_forest::OverlayLimits {
        quil_forest::OverlayLimits {
            max_delta_bytes: 1 << 20,
            max_delta_entries: 10_000,
            max_record_bytes: 1 << 16,
            max_read_bytes: 1 << 20,
            max_read_operations: 100_000,
            max_cursors: 8,
        }
    }

    fn frame(address: &[u8], number: u64) -> AppShardFrame {
        AppShardFrame {
            header: Some(FrameHeader {
                address: address.to_vec(),
                frame_number: number,
                output: vec![number as u8; 32],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// An archive stores each application frame it admits for serving while
    /// GLOBAL executes atomically. That write leaves an execution that never
    /// read stored shard frames publishable; one that read them conflicts.
    #[test]
    fn serving_a_shard_frame_leaves_a_concurrent_global_execution_publishable() {
        let db = crate::RocksDb::open_in_memory().unwrap();
        let inner = db.inner();
        let clock = super::RocksClockStore::new(inner.clone());
        let address = vec![0x31; 32];
        let latest = |clock: &super::RocksClockStore| {
            clock.get_latest_shard_clock_frame_number(&address).unwrap()
        };
        let execute = |key: &[u8]| {
            let overlay = quil_forest::ExecutionOverlay::capture(inner.clone(), limits()).unwrap();
            overlay
                .apply(&[quil_forest::OverlayMutation::Put(
                    key.to_vec(),
                    b"executed".to_vec(),
                )])
                .unwrap();
            overlay
        };

        let overlay = execute(b"\x09\x00state");
        clock
            .store_shard_clock_frame_for_serving(&[0xaa; 32], &frame(&address, 1))
            .unwrap();
        overlay.prepare_commit().unwrap().commit(&inner).unwrap();
        assert_eq!(latest(&clock), Some(1));
        assert_eq!(
            clock.get_shard_clock_frame(&address, 1, false).unwrap(),
            frame(&address, 1)
        );

        // An execution that read the shard's frames conflicts.
        let overlay = execute(b"\x09\x00state");
        assert!(overlay
            .get(&crate::encoding::clock_shard_frame_key(&address, 1))
            .unwrap()
            .is_some());
        clock
            .store_shard_clock_frame_for_serving(&[0xab; 32], &frame(&address, 2))
            .unwrap();
        assert!(matches!(
            overlay.prepare_commit().unwrap().commit(&inner),
            Err(quil_forest::DatabaseCommitError::Stale { .. })
        ));
        assert_eq!(latest(&clock), Some(2));

        // A lower frame is stored without moving the latest index back.
        clock
            .store_shard_clock_frame_for_serving(&[0xaa; 32], &frame(&address, 1))
            .unwrap();
        assert_eq!(latest(&clock), Some(2));
    }

    /// A copy written for serving while another copy at that number is
    /// being forgotten is never deleted with it: the check and the delete
    /// are one step under the store's write barrier.
    #[test]
    fn forgetting_a_served_frame_keeps_a_copy_written_meanwhile() {
        use std::sync::mpsc;
        let db = crate::RocksDb::open_in_memory().unwrap();
        let clock = std::sync::Arc::new(super::RocksClockStore::new(db.inner()));
        let address = vec![0x32; 32];
        clock
            .store_shard_clock_frame_for_serving(&[0xaa; 32], &frame(&address, 2))
            .unwrap();
        clock
            .store_shard_clock_frame_for_serving(&[0xaa; 32], &frame(&address, 1))
            .unwrap();
        let mut replaced = frame(&address, 1);
        replaced.header.as_mut().unwrap().output = vec![0x77; 32];
        let writer = std::sync::Arc::new(std::sync::Mutex::new(None));
        let (written, wrote) = mpsc::channel();
        {
            let clock = clock.clone();
            let replaced = replaced.clone();
            let writer = writer.clone();
            super::FORGET_SERVED_CHECKED.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let handle = std::thread::spawn(move || {
                        clock
                            .store_shard_clock_frame_for_serving(&[0xab; 32], &replaced)
                            .unwrap();
                        let _ = written.send(());
                    });
                    *writer.lock().unwrap() = Some(handle);
                    // Unblocked, the write lands before the delete; held
                    // at the barrier, it lands after it.
                    let _ = wrote.recv_timeout(std::time::Duration::from_secs(3));
                }));
            });
        }
        let forgotten = clock
            .forget_served_shard_frame(&address, 1, &[1; 32])
            .unwrap();
        writer.lock().unwrap().take().unwrap().join().unwrap();
        let kept = clock.get_shard_clock_frame(&address, 1, false).ok();
        println!(
            "REACH forgets forgotten {forgotten} kept {}",
            kept.as_ref() == Some(&replaced)
        );
        assert_eq!(
            kept,
            Some(replaced),
            "concurrent_copy_deleted: a copy written during the forget was deleted"
        );
    }

    #[test]
    fn direct_staging_conflicts_only_with_a_branch_that_touched_staged_frames() {
        use quil_types::store::KvDb;
        let db = crate::RocksDb::open_in_memory().unwrap();
        let inner = db.inner();
        let clock = super::RocksClockStore::new(inner.clone());
        let selector = [0xa5; 32];
        let key = crate::encoding::clock_shard_staged_key(&selector, 7);
        let touching = quil_forest::ExecutionOverlay::capture(inner.clone(), limits()).unwrap();
        let independent = quil_forest::ExecutionOverlay::capture(inner.clone(), limits()).unwrap();
        assert!(touching.get(&key).unwrap().is_none());
        // A non-clock transaction selects the direct writer.
        let direct = db.new_batch(false).unwrap();
        clock
            .stage_shard_clock_frame(&selector, &frame(&[1; 32], 7), direct.as_ref())
            .unwrap();
        assert!(matches!(touching.prepare_commit().unwrap().commit(&inner),
            Err(quil_forest::DatabaseCommitError::Stale { prefix: Some(prefix), .. }) if key.starts_with(prefix)));
        independent
            .prepare_commit()
            .unwrap()
            .commit(&inner)
            .unwrap();
    }
}

#[cfg(test)]
mod global_block_tests {
    use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader, MessageBundle};
    use quil_types::proto::keys::Bls48581AggregateSignature;

    use super::RocksClockStore;

    fn block(output: u8, certificate: &[u8]) -> GlobalFrame {
        GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 9,
                rank: 9,
                output: vec![output; 516],
                public_key_signature_bls48581: Some(Bls48581AggregateSignature {
                    signature: certificate.to_vec(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            requests: vec![MessageBundle::default()],
        }
    }

    /// Committee members certify one block with different signer sets: the
    /// canonical record holds the block under any of them, so a copy under
    /// another certificate is no new write; a different header or body at
    /// that height, a record without a certificate, or one whose certificate
    /// was not verified, is not held.
    #[test]
    fn a_block_under_another_certificate_is_held() {
        let db = crate::RocksDb::open_in_memory().unwrap();
        let clock = RocksClockStore::new(db.inner());
        let stored = block(1, b"local");
        clock.put_global_frame(&stored, None).unwrap();
        let identical = clock.holds_global_block(&stored, |_| true);
        eprintln!("REACH global-block checked");
        assert!(identical, "identical");
        assert!(
            clock.holds_global_block(&block(1, b"leader"), |_| true),
            "same block, another certificate"
        );
        assert!(
            !clock.holds_global_block(&block(2, b"local"), |_| true),
            "other block"
        );
        let mut body = block(1, b"leader");
        body.requests.clear();
        assert!(!clock.holds_global_block(&body, |_| true), "other body");
        let mut timestamp = block(1, b"leader");
        timestamp.header.as_mut().unwrap().timestamp = 7;
        assert!(
            !clock.holds_global_block(&timestamp, |_| true),
            "other header field"
        );
        assert!(
            !clock.holds_global_block(&block(1, b"leader"), |_| false),
            "an unverified record is not held"
        );

        let bare = block(1, b"");
        clock.put_global_frame(&bare, None).unwrap();
        assert!(
            !clock.holds_global_block(&block(1, b"leader"), |_| true),
            "a record without a certificate takes one"
        );
    }
}

#[cfg(test)]
#[path = "clock_global_index_tests.rs"]
mod global_index_tests;
