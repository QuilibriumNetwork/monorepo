//! One write barrier for every handle to a live RocksDB instance.
//!
//! This owns the raw DB rather than accepting/exposing an `Arc<DB>`: a raw
//! writable alias could bypass the sequence check used for atomic publication.
//! Reads retain RocksDB's normal snapshot semantics. CRDT metadata and runtime
//! cache publication still require the execution owner's higher-level locks.

#[path = "compaction_read.rs"]
mod compaction_read;

use std::collections::BTreeMap;
use std::mem::ManuallyDrop;
use std::panic::Location;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Once, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use crate::storage_health::{StoreRole, StoreState};
use quil_types::store::{
    BackingStoreIdentity, BlobFileBytes, CapturePoint, ScanPoint, LOCAL_WITNESS_INDEX_PREFIX,
};
use rocksdb::{
    DBIterator, DBRawIterator, IteratorMode, ReadOptions, Snapshot, WriteBatch, WriteOptions, DB,
};

#[derive(Debug, thiserror::Error)]
pub enum DatabaseCommitError {
    #[error("a local batch projection is already registered or has an empty namespace")]
    InvalidProjection,
    #[error("database write barrier is poisoned")]
    Poisoned,
    #[error(
        "database has a failed write; reopen and reconcile durable state before writing again"
    )]
    PriorWriteFailed,
    #[error("execution publication belongs to another database")]
    ForeignDatabase,
    #[error("execution base changed (captured sequence {expected}, current {actual}, {} at sequence {written} by {writer})", conflict_scope(*.prefix, *.global_frame))]
    Stale {
        expected: u64,
        actual: u64,
        written: u64,
        writer: &'static Location<'static>,
        prefix: Option<&'static [u8]>,
        global_frame: Option<u64>,
    },
    #[error("disjoint write outside its declared key prefixes")]
    OutsideKeyspace,
    #[error(transparent)]
    Storage(#[from] rocksdb::Error),
    /// A range compaction failed ([`compact_range_checked`]).
    #[error("range compaction failed: {0}")]
    Compaction(String),
    /// A range compaction did not start: reading the key span it would
    /// rewrite failed ([`compact_range_checked`]). The store still writes.
    #[error(
        "range compaction skipped: reading the key span it would rewrite failed, so it did not \
         start and the store still writes: {0}"
    )]
    CompactionSkipped(String),
    /// No range compaction starts while the store is known to hold a
    /// damaged block ([`CoordinatedDb::damage_known`]).
    #[error(
        "range compaction withheld: the store met a damaged block, which a compaction would read \
         and then stop every later write"
    )]
    CompactionWithheld,
}

/// Why [`compact_range_checked`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeCompactionError {
    /// Reading the files the compaction would take failed, so it did not
    /// start: the store still writes.
    Unread(String),
    /// The compaction failed: RocksDB's cause, or the count where the store
    /// recovered from it.
    Failed(String),
}

impl std::fmt::Display for RangeCompactionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unread(cause) => write!(
                f,
                "range compaction skipped: reading the key span it would rewrite failed: {cause}"
            ),
            Self::Failed(cause) => write!(f, "range compaction failed: {cause}"),
        }
    }
}

/// Compact `[start, end]` of `family` (`None`: the default one) of `db`
/// with `options`.
///
/// A compaction that reads a block failing its checksum makes RocksDB stop
/// the store: every later write fails until it is reopened, and the next
/// compaction meets the block again. A read meeting it only fails. So the
/// table files the compaction would take are read first, with checksums,
/// and a failure there skips the compaction
/// ([`RangeCompactionError::Unread`]). That read costs about what the
/// compaction itself reads of the table files: a narrow range stays cheap,
/// however wide a file at level 0 is ([`compaction_read`]). Of the values
/// in blob files it reads those the compaction moves, so an evicted range's
/// cost nothing, and where the table files do not tell which it moves, as
/// where it goes down several levels, every one they name.
///
/// The binding drops a manual compaction's status; a failed one counts in
/// `rocksdb.background-errors`, and a store it stopped returns the cause
/// from every later write, flush or read, so a rise reads the cause from a
/// flush of `family` ([`RangeCompactionError::Failed`]).
pub fn compact_range_checked<S: AsRef<[u8]>, E: AsRef<[u8]>>(
    db: &DB,
    family: Option<&rocksdb::ColumnFamily>,
    start: Option<S>,
    end: Option<E>,
    options: &rocksdb::CompactOptions,
) -> Result<(), RangeCompactionError> {
    compact_read_first(db, family, start, end, options, None)
}

/// [`compact_range_checked`]; with `moving`, the blob age cutoff `family`
/// runs at, the compaction moves every value it keeps out of the blob files,
/// however young. The cutoff is 1.0 for that only once the read before it is
/// done, a long one where the store is large: an automatic compaction beside
/// that read would move values it has not come to.
fn compact_read_first<S: AsRef<[u8]>, E: AsRef<[u8]>>(
    db: &DB,
    family: Option<&rocksdb::ColumnFamily>,
    start: Option<S>,
    end: Option<E>,
    options: &rocksdb::CompactOptions,
    moving: Option<f64>,
) -> Result<(), RangeCompactionError> {
    let start: Option<&[u8]> = start.as_ref().map(|key| key.as_ref());
    let end: Option<&[u8]> = end.as_ref().map(|key| key.as_ref());
    flush_before_compaction(db, family).map_err(RangeCompactionError::Failed)?;
    let name = family_name(db, family);
    let cutoff = moving.map(|_| 1.0);
    compaction_read::read_compaction_files_at(db, family, name, start, end, cutoff)
        .map_err(RangeCompactionError::Unread)?;
    let compact = || compact_unread(db, family, start, end, options);
    let compacted = match moving {
        None => compact(),
        Some(own) => {
            let compacted = set_blob_age_cutoff(db, family, 1.0).and_then(|()| compact());
            // After a failure too, or every compaction moves live values.
            match (compacted, set_blob_age_cutoff(db, family, own)) {
                (compacted, Ok(())) => compacted,
                (Ok(()), Err(left)) => Err(left),
                (Err(cause), Err(left)) => Err(format!("{cause}; {left}")),
            }
        }
    };
    compacted.map_err(RangeCompactionError::Failed)
}

fn set_blob_age_cutoff(
    db: &DB,
    family: Option<&rocksdb::ColumnFamily>,
    cutoff: f64,
) -> Result<(), String> {
    const OPTION: &str = "blob_garbage_collection_age_cutoff";
    let value = cutoff.to_string();
    let option = [(OPTION, value.as_str())];
    match family {
        Some(family) => db.set_options_cf(family, &option),
        None => db.set_options(&option),
    }
    .map_err(|error| format!("setting {OPTION} to {cutoff} failed: {error}"))
}

/// The name of `family` of `db`; `None` where it is not in [`FAMILIES`].
fn family_name(db: &DB, family: Option<&rocksdb::ColumnFamily>) -> Option<&'static str> {
    let Some(family) = family else {
        return Some(rocksdb::DEFAULT_COLUMN_FAMILY_NAME);
    };
    FAMILIES
        .iter()
        .copied()
        .find(|name| db.cf_handle(name).is_some_and(|f| std::ptr::eq(f, family)))
}

/// Write out the records of `family` of `db` still in memory, as RocksDB
/// does before a compaction of their range: that table file may overlap
/// more than the range, and the compaction takes it too.
fn flush_before_compaction(db: &DB, family: Option<&rocksdb::ColumnFamily>) -> Result<(), String> {
    let held = |name| family_property(db, family, name) != Some(0);
    if !held("rocksdb.num-entries-active-mem-table") && !held("rocksdb.num-entries-imm-mem-tables")
    {
        return Ok(());
    }
    match family {
        Some(family) => db.flush_cf(family),
        None => db.flush(),
    }
    .map_err(rocksdb::Error::into_string)
}

/// The compaction of [`compact_range_checked`], without the read before it.
fn compact_unread(
    db: &DB,
    family: Option<&rocksdb::ColumnFamily>,
    start: Option<&[u8]>,
    end: Option<&[u8]>,
    options: &rocksdb::CompactOptions,
) -> Result<(), String> {
    const ERRORS: &str = "rocksdb.background-errors";
    let errors = || db.property_int_value(ERRORS).ok().flatten().unwrap_or(0);
    let before = errors();
    match family {
        Some(family) => db.compact_range_cf_opt(family, start, end, options),
        None => db.compact_range_opt(start, end, options),
    }
    let after = errors();
    if after <= before {
        return Ok(());
    }
    let flushed = match family {
        Some(family) => db.flush_cf(family),
        None => db.flush(),
    };
    Err(match flushed {
        Err(error) => error.into_string(),
        Ok(()) => format!(
            "RocksDB counted a background error during it ({ERRORS} {before} -> {after}) \
             and the store recovered from it"
        ),
    })
}

fn conflict_scope(prefix: Option<&[u8]>, global_frame: Option<u64>) -> String {
    match (prefix, global_frame) {
        (Some([a, b]), _) => format!("overlapping prefix 0x{a:02x}{b:02x}"),
        (Some(prefix), _) => format!("overlapping prefix {}", String::from_utf8_lossy(prefix)),
        (_, Some(frame)) => format!("general write of canonical GLOBAL frame {frame}"),
        _ => "general write".into(),
    }
}

#[derive(Clone, Copy)]
struct WriteStamp {
    sequence: u64,
    writer: &'static Location<'static>,
    global_frame: Option<u64>,
}

impl WriteStamp {
    #[track_caller]
    fn at(sequence: u64) -> Self {
        Self {
            sequence,
            writer: Location::caller(),
            global_frame: None,
        }
    }
}

pub(crate) struct DatabaseInner {
    /// Closed when dropped, unless the process is exiting ([`ExitHold`]).
    db: ManuallyDrop<DB>,
    writes: Mutex<WriteLedger>,
    /// Set once during projection registration; capability reads need no write barrier.
    projection_namespace: OnceLock<&'static [u8]>,
    /// [`CoordinatedDb::strip_global_requests`].
    strip_global_requests: AtomicBool,
    /// The failed-write latch and the store's role in the operator log.
    state: Arc<StoreState>,
    /// Process-unique, never reused: a scan of one instance never matches a
    /// later database, even one reopened at the same path.
    instance: u64,
    watched: Option<Vec<Vec<u8>>>,
    /// [`WriteLedger::watched`], readable without the write barrier. Set
    /// under the barrier once a watched write has landed, so a reader can
    /// see the database hold a write this does not count yet, never a count
    /// whose write it cannot see.
    watched_now: AtomicU64,
    /// The last write under the watched prefixes no [`capture_watched_write`]
    /// saw. Set under the write barrier; its lock is taken under no other.
    uncaptured: Mutex<Option<UncapturedWatchedWrite>>,
    /// How long this store's writes took ([`CoordinatedDb::take_write_times`]).
    times: WriteTimes,
    /// What [`CoordinatedDb::holding`] was given, dropped once `db` is
    /// closed.
    _held: Option<Box<dyn std::any::Any + Send + Sync>>,
}

static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);

/// Whether an [`UncapturedWatchedWrite`] keeps its writer's stack.
static TRACE_UNCAPTURED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Keep the stack of every write under the watched prefixes that no
/// [`capture_watched_write`] sees, so a cache those writes drop can name
/// the code that made them. Off by default: a stack costs microseconds.
pub fn trace_uncaptured_watched_writes(on: bool) {
    TRACE_UNCAPTURED.store(on, Ordering::Relaxed);
}

/// A write under a database's watched prefixes that no
/// [`capture_watched_write`] saw: one a cache of watched rows cannot account
/// for, so it drops them.
#[derive(Clone, Debug)]
pub struct UncapturedWatchedWrite {
    /// The watched sequence after it.
    pub sequence: u64,
    /// Where it was made, as far as `#[track_caller]` reaches.
    pub at: &'static Location<'static>,
    /// The writing thread's name, when it has one.
    pub thread: Option<String>,
    /// The watched keys it wrote, when they were listed.
    pub keys: Option<usize>,
    /// The writer's stack, under [`trace_uncaptured_watched_writes`].
    pub stack: Option<Arc<std::backtrace::Backtrace>>,
}

impl UncapturedWatchedWrite {
    #[track_caller]
    fn here(sequence: u64, keys: Option<usize>) -> Self {
        Self {
            sequence,
            at: Location::caller(),
            thread: std::thread::current().name().map(str::to_string),
            keys,
            stack: TRACE_UNCAPTURED
                .load(Ordering::Relaxed)
                .then(|| Arc::new(std::backtrace::Backtrace::force_capture())),
        }
    }

    /// The writer in one line: its thread and where it wrote.
    pub fn writer(&self) -> String {
        format!(
            "{} at {}",
            self.thread.as_deref().unwrap_or("unnamed thread"),
            self.at
        )
    }

    /// The stack's frames in this workspace's crates, outermost last, at
    /// most `max`; empty without a stack.
    pub fn workspace_frames(&self, max: usize) -> Vec<String> {
        let Some(stack) = self.stack.as_ref() else {
            return Vec::new();
        };
        stack
            .to_string()
            .lines()
            .map(str::trim)
            .filter(|line| {
                line.contains("quil_")
                    && !line.contains("quil_forest::database")
                    && !line.starts_with("at ")
            })
            .take(max)
            .map(str::to_string)
            .collect()
    }
}

/// [`DatabaseInner::sized_files`]: the default column family's table files
/// and the bytes of its blob files and of each other column family.
pub(crate) type SizedFiles = (Vec<rocksdb::LiveFile>, Vec<(&'static str, u64)>);

impl DatabaseInner {
    /// [`file_bytes`] of the store.
    pub(crate) fn file_bytes(&self) -> Option<FileBytes> {
        file_bytes(&self.db)
    }

    /// The default column family's table files, from RocksDB's file
    /// metadata (no scan), then what its blob files take as `blobs`
    /// (RocksDB gives no key range for them) and what each other column
    /// family's files take ([`FileBytes::total`]); `None` when any cannot
    /// be read.
    pub(crate) fn sized_files(&self) -> Option<SizedFiles> {
        let files = self.db.live_files().ok()?;
        let blobs = family_file_bytes(&self.db, None)?.blobs;
        let families = std::iter::once(Some(("blobs", blobs)))
            .chain(
                FAMILIES
                    .iter()
                    .filter_map(|name| Some((*name, self.db.cf_handle(name)?)))
                    .map(|(name, family)| {
                        Some((name, family_file_bytes(&self.db, Some(family))?.total()))
                    }),
            )
            .collect::<Option<Vec<_>>>()?;
        let default = files
            .into_iter()
            .filter(|file| file.column_family_name == rocksdb::DEFAULT_COLUMN_FAMILY_NAME)
            .collect();
        Some((default, families))
    }
}

/// The column family in which a worker's store keeps its replica chunks,
/// beside the default one holding the rest: the one family of that store
/// with blob files, so what they hold and free is the chunks'. A master's
/// store has no such family and keeps blob files in its default one.
pub const REPLICA_CHUNKS_FAMILY: &str = "replica_chunks";

/// The column families a store may hold beside the default one.
const FAMILIES: [&str; 1] = [REPLICA_CHUNKS_FAMILY];

/// The column families `db` opened: `None` for the default one, first.
fn families(db: &DB) -> impl Iterator<Item = Option<&rocksdb::ColumnFamily>> {
    std::iter::once(None).chain(
        FAMILIES
            .iter()
            .filter_map(|name| db.cf_handle(name))
            .map(Some),
    )
}

/// The integer property `name` of `family` of `db` (`None`: the default
/// one); `None` when it cannot be read.
fn family_property(db: &DB, family: Option<&rocksdb::ColumnFamily>, name: &str) -> Option<u64> {
    match family {
        None => db.property_int_value(name),
        Some(family) => db.property_int_value_cf(family, name),
    }
    .ok()
    .flatten()
}

/// What a store's files take as its RocksDB counts them (no directory
/// walk): the one reader of its blob files' bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileBytes {
    /// Its table files, those only an older version still reads included.
    pub tables: u64,
    /// Its blob files, those only an older version still reads included:
    /// the replica chunks a worker's store keeps beside its table files, or
    /// a master's GLOBAL request bodies.
    pub blobs: u64,
    /// Of those, the live version's blob files.
    pub live_blobs: u64,
    /// Of the live blob files' bytes, the values no table file reads any
    /// more: what blob garbage collection frees.
    pub blob_garbage: u64,
}

impl FileBytes {
    /// What the store takes on disk.
    pub fn total(self) -> u64 {
        self.tables.saturating_add(self.blobs)
    }

    /// The live blob files, or `None` where the store has none.
    pub fn live_blob_files(self) -> Option<BlobFileBytes> {
        (self.live_blobs > 0).then_some(BlobFileBytes {
            live: self.live_blobs,
            garbage: self.blob_garbage,
        })
    }

    fn plus(self, other: Self) -> Self {
        Self {
            tables: self.tables.saturating_add(other.tables),
            blobs: self.blobs.saturating_add(other.blobs),
            live_blobs: self.live_blobs.saturating_add(other.live_blobs),
            blob_garbage: self.blob_garbage.saturating_add(other.blob_garbage),
        }
    }
}

/// [`FileBytes`] of `family` of `db` (`None`: the default one); `None`
/// when a count cannot be read. RocksDB counts each family's files apart.
fn family_file_bytes(db: &DB, family: Option<&rocksdb::ColumnFamily>) -> Option<FileBytes> {
    let bytes = |name: &str| family_property(db, family, name);
    Some(FileBytes {
        tables: bytes("rocksdb.total-sst-files-size")?,
        blobs: bytes("rocksdb.total-blob-file-size")?,
        live_blobs: bytes("rocksdb.live-blob-file-size")?,
        blob_garbage: bytes("rocksdb.live-blob-file-garbage-size")?,
    })
}

/// [`FileBytes`] of all of `db`'s column families; `None` when a count
/// cannot be read.
fn file_bytes(db: &DB) -> Option<FileBytes> {
    families(db).try_fold(FileBytes::default(), |sum, family| {
        Some(sum.plus(family_file_bytes(db, family)?))
    })
}

impl Drop for DatabaseInner {
    fn drop(&mut self) {
        // Once the process is exiting the store is left open: a close could
        // run into RocksDB's static teardown. Its write-ahead log is
        // replayed at the next open, as after the node's own exit.
        if let Some(_closing) = ExitHold::unless_exiting() {
            // SAFETY: dropped once, here; `db` is not used after.
            unsafe { ManuallyDrop::drop(&mut self.db) };
        }
    }
}

/// RocksDB work a process ending through `exit` (a test binary; any normal
/// return from `main`) waits for, up to a minute, before RocksDB's
/// static teardown: a store closed or used under it aborts the process
/// ("pthread lock: Invalid argument"). Every store's close holds one; hold
/// one around RocksDB work on a thread of its own. Then every store still
/// open stops its background work, and a store dropped once the process is
/// exiting is not closed.
pub struct ExitHold(());

/// Whether the process is exiting, and the [`ExitHold`]s held.
struct ExitState {
    exiting: bool,
    held: usize,
}

static EXIT: (Mutex<ExitState>, Condvar) = (
    Mutex::new(ExitState {
        exiting: false,
        held: 0,
    }),
    Condvar::new(),
);

/// Every store opened, so an exiting process can stop their background work.
static OPEN_STORES: Mutex<Vec<Weak<DatabaseInner>>> = Mutex::new(Vec::new());

/// How long an exiting process waits for the [`ExitHold`]s held.
const EXIT_WAIT: Duration = Duration::from_secs(60);

impl ExitHold {
    /// Hold off RocksDB's teardown at exit until this is dropped.
    pub fn start() -> Self {
        wait_at_exit();
        exit_state().held += 1;
        Self(())
    }

    /// A hold, unless the process is exiting.
    fn unless_exiting() -> Option<Self> {
        let mut state = exit_state();
        if state.exiting {
            return None;
        }
        state.held += 1;
        Some(Self(()))
    }
}

impl Drop for ExitHold {
    fn drop(&mut self) {
        exit_state().held -= 1;
        EXIT.1.notify_all();
    }
}

fn exit_state() -> MutexGuard<'static, ExitState> {
    EXIT.0.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Make the process wait for the [`ExitHold`]s held when it exits, then stop
/// the background work of every store still open. Called once a store is
/// open: RocksDB's static mutexes were built before (before `main`, or as
/// the first store opened), so this runs before their teardown.
fn wait_at_exit() {
    static REGISTERED: Once = Once::new();
    REGISTERED.call_once(|| {
        extern "C" fn exiting() {
            wait_for_exit_holds();
            // RocksDB's own threads keep working for a store left open: its
            // timer's stats dump (first run as the store opens), flushes and
            // compactions. Under its static teardown they read the statics
            // it frees (SIGSEGV). Stop them first, waiting for a job already
            // running.
            let open: Vec<Arc<DatabaseInner>> = OPEN_STORES
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .filter_map(Weak::upgrade)
                .collect();
            for store in &open {
                store.db.cancel_all_background_work(true);
            }
        }
        // SAFETY: registers a plain function with no captured state.
        unsafe { libc::atexit(exiting) };
    });
}

/// Mark the process exiting and wait up to [`EXIT_WAIT`] for the
/// [`ExitHold`]s held.
fn wait_for_exit_holds() {
    let deadline = Instant::now() + EXIT_WAIT;
    let mut state = exit_state();
    state.exiting = true;
    while state.held > 0 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            // Not a log line: a log writer may have stopped as `main`
            // returned.
            eprintln!(
                "exiting with {} store closes or RocksDB jobs still running after {} s: \
                 RocksDB's teardown may abort the process",
                state.held,
                EXIT_WAIT.as_secs()
            );
            return;
        }
        state = EXIT
            .1
            .wait_timeout(state, left)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
}

/// How long writes took, since last read. A slow disk shows in `max_write`
/// with no `max_barrier_wait` of its own; a writer holding the barrier shows
/// in `max_barrier_hold` beyond any write.
#[derive(Default)]
pub(crate) struct WriteTimes {
    writes: AtomicU64,
    write_us: AtomicU64,
    max_write_us: AtomicU64,
    max_barrier_wait_us: AtomicU64,
    max_barrier_hold_us: AtomicU64,
}

/// A read of [`WriteTimes`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriteTimesSample {
    pub writes: u64,
    pub write_ms: u64,
    pub max_write_ms: u64,
    pub max_barrier_wait_ms: u64,
    pub max_barrier_hold_ms: u64,
}

impl WriteTimes {
    const fn new() -> Self {
        Self {
            writes: AtomicU64::new(0),
            write_us: AtomicU64::new(0),
            max_write_us: AtomicU64::new(0),
            max_barrier_wait_us: AtomicU64::new(0),
            max_barrier_hold_us: AtomicU64::new(0),
        }
    }

    fn take(&self) -> WriteTimesSample {
        let take = |counter: &AtomicU64| counter.swap(0, Ordering::Relaxed);
        WriteTimesSample {
            writes: take(&self.writes),
            write_ms: take(&self.write_us) / 1000,
            max_write_ms: take(&self.max_write_us) / 1000,
            max_barrier_wait_ms: take(&self.max_barrier_wait_us) / 1000,
            max_barrier_hold_ms: take(&self.max_barrier_hold_us) / 1000,
        }
    }

    fn wrote(&self, took: std::time::Duration) {
        let us = took.as_micros() as u64;
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.write_us.fetch_add(us, Ordering::Relaxed);
        self.max_write_us.fetch_max(us, Ordering::Relaxed);
    }
}

/// The write barrier's name in [`quil_types::lock_wait`]: whoever holds it is
/// writing to the store or about to.
pub const WRITE_BARRIER: &str = "store write barrier";

thread_local! {
    /// How long this thread's store writes took.
    static THREAD_WRITE_US: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// How long this thread waited for write barriers.
    static THREAD_BARRIER_US: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// The watched write this thread made while [`capture_watched_write`]
    /// runs; `None` outside one.
    static THREAD_WATCHED_WRITE: std::cell::RefCell<Option<WatchedCapture>> =
        const { std::cell::RefCell::new(None) };
}

/// What [`capture_watched_write`] saw this thread write under a database's
/// watched prefixes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum WatchedCapture {
    /// No write of a watched key.
    #[default]
    None,
    /// One batch wrote watched keys, as the write barrier recorded it.
    Batch(WatchedBatch),
    /// More than one batch, or a batch whose watched writes cannot be listed
    /// key by key (a range deletion, a failed write, a batch that does not
    /// parse): what changed is unknown.
    Unknown,
}

/// One batch's watched writes, recorded under the write barrier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchedBatch {
    /// [`CoordinatedDb::instance`] of the database written.
    pub database: u64,
    /// The watched sequence before the batch: the sequence after the last
    /// earlier write of a watched key.
    pub before: u64,
    /// The watched sequence after the batch.
    pub after: u64,
    /// The retention writer deleted only versions below a surviving floor.
    /// Physical snapshots and publication still observe the write.
    pub older_versions_only: bool,
    /// Every watched key the batch put, merged or deleted.
    pub keys: Vec<Vec<u8>>,
}

/// Run `f`, and report the watched write this thread made in it. A cache of
/// watched rows can then tell its own write from any other: none came
/// between the cache's last known sequence and `before`, and only `keys`
/// changed up to `after`.
pub fn capture_watched_write<R>(f: impl FnOnce() -> R) -> (R, WatchedCapture) {
    let previous = THREAD_WATCHED_WRITE.with(|slot| slot.replace(Some(WatchedCapture::None)));
    let result = f();
    let captured = THREAD_WATCHED_WRITE
        .with(|slot| slot.replace(previous))
        .unwrap_or_default();
    (result, captured)
}

fn capture_armed() -> bool {
    THREAD_WATCHED_WRITE.with(|slot| slot.borrow().is_some())
}

/// Record a watched write on this thread, if [`capture_watched_write`] runs.
fn note_watched_write(batch: Option<WatchedBatch>) {
    THREAD_WATCHED_WRITE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(captured) = slot.as_mut() else {
            return;
        };
        *captured = match (&*captured, batch) {
            (WatchedCapture::None, Some(batch)) => WatchedCapture::Batch(batch),
            _ => WatchedCapture::Unknown,
        };
    });
}

/// How long this thread's writes to any store took since it started: the
/// difference across a step gives that step's writes, whichever store they
/// went to.
pub fn thread_store_write_time() -> std::time::Duration {
    std::time::Duration::from_micros(THREAD_WRITE_US.with(std::cell::Cell::get))
}

/// How long this thread waited for any store's write barrier since it
/// started, to difference as [`thread_store_write_time`], which leaves these
/// waits out.
pub fn thread_barrier_wait() -> std::time::Duration {
    std::time::Duration::from_micros(THREAD_BARRIER_US.with(std::cell::Cell::get))
}

/// Every store's write times in this process: a node's workers write their
/// own stores, usually on the disk the master's is on.
static ALL_STORES: WriteTimes = WriteTimes::new();

/// [`ALL_STORES`] since the last read, which resets them.
pub fn take_all_stores_write_times() -> WriteTimesSample {
    ALL_STORES.take()
}

/// Sequence numbers recorded under the write barrier. A write confined to
/// declared prefixes is recorded per prefix; every other write is
/// general. Execution publication compares these against its own footprint.
struct WriteLedger {
    projection: Option<Arc<dyn crate::LocalBatchProjection>>,
    /// Bounds the lines of writes that committed without their projection.
    projection_failures: crate::LogBound,
    general: WriteStamp,
    disjoint: BTreeMap<&'static [u8], WriteStamp>,
    /// Sequence after the last write that may have written a watched key.
    watched: u64,
    /// The watched keys those writes wrote, once a reader has asked for them
    /// ([`CoordinatedDb::watched_writes_since`]); a database nobody asks
    /// keeps no journal and lists no keys.
    journal: Option<WatchedJournal>,
    /// Independent history for readers of the latest value of a versioned
    /// row. A retention pass can delete 100,000 distinct keys for one row.
    /// Keep the full-key journal and write stamps exact for other readers.
    row_journal: Option<(usize, WatchedJournal)>,
    /// Per forest namespace, the tree heads written since a reader first
    /// asked ([`CoordinatedDb::tree_heads_since`]).
    tree_heads: BTreeMap<Vec<u8>, WatchedJournal>,
}

/// The prefix of every tree head of the forest in `namespace`.
pub(crate) fn tree_head_prefix(namespace: &[u8]) -> Vec<u8> {
    let mut prefix = namespace.to_vec();
    prefix.push(crate::forest::HEAD_MARK);
    prefix
}

/// Distinct watched keys the journal keeps (those written since the reader's
/// previous request) before it starts over; the reader then reads every row.
const MAX_JOURNALED_KEYS: usize = 32_768;

/// The watched keys written after `floor`, each with the sequence after its
/// last write, so a cache of those rows can re-read only what changed. A
/// write that cannot be listed (a range deletion reaching a watched key, a
/// batch that does not parse, a write whose outcome is unknown) or a journal
/// past its bound starts it over at that sequence.
struct WatchedJournal {
    floor: u64,
    keys: BTreeMap<Vec<u8>, u64>,
}

impl WatchedJournal {
    fn starting_at(sequence: u64) -> Self {
        Self {
            floor: sequence,
            keys: BTreeMap::new(),
        }
    }

    fn record(&mut self, sequence: u64, write: WatchedWrite) {
        match write {
            WatchedWrite::None => {}
            WatchedWrite::Unlisted => *self = Self::starting_at(sequence),
            WatchedWrite::Keys(keys) => {
                for key in keys {
                    self.keys.insert(key, sequence);
                }
                if self.keys.len() > MAX_JOURNALED_KEYS {
                    *self = Self::starting_at(sequence);
                }
            }
        }
    }

    fn record_rows(&mut self, sequence: u64, write: &WatchedWrite, width: usize) {
        match write {
            WatchedWrite::None => {}
            WatchedWrite::Unlisted => *self = Self::starting_at(sequence),
            WatchedWrite::Keys(keys) => {
                for key in keys {
                    let row = &key[..width.min(key.len())];
                    if let Some(last) = self.keys.get_mut(row) {
                        *last = sequence;
                    } else {
                        if self.keys.len() == MAX_JOURNALED_KEYS {
                            // The live registry and private captures can ask in
                            // either order. Evict old sequences only under
                            // pressure, never part of this batch.
                            let mut old: Vec<_> = self
                                .keys
                                .values()
                                .copied()
                                .filter(|&last| last < sequence)
                                .collect();
                            if old.is_empty() {
                                *self = Self::starting_at(sequence);
                                break;
                            }
                            let middle = old.len() / 2;
                            self.floor = *old.select_nth_unstable(middle).1;
                            self.keys.retain(|_, last| *last > self.floor);
                        }
                        self.keys.insert(row.to_vec(), sequence);
                    }
                }
            }
        }
    }

    fn rows_since(&self, sequence: u64) -> Option<Vec<Vec<u8>>> {
        (self.floor <= sequence).then(|| {
            self.keys
                .iter()
                .filter(|(_, &last)| last > sequence)
                .map(|(key, _)| key.clone())
                .collect()
        })
    }

    /// Every watched key written after `sequence`; `None` when the journal
    /// does not reach back that far. The reader's caches are at `sequence`
    /// or later from now on, so what was written up to it is forgotten.
    fn take_since(&mut self, sequence: u64) -> Option<Vec<Vec<u8>>> {
        if self.floor > sequence {
            return None;
        }
        self.keys.retain(|_, written| *written > sequence);
        self.floor = sequence;
        Some(self.keys.keys().cloned().collect())
    }
}

/// The binary key tags and local witness namespace a branch read, scanned
/// or wrote. A fork inherits both from its parent.
#[derive(Clone)]
pub struct KeyPrefixSet {
    tags: Box<[u64; 1024]>,
    witness_index: bool,
}

impl Default for KeyPrefixSet {
    fn default() -> Self {
        Self {
            tags: Box::new([0; 1024]),
            witness_index: false,
        }
    }
}

impl KeyPrefixSet {
    fn index(first: u8, second: u8) -> usize {
        usize::from(first) << 8 | usize::from(second)
    }

    fn set(&mut self, index: usize) {
        self.tags[index >> 6] |= 1 << (index & 63);
    }

    /// Inclusive, one word at a time: a wide cursor costs at most 1,024 ORs.
    fn set_span(&mut self, start: usize, end: usize) {
        for word in start >> 6..=end >> 6 {
            let low = if word == start >> 6 { start & 63 } else { 0 };
            let high = if word == end >> 6 { end & 63 } else { 63 };
            self.tags[word] |= (u64::MAX >> (63 - high)) & (u64::MAX << low);
        }
    }

    pub fn contains(&self, prefix: [u8; 2]) -> bool {
        let index = Self::index(prefix[0], prefix[1]);
        self.tags[index >> 6] & (1 << (index & 63)) != 0
    }

    fn touches(&self, prefix: &[u8]) -> bool {
        match prefix {
            [a, b] => self.contains([*a, *b]),
            LOCAL_WITNESS_INDEX_PREFIX => self.witness_index,
            _ => true,
        }
    }

    /// A key shorter than two bytes conservatively marks the first prefix
    /// that it precedes.
    pub fn mark_key(&mut self, key: &[u8]) {
        let first = key.first().copied().unwrap_or(0);
        self.set(Self::index(first, key.get(1).copied().unwrap_or(0)));
        if first == b'q' && key.starts_with(LOCAL_WITNESS_INDEX_PREFIX) {
            self.witness_index = true;
        }
    }

    /// Half-open range. Every prefix from the lower bound's prefix through the
    /// upper bound's prefix is marked, including one the upper bound excludes.
    pub fn mark_range(&mut self, lower: &[u8], upper: &[u8]) {
        self.witness_index |= range_meets_prefix(lower, upper, LOCAL_WITNESS_INDEX_PREFIX);
        let start = Self::index(
            lower.first().copied().unwrap_or(0),
            lower.get(1).copied().unwrap_or(0),
        );
        let end = match upper.first() {
            Some(first) => Self::index(*first, upper.get(1).copied().unwrap_or(u8::MAX)),
            None => return,
        };
        self.set_span(start, end.max(start));
    }
}

/// A batch whose keys and range endpoints are checked, as they are added, to
/// lie within declared prefixes. Use it only for records execution
/// does not need (for example consensus candidate bodies). The declaration
/// does not have to be trusted: a plan that touched a written prefix still
/// conflicts.
pub struct DisjointBatch {
    allowed: BatchKeyspace,
    touched: Vec<&'static [u8]>,
    batch: WriteBatch,
}

enum BatchKeyspace {
    Tags(&'static [[u8; 2]]),
    WitnessIndex,
}

impl DisjointBatch {
    pub fn new(allowed: &'static [[u8; 2]]) -> Self {
        Self {
            allowed: BatchKeyspace::Tags(allowed),
            touched: Vec::new(),
            batch: WriteBatch::default(),
        }
    }

    /// Every key must belong to the local witness index. A GLOBAL branch can
    /// still access quil/global/ records without overlapping it.
    pub fn local_witness_index() -> Self {
        Self {
            allowed: BatchKeyspace::WitnessIndex,
            touched: Vec::new(),
            batch: WriteBatch::default(),
        }
    }

    fn prefix(&self, key: &[u8]) -> Result<&'static [u8], DatabaseCommitError> {
        match self.allowed {
            BatchKeyspace::Tags(tags) => tags
                .iter()
                .map(|tag| tag.as_slice())
                .find(|tag| key.starts_with(tag)),
            BatchKeyspace::WitnessIndex => key
                .starts_with(LOCAL_WITNESS_INDEX_PREFIX)
                .then_some(LOCAL_WITNESS_INDEX_PREFIX),
        }
        .ok_or(DatabaseCommitError::OutsideKeyspace)
    }

    fn record(&mut self, prefix: &'static [u8]) {
        if !self.touched.contains(&prefix) {
            self.touched.push(prefix);
        }
    }

    pub fn put(
        &mut self,
        key: impl AsRef<[u8]>,
        value: impl AsRef<[u8]>,
    ) -> Result<(), DatabaseCommitError> {
        self.record(self.prefix(key.as_ref())?);
        self.batch.put(key, value);
        Ok(())
    }

    pub fn delete(&mut self, key: impl AsRef<[u8]>) -> Result<(), DatabaseCommitError> {
        self.record(self.prefix(key.as_ref())?);
        self.batch.delete(key);
        Ok(())
    }

    /// Both endpoints must share one declared prefix, so the range cannot
    /// cover keys outside it.
    pub fn delete_range(
        &mut self,
        start: impl AsRef<[u8]>,
        end: impl AsRef<[u8]>,
    ) -> Result<(), DatabaseCommitError> {
        let (start, end) = (start.as_ref(), end.as_ref());
        let prefix = self.prefix(start)?;
        if start > end || prefix != self.prefix(end)? {
            return Err(DatabaseCommitError::OutsideKeyspace);
        }
        self.record(prefix);
        self.batch.delete_range(start, end);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.batch.is_empty()
    }
}

/// Clones share both the database and its mutation barrier. There is deliberately
/// no `Deref<Target = DB>`, raw-handle accessor or conversion from a shared DB.
#[derive(Clone)]
pub struct CoordinatedDb(Arc<DatabaseInner>);

/// A handle that does not keep the database open (see [`CoordinatedDb::downgrade`]).
#[derive(Clone)]
pub struct WeakCoordinatedDb(Weak<DatabaseInner>);

impl WeakCoordinatedDb {
    /// The database, unless every [`CoordinatedDb`] clone has been dropped.
    pub fn upgrade(&self) -> Option<CoordinatedDb> {
        self.0.upgrade().map(CoordinatedDb)
    }
}

impl CoordinatedDb {
    /// Install before the store serves snapshots. The callback runs under the
    /// final write barrier and must never acquire an owner lock or write again.
    pub fn register_local_projection(
        &self,
        projection: Arc<dyn crate::LocalBatchProjection>,
    ) -> Result<(), DatabaseCommitError> {
        let mut guard = self.lock_writes()?;
        let namespace = projection.namespace();
        if namespace.is_empty()
            || guard.ledger.projection.is_some()
            || self.0.projection_namespace.get().is_some()
        {
            return Err(DatabaseCommitError::InvalidProjection);
        }
        guard.ledger.projection = Some(projection);
        // Only registration sets this, and registrations hold the same barrier.
        self.0
            .projection_namespace
            .set(namespace)
            .expect("projection namespace is set once under the write barrier");
        Ok(())
    }

    pub fn has_local_projection(&self, namespace: &[u8]) -> Result<bool, DatabaseCommitError> {
        Ok(self
            .0
            .projection_namespace
            .get()
            .is_some_and(|registered| *registered == namespace))
    }

    pub fn new(db: DB) -> Self {
        Self::open(db, None, None)
    }

    /// [`Self::new`], keeping `held`, which `db` reads through, until the
    /// last handle has closed `db`.
    pub fn holding(db: DB, held: Box<dyn std::any::Any + Send + Sync>) -> Self {
        Self::open(db, None, Some(held))
    }

    /// Also record the last write that may have written a key under one of
    /// `prefixes`, so a reader can prove a scan of them is still current (see
    /// [`CapturePoint`](quil_types::store::CapturePoint)). Every batch is
    /// parsed; one that cannot be fully accounted for counts as such a write.
    pub fn with_watched_prefixes(db: DB, prefixes: Vec<Vec<u8>>) -> Self {
        Self::open(db, Some(prefixes), None)
    }

    fn open(
        db: DB,
        watched: Option<Vec<Vec<u8>>>,
        held: Option<Box<dyn std::any::Any + Send + Sync>>,
    ) -> Self {
        wait_at_exit();
        let general = db.latest_sequence_number();
        let state = Arc::new(StoreState::new(db.path().to_path_buf()));
        let inner = Arc::new(DatabaseInner {
            db: ManuallyDrop::new(db),
            writes: Mutex::new(WriteLedger {
                projection: None,
                projection_failures: crate::LogBound::new(
                    "state writes committed without their local feed records",
                ),
                general: WriteStamp::at(general),
                disjoint: BTreeMap::new(),
                // Nothing written before the watch is known to be unwatched.
                watched: general,
                journal: None,
                row_journal: None,
                tree_heads: BTreeMap::new(),
            }),
            projection_namespace: OnceLock::new(),
            strip_global_requests: AtomicBool::new(false),
            state,
            instance: NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed),
            watched,
            watched_now: AtomicU64::new(general),
            uncaptured: Mutex::new(None),
            times: WriteTimes::default(),
            _held: held,
        });
        let mut open = OPEN_STORES.lock().unwrap_or_else(PoisonError::into_inner);
        open.retain(|store| store.strong_count() > 0);
        open.push(Arc::downgrade(&inner));
        drop(open);
        Self(inner)
    }

    /// Have every clock store over this database, an execution branch's
    /// too, write GLOBAL frames without their request bundles. Held here, not
    /// on a store, so that no second handle writes what the first leaves out.
    /// Never recorded: a database opened again starts with it off.
    pub fn strip_global_requests(&self) {
        self.0.strip_global_requests.store(true, Ordering::Release);
    }

    /// Whether [`Self::strip_global_requests`] was called.
    pub fn strips_global_requests(&self) -> bool {
        self.0.strip_global_requests.load(Ordering::Acquire)
    }

    pub fn instance(&self) -> u64 {
        self.0.instance
    }

    pub(crate) fn watched_prefixes(&self) -> Option<&[Vec<u8>]> {
        self.0.watched.as_deref()
    }

    /// The sequence after the last write that may have written a watched
    /// key, read without the write barrier; `None` when no keys are watched.
    /// It can lag a write that has just landed, never lead one.
    pub fn watched_sequence(&self) -> Option<u64> {
        self.0
            .watched
            .as_ref()
            .map(|_| self.0.watched_now.load(Ordering::Acquire))
    }

    /// The last write under the watched prefixes that no
    /// [`capture_watched_write`] saw; `None` before one.
    pub fn last_uncaptured_watched_write(&self) -> Option<UncapturedWatchedWrite> {
        self.0
            .uncaptured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[track_caller]
    fn note_uncaptured(&self, sequence: u64, keys: Option<usize>) {
        let write = UncapturedWatchedWrite::here(sequence, keys);
        *self
            .0
            .uncaptured
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(write);
    }

    /// Whether every write under these prefixes advances the watched sequence.
    pub fn watches_all(&self, prefixes: &[Vec<u8>]) -> bool {
        self.watched_prefixes()
            .is_some_and(|watched| prefixes.iter().all(|prefix| key_under(watched, prefix)))
    }

    /// The watched-write stamp and the snapshot it describes, taken together
    /// under the write barrier. A reader can verify a decoded index against it.
    pub fn watched_snapshot(
        &self,
        prefixes: &[Vec<u8>],
    ) -> Result<Option<(Snapshot<'_>, CapturePoint)>, DatabaseCommitError> {
        if !self.watches_all(prefixes) {
            return Ok(None);
        }
        let (snapshot, sequence, watched) = self.execution_snapshot()?;
        Ok(watched.map(|watched| {
            (
                snapshot,
                CapturePoint {
                    database: self.instance(),
                    sequence,
                    watched,
                },
            )
        }))
    }

    pub fn backing_store_identity(&self) -> BackingStoreIdentity {
        BackingStoreIdentity::of(&self.0)
    }

    pub fn same_database(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// For background work that should stop, rather than keep the database
    /// open, once its other owners drop it.
    pub fn downgrade(&self) -> WeakCoordinatedDb {
        WeakCoordinatedDb(Arc::downgrade(&self.0))
    }

    /// Lock order: the caller's frame/forest/commit/engine/cache locks first,
    /// then this barrier. Never call another DB writer while holding the guard.
    pub fn lock_writes(&self) -> Result<DatabaseWriteGuard<'_>, DatabaseCommitError> {
        let asked = std::time::Instant::now();
        let guard = quil_types::lock_wait::lock(WRITE_BARRIER, &self.0.writes)
            .map_err(|_| DatabaseCommitError::Poisoned)?;
        let since = std::time::Instant::now();
        let waited = since.duration_since(asked).as_micros() as u64;
        THREAD_BARRIER_US.with(|total| total.set(total.get() + waited));
        self.0
            .times
            .max_barrier_wait_us
            .fetch_max(waited, Ordering::Relaxed);
        ALL_STORES
            .max_barrier_wait_us
            .fetch_max(waited, Ordering::Relaxed);
        if self.0.state.is_latched() {
            return Err(self.refuse_write());
        }
        Ok(DatabaseWriteGuard {
            database: self,
            ledger: guard,
            since,
        })
    }

    /// This store's write times since the last read, which resets them.
    pub fn take_write_times(&self) -> WriteTimesSample {
        self.0.times.take()
    }

    /// Count a write refused after an earlier failure; the store repeats
    /// its report at a bounded interval. Callers hold only the write barrier.
    fn refuse_write(&self) -> DatabaseCommitError {
        self.0.state.refuse();
        DatabaseCommitError::PriorWriteFailed
    }

    /// Name this database as one of the node's stores, for the reports of a
    /// failed write and of its disk headroom ([`crate::storage_health`]).
    /// Returns false when it already has a role, which it keeps.
    pub fn register_store(&self, role: StoreRole) -> bool {
        crate::storage_health::register(&self.0.state, Arc::downgrade(&self.0), role)
    }

    /// The role this database was named with ([`Self::register_store`]),
    /// or `None` for one never named.
    pub fn store_role(&self) -> Option<StoreRole> {
        self.0.state.role()
    }

    /// Whether a write failed, so the database refuses every later write
    /// until it is reopened.
    pub fn write_failed(&self) -> bool {
        self.0.state.is_latched()
    }

    /// Whether `error`, from an operation on this database, is a damaged
    /// block that stopped no write: once a write stopped for one, the
    /// database refuses every later write with it and has reported it.
    pub fn read_damage(&self, error: &str) -> bool {
        crate::storage_health::error_class(error) == "CORRUPTION"
            && !self.0.state.latched_for("CORRUPTION")
    }

    /// Whether a background pass over this database met a damaged block and
    /// has not finished without one since. A compaction would read that block
    /// too, and its failure, unlike a read's, stops every later write: a pass
    /// starts none meanwhile.
    pub fn damage_known(&self) -> bool {
        self.store_role()
            .is_some_and(crate::storage_health::store_damaged)
    }

    /// Latch the database as if a write had failed with `cause`: report it
    /// once and refuse every later write until it is reopened. For fault
    /// injection in tests of what owns the store. Takes the write barrier,
    /// so never call it while holding a [`DatabaseWriteGuard`].
    #[doc(hidden)]
    pub fn refuse_writes(&self, cause: impl Into<String>) {
        let _barrier = self.0.writes.lock();
        self.0.state.latch(cause.into());
    }

    /// Close a gate in this database's next execution commit.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn gate_next_execution_commit(&self) -> crate::commit_gate::CommitGate {
        self.0.state.arm_gate()
    }

    /// Refuse the next write and none after it.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn refuse_next_write(&self) {
        self.0.state.refuse_next_write();
    }

    /// Fail every [`Self::get`] and [`Self::get_pinned`] of `key` with an I/O
    /// error, as a disk that answers with one; of no key with `None`.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn fail_reads_of(&self, key: Option<&[u8]>) {
        self.0.state.fail_reads_of(key);
    }

    /// Fail the next write with `error`, as if RocksDB had returned it.
    #[cfg(test)]
    pub(crate) fn fail_next_write(&self, error: rocksdb::Error) {
        self.0.state.arm_fault(error);
    }

    #[track_caller]
    pub fn write(&self, batch: WriteBatch) -> Result<(), DatabaseCommitError> {
        self.write_opt(batch, &WriteOptions::default())
    }

    #[track_caller]
    pub fn write_opt(
        &self,
        batch: WriteBatch,
        options: &WriteOptions,
    ) -> Result<(), DatabaseCommitError> {
        self.lock_writes()?.write_batch(batch, options)
    }

    /// Commit a batch consisting exclusively of retention point deletes.
    /// The caller observed a strictly newer surviving version of each row
    /// after reading `before`. Check that evidence under the write barrier.
    /// If another writer intervened, invalidate latest-value caches normally.
    #[track_caller]
    pub fn write_version_prune(
        &self,
        batch: WriteBatch,
        before: u64,
        row_width: usize,
    ) -> Result<(), DatabaseCommitError> {
        let mut guard = self.lock_writes()?;
        let options = WriteOptions::default();
        if batch.is_empty() || guard.watched_write_sequence() != Some(before) {
            return guard.write_batch(batch, &options);
        }
        let count = batch.len();
        guard.write_raw(batch, &options, Some((row_width, count)))?;
        guard.ledger.general = WriteStamp::at(self.latest_sequence_number());
        Ok(())
    }

    #[track_caller]
    pub fn put(
        &self,
        key: impl AsRef<[u8]>,
        value: impl AsRef<[u8]>,
    ) -> Result<(), DatabaseCommitError> {
        let mut batch = WriteBatch::default();
        batch.put(key, value);
        self.write(batch)
    }

    #[track_caller]
    pub fn delete(&self, key: impl AsRef<[u8]>) -> Result<(), DatabaseCommitError> {
        let mut batch = WriteBatch::default();
        batch.delete(key);
        self.write(batch)
    }

    /// Write a batch confined to its declared prefixes. It invalidates only
    /// execution plans that touched one of the prefixes it wrote.
    #[track_caller]
    pub fn write_disjoint(
        &self,
        batch: DisjointBatch,
        options: &WriteOptions,
    ) -> Result<(), DatabaseCommitError> {
        self.lock_writes()?.write_disjoint(batch, options)
    }

    /// Capture the exact sequence under the same barrier used by every writer,
    /// with the last watched write at that sequence when keys are watched.
    pub(crate) fn execution_snapshot(
        &self,
    ) -> Result<(Snapshot<'_>, u64, Option<u64>), DatabaseCommitError> {
        let guard = self.lock_writes()?;
        let sequence = self.0.db.latest_sequence_number();
        let watched = self.0.watched.as_ref().map(|_| guard.ledger.watched);
        Ok((self.0.db.snapshot(), sequence, watched))
    }

    /// The capture point an execution capture taken now would record, without
    /// taking a snapshot: `None` when this database watches no keys. Holds the
    /// write barrier only to read the ledger, as a capture does.
    pub fn current_capture_point(&self) -> Result<Option<CapturePoint>, DatabaseCommitError> {
        let guard = self.lock_writes()?;
        Ok(guard.watched_write_sequence().map(|watched| CapturePoint {
            database: self.0.instance,
            sequence: self.0.db.latest_sequence_number(),
            watched,
        }))
    }

    /// Start the journal now, at the last watched write, rather than at the
    /// first [`Self::watched_writes_since`]. A no-op when no keys are watched
    /// or the journal runs.
    pub fn enable_watched_journal(&self) -> Result<(), DatabaseCommitError> {
        let mut guard = self.lock_writes()?;
        if self.0.watched.is_some() {
            let last = guard.ledger.watched;
            guard
                .ledger
                .journal
                .get_or_insert_with(|| WatchedJournal::starting_at(last));
        }
        Ok(())
    }

    /// The watched keys written after `sequence` (a [`ScanPoint`]'s `from`),
    /// or `None` when they cannot all be listed or no keys are watched. The
    /// first request starts the journal at the last watched write, which
    /// lists exactly what follows it; one reader is assumed, whose caches
    /// are at `sequence` or later from now on.
    pub fn watched_writes_since(
        &self,
        sequence: u64,
    ) -> Result<Option<Vec<Vec<u8>>>, DatabaseCommitError> {
        let mut guard = self.lock_writes()?;
        if self.0.watched.is_none() {
            return Ok(None);
        }
        let last = guard.ledger.watched;
        Ok(guard
            .ledger
            .journal
            .get_or_insert_with(|| WatchedJournal::starting_at(last))
            .take_since(sequence))
    }

    /// List changed row prefixes independently of the physical journal's
    /// cursor. Switching widths starts a new journal. A gap is never reported
    /// as an empty list, including on the first request after a write.
    pub fn watched_rows_since(
        &self,
        sequence: u64,
        width: usize,
    ) -> Result<Option<Vec<Vec<u8>>>, DatabaseCommitError> {
        let mut guard = self.lock_writes()?;
        let ledger = &mut guard.ledger;
        if self.0.watched.is_none() || sequence > self.latest_sequence_number() {
            return Ok(None);
        }
        if let Some((existing, journal)) = &mut ledger.row_journal {
            if *existing == width {
                return Ok(journal.rows_since(sequence));
            }
        }
        let mut rows = WatchedJournal::starting_at(ledger.watched);
        if let Some(keys) = &ledger.journal {
            rows.floor = keys.floor;
            for (key, &last) in &keys.keys {
                let row = key[..width.min(key.len())].to_vec();
                let written = rows.keys.entry(row).or_default();
                *written = (*written).max(last);
            }
        }
        let changed = rows.rows_since(sequence);
        ledger.row_journal = Some((width, rows));
        Ok(changed)
    }

    /// The sequence from which [`Self::tree_heads_since`] lists the heads
    /// written in `namespace`; the first request starts their journal.
    pub(crate) fn tree_heads_point(&self, namespace: &[u8]) -> Result<u64, DatabaseCommitError> {
        let mut guard = self.lock_writes()?;
        let sequence = self.0.db.latest_sequence_number();
        guard
            .ledger
            .tree_heads
            .entry(namespace.to_vec())
            .or_insert_with(|| WatchedJournal::starting_at(sequence));
        Ok(sequence)
    }

    /// The head keys written in `namespace` after `sequence`, or `None` when
    /// they cannot all be listed, or a range of the forest's keys, which may
    /// hold a head's root, was deleted since.
    pub(crate) fn tree_heads_since(
        &self,
        namespace: &[u8],
        sequence: u64,
    ) -> Result<Option<Vec<Vec<u8>>>, DatabaseCommitError> {
        let guard = self.lock_writes()?;
        let heads = guard.ledger.tree_heads.get(namespace);
        Ok(heads.and_then(|heads| heads.rows_since(sequence)))
    }

    pub fn snapshot(&self) -> Snapshot<'_> {
        self.0.db.snapshot()
    }

    /// A snapshot and the sequences bracketing it, without the write barrier
    /// (callers may already hold it).
    pub fn snapshot_with_scan_point(&self) -> (Snapshot<'_>, ScanPoint) {
        let from = self.0.db.latest_sequence_number();
        let snapshot = self.0.db.snapshot();
        let to = self.0.db.latest_sequence_number();
        (
            snapshot,
            ScanPoint {
                database: self.0.instance,
                from,
                to,
            },
        )
    }
    pub fn latest_sequence_number(&self) -> u64 {
        self.0.db.latest_sequence_number()
    }
    pub fn get(&self, key: impl AsRef<[u8]>) -> Result<Option<Vec<u8>>, rocksdb::Error> {
        #[cfg(any(test, feature = "test-utils"))]
        if let Some(error) = self.0.state.read_fault(key.as_ref()) {
            return Err(error);
        }
        self.0.db.get(key)
    }
    pub fn get_opt(
        &self,
        key: impl AsRef<[u8]>,
        options: &ReadOptions,
    ) -> Result<Option<Vec<u8>>, rocksdb::Error> {
        self.0.db.get_opt(key, options)
    }
    /// A value read in place, without copying it out of RocksDB.
    pub fn get_pinned(
        &self,
        key: impl AsRef<[u8]>,
    ) -> Result<Option<rocksdb::DBPinnableSlice<'_>>, rocksdb::Error> {
        #[cfg(any(test, feature = "test-utils"))]
        if let Some(error) = self.0.state.read_fault(key.as_ref()) {
            return Err(error);
        }
        self.0.db.get_pinned(key)
    }
    /// Whether `key` of `family` (`None`: the default one) may be stored: a
    /// lookup of that key alone, in the memtables and, of the files whose key
    /// range holds it, in what is cached. Reads no file; a key it cannot
    /// tell of without one may be stored.
    pub fn key_may_exist(
        &self,
        family: Option<&rocksdb::ColumnFamily>,
        key: impl AsRef<[u8]>,
    ) -> bool {
        match family {
            Some(family) => self.0.db.key_may_exist_cf(family, key),
            None => self.0.db.key_may_exist(key),
        }
    }
    pub fn raw_iterator(&self) -> DBRawIterator<'_> {
        self.0.db.raw_iterator()
    }
    pub fn raw_iterator_opt(&self, options: ReadOptions) -> DBRawIterator<'_> {
        self.0.db.raw_iterator_opt(options)
    }
    pub fn iterator(&self, mode: IteratorMode<'_>) -> DBIterator<'_> {
        self.0.db.iterator(mode)
    }
    pub fn iterator_opt(&self, mode: IteratorMode<'_>, options: ReadOptions) -> DBIterator<'_> {
        self.0.db.iterator_opt(mode, options)
    }
    pub fn prefix_iterator(&self, prefix: impl AsRef<[u8]>) -> DBIterator<'_> {
        self.0.db.prefix_iterator(prefix)
    }
    /// SST file metadata, for maintenance that needs per-range file sizes.
    pub fn live_files(&self) -> Result<Vec<rocksdb::LiveFile>, rocksdb::Error> {
        self.0.db.live_files()
    }

    /// The default column family's integer property `name`.
    pub fn property_int_value(&self, name: &str) -> Result<Option<u64>, rocksdb::Error> {
        self.0.db.property_int_value(name)
    }
    /// The integer property `name` of each column family the store opened,
    /// the default one first; `0` where it cannot be read. RocksDB keeps
    /// memtables, table files and compactions per family.
    pub fn family_properties(&self, name: &str) -> Vec<u64> {
        families(&self.0.db)
            .map(|family| family_property(&self.0.db, family, name).unwrap_or(0))
            .collect()
    }
    /// What the store's table and blob files take ([`FileBytes`]), all its
    /// column families'; `None` when a count cannot be read.
    pub fn file_bytes(&self) -> Option<FileBytes> {
        self.0.file_bytes()
    }
    /// [`FileBytes`] of the column family `name`; `None` where the store
    /// did not open it or a count cannot be read.
    pub fn family_file_bytes(&self, name: &str) -> Option<FileBytes> {
        family_file_bytes(&self.0.db, Some(self.0.db.cf_handle(name)?))
    }
    /// The column family `name`, where the store opened it: reads and
    /// compactions of its keys go through the `_cf` methods, writes through
    /// a [`WriteBatch`]'s.
    pub fn cf_handle(&self, name: &str) -> Option<&rocksdb::ColumnFamily> {
        self.0.db.cf_handle(name)
    }
    pub fn get_cf(
        &self,
        family: &rocksdb::ColumnFamily,
        key: impl AsRef<[u8]>,
    ) -> Result<Option<Vec<u8>>, rocksdb::Error> {
        self.0.db.get_cf(family, key)
    }
    pub fn get_pinned_cf(
        &self,
        family: &rocksdb::ColumnFamily,
        key: impl AsRef<[u8]>,
    ) -> Result<Option<rocksdb::DBPinnableSlice<'_>>, rocksdb::Error> {
        self.0.db.get_pinned_cf(family, key)
    }
    pub fn raw_iterator_cf_opt(
        &self,
        family: &rocksdb::ColumnFamily,
        options: ReadOptions,
    ) -> DBRawIterator<'_> {
        self.0.db.raw_iterator_cf_opt(family, options)
    }
    pub fn iterator_cf_opt(
        &self,
        family: &rocksdb::ColumnFamily,
        mode: IteratorMode<'_>,
        options: ReadOptions,
    ) -> DBIterator<'_> {
        self.0.db.iterator_cf_opt(family, options, mode)
    }
    pub fn compact_range_cf_opt<S: AsRef<[u8]>, E: AsRef<[u8]>>(
        &self,
        family: &rocksdb::ColumnFamily,
        start: Option<S>,
        end: Option<E>,
        opts: &rocksdb::CompactOptions,
    ) -> Result<(), DatabaseCommitError> {
        self.compact_checked(Some(family), start, end, opts, None)
    }
    /// Compact `[start, end]` of `family` ([`compact_read_first`]); none
    /// starts while the store is known to be damaged ([`Self::damage_known`]).
    /// A damaged block met by the read before it, which then skips it, or by
    /// the compaction is told as a pass's that runs once
    /// ([`DamageWatch::once`](crate::storage_health::DamageWatch::once)):
    /// the store counts as damaged until a restart. Any other failure is
    /// warned here.
    fn compact_checked<S: AsRef<[u8]>, E: AsRef<[u8]>>(
        &self,
        family: Option<&rocksdb::ColumnFamily>,
        start: Option<S>,
        end: Option<E>,
        opts: &rocksdb::CompactOptions,
        moving: Option<f64>,
    ) -> Result<(), DatabaseCommitError> {
        if self.damage_known() {
            return Err(DatabaseCommitError::CompactionWithheld);
        }
        let compacted = compact_read_first(&self.0.db, family, start, end, opts, moving);
        let (cause, skipped) = match compacted {
            Ok(()) => return Ok(()),
            Err(RangeCompactionError::Unread(cause)) => (cause, true),
            Err(RangeCompactionError::Failed(cause)) => (cause, false),
        };
        let mut watch = crate::storage_health::DamageWatch::once("range compaction");
        if !watch.failed(Some(self), &cause, Instant::now()) {
            let class = crate::storage_health::error_class(&cause);
            let store = crate::storage_health::store_name(self.store_role());
            let error = crate::storage_health::redact_paths(&cause);
            if skipped {
                tracing::warn!(
                    scope = "this node",
                    %store,
                    error_class = class,
                    %error,
                    action = "check this node's disk and the store's health; the store still \
                              writes, and the next pass reads the span again",
                    "store range compaction skipped: reading the key span it would rewrite \
                     failed, so the space it was to free stays taken"
                );
            } else {
                tracing::warn!(
                    scope = "this node",
                    %store,
                    error_class = class,
                    %error,
                    action = "check this node's disk space and the store's health; where RocksDB \
                              stopped the store, its next write fails naming the cause",
                    "store range compaction failed: the space it was to free stays taken"
                );
            }
        }
        Err(if skipped {
            DatabaseCommitError::CompactionSkipped(cause)
        } else {
            DatabaseCommitError::Compaction(cause)
        })
    }
    /// Change the default column family's mutable options `options` (name,
    /// value) while the store is open, as RocksDB's `SetOptions`.
    pub fn set_options(&self, options: &[(&str, &str)]) -> Result<(), rocksdb::Error> {
        self.0.db.set_options(options)
    }
    /// Change the column family `family`'s mutable options `options`
    /// (name, value) while the store is open, as RocksDB's `SetOptions`.
    pub fn set_options_cf(
        &self,
        family: &rocksdb::ColumnFamily,
        options: &[(&str, &str)],
    ) -> Result<(), rocksdb::Error> {
        self.0.db.set_options_cf(family, options)
    }
    pub fn path(&self) -> &Path {
        self.0.db.path()
    }
    /// Flush the memtables of every column family the store opened.
    pub fn flush(&self) -> Result<(), rocksdb::Error> {
        self.0.db.flush()?;
        for family in families(&self.0.db).flatten() {
            self.0.db.flush_cf(family)?;
        }
        Ok(())
    }
    pub fn flush_wal(&self, sync: bool) -> Result<(), rocksdb::Error> {
        self.0.db.flush_wal(sync)
    }
    /// Remove the table files below the top level whose keys all lie in
    /// `[from, to]`, both ends included, without compacting. Keys of that
    /// range in other files stay: delete the range as well.
    pub fn delete_file_in_range<K: AsRef<[u8]>>(
        &self,
        from: K,
        to: K,
    ) -> Result<(), rocksdb::Error> {
        self.0.db.delete_file_in_range(from, to)
    }
    pub fn compact_range<S: AsRef<[u8]>, E: AsRef<[u8]>>(
        &self,
        start: Option<S>,
        end: Option<E>,
    ) -> Result<(), DatabaseCommitError> {
        self.compact_checked(None, start, end, &rocksdb::CompactOptions::default(), None)
    }
    pub fn compact_range_opt<S: AsRef<[u8]>, E: AsRef<[u8]>>(
        &self,
        start: Option<S>,
        end: Option<E>,
        opts: &rocksdb::CompactOptions,
    ) -> Result<(), DatabaseCommitError> {
        self.compact_checked(None, start, end, opts, None)
    }
    /// Compact the whole default family and move every live value in its
    /// blob files to new ones, which frees all their dead ones. `own` is the
    /// blob age cutoff the family runs at, in force again when this returns,
    /// unless the error tells that restoring it failed.
    pub fn compact_moving_blob_values(
        &self,
        opts: &rocksdb::CompactOptions,
        own: f64,
    ) -> Result<(), DatabaseCommitError> {
        self.compact_checked(None, None::<&[u8]>, None::<&[u8]>, opts, Some(own))
    }
    #[track_caller]
    pub fn try_catch_up_with_primary(&self) -> Result<(), DatabaseCommitError> {
        let mut guard = self.lock_writes()?;
        let caught_up = self.0.db.try_catch_up_with_primary();
        let sequence = self.0.db.latest_sequence_number();
        guard.ledger.watched = sequence;
        self.0.watched_now.store(sequence, Ordering::Release);
        if !capture_armed() {
            self.note_uncaptured(sequence, None);
        }
        note_watched_write(None);
        if let Some(journal) = guard.ledger.journal.as_mut() {
            *journal = WatchedJournal::starting_at(sequence);
        }
        if let Some((_, rows)) = guard.ledger.row_journal.as_mut() {
            *rows = WatchedJournal::starting_at(sequence);
        }
        for heads in guard.ledger.tree_heads.values_mut() {
            *heads = WatchedJournal::starting_at(sequence);
        }
        caught_up?;
        guard.ledger.general = WriteStamp::at(sequence);
        Ok(())
    }
}

/// Hold through metadata adoption when a higher-level owner publishes state.
/// A storage-only commit does not update CRDT metadata or authenticate a frame.
pub struct DatabaseWriteGuard<'a> {
    database: &'a CoordinatedDb,
    ledger: MutexGuard<'a, WriteLedger>,
    since: std::time::Instant,
}

impl Drop for DatabaseWriteGuard<'_> {
    fn drop(&mut self) {
        let held = self.since.elapsed().as_micros() as u64;
        self.database
            .0
            .times
            .max_barrier_hold_us
            .fetch_max(held, Ordering::Relaxed);
        ALL_STORES
            .max_barrier_hold_us
            .fetch_max(held, Ordering::Relaxed);
    }
}

impl DatabaseWriteGuard<'_> {
    /// [`CoordinatedDb::write_disjoint`] under this barrier: a caller that
    /// read what it writes over keeps every other writer out between the
    /// read and the write.
    #[track_caller]
    pub fn write_disjoint(
        &mut self,
        batch: DisjointBatch,
        options: &WriteOptions,
    ) -> Result<(), DatabaseCommitError> {
        self.write_raw(batch.batch, options, None)?;
        let stamp = WriteStamp::at(self.database.0.db.latest_sequence_number());
        for prefix in batch.touched {
            self.ledger.disjoint.insert(prefix, stamp);
        }
        Ok(())
    }

    #[track_caller]
    fn write_raw(
        &mut self,
        mut batch: WriteBatch,
        options: &WriteOptions,
        version_prune: Option<(usize, usize)>,
    ) -> Result<(), DatabaseCommitError> {
        if self.database.0.state.is_latched() {
            return Err(self.database.refuse_write());
        }
        #[cfg(any(test, feature = "test-utils"))]
        if self.database.0.state.refuses_this_write() {
            return Err(DatabaseCommitError::PriorWriteFailed);
        }
        if let Some(projection) = self.ledger.projection.clone() {
            let namespace = projection.namespace();
            let mut output = crate::LocalProjectionBatch::new(namespace);
            let projected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if batch.data().len() > crate::local_projection::MAX_INPUT_BYTES {
                    return Err("local projection input byte limit".into());
                }
                projection.project(
                    &crate::LocalProjectionRead(&self.database.0.db),
                    batch.data(),
                    &mut output,
                )
            }));
            let failure = match &projected {
                Ok(Ok(())) => (!output.append(&mut batch))
                    .then_some("its output left its namespace or byte limit"),
                Ok(Err(reason)) => Some(reason.as_str()),
                Err(_) => Some("the projector panicked"),
            };
            if let Some(reason) = failure {
                // Never commit a state change with an apparently usable feed
                // cursor when projecting its event failed or panicked.
                batch.put(crate::local_projection_invalid_key(namespace), b"1");
                if let Some(held_back) = self.ledger.projection_failures.admit() {
                    tracing::warn!(
                        namespace = %String::from_utf8_lossy(namespace),
                        reason = %reason.chars().take(200).collect::<String>(),
                        held_back,
                        "A state write committed without its local feed records; \
                         the feed's readers get a reset and rescan once, missing \
                         nothing, and the next write rebuilds it. Nothing to do \
                         unless this repeats at every write"
                    );
                }
            }
        }
        // Keys are listed only for a journal someone reads, or a capture.
        let capturing = capture_armed();
        let list = self.ledger.journal.is_some() || self.ledger.row_journal.is_some() || capturing;
        let before = self.ledger.watched;
        let watched = self
            .database
            .0
            .watched
            .as_ref()
            .map_or(WatchedWrite::None, |prefixes| {
                watched_writes(batch.data(), prefixes, list)
            });
        let heads: Vec<_> = self
            .ledger
            .tree_heads
            .keys()
            .map(|namespace| {
                let ranges = std::slice::from_ref(namespace);
                writes_under(batch.data(), &[tree_head_prefix(namespace)], ranges, true)
            })
            .collect();
        let started = std::time::Instant::now();
        let written = match self.database.0.state.take_fault() {
            Some(fault) => Err(fault),
            None => self.database.0.db.write_opt(batch, options),
        };
        let took = started.elapsed();
        for (journal, heads) in self.ledger.tree_heads.values_mut().zip(heads) {
            // Recorded even for a failed write, as the watched keys are.
            let heads = if written.is_ok() {
                heads
            } else {
                WatchedWrite::Unlisted
            };
            let sequence = self.database.0.db.latest_sequence_number();
            journal.record_rows(sequence, &heads, usize::MAX);
        }
        THREAD_WRITE_US.with(|us| us.set(us.get().saturating_add(took.as_micros() as u64)));
        self.database.0.times.wrote(took);
        ALL_STORES.wrote(took);
        if !matches!(watched, WatchedWrite::None) {
            // Recorded even for a failed write, whose durable effect is unknown.
            let sequence = self.database.0.db.latest_sequence_number();
            self.ledger.watched = sequence;
            self.database
                .0
                .watched_now
                .store(sequence, Ordering::Release);
            let watched = if written.is_ok() {
                watched
            } else {
                WatchedWrite::Unlisted
            };
            // Check the final batch, including any projection. The physical
            // key journal, sequence and conflict stamp always advance.
            let unchanged_width = version_prune.and_then(|(width, count)| match &watched {
                WatchedWrite::Keys(keys)
                    if keys.len() == count
                        && keys.iter().all(|key| key.len() == width.saturating_add(8)) =>
                {
                    Some(width)
                }
                _ => None,
            });
            if !capturing {
                let keys = match &watched {
                    WatchedWrite::Keys(keys) if list => Some(keys.len()),
                    _ => None,
                };
                self.database.note_uncaptured(sequence, keys);
            }
            if capturing {
                note_watched_write(match &watched {
                    WatchedWrite::Keys(keys) => Some(WatchedBatch {
                        database: self.database.0.instance,
                        before,
                        after: sequence,
                        older_versions_only: unchanged_width.is_some(),
                        keys: keys.clone(),
                    }),
                    WatchedWrite::None | WatchedWrite::Unlisted => None,
                });
            }
            if let Some((width, rows)) = self.ledger.row_journal.as_mut() {
                if unchanged_width != Some(*width) {
                    rows.record_rows(sequence, &watched, *width);
                }
            }
            if let Some(journal) = self.ledger.journal.as_mut() {
                journal.record(sequence, watched);
            }
        }
        if let Err(error) = written {
            // An I/O/WAL-sync error is not proof that no durable bytes exist.
            // Never reuse execution metadata against an ambiguous write result.
            self.database.0.state.latch(error.to_string());
            return Err(DatabaseCommitError::Storage(error));
        }
        Ok(())
    }

    /// The sequence after the last write that may have written a watched key,
    /// or `None` when this database watches no keys.
    pub fn watched_write_sequence(&self) -> Option<u64> {
        self.database
            .0
            .watched
            .as_ref()
            .map(|_| self.ledger.watched)
    }

    #[track_caller]
    fn write_batch(
        &mut self,
        batch: WriteBatch,
        options: &WriteOptions,
    ) -> Result<(), DatabaseCommitError> {
        let has_writes = !batch.is_empty();
        self.write_raw(batch, options, None)?;
        // An empty transaction must not relabel a previous disjoint write.
        if has_writes {
            self.ledger.general = WriteStamp::at(self.database.latest_sequence_number());
        }
        Ok(())
    }

    /// A canonical frame changes the general execution base. Attach its
    /// incoming height and the original caller to the same conflict stamp.
    #[track_caller]
    pub fn write_global_frame(
        &mut self,
        batch: WriteBatch,
        frame_number: u64,
    ) -> Result<(), DatabaseCommitError> {
        if !batch.is_empty() {
            self.write_batch(batch, &WriteOptions::default())?;
            self.ledger.general.global_frame = Some(frame_number);
        }
        Ok(())
    }

    /// Accept the plan when nothing was written since its capture, or when
    /// every intervening write was confined to prefixes it never touched.
    pub(crate) fn check_execution_base(
        &self,
        source: &CoordinatedDb,
        expected: u64,
        touched: &KeyPrefixSet,
    ) -> Result<(), DatabaseCommitError> {
        if !self.database.same_database(source) {
            return Err(DatabaseCommitError::ForeignDatabase);
        }
        let actual = self.database.latest_sequence_number();
        if actual == expected {
            return Ok(());
        }
        let conflict = if self.ledger.general.sequence > expected {
            Some((None, self.ledger.general))
        } else {
            self.ledger
                .disjoint
                .iter()
                .find(|(prefix, stamp)| stamp.sequence > expected && touched.touches(prefix))
                .map(|(prefix, stamp)| (Some(*prefix), *stamp))
        };
        if let Some((prefix, stamp)) = conflict {
            return Err(DatabaseCommitError::Stale {
                expected,
                actual,
                prefix,
                written: stamp.sequence,
                writer: stamp.writer,
                global_frame: stamp.global_frame,
            });
        }
        Ok(())
    }

    #[track_caller]
    pub(crate) fn commit_execution(
        &mut self,
        source: &CoordinatedDb,
        expected: u64,
        touched: &KeyPrefixSet,
        batch: WriteBatch,
    ) -> Result<(), DatabaseCommitError> {
        self.check_execution_base(source, expected, touched)?;
        #[cfg(any(test, feature = "test-utils"))]
        {
            // A test's gate stands for a slow write, so its stand is one to
            // this thread's total.
            let stood = std::time::Instant::now();
            if !self.database.0.state.pass_gate() {
                return Err(DatabaseCommitError::PriorWriteFailed);
            }
            let stood = stood.elapsed().as_micros() as u64;
            THREAD_WRITE_US.with(|us| us.set(us.get().saturating_add(stood)));
        }
        let mut options = WriteOptions::default();
        options.set_sync(true);
        self.write_raw(batch, &options, None)?;
        // Publication adopts execution metadata even when its storage delta
        // is empty. Keep the publication sequence as a general write fence.
        self.ledger.general = WriteStamp::at(self.database.latest_sequence_number());
        Ok(())
    }
}

/// Stop the database's writes, under its write barrier, as after a failed
/// write with `cause`, without its own log line (the caller reports a group
/// of stores at once). Whether it was open and not stopped before.
pub(crate) fn stop_writes(database: &Weak<DatabaseInner>, cause: String) -> bool {
    let Some(inner) = database.upgrade() else {
        return false;
    };
    let _barrier = inner.writes.lock();
    inner.state.latch_quietly(cause)
}

pub(crate) fn key_under(prefixes: &[Vec<u8>], key: &[u8]) -> bool {
    prefixes.iter().any(|p| key.starts_with(p))
}

/// Whether `[begin, end)` holds a key under one of `prefixes`. It meets
/// `[p, successor(p))` exactly when begin < successor(p) and end > p; every key
/// in that interval starts with p.
pub(crate) fn range_meets(prefixes: &[Vec<u8>], begin: &[u8], end: &[u8]) -> bool {
    prefixes.iter().any(|p| range_meets_prefix(begin, end, p))
}

fn range_meets_prefix(begin: &[u8], end: &[u8], prefix: &[u8]) -> bool {
    begin < end && end > prefix && (begin < prefix || begin.starts_with(prefix))
}

/// What a write batch wrote under the watched prefixes.
#[derive(Debug, PartialEq, Eq)]
enum WatchedWrite {
    /// Nothing under them.
    None,
    /// These keys (puts, merges and deletions); empty when not listed.
    Keys(Vec<Vec<u8>>),
    /// Something that cannot be listed key by key.
    Unlisted,
}

/// Whether a RocksDB `WriteBatch` representation may write a key under one of
/// `prefixes`.
#[cfg(test)]
fn batch_may_write_under(batch: &[u8], prefixes: &[Vec<u8>]) -> bool {
    watched_writes(batch, prefixes, false) != WatchedWrite::None
}

/// The keys a RocksDB `WriteBatch` representation writes under `prefixes`,
/// collected only when `list`. The encoding is a 12-byte header (sequence, record count) and tagged
/// records of varint-length-prefixed slices. An unknown tag, a malformed
/// record or a count mismatch counts as an unlisted write under every prefix,
/// as does a range deletion reaching one.
fn watched_writes(batch: &[u8], prefixes: &[Vec<u8>], list: bool) -> WatchedWrite {
    writes_under(batch, prefixes, prefixes, list)
}

/// [`watched_writes`], where a deleted range reaching one of `ranges` counts
/// as unlisted in place of one reaching `prefixes`.
fn writes_under(
    batch: &[u8],
    prefixes: &[Vec<u8>],
    ranges: &[Vec<u8>],
    list: bool,
) -> WatchedWrite {
    fn varint(rest: &mut &[u8]) -> Option<usize> {
        let mut value = 0u32;
        for shift in (0..35).step_by(7) {
            let (&byte, tail) = rest.split_first()?;
            *rest = tail;
            value |= u32::from(byte & 0x7f).checked_shl(shift)?;
            if byte & 0x80 == 0 {
                return usize::try_from(value).ok();
            }
        }
        None
    }
    fn slice<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
        let len = varint(rest)?;
        if rest.len() < len {
            return None;
        }
        let (head, tail) = rest.split_at(len);
        *rest = tail;
        Some(head)
    }
    let parse = || -> Option<WatchedWrite> {
        let count = u32::from_le_bytes(batch.get(8..12)?.try_into().ok()?);
        let mut rest = batch.get(12..)?;
        let mut records = 0u32;
        let mut keys = Vec::new();
        let mut touched = false;
        let mut unlisted = false;
        let mut key = |k: &[u8]| {
            if key_under(prefixes, k) {
                touched = true;
                if list {
                    keys.push(k.to_vec());
                }
            }
        };
        let mut range = |begin: &[u8], end: &[u8]| unlisted |= range_meets(ranges, begin, end);
        while let Some((&tag, tail)) = rest.split_first() {
            rest = tail;
            match tag {
                // Deletion, single deletion.
                0x0 | 0x7 => key(slice(&mut rest)?),
                // Value, merge.
                0x1 | 0x2 => {
                    key(slice(&mut rest)?);
                    slice(&mut rest)?;
                }
                // Range deletion.
                0xF => {
                    let begin = slice(&mut rest)?;
                    range(begin, slice(&mut rest)?);
                }
                // Column-family deletion, single deletion.
                0x4 | 0x8 => {
                    varint(&mut rest)?;
                    key(slice(&mut rest)?);
                }
                // Column-family value, merge.
                0x5 | 0x6 => {
                    varint(&mut rest)?;
                    key(slice(&mut rest)?);
                    slice(&mut rest)?;
                }
                // Column-family range deletion.
                0xE => {
                    varint(&mut rest)?;
                    let begin = slice(&mut rest)?;
                    range(begin, slice(&mut rest)?);
                }
                // Log data: not a record and never applied.
                0x3 => {
                    slice(&mut rest)?;
                    continue;
                }
                _ => return None,
            }
            records += 1;
        }
        (records == count).then(|| match (unlisted, touched) {
            (true, _) => WatchedWrite::Unlisted,
            (false, false) => WatchedWrite::None,
            (false, true) => WatchedWrite::Keys(keys),
        })
    };
    parse().unwrap_or(WatchedWrite::Unlisted)
}

#[cfg(test)]
#[path = "compaction_damage_tests.rs"]
mod compaction_damage_tests;

#[cfg(test)]
#[path = "compaction_bound_tests.rs"]
mod compaction_bound_tests;

#[cfg(test)]
#[path = "compaction_blob_tests.rs"]
mod compaction_blob_tests;

#[cfg(test)]
#[path = "compaction_pass_tests.rs"]
mod compaction_pass_tests;

#[cfg(test)]
mod watched_write_tests {
    use super::*;

    fn prefixes() -> Vec<Vec<u8>> {
        vec![vec![0x20, 0x01, 0xff], vec![0x21, 0x01]]
    }

    #[test]
    fn batches_are_attributed_by_key_and_range() {
        let may_write = |build: &dyn Fn(&mut WriteBatch)| {
            let mut batch = WriteBatch::default();
            build(&mut batch);
            batch_may_write_under(batch.data(), &prefixes())
        };
        assert!(!may_write(&|_| {}));
        assert!(may_write(&|b| b.put([0x20, 0x01, 0xff, 7], b"v")));
        assert!(may_write(&|b| b.put([0x21, 0x01], b"v")));
        assert!(!may_write(&|b| b.put([0x20, 0x01, 0xfe, 7], b"v")));
        assert!(!may_write(&|b| b.put([0x21], b"v")));
        assert!(may_write(&|b| {
            b.put([0x05], b"v");
            b.delete([0x20, 0x01, 0xff]);
        }));
        assert!(may_write(&|b| b.merge([0x21, 0x01, 9], b"v")));
        assert!(!may_write(&|b| b.delete([0x22])));
        // Range deletions intersecting a prefix, or spanning it.
        assert!(may_write(
            &|b| b.delete_range(&[0x20, 0x01, 0xff, 5][..], &[0x20, 0x02][..])
        ));
        assert!(may_write(&|b| b.delete_range(&[0x00][..], &[0xff][..])));
        assert!(may_write(&|b| b.delete_range(
            &[0x20, 0x01, 0xfe][..],
            &[0x20, 0x01, 0xff, 0][..]
        )));
        // Ranges ending at a prefix or starting after it do not.
        assert!(!may_write(
            &|b| b.delete_range(&[0x20][..], &[0x20, 0x01, 0xff][..])
        ));
        assert!(!may_write(
            &|b| b.delete_range(&[0x20, 0x02][..], &[0x21, 0x01][..])
        ));
        assert!(!may_write(
            &|b| b.delete_range(&[0x21, 0x02][..], &[0x30][..])
        ));
        // An empty or reversed range writes nothing.
        assert!(!may_write(
            &|b| b.delete_range(&[0x21, 0x01, 5][..], &[0x21, 0x01, 5][..])
        ));
        // Large values use multi-byte lengths.
        assert!(!may_write(&|b| b.put([0x30], vec![1u8; 70_000])));
        assert!(may_write(&|b| {
            b.put([0x30], vec![1u8; 70_000]);
            b.put([0x21, 0x01, 0xff], vec![2u8; 300]);
        }));
    }

    #[test]
    fn anything_unaccounted_for_counts_as_a_watched_write() {
        let mut batch = WriteBatch::default();
        batch.put([0x05], b"v");
        let data = batch.data().to_vec();
        assert!(!batch_may_write_under(&data, &prefixes()));
        // Truncated record, unknown tag, record count mismatch, short header.
        assert!(batch_may_write_under(&data[..data.len() - 1], &prefixes()));
        let mut unknown = data.clone();
        unknown[12] = 0x16;
        assert!(batch_may_write_under(&unknown, &prefixes()));
        let mut miscounted = data.clone();
        miscounted[8] = 2;
        assert!(batch_may_write_under(&miscounted, &prefixes()));
        assert!(batch_may_write_under(&data[..6], &prefixes()));
    }

    #[test]
    fn the_ledger_records_only_watched_writes() {
        let dir = tempfile::tempdir().unwrap();
        let db =
            CoordinatedDb::with_watched_prefixes(DB::open_default(dir.path()).unwrap(), prefixes());
        let watched =
            |db: &CoordinatedDb| db.lock_writes().unwrap().watched_write_sequence().unwrap();
        let start = watched(&db);
        db.put([0x05], b"v").unwrap();
        assert_eq!(
            watched(&db),
            start,
            "an unwatched write leaves the ledger alone"
        );
        db.put([0x21, 0x01, 3], b"v").unwrap();
        let after = db.latest_sequence_number();
        assert_eq!(watched(&db), after);
        db.delete([0x07]).unwrap();
        assert_eq!(watched(&db), after);
        let (_snapshot, sequence, recorded) = db.execution_snapshot().unwrap();
        assert_eq!(
            (sequence, recorded),
            (db.latest_sequence_number(), Some(after))
        );
        // The point a capture would record, without capturing.
        assert_eq!(
            db.current_capture_point().unwrap(),
            Some(CapturePoint {
                database: db.instance(),
                sequence,
                watched: after
            })
        );

        let plain_dir = tempfile::tempdir().unwrap();
        let plain = CoordinatedDb::new(DB::open_default(plain_dir.path()).unwrap());
        assert_eq!(plain.lock_writes().unwrap().watched_write_sequence(), None);
        assert_eq!(plain.current_capture_point().unwrap(), None);
        assert_ne!(plain.instance(), db.instance());
        assert_eq!(plain.watched_sequence(), None);
    }

    /// The barrier-free watched sequence follows the ledger, and a capture
    /// reports its thread's one watched batch exactly: the sequence before
    /// it, after it, and its watched keys, put or deleted.
    #[test]
    fn a_capture_reports_this_threads_watched_batch() {
        let dir = tempfile::tempdir().unwrap();
        let db =
            CoordinatedDb::with_watched_prefixes(DB::open_default(dir.path()).unwrap(), prefixes());
        let watched =
            |db: &CoordinatedDb| db.lock_writes().unwrap().watched_write_sequence().unwrap();
        assert_eq!(db.watched_sequence(), Some(watched(&db)));
        db.put([0x21, 0x01, 1], b"v").unwrap();
        assert_eq!(db.watched_sequence(), Some(watched(&db)));
        let before = watched(&db);

        // An unwatched write alone captures nothing and moves nothing.
        let ((), captured) = capture_watched_write(|| db.put([0x05], b"v").unwrap());
        assert_eq!(captured, WatchedCapture::None);
        assert_eq!(db.watched_sequence(), Some(before));

        let ((), captured) = capture_watched_write(|| {
            let mut batch = WriteBatch::default();
            batch.put([0x21, 0x01, 2], b"two");
            batch.put([0x06], b"unwatched");
            batch.delete([0x20, 0x01, 0xff, 3]);
            db.write(batch).unwrap();
        });
        let after = db.latest_sequence_number();
        assert_eq!(
            captured,
            WatchedCapture::Batch(WatchedBatch {
                database: db.instance(),
                before,
                after,
                older_versions_only: false,
                keys: vec![vec![0x21, 0x01, 2], vec![0x20, 0x01, 0xff, 3]],
            })
        );
        assert_eq!(db.watched_sequence(), Some(after));

        // Two watched batches, a range deletion over a watched key and an
        // unparseable batch are all unknown.
        let ((), captured) = capture_watched_write(|| {
            db.put([0x21, 0x01, 4], b"v").unwrap();
            db.put([0x21, 0x01, 5], b"v").unwrap();
        });
        assert_eq!(captured, WatchedCapture::Unknown);
        let ((), captured) = capture_watched_write(|| {
            let mut batch = WriteBatch::default();
            batch.delete_range(&[0x21, 0x01][..], &[0x21, 0x02][..]);
            db.write(batch).unwrap();
        });
        assert_eq!(captured, WatchedCapture::Unknown);
        assert_eq!(db.watched_sequence(), Some(db.latest_sequence_number()));

        // Another thread's write is not this thread's.
        let ((), captured) = capture_watched_write(|| {
            std::thread::scope(|s| {
                s.spawn(|| db.put([0x21, 0x01, 6], b"v").unwrap());
            });
        });
        assert_eq!(captured, WatchedCapture::None);
        // Nested captures each see their own writes; the outer one resumes.
        let (inner, outer) = capture_watched_write(|| {
            capture_watched_write(|| db.put([0x21, 0x01, 7], b"v").unwrap()).1
        });
        assert!(matches!(inner, WatchedCapture::Batch(_)));
        assert_eq!(outer, WatchedCapture::None);
    }

    /// A watched write no capture sees is recorded with its writer: its
    /// sequence, the caller's location, its thread and, when traced, its
    /// stack. A captured one, or an unwatched one, leaves the record as it is.
    #[test]
    fn an_uncaptured_watched_write_names_its_writer() {
        let dir = tempfile::tempdir().unwrap();
        let db =
            CoordinatedDb::with_watched_prefixes(DB::open_default(dir.path()).unwrap(), prefixes());
        assert!(db.last_uncaptured_watched_write().is_none());
        let line = line!() + 1;
        db.put([0x21, 0x01, 1], b"v").unwrap();
        let write = db.last_uncaptured_watched_write().unwrap();
        assert_eq!(write.sequence, db.watched_sequence().unwrap());
        assert_eq!((write.at.file(), write.at.line()), (file!(), line));
        assert_eq!(
            write.keys, None,
            "keys are listed for a journal or a capture"
        );
        assert!(write.stack.is_none(), "stacks are kept only when traced");

        capture_watched_write(|| db.put([0x21, 0x01, 2], b"v").unwrap());
        db.put([0x05], b"unwatched").unwrap();
        assert_eq!(
            db.last_uncaptured_watched_write().unwrap().sequence,
            write.sequence
        );

        trace_uncaptured_watched_writes(true);
        std::thread::Builder::new()
            .name("watched-writer".into())
            .spawn({
                let db = db.clone();
                move || {
                    let mut batch = WriteBatch::default();
                    batch.put([0x21, 0x01, 3], b"v");
                    db.write(batch).unwrap();
                }
            })
            .unwrap()
            .join()
            .unwrap();
        trace_uncaptured_watched_writes(false);
        let write = db.last_uncaptured_watched_write().unwrap();
        assert_eq!(write.sequence, db.watched_sequence().unwrap());
        assert_eq!(write.thread.as_deref(), Some("watched-writer"));
        assert!(write.writer().starts_with("watched-writer at "));
        assert!(write.stack.is_some());
    }

    /// A reader of the watched rows can list exactly the keys written since
    /// the sequence its cache is at; what it no longer needs is forgotten,
    /// and a write that cannot be listed starts the journal over.
    #[test]
    fn the_journal_lists_watched_keys_written_after_a_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let db =
            CoordinatedDb::with_watched_prefixes(DB::open_default(dir.path()).unwrap(), prefixes());
        let listed = |since| db.watched_writes_since(since).unwrap();
        // Nothing is journaled before a reader asks.
        db.put([0x21, 0x01, 1], b"v").unwrap();
        assert!(db.lock_writes().unwrap().ledger.journal.is_none());
        let start = db.latest_sequence_number();
        assert_eq!(
            listed(start - 1),
            None,
            "a write before the first request is not listed"
        );
        assert_eq!(listed(start), Some(Vec::new()));

        db.put([0x21, 0x01, 3], b"v").unwrap();
        db.put([0x05], b"v").unwrap();
        let first = db.latest_sequence_number();
        db.delete([0x20, 0x01, 0xff, 9]).unwrap();
        db.put([0x21, 0x01, 3], b"w").unwrap();
        assert_eq!(
            listed(start),
            Some(vec![vec![0x20, 0x01, 0xff, 9], vec![0x21, 0x01, 3]])
        );
        assert_eq!(
            listed(first),
            Some(vec![vec![0x20, 0x01, 0xff, 9], vec![0x21, 0x01, 3]]),
            "a key written again after the sequence is listed once"
        );
        let latest = db.latest_sequence_number();
        assert_eq!(listed(latest), Some(Vec::new()));
        assert_eq!(
            listed(first),
            None,
            "the reader's caches are past `first` now"
        );

        let mut range = WriteBatch::default();
        range.delete_range(&[0x21, 0x01][..], &[0x21, 0x02][..]);
        db.write(range).unwrap();
        let reset = db.latest_sequence_number();
        assert_eq!(
            listed(latest),
            None,
            "a range deletion cannot be listed key by key"
        );
        db.put([0x21, 0x01, 4], b"v").unwrap();
        assert_eq!(listed(reset), Some(vec![vec![0x21, 0x01, 4]]));

        let plain_dir = tempfile::tempdir().unwrap();
        let plain = CoordinatedDb::new(DB::open_default(plain_dir.path()).unwrap());
        assert_eq!(plain.watched_writes_since(0).unwrap(), None);
    }

    /// Versioned rows write a new key per version. The bound counts only keys
    /// written since the reader's previous request, so a reader that asks
    /// every frame never sees the journal start over; one batch past it does.
    #[test]
    fn the_journal_bound_counts_keys_since_the_last_request() {
        let dir = tempfile::tempdir().unwrap();
        let db =
            CoordinatedDb::with_watched_prefixes(DB::open_default(dir.path()).unwrap(), prefixes());
        let versioned = |address: u8, version: u64| {
            let mut key = vec![0x21, 0x01, address];
            key.extend_from_slice(&version.to_be_bytes());
            key
        };
        db.enable_watched_journal().unwrap();
        let mut seen = db.latest_sequence_number();
        // Three rounds would outgrow a journal that never forgets.
        let third = (MAX_JOURNALED_KEYS / 3) as u64 + 1;
        for round in 0..5u64 {
            let mut batch = WriteBatch::default();
            for version in round * third..(round + 1) * third {
                batch.put(versioned((version % 7) as u8, version), b"v");
            }
            db.write(batch).unwrap();
            let listed = db
                .watched_writes_since(seen)
                .unwrap()
                .expect("within the bound since the last request");
            assert_eq!(listed.len() as u64, third, "every version is its own key");
            seen = db.latest_sequence_number();
        }

        assert_eq!(db.watched_rows_since(seen, 3).unwrap(), Some(vec![]));
        let mut batch = WriteBatch::default();
        for version in 0..=MAX_JOURNALED_KEYS as u64 {
            batch.put(versioned(9, version), b"v");
        }
        db.write(batch).unwrap();
        assert_eq!(
            db.watched_writes_since(seen).unwrap(),
            None,
            "past its bound the journal starts over"
        );
        let after = db.latest_sequence_number();
        assert_eq!(db.watched_writes_since(after).unwrap(), Some(Vec::new()));
        assert_eq!(
            db.watched_rows_since(seen, 3).unwrap(),
            Some(vec![vec![0x21, 0x01, 9]])
        );
        let mut batch = WriteBatch::default();
        batch.delete_range(versioned(9, 0), versioned(10, 0));
        db.write(batch).unwrap();
        assert_eq!(db.watched_rows_since(after, 3).unwrap(), None);
    }

    #[test]
    fn row_journal_supports_independent_readers_and_detects_evicted_history() {
        let mut journal = WatchedJournal::starting_at(0);
        let batch = |start: usize, count: usize| {
            WatchedWrite::Keys(
                (start..start + count)
                    .map(|n| n.to_be_bytes().to_vec())
                    .collect(),
            )
        };
        let width = std::mem::size_of::<usize>();
        let half = MAX_JOURNALED_KEYS / 2;
        journal.record_rows(1, &batch(0, half), width);
        journal.record_rows(2, &batch(half, half), width);
        assert_eq!(journal.rows_since(2), Some(vec![]));
        assert_eq!(journal.rows_since(0).unwrap().len(), MAX_JOURNALED_KEYS);
        journal.record_rows(3, &batch(0, 1), width);
        journal.record_rows(4, &batch(MAX_JOURNALED_KEYS, 1), width);
        assert!(journal.rows_since(0).is_none());
        assert_eq!(journal.rows_since(3).unwrap().len(), 1);
        assert_eq!(journal.rows_since(2).unwrap().len(), 2);
        journal.record_rows(5, &batch(0, MAX_JOURNALED_KEYS + 1), width);
        assert!(journal.rows_since(4).is_none());
        assert_eq!(journal.rows_since(5), Some(vec![]));
    }

    /// Every handle's head writes are listed. A deleted range of the forest's
    /// keys may hold a head's root, so nothing is known after one.
    #[test]
    fn written_tree_heads_are_listed_until_a_range_of_the_forest_is_deleted() {
        use crate::{Forest, HeadPoint, Phase, WrittenHeads};
        let dir = tempfile::tempdir().unwrap();
        let db = CoordinatedDb::new(DB::open_default(dir.path()).unwrap());
        let forest = Forest::with_namespace(db.clone(), b"f/".to_vec());
        let other = Forest::with_namespace(db.clone(), b"g/".to_vec());
        let point = forest.head_point().unwrap().unwrap();
        let since = |point: &HeadPoint| forest.heads_written_since(Some(point)).unwrap();
        assert_eq!(since(&point), Some(WrittenHeads::default()));
        assert_eq!(forest.heads_written_since(None).unwrap(), None);
        let foreign = other.head_point().unwrap().unwrap();
        assert_eq!(since(&foreign), None, "a point of another forest");

        let handle = Forest::with_namespace(db.clone(), b"f/".to_vec());
        handle
            .write_head_version(b"shard", Phase::HyperedgeAdds, 4)
            .unwrap();
        handle.write_global_head_version(9, 4).unwrap();
        other
            .write_head_version(b"elsewhere", Phase::VertexAdds, 4)
            .unwrap();
        db.put(b"f/\x03node", b"value").unwrap();
        let written = WrittenHeads {
            phases: vec![(b"shard".to_vec(), Phase::HyperedgeAdds as usize)],
            globals: vec![9],
        };
        let mut heads = since(&point).unwrap();
        heads.globals.sort_unstable();
        assert_eq!(heads, written);
        assert_eq!(
            since(&forest.head_point().unwrap().unwrap()),
            Some(WrittenHeads::default())
        );

        other
            .reset_shard_phase_tree(b"elsewhere", Phase::VertexAdds)
            .unwrap();
        assert_eq!(since(&point), Some(heads), "another forest's range");
        forest
            .reset_shard_phase_tree(b"other", Phase::VertexAdds)
            .unwrap();
        assert_eq!(since(&point), None, "TREE-HEADS: a range was deleted");
    }

    #[test]
    fn a_weak_handle_does_not_keep_the_database_open() {
        let dir = tempfile::tempdir().unwrap();
        let db = CoordinatedDb::new(DB::open_default(dir.path()).unwrap());
        let weak = db.downgrade();
        assert!(weak.upgrade().unwrap().same_database(&db));
        drop(db);
        assert!(weak.upgrade().is_none());
        // The RocksDB lock is released: the path opens again.
        let _reopened = DB::open_default(dir.path()).unwrap();
    }
}

#[cfg(test)]
mod prefix_set_tests {
    use super::KeyPrefixSet;

    #[test]
    fn ranges_mark_exactly_the_spanned_prefixes_across_word_boundaries() {
        for (lower, upper, first, last) in [
            (
                &[0x00, 0x3e][..],
                &[0x00, 0x41, 0x00][..],
                [0x00, 0x3e],
                [0x00, 0x41],
            ),
            (&[][..], &[0x00][..], [0x00, 0x00], [0x00, 0xff]),
            (&[0x7f, 0xff][..], &[0x80][..], [0x7f, 0xff], [0x80, 0xff]),
            (
                &[0x05][..],
                &[0x05, 0x00, 0x01][..],
                [0x05, 0x00],
                [0x05, 0x00],
            ),
            (
                &[0xff, 0xff][..],
                &[0xff, 0xff, 0x01][..],
                [0xff, 0xff],
                [0xff, 0xff],
            ),
        ] {
            let mut set = KeyPrefixSet::default();
            set.mark_range(lower, upper);
            let index = |p: [u8; 2]| usize::from(p[0]) << 8 | usize::from(p[1]);
            for i in 0..=0xffff_usize {
                let prefix = [(i >> 8) as u8, i as u8];
                let inside = (index(first)..=index(last)).contains(&i);
                assert_eq!(
                    set.contains(prefix),
                    inside,
                    "{lower:?}..{upper:?} at {prefix:?}"
                );
            }
        }
        let mut whole = KeyPrefixSet::default();
        whole.mark_range(&[], &[0xff, 0xff, 0xff]);
        assert!((0..=0xffff_usize).all(|i| whole.contains([(i >> 8) as u8, i as u8])));
        let mut key = KeyPrefixSet::default();
        key.mark_key(&[0x12]);
        assert!(key.contains([0x12, 0x00]) && !key.contains([0x12, 0x01]));
    }
}

#[cfg(test)]
mod write_times_tests {
    use super::*;

    /// A store's writes are counted and timed, a read resets them, and a
    /// holder of the write barrier shows in the wait of the next writer and
    /// in its own hold.
    #[test]
    fn a_store_reports_its_writes_and_who_held_its_barrier() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        let db = CoordinatedDb::new(DB::open(&options, dir.path()).unwrap());
        db.put(b"a", b"1").unwrap();
        db.put(b"b", b"2").unwrap();
        let first = db.take_write_times();
        assert_eq!(first.writes, 2);
        assert_eq!(db.take_write_times(), WriteTimesSample::default());

        let hold = std::time::Duration::from_millis(200);
        std::thread::scope(|scope| {
            let guard = db.lock_writes().unwrap();
            scope.spawn(|| db.put(b"c", b"3").unwrap());
            std::thread::sleep(hold);
            drop(guard);
        });
        let held = db.take_write_times();
        assert_eq!(held.writes, 1);
        assert!(held.max_barrier_hold_ms >= 150, "{held:?}");
        assert!(held.max_barrier_wait_ms >= 100, "{held:?}");
        assert!(take_all_stores_write_times().writes >= 1);
    }

    /// A thread's write time grows with its own writes, not another's.
    #[test]
    fn a_threads_store_write_time_counts_only_its_writes() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        let db = CoordinatedDb::new(DB::open(&options, dir.path()).unwrap());
        let before = thread_store_write_time();
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let theirs = thread_store_write_time();
                    db.put(b"a", b"1").unwrap();
                    assert!(thread_store_write_time() > theirs);
                })
                .join()
                .unwrap();
        });
        assert_eq!(thread_store_write_time(), before);
        db.put(b"b", b"2").unwrap();
        assert!(thread_store_write_time() > before);
    }
}

#[cfg(test)]
mod file_bytes_tests {
    use super::*;

    /// A store opened with the replica chunks' column family, blob files
    /// in it alone.
    fn chunks_store(dir: &Path) -> CoordinatedDb {
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        let mut chunks = rocksdb::Options::default();
        chunks.set_enable_blob_files(true);
        chunks.set_min_blob_size(16 << 10);
        let families = [
            rocksdb::ColumnFamilyDescriptor::new("default", rocksdb::Options::default()),
            rocksdb::ColumnFamilyDescriptor::new(REPLICA_CHUNKS_FAMILY, chunks),
        ];
        CoordinatedDb::new(DB::open_cf_descriptors(&opts, dir, families).unwrap())
    }

    /// The chunks' column family counts its blob files, and the store's
    /// total counts them beside the default family's table files: RocksDB
    /// reads each family's files apart, and the default family's count
    /// alone left the chunks out. A blob file an iterator's older version
    /// still reads stays on disk, counted in the total, but is not live:
    /// counted live, a compaction freeing it read as freeing nothing.
    #[test]
    fn a_family_counts_its_blob_files_but_not_those_only_an_older_version_reads() {
        let dir = tempfile::tempdir().unwrap();
        let db = chunks_store(dir.path());
        let family = db.cf_handle(REPLICA_CHUNKS_FAMILY).unwrap();
        let value = 1u64 << 20;
        let mut batch = WriteBatch::default();
        for key in 0..4u8 {
            batch.put_cf(family, [key], vec![key; value as usize]);
        }
        db.write(batch).unwrap();
        db.put(b"small", b"value").unwrap();
        db.flush().unwrap();
        let chunks = db.family_file_bytes(REPLICA_CHUNKS_FAMILY).unwrap();
        let before = db.file_bytes().unwrap();
        let default_tables = db
            .property_int_value("rocksdb.total-sst-files-size")
            .unwrap()
            .unwrap();
        eprintln!("REACH family-bytes chunks={chunks:?} store={before:?}");
        assert!(
            chunks.live_blobs >= 4 * value && default_tables > 0,
            "the control: {chunks:?} in the chunks' family, {default_tables} bytes of the \
             default family's table files"
        );
        assert_eq!(
            before,
            FileBytes {
                tables: chunks.tables + default_tables,
                ..chunks
            },
            "FAMILY-UNCOUNTED: the store's files {before:?}, the chunks' family's {chunks:?}"
        );
        let pinned = db.raw_iterator_cf_opt(family, ReadOptions::default());
        let mut batch = WriteBatch::default();
        for key in 0..4u8 {
            batch.delete_cf(family, [key]);
        }
        db.write(batch).unwrap();
        db.flush().unwrap();
        db.compact_range_cf_opt::<&[u8], &[u8]>(
            family,
            None,
            None,
            &rocksdb::CompactOptions::default(),
        )
        .unwrap();
        let after = db.family_file_bytes(REPLICA_CHUNKS_FAMILY).unwrap();
        eprintln!("REACH blobs-pinned after={after:?}");
        assert!(
            after.live_blobs < value && after.blobs >= 4 * value,
            "the control: an iterator keeps the deleted values' blob file on disk, {after:?}"
        );
        assert_eq!(
            after.live_blob_files(),
            None,
            "BLOBS-HELD-PINNED: live blob files once the values are deleted, {after:?}"
        );
        drop(pinned);
    }
}
