use std::path::Path;
use std::sync::atomic::AtomicU64;

use quil_types::error::{QuilError, Result};
use quil_types::store;

use crate::open_files::{
    FileLimits, OpenFilesPlan, ProcessLimit, ARCHIVE_TABLE_FILES, NODE_MAX_OPEN_FILES,
};

/// Detected on-disk layout of a key-value store directory. The Rust
/// node uses RocksDB; the Go node used Pebble. Both write SST/MANIFEST
/// files but their `OPTIONS-*` file headers identify the engine. We
/// scan the OPTIONS file rather than trying to open with RocksDB
/// because opening a Pebble store as RocksDB produces a confusing
/// "Corruption" error far from the actual cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreFormat {
    /// Directory does not exist, is empty, or has no OPTIONS file.
    Empty,
    /// `OPTIONS-NNNNNN` file contains `rocksdb_version=` — this is a
    /// store the Rust node wrote and can reopen directly.
    RocksDb,
    /// `OPTIONS-NNNNNN` file contains `pebble_version=` — this is the
    /// Go node's old format.
    Pebble,
    /// Directory exists and has files but no recognizable OPTIONS
    /// header. Treat as unknown to avoid clobbering user data.
    Unknown,
}

/// Sniff the on-disk format of a key-value store directory.
///
/// Looks for the Pebble/RocksDB `OPTIONS-NNNNNN` file (both engines
/// write one) and reads its `[Version]` block to distinguish them.
/// Pebble emits `pebble_version=` and RocksDB emits `rocksdb_version=`
/// in the same `[Version]` section.
pub fn detect_store_format(path: &Path) -> StoreFormat {
    if !path.exists() {
        return StoreFormat::Empty;
    }
    let entries = match std::fs::read_dir(path) {
        Ok(e) => e,
        Err(_) => return StoreFormat::Unknown,
    };
    let mut had_any_file = false;
    let mut had_options = false;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // Hidden files such as the proof-worker admission lock files
        // (`.proof-worker-admission.lock`, `.1`, ...) are created in the base
        // directory before the store is opened; they are not store content.
        if name.starts_with('.') {
            continue;
        }
        had_any_file = true;
        if !name.starts_with("OPTIONS-") {
            continue;
        }
        had_options = true;
        // Only need the first few KB — version section is at the top.
        let mut buf = Vec::with_capacity(8 * 1024);
        if let Ok(f) = std::fs::File::open(entry.path()) {
            use std::io::Read;
            let _ = f.take(8 * 1024).read_to_end(&mut buf);
        }
        let head = String::from_utf8_lossy(&buf);
        if head.contains("rocksdb_version=") {
            return StoreFormat::RocksDb;
        }
        if head.contains("pebble_version=") {
            return StoreFormat::Pebble;
        }
    }
    if !had_any_file {
        StoreFormat::Empty
    } else if had_options {
        // OPTIONS file existed but had neither version marker.
        StoreFormat::Unknown
    } else {
        // Files but no OPTIONS — could be partial init.
        StoreFormat::Unknown
    }
}

/// RocksDB-backed key-value store.
pub struct RocksDb {
    db: quil_forest::CoordinatedDb,
    /// Its block cache is the process's shared one ([`shared_block_cache`]).
    shared_block_cache: bool,
}

/// Per-instance RocksDB read health. See [`RocksDb::health`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RocksDbHealth {
    pub level0_files: u64,
    pub pending_compaction_bytes: u64,
    pub running_compactions: u64,
    pub write_stopped: bool,
    pub delayed_write_rate: u64,
    /// Block cache in use; `None` when RocksDB cannot report it.
    pub block_cache: Option<u64>,
    pub block_cache_capacity: u64,
    /// Open snapshots: each keeps every later deletion on disk.
    pub snapshots: store::OpenSnapshots,
}

/// Per-instance RocksDB memory accounting (bytes). See [`RocksDb::memory_usage`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RocksDbMemory {
    pub block_cache: u64,
    pub block_cache_pinned: u64,
    pub memtables: u64,
    pub table_readers: u64,
    /// `block_cache` is the process's shared cache, which every store
    /// sharing it reports ([`shared_block_cache_memory`]).
    pub block_cache_shared: bool,
}

impl RocksDbMemory {
    /// Total bytes this instance accounts for: a shared block cache is
    /// counted once for the process, not per store.
    pub fn total(&self) -> u64 {
        // block_cache_pinned is a subset of block_cache — don't double count.
        let block_cache = if self.block_cache_shared {
            0
        } else {
            self.block_cache
        };
        block_cache + self.memtables + self.table_readers
    }
}

/// Block cache of a store that is not an archive's: enough for the hot
/// working set of a regular node, which also runs a store per worker.
pub(crate) const DEFAULT_BLOCK_CACHE_BYTES: usize = 256 << 20;
/// What the stores of one process that are not an archive's share as block
/// cache at most ([`shared_block_cache`]); `QUIL_ROCKSDB_BLOCK_CACHE_TOTAL_MB`
/// overrides it. A cache per store took 256 MB for every worker's store: 4
/// GB on a node of 15 workers, 7 GB on one of 28 (2026-10-31).
const DEFAULT_SHARED_BLOCK_CACHE_BYTES: usize = 1 << 30;

/// The block cache this process's stores that are not an archive's share:
/// [`DEFAULT_BLOCK_CACHE_BYTES`] per store opened, up to the budget
/// (`QUIL_ROCKSDB_BLOCK_CACHE_TOTAL_MB`, default 1 GB), so a process of one
/// store keeps what it had and one of many workers holds the budget however
/// many it runs.
fn shared_block_cache() -> rocksdb::Cache {
    let budget = shared_block_cache_budget();
    let mut shared = SHARED_BLOCK_CACHE
        .get_or_init(|| {
            std::sync::Mutex::new(SharedBlockCache {
                cache: rocksdb::Cache::new_lru_cache(0),
                stores: 0,
            })
        })
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    shared.stores += 1;
    let capacity = shared_capacity(shared.stores, budget);
    shared.cache.set_capacity(capacity);
    shared.cache.clone()
}

/// The shared cache's capacity once `stores` stores have opened on it.
fn shared_capacity(stores: usize, budget: usize) -> usize {
    stores.saturating_mul(DEFAULT_BLOCK_CACHE_BYTES).min(budget)
}

/// The shared cache's budget: `QUIL_ROCKSDB_BLOCK_CACHE_TOTAL_MB`, else
/// [`DEFAULT_SHARED_BLOCK_CACHE_BYTES`].
fn shared_block_cache_budget() -> usize {
    std::env::var("QUIL_ROCKSDB_BLOCK_CACHE_TOTAL_MB")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map_or(DEFAULT_SHARED_BLOCK_CACHE_BYTES, |mb| {
            mb.saturating_mul(1024 * 1024)
        })
}

/// `QUIL_ROCKSDB_BLOCK_CACHE_MB`, in bytes, when it gives every store a
/// block cache of its own of that size.
fn own_block_cache_override() -> Option<usize> {
    std::env::var("QUIL_ROCKSDB_BLOCK_CACHE_MB")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|mb| mb.saturating_mul(1024 * 1024))
}

/// The block cache `stores` stores of this process that are not an
/// archive's hold together once open, in bytes: the shared cache's capacity
/// for that many; `None` when `QUIL_ROCKSDB_BLOCK_CACHE_MB` gives each store
/// its own cache instead. For reports of the effective configuration.
pub fn shared_block_cache_bytes(stores: usize) -> Option<usize> {
    if own_block_cache_override().is_some() {
        return None;
    }
    Some(shared_capacity(stores, shared_block_cache_budget()))
}

struct SharedBlockCache {
    cache: rocksdb::Cache,
    /// Stores opened on it in this process (reopened ones again).
    stores: usize,
}

static SHARED_BLOCK_CACHE: std::sync::OnceLock<std::sync::Mutex<SharedBlockCache>> =
    std::sync::OnceLock::new();

/// Every store opened in this process that is still open, for
/// [`open_stores_memory`].
fn open_stores() -> &'static std::sync::Mutex<Vec<quil_forest::WeakCoordinatedDb>> {
    static OPEN: std::sync::OnceLock<std::sync::Mutex<Vec<quil_forest::WeakCoordinatedDb>>> =
        std::sync::OnceLock::new();
    OPEN.get_or_init(Default::default)
}

/// `(stores, memtable bytes, table-reader bytes)` summed over every RocksDB
/// store open in this process: the master's and each thread worker's. The
/// shared block cache is left out ([`shared_block_cache_memory`]).
pub fn open_stores_memory() -> (usize, u64, u64) {
    let mut open = open_stores()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let live: Vec<_> = open.iter().filter_map(|weak| weak.upgrade()).collect();
    // Drop the closed stores' entries.
    open.retain(|weak| weak.upgrade().is_some());
    drop(open);
    let sum = |name: &str| -> u64 { live.iter().flat_map(|db| db.family_properties(name)).sum() };
    (
        live.len(),
        sum("rocksdb.cur-size-all-mem-tables"),
        sum("rocksdb.estimate-table-readers-mem"),
    )
}

/// The shared block cache's `(usage, capacity)` bytes, once a store opened
/// on it: what its stores' [`RocksDbMemory::total`] leave out.
pub fn shared_block_cache_memory() -> Option<(u64, u64)> {
    let shared = SHARED_BLOCK_CACHE
        .get()?
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let capacity = shared_capacity(shared.stores, shared_block_cache_budget());
    Some((shared.cache.get_usage() as u64, capacity as u64))
}
/// Bounds of an archive's block cache ([`archive_block_cache_bytes`]).
const MIN_ARCHIVE_BLOCK_CACHE_BYTES: usize = DEFAULT_BLOCK_CACHE_BYTES;
const MAX_ARCHIVE_BLOCK_CACHE_BYTES: usize = 32 << 30;

/// An archive's block cache: a quarter of the memory this process may use,
/// within 256 MB and 32 GB. An archive's store holds every application's
/// history (280 GB on one), its index blocks are cached alongside its data,
/// and peers' reads reach all of it; at 256 MB one archive spent 68% of 32
/// cores decompressing blocks it had just evicted (2026-10-13).
pub fn archive_block_cache_bytes() -> usize {
    archive_block_cache_for(memory_budget_bytes())
}

fn archive_block_cache_for(memory: Option<u64>) -> usize {
    memory
        .map(|bytes| usize::try_from(bytes / 4).unwrap_or(usize::MAX))
        .unwrap_or(MIN_ARCHIVE_BLOCK_CACHE_BYTES)
        .clamp(MIN_ARCHIVE_BLOCK_CACHE_BYTES, MAX_ARCHIVE_BLOCK_CACHE_BYTES)
}

/// Physical memory, or the process's cgroup limit when lower (a container
/// sees the host's memory but may use only its limit).
fn memory_budget_bytes() -> Option<u64> {
    // SAFETY: sysconf reads system configuration and has no preconditions.
    let (pages, page) = unsafe {
        (
            libc::sysconf(libc::_SC_PHYS_PAGES),
            libc::sysconf(libc::_SC_PAGESIZE),
        )
    };
    let physical = u64::try_from(pages)
        .ok()?
        .checked_mul(u64::try_from(page).ok()?)?;
    // cgroup v2, then v1; "max" (no limit) does not parse.
    let limit = [
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ]
    .iter()
    .find_map(|path| {
        std::fs::read_to_string(path)
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()
    });
    Some(limit.map_or(physical, |limit| limit.min(physical)).max(1))
}

/// The block cache of a store opened with `base` bytes: `override_mb`
/// (`QUIL_ROCKSDB_BLOCK_CACHE_MB`) replaces it when it parses.
fn block_cache_with_override(base: usize, override_mb: Option<&str>) -> usize {
    override_mb
        .and_then(|v| v.parse::<usize>().ok())
        .map_or(base, |mb| mb.saturating_mul(1024 * 1024))
}

/// The block cache a store of this process opens with when it has one of
/// its own, in bytes: an archive's memory-sized cache, or
/// `QUIL_ROCKSDB_BLOCK_CACHE_MB` for any store. Without that override the
/// other stores share one cache ([`shared_block_cache_bytes`]).
pub fn effective_block_cache_bytes(archive: bool) -> usize {
    let base = if archive {
        archive_block_cache_bytes()
    } else {
        DEFAULT_BLOCK_CACHE_BYTES
    };
    block_cache_with_override(
        base,
        std::env::var("QUIL_ROCKSDB_BLOCK_CACHE_MB").ok().as_deref(),
    )
}

/// Values at least this large go to blob files in the column family that
/// keeps them there ([`keep_large_values_in_blob_files`]): a whole replica
/// chunk.
const MIN_BLOB_BYTES: u64 = crate::replica_store::CHUNK_BYTES;
/// Values at least this large go to blob files in the store of a regular
/// node's master (not an archive's, which was not measured): the GLOBAL
/// request bodies (about 13 KB), kept two days, which table files rewrote
/// at every level before dropping them at the last, while vertex blobs
/// (about 1.5 KB) and forest nodes, read and rewritten often, stay in
/// table files.
const MASTER_MIN_BLOB_BYTES: u64 = 8 << 10;
/// Largest blob file a flush or compaction writes before it starts the
/// next: a flush writes at most a memtable's.
const BLOB_FILE_BYTES: u64 = 256 << 20;
/// Garbage collection rewrites the live values of the oldest quarter of a
/// worker store's blob files as compactions read their keys: the oldest
/// hold the most dead chunks (evictions drop the oldest epochs'), so a byte
/// freed costs least there.
const BLOB_GC_AGE_CUTOFF: f64 = 0.25;
/// No garbage collection in a master's store while it opens and runs: its
/// request bodies die in the order they were written, so their blob files
/// go whole, with no live value to move. A few table files hold the keys of
/// them all, so with a cutoff each compaction of the dead ones' keys moved
/// every live body under it: on a regular node in 2026-12, at 0.25, 3.7
/// bytes for each byte of bodies flushed. A request prune raises the cutoff
/// while dead values pile up in files that also hold live ones
/// (`RocksClockStore::collect_mixed_blob_files`).
pub(crate) const MASTER_BLOB_GC_AGE_CUTOFF: f64 = 0.0;
/// Once a quarter of the oldest blob files' bytes is dead, RocksDB
/// compacts the table files that keep them, rewriting their live values:
/// dead chunks there take at most about a third of the live ones' space,
/// as an eviction's compaction allowed when it rewrote them all.
const BLOB_GC_FORCE_THRESHOLD: f64 = 0.25;

/// Keep values of `min_bytes` or more in blob files beside the table
/// files (RocksDB's integrated BlobDB), compressed by `compression`: a
/// worker's replica chunks ([`MIN_BLOB_BYTES`], uncompressed: they are hash
/// output), and a regular node's master's request bodies
/// ([`MASTER_MIN_BLOB_BYTES`]). A flush writes each value there once, and
/// compactions then rewrite only its key and reference. In table files
/// every compaction through the levels wrote the values again: on a
/// regular node in 2026-11 its worker stores wrote 64 GB a day compacting
/// chunks and 47 GB evicting them, 2.65 bytes per byte freed; in 2026-12
/// its master store wrote 231 GB a day compacting, 79% of it rewrite, the
/// request bodies 14-36% of what it took in. A dead value becomes blob
/// garbage when a compaction drops its key; a blob file wholly garbage is
/// deleted, and garbage collection rewrites the live values of the oldest
/// files, up to the share `gc_age_cutoff` of them ([`BLOB_GC_AGE_CUTOFF`],
/// [`MASTER_BLOB_GC_AGE_CUTOFF`], [`BLOB_GC_FORCE_THRESHOLD`]).
///
/// Blob files are written and synced by the flush or compaction whose
/// table files reference them, before those enter the store, so a crash
/// leaves none referenced and missing. A worker's store keeps them only in
/// its replica chunks' column family ([`quil_forest::REPLICA_CHUNKS_FAMILY`]):
/// the other values of the store (frames, vertices of up to megabytes) stay
/// in the default family's table files, so the family's blob files hold
/// chunks alone, and what they hold and free, which an eviction measures,
/// is the chunks'. A master's store keeps them in its default family, with
/// no new column family, so a build without them opens it and reads them.
fn keep_large_values_in_blob_files(
    opts: &mut rocksdb::Options,
    min_bytes: u64,
    compression: rocksdb::DBCompressionType,
    gc_age_cutoff: f64,
) {
    opts.set_enable_blob_files(true);
    opts.set_min_blob_size(min_bytes);
    opts.set_blob_file_size(BLOB_FILE_BYTES);
    opts.set_blob_compression_type(compression);
    opts.set_enable_blob_gc(true);
    opts.set_blob_gc_age_cutoff(gc_age_cutoff);
    opts.set_blob_gc_force_threshold(BLOB_GC_FORCE_THRESHOLD);
}

/// The log files RocksDB keeps in a store's directory, the one it writes
/// included: the same for every store, so that a command which opens a
/// master's store without its class deletes none the master would keep.
const LOG_FILES: usize = 32;
/// The size at which a worker store's log file rolls: 32 MiB per store.
const WORKER_LOG_FILE_BYTES: usize = 1 << 20;
/// The size at which any other store's log file rolls: 128 MiB per store.
const LOG_FILE_BYTES: usize = 4 << 20;

/// Bound RocksDB's own log files (`LOG`, `LOG.old.*`), the only record of
/// a store's stalls and compactions. By default it starts one per open,
/// never rolls it and keeps 1000: on a regular node in 2026-12 its 16
/// stores held 4.4 GiB of them, 12 weeks' worth. There a master's store
/// logged up to 21 MiB a day and most workers' 5, so with a restart a day
/// these bounds keep about five days. The oldest go as a store opens and as
/// its log file rolls; a file an earlier build wrote whole counts as one.
pub fn bound_log_files(opts: &mut rocksdb::Options, class: Option<crate::write_stats::StoreClass>) {
    opts.set_keep_log_file_num(LOG_FILES);
    opts.set_max_log_file_size(match class {
        Some(crate::write_stats::StoreClass::Workers) => WORKER_LOG_FILE_BYTES,
        Some(crate::write_stats::StoreClass::Master) | None => LOG_FILE_BYTES,
    });
}

/// The column families of the store at `path`; none where it reads none,
/// as where there is no store yet.
fn families_at(path: &Path) -> Vec<String> {
    rocksdb::DB::list_cf(&rocksdb::Options::default(), path).unwrap_or_default()
}

/// Bytes a column family's memtable takes before RocksDB flushes it.
const WRITE_BUFFER_BYTES: usize = 64 << 20;
/// Memtables a column family holds at most, the one it fills and those
/// waiting for their flush: it stalls writes beyond them.
const WRITE_BUFFERS: i32 = 4;

/// Give the column families of a store, together, the memtables of one
/// family of `write_buffer_bytes` ([`WRITE_BUFFERS`] of them, 256 MiB for a
/// node's store) and a write-ahead log of that size: what a store of one
/// family takes. A log file is deleted once every family has flushed what
/// it holds, so a family written rarely, as a worker's default family is
/// beside its chunks', kept the log RocksDB's default limit of four times
/// all the families' memtables: 2 GiB per worker store, which neither the
/// stores' size nor the low disk trigger counted. Past the limit RocksDB
/// flushes the families holding the oldest log file.
fn share_one_familys_write_budget(opts: &mut rocksdb::Options, write_buffer_bytes: usize) {
    let budget = write_buffer_bytes * WRITE_BUFFERS as usize;
    opts.set_db_write_buffer_size(budget);
    opts.set_max_total_wal_size(budget as u64);
}

/// Open the store at `path` with `opts`, its replica chunks in a column
/// family of their own keeping them in blob files
/// ([`keep_large_values_in_blob_files`]), created where missing, each
/// family's memtables of `write_buffer_bytes`, within one budget for the
/// store ([`share_one_familys_write_budget`]). A build before it cannot
/// open the store: RocksDB refuses to open a store without all of its
/// column families.
fn open_keeping_chunks_apart(
    opts: &rocksdb::Options,
    path: &Path,
    write_buffer_bytes: usize,
) -> std::result::Result<rocksdb::DB, rocksdb::Error> {
    let mut default = opts.clone();
    default.set_write_buffer_size(write_buffer_bytes);
    let mut chunks = default.clone();
    keep_large_values_in_blob_files(
        &mut chunks,
        MIN_BLOB_BYTES,
        rocksdb::DBCompressionType::None,
        BLOB_GC_AGE_CUTOFF,
    );
    let mut db_opts = default.clone();
    db_opts.create_missing_column_families(true);
    share_one_familys_write_budget(&mut db_opts, write_buffer_bytes);
    rocksdb::DB::open_cf_descriptors(
        &db_opts,
        path,
        [
            rocksdb::ColumnFamilyDescriptor::new(rocksdb::DEFAULT_COLUMN_FAMILY_NAME, default),
            rocksdb::ColumnFamilyDescriptor::new(quil_forest::REPLICA_CHUNKS_FAMILY, chunks),
        ],
    )
}

/// Chunk bytes one atomic batch of [`move_chunks_apart`] moves.
const MOVE_BATCH_BYTES: usize = 64 << 20;
/// Chunk bytes [`move_chunks_apart`] moves between compactions of the
/// default family's moved keys: what the store takes twice meanwhile.
const MOVE_COMPACT_BYTES: u64 = 1 << 30;
/// The interval of [`move_chunks_apart`]'s progress lines.
const MOVE_PROGRESS: std::time::Duration = std::time::Duration::from_secs(10);

/// Held by the store of this process moving its chunks
/// ([`move_chunks_apart`]), so one moves at a time. Until its next
/// compaction a moving store keeps the chunks it moved three times: in
/// its old tables, its log and its blob files. A node opens all its
/// workers' stores at once, so their moves together took that for every
/// worker and filled disks the stores fit. One lock serves every disk: a
/// needless turn costs time once, while a lock per device would miss btrfs
/// subvolumes, which share space under different device ids, and fill the
/// disk again.
static MOVING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Wait for [`MOVING`], logging the wait's start and its length for the
/// store at `path`.
fn one_store_moving(path: &Path) -> std::sync::MutexGuard<'static, ()> {
    match MOVING.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => {
            let waiting = std::time::Instant::now();
            tracing::info!(
                store = %path.display(),
                "waiting to move the replica chunks of a worker's store into their own column \
                 family: one store moves at a time, so the move needs free space for one; the \
                 worker starts once its store has moved"
            );
            let guard = MOVING
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tracing::info!(
                store = %path.display(),
                ms = waiting.elapsed().as_millis() as u64,
                "waited to move the replica chunks of a worker's store into their own column \
                 family"
            );
            guard
        }
    }
}

fn moving_failed(error: String) -> QuilError {
    QuilError::Store(format!(
        "moving the replica chunks into their column family failed, so the worker's store \
         does not open; its next open resumes the move: {error}"
    ))
}

/// Compact `[start, end)` of the default family while the chunks move
/// ([`quil_forest::compact_range_checked`]). False once one is skipped: the
/// chunks moved stay moved and the store still writes, so the move goes on
/// without compacting, taking the space of what it moves twice.
fn compact_moved(db: &rocksdb::DB, path: &Path, start: &[u8], end: &[u8]) -> Result<bool> {
    use quil_forest::RangeCompactionError::{Failed, Unread};
    match quil_forest::compact_range_checked(
        db,
        None,
        Some(start),
        Some(end),
        &rocksdb::CompactOptions::default(),
    ) {
        Ok(()) => Ok(true),
        Err(error @ Unread(_)) => {
            tracing::warn!(
                store = %path.display(),
                error = %quil_forest::storage_health::redact_paths(&error.to_string()),
                action = "check this node's disk; the space is freed by a later compaction",
                "the replica chunks moved into their own column family still take their old \
                 space too: the worker's store opens without compacting it"
            );
            Ok(false)
        }
        Err(error @ Failed(_)) => Err(moving_failed(error.to_string())),
    }
}

/// Move the replica chunks the store at `path` wrote in its default column
/// family into theirs ([`quil_forest::REPLICA_CHUNKS_FAMILY`]), where it
/// keeps one: a worker's store written before it kept them apart. A replica
/// missing a chunk cannot be read, so they are moved, not dropped. Each
/// batch puts its chunks in their family and deletes them from the default
/// one atomically, so a chunk is in one of them whenever the move stops,
/// and the next open resumes it. Every [`MOVE_COMPACT_BYTES`] it compacts
/// the default family's moved keys, so the store takes at most that much
/// twice. One store of the process moves at a time ([`MOVING`]). It logs
/// its start, its progress every [`MOVE_PROGRESS`] and its end; a store
/// with none to move costs one seek.
fn move_chunks_apart(db: &rocksdb::DB, path: &Path) -> Result<()> {
    let Some(family) = db.cf_handle(quil_forest::REPLICA_CHUNKS_FAMILY) else {
        return Ok(());
    };
    let (start, end) = crate::replica_store::CHUNK_KEYS;
    let failed = |error: rocksdb::Error| moving_failed(error.into_string());
    let mut started = std::time::Instant::now();
    let mut logged = started;
    let (mut keys, mut bytes, mut compacted_at) = (0u64, 0u64, 0u64);
    // The last key moved: deleted, so a seek to it lands past it.
    let mut from = start.to_vec();
    // Held from the first chunk found to the move's end.
    let mut moving = None;
    let mut compacting = true;
    loop {
        let mut options = rocksdb::ReadOptions::default();
        options.set_iterate_upper_bound(end.to_vec());
        options.fill_cache(false);
        let mut iter = db.raw_iterator_opt(options);
        iter.seek(&from);
        if moving.is_none() {
            if !iter.valid() {
                iter.status().map_err(failed)?;
                break;
            }
            drop(iter);
            moving = Some(one_store_moving(path));
            // The move's time and its progress lines' interval leave out
            // the wait for its turn.
            started = std::time::Instant::now();
            logged = started;
            continue;
        }
        let mut batch = rocksdb::WriteBatch::default();
        let (mut batch_keys, mut batch_bytes) = (0u64, 0);
        let mut last = None;
        while let (Some(key), Some(value)) = (iter.key(), iter.value()) {
            if batch_bytes >= MOVE_BATCH_BYTES {
                break;
            }
            batch.put_cf(family, key, value);
            batch.delete(key);
            batch_keys += 1;
            batch_bytes += key.len() + value.len();
            last = Some(key.to_vec());
            iter.next();
        }
        iter.status().map_err(failed)?;
        // No iterator holds the moved keys' files past their compaction.
        drop(iter);
        let Some(last) = last else {
            break;
        };
        if keys == 0 {
            tracing::info!(
                store = %path.display(),
                "moving the replica chunks of a worker's store into their own column family: \
                 the worker starts once they are moved, at disk speed"
            );
        }
        db.write(batch).map_err(failed)?;
        keys += batch_keys;
        bytes += batch_bytes as u64;
        from = last;
        if compacting && bytes - compacted_at >= MOVE_COMPACT_BYTES {
            compacting = compact_moved(db, path, start, &from)?;
            compacted_at = bytes;
        }
        if logged.elapsed() >= MOVE_PROGRESS {
            logged = std::time::Instant::now();
            tracing::info!(
                store = %path.display(),
                keys,
                moved_mb = bytes >> 20,
                ms = started.elapsed().as_millis() as u64,
                "moving the replica chunks of a worker's store into their own column family"
            );
        }
    }
    if keys > 0 {
        // The moved chunks into blob files, so the write-ahead log holding
        // them can go.
        db.flush_cf(family).map_err(failed)?;
        if compacting {
            compact_moved(db, path, start, end)?;
        }
        tracing::info!(
            store = %path.display(),
            keys,
            moved_mb = bytes >> 20,
            ms = started.elapsed().as_millis() as u64,
            "moved the replica chunks of a worker's store into their own column family"
        );
    }
    drop(moving);
    Ok(())
}

/// RocksDB background flush and compaction threads per store:
/// `QUIL_ROCKSDB_BG_THREADS`, else the CPUs available, within 2..=8.
pub fn background_threads() -> i32 {
    background_threads_for(std::env::var("QUIL_ROCKSDB_BG_THREADS").ok().as_deref())
}

fn background_threads_for(override_threads: Option<&str>) -> i32 {
    override_threads
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| (n.get() as i32).clamp(2, 8))
                .unwrap_or(4)
        })
}

impl RocksDb {
    /// Open a RocksDB database at the given path.
    /// Runs pending migrations automatically.
    /// Its block cache is the process's shared one ([`shared_block_cache`]),
    /// unless `QUIL_ROCKSDB_BLOCK_CACHE_MB` gives each store its own of that
    /// size, as before the shared cache.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_block_cache(path, None, None, NODE_MAX_OPEN_FILES, false)
    }

    /// [`Self::open`] for an archive's store, with its own block cache sized
    /// from memory ([`archive_block_cache_bytes`]) and its table files kept
    /// open as this process's open file limit allows ([`crate::open_files`]).
    pub fn open_archive(path: &Path) -> Result<Self> {
        Ok(Self::open_archive_with(path, None, &ProcessLimit, &ARCHIVE_TABLE_FILES)?.0)
    }

    /// [`Self::open`] for one of the node's stores, its disk writes counted
    /// under `class` ([`crate::write_stats`]).
    pub fn open_counted(path: &Path, class: crate::write_stats::StoreClass) -> Result<Self> {
        Self::open_with_block_cache(path, None, Some(class), NODE_MAX_OPEN_FILES, false)
    }

    /// [`Self::open_archive`], its disk writes counted under `class`.
    pub fn open_archive_counted(
        path: &Path,
        class: crate::write_stats::StoreClass,
    ) -> Result<Self> {
        Ok(Self::open_archive_with(path, Some(class), &ProcessLimit, &ARCHIVE_TABLE_FILES)?.0)
    }

    /// Open a store with optional durable Coin discovery. Disabled by default.
    pub fn open_with_coin_changes(path: &Path, enabled: bool) -> Result<Self> {
        Self::open_with_block_cache(path, None, None, NODE_MAX_OPEN_FILES, enabled)
    }

    pub fn open_counted_with_coin_changes(
        path: &Path,
        class: crate::write_stats::StoreClass,
        enabled: bool,
    ) -> Result<Self> {
        Self::open_with_block_cache(path, None, Some(class), NODE_MAX_OPEN_FILES, enabled)
    }

    pub fn open_archive_counted_with_coin_changes(
        path: &Path,
        class: crate::write_stats::StoreClass,
        enabled: bool,
    ) -> Result<Self> {
        Ok(Self::open_archive_with_coin_changes(
            path,
            Some(class),
            &ProcessLimit,
            &ARCHIVE_TABLE_FILES,
            enabled,
        )?
        .0)
    }

    /// An archive's store under `limits`: the soft open file limit raised to
    /// the hard one, the table files budgeted from it and logged in one line,
    /// and the budget claimed in `claims` for the peer listener
    /// ([`crate::open_files`]).
    pub(crate) fn open_archive_with(
        path: &Path,
        class: Option<crate::write_stats::StoreClass>,
        limits: &dyn FileLimits,
        claims: &AtomicU64,
    ) -> Result<(Self, OpenFilesPlan)> {
        Self::open_archive_with_coin_changes(path, class, limits, claims, false)
    }

    fn open_archive_with_coin_changes(
        path: &Path,
        class: Option<crate::write_stats::StoreClass>,
        limits: &dyn FileLimits,
        claims: &AtomicU64,
        coin_changes_enabled: bool,
    ) -> Result<(Self, OpenFilesPlan)> {
        let plan = crate::open_files::archive_plan(path, limits);
        let started = std::time::Instant::now();
        let store = Self::open_with_block_cache(
            path,
            Some(archive_block_cache_bytes()),
            class,
            plan.max_open_files,
            coin_changes_enabled,
        )?;
        plan.log(started.elapsed());
        crate::open_files::claim(&plan, claims);
        Ok((store, plan))
    }

    /// A store with its own block cache of `block_cache_bytes`, or the
    /// shared one (`None`); `QUIL_ROCKSDB_BLOCK_CACHE_MB` gives every store
    /// its own of that size. Its writes are counted under `class`, if any;
    /// it keeps `max_open_files` table files open.
    fn open_with_block_cache(
        path: &Path,
        block_cache_bytes: Option<usize>,
        class: Option<crate::write_stats::StoreClass>,
        max_open_files: i32,
        coin_changes_enabled: bool,
    ) -> Result<Self> {
        let (opts, shared) = Self::store_options_for(block_cache_bytes, class, max_open_files);
        let chunks_apart = class == Some(crate::write_stats::StoreClass::Workers)
            || families_at(path)
                .iter()
                .any(|name| name == quil_forest::REPLICA_CHUNKS_FAMILY);
        let db = if chunks_apart {
            open_keeping_chunks_apart(&opts, path, WRITE_BUFFER_BYTES)
        } else {
            rocksdb::DB::open(&opts, path)
        }
        .map_err(|e| QuilError::Store(format!("failed to open rocksdb: {}", e)))?;

        // Run pending migrations
        let migrations = crate::migration::rust_node_migrations();
        crate::migration::run_migrations(&db, &migrations)?;
        move_chunks_apart(&db, path)?;

        let store = Self {
            db: Self::coordinated(db, coin_changes_enabled)?,
            shared_block_cache: shared,
        };
        if store
            .db
            .get(crate::coin_changes::SNAPSHOT_INSTALL_STATE)
            .map_err(|e| QuilError::Store(e.to_string()))?
            .as_deref()
            .is_some_and(|value| !crate::coin_changes::completed_snapshot_import(value))
        {
            let path = path.to_str().ok_or_else(|| {
                QuilError::Store("apply snapshot: store path is not UTF-8".into())
            })?;
            store::HypergraphStore::apply_snapshot(
                &crate::RocksHypergraphStore::new(store.inner()),
                path,
            )?;
            if coin_changes_enabled {
                crate::coin_changes::recover_after_snapshot(&store.db)?;
            }
        }
        Ok(store)
    }

    /// The options a node store opens with, with a block cache of its own
    /// of `block_cache_bytes`; tests that measure the store's own behaviour
    /// open with them too.
    #[cfg(test)]
    pub(crate) fn store_options(block_cache_bytes: usize) -> rocksdb::Options {
        Self::store_options_for(Some(block_cache_bytes), None, NODE_MAX_OPEN_FILES).0
    }

    /// A worker's store as [`Self::open_counted`] opens one, its writes
    /// uncounted, with memtables of `write_buffer_bytes`: tests that fill
    /// its write-ahead log at a test's scale.
    #[cfg(test)]
    pub(crate) fn open_chunks_apart_with(path: &Path, write_buffer_bytes: usize) -> Result<Self> {
        let opts = Self::store_options(DEFAULT_BLOCK_CACHE_BYTES);
        let db = open_keeping_chunks_apart(&opts, path, write_buffer_bytes)
            .map_err(|e| QuilError::Store(format!("failed to open rocksdb: {}", e)))?;
        Ok(Self {
            db: Self::coordinated(db, false)?,
            shared_block_cache: false,
        })
    }

    /// A store opened with `opts` as they are, without migrations: tests
    /// that size its levels or count its writes.
    #[cfg(test)]
    pub(crate) fn open_with_options(path: &Path, opts: &rocksdb::Options) -> Result<Self> {
        let db = rocksdb::DB::open(opts, path)
            .map_err(|e| QuilError::Store(format!("failed to open rocksdb: {}", e)))?;
        Ok(Self {
            db: Self::coordinated(db, false)?,
            shared_block_cache: false,
        })
    }

    /// [`Self::store_options`], with the process's shared block cache for
    /// `None`, counting writes under `class` if any, keeping
    /// `max_open_files` table files open; and whether the cache is the
    /// shared one.
    fn store_options_for(
        block_cache_bytes: Option<usize>,
        class: Option<crate::write_stats::StoreClass>,
        max_open_files: i32,
    ) -> (rocksdb::Options, bool) {
        let mut opts = class.map_or_else(rocksdb::Options::default, |class| class.options());
        opts.create_if_missing(true);
        bound_log_files(&mut opts, class);

        opts.set_write_buffer_size(WRITE_BUFFER_BYTES);

        opts.set_max_open_files(max_open_files);
        opts.set_level_zero_file_num_compaction_trigger(8);
        opts.set_level_zero_slowdown_writes_trigger(16);
        opts.set_level_zero_stop_writes_trigger(32);

        // WRITE-STALL AVOIDANCE. The per-frame materialize commit is a synchronous
        // `db.write` (memtable + WAL). Normally fast, but RocksDB THROTTLES writes
        // once L0 files pile up faster than compaction drains them (the
        // slowdown/stop triggers above) or once all memtables are full awaiting a
        // flush. On slower machines compaction can't keep up under bursty frame
        // commits, so `db.write` blocks — surfacing as transient, payload-agnostic
        // "parent (N-1) prover root not materialized before deadline" proposer
        // misses (materialization lag). Give background flush+compaction enough
        // threads to keep up, plus extra memtable headroom to absorb bursts.
        // Threads scale with cores (compaction is the bottleneck on weak HW);
        // env-overridable for constrained nodes.
        let bg_threads = background_threads();
        opts.increase_parallelism(bg_threads);
        opts.set_max_background_jobs(bg_threads);
        // More memtables in flight (default 2) so a flush stall doesn't immediately
        // block writes; the commit can keep filling a fresh buffer while older ones
        // flush in the background.
        opts.set_max_write_buffer_number(WRITE_BUFFERS);

        // LZ4 compression: ~50% size reduction at ~5% CPU cost.
        // RocksDB's default is Snappy (worse ratio); LZ4 is the
        // standard pick for write-heavy workloads.
        opts.set_compression_type(rocksdb::DBCompressionType::Lz4);
        // A regular node's master keeps its request bodies in blob files,
        // LZ4 like its tables: they are protobuf, unlike a worker's chunks.
        // An archive, which keeps every body and opens with a block cache of
        // its own, was not measured and keeps them in table files.
        let archive = block_cache_bytes.is_some();
        if class == Some(crate::write_stats::StoreClass::Master) && !archive {
            keep_large_values_in_blob_files(
                &mut opts,
                MASTER_MIN_BLOB_BYTES,
                rocksdb::DBCompressionType::Lz4,
                MASTER_BLOB_GC_AGE_CUTOFF,
            );
        }

        // Block-cache budget. Without an explicit cache RocksDB
        // grows an internal cache that can balloon under churn.
        let own_bytes = own_block_cache_override().or(block_cache_bytes);
        let shared = own_bytes.is_none();
        let block_cache = match own_bytes {
            Some(bytes) => rocksdb::Cache::new_lru_cache(bytes),
            None => shared_block_cache(),
        };
        let mut block_opts = rocksdb::BlockBasedOptions::default();
        block_opts.set_block_cache(&block_cache);
        // Account index + filter blocks against the cache budget,
        // and pin L0 filter+index blocks so a cold sweep can't
        // evict the hot consensus working set.
        block_opts.set_cache_index_and_filter_blocks(true);
        block_opts.set_pin_l0_filter_and_index_blocks_in_cache(true);
        // Partitioned index: a table file's index is cut into 4 KB blocks
        // under a small top level, pinned while the file is open, so a read
        // loads one partition instead of the file's whole index. Whole
        // indexes of a 280 GB store did not fit a 256 MB cache: every read
        // that missed re-read and decompressed one (2026-10-13). Files keep
        // the index they were written with, so this reaches older data as
        // compaction rewrites it, and any build reads either kind.
        block_opts.set_index_type(rocksdb::BlockBasedIndexType::TwoLevelIndexSearch);
        block_opts.set_metadata_block_size(4096);
        block_opts.set_pin_top_level_index_and_filter(true);
        opts.set_block_based_table_factory(&block_opts);
        (opts, shared)
    }

    /// Inspect an existing, stopped database without writes or migrations.
    /// Unlike secondary mode this supports snapshots; it does not follow a
    /// running primary. Existing WAL records are included in the read view.
    pub fn open_for_read_only(path: &Path) -> Result<Self> {
        let mut opts = rocksdb::Options::default();
        opts.set_max_open_files(64);
        let db = rocksdb::DB::open_cf_for_read_only(&opts, path, families_at(path), false)
            .map_err(|e| QuilError::Store(format!("failed to open rocksdb read-only: {e}")))?;
        Ok(Self {
            db: quil_forest::CoordinatedDb::new(db),
            shared_block_cache: false,
        })
    }

    /// Open a database another process is running, read-only, as the
    /// point-in-time view of its files and WAL at open. It takes no lock and
    /// writes nothing to the store. Every table file is opened up front and
    /// every blob file held open ([`crate::live_view`]; on Linux), so a
    /// compaction by the running process cannot delete a file this view
    /// still needs (the open handles keep it readable); snapshots work,
    /// unlike on a secondary instance.
    pub fn open_for_read_only_live(path: &Path) -> Result<Self> {
        let db = crate::live_view::open_holding_blob_files(path, |files| {
            let mut opts = rocksdb::Options::default();
            opts.set_max_open_files(-1);
            if let Some(files) = files {
                let files = rocksdb::DBPath::new(files, u64::MAX).map_err(|e| e.to_string())?;
                opts.set_db_paths(&[files]);
            }
            rocksdb::DB::open_cf_for_read_only(&opts, path, families_at(path), false)
                .map_err(|e| e.to_string())
        })
        .map_err(|e| QuilError::Store(format!("failed to open rocksdb read-only (live): {e}")))?;
        Ok(Self {
            db,
            shared_block_cache: false,
        })
    }

    /// Open the database at `primary_path` as a read-only secondary
    /// instance. Lets us read from a store that another process holds
    /// the primary lock on — used by `--node-info` so a running node
    /// doesn't block the CLI inspection. `secondary_path` is a separate
    /// writable directory where the secondary instance stores its
    /// catch-up bookkeeping; pass a temp dir.
    ///
    /// Callers should invoke
    /// [`rocksdb::DB::try_catch_up_with_primary`] before reading to
    /// pick up the primary's latest committed state.
    pub fn open_as_secondary(primary_path: &Path, secondary_path: &Path) -> Result<Self> {
        let mut opts = rocksdb::Options::default();
        opts.set_max_open_files(64);
        let families = families_at(primary_path);
        let failed = |e: rocksdb::Error| {
            QuilError::Store(format!("failed to open rocksdb as secondary: {e}"))
        };
        let db = rocksdb::DB::open_cf_as_secondary(&opts, primary_path, secondary_path, families)
            .map_err(failed)?;
        // Skip migrations on secondary — only the primary may write.
        Ok(Self {
            db: quil_forest::CoordinatedDb::new(db),
            shared_block_cache: false,
        })
    }

    /// Open an in-memory RocksDB instance (for testing).
    pub fn open_in_memory() -> Result<Self> {
        Self::open_in_memory_with_coin_changes(false)
    }

    pub fn open_in_memory_with_coin_changes(coin_changes_enabled: bool) -> Result<Self> {
        let tmp = tempfile::TempDir::new()
            .map_err(|e| QuilError::Store(format!("failed to create temp dir: {}", e)))?;
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        bound_log_files(&mut opts, None);
        let db = rocksdb::DB::open(&opts, tmp.path())
            .map_err(|e| QuilError::Store(format!("failed to open rocksdb: {}", e)))?;
        // Leak the TempDir so it's not cleaned up while DB is open.
        // This is intentional for in-memory test stores.
        std::mem::forget(tmp);
        Ok(Self {
            db: Self::coordinated(db, coin_changes_enabled)?,
            shared_block_cache: false,
        })
    }

    /// A writable store watches the prover registry's keys, so execution
    /// branches can reuse a registry scan no write has changed.
    fn coordinated(
        db: rocksdb::DB,
        coin_changes_enabled: bool,
    ) -> Result<quil_forest::CoordinatedDb> {
        let db = quil_forest::CoordinatedDb::with_watched_prefixes(
            db,
            crate::encoding::prover_registry_key_prefixes(),
        );
        crate::coin_changes::configure(&db, coin_changes_enabled)?;
        open_stores()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(db.downgrade());
        Ok(db)
    }

    /// Share the database and its write barrier across store implementations.
    pub fn inner(&self) -> quil_forest::CoordinatedDb {
        self.db.clone()
    }

    /// What the store's table and blob files take
    /// ([`quil_forest::FileBytes`]), the one reader of both.
    fn file_bytes(&self) -> Result<quil_forest::FileBytes> {
        self.db
            .file_bytes()
            .ok_or_else(|| QuilError::Store("the store's file bytes could not be read".into()))
    }

    /// RocksDB's own memory accounting for this instance, in bytes. Each
    /// open DB holds a block cache (256 MB default) + live memtables +
    /// table-reader (index/filter) memory. A node runs one of these per
    /// store (master) plus one per worker, so summing these across all
    /// instances attributes the RocksDB share of process RSS — the key
    /// number when diagnosing OOM on a node running many workers.
    pub fn memory_usage(&self) -> RocksDbMemory {
        let prop = |name: &str| self.db.property_int_value(name).ok().flatten().unwrap_or(0);
        // Memtables and table readers are each column family's; the block
        // cache is one for them all.
        let families = |name: &str| self.db.family_properties(name).into_iter().sum();
        RocksDbMemory {
            block_cache: prop("rocksdb.block-cache-usage"),
            block_cache_pinned: prop("rocksdb.block-cache-pinned-usage"),
            memtables: families("rocksdb.cur-size-all-mem-tables"),
            table_readers: families("rocksdb.estimate-table-readers-mem"),
            block_cache_shared: self.shared_block_cache,
        }
    }

    /// Compaction and cache state that slows every read when it backs up:
    /// each level-0 file is searched on every point read, and a block cache
    /// smaller than the index blocks turns reads into disk seeks.
    pub fn health(&self) -> RocksDbHealth {
        let prop = |name: &str| self.db.property_int_value(name).ok().flatten().unwrap_or(0);
        let families = |name: &str| self.db.family_properties(name);
        RocksDbHealth {
            // Each column family slows writes on its own level-0 files.
            level0_files: families("rocksdb.num-files-at-level0")
                .into_iter()
                .max()
                .unwrap_or(0),
            pending_compaction_bytes: families("rocksdb.estimate-pending-compaction-bytes")
                .into_iter()
                .sum(),
            running_compactions: prop("rocksdb.num-running-compactions"),
            write_stopped: prop("rocksdb.is-write-stopped") != 0,
            delayed_write_rate: prop("rocksdb.actual-delayed-write-rate"),
            block_cache: self
                .db
                .property_int_value("rocksdb.block-cache-usage")
                .ok()
                .flatten(),
            block_cache_capacity: prop("rocksdb.block-cache-capacity"),
            snapshots: self.snapshots(),
        }
    }

    /// Open snapshots and the age of the oldest. A snapshot held since
    /// startup keeps every deletion since on disk, so a store grows until
    /// restart; this shows one held past the snapshot manager's pin window.
    pub fn snapshots(&self) -> store::OpenSnapshots {
        let prop = |name: &str| self.db.property_int_value(name).ok().flatten().unwrap_or(0);
        let count = prop("rocksdb.num-snapshots");
        // Unix seconds of the oldest snapshot's creation; 0 with none.
        let oldest = prop("rocksdb.oldest-snapshot-time");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        store::OpenSnapshots {
            count,
            oldest_age_secs: if count == 0 || oldest == 0 {
                0
            } else {
                now.saturating_sub(oldest)
            },
        }
    }

    /// Compact `[start, end)` with `options`, each part in its column
    /// family ([`parts`]).
    fn compact_parts(
        &self,
        start: &[u8],
        end: &[u8],
        options: &rocksdb::CompactOptions,
    ) -> Result<()> {
        for (family, start, end) in parts(&self.db, start, end) {
            match family {
                Some(family) => {
                    self.db
                        .compact_range_cf_opt(family, Some(start), Some(end), options)
                }
                None => self.db.compact_range_opt(Some(start), Some(end), options),
            }
            .map_err(|e| QuilError::Store(e.to_string()))?;
        }
        Ok(())
    }

    /// Whether `key` is in the memtable, or may be in a table file: a seek
    /// that reads the memtable and the block cache, never a file. A seek
    /// opens the file after `key` too, so a key stored nowhere counts where
    /// the block it needs of that file is not cached.
    fn may_find_in_memory(&self, key: &[u8]) -> Result<bool> {
        let mut options = rocksdb::ReadOptions::default();
        options.set_iterate_upper_bound([key, &[0]].concat());
        options.set_read_tier(rocksdb::ReadTier::BlockCache);
        let mut iter = raw_iterator(&self.db, family_of(&self.db, key), options);
        iter.seek(key);
        match iter.status() {
            Ok(()) => Ok(iter.valid()),
            Err(e) if e.kind() == rocksdb::ErrorKind::Incomplete => Ok(true),
            Err(e) => Err(QuilError::Store(e.to_string())),
        }
    }

    /// Create an owned iterator over a key range.
    fn make_iter(&self, lower: &[u8], upper: &[u8]) -> Result<Box<dyn store::Iterator>> {
        Ok(Box::new(RocksIterator::new(self.db.clone(), lower, upper)))
    }
}

#[cfg(test)]
mod read_only_tests {
    use super::*;

    #[test]
    fn read_only_inspection_supports_snapshots_and_cannot_write_or_migrate() {
        let directory = tempfile::tempdir().unwrap();
        // Bypass our migrating open path so a surprise migration is observable.
        {
            let primary = rocksdb::DB::open_default(directory.path()).unwrap();
            primary.put(b"saved", b"checkpoint").unwrap();
        }
        {
            let read_only = RocksDb::open_for_read_only(directory.path()).unwrap();
            let db = read_only.inner();
            let snapshot = db.snapshot();
            assert_eq!(
                snapshot.get(b"saved").unwrap(),
                Some(b"checkpoint".to_vec())
            );
            assert_eq!(snapshot.iterator(rocksdb::IteratorMode::Start).count(), 1);
            assert!(db.put(b"saved", b"changed").is_err());
        }
        let reopened = rocksdb::DB::open_default(directory.path()).unwrap();
        assert_eq!(
            reopened.get(b"saved").unwrap(),
            Some(b"checkpoint".to_vec())
        );
        assert_eq!(reopened.iterator(rocksdb::IteratorMode::Start).count(), 1);
    }

    /// The snapshot fields of the per-minute store lines read real RocksDB
    /// properties: a misspelt name would read 0 and hide a held snapshot.
    #[test]
    fn open_snapshots_counts_held_snapshots_and_ages_the_oldest() {
        let directory = tempfile::tempdir().unwrap();
        let store = RocksDb::open(directory.path()).unwrap();
        let none = store::OpenSnapshots::default();
        assert_eq!(store::KvDb::open_snapshots(&store), Some(none));
        let db = store.inner();
        let first = db.snapshot();
        let second = db.snapshot();
        let held = store.snapshots();
        assert_eq!(held.count, 2);
        assert!(held.oldest_age_secs < 60, "{held:?}");
        assert_eq!(store.health().snapshots.count, 2);
        drop((first, second));
        assert_eq!(store.snapshots(), none);
    }

    /// The replica store's eviction reads the free space of the store's own
    /// filesystem: without it a short disk would never trigger compaction.
    #[test]
    fn disk_space_reads_the_filesystem_holding_the_store() {
        let directory = tempfile::tempdir().unwrap();
        let store = RocksDb::open(directory.path()).unwrap();
        let space = store::KvDb::disk_space(&store).expect("STORE-DISK-SPACE read");
        assert!(space.total_bytes > 0, "STORE-DISK-SPACE {space:?}");
        assert!(
            space.free_bytes <= space.total_bytes,
            "STORE-DISK-SPACE {space:?}"
        );
    }

    #[test]
    fn an_archive_block_cache_is_a_quarter_of_memory_within_bounds() {
        const GB: u64 = 1 << 30;
        assert_eq!(
            archive_block_cache_for(Some(123 * GB)),
            (123 * GB / 4) as usize
        );
        assert_eq!(archive_block_cache_for(Some(8 * GB)), (2 * GB) as usize);
        assert_eq!(
            archive_block_cache_for(Some(GB / 2)),
            MIN_ARCHIVE_BLOCK_CACHE_BYTES
        );
        assert_eq!(
            archive_block_cache_for(Some(1024 * GB)),
            MAX_ARCHIVE_BLOCK_CACHE_BYTES
        );
        assert_eq!(archive_block_cache_for(None), MIN_ARCHIVE_BLOCK_CACHE_BYTES);
        assert!(memory_budget_bytes().is_some_and(|bytes| bytes > 0));
    }

    /// The stores of a process that are not an archive's share one block
    /// cache: what one store reads into it every store's usage shows, and
    /// its capacity does not grow with the number of stores (workers).
    #[test]
    fn stores_share_one_block_cache_whatever_their_number() {
        if std::env::var_os("QUIL_ROCKSDB_BLOCK_CACHE_MB").is_some() {
            return; // every store has its own cache by request
        }
        const MB: u64 = 1 << 20;
        let dirs: Vec<_> = (0..12).map(|_| tempfile::tempdir().unwrap()).collect();
        let mut stores: Vec<RocksDb> = dirs[..8]
            .iter()
            .map(|dir| RocksDb::open(dir.path()).unwrap())
            .collect();
        let capacity = |stores: &[RocksDb]| stores[0].health().block_cache_capacity;
        let with_eight = capacity(&stores);
        let db = stores[0].inner();
        let key = |i: u32| format!("key-{i:08}").into_bytes();
        for i in 0..4_000 {
            db.put(key(i), [5u8; 1024]).unwrap();
        }
        db.flush().unwrap();
        let before = stores[7].memory_usage().block_cache;
        for i in 0..4_000 {
            assert!(db.get(key(i)).unwrap().is_some());
        }
        let shown = stores[7].memory_usage();
        assert!(
            shown.block_cache >= before + 2 * MB,
            "another store's reads did not reach this store's block cache: {} then {} bytes",
            before,
            shown.block_cache
        );
        assert_eq!(
            shown.total(),
            shown.memtables + shown.table_readers,
            "a store's total leaves the shared cache out"
        );
        stores.extend(
            dirs[8..]
                .iter()
                .map(|dir| RocksDb::open(dir.path()).unwrap()),
        );
        assert_eq!(capacity(&stores), with_eight, "more stores, the same cache");
        assert!(stores
            .iter()
            .all(|store| store.health().block_cache_capacity == with_eight));
        assert!(with_eight <= 1024 * MB, "{with_eight} bytes");
    }

    #[test]
    fn the_shared_block_cache_grows_per_store_up_to_its_budget() {
        const MB: usize = 1 << 20;
        assert_eq!(shared_capacity(1, 1024 * MB), 256 * MB);
        if std::env::var_os("QUIL_ROCKSDB_BLOCK_CACHE_MB").is_none()
            && std::env::var_os("QUIL_ROCKSDB_BLOCK_CACHE_TOTAL_MB").is_none()
        {
            // What a report of the configuration reads: the master and 15
            // workers hold the 1 GB budget, a lone worker process 256 MB.
            assert_eq!(shared_block_cache_bytes(16), Some(1024 * MB));
            assert_eq!(shared_block_cache_bytes(1), Some(256 * MB));
        }
        assert_eq!(shared_capacity(3, 1024 * MB), 768 * MB);
        assert_eq!(shared_capacity(4, 1024 * MB), 1024 * MB);
        assert_eq!(shared_capacity(28, 1024 * MB), 1024 * MB);
        assert_eq!(shared_capacity(28, 64 * MB), 64 * MB);
    }

    /// The cache a store opens with is the override when it parses, else the
    /// base; the thread count is the override when it parses, else bounded.
    #[test]
    fn block_cache_and_thread_overrides_replace_the_defaults() {
        let base = DEFAULT_BLOCK_CACHE_BYTES;
        assert_eq!(block_cache_with_override(base, None), base);
        assert_eq!(block_cache_with_override(base, Some("junk")), base);
        assert_eq!(block_cache_with_override(base, Some("64")), 64 << 20);
        assert_eq!(background_threads_for(Some("3")), 3);
        assert!((2..=8).contains(&background_threads_for(None)));
        assert!((2..=8).contains(&background_threads_for(Some("x"))));
    }

    /// New table files carry a partitioned index; files written without one
    /// (an older build) still read.
    #[test]
    fn new_table_files_have_a_partitioned_index_and_older_ones_still_read() {
        let directory = tempfile::tempdir().unwrap();
        let key = |i: u32| format!("key-{i:08}").into_bytes();
        {
            let older = rocksdb::DB::open_default(directory.path()).unwrap();
            for i in 0..20_000 {
                older.put(key(i), [7u8; 64]).unwrap();
            }
            older.flush().unwrap();
        }
        {
            let store = RocksDb::open_archive(directory.path()).unwrap();
            let db = store.inner();
            for i in 20_000..40_000 {
                db.put(key(i), [9u8; 64]).unwrap();
            }
            db.flush().unwrap();
            assert_eq!(db.get(key(7)).unwrap(), Some(vec![7u8; 64]));
            assert_eq!(db.get(key(30_000)).unwrap(), Some(vec![9u8; 64]));
            assert!(store.health().block_cache_capacity >= MIN_ARCHIVE_BLOCK_CACHE_BYTES as u64);
        }
        // Table properties live in the files: read them under default options.
        let reopened = rocksdb::DB::open_default(directory.path()).unwrap();
        let properties = reopened
            .property_value("rocksdb.aggregated-table-properties")
            .unwrap()
            .unwrap();
        let partitions = properties
            .split(';')
            .find_map(|field| {
                field
                    .trim()
                    .strip_prefix("# index partitions=")?
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
            .unwrap_or(0);
        assert!(
            partitions > 0,
            "the new file has a partitioned index: {properties}"
        );
        assert_eq!(reopened.get(key(7)).unwrap(), Some(vec![7u8; 64]));
        assert_eq!(reopened.get(key(30_000)).unwrap(), Some(vec![9u8; 64]));
    }

    /// The open stores' memtables and table readers are summed over every
    /// store still open, and a closed store leaves the sum.
    #[test]
    fn open_stores_memory_counts_stores_that_are_open() {
        let (before_stores, before_memtables, _) = open_stores_memory();
        let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
        let stores: Vec<RocksDb> = dirs
            .iter()
            .map(|dir| RocksDb::open(dir.path()).unwrap())
            .collect();
        let db = stores[0].inner();
        for i in 0..2_000u32 {
            db.put(format!("key-{i:08}").into_bytes(), [5u8; 1024])
                .unwrap();
        }
        let (stores_open, memtables, _) = open_stores_memory();
        assert!(
            stores_open >= before_stores + 2,
            "{stores_open} stores open after opening two beside {before_stores}"
        );
        assert!(
            memtables >= before_memtables + (1 << 20),
            "{memtables} memtable bytes after writing 2 MB beside {before_memtables}"
        );
        drop(db);
        drop(stores);
        let (stores_after, _, _) = open_stores_memory();
        assert!(
            stores_after < stores_open,
            "closed stores still counted: {stores_after} of {stores_open}"
        );
    }
}

/// Whether `file`'s keys span into `[start, end)`: its first key is below
/// `end` and its last at or past `start`.
fn file_overlaps(file: &rocksdb::LiveFile, start: &[u8], end: &[u8]) -> bool {
    match (file.start_key.as_deref(), file.end_key.as_deref()) {
        (Some(first), Some(last)) => first < end && last >= start,
        _ => false,
    }
}

/// The column family of `db` keeping the replica chunks
/// ([`quil_forest::REPLICA_CHUNKS_FAMILY`]), where `db` keeps them apart:
/// a worker's store does.
fn chunk_family(db: &quil_forest::CoordinatedDb) -> Option<&rocksdb::ColumnFamily> {
    db.cf_handle(quil_forest::REPLICA_CHUNKS_FAMILY)
}

/// The column family of `db` holding `key`: the chunks' for a replica
/// chunk's key ([`crate::replica_store::CHUNK_KEYS`]) where `db` keeps them
/// apart, else the default one (`None`).
fn family_of<'a>(
    db: &'a quil_forest::CoordinatedDb,
    key: &[u8],
) -> Option<&'a rocksdb::ColumnFamily> {
    let (start, end) = crate::replica_store::CHUNK_KEYS;
    (start <= key && key < end)
        .then(|| chunk_family(db))
        .flatten()
}

/// A part of a key range in one column family ([`parts`]): the family
/// (`None`: the default one) and the part's bounds.
type Part<'a> = (Option<&'a rocksdb::ColumnFamily>, &'a [u8], &'a [u8]);

/// The keys `[lower, upper)` of `db` in parts by column family
/// ([`family_of`]), in key order: those below the chunks' keys, the chunks'
/// and those above, each where not empty. Where `db` keeps no family apart
/// the range is the default family's whole.
fn parts<'a>(
    db: &'a quil_forest::CoordinatedDb,
    lower: &'a [u8],
    upper: &'a [u8],
) -> Vec<Part<'a>> {
    let Some(family) = chunk_family(db) else {
        return vec![(None, lower, upper)];
    };
    let (start, end) = crate::replica_store::CHUNK_KEYS;
    [
        (None, lower, upper.min(start)),
        (Some(family), lower.max(start), upper.min(end)),
        (None, lower.max(end), upper),
    ]
    .into_iter()
    .filter(|(_, lower, upper)| lower < upper)
    .collect()
}

/// The name of the column family `family` ([`parts`]).
fn family_name(family: Option<&rocksdb::ColumnFamily>) -> &'static str {
    match family {
        Some(_) => quil_forest::REPLICA_CHUNKS_FAMILY,
        None => rocksdb::DEFAULT_COLUMN_FAMILY_NAME,
    }
}

/// Whether `file` holds keys of `[lower, upper)` of `db`: it is of the
/// family of a part of the range ([`parts`]) and spans into that part.
fn file_within(
    db: &quil_forest::CoordinatedDb,
    file: &rocksdb::LiveFile,
    lower: &[u8],
    upper: &[u8],
) -> bool {
    parts(db, lower, upper)
        .into_iter()
        .any(|(family, lower, upper)| {
            file.column_family_name == family_name(family) && file_overlaps(file, lower, upper)
        })
}

/// `key` of `db`, read in its column family ([`family_of`]).
fn get_from(db: &quil_forest::CoordinatedDb, key: &[u8]) -> Result<Option<Vec<u8>>> {
    match family_of(db, key) {
        Some(family) => db.get_cf(family, key),
        None => db.get(key),
    }
    .map_err(|e| QuilError::Store(e.to_string()))
}

/// A raw iterator over `family` of `db` (`None`: the default one).
fn raw_iterator<'a>(
    db: &'a quil_forest::CoordinatedDb,
    family: Option<&rocksdb::ColumnFamily>,
    options: rocksdb::ReadOptions,
) -> rocksdb::DBRawIterator<'a> {
    match family {
        Some(family) => db.raw_iterator_cf_opt(family, options),
        None => db.raw_iterator_opt(options),
    }
}

/// Put `key` in `batch`, in its column family of `db` ([`family_of`]).
fn batch_put(
    db: &quil_forest::CoordinatedDb,
    batch: &mut rocksdb::WriteBatch,
    key: &[u8],
    value: &[u8],
) {
    match family_of(db, key) {
        Some(family) => batch.put_cf(family, key, value),
        None => batch.put(key, value),
    }
}

/// Delete `key` in `batch`, in its column family of `db` ([`family_of`]).
fn batch_delete(db: &quil_forest::CoordinatedDb, batch: &mut rocksdb::WriteBatch, key: &[u8]) {
    match family_of(db, key) {
        Some(family) => batch.delete_cf(family, key),
        None => batch.delete(key),
    }
}

/// Delete `[lower, upper)` of `db` in `batch`, each part in its column
/// family ([`parts`]).
fn batch_delete_range(
    db: &quil_forest::CoordinatedDb,
    batch: &mut rocksdb::WriteBatch,
    lower: &[u8],
    upper: &[u8],
) {
    for (family, lower, upper) in parts(db, lower, upper) {
        match family {
            Some(family) => batch.delete_range_cf(family, lower, upper),
            None => batch.delete_range(lower, upper),
        }
    }
}

/// A disjoint batch keeps to the default column family: a key of `db`'s
/// chunks' family ([`family_of`]) is refused, so the batch stays atomic.
fn refuse_chunk_key(db: &quil_forest::CoordinatedDb, key: &[u8]) -> Result<()> {
    match family_of(db, key) {
        Some(_) => Err(QuilError::Store(
            "a replica chunk's key is kept in its own column family, which a disjoint batch \
             does not write"
                .into(),
        )),
        None => Ok(()),
    }
}

impl store::KvDb for RocksDb {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        get_from(&self.db, key)
    }

    fn get_with(&self, key: &[u8], read: &mut dyn FnMut(&[u8])) -> Result<bool> {
        let value = match family_of(&self.db, key) {
            Some(family) => self.db.get_pinned_cf(family, key),
            None => self.db.get_pinned(key),
        }
        .map_err(|e| QuilError::Store(e.to_string()))?;
        Ok(value.map(|value| read(&value)).is_some())
    }

    fn set(&self, key: &[u8], value: &[u8]) -> Result<()> {
        if family_of(&self.db, key).is_none() {
            return self
                .db
                .put(key, value)
                .map_err(|e| QuilError::Store(e.to_string()));
        }
        let mut batch = rocksdb::WriteBatch::default();
        batch_put(&self.db, &mut batch, key, value);
        self.db
            .write(batch)
            .map_err(|e| QuilError::Store(e.to_string()))
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        if family_of(&self.db, key).is_none() {
            return self
                .db
                .delete(key)
                .map_err(|e| QuilError::Store(e.to_string()));
        }
        let mut batch = rocksdb::WriteBatch::default();
        batch_delete(&self.db, &mut batch, key);
        self.db
            .write(batch)
            .map_err(|e| QuilError::Store(e.to_string()))
    }

    fn new_batch(&self, _indexed: bool) -> Result<Box<dyn store::Transaction>> {
        Ok(Box::new(RocksTransaction::new(self.db.clone())))
    }

    fn new_witness_index_batch(&self) -> Result<Box<dyn store::Transaction>> {
        let batch = quil_forest::DisjointBatch::local_witness_index();
        Ok(Box::new(RocksTransaction {
            db: self.db.clone(),
            batch: std::sync::Mutex::new(TransactionBatch::Disjoint(batch)),
        }))
    }

    fn new_iter(&self, lower: &[u8], upper: &[u8]) -> Result<Box<dyn store::Iterator>> {
        self.make_iter(lower, upper)
    }

    fn write_disjoint(
        &self,
        prefixes: &'static [[u8; 2]],
        mutations: &[store::RecordMutation],
    ) -> Result<()> {
        if mutations.is_empty() {
            return Ok(());
        }
        let store_error = |e: quil_forest::DatabaseCommitError| QuilError::Store(e.to_string());
        let mut batch = quil_forest::DisjointBatch::new(prefixes);
        for mutation in mutations {
            refuse_chunk_key(&self.db, &mutation.key)?;
            match &mutation.value {
                Some(value) => batch.put(&mutation.key, value),
                None => batch.delete(&mutation.key),
            }
            .map_err(store_error)?;
        }
        self.db
            .write_disjoint(batch, &rocksdb::WriteOptions::default())
            .map_err(store_error)
    }

    fn key_page(&self, lower: &[u8], upper: &[u8], limit: usize) -> Result<Vec<Vec<u8>>> {
        if lower >= upper || limit == 0 {
            return Ok(Vec::new());
        }
        let mut keys = Vec::new();
        for (family, lower, upper) in parts(&self.db, lower, upper) {
            let mut options = rocksdb::ReadOptions::default();
            options.set_iterate_upper_bound(upper.to_vec());
            options.fill_cache(false);
            let mut iter = raw_iterator(&self.db, family, options);
            iter.seek(lower);
            while let Some(key) = iter.key().filter(|_| keys.len() < limit) {
                keys.push(key.to_vec());
                iter.next();
            }
            iter.status().map_err(|e| QuilError::Store(e.to_string()))?;
        }
        Ok(keys)
    }

    /// One seek of a bounded iterator, its key copied alone. The blocks it
    /// reads stay out of the block cache.
    fn first_key_in(&self, lower: &[u8], upper: &[u8]) -> Result<Option<Vec<u8>>> {
        if lower >= upper {
            return Ok(None);
        }
        for (family, lower, upper) in parts(&self.db, lower, upper) {
            let mut options = rocksdb::ReadOptions::default();
            options.set_iterate_upper_bound(upper.to_vec());
            options.fill_cache(false);
            let mut iter = raw_iterator(&self.db, family, options);
            iter.seek(lower);
            if let Some(key) = iter.key() {
                return Ok(Some(key.to_vec()));
            }
            iter.status().map_err(|e| QuilError::Store(e.to_string()))?;
        }
        Ok(None)
    }

    fn compact(&self, start: &[u8], end: &[u8], _parallelize: bool) -> Result<()> {
        self.compact_parts(start, end, &rocksdb::CompactOptions::default())
    }

    fn holds_file_of(&self, start: &[u8], end: &[u8], min_file_bytes: u64) -> Result<bool> {
        let files = self
            .db
            .live_files()
            .map_err(|e| QuilError::Store(e.to_string()))?;
        Ok(files.iter().any(|file| {
            file.size as u64 >= min_file_bytes && file_within(&self.db, file, start, end)
        }))
    }

    /// Of the default column family's files: the only ones holding keys on
    /// both sides of a range outside the chunks'.
    fn holds_file_spanning(&self, lower: &[u8], upper: &[u8], min_file_bytes: u64) -> Result<bool> {
        let files = self
            .db
            .live_files()
            .map_err(|e| QuilError::Store(e.to_string()))?;
        Ok(files.iter().any(|file| {
            file.size as u64 >= min_file_bytes
                && file.column_family_name == family_name(None)
                && file.start_key.as_deref().is_some_and(|key| key < lower)
                && file.end_key.as_deref().is_some_and(|key| key >= upper)
        }))
    }

    /// The files' key ranges first, then the memtable: a key flushed in
    /// between is in a file the seek meets, and counts.
    fn may_hold_key(&self, key: &[u8]) -> Result<bool> {
        Ok(self.holds_file_of(key, &[key, &[0]].concat(), 0)? || self.may_find_in_memory(key)?)
    }

    fn live_file_bytes(&self, range: Option<(&[u8], &[u8])>) -> Result<u64> {
        let files = self
            .db
            .live_files()
            .map_err(|e| QuilError::Store(e.to_string()))?;
        Ok(files
            .iter()
            .filter(|file| range.is_none_or(|(start, end)| file_within(&self.db, file, start, end)))
            .map(|file| file.size as u64)
            .sum())
    }

    /// The chunks' column family's blob files, where the store keeps the
    /// chunks apart; else none: a master's blob files hold its large
    /// values ([`MASTER_MIN_BLOB_BYTES`]), which the replica eviction would
    /// count as dead chunks.
    fn blob_file_bytes(&self) -> Result<Option<store::BlobFileBytes>> {
        if chunk_family(&self.db).is_none() {
            return Ok(None);
        }
        let bytes = self
            .db
            .family_file_bytes(quil_forest::REPLICA_CHUNKS_FAMILY)
            .ok_or_else(|| {
                QuilError::Store("the chunks' blob file bytes could not be read".into())
            })?;
        Ok(bytes.live_blob_files())
    }

    fn store_file_bytes(&self) -> Result<u64> {
        Ok(self.file_bytes()?.total())
    }

    /// The compaction runs with the blob garbage collection age cutoff of
    /// the family holding the blob files (the chunks', where the store
    /// keeps them apart) at 1.0, every blob file then counting as old, and
    /// then restores that family's own: [`BLOB_GC_AGE_CUTOFF`] for the
    /// chunks', [`MASTER_BLOB_GC_AGE_CUTOFF`] for the default one, which
    /// only a master's store keeps blob files in. Automatic compactions
    /// meanwhile collect as it does. A failed restore is the error, naming
    /// the option: it stays at 1.0 until the store reopens, every automatic
    /// compaction collecting all the blob files it reads.
    fn compact_collecting_blobs(&self, start: &[u8], end: &[u8]) -> Result<bool> {
        let family = chunk_family(&self.db);
        let own = match family {
            Some(_) => BLOB_GC_AGE_CUTOFF,
            None => MASTER_BLOB_GC_AGE_CUTOFF,
        };
        let set_cutoff = |cutoff: f64| {
            let cutoff = cutoff.to_string();
            let option = [("blob_garbage_collection_age_cutoff", cutoff.as_str())];
            match family {
                Some(family) => self.db.set_options_cf(family, &option),
                None => self.db.set_options(&option),
            }
        };
        set_cutoff(1.0).map_err(|e| QuilError::Store(e.to_string()))?;
        let compacted = self.compact_reclaiming(start, end, 0);
        set_cutoff(own).map_err(|e| {
            QuilError::Store(format!(
                "restoring blob_garbage_collection_age_cutoff to {own} failed: \
                 it stays 1.0 until the node restarts, so every compaction rewrites all the \
                 blob files it reads: {e}"
            ))
        })?;
        compacted
    }

    fn compact_reclaiming(&self, start: &[u8], end: &[u8], min_file_bytes: u64) -> Result<bool> {
        if !self.holds_file_of(start, end, min_file_bytes)? {
            return Ok(false);
        }
        let mut options = rocksdb::CompactOptions::default();
        options.set_exclusive_manual_compaction(false);
        options.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::ForceOptimized);
        self.compact_parts(start, end, &options)?;
        Ok(true)
    }

    fn compact_all(&self) -> Result<()> {
        let failed = |e: quil_forest::DatabaseCommitError| QuilError::Store(e.to_string());
        self.db
            .compact_range::<&[u8], &[u8]>(None, None)
            .map_err(failed)?;
        if let Some(family) = chunk_family(&self.db) {
            self.db
                .compact_range_cf_opt::<&[u8], &[u8]>(
                    family,
                    None,
                    None,
                    &rocksdb::CompactOptions::default(),
                )
                .map_err(failed)?;
        }
        Ok(())
    }

    fn sync_wal(&self) -> Result<()> {
        self.db
            .flush_wal(true)
            .map_err(|e| QuilError::Store(e.to_string()))
    }

    fn close(&self) -> Result<()> {
        Ok(())
    }

    fn delete_range(&self, start: &[u8], end: &[u8]) -> Result<()> {
        let mut batch = rocksdb::WriteBatch::default();
        batch_delete_range(&self.db, &mut batch, start, end);
        self.db
            .write(batch)
            .map_err(|e| QuilError::Store(e.to_string()))
    }

    fn approximate_memory_bytes(&self) -> u64 {
        self.memory_usage().total()
    }

    fn open_snapshots(&self) -> Option<store::OpenSnapshots> {
        Some(self.snapshots())
    }

    fn disk_space(&self) -> Option<store::DiskSpace> {
        let usage = quil_forest::storage_health::fs_usage(self.db.path())?;
        Some(store::DiskSpace {
            total_bytes: usage.total_bytes,
            free_bytes: usage.free_bytes,
        })
    }
}

/// A write batch acting as a transaction.
pub struct RocksTransaction {
    db: quil_forest::CoordinatedDb,
    batch: std::sync::Mutex<TransactionBatch>,
}

enum TransactionBatch {
    General(rocksdb::WriteBatch),
    Disjoint(quil_forest::DisjointBatch),
}

impl RocksTransaction {
    pub(crate) fn new(db: quil_forest::CoordinatedDb) -> Self {
        Self {
            db,
            batch: std::sync::Mutex::new(TransactionBatch::General(rocksdb::WriteBatch::default())),
        }
    }
}

impl store::Transaction for RocksTransaction {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        get_from(&self.db, key)
    }

    fn set(&self, key: &[u8], value: &[u8]) -> Result<()> {
        match &mut *self.batch.lock().unwrap() {
            TransactionBatch::General(batch) => batch_put(&self.db, batch, key, value),
            TransactionBatch::Disjoint(batch) => {
                refuse_chunk_key(&self.db, key)?;
                batch
                    .put(key, value)
                    .map_err(|e| QuilError::Store(e.to_string()))?
            }
        }
        Ok(())
    }

    fn commit(self: Box<Self>) -> Result<()> {
        match self.batch.into_inner().unwrap() {
            TransactionBatch::General(batch) => self.db.write(batch),
            TransactionBatch::Disjoint(batch) => self
                .db
                .write_disjoint(batch, &rocksdb::WriteOptions::default()),
        }
        .map_err(|e| QuilError::Store(e.to_string()))
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        match &mut *self.batch.lock().unwrap() {
            TransactionBatch::General(batch) => batch_delete(&self.db, batch, key),
            TransactionBatch::Disjoint(batch) => {
                refuse_chunk_key(&self.db, key)?;
                batch
                    .delete(key)
                    .map_err(|e| QuilError::Store(e.to_string()))?
            }
        }
        Ok(())
    }

    fn abort(self: Box<Self>) -> Result<()> {
        Ok(())
    }

    fn new_iter(&self, lower: &[u8], upper: &[u8]) -> Result<Box<dyn store::Iterator>> {
        Ok(Box::new(RocksIterator::new(self.db.clone(), lower, upper)))
    }

    fn delete_range(&self, lower: &[u8], upper: &[u8]) -> Result<()> {
        match &mut *self.batch.lock().unwrap() {
            TransactionBatch::General(batch) => batch_delete_range(&self.db, batch, lower, upper),
            TransactionBatch::Disjoint(batch) => batch
                .delete_range(lower, upper)
                .map_err(|e| QuilError::Store(e.to_string()))?,
        }
        Ok(())
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// An owned iterator over `[lower, upper)` of a store, Send + 'static: it
/// holds the DB. Its first positioning opens a RocksDB iterator on each
/// part of the range ([`parts`]), each reading the store as it was then;
/// each step reads one entry, so a caller that stops early or seeks reads
/// no more of the range than it steps over. A read error ends it with a
/// warn line, it reads nothing after, and `close` returns the error.
pub struct RocksIterator {
    lower: Vec<u8>,
    upper: Vec<u8>,
    /// The parts' iterators in key order, opened together on first use;
    /// none once closed or failed. Declared before `db`, and cleared first
    /// by `Drop`, so they drop before the DB they read.
    parts: Vec<PartIterator>,
    /// The first read error: `close` reports it, so a caller that read
    /// to the iterator's end learns the range was cut short.
    failure: Option<String>,
    opened: bool,
    at: Position,
    db: quil_forest::CoordinatedDb,
}

/// The iterator of one part of a [`RocksIterator`]'s range.
struct PartIterator {
    lower: Vec<u8>,
    upper: Vec<u8>,
    family: &'static str,
    iter: rocksdb::DBRawIteratorWithThreadMode<'static, rocksdb::DB>,
}

/// Where a [`RocksIterator`] stands: on an entry of a part, or off either
/// end, where a step back or on reaches the last or first entry.
#[derive(Clone, Copy)]
enum Position {
    Before,
    At(usize),
    After,
}

impl RocksIterator {
    fn new(db: quil_forest::CoordinatedDb, lower: &[u8], upper: &[u8]) -> Self {
        Self {
            lower: lower.to_vec(),
            upper: upper.to_vec(),
            parts: Vec::new(),
            failure: None,
            opened: false,
            at: Position::Before,
            db,
        }
    }

    fn open(&mut self) {
        if self.opened {
            return;
        }
        self.opened = true;
        let opened = parts(&self.db, &self.lower, &self.upper)
            .into_iter()
            .map(|(family, lower, upper)| {
                let mut options = rocksdb::ReadOptions::default();
                options.set_iterate_lower_bound(lower.to_vec());
                options.set_iterate_upper_bound(upper.to_vec());
                let iter = raw_iterator(&self.db, family, options);
                // SAFETY: the iterator reads through the DB, which `db`, a
                // clone of its Arc, keeps open at a stable address and which
                // drops after `parts`; its bounds are in its own options.
                let iter = unsafe {
                    std::mem::transmute::<
                        rocksdb::DBRawIteratorWithThreadMode<'_, rocksdb::DB>,
                        rocksdb::DBRawIteratorWithThreadMode<'static, rocksdb::DB>,
                    >(iter)
                };
                PartIterator {
                    lower: lower.to_vec(),
                    upper: upper.to_vec(),
                    family: family_name(family),
                    iter,
                }
            })
            .collect();
        self.parts = opened;
    }

    /// Stand on the first entry of part `from` or a later one, `place`
    /// positioning each part's iterator, `false` where the part has none.
    fn forward_from(&mut self, from: usize, place: impl Fn(&mut PartIterator) -> bool) -> bool {
        for index in from..self.parts.len() {
            let placed = place(&mut self.parts[index]);
            if !self.healthy(index) {
                return false;
            }
            if placed && self.parts[index].iter.valid() {
                self.at = Position::At(index);
                return true;
            }
        }
        self.at = Position::After;
        false
    }

    /// [`Self::forward_from`] backward: the last entry of a part below
    /// `end`.
    fn backward_below(&mut self, end: usize, place: impl Fn(&mut PartIterator) -> bool) -> bool {
        for index in (0..end.min(self.parts.len())).rev() {
            let placed = place(&mut self.parts[index]);
            if !self.healthy(index) {
                return false;
            }
            if placed && self.parts[index].iter.valid() {
                self.at = Position::At(index);
                return true;
            }
        }
        self.at = Position::Before;
        false
    }

    /// Whether part `index` read without error; else the iterator fails.
    fn healthy(&mut self, index: usize) -> bool {
        let status = self.parts[index].iter.status().map_err(|e| e.to_string());
        #[cfg(any(test, feature = "test-utils"))]
        let status = status.and_then(|()| crate::testing::injected_range_read());
        let Err(error) = status else {
            return true;
        };
        let bounded = |key: &[u8]| hex::encode(&key[..key.len().min(MAX_LOGGED_KEY_BYTES)]);
        tracing::warn!(
            lower = %bounded(&self.lower),
            upper = %bounded(&self.upper),
            family = self.parts[index].family,
            %error,
            "store range read failed: the iterator ends here and reads nothing more, so its \
             caller has fewer entries than the range holds; check the store's disk and \
             RocksDB's LOG in the store directory"
        );
        self.failure.get_or_insert(error);
        self.parts.clear();
        self.at = Position::Before;
        false
    }

    fn part(&self) -> Option<&PartIterator> {
        match self.at {
            Position::At(index) => self.parts.get(index),
            Position::Before | Position::After => None,
        }
    }
}

impl Drop for RocksIterator {
    /// The raw iterators read the DB, so they go before the handle whatever
    /// the order of the fields.
    fn drop(&mut self) {
        self.parts.clear();
    }
}

/// The bytes of a range bound a warn line shows.
const MAX_LOGGED_KEY_BYTES: usize = 48;

impl store::Iterator for RocksIterator {
    fn key(&self) -> &[u8] {
        self.part().and_then(|part| part.iter.key()).unwrap_or(&[])
    }

    fn value(&self) -> &[u8] {
        self.part()
            .and_then(|part| part.iter.value())
            .unwrap_or(&[])
    }

    fn first(&mut self) -> bool {
        self.open();
        self.forward_from(0, |part| {
            part.iter.seek_to_first();
            true
        })
    }

    fn next(&mut self) -> bool {
        self.open();
        match self.at {
            Position::Before => self.first(),
            Position::After => false,
            Position::At(index) => {
                self.parts[index].iter.next();
                if !self.healthy(index) {
                    return false;
                }
                if self.parts[index].iter.valid() {
                    return true;
                }
                self.forward_from(index + 1, |part| {
                    part.iter.seek_to_first();
                    true
                })
            }
        }
    }

    fn prev(&mut self) -> bool {
        self.open();
        match self.at {
            Position::Before => false,
            Position::After => self.last(),
            Position::At(index) => {
                self.parts[index].iter.prev();
                if !self.healthy(index) {
                    return false;
                }
                if self.parts[index].iter.valid() {
                    return true;
                }
                self.backward_below(index, |part| {
                    part.iter.seek_to_last();
                    true
                })
            }
        }
    }

    fn valid(&self) -> bool {
        self.part().is_some()
    }

    fn close(&mut self) -> Result<()> {
        self.opened = true;
        self.parts.clear();
        self.at = Position::Before;
        match &self.failure {
            Some(error) => Err(QuilError::Store(format!(
                "store range read failed: {error}"
            ))),
            None => Ok(()),
        }
    }

    fn seek_ge(&mut self, target: &[u8]) -> bool {
        self.open();
        self.forward_from(0, |part| {
            if target >= part.upper.as_slice() {
                return false;
            }
            part.iter.seek(target.max(part.lower.as_slice()));
            true
        })
    }

    fn seek_lt(&mut self, target: &[u8]) -> bool {
        self.open();
        self.backward_below(self.parts.len(), |part| {
            if target <= part.lower.as_slice() {
                return false;
            }
            if target >= part.upper.as_slice() {
                part.iter.seek_to_last();
                return true;
            }
            part.iter.seek_for_prev(target);
            if part.iter.key() == Some(target) {
                part.iter.prev();
            }
            true
        })
    }

    fn last(&mut self) -> bool {
        self.open();
        self.backward_below(self.parts.len(), |part| {
            part.iter.seek_to_last();
            true
        })
    }
}

#[cfg(test)]
mod compaction_damage_tests {
    use super::*;
    use quil_forest::table_damage::{damage_table_file, table_files};
    use quil_types::store::KvDb;

    const KEYS: u32 = 2_000;

    fn key(n: u32) -> Vec<u8> {
        format!("k{n:06}").into_bytes()
    }

    /// 100 bytes that do not compress, so the first data block starts the
    /// table file.
    fn value(n: u32) -> Vec<u8> {
        let mut state = u64::from(n).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..100)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    /// A store at `dir` whose `k` keys sit in one table file with a damaged
    /// first block, and in a second file overlapping it. It opens without
    /// migrations, whose version key would share that block.
    fn damaged(dir: &Path) -> RocksDb {
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        let store = RocksDb::open_with_options(dir, &options).unwrap();
        for n in 0..KEYS {
            store.inner().put(key(n), value(n)).unwrap();
        }
        store.inner().flush().unwrap();
        drop(store);
        for file in table_files(dir) {
            damage_table_file(&file);
        }
        let store = RocksDb::open_with_options(dir, &options).unwrap();
        for n in (0..KEYS).step_by(7) {
            store.inner().put(key(n), b"new").unwrap();
        }
        store.inner().flush().unwrap();
        store
    }

    /// A reclaiming compaction over a damaged block fails, naming the store
    /// damaged, rather than reporting the range compacted.
    #[test]
    fn a_reclaiming_compaction_over_a_damaged_block_fails_and_tells_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = damaged(dir.path());
        let role = quil_forest::StoreRole::Worker(9_621);
        assert!(store.inner().register_store(role));
        let compacted = KvDb::compact_reclaiming(&store, b"k", b"l", 0);
        assert!(
            compacted.is_err() && quil_forest::storage_health::store_damaged(role),
            "the compaction reports the damaged block: {compacted:?}"
        );
    }

    /// The compactions of an evicted replica in a worker's store, the one at
    /// the default cutoff and the one collecting every blob file, run over
    /// its damaged chunk, which they drop. A damaged chunk of another
    /// replica, moved by the second only, withholds that one.
    #[test]
    fn an_eviction_is_withheld_only_by_a_damaged_chunk_it_moves() {
        use crate::test_damage::{flip_in_blob_file, noise};
        const REPLICAS: u8 = 3;
        let (prefix, _) = crate::replica_store::CHUNK_KEYS;
        let start = |replica: u8| [prefix, &[replica]].concat();
        let chunk = |replica: u8, n: u8| [prefix, &[replica, n]].concat();
        let value = |replica: u8, n: u8| {
            let seed = u64::from(replica) * 100 + u64::from(n) + 1;
            noise(seed, MIN_BLOB_BYTES as usize)
        };
        for (collecting, damaged, runs) in [
            (false, 0, true),
            (true, 0, true),
            (false, REPLICAS - 1, true),
            (true, REPLICAS - 1, false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let open =
                || RocksDb::open_counted(dir.path(), crate::write_stats::StoreClass::Workers);
            let store = open().unwrap();
            for replica in 0..REPLICAS {
                for n in 0..4 {
                    store.set(&chunk(replica, n), &value(replica, n)).unwrap();
                }
                store.inner().flush().unwrap();
            }
            let end = start(REPLICAS);
            assert!(KvDb::compact_reclaiming(&store, &start(0), &end, 0).unwrap());
            drop(store);
            flip_in_blob_file(dir.path(), &value(damaged, 2));

            let store = open().unwrap();
            store.delete_range(&start(0), &start(1)).unwrap();
            store.inner().flush().unwrap();
            let compacted = if collecting {
                KvDb::compact_collecting_blobs(&store, &start(0), &start(1))
            } else {
                KvDb::compact_reclaiming(&store, &start(0), &start(1), 0)
            };
            assert_eq!(
                compacted.as_ref().ok(),
                runs.then_some(&true),
                "collecting {collecting}, replica {damaged} damaged: {compacted:?}"
            );
            store
                .set(&chunk(0, 0), &value(0, 0))
                .expect("the store still writes");
            assert_eq!(store.get(&chunk(1, 1)).unwrap(), Some(value(1, 1)));
        }
    }

    /// A store of `class` at `dir` with values in blob files, the first
    /// deleted, and one the compaction keeps damaged if `damaged`; the
    /// result of a compaction of them all collecting every blob file.
    fn collected(
        dir: &Path,
        class: crate::write_stats::StoreClass,
        damaged: bool,
    ) -> (RocksDb, Result<bool>) {
        use crate::test_damage::{flip_in_blob_file, noise};
        let (start, end) = crate::replica_store::CHUNK_KEYS;
        let chunk = |n: u8| [start, &[n]].concat();
        let value = |n: u8| noise(u64::from(n) + 1, MIN_BLOB_BYTES as usize);
        let store = RocksDb::open_counted(dir, class).unwrap();
        for n in 0..4 {
            store.set(&chunk(n), &value(n)).unwrap();
        }
        store.inner().flush().unwrap();
        store.delete(&chunk(0)).unwrap();
        store.inner().flush().unwrap();
        if damaged {
            flip_in_blob_file(dir, &value(2));
        }
        let compacted = KvDb::compact_collecting_blobs(&store, start, end);
        (store, compacted)
    }

    /// The stores that keep blob files, the family that does, and the age
    /// cutoff it opens with.
    const COLLECTED: [(crate::write_stats::StoreClass, &str, f64); 2] = [
        (
            crate::write_stats::StoreClass::Master,
            rocksdb::DEFAULT_COLUMN_FAMILY_NAME,
            0.0,
        ),
        (
            crate::write_stats::StoreClass::Workers,
            quil_forest::REPLICA_CHUNKS_FAMILY,
            0.25,
        ),
    ];

    /// A compaction collecting every blob file leaves the family the age
    /// cutoff it had: a master's 0, or its later compactions move the live
    /// request bodies, a worker's chunks theirs.
    #[test]
    fn a_collecting_compaction_restores_its_familys_own_cutoff() {
        use crate::test_damage::blob_age_cutoff;
        for (class, family, own) in COLLECTED {
            let dir = tempfile::tempdir().unwrap();
            drop(RocksDb::open_counted(dir.path(), class).unwrap());
            assert_eq!(blob_age_cutoff(dir.path(), family), own, "{family} opens");
            let (_store, compacted) = collected(dir.path(), class, false);
            assert!(matches!(compacted, Ok(true)), "{family}: {compacted:?}");
            let left = blob_age_cutoff(dir.path(), family);
            assert_eq!(left, own, "CUTOFF-NOT-RESTORED in {family}");
        }
    }

    /// So does one that meets a damaged value and fails.
    #[test]
    fn a_failed_collecting_compaction_restores_the_cutoff_too() {
        use crate::test_damage::blob_age_cutoff;
        for (class, family, own) in COLLECTED {
            let dir = tempfile::tempdir().unwrap();
            let (store, compacted) = collected(dir.path(), class, true);
            assert!(compacted.is_err(), "{family}: the damaged value is met");
            let left = blob_age_cutoff(dir.path(), family);
            assert_eq!(left, own, "CUTOFF-LEFT-RAISED in {family}");
            store.set(b"probe", b"1").expect("the store still writes");
        }
    }

    /// An old worker store whose replica chunks share a table file with a
    /// damaged block of another record opens: the chunks move into their
    /// column family, and only the space they took is not freed.
    #[test]
    fn a_chunk_move_whose_compaction_is_skipped_still_opens_the_store() {
        use crate::test_damage::{flip_in_table, noise};
        let dir = tempfile::tempdir().unwrap();
        let (start, _) = crate::replica_store::CHUNK_KEYS;
        let chunk = |n: u8| [start, &[n]].concat();
        // Just below the chunks: in their file, moved by nothing. A seek to
        // the first chunk may read the block before it, so that one is sound.
        let mut below = start.to_vec();
        *below.last_mut().unwrap() -= 1;
        let old = rocksdb::DB::open(&RocksDb::store_options(8 << 20), dir.path()).unwrap();
        old.put([&below[..], &[0x01]].concat(), noise(77, 8_192))
            .unwrap();
        old.put([&below[..], &[0xff]].concat(), noise(78, 8_192))
            .unwrap();
        for n in 0..8 {
            old.put(chunk(n), noise(u64::from(n) + 1, 16_384)).unwrap();
        }
        old.flush().unwrap();
        drop(old);
        flip_in_table(dir.path(), &noise(77, 8_192));

        let store = RocksDb::open_counted(dir.path(), crate::write_stats::StoreClass::Workers)
            .expect("the store opens once its chunks are moved");

        let db = store.inner();
        let family = chunk_family(&db).expect("the chunks' column family");
        for n in 0..8 {
            assert_eq!(
                db.get_cf(family, chunk(n)).unwrap(),
                Some(noise(u64::from(n) + 1, 16_384)),
                "chunk {n} moved"
            );
            assert_eq!(
                db.get(chunk(n)).unwrap(),
                None,
                "chunk {n} left its old place"
            );
        }
        db.put(b"probe", b"1").expect("the store writes");
    }
}

#[cfg(test)]
mod first_key_tests {
    use super::*;
    use quil_types::store::KvDb;

    #[test]
    fn disjoint_batch_rejects_an_outside_key_without_partial_writes() {
        let rocks = RocksDb::open_in_memory().unwrap();
        let db: &dyn KvDb = &rocks;
        let before = rocks.inner().latest_sequence_number();
        let result = db.write_disjoint(
            &[[0x0e, 1]],
            &[
                store::RecordMutation {
                    key: vec![0x0e, 1, 7],
                    value: Some(vec![1]),
                },
                store::RecordMutation {
                    key: vec![0, 0],
                    value: None,
                },
            ],
        );
        assert!(result.is_err());
        assert_eq!(rocks.inner().latest_sequence_number(), before);
        assert!(db.get(&[0x0e, 1, 7]).unwrap().is_none());
        db.write_disjoint(&[[0x0e, 1]], &[]).unwrap();
        assert_eq!(rocks.inner().latest_sequence_number(), before);
    }

    #[test]
    fn key_pages_are_bounded_ordered_and_skip_deleted_ranges() {
        let rocks = RocksDb::open_in_memory().unwrap();
        let db: &dyn KvDb = &rocks;
        for key in [b"a1", b"a2", b"a3", b"b1"] {
            db.set(key, &[7; 1024]).unwrap();
        }
        db.delete_range(b"a2", b"a3").unwrap();
        assert_eq!(db.key_page(b"a", b"b", 1).unwrap(), vec![b"a1".to_vec()]);
        assert_eq!(db.key_page(b"a1\0", b"b", 2).unwrap(), vec![b"a3".to_vec()]);
        assert!(db.key_page(b"a", b"b", 0).unwrap().is_empty());
        assert!(db.key_page(b"b", b"a", 2).unwrap().is_empty());
    }

    #[test]
    fn prefix_batch_checks_full_keys_and_both_range_endpoints() {
        let db = RocksDb::open_in_memory().unwrap();
        let batch = db.new_witness_index_batch().unwrap();
        let a = [store::LOCAL_WITNESS_INDEX_PREFIX, b"a"].concat();
        let z = [store::LOCAL_WITNESS_INDEX_PREFIX, b"z"].concat();
        batch.set(&a, b"staged").unwrap();
        assert!(batch.set(b"quil/other/b", b"no").is_err());
        assert!(batch.delete(b"quil/local/qct3-witness/v2/a").is_err());
        assert!(batch.delete_range(&a, b"quil/u").is_err());
        assert!(batch.delete_range(b"quil/global/", &z).is_err());
        assert!(batch.delete_range(&z, &a).is_err());
        batch.abort().unwrap();
        assert!(db.get(&a).unwrap().is_none());
        assert!(db.get(b"quil/other/b").unwrap().is_none());
    }

    /// A range's first key is its first live one: keys a range deletion
    /// hides are stepped over, and a key at the range's end is past it.
    #[test]
    fn first_key_in_finds_the_first_live_key_within_its_bounds() {
        let rocks = RocksDb::open_in_memory().unwrap();
        let db: &dyn KvDb = &rocks;
        for key in [b"a1", b"b1", b"b2", b"b3", b"c1"] {
            db.set(key, &[7; 64]).unwrap();
        }
        db.delete_range(b"b1", b"b3").unwrap();
        let first = |lower: &[u8], upper: &[u8]| db.first_key_in(lower, upper).unwrap();
        assert_eq!(
            first(b"b", b"c"),
            Some(b"b3".to_vec()),
            "PROBE-HIDDEN: the first key of b.. is b3, b1 and b2 deleted"
        );
        assert_eq!(
            first(b"a2", b"b3"),
            None,
            "PROBE-BOUND: a2..b3 holds no live key; b3 is its end"
        );
        assert_eq!(first(b"a", b"z"), Some(b"a1".to_vec()));
        assert_eq!(first(b"c", b"b"), None, "an empty range holds no key");
    }

    /// A key counts as held in the memtable and in a table file, also to the
    /// memtable's check alone, as when a flush falls between the two checks;
    /// one that neither a file spans nor the memtable holds does not.
    #[test]
    fn a_key_flushed_between_the_checks_still_counts_as_held() {
        let dir = tempfile::tempdir().unwrap();
        let rocks = RocksDb::open(dir.path()).unwrap();
        // What opening wrote, in a file of its own.
        rocks.inner().flush().unwrap();
        let db: &dyn KvDb = &rocks;
        db.set(b"b", &[7; 64]).unwrap();
        assert!(db.may_hold_key(b"b").unwrap(), "in the memtable");
        assert!(!db.may_hold_key(b"b\0").unwrap(), "just past it");
        rocks.inner().flush().unwrap();
        assert!(
            rocks.may_find_in_memory(b"b").unwrap(),
            "HELD-FLUSHED: a key flushed after the files were checked is missed"
        );
        assert!(db.may_hold_key(b"b").unwrap(), "in a table file");
        db.set(b"a", b"small").unwrap();
        assert!(
            db.may_hold_key(b"a").unwrap(),
            "in the memtable, before a file whose blocks are not cached"
        );
    }
}

#[cfg(test)]
#[path = "rocks_iterator_tests.rs"]
mod rocks_iterator_tests;

#[cfg(test)]
#[path = "chunk_move_space_tests.rs"]
mod chunk_move_space_tests;

#[cfg(test)]
#[path = "master_blob_tests.rs"]
mod master_blob_tests;

#[cfg(test)]
#[path = "log_file_tests.rs"]
mod log_file_tests;
