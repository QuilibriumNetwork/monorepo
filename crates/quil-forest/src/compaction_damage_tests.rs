//! A range compaction over a damaged block: the read before it meets the
//! block and skips it, and where it runs, the binding drops its status, so
//! the store's helper reads the failure and reports it.
//!
//! The results are read through `Debug`, so these tests also build where a
//! compaction returned nothing, as the failing run on the base shows.

use std::sync::{Arc, Mutex};

use crate::storage_health::{store_damaged, StoreRole};
use crate::table_damage::{key, overlapped_store as store, tombstoned_store, TOMBSTONED};

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logged<T>(run: impl FnOnce() -> T) -> (T, String) {
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let out = tracing::subscriber::with_default(subscriber, run);
    let bytes = lines.0.lock().unwrap().clone();
    (out, String::from_utf8(bytes).unwrap())
}

/// The read before the compaction meets the damaged block, so the
/// compaction does not start: it returns RocksDB's cause, tells the damaged
/// block once as the store's, the store still writes, and no later one
/// starts while the store counts as damaged.
#[test]
fn a_compaction_over_a_damaged_block_is_skipped_and_reports_it() {
    let dir = tempfile::tempdir().unwrap();
    let db = store(dir.path(), true);
    let role = StoreRole::Worker(7_101);
    assert!(db.register_store(role));
    let (compacted, lines) =
        logged(|| format!("{:?}", db.compact_range::<&[u8], &[u8]>(None, None)));
    assert!(
        lines.contains("store block damaged")
            && lines.contains("the range compaction met a block of the worker 7101 store's files"),
        "the damage is told: {lines}"
    );
    assert!(
        store_damaged(role) && db.damage_known(),
        "the store counts as damaged"
    );
    db.put(key(1), b"after")
        .expect("the store still writes after the skipped compaction");
    assert!(
        compacted.starts_with("Err(CompactionSkipped(") && compacted.contains("Corruption"),
        "the compaction is skipped with RocksDB's cause: {compacted}"
    );
    let (again, lines) = logged(|| format!("{:?}", db.compact_range::<&[u8], &[u8]>(None, None)));
    assert!(
        again == "Err(CompactionWithheld)" && lines.is_empty(),
        "no compaction starts once damage is known: {again} {lines}"
    );
}

/// A damaged block under a range tombstone: a read honouring the tombstone
/// seeks past the block once it reaches the tombstone, the compaction
/// still reads it. The read before the compaction meets it too, so the
/// compaction is skipped with RocksDB's cause and the store still writes.
#[test]
fn a_compaction_over_a_damaged_block_under_a_range_tombstone_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let db = tombstoned_store(dir.path());
    let role = StoreRole::Worker(7_103);
    assert!(db.register_store(role));
    let (compacted, lines) =
        logged(|| format!("{:?}", db.compact_range::<&[u8], &[u8]>(None, None)));
    assert!(
        db.put(key(TOMBSTONED.start), b"after").is_ok(),
        "the store still writes after the compaction: {compacted} {lines}"
    );
    assert!(
        compacted.starts_with("Err(CompactionSkipped(") && compacted.contains("Corruption"),
        "the compaction is skipped with RocksDB's cause: {compacted}"
    );
    assert!(store_damaged(role), "the store counts as damaged: {lines}");
}

/// A compaction that reads the damaged block, the read before it left
/// out, returns RocksDB's cause, which stopped every later write: why its
/// files are read first.
#[test]
fn a_compaction_that_reads_a_damaged_block_returns_its_cause() {
    let dir = tempfile::tempdir().unwrap();
    let db = store(dir.path(), true);
    let compacted = super::compact_unread(
        &db.0.db,
        None,
        None,
        None,
        &rocksdb::CompactOptions::default(),
    );
    assert!(
        compacted
            .as_ref()
            .is_err_and(|cause| cause.contains("Corruption")),
        "the compaction returns RocksDB's cause: {compacted:?}"
    );
    let write = db.0.db.put(key(1), b"after");
    assert!(write.is_err(), "RocksDB stopped the store's writes");
}

/// A store keeping values of 1 KiB and more in blob files, which every
/// compaction moves to new ones.
fn blob_options() -> rocksdb::Options {
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    options.set_disable_auto_compactions(true);
    options.set_enable_blob_files(true);
    options.set_min_blob_size(1 << 10);
    options.set_enable_blob_gc(true);
    options.set_blob_gc_age_cutoff(1.0);
    options
}

/// The read before a compaction goes once over each table file of a family
/// with blob files, checking its blocks and its blob values together.
#[cfg(target_os = "linux")]
#[test]
fn a_read_over_a_family_with_blob_files_takes_each_file_once() {
    use super::compaction_bound_tests::{noise, thread_read_bytes};
    use super::compaction_read::read_compaction_files;
    let dir = tempfile::tempdir().unwrap();
    let db = rocksdb::DB::open(&blob_options(), dir.path()).unwrap();
    for half in 0..2 {
        for n in (half..16_000).step_by(2) {
            let len = if n < 4 { 4 << 10 } else { 512 };
            db.put(key(n), noise(n, len)).unwrap();
        }
        db.flush().unwrap();
    }
    let blobs = db.property_int_value("rocksdb.num-blob-files").unwrap();
    assert_eq!(blobs, Some(2), "the family has blob files");
    let files = db.live_files().unwrap();
    let tables: u64 = files.iter().map(|file| file.size as u64).sum();
    let before = thread_read_bytes();
    let taken = read_compaction_files(&db, None, Some("default"), None, None).unwrap();
    let read = thread_read_bytes() - before;
    assert_eq!(taken.len(), files.len(), "every table file is read");
    assert!(
        read >= tables && read < tables + tables / 2,
        "read {read} bytes of tables of {tables}, each once"
    );
}

/// A damaged value in a blob file, which the compaction would move to a new
/// one, is met by the read before it: the store still writes.
#[test]
fn a_compaction_over_a_damaged_blob_value_is_skipped() {
    for damaged in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let options = blob_options();
        let db = rocksdb::DB::open(&options, dir.path()).unwrap();
        // Two files over the same keys: RocksDB would only move one alone.
        for half in 0..2u8 {
            for n in (half..20).step_by(2) {
                db.put(key(u32::from(n)), [n; 4 << 10]).unwrap();
            }
            db.flush().unwrap();
        }
        drop(db);
        if damaged {
            let value = [4u8; 4 << 10];
            let holds = |bytes: &[u8]| bytes.windows(value.len()).position(|at| at == value);
            let (path, mut bytes, at) = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "blob"))
                .find_map(|path| {
                    let bytes = std::fs::read(&path).unwrap();
                    holds(&bytes).map(|at| (path, bytes, at))
                })
                .expect("the blob file holding the value");
            bytes[at] ^= 0xff;
            std::fs::write(path, bytes).unwrap();
        }
        let db = rocksdb::DB::open(&options, dir.path()).unwrap();
        let compacted = super::compact_range_checked::<&[u8], &[u8]>(
            &db,
            None,
            None,
            None,
            &rocksdb::CompactOptions::default(),
        );
        db.put(key(1), b"after")
            .expect("the store still writes after a damaged blob value");
        match compacted {
            Ok(()) => assert!(!damaged, "the damaged value is met"),
            Err(super::RangeCompactionError::Unread(cause)) => {
                assert!(damaged && cause.contains("Corruption"), "{cause}");
            }
            Err(error) => panic!("no compaction starts over the value: {error}"),
        }
    }
}

/// A damaged table block in a family with blob files, under a range
/// tombstone of a later file, is met by the read before the compaction: the
/// store still writes.
#[test]
fn a_compaction_over_a_damaged_block_beside_blob_values_is_skipped() {
    use super::compaction_bound_tests::noise;
    let dir = tempfile::tempdir().unwrap();
    let options = blob_options();
    let db = rocksdb::DB::open(&options, dir.path()).unwrap();
    for n in 0..200 {
        let len = if n < 4 { 4 << 10 } else { 512 };
        db.put(key(n), noise(n, len)).unwrap();
    }
    db.flush().unwrap();
    let mut batch = rocksdb::WriteBatch::default();
    batch.delete_range(key(50), key(150));
    db.write(batch).unwrap();
    db.put(key(0), b"later").unwrap();
    db.flush().unwrap();
    drop(db);
    let value = noise(100, 512);
    let (path, mut bytes, at) = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "sst"))
        .find_map(|path| {
            let bytes = std::fs::read(&path).unwrap();
            let at = bytes.windows(value.len()).position(|at| at == value)?;
            Some((path, bytes, at))
        })
        .expect("the table file holding the value");
    bytes[at] ^= 0xff;
    std::fs::write(path, bytes).unwrap();
    let db = rocksdb::DB::open(&options, dir.path()).unwrap();
    let blobs = db.property_int_value("rocksdb.num-blob-files").unwrap();
    assert_eq!(blobs, Some(1), "the family has a blob file");
    let compacted = super::compact_range_checked::<&[u8], &[u8]>(
        &db,
        None,
        None,
        None,
        &rocksdb::CompactOptions::default(),
    );
    db.put(key(1), b"after")
        .expect("the store still writes after a damaged block beside blob values");
    match compacted {
        Err(super::RangeCompactionError::Unread(cause)) => {
            assert!(cause.contains("Corruption"), "{cause}");
        }
        other => panic!("the damaged block is met: {:?}", other.is_ok()),
    }
}

/// Wait until RocksDB has no compaction running or due in `db`, then let it
/// start none by itself.
fn settle(db: &rocksdb::DB) {
    let busy = || {
        [
            "rocksdb.compaction-pending",
            "rocksdb.num-running-compactions",
        ]
        .iter()
        .any(|name| db.property_int_value(*name).unwrap() != Some(0))
    };
    while busy() {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    db.set_options(&[("disable_auto_compactions", "true")])
        .unwrap();
    while db
        .property_int_value("rocksdb.num-running-compactions")
        .unwrap()
        != Some(0)
    {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// How many stores [`a_compaction_rewrites_no_file_the_read_before_it_left_out`]
/// makes in memory. An earlier read left out a file in 19 of 2,816 stores;
/// at that rate this many let it pass about one run in a thousand.
const LAYOUTS: u64 = 1024;
/// How many it makes on a disk, where a store waits for seconds on syncs.
const LAYOUTS_ON_DISK: u64 = 64;
/// How many it makes at a time.
const AT_ONCE: usize = 8;

/// What the compactions over one store reached.
#[derive(Default)]
struct Reached {
    /// Compactions that rewrote a file.
    rewrote: usize,
    /// Compactions the read before took less than every file for.
    narrower: usize,
    /// The most levels with files.
    levels: usize,
}

/// Compact six ranges of a store of runs of keys, keys spread wide and
/// range tombstones, which RocksDB compacted down several levels by itself;
/// the error tells the files first rewritten that the read before left out,
/// and the levels then.
fn compact_a_layout(seed: u64, dir: &std::path::Path) -> Result<Reached, String> {
    const SPAN: u32 = 20_000;
    let mut reached = Reached::default();
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut random = move |below: u32| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as u32 % below
    };
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    options.set_compression_type(rocksdb::DBCompressionType::None);
    options.set_level_zero_file_num_compaction_trigger(2);
    options.set_target_file_size_base(8 << 10);
    options.set_max_bytes_for_level_base(16 << 10);
    options.set_max_bytes_for_level_multiplier(4.0);
    options.set_max_compaction_bytes(32 << 10);
    // What a log and a manifest reserve follows these, by default 70 MB and
    // 4 MB a store, more than a small memory file system has.
    options.set_write_buffer_size(128 << 10);
    options.set_manifest_preallocation_size(64 << 10);
    let db = rocksdb::DB::open(&options, dir).unwrap();
    let mut write = |db: &rocksdb::DB, kind: u32| {
        let at = random(SPAN);
        let mut batch = rocksdb::WriteBatch::default();
        match kind {
            0 => batch.delete_range(key(at), key(at + 1 + random(SPAN / 4))),
            1 | 2 => {
                for n in (at % 499..SPAN).step_by(499) {
                    batch.put(key(n), [n as u8; 40]);
                }
            }
            _ => {
                for n in at..at + 400 {
                    batch.put(key(n), [n as u8; 100]);
                }
            }
        }
        db.write(batch).unwrap();
        db.flush().unwrap();
        random(8)
    };
    let mut kind = 7;
    for _ in 0..30 {
        kind = write(&db, kind);
    }
    settle(&db);
    for round in 0..6 {
        // A file at level 0, wide or a tombstone in turn.
        kind = write(&db, round % 2);
        let at = 2_000 * (round + kind);
        let start = (kind != 1).then(|| key(at));
        let end = (kind != 2).then(|| key(at + 1 + 40 * kind * kind));
        let (start, end) = (start.as_deref(), end.as_deref());
        let mut options = rocksdb::CompactOptions::default();
        options.set_bottommost_level_compaction(match round % 3 {
            0 => rocksdb::BottommostLevelCompaction::Force,
            1 => rocksdb::BottommostLevelCompaction::ForceOptimized,
            _ => rocksdb::BottommostLevelCompaction::IfHaveCompactionFilter,
        });
        let before = db.live_files().unwrap();
        let read =
            super::compaction_read::read_compaction_files(&db, None, Some("default"), start, end)
                .unwrap();
        super::compact_unread(&db, None, start, end, &options).unwrap();
        let after = db.live_files().unwrap();
        let gone: Vec<_> = before
            .iter()
            .filter(|file| after.iter().all(|left| left.name != file.name))
            .collect();
        let missed: Vec<_> = gone
            .iter()
            .filter(|file| !read.contains(&file.name))
            .map(|file| (file.level, &file.name, file.size))
            .collect();
        if !missed.is_empty() {
            let text = |key: Option<&[u8]>| {
                key.map_or_else(
                    || "-".into(),
                    |key| String::from_utf8_lossy(key).into_owned(),
                )
            };
            let mut files: Vec<_> = before
                .iter()
                .map(|file| {
                    let taken = read.contains(&file.name);
                    let first = text(file.start_key.as_deref());
                    let last = text(file.end_key.as_deref());
                    format!(
                        "L{} {} {}B {first}..={last} read={taken}",
                        file.level, file.name, file.size
                    )
                })
                .collect();
            files.sort();
            return Err(format!(
                "seed {seed} round {round}: {missed:?} rewritten by a compaction of \
                     {}..={} over\n{}",
                text(start),
                text(end),
                files.join("\n")
            ));
        }
        reached.rewrote += usize::from(!gone.is_empty());
        reached.narrower += usize::from(read.len() < before.len());
        let mut levels: Vec<_> = before.iter().map(|file| file.level).collect();
        levels.sort_unstable();
        levels.dedup();
        reached.levels = reached.levels.max(levels.len());
    }
    Ok(reached)
}

/// Every table file a compaction rewrites is one the read before it took
/// in, whatever the levels' shape. A file it only moves to another level
/// keeps its name and is not read. When RocksDB compacts by itself is not
/// fixed, so a seed does not give the same levels twice: only the number of
/// stores makes a rare shape likely.
#[test]
fn a_compaction_rewrites_no_file_the_read_before_it_left_out() {
    let memory = tempfile::tempdir_in("/dev/shm");
    let layouts = if memory.is_ok() {
        LAYOUTS
    } else {
        LAYOUTS_ON_DISK
    };
    let dir = memory.unwrap_or_else(|_| tempfile::tempdir().unwrap());
    let next = std::sync::atomic::AtomicU64::new(1);
    let results = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..AT_ONCE {
            scope.spawn(|| loop {
                let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if seed > layouts {
                    break;
                }
                let store = tempfile::tempdir_in(dir.path()).unwrap();
                let result = compact_a_layout(seed, store.path());
                results.lock().unwrap().push(result);
            });
        }
    });
    let (mut rewrote, mut narrower, mut levels) = (0, 0, 0);
    let mut missed = Vec::new();
    for result in results.into_inner().unwrap() {
        match result {
            Ok(reached) => {
                rewrote += reached.rewrote;
                narrower += reached.narrower;
                levels = levels.max(reached.levels);
            }
            Err(layout) => missed.push(layout),
        }
    }
    println!("REWROTE {rewrote} NARROWER {narrower} LEVELS {levels}");
    assert!(
        missed.is_empty(),
        "UNREAD-REWRITE in {} of {layouts} stores, the first: {}",
        missed.len(),
        missed[0]
    );
    let enough = 2 * layouts as usize;
    assert!(
        rewrote > enough && narrower > enough && levels >= 4,
        "the stores reach the cases: {rewrote} rewrote, {narrower} read less than all, \
         {levels} levels"
    );
}

/// A compaction of a sound store succeeds without a line.
#[test]
fn a_compaction_of_a_sound_store_succeeds_quietly() {
    let dir = tempfile::tempdir().unwrap();
    let db = store(dir.path(), false);
    let role = StoreRole::Worker(7_102);
    assert!(db.register_store(role));
    let (compacted, lines) =
        logged(|| format!("{:?}", db.compact_range::<&[u8], &[u8]>(None, None)));
    assert!(
        compacted == "Ok(())" && lines.is_empty(),
        "{compacted} {lines}"
    );
    assert!(!store_damaged(role));
    assert_eq!(db.get(key(1)).unwrap().unwrap(), vec![1u8; 100]);
}
