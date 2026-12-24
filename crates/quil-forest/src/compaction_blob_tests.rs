//! Which values in blob files the read before a range compaction checks:
//! those the compaction moves to new ones, not those it drops or leaves.

use std::path::Path;

use rocksdb::DB;

use super::compaction_bound_tests::noise;
use crate::table_damage::key;

/// How many replicas a store of [`replicas`] holds, each in a blob file of
/// its own, the first in the oldest.
const REPLICAS: u32 = 8;
/// The chunks of a replica, and the bytes of each.
const CHUNKS: u32 = 10;
const CHUNK: usize = 64 << 10;
/// The age cutoff a store has by default, under which a compaction moves
/// the values of the oldest quarter of the blob files, and the one that
/// moves them all. A master's store has [`NONE`], which moves none.
const NONE: f64 = 0.0;
const QUARTER: f64 = 0.25;
const ALL: f64 = 1.0;

fn chunk(replica: u32, n: u32) -> Vec<u8> {
    noise(replica * CHUNKS + n, CHUNK)
}

fn blob_options(cutoff: f64) -> rocksdb::Options {
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    options.set_disable_auto_compactions(true);
    options.set_enable_blob_files(true);
    options.set_min_blob_size(1 << 10);
    options.set_enable_blob_gc(true);
    options.set_blob_gc_age_cutoff(cutoff);
    options
}

/// Flip a byte of `value`, which one blob file under `dir` holds once.
fn damage_value(dir: &Path, value: &[u8]) {
    let mut damaged = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "blob") {
            continue;
        }
        let mut bytes = std::fs::read(&path).unwrap();
        let Some(at) = bytes.windows(value.len()).position(|at| at == value) else {
            continue;
        };
        bytes[at] ^= 0xff;
        std::fs::write(&path, bytes).unwrap();
        damaged += 1;
    }
    assert_eq!(damaged, 1, "the value is in one blob file");
}

/// A store at `dir` of [`REPLICAS`] replicas, their chunks' entries in one
/// table file at the last level, the chunk `damaged` then damaged.
fn replicas(dir: &Path, cutoff: f64, damaged: Option<(u32, u32)>) -> DB {
    let mut options = blob_options(cutoff);
    options.set_enable_blob_gc(false);
    let db = DB::open(&options, dir).unwrap();
    for replica in 0..REPLICAS {
        for n in 0..CHUNKS {
            db.put(key(replica * CHUNKS + n), chunk(replica, n))
                .unwrap();
        }
        db.flush().unwrap();
    }
    super::compact_unread(&db, None, None, None, &reclaiming()).unwrap();
    drop(db);
    if let Some((replica, n)) = damaged {
        damage_value(dir, &chunk(replica, n));
    }
    let db = DB::open(&blob_options(cutoff), dir).unwrap();
    let blobs = db.property_int_value("rocksdb.num-blob-files").unwrap();
    assert_eq!(blobs, Some(u64::from(REPLICAS)), "a blob file each");
    assert_eq!(db.live_files().unwrap().len(), 1, "one table file");
    db
}

/// The options an eviction compacts with.
fn reclaiming() -> rocksdb::CompactOptions {
    let mut options = rocksdb::CompactOptions::default();
    options.set_exclusive_manual_compaction(false);
    options.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::ForceOptimized);
    options
}

/// The keys of the first replica, `[start, end)`.
fn first() -> (Vec<u8>, Vec<u8>) {
    (key(0), key(CHUNKS))
}

/// Delete the first replica, as an eviction does, and write that out.
fn evict(db: &DB) {
    let (start, end) = first();
    let mut batch = rocksdb::WriteBatch::default();
    batch.delete_range(start, end);
    db.write(batch).unwrap();
    db.flush().unwrap();
}

fn compact_checked(db: &DB) -> Result<(), super::RangeCompactionError> {
    let (start, end) = first();
    super::compact_range_checked(db, None, Some(start), Some(end), &reclaiming())
}

/// A damaged value of an evicted replica: the compaction drops it unread,
/// so RocksDB alone compacts the store and it still writes. The read before
/// the compaction must not withhold it.
#[test]
fn an_eviction_drops_a_damaged_value() {
    for cutoff in [NONE, QUARTER, ALL] {
        let dir = tempfile::tempdir().unwrap();
        let db = replicas(dir.path(), cutoff, Some((0, 4)));
        evict(&db);
        let (start, end) = first();
        let alone = super::compact_unread(&db, None, Some(&start), Some(&end), &reclaiming());
        let write = db.put(key(0), b"after");
        println!("ALONE cutoff {cutoff}: {alone:?}, a write after: {write:?}");
        assert!(alone.is_ok() && write.is_ok(), "RocksDB alone drops it");

        let dir = tempfile::tempdir().unwrap();
        let db = replicas(dir.path(), cutoff, Some((0, 4)));
        evict(&db);
        let compacted = compact_checked(&db).map_err(|error| error.to_string());
        println!("CHECKED cutoff {cutoff}: {compacted:?}");
        assert_eq!(compacted, Ok(()), "cutoff {cutoff}: the eviction compacts");
        db.put(key(0), b"after").expect("the store still writes");
        for replica in 1..REPLICAS {
            for n in 0..CHUNKS {
                assert_eq!(
                    db.get(key(replica * CHUNKS + n)).unwrap(),
                    Some(chunk(replica, n)),
                    "the other replicas are kept"
                );
            }
        }
    }
}

/// A damaged value the compaction keeps and moves is met before it starts:
/// one beside the evicted replica, in a blob file its cutoff makes old. One
/// in a younger file stays where it is, so the eviction compacts.
#[test]
fn a_damaged_value_the_eviction_moves_withholds_it() {
    for (cutoff, replica, moved) in [
        (NONE, 1, false),
        (QUARTER, 1, true),
        (QUARTER, REPLICAS - 1, false),
        (ALL, REPLICAS - 1, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let db = replicas(dir.path(), cutoff, Some((replica, 4)));
        evict(&db);
        let compacted = compact_checked(&db);
        db.put(key(0), b"after").expect("the store still writes");
        match compacted {
            Ok(()) => assert!(!moved, "cutoff {cutoff}, replica {replica}: not met"),
            Err(super::RangeCompactionError::Unread(cause)) => {
                assert!(moved && cause.contains("Corruption"), "{cause}");
            }
            Err(error) => panic!("the compaction started over the value: {error}"),
        }
        if moved {
            // Why such a value is read first: RocksDB alone meets it and
            // stops the store's writes.
            let (start, end) = first();
            let alone = super::compact_unread(&db, None, Some(&start), Some(&end), &reclaiming());
            let write = db.put(key(0), b"after");
            println!(
                "ALONE cutoff {cutoff}, replica {replica}: {alone:?}, a write after: {write:?}"
            );
            assert!(alone.is_err() && write.is_err(), "RocksDB alone meets it");
        }
    }
}

/// The read before a compaction goes by the cutoff in force, not the one
/// the store opened with: at 1.0 it meets the damaged value the compaction
/// would move, and at 0 it leaves it, as the compaction does. The value is
/// where the cutoff at open gives the other answer: in the youngest blob
/// file for 1.0, in one of the oldest for 0.
#[test]
fn the_read_goes_by_the_cutoff_in_force() {
    for (cutoff, replica, moved) in [("1", REPLICAS - 1, true), ("0", 1, false)] {
        let dir = tempfile::tempdir().unwrap();
        let db = replicas(dir.path(), QUARTER, Some((replica, 4)));
        evict(&db);
        db.set_options(&[("blob_garbage_collection_age_cutoff", cutoff)])
            .unwrap();
        let compacted = compact_checked(&db);
        // Met by the read, not by a compaction it let start.
        let followed = match &compacted {
            Ok(()) => !moved,
            Err(super::RangeCompactionError::Unread(_)) => moved,
            Err(_) => false,
        };
        assert!(followed, "CUTOFF-NOT-FOLLOWED: at {cutoff}: {compacted:?}");
        db.put(key(0), b"after").expect("the store still writes");
    }
}

/// A damaged value another replaced is dropped too, unless a snapshot older
/// than the newer value still reads it.
#[test]
fn a_damaged_value_a_newer_one_hides_is_read_only_for_a_snapshot() {
    for held in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let db = replicas(dir.path(), ALL, Some((0, 4)));
        let snapshot = held.then(|| db.snapshot());
        db.put(key(4), noise(9_999, CHUNK)).unwrap();
        db.flush().unwrap();
        let compacted = compact_checked(&db);
        assert_eq!(
            compacted.is_err(),
            held,
            "a snapshot held: {held}; the compaction failed: {compacted:?}"
        );
        drop(snapshot);
        db.put(key(0), b"after").expect("the store still writes");
    }
}

/// Where the compaction goes down several levels, a store that moves no
/// value in its blob files has none read before it: a damaged one that is
/// kept does not withhold the space of the evicted. At the default cutoff a
/// later step may move any of them, so there each one kept is read first.
#[test]
fn a_store_that_moves_no_value_reads_none_over_several_levels() {
    for (cutoff, met) in [(0.0, false), (QUARTER, true)] {
        let dir = tempfile::tempdir().unwrap();
        // In the youngest blob file, which no first step at a quarter moves.
        drop(replicas(dir.path(), cutoff, Some((REPLICAS - 1, 4))));
        let mut fixed = blob_options(cutoff);
        fixed.set_level_compaction_dynamic_level_bytes(false);
        let db = DB::open(&fixed, dir.path()).unwrap();
        // An ingested table file goes to the level above the last that has a
        // key among its own: a replica's, at the last level.
        let end = key(REPLICAS * CHUNKS);
        let ingested = dir.path().join("between");
        let mut writer = rocksdb::SstFileWriter::create(&fixed);
        writer.open(&ingested).unwrap();
        for n in [2, 1] {
            let between = [key(REPLICAS * CHUNKS - n), b"-".to_vec()].concat();
            writer.put(between, b"between").unwrap();
        }
        writer.finish().unwrap();
        db.ingest_external_file(vec![&ingested]).unwrap();
        evict(&db);
        let mut levels: Vec<_> = db.live_files().unwrap().iter().map(|f| f.level).collect();
        levels.sort_unstable();
        assert_eq!(levels, [0, 5, 6], "the control: files at three levels");
        let blobs = || db.property_int_value("rocksdb.num-blob-files").unwrap();
        let before = blobs();
        let compacted =
            super::compact_range_checked(&db, None, Some(key(0)), Some(&end), &reclaiming());
        println!("KIT-REACH levels cutoff={cutoff} {compacted:?}");
        if met {
            let withheld = match &compacted {
                Err(super::RangeCompactionError::Unread(cause)) => cause.contains("Corruption"),
                _ => false,
            };
            assert!(
                withheld,
                "KEPT-VALUE-UNREAD: cutoff {cutoff}: {compacted:?}"
            );
            assert_eq!(blobs(), before, "nothing compacted");
        } else {
            assert_eq!(compacted, Ok(()), "UNMOVED-VALUE-READ: cutoff {cutoff}");
            assert_eq!(
                blobs(),
                before.map(|files| files - 1),
                "the evicted replica's blob file is gone"
            );
        }
        db.put(key(0), b"after").expect("the store still writes");
    }
}

/// The read before an eviction at the default cutoff reads of the blob
/// files what the compaction moves, one replica here, not the evicted one
/// nor those in younger files.
#[cfg(target_os = "linux")]
#[test]
fn an_eviction_reads_only_the_values_it_moves() {
    use super::compaction_bound_tests::thread_read_bytes;
    let dir = tempfile::tempdir().unwrap();
    let db = replicas(dir.path(), QUARTER, None);
    evict(&db);
    let (start, end) = first();
    let before = thread_read_bytes();
    super::compaction_read::read_compaction_files(
        &db,
        None,
        Some("default"),
        Some(&start),
        Some(&end),
    )
    .unwrap();
    let read = thread_read_bytes() - before;
    let replica = u64::from(CHUNKS) * CHUNK as u64;
    println!("READ {read} bytes, a replica's {replica}");
    assert!(
        read >= replica && read < replica + replica / 2,
        "read {read} bytes where the compaction moves {replica}"
    );
}

/// RocksDB takes the first `cutoff` part of the blob files it keeps as old.
/// Whichever of those on disk it keeps, and with one more written, the end
/// of the old ones is never below its own.
#[test]
fn the_oldest_blob_files_are_never_fewer_than_rocksdbs() {
    for on_disk in 1u64..=9 {
        for kept in 1u32..1 << on_disk {
            let live: Vec<u64> = (0..on_disk).filter(|n| kept >> n & 1 == 1).collect();
            let count = live.len() as u64;
            for cutoff in [0.0, 0.25, 0.35, 0.5, 1.0] {
                for written in 0..=1u64 {
                    let mut now = live.clone();
                    now.extend((0..written).map(|n| on_disk + n));
                    let old = (cutoff * now.len() as f64) as usize;
                    let rocksdb = now.get(old).copied().unwrap_or(u64::MAX);
                    let numbers = (0..on_disk).rev().collect();
                    let ours = super::compaction_read::oldest_files(numbers, count, count, cutoff);
                    assert!(
                        ours >= rocksdb,
                        "{live:?} of {on_disk}, {written} written, {cutoff}: {ours} < {rocksdb}"
                    );
                }
            }
        }
    }
}

/// How many stores [`a_compaction_never_meets_a_value_left_unread`] makes.
const STORES: u64 = 100;

/// Further stores, where a later step of the compaction moves the damaged
/// value though its blob file was not among the oldest at the start.
const STEPPED: [u64; 4] = [480, 491, 746, 1073];

/// Compact a range of a store of random values in blob files, deletions
/// and levels, one blob value damaged, as the read before allows: whether
/// it did, and whether RocksDB alone then compacts it.
fn compact_damaged(seed: u64, dir: &Path) -> (bool, bool) {
    const SPAN: u32 = 200;
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut random = move |below: u32| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as u32 % below
    };
    let mut options = blob_options([NONE, QUARTER, 0.5, ALL][random(4) as usize]);
    options.set_num_levels([2, 3, 4, 7][random(4) as usize]);
    options.set_level_compaction_dynamic_level_bytes(random(2) == 0);
    options.set_target_file_size_base(1 << 10);
    options.set_max_bytes_for_level_base(2 << 10);
    options.set_max_bytes_for_level_multiplier(2.0);
    options.set_compression_type(rocksdb::DBCompressionType::None);
    options.set_write_buffer_size(256 << 10);
    options.set_manifest_preallocation_size(64 << 10);
    if random(2) == 0 {
        options.set_max_compaction_bytes(4 << 10);
    }
    let db = DB::open(&options, dir).unwrap();
    let mut written = 0u32;
    let steps = 4 + random(10);
    for _ in 0..steps {
        let at = random(SPAN);
        match random(6) {
            0 => {
                let mut batch = rocksdb::WriteBatch::default();
                batch.delete_range(key(at), key(at + 1 + random(SPAN / 2)));
                db.write(batch).unwrap();
            }
            1 => (at..at + 10).for_each(|n| db.delete(key(n)).unwrap()),
            2 => {
                let end = key(at + random(SPAN / 4));
                super::compact_unread(&db, None, Some(&key(at)), Some(&end), &reclaiming())
                    .unwrap();
            }
            _ => {
                let every = 1 + random(4);
                for n in (at..at + 40 * every).step_by(every as usize) {
                    written += 1;
                    let len = if random(4) == 0 { 40 } else { 1 << 10 };
                    db.put(key(n), noise(written, len)).unwrap();
                }
            }
        }
        db.flush().unwrap();
    }
    drop(db);
    let mut blobs: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "blob"))
        .collect();
    if blobs.is_empty() {
        return (true, true);
    }
    blobs.sort();
    // Often one of the oldest, which a compaction moves values out of.
    let at = (random(blobs.len() as u32)).min(random(blobs.len() as u32));
    let path = &blobs[at as usize];
    let mut bytes = std::fs::read(path).unwrap();
    // Past the header, before the footer.
    let at = 30 + random(bytes.len() as u32 - 62) as usize;
    bytes[at] ^= 0xff;
    std::fs::write(path, bytes).unwrap();

    let db = DB::open(&options, dir).unwrap();
    let start = key(random(SPAN));
    let end = key(SPAN / 4 + random(SPAN));
    let (start, end) = (start.clone().min(end.clone()), start.max(end));
    let (start, end) = match random(4) {
        0 => (None, None),
        _ => (Some(start.as_slice()), Some(end.as_slice())),
    };
    let passed =
        super::compaction_read::read_compaction_files(&db, None, Some("default"), start, end)
            .is_ok();
    let alone = super::compact_unread(&db, None, start, end, &reclaiming()).is_ok();
    (passed, alone)
}

/// Over stores of every shape, a compaction the read before it passes never
/// meets the store's damaged value. How often that read withholds one that
/// RocksDB alone would have run is printed: what it reads beyond need.
#[test]
fn a_compaction_never_meets_a_value_left_unread() {
    let memory = tempfile::tempdir_in("/dev/shm");
    let dir = memory.unwrap_or_else(|_| tempfile::tempdir().unwrap());
    let seeds = std::sync::Mutex::new((1..=STORES).chain(STEPPED));
    let results = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| loop {
                let Some(seed) = seeds.lock().unwrap().next() else {
                    break;
                };
                let store = tempfile::tempdir_in(dir.path()).unwrap();
                let (passed, alone) = compact_damaged(seed, store.path());
                results.lock().unwrap().push((seed, passed, alone));
            });
        }
    });
    let results = results.into_inner().unwrap();
    let count = |passed: bool, alone: bool| {
        let met = |found: &&(u64, bool, bool)| (found.1, found.2) == (passed, alone);
        results.iter().filter(met).count()
    };
    let (ran, met, beyond) = (count(true, true), count(false, false), count(false, true));
    println!("RAN {ran} MET {met} BEYOND {beyond}");
    let missed: Vec<u64> = results
        .iter()
        .filter(|(_, passed, alone)| *passed && !alone)
        .map(|(seed, ..)| *seed)
        .collect();
    assert!(missed.is_empty(), "UNREAD-DAMAGE in the stores {missed:?}");
    assert!(
        ran > 12 && met > 5,
        "the stores reach both cases: {ran} ran, {met} met the value"
    );
}
