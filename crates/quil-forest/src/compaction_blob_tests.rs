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
/// moves them all.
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
    for cutoff in [QUARTER, ALL] {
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
