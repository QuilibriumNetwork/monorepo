//! What the read before a range compaction takes in: the table files the
//! compaction takes, at every level, and no others.
//!
//! These tests call only [`CoordinatedDb`], so they also build where the
//! read took in every file overlapping the widest one's keys, as the
//! failing run on the base shows.

use std::path::Path;

use crate::table_damage::{damage_table_file, key};
use crate::CoordinatedDb;

/// The keys of a [`layered_store`], each value [`VALUE`] bytes.
const LAYERED: u32 = 16_000;
const VALUE: usize = 512;
/// The size RocksDB ends a table file of a [`layered_store`] at.
const TABLE: u64 = 64 << 10;
/// How much of the next level one of its table files may overlap.
const OVERLAP: u64 = 256 << 10;
/// The narrow range compacted: a few keys in one file of the last level.
const NARROW: std::ops::Range<u32> = 8_000..8_004;

/// `len` bytes that do not compress.
pub(super) fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut state = u64::from(seed).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn open(dir: &Path) -> rocksdb::DB {
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    options.set_disable_auto_compactions(true);
    options.set_target_file_size_base(TABLE);
    options.set_max_bytes_for_level_base(OVERLAP);
    options.set_max_compaction_bytes(OVERLAP);
    rocksdb::DB::open(&options, dir).expect("store opened")
}

/// A store at `dir` whose last level holds [`LAYERED`] keys in many table
/// files, the first block of the one holding the key `damage` damaged, and
/// one small file at level 0 as wide as all of them, with the [`NARROW`]
/// keys. The files of level 0 go to a level above the last.
fn layered_store(dir: &Path, damage: Option<u32>) -> CoordinatedDb {
    let db = open(dir);
    // Two files over the same keys: RocksDB would only move a lone one down.
    for half in 0..2 {
        for n in (half..LAYERED).step_by(2) {
            db.put(key(n), noise(n, VALUE)).expect("key written");
        }
        db.flush().expect("store flushed");
    }
    db.compact_range::<&[u8], &[u8]>(None, None);
    let base = db.property_int_value("rocksdb.base-level").unwrap();
    let files = db.live_files().unwrap();
    let last = files.iter().map(|file| file.level).max().unwrap();
    assert!(
        files.len() > 50 && base.is_some_and(|base| (base as i32) < last),
        "{} files, level 0 goes to {base:?} above {last}",
        files.len()
    );
    drop(db);
    if let Some(damage) = damage.map(key) {
        let file = files
            .iter()
            .find(|file| {
                file.start_key.as_ref().is_some_and(|k| *k <= damage)
                    && file.end_key.as_ref().is_some_and(|k| *k >= damage)
            })
            .expect("a file holding the damaged key");
        damage_table_file(&dir.join(file.name.trim_start_matches('/')));
    }
    let db = open(dir);
    for n in (0..LAYERED).step_by(97).chain(NARROW) {
        db.put(key(n), b"new").expect("key written");
    }
    db.flush().expect("store flushed");
    CoordinatedDb::new(db)
}

fn compact_narrow(db: &CoordinatedDb) -> String {
    let compacted = db.compact_range(Some(key(NARROW.start)), Some(key(NARROW.end)));
    format!("{compacted:?}")
}

/// Level 0's files, as the compaction leaves them.
fn at_level_0(db: &CoordinatedDb) -> usize {
    let files = db.live_files().unwrap();
    files.iter().filter(|file| file.level == 0).count()
}

/// The bytes this thread has read from files: the read before a compaction
/// is its caller's, the compaction's own are RocksDB's threads'.
#[cfg(target_os = "linux")]
pub(super) fn thread_read_bytes() -> u64 {
    let io = std::fs::read_to_string("/proc/thread-self/io").expect("this thread's I/O counts");
    io.lines()
        .find_map(|line| line.strip_prefix("rchar: "))
        .and_then(|bytes| bytes.trim().parse().ok())
        .expect("the bytes read")
}

/// A narrow range under one wide file at level 0 over a large family: the
/// read before its compaction takes in the wide file and the last level's
/// files next to the range, as the compaction, not the family.
#[cfg(target_os = "linux")]
#[test]
fn a_narrow_compaction_under_a_wide_file_reads_only_the_files_it_takes() {
    let dir = tempfile::tempdir().unwrap();
    let db = layered_store(dir.path(), None);
    let files = db.live_files().unwrap();
    let family: u64 = files.iter().map(|file| file.size as u64).sum();
    let wide: u64 = files
        .iter()
        .filter(|file| file.level == 0)
        .map(|file| file.size as u64)
        .sum();
    let before = thread_read_bytes();
    let compacted = compact_narrow(&db);
    let read = thread_read_bytes() - before;
    println!("READ {read} of a family of {family} bytes, {wide} at level 0");
    assert_eq!(compacted, "Ok(())");
    assert_eq!(at_level_0(&db), 0, "the compaction ran");
    // An output file reaches at most OVERLAP bytes to either side, into one
    // file more; the rest is for the range's own file and the metadata.
    let limit = wide + 2 * OVERLAP + 6 * TABLE;
    assert!(limit < family / 4, "a limit under the family's size");
    assert!(
        read > wide && read < limit,
        "read {read} bytes before the compaction, over {limit}, of a family of {family}"
    );
}

/// A damaged block in a file the compaction takes only at its last step is
/// met by the read before it: the compaction does not start and the store
/// still writes.
#[test]
fn a_damaged_block_in_a_deeper_file_the_compaction_takes_is_met_first() {
    let dir = tempfile::tempdir().unwrap();
    let db = layered_store(dir.path(), Some(NARROW.start));
    let compacted = compact_narrow(&db);
    assert!(
        compacted.starts_with("Err(CompactionSkipped(") && compacted.contains("Corruption"),
        "the compaction is skipped with RocksDB's cause: {compacted}"
    );
    db.put(key(NARROW.start), b"after")
        .expect("the store still writes after the skipped compaction");
    db.flush().expect("the store still flushes");
}

/// A damaged block in a file the compaction does not take leaves it to
/// run, though a file at level 0 spans both.
#[test]
fn a_damaged_block_outside_the_files_a_compaction_takes_does_not_withhold_it() {
    let dir = tempfile::tempdir().unwrap();
    let db = layered_store(dir.path(), Some(1_000));
    let compacted = compact_narrow(&db);
    assert_eq!(compacted, "Ok(())");
    assert_eq!(at_level_0(&db), 0, "the compaction ran");
    assert!(!db.damage_known(), "no damage met");
    db.put(key(NARROW.start), b"after")
        .expect("the store still writes after the compaction");
    db.flush().expect("the store still flushes");
}
