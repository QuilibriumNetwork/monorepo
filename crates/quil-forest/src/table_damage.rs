//! Fault injection for tests, here and in the crates over this one: damage
//! a closed store's table files the way a failing disk does.

use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::CoordinatedDb;

/// The keys of an [`overlapped_store`]: `k000000` to `k001999`.
pub const KEYS: u32 = 2_000;

/// The `n`th key of an [`overlapped_store`]; its first value is 100 bytes
/// of `n as u8`.
pub fn key(n: u32) -> Vec<u8> {
    format!("k{n:06}").into_bytes()
}

/// A store at `dir` of [`KEYS`] keys in one table file, its first block
/// damaged when `damage`, and a second file overlapping it, so that a
/// compaction of their range reads that block.
pub fn overlapped_store(dir: &Path, damage: bool) -> CoordinatedDb {
    let db = rocksdb::DB::open_default(dir).expect("store opened");
    for n in 0..KEYS {
        db.put(key(n), [n as u8; 100]).expect("key written");
    }
    db.flush().expect("store flushed");
    drop(db);
    if damage {
        for file in table_files(dir) {
            damage_table_file(&file);
        }
    }
    let db = rocksdb::DB::open_default(dir).expect("store reopened");
    for n in (0..KEYS).step_by(7) {
        db.put(key(n), b"new").expect("key written");
    }
    db.flush().expect("store flushed");
    CoordinatedDb::new(db)
}

/// The keys [`tombstoned_store`]'s range tombstone covers: the middle half
/// of [`KEYS`], many blocks of its older file.
pub const TOMBSTONED: Range<u32> = 500..1_500;

/// A store at `dir` of [`KEYS`] keys in one table file, a block in its
/// middle damaged, and a second file holding a range tombstone over the
/// [`TOMBSTONED`] keys around that block, so that a compaction of their
/// range reads the damaged block, which a read honouring the tombstone
/// seeks past once it reaches it.
pub fn tombstoned_store(dir: &Path) -> CoordinatedDb {
    let db = rocksdb::DB::open_default(dir).expect("store opened");
    for n in 0..KEYS {
        db.put(key(n), [n as u8; 100]).expect("key written");
    }
    db.flush().expect("store flushed");
    drop(db);
    for file in table_files(dir) {
        flip(&file, |len| len / 2);
    }
    let db = rocksdb::DB::open_default(dir).expect("store reopened");
    // The damage lies under the tombstone, short of its end: a read of
    // every key fails just after the last one it returns.
    let mut iter = db.raw_iterator();
    iter.seek_to_first();
    let mut last = None;
    while iter.valid() {
        last = iter.key().map(<[u8]>::to_vec);
        iter.next();
    }
    assert!(
        iter.status().is_err()
            && last.is_some_and(|k| k >= key(TOMBSTONED.start) && k < key(TOMBSTONED.end - 100)),
        "the damaged block lies under the tombstone"
    );
    drop(iter);
    let mut batch = rocksdb::WriteBatch::default();
    batch.delete_range(key(TOMBSTONED.start), key(TOMBSTONED.end));
    db.write(batch).expect("tombstone written");
    db.flush().expect("store flushed");
    CoordinatedDb::new(db)
}

/// The table files of the store at `dir`, sorted.
pub fn table_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .expect("store directory")
        .map(|entry| entry.expect("store directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "sst"))
        .collect();
    files.sort();
    files
}

/// Flip bytes in the first data block of the table file at `path`, so that
/// block fails its checksum, while its store is closed. Opening the store
/// still succeeds: it reads only the file's index and footer.
pub fn damage_table_file(path: &Path) {
    flip(path, |_| 40);
}

/// Flip 40 bytes of the closed table file at `path`, from the offset `at`
/// gives for its length.
fn flip(path: &Path, at: fn(usize) -> usize) {
    let mut bytes = std::fs::read(path).expect("table file");
    let start = at(bytes.len());
    for byte in &mut bytes[start..start + 40] {
        *byte ^= 0xff;
    }
    std::fs::write(path, bytes).expect("table file written");
}
