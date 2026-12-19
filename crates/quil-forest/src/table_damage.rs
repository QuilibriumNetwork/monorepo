//! Fault injection for tests, here and in the crates over this one: damage
//! a closed store's table files the way a failing disk does.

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
    let mut bytes = std::fs::read(path).expect("table file");
    for byte in &mut bytes[40..80] {
        *byte ^= 0xff;
    }
    std::fs::write(path, bytes).expect("table file written");
}
