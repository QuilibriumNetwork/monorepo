//! A master's store keeps its large values, the GLOBAL request bodies, in
//! blob files, which a build without them still reads.

use super::*;
use crate::write_stats::StoreClass;

/// Bytes of a GLOBAL request body, as a regular node's store holds them.
const BODY_BYTES: usize = 13 << 10;
/// Bytes of a vertex blob, a value that stays in table files.
const SMALL_BYTES: usize = 1536;
/// Values of each kind the tests write.
const VALUES: u32 = 64;

/// `len` bytes no compression shrinks, from `seed`.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// The key of request body `index` of a frame: prefix `00 08`.
fn body_key(index: u32) -> Vec<u8> {
    let mut key = vec![0x00, 0x08];
    key.extend_from_slice(&1_254_652u64.to_be_bytes());
    key.extend_from_slice(&index.to_be_bytes());
    key
}

/// The key of vertex blob `index`: prefix `31`.
fn small_key(index: u32) -> Vec<u8> {
    let mut key = vec![0x31];
    key.extend_from_slice(&index.to_be_bytes());
    key
}

/// RocksDB's integer property `name` of `db`, summed over its families.
fn property(db: &quil_forest::CoordinatedDb, name: &str) -> u64 {
    db.family_properties(name).into_iter().sum()
}

/// Write [`VALUES`] bodies and as many small values into `db` and flush
/// them; the bodies' bytes.
fn write_bodies(db: &quil_forest::CoordinatedDb) -> u64 {
    for index in 0..VALUES {
        db.put(body_key(index), noise(u64::from(index), BODY_BYTES))
            .unwrap();
        db.put(
            small_key(index),
            noise(u64::from(index) + 1000, SMALL_BYTES),
        )
        .unwrap();
    }
    db.flush().unwrap();
    u64::from(VALUES) * BODY_BYTES as u64
}

/// Whether every value [`write_bodies`] wrote reads back from `db`.
fn reads_back(db: &quil_forest::CoordinatedDb) -> bool {
    (0..VALUES).all(|index| {
        db.get(body_key(index)).unwrap() == Some(noise(u64::from(index), BODY_BYTES))
            && db.get(small_key(index)).unwrap()
                == Some(noise(u64::from(index) + 1000, SMALL_BYTES))
    })
}

/// A master's store keeps the request bodies in blob files: a flush
/// writes each there once, and compactions through the levels move only
/// its key. In table files every level wrote them again, most of the 231
/// GB a regular node's master store wrote a day compacting. Values under
/// 8 KiB, vertex blobs and forest nodes, stay in table files.
#[test]
fn a_master_store_keeps_request_bodies_in_blob_files() {
    let dir = tempfile::tempdir().unwrap();
    let store = RocksDb::open_counted(dir.path(), StoreClass::Master).unwrap();
    let db = store.inner();
    let bodies = write_bodies(&db);
    let small = u64::from(VALUES) * SMALL_BYTES as u64;
    let blobs = property(&db, "rocksdb.live-blob-file-size");
    let tables = property(&db, "rocksdb.total-sst-files-size");
    eprintln!(
        "KIT-REACH master-bodies blob_bytes={blobs} table_bytes={tables} \
         body_bytes={bodies} small_bytes={small}"
    );
    assert!(
        blobs >= bodies * 9 / 10 && tables < bodies / 4,
        "BODIES-INLINE: {bodies} bytes of bodies flushed, {blobs} in blob files, \
         {tables} in table files"
    );
    assert!(
        blobs < bodies + small / 2,
        "SMALL-IN-BLOBS: {blobs} bytes of blob files for {bodies} of bodies and \
         {small} of small values"
    );
    assert!(reads_back(&db), "BODY-UNREAD");
}

/// A master's blob files hold its large values, not replica chunks: the
/// replica eviction, which reads the store's blob bytes as dead chunks,
/// reads none there, as before the master kept blob files.
#[test]
fn a_masters_blob_files_are_not_counted_as_replica_chunks() {
    let dir = tempfile::tempdir().unwrap();
    let store = RocksDb::open_counted(dir.path(), StoreClass::Master).unwrap();
    write_bodies(&store.inner());
    let held = store::KvDb::blob_file_bytes(&store).unwrap();
    assert!(
        held.is_none(),
        "BODIES-AS-CHUNKS: the eviction reads {held:?} of chunk blob files"
    );
}

/// A build without blob files opens a master's store that has them, with
/// the options it opens one with (no new column family), reads every
/// body, compacts it and reads them again; this build then reads them too.
#[test]
fn a_build_without_blob_files_reads_a_masters_store() {
    let dir = tempfile::tempdir().unwrap();
    {
        let store = RocksDb::open_counted(dir.path(), StoreClass::Master).unwrap();
        write_bodies(&store.inner());
    }
    {
        let old = RocksDb::open_with_options(
            dir.path(),
            &RocksDb::store_options(DEFAULT_BLOCK_CACHE_BYTES),
        )
        .expect("OLD-BUILD-OPEN: a build without blob files opens the store");
        let db = old.inner();
        assert!(reads_back(&db), "OLD-BUILD-UNREAD before compaction");
        db.put(body_key(VALUES), noise(7, BODY_BYTES)).unwrap();
        db.flush().unwrap();
        db.compact_range(None::<&[u8]>, None::<&[u8]>)
            .expect("OLD-BUILD-COMPACT: the store compacts");
        assert!(reads_back(&db), "OLD-BUILD-UNREAD after compaction");
    }
    let store = RocksDb::open_counted(dir.path(), StoreClass::Master).unwrap();
    let db = store.inner();
    assert!(reads_back(&db), "NEW-BUILD-UNREAD after an old build");
    assert_eq!(
        db.get(body_key(VALUES)).unwrap(),
        Some(noise(7, BODY_BYTES)),
        "NEW-BUILD-UNREAD the old build's body"
    );
}

/// An archive's master store keeps its request bodies in table files, and
/// still reads the blob files it wrote as a regular node's.
#[test]
fn an_archive_master_store_keeps_request_bodies_in_table_files() {
    let dir = tempfile::tempdir().unwrap();
    {
        let store = RocksDb::open_archive_counted(dir.path(), StoreClass::Master).unwrap();
        let db = store.inner();
        let bodies = write_bodies(&db);
        let blobs = property(&db, "rocksdb.total-blob-file-size");
        let tables = property(&db, "rocksdb.total-sst-files-size");
        assert!(
            blobs == 0 && tables >= bodies,
            "ARCHIVE-BLOBS: {bodies} bytes of bodies, {blobs} in blob files, {tables} in tables"
        );
        assert!(reads_back(&db), "BODY-UNREAD");
    }
    let switched = tempfile::tempdir().unwrap();
    {
        let store = RocksDb::open_counted(switched.path(), StoreClass::Master).unwrap();
        write_bodies(&store.inner());
    }
    let store = RocksDb::open_archive_counted(switched.path(), StoreClass::Master).unwrap();
    let db = store.inner();
    assert!(
        property(&db, "rocksdb.live-blob-file-size") > 0,
        "the control: the regular node's blob files"
    );
    assert!(reads_back(&db), "BODY-UNREAD by the archive");
}
