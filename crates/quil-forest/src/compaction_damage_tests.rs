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
/// out, returns RocksDB's cause, which stopped every later write: why the
/// span is read first.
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

/// The span read before a compaction covers every file overlapping the
/// range and, transitively, those overlapping the span they widen it to,
/// of the compacted family only.
#[test]
fn the_compaction_span_widens_over_overlapping_files() {
    let file = |family: &str, first: &[u8], last: &[u8]| rocksdb::LiveFile {
        column_family_name: family.to_string(),
        name: String::new(),
        size: 0,
        level: 1,
        start_key: Some(first.to_vec()),
        end_key: Some(last.to_vec()),
        num_entries: 0,
        num_deletions: 0,
    };
    let files = [
        file("default", b"c", b"f"),
        file("default", b"e", b"h"),
        file("default", b"x", b"z"),
        file("other", b"a", b"y"),
    ];
    let span = |start: Option<&[u8]>, end: Option<&[u8]>| {
        super::compaction_span(&files, Some("default"), start, end)
    };
    let some = |key: &[u8]| Some(key.to_vec());
    assert_eq!(span(Some(b"d"), Some(b"d")), Some((some(b"c"), some(b"h"))));
    assert_eq!(span(Some(b"g"), Some(b"w")), Some((some(b"c"), some(b"w"))));
    assert_eq!(span(Some(b"g"), Some(b"y")), Some((some(b"c"), some(b"z"))));
    assert_eq!(span(Some(b"i"), Some(b"w")), None);
    assert_eq!(span(None, Some(b"d")), Some((None, some(b"h"))));
    assert_eq!(
        super::compaction_span(&files, None, Some(b"i"), Some(b"w")),
        Some((some(b"a"), some(b"z")))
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
