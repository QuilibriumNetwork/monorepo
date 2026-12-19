//! A range compaction that meets a damaged block: the binding drops its
//! status, so the store's helper reads the failure and reports it.
//!
//! The results are read through `Debug`, so these tests also build where a
//! compaction returned nothing, as the failing run on the base shows.

use std::sync::{Arc, Mutex};

use crate::storage_health::{store_damaged, StoreRole};
use crate::table_damage::{key, overlapped_store as store};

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

/// The compaction returns RocksDB's cause, tells the damaged block once as
/// the store's, and no later one starts while the store counts as damaged.
#[test]
fn a_compaction_over_a_damaged_block_reports_it() {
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
    assert!(
        compacted.starts_with("Err(Compaction(") && compacted.contains("Corruption"),
        "the compaction returns RocksDB's cause: {compacted}"
    );
    let (again, lines) = logged(|| format!("{:?}", db.compact_range::<&[u8], &[u8]>(None, None)));
    assert!(
        again == "Err(CompactionWithheld)" && lines.is_empty(),
        "no compaction starts once damage is known: {again} {lines}"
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
