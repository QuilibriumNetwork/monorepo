use std::sync::Arc;

use quil_forest::{CoordinatedDb, LocalBatchProjection, LocalProjectionBatch, LocalProjectionRead};

enum Projector {
    Commit,
    Error,
    Panic,
    EscapeNamespace,
    OutputLimit,
    ReadLimit,
}

impl LocalBatchProjection for Projector {
    fn namespace(&self) -> &'static [u8] {
        b"local-test/"
    }

    fn project(
        &self,
        view: &LocalProjectionRead<'_>,
        _: &[u8],
        output: &mut LocalProjectionBatch,
    ) -> Result<(), String> {
        assert_eq!(view.get(b"canonical").unwrap(), None);
        if matches!(self, Self::EscapeNamespace) {
            // Ignoring a rejected mutation must still invalidate the projection.
            let _ = output.put(b"canonical", b"corrupted");
            return Ok(());
        }
        output.put_owned(b"local-test/projected".to_vec(), b"same-batch".to_vec())?;
        if matches!(self, Self::OutputLimit) {
            output.put(b"local-test/oversized", vec![0; 18 << 20])?;
        }
        if matches!(self, Self::ReadLimit) {
            view.get(b"oversized-read")?;
        }
        if matches!(self, Self::Error) {
            return Err("projection error after staging output".into());
        }
        if matches!(self, Self::Panic) {
            panic!("projection failed after staging its output");
        }
        Ok(())
    }
}

#[test]
fn projection_registration_is_readable_while_a_writer_holds_the_barrier() {
    use std::time::Duration;

    let directory = tempfile::tempdir().unwrap();
    let db = CoordinatedDb::new(rocksdb::DB::open_default(directory.path()).unwrap());
    db.register_local_projection(Arc::new(Projector::Commit))
        .unwrap();
    let (asked_tx, asked_rx) = std::sync::mpsc::channel();
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let guard = db.lock_writes().unwrap();
        scope.spawn(|| {
            asked_tx.send(()).unwrap();
            result_tx
                .send((
                    db.has_local_projection(b"local-test/"),
                    db.has_local_projection(b"other/"),
                ))
                .unwrap();
        });
        asked_rx.recv().unwrap();
        let early = result_rx.recv_timeout(Duration::from_secs(2));
        drop(guard);
        let (registered, other) =
            early.expect("projection lookup must not wait for the write barrier");
        assert!(registered.unwrap());
        assert!(!other.unwrap());
    });
}

#[test]
fn projection_error_keeps_the_canonical_write_and_the_write_barrier_usable() {
    let directory = tempfile::tempdir().unwrap();
    let db = CoordinatedDb::new(rocksdb::DB::open_default(directory.path()).unwrap());
    db.register_local_projection(Arc::new(Projector::Error))
        .unwrap();
    db.put(b"canonical", b"state").unwrap();
    assert_eq!(
        db.get(b"canonical").unwrap().as_deref(),
        Some(b"state".as_slice())
    );
    assert!(db.get(b"local-test/projected").unwrap().is_none());
    assert!(db.get(b"local-test/invalid").unwrap().is_some());
    assert!(!db.write_failed());
    assert!(db.lock_writes().is_ok());
}

/// Messages and `reason` fields of warnings, one string each.
#[derive(Clone, Default)]
struct Warnings(Arc<std::sync::Mutex<Vec<String>>>);

impl tracing::field::Visit for Warnings {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if matches!(field.name(), "message" | "reason") {
            let mut lines = self.0.lock().unwrap();
            if let Some(line) = lines.last_mut() {
                line.push_str(&format!(" {value:?}"));
            }
        }
    }
}

impl tracing::Subscriber for Warnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.is_event() && *metadata.level() <= tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        self.0.lock().unwrap().push(String::new());
        event.record(&mut self.clone());
    }
}

/// A write that commits without its projection says why, once a minute.
#[test]
fn a_failed_projection_is_logged_with_its_reason_once_a_minute() {
    let directory = tempfile::tempdir().unwrap();
    let db = CoordinatedDb::new(rocksdb::DB::open_default(directory.path()).unwrap());
    db.register_local_projection(Arc::new(Projector::Error))
        .unwrap();
    let warnings = Warnings::default();
    tracing::subscriber::with_default(warnings.clone(), || {
        db.put(b"canonical", b"state").unwrap();
        db.put(b"canonical", b"again").unwrap();
    });
    assert!(db.get(b"local-test/invalid").unwrap().is_some());
    let lines = warnings.0.lock().unwrap().clone();
    assert_eq!(
        lines.len(),
        1,
        "PROJECTION-FAILURE-LINE: one line for two failed projections: {lines:?}"
    );
    assert!(
        lines[0].contains("projection error after staging output")
            && lines[0].contains("rescan once"),
        "{lines:?}"
    );
}

#[test]
fn successful_projection_and_canonical_write_are_visible_together() {
    let directory = tempfile::tempdir().unwrap();
    let db = CoordinatedDb::new(rocksdb::DB::open_default(directory.path()).unwrap());
    db.register_local_projection(Arc::new(Projector::Commit))
        .unwrap();
    let before = db.snapshot();
    db.put(b"canonical", b"state").unwrap();
    assert_eq!(before.get(b"canonical").unwrap(), None);
    assert_eq!(before.get(b"local-test/projected").unwrap(), None);
    let after = db.snapshot();
    assert_eq!(
        after.get(b"canonical").unwrap().as_deref(),
        Some(b"state".as_slice())
    );
    assert_eq!(
        after.get(b"local-test/projected").unwrap().as_deref(),
        Some(b"same-batch".as_slice())
    );
}

#[test]
fn projection_panic_discards_partial_output_and_durably_invalidates_with_state() {
    let directory = tempfile::tempdir().unwrap();
    let db = CoordinatedDb::new(rocksdb::DB::open_default(directory.path()).unwrap());
    db.register_local_projection(Arc::new(Projector::Panic))
        .unwrap();
    db.put(b"canonical", b"state").unwrap();
    assert!(db.get(b"canonical").unwrap().is_some());
    assert_eq!(db.get(b"local-test/projected").unwrap(), None);
    assert!(db.get(b"local-test/invalid").unwrap().is_some());
    drop(db);
    let reopened = CoordinatedDb::new(rocksdb::DB::open_default(directory.path()).unwrap());
    assert!(reopened.get(b"local-test/invalid").unwrap().is_some());
}

#[test]
fn projection_cannot_write_outside_its_registered_namespace() {
    let directory = tempfile::tempdir().unwrap();
    let db = CoordinatedDb::new(rocksdb::DB::open_default(directory.path()).unwrap());
    db.register_local_projection(Arc::new(Projector::EscapeNamespace))
        .unwrap();
    db.put(b"canonical", b"state").unwrap();
    assert_eq!(
        db.get(b"canonical").unwrap().as_deref(),
        Some(b"state".as_slice())
    );
    assert!(db.get(b"local-test/invalid").unwrap().is_some());
}

#[test]
fn projection_work_overruns_discard_partial_output_without_failing_state() {
    for projector in [Projector::OutputLimit, Projector::ReadLimit] {
        let directory = tempfile::tempdir().unwrap();
        let db = CoordinatedDb::new(rocksdb::DB::open_default(directory.path()).unwrap());
        db.put(b"oversized-read", vec![0; 256 << 10]).unwrap();
        db.register_local_projection(Arc::new(projector)).unwrap();
        db.put(b"canonical", b"state").unwrap();
        assert_eq!(
            db.get(b"canonical").unwrap().as_deref(),
            Some(b"state".as_slice())
        );
        assert!(db.get(b"local-test/projected").unwrap().is_none());
        assert!(db.get(b"local-test/invalid").unwrap().is_some());
        assert!(!db.write_failed());
    }
}

#[test]
fn private_projection_metadata_cannot_overwrite_canonical_records() {
    let directory = tempfile::tempdir().unwrap();
    let db = CoordinatedDb::new(rocksdb::DB::open_default(directory.path()).unwrap());
    db.register_local_projection(Arc::new(Projector::Commit))
        .unwrap();
    let overlay = quil_forest::ExecutionOverlay::capture(
        db.clone(),
        quil_forest::OverlayLimits {
            max_delta_bytes: 1024,
            max_delta_entries: 4,
            max_record_bytes: 1024,
            max_read_bytes: 1024,
            max_read_operations: 4,
            max_cursors: 4,
        },
    )
    .unwrap();
    assert!(overlay
        .stage_local_projection_records(b"local-test/", b"canonical", &[])
        .is_err());
    assert!(overlay.prepare_commit().is_err());
    assert!(db.get(b"canonical").unwrap().is_none());
}
