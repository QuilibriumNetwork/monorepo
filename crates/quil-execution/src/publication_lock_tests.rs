//! What readers and writers of the canonical state get while a publication
//! stands in its commit: after its last check, before its batch is written.
use super::*;
use crate::global_intrinsic::handoff::CommittedView;
use crate::prover_registry::writer_wait;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

/// Only turns a hang into a failure: shorter than the gate holds a commit, so
/// a reader the commit blocks cannot answer in time.
const ANSWER: Duration = Duration::from_secs(30);
const WAITS: &str = "a reader waits for the commit";

/// GLOBAL frame 0 with prover 1, published and read once by every reader.
struct Canonical {
    f: Fixture,
    registry: SharedProverRegistry,
}

impl Canonical {
    fn new() -> Self {
        let f = Fixture::new(true);
        f.seed_prover(1, 1);
        put_frame(f.clock.as_ref(), 0);
        f.db.inner()
            .put(
                quil_store::encoding::global_materialized_cursor_key(),
                0u64.to_be_bytes(),
            )
            .unwrap();
        f.clock.warm_global_frame_cache().unwrap();
        f.source.crdt().record_prover_root(0, vec![0; 32]);
        let registry = SharedProverRegistry::new();
        registry.refresh_from_store(f.store.as_ref()).unwrap();
        let canonical = Self { f, registry };
        canonical.stands_at(0);
        canonical
    }

    fn view(&self) -> u64 {
        CommittedView::capture(&self.f.source.crdt())
            .unwrap()
            .frame()
    }

    fn root(&self, frame: u64) -> Option<Vec<u8>> {
        self.f.source.crdt().prover_root_at(frame)
    }

    fn has_prover(&self, n: u8) -> bool {
        self.registry.get_prover_info(&[n; 32]).unwrap().is_some()
    }

    /// Every reader sees frame `n` and nothing newer. Frame 1 brings prover 2.
    fn stands_at(&self, n: u64) {
        assert_eq!(self.view(), n);
        assert_eq!(
            self.f.clock.get_latest_global_clock_frame().unwrap(),
            frame(n)
        );
        assert_eq!(self.root(n), Some(vec![n as u8; 32]));
        assert_eq!(self.root(n + 1), None);
        assert!(self.has_prover(1));
        assert_eq!(self.has_prover(2), n >= 1);
    }

    /// Execute frame 1, which writes prover 2, and publish it.
    fn publish_frame_1(&self) -> Result<()> {
        let (mut branch, mut guard) = self.f.source.capture_execution_branch_guarded(limits())?;
        put_frame(branch.clock_store().as_ref(), 1);
        let store = branch.hypergraph_store().clone();
        let txn = store.new_transaction(false)?;
        store.save_vertex_underlying(
            txn.as_ref(),
            "vertex",
            "adds",
            &registry_shard(),
            &vertex(2),
            &prover_blob(1),
        )?;
        txn.set(
            &quil_store::encoding::global_materialized_cursor_key(),
            &1u64.to_be_bytes(),
        )?;
        txn.commit()?;
        branch.manager().crdt().record_prover_root(1, vec![1; 32]);
        guard.publish(
            &mut branch,
            publication_context(&self.f, &self.registry),
            &self.registry,
            |_| {},
        )
    }

    /// Publish frame 1 and return what `read` gets, on a thread of its own,
    /// while the commit stands at the gate.
    fn during_commit<T: Send>(&self, read: impl FnOnce() -> T + Send) -> T {
        let gate = self.f.db.inner().gate_next_execution_commit();
        std::thread::scope(|scope| {
            // Owned here, so that an unwinding test opens it.
            let gate = gate;
            let publication = scope.spawn(|| self.publish_frame_1());
            gate.entered();
            let (answer, answered) = mpsc::channel();
            scope.spawn(move || {
                let _ = answer.send(read());
            });
            let read = answered.recv_timeout(ANSWER).expect(WAITS);
            gate.release();
            publication.join().unwrap().unwrap();
            read
        })
    }
}

#[test]
fn a_committed_view_reads_the_prior_frame_during_a_commit() {
    let c = Canonical::new();
    assert_eq!(c.during_commit(|| c.view()), 0);
    c.stands_at(1);
}

#[test]
fn the_latest_frame_reads_the_prior_frame_during_a_commit() {
    let c = Canonical::new();
    let read = c.during_commit(|| c.f.clock.get_latest_global_clock_frame());
    assert_eq!(read.unwrap(), frame(0));
    c.stands_at(1);
}

#[test]
fn a_prover_lookup_reads_the_prior_registry_during_a_commit() {
    let c = Canonical::new();
    let (first, second) = c.during_commit(|| (c.has_prover(1), c.has_prover(2)));
    assert!(first && !second, "prover 1 {first}, prover 2 {second}");
    c.stands_at(1);
}

/// The prover root and world size of a frame mean "this node stored it".
#[test]
fn a_prover_root_is_not_readable_before_its_frame_is_stored() {
    let c = Canonical::new();
    let gate = c.f.db.inner().gate_next_execution_commit();
    std::thread::scope(|scope| {
        let gate = gate;
        let publication = scope.spawn(|| c.publish_frame_1());
        gate.entered();
        let (answer, answered) = mpsc::channel();
        let c = &c;
        scope.spawn(move || {
            answer.send(None).unwrap();
            let _ = answer.send(Some(c.root(1)));
        });
        assert_eq!(answered.recv_timeout(ANSWER).unwrap(), None);
        // It can only answer early when the root is readable too soon.
        assert_eq!(
            answered.recv_timeout(Duration::from_millis(500)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "the root was readable before its frame was stored"
        );
        gate.release();
        publication.join().unwrap().unwrap();
        assert_eq!(
            answered.recv_timeout(ANSWER).unwrap(),
            Some(Some(vec![1; 32]))
        );
    });
}

/// Start `write` while the commit stands at the gate, and publish frame 1 once
/// `write` waits for the publication, or has ended without a wait.
fn beside_commit(c: &Canonical, write: impl FnOnce() + Send) {
    let gate = c.f.db.inner().gate_next_execution_commit();
    std::thread::scope(|scope| {
        let gate = gate;
        let publication = scope.spawn(|| c.publish_frame_1());
        gate.entered();
        let (waits, waiting) = mpsc::channel();
        let writer = scope.spawn(move || {
            writer_wait::notify(waits);
            write();
        });
        assert_ne!(
            waiting.recv_timeout(ANSWER),
            Err(mpsc::RecvTimeoutError::Timeout),
            "the writer waits for something else"
        );
        gate.release();
        publication.join().unwrap().unwrap();
        writer.join().unwrap();
    });
}

/// It read the store before the commit, and installs after it.
#[test]
fn a_refresh_that_read_before_a_commit_does_not_undo_it() {
    let c = Canonical::new();
    beside_commit(&c, || {
        c.registry.refresh_from_store(c.f.store.as_ref()).unwrap()
    });
    assert!(c.has_prover(2), "the refresh undid the published registry");
    c.stands_at(1);
}

#[test]
fn a_registry_edit_beside_a_commit_lands_on_the_published_registry() {
    let c = Canonical::new();
    let mut added = c.registry.get_prover_info(&[1; 32]).unwrap().unwrap();
    added.address = vec![3; 32];
    let edits_frame_1 = AtomicBool::new(false);
    beside_commit(&c, || {
        c.registry.write_for_tests(|registry| {
            let published = registry.get_prover_info(&[2; 32]).is_some();
            edits_frame_1.store(published, Ordering::Relaxed);
            registry.insert_prover_for_tests(added);
        })
    });
    assert!(
        edits_frame_1.into_inner() && c.has_prover(3),
        "the edit went to the registry the commit replaced"
    );
    c.stands_at(1);
}

#[test]
fn a_failed_commit_changes_nothing_and_the_next_one_publishes() {
    let c = Canonical::new();
    let gate = c.f.db.inner().gate_next_execution_commit();
    std::thread::scope(|scope| {
        let gate = gate;
        let publication = scope.spawn(|| c.publish_frame_1());
        gate.entered();
        gate.fail();
        assert!(publication.join().unwrap().is_err());
    });
    assert_eq!(c.root(1), None, "a failed commit left its frame's root");
    c.stands_at(0);
    c.publish_frame_1().unwrap();
    c.stands_at(1);
}
