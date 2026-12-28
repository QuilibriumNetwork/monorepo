//! Verifications under a captured view: how long they hold it, and what is
//! left to its owner. The clock, the verdicts and the running verifications
//! are process-wide: nextest gives each test its own process.
use super::*;
use crate::verification_scope::{ensure_no_residual, VerdictPin};
use quil_forest::{
    advance_execution_clock, set_execution_free_bytes, CoordinatedDb, ExecutionOverlay,
    ExecutionViewAdmission, OverlayLimits, MIN_HELD_VIEW_FREE_BYTES,
};
use std::sync::Arc;
use std::time::Duration;

/// How long a test waits for another thread before it fails.
const PATIENCE: Duration = Duration::from_secs(60);

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

struct Rig {
    dir: tempfile::TempDir,
    db: CoordinatedDb,
    admission: Arc<ExecutionViewAdmission>,
    worker: WorkerVerifier,
}

/// A store whose views expire after `max_age` idle seconds, and a proof worker
/// that accepts everything, given at most `wall` seconds.
fn rig(max_age: u64, wall: u64) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let db = CoordinatedDb::new(rocksdb::DB::open_default(dir.path().join("db")).unwrap());
    db.put(b"k", b"v").unwrap();
    set_execution_free_bytes(Some(MIN_HELD_VIEW_FREE_BYTES));
    let script = dir.path().join("worker.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat > /dev/null\necho run >> {}\nexit 80\n",
            dir.path().join("runs").display()
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    Rig {
        db,
        admission: ExecutionViewAdmission::new(4, secs(max_age)),
        worker: WorkerVerifier::new(script, 2, secs(wall)).unwrap(),
        dir,
    }
}

impl Rig {
    fn capture(&self) -> ExecutionOverlay {
        let limits = OverlayLimits {
            max_delta_bytes: 1 << 20,
            max_delta_entries: 10_000,
            max_record_bytes: 1 << 16,
            max_read_bytes: 1 << 20,
            max_read_operations: 100_000,
            max_cursors: 8,
        };
        ExecutionOverlay::capture_admitted(self.db.clone(), limits, &self.admission).unwrap()
    }

    /// Verifications the worker ran.
    fn runs(&self) -> usize {
        std::fs::read_to_string(self.dir.path().join("runs")).map_or(0, |runs| runs.lines().count())
    }

    fn verdict(
        &self,
        operation: &[u8],
    ) -> std::result::Result<(bool, VerdictSource), NoVerdict<ClientError>> {
        let policy = TokenPolicy::for_network(1);
        VerdictRequest {
            worker: &self.worker,
            network: &policy.network,
            application: &domains::QUIL_TOKEN,
            bytes: operation,
            limits: policy.limits,
            budget: policy.native_budget,
        }
        .verdict()
    }
}

fn under(overlay: &ExecutionOverlay, pin: &Arc<VerdictPin>, window: u64) -> Arc<VerificationScope> {
    VerificationScope::under_view(pin, overlay.view().unwrap(), secs(window))
}

/// Wait until some caller waits for another's verification of `key`.
fn wait_joined(key: [u8; 32]) {
    let started = std::time::Instant::now();
    while !IN_FLIGHT_WAITERS.lock().unwrap().contains(&key) {
        assert!(started.elapsed() < PATIENCE, "nobody joined");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_verification_holds_its_view_to_its_end() {
    let rig = rig(600, 1_800);
    let overlay = rig.capture();
    let scope = under(&overlay, &VerdictPin::new(), 3_600);
    let _entered = scope.enter();
    let (_, source) = verdict_admitted([1; 32], secs(1_800), || {
        advance_execution_clock(secs(1_700));
        assert_eq!(
            rig.admission.release_expired(),
            0,
            "the view expired under a running verification"
        );
        Ok::<_, ()>(true)
    })
    .unwrap();
    assert_eq!(source, VerdictSource::Verified);
    overlay.get(b"k").expect("the view its verifier waited on");
}

/// Verifications of a chain's own operations never add more than the window
/// to a view: those that do not fit are verified once the view is gone, and
/// the next execution finds every verdict.
#[test]
fn verifications_beyond_the_window_are_left_and_done_without_the_view() {
    const WINDOW: u64 = 100;
    let rig = rig(600, 30);
    let operations: Vec<Vec<u8>> = (0..12u8).map(|n| vec![n; 64]).collect();
    let pin = VerdictPin::new();
    let mut spills = 0;
    loop {
        let overlay = rig.capture();
        let view = overlay.view().unwrap();
        let scope = under(&overlay, &pin, WINDOW);
        {
            let _entered = scope.enter();
            for operation in &operations {
                match rig.verdict(operation) {
                    Ok((_, VerdictSource::Cached)) => {}
                    Ok(_) => advance_execution_clock(secs(30)),
                    Err(NoVerdict::Denied(denied)) => assert_eq!(denied, HoldDenied::Window),
                    Err(error) => panic!("{error:?}"),
                }
            }
            assert_eq!(ensure_no_residual().is_err(), scope.residual() > 0);
        }
        assert!(
            view.age() <= secs(WINDOW),
            "verifications kept the view for {:?}",
            view.age()
        );
        drop(overlay);
        if scope.residual() == 0 {
            break;
        }
        assert_eq!(scope.residual(), 9, "three of 30 s fit in 100 s");
        assert_eq!(rig.admission.active(), 0);
        let done = scope.verify_residual(&|| false);
        assert_eq!((done.operations, done.verified), (9, 9));
        spills += 1;
        assert!(spills < 5, "the chain never converges");
    }
    assert_eq!(spills, 1);
    assert_eq!(rig.runs(), operations.len(), "each is verified once");
    assert_eq!(pin.len(), operations.len());
}

#[test]
fn a_stopped_owner_verifies_nothing_more() {
    let rig = rig(600, 30);
    let overlay = rig.capture();
    let scope = under(&overlay, &VerdictPin::new(), 10);
    {
        let _entered = scope.enter();
        for operation in [[1; 64], [2; 64], [1; 64]] {
            assert!(matches!(
                rig.verdict(&operation),
                Err(NoVerdict::Denied(HoldDenied::Window))
            ));
        }
        let refusal = ensure_no_residual().unwrap_err().to_string();
        assert!(refusal.contains("2 operations"), "{refusal}");
    }
    let done = scope.verify_residual(&|| true);
    assert_eq!((done.operations, done.verified), (2, 0));
    assert_eq!(rig.runs(), 0);
}

/// Of verifications without a verdict, one that merely got no answer is the
/// error told, in whatever order they end: the owner may be asked again.
#[test]
fn an_unanswered_verification_is_told_before_a_crash() {
    use crate::token_intrinsic::PROOF_WORKER_TIMEOUT;
    const CRASHED: &str = "token proof worker: Process(UnexpectedExit(Some(1)))";
    let rig = rig(600, 30);
    for (errors, told) in [
        ([CRASHED, PROOF_WORKER_TIMEOUT], PROOF_WORKER_TIMEOUT),
        ([PROOF_WORKER_TIMEOUT, CRASHED], PROOF_WORKER_TIMEOUT),
        ([CRASHED, CRASHED], CRASHED),
    ] {
        let overlay = rig.capture();
        let scope = under(&overlay, &VerdictPin::new(), 10);
        for (key, error) in errors.into_iter().enumerate() {
            let operation = ResidualOperation {
                key: [key as u8; 32],
                lanes: 1,
                verify: Box::new(move || Err(QuilError::ExecutionUnavailable(error.into()))),
            };
            scope.leave(operation, HoldDenied::Window);
        }
        let done = scope.verify_residual(&|| false);
        assert_eq!((done.operations, done.verified), (2, 0));
        let failure = done.failure.expect("no verdict").to_string();
        assert!(failure.ends_with(told), "{errors:?}: {failure}");
    }
}

#[test]
fn no_verification_holds_a_view_on_a_full_volume() {
    let rig = rig(600, 30);
    let overlay = rig.capture();
    let scope = under(&overlay, &VerdictPin::new(), 3_600);
    let _entered = scope.enter();
    let free = MIN_HELD_VIEW_FREE_BYTES - 1;
    set_execution_free_bytes(Some(free));
    assert!(matches!(
        rig.verdict(&[1; 64]),
        Err(NoVerdict::Denied(HoldDenied::FreeSpace(left))) if left == free
    ));
    assert_eq!((scope.residual(), rig.runs()), (1, 0));
}

/// A caller that joins a running verification holds its view as long as that
/// one may take, however long it itself was given.
#[test]
fn a_joined_verification_holds_the_view_to_its_own_deadline() {
    const KEY: [u8; 32] = [7; 32];
    let rig = rig(600, 1_800);
    let overlay = rig.capture();
    let scope = under(&overlay, &VerdictPin::new(), 3_600);
    let (claimed, on_claim) = std::sync::mpsc::channel();
    let (finish, on_finish) = std::sync::mpsc::channel();
    std::thread::scope(|threads| {
        threads.spawn(move || {
            verdict_admitted(KEY, secs(1_800), || {
                claimed.send(()).unwrap();
                on_finish.recv_timeout(PATIENCE).unwrap();
                Ok::<_, ()>(true)
            })
            .unwrap();
        });
        on_claim.recv_timeout(PATIENCE).unwrap();
        advance_execution_clock(secs(10));
        let joined = threads.spawn(|| {
            let _entered = scope.enter();
            verdict_admitted(KEY, Duration::ZERO, || -> std::result::Result<bool, ()> {
                panic!("it verified what another did")
            })
        });
        wait_joined(KEY);
        advance_execution_clock(secs(890));
        let expired = rig.admission.release_expired();
        finish.send(()).unwrap();
        assert_eq!(
            joined.join().unwrap().unwrap(),
            (true, VerdictSource::Joined)
        );
        assert_eq!(expired, 0, "the view expired while its owner waited");
    });
    overlay.get(b"k").expect("the chain goes on");
}

/// One verifier after another may fail; each new wait is admitted anew, so a
/// caller never waits past its view's window.
#[test]
fn every_wait_for_another_verifier_is_admitted_anew() {
    const KEY: [u8; 32] = [7; 32];
    let rig = rig(600, 1_800);
    let overlay = rig.capture();
    let scope = under(&overlay, &VerdictPin::new(), 3_600);
    // Stands for a verifier that claimed the key now, after the last failed.
    let claim = || {
        IN_FLIGHT
            .lock()
            .unwrap()
            .get_or_insert_default()
            .insert(KEY, execution_clock() + secs(1_800));
        IN_FLIGHT_DONE.notify_all();
    };
    claim();
    let (ended, on_end) = std::sync::mpsc::channel();
    let waiter = scope.clone();
    // Not scoped: one that waits on would hang the test instead of failing it.
    std::thread::spawn(move || {
        let _entered = waiter.enter();
        let _ = ended.send(verdict_admitted(KEY, secs(1_800), || Ok::<_, ()>(true)));
    });
    wait_joined(KEY);
    advance_execution_clock(secs(1_700));
    claim();
    advance_execution_clock(secs(1_700));
    assert!(on_end.try_recv().is_err(), "it gave up inside its window");
    claim();
    let outcome = on_end
        .recv_timeout(PATIENCE)
        .expect("it waits for a verifier that may outlast the view's window");
    assert_eq!(outcome, Err(NoVerdict::Denied(HoldDenied::Window)));
}

#[test]
fn a_pinned_verdict_outlives_the_bounded_cache() {
    let rig = rig(600, 30);
    let pin = VerdictPin::new();
    let operations: Vec<Vec<u8>> = (0..9u8).map(|n| vec![n; 64]).collect();
    let flood = |salt: u8| {
        for n in 0..VERDICT_CACHE_ENTRIES as u32 {
            let mut key = [salt; 32];
            key[..4].copy_from_slice(&n.to_le_bytes());
            record_verdict(key, true);
        }
    };
    let verify = || {
        let scope = VerificationScope::before_view(&pin);
        let _entered = scope.enter();
        for operation in &operations {
            assert!(rig.verdict(operation).unwrap().0);
        }
        scope.verified()
    };
    assert_eq!(verify(), operations.len());
    flood(0x5a);
    assert_eq!(
        verify(),
        0,
        "a verdict of the chain was evicted while it is prepared"
    );
    drop(pin);
    flood(0x5b);
    let pin = VerdictPin::new();
    let scope = VerificationScope::before_view(&pin);
    let _entered = scope.enter();
    rig.verdict(&operations[0]).unwrap();
    assert_eq!(
        scope.verified(),
        1,
        "a dropped pin still keeps its verdicts"
    );
}

/// A frame's own operations are verified together before it executes, or, if
/// all of them do not fit in the view's window, none is: a part of them would
/// only keep the view for verdicts the next execution finds anyway.
#[test]
fn operations_that_do_not_all_fit_are_all_left() {
    use quil_lattice_ct::confidential::{
        relation::membership::{Node, NODE_BYTES},
        transfer::{parameter_context, Output, Transfer, TransferStatement, MEMO_BYTES},
        AmountOpening, CommitmentKey,
    };
    let rig = rig(600, 30);
    let policy = TokenPolicy::for_network(1);
    let application = domains::QUIL_TOKEN;
    let context = parameter_context(&policy.network, &application);
    let mut proof = vec![0; 40];
    proof[..8].copy_from_slice(b"QPF6\0\0\0\0");
    let operations: Vec<_> = (0..10u8)
        .map(|n| {
            let transfer = Transfer {
                statement: TransferStatement {
                    network: policy.network,
                    application,
                    depth: 1,
                    root: Node::from_bytes(&[0; NODE_BYTES]).unwrap(),
                    images: vec![[n + 1; IDENTITY_BYTES]],
                    fee: 2,
                    outputs: vec![Output {
                        owner: [8; IDENTITY_BYTES],
                        commitment: CommitmentKey::derive(&context)
                            .commit(4, &AmountOpening::from_seed(&context, &[5; 32])),
                        memo: [3; MEMO_BYTES],
                    }],
                },
                proof: proof.clone(),
            };
            (
                application.to_vec(),
                transfer.encode().unwrap(),
                TYPE_LATTICE_TRANSACTION,
            )
        })
        .collect();
    let overlay = rig.capture();
    let scope = under(&overlay, &VerdictPin::new(), 100);
    let _entered = scope.enter();
    assert!(
        policy.admit_together(&rig.worker, &operations[..6], 2),
        "three rounds of 30 s fit in 100 s"
    );
    assert_eq!(scope.residual(), 0);
    let twice = [&operations[..6], &operations[..6]].concat();
    assert!(
        policy.admit_together(&rig.worker, &twice, 2),
        "one operation is verified once"
    );
    assert!(
        !policy.admit_together(&rig.worker, &operations, 2),
        "five rounds of 30 s do not fit in 100 s"
    );
    assert_eq!((scope.residual(), rig.runs()), (10, 0));
}
