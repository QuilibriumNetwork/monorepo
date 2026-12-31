//! How a finalized frame waits for its verdicts: on each route to execution,
//! through failures and a restart, and what the wait holds back.
use super::finalized_slot_tests::{comes, finalized, pipeline, publish, until};
use super::vote_checks_tests::deploying;
use super::*;
use crate::global_finalization::FinalizationStep;
use quil_lattice_ct::confidential::relation::backend::worker_client::FrameCheck;

/// What starts, repeats, escalates and ends a wait in the log.
const STARTED: &str = "GLOBAL execution waits for a proof check:";
const GOES_ON: &str = "GLOBAL execution still waits for a proof check";
const STOPPED: &str = "GLOBAL execution is stopped at a finalized frame";
const ENDED: &str = "GLOBAL execution no longer waits for a proof check";

/// The queue's name for the only operation `frame` carries.
fn operation(voter: &Voter, frame: &GlobalFrame) -> [u8; 32] {
    let routed = voter.rig.executor.routed_bundles(frame).unwrap();
    let number = frame.header.as_ref().unwrap().frame_number;
    let asked = voter.rig.executor.vote_operations(number, &routed);
    assert_eq!(asked.len(), 1, "setup: one operation");
    asked[0].digest
}

/// A voter, and finalized frame 1, which waits in it for a check that runs
/// until the test lets it end.
fn waiting() -> (Voter, GlobalFrame) {
    let voter = Voter::new();
    let frame = finalized(&voter, &[raw(shield())]);
    assert!(
        voter.rig.source.awaits_finalized_proofs(&frame),
        "NOT ASKED FIRST: a finalized frame went on to execution without a verdict"
    );
    until("the worker is asked", || voter.runs() == 1);
    (voter, frame)
}

/// Finalized frame 2 after `first`, with a proof to check, in the clock.
fn second_after(voter: &Voter, first: &GlobalFrame) -> GlobalFrame {
    let mut second = state_frame(&voter.rig.source, 2, VIEW, id(first));
    second
        .requests
        .push(crate::consensus_wire::decode_message_bundle_at(&raw(shield()), Some(2)).unwrap());
    body_root(&mut second);
    save(voter.rig.clock.as_ref(), &second);
    second
}

/// The in-place route asks before it executes, holding nothing meanwhile, and
/// executes on the verdict it waited for.
#[test]
fn the_in_place_route_waits_outside_the_frame_lock() {
    let (voter, frame) = waiting();
    let source = &voter.rig.source;
    assert!(source.frame_execution.try_lock().is_ok(), "FRAME LOCK HELD");
    assert_eq!(source.standing_marker().unwrap(), None, "MARKER WRITTEN");
    assert!(
        source.awaits_finalized_proofs(&frame),
        "the check still runs"
    );
    voter.say(80);
    until("the wait ends", || !source.awaits_finalized_proofs(&frame));
    assert_eq!(source.materialize(&frame).unwrap().processed, 1);
    assert_eq!(voter.runs(), 1, "one check");
}

/// The check of a waiting frame keeps the place the proof worker's memory
/// reserves for finalized frames, also when it runs again after a pause.
#[test]
fn a_check_that_failed_returns_to_the_finalized_frames_place() {
    let told = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = told.clone();
    let voter = Voter::with(move |dir| {
        let worker = answering_worker(dir).with_memory_admission(Arc::new(move |_, frame| {
            seen.lock().unwrap().push(frame);
            Some(Box::new(()) as _)
        }));
        Some(worker)
    });
    voter.say(1);
    let frame = finalized(&voter, &[raw(shield())]);
    let source = &voter.rig.source;
    let queue = crate::admission_verify::global();
    let operation = operation(&voter, &frame);
    assert!(source.awaits_finalized_proofs(&frame));
    until("the check is spent", || queue.failures(&operation) == 3);
    until("the paused check ran again", || {
        assert!(
            source.awaits_finalized_proofs(&frame),
            "a failure is no verdict"
        );
        queue.end_pauses();
        queue.failures(&operation) >= 4
    });
    voter.say(80);
    until("the wait ends", || {
        queue.end_pauses();
        !source.awaits_finalized_proofs(&frame)
    });
    publish(&voter, &frame);
    let told = told.lock().unwrap();
    assert!(told.len() >= 5, "setup: each run asked: {told:?}");
    assert!(
        told.iter().all(|&check| check == FrameCheck::Queued),
        "PLACE LOST: a finalized frame's checks were told {told:?}"
    );
}

/// A check that overruns the worker's wall timeout is waited for like one
/// that fails.
#[test]
fn a_check_that_overruns_is_waited_for() {
    let voter = Voter::with(|dir| {
        let _ = answering_worker(dir);
        WorkerVerifier::new(dir.join("answering.sh"), 600, Duration::from_secs(1)).ok()
    });
    let frame = finalized(&voter, &[raw(shield())]);
    let source = &voter.rig.source;
    let queue = crate::admission_verify::global();
    let operation = operation(&voter, &frame);
    until("three checks overran", || {
        assert!(
            source.awaits_finalized_proofs(&frame),
            "GIVEN UP: a check overran"
        );
        assert!(
            !voter.rig.executor.busy(),
            "SLOT HELD: while checks overran"
        );
        queue.failures(&operation) >= 3
    });
    voter.say(80);
    until("the wait ends", || {
        queue.end_pauses();
        !source.awaits_finalized_proofs(&frame)
    });
    publish(&voter, &frame);
}

/// The log says when a wait starts, that it goes on, that its check keeps
/// failing and what to do, and that it ended: each once.
#[test]
fn a_wait_logs_its_start_its_length_its_failures_and_its_end() {
    let logs = crate::frame_materializer::tests::logged(|| {
        let (voter, frame) = waiting();
        let source = &voter.rig.source;
        let operation = operation(&voter, &frame);
        let queue = crate::admission_verify::global();
        assert!(source.finalized_proof_wait().is_some());
        source.age_finalized_proof_wait(Duration::from_secs(61));
        for _ in 0..3 {
            assert!(source.finalized_proof_wait().is_some());
        }
        voter.say(1);
        until("the check is spent", || queue.failures(&operation) == 3);
        for _ in 0..3 {
            assert!(source.finalized_proof_wait().is_some());
        }
        voter.say(80);
        queue.end_pauses();
        until("the wait ends", || source.finalized_proof_wait().is_none());
    });
    for line in [STARTED, GOES_ON, STOPPED, ENDED] {
        let lines = logs.matches(line).count();
        assert_eq!(lines, 1, "WAIT UNLOGGED: {line:?} {lines} times in {logs}");
    }
    assert!(logs.contains("failures=3"), "{logs}");
}

/// A frame one route waits for is waited for once when another route meets
/// it, and executes once.
#[test]
fn both_routes_share_one_wait() {
    let logs = crate::frame_materializer::tests::logged(|| {
        let (voter, frame) = waiting();
        let pipeline = pipeline(&voter);
        assert!(pipeline.offer(frame.clone()));
        for _ in 0..3 {
            assert!(matches!(pipeline.step(1), FinalizationStep::Retry(_)));
            assert!(voter.rig.source.awaits_finalized_proofs(&frame));
        }
        voter.say(80);
        until("the frame publishes", || {
            matches!(pipeline.step(1), FinalizationStep::Published { .. })
        });
        assert_eq!(voter.runs(), 1, "one check");
        assert!(!voter.rig.source.awaits_finalized_proofs(&frame));
    });
    assert_eq!(
        logs.matches(STARTED).count(),
        1,
        "TWO WAITS: for one frame: {logs}"
    );
}

/// No pull of the prover tree starts while a frame waits, also at a moment
/// when an attempt holds the frame lock.
#[test]
fn a_waiting_frame_holds_the_prover_tree_pull_back() {
    let (voter, frame) = waiting();
    let source = &voter.rig.source;
    assert_eq!(
        source.execution_held_frame(),
        Some(1),
        "PULL UNDER A WAIT: nothing holds the prover tree"
    );
    {
        let _attempt = source.frame_execution.lock().unwrap();
        assert_eq!(
            source.execution_held_frame(),
            Some(1),
            "HOLD UNREAD: while the frame lock was held"
        );
    }
    voter.say(80);
    publish(&voter, &frame);
    assert_eq!(source.execution_held_frame(), None, "the hold ends");
}

/// A pull that ran when the wait began, of a state below the cursor, adopts
/// nothing: the frame does not follow on that state. The root of the tree the
/// pull replaced is forgotten, or the waiting frame's check would pass on it.
/// Nor is that state adopted once the frame waits no longer: the cursor would
/// name a frame the tree lacks.
#[test]
fn a_reconciled_head_does_not_pass_over_a_waiting_frame() {
    let voter = Voter::new();
    let first = finalized(&voter, &[]);
    publish(&voter, &first);
    let source = &voter.rig.source;
    let second = second_after(&voter, &first);
    assert!(source.awaits_finalized_proofs(&second), "setup: it waits");
    let live = source.read_local_prover_root();
    source.hypergraph.record_prover_root(1, vec![7; 32]);
    let adopted = source.adopt_reconciled_head(0, [&[]; 4]).unwrap();
    assert_eq!(
        adopted,
        ReconciledHead::Held(2),
        "PASSED OVER: an older state was adopted under a waiting frame"
    );
    assert_eq!(
        source.hypergraph.prover_root_at(1),
        Some(live),
        "REPLACED ROOT KEPT: the waiting frame is checked against it"
    );
    voter.say(80);
    until("the wait ends", || source.finalized_proof_wait().is_none());
    assert!(!source.verify_prover_root(2, &[1; 32], &[2; 32], &[]));
    let adopted = source.adopt_reconciled_head(0, [&[]; 4]).unwrap();
    assert_eq!(
        adopted,
        ReconciledHead::Behind { cursor: 1 },
        "MOVED BACK: a state below the cursor was adopted at the cursor"
    );
    assert!(source.prover_root_mismatch_detected());
}

/// A pull that ran when the wait began, of a state that holds the frame, is
/// adopted: refused, the frame would execute on a tree it is part of. The wait
/// ends with it, without the check.
#[test]
fn a_pulled_state_that_holds_the_waiting_frame_is_adopted() {
    for head in [1, 5] {
        let (voter, frame) = waiting();
        let source = &voter.rig.source;
        let adopted = source.adopt_reconciled_head(head, [&[]; 4]).unwrap();
        assert_eq!(
            adopted,
            ReconciledHead::Adopted { from: 0, to: head },
            "PULLED FOR NOTHING: the tree stays under the waiting frame"
        );
        assert_eq!(source.execution_held_frame(), None, "HELD FOR EVER");
        assert_eq!(source.finalized_proof_wait(), None, "HELD FOR EVER");
        assert!(!source.awaits_finalized_proofs(&frame), "WAITS AGAIN");
    }
}

/// At the tip a pull that ran when the wait began is of the state the frame
/// follows on. It is adopted, and the frame still waits, still holds the next
/// pull back and executes on it.
#[test]
fn a_pulled_state_the_waiting_frame_follows_on_is_adopted() {
    let voter = Voter::new();
    let first = finalized(&voter, &[]);
    publish(&voter, &first);
    let source = &voter.rig.source;
    let second = second_after(&voter, &first);
    assert!(source.awaits_finalized_proofs(&second), "setup: it waits");
    let adopted = source.adopt_reconciled_head(1, [&[]; 4]).unwrap();
    assert_eq!(
        adopted,
        ReconciledHead::Adopted { from: 1, to: 1 },
        "PULLED FOR NOTHING: the frame's parent state is not adopted"
    );
    assert_eq!(source.proof_awaited_frame(), Some(2), "NOT CHECKED");
    assert_eq!(source.execution_held_frame(), Some(2), "NOT HELD");
    assert!(source.awaits_finalized_proofs(&second), "NOT CHECKED");
    voter.say(80);
    until("the wait ends", || !source.awaits_finalized_proofs(&second));
    assert_eq!(source.materialize(&second).unwrap().processed, 1);
}

/// A frame with a proof to check that is stored while the prover tree is
/// pulled, before execution here asked for any verdict, is none a process
/// before this one waited for. The pulled state is adopted if it holds it.
#[test]
fn a_frame_stored_during_a_pull_does_not_refuse_its_adoption() {
    let voter = Voter::new();
    let source = &voter.rig.source;
    assert_eq!(source.execution_held_frame(), None, "setup: a pull starts");
    let frame = finalized(&voter, &[raw(shield())]);
    save(voter.rig.clock.as_ref(), &frame);
    assert_eq!(source.execution_held_frame(), Some(1), "setup: held");
    let adopted = source.adopt_reconciled_head(5, [&[]; 4]).unwrap();
    assert_eq!(
        adopted,
        ReconciledHead::Adopted { from: 0, to: 5 },
        "PULLED FOR NOTHING: the tree stays under the frame"
    );
}

/// A process that starts at a frame the one before it waited for holds the
/// prover tree before it asked for any verdict, and before its cursor is
/// read from the store.
#[test]
fn a_restarted_node_holds_the_frame_it_waited_for() {
    let voter = Voter::new();
    let first = finalized(&voter, &[]);
    publish(&voter, &first);
    second_after(&voter, &first);
    let source = &voter.rig.source;
    let restarted = FrameMaterializer::new(
        source.execution_manager.clone(),
        source.prover_registry.clone(),
        source.clock_store.clone(),
        source.hypergraph.clone(),
        source.hypergraph_store.clone(),
        Arc::new(crate::rewards::OptRewardIssuance),
        vec![8; 32],
        true,
    );
    assert_eq!(restarted.last_materialized_frame(), 0, "setup: not seeded");
    assert_eq!(
        restarted.execution_held_frame(),
        Some(2),
        "RESTART FORGOT THE WAIT: the prover tree may be pulled"
    );
    let adopted = restarted.adopt_reconciled_head(0, [&[]; 4]).unwrap();
    assert_eq!(adopted, ReconciledHead::Held(2));
    assert_eq!(voter.runs(), 0, "to read the hold checks nothing");
}

/// An operation state refuses is not waited for: the frame executes without
/// its check.
#[test]
fn an_operation_state_refuses_does_not_hold_a_finalized_frame() {
    let voter = Voter::new();
    let frame = finalized(&voter, &[raw(shield_of(COINS.end))]);
    assert!(
        !voter.rig.source.awaits_finalized_proofs(&frame),
        "REFUSED WAITED FOR: its check changes nothing"
    );
    publish(&voter, &frame);
    assert_eq!(voter.runs(), 0, "nothing was checked");
}

/// An operation that an earlier one of its frame makes valid is found without
/// a verdict only by execution, which stops there instead of checking it.
/// On both atomic routes the frame then waits, and executes whole.
#[test]
fn an_operation_its_own_frame_admits_is_not_checked_inside_execution() {
    let (_pair, voter, messages) = deploying();
    voter.say(80);
    let frame = finalized(&voter, &messages);
    let source = &voter.rig.source;
    assert!(!source.awaits_finalized_proofs(&frame), "setup: refused");
    let first = voter
        .rig
        .executor
        .attempt_finalization(&frame, &voter.rig.verifier);
    assert!(
        matches!(first, GlobalFinalizationAttempt::Unverified),
        "CHECKED INSIDE EXECUTION: the first attempt ended as {first:?}"
    );
    save(voter.rig.clock.as_ref(), &frame);
    let mut done = None;
    until("the frame publishes", || {
        match source.materialize_canonical_atomically(&frame, limits()) {
            CanonicalAttempt::Published(result) => done = Some(result.processed),
            CanonicalAttempt::Unverified => {}
            other => panic!("CHECKED INSIDE EXECUTION: a later attempt ended as {other:?}"),
        }
        done.is_some()
    });
    assert_eq!(done, Some(2), "both operations executed");
    assert_eq!(voter.runs(), 1, "one check");
    assert_eq!(source.execution_held_frame(), None);
}

/// Without a proof worker no verdict would come: execution says so, as
/// before, and nothing waits.
#[test]
fn an_archive_without_a_proof_worker_does_not_wait() {
    let voter = Voter::with(|_| None);
    let frame = finalized(&voter, &[raw(shield())]);
    let source = &voter.rig.source;
    assert!(
        !source.awaits_finalized_proofs(&frame),
        "WAITS WITHOUT A WORKER: for a verdict none gives"
    );
    let attempt = voter
        .rig
        .executor
        .attempt_finalization(&frame, &voter.rig.verifier);
    let GlobalFinalizationAttempt::Unavailable { error, .. } = attempt else {
        panic!("WAITS WITHOUT A WORKER: the attempt ended as {attempt:?}");
    };
    assert!(error.to_string().contains("is not configured"), "{error}");
    assert_eq!(source.finalized_proof_wait(), None);
    assert_eq!(source.execution_held_frame(), None);
}

/// A frame the cursor reached is not waited for, whether the wait began
/// before or would begin after.
#[test]
fn a_wait_ends_once_the_cursor_reached_its_frame() {
    let (voter, frame) = waiting();
    let source = &voter.rig.source;
    let other = finalized(&voter, &[]);
    source.materialize(&other).unwrap();
    assert_eq!(source.last_materialized_frame(), 1);
    assert_eq!(
        source.execution_held_frame(),
        None,
        "HELD FOR GOOD: by a frame the cursor passed"
    );
    assert_eq!(source.finalized_proof_wait(), None);
    assert!(!source.awaits_finalized_proofs(&frame));
    assert_eq!(source.execution_held_frame(), None);
}

/// While its frame waits an archive votes for no child of it and proposes
/// none, and what it reports as executed stays below the frame. It votes once
/// the frame is published.
#[test]
fn an_archive_with_a_waiting_frame_builds_nothing_on_it() {
    let (voter, frame) = waiting();
    let source = &voter.rig.source;
    let reported = (
        source.last_materialized_frame(),
        source.current_frame.as_ref().unwrap().materialized(),
    );
    assert_eq!(reported, (0, 0), "GAP HIDDEN: a waiting frame read as done");
    voter.rig.put(&frame);
    voter.seam.note_frame(id(&frame), 1);
    let expected = executed(&voter.rig, &frame);
    let child = voter.child(&expected.source, &frame, VIEW, &[]);
    assert_eq!(voter.waits(&child), Ok(()), "VOTED FOR A CHILD");
    let proposed = voter.seam.propose_with_context(voter.rig.context(&frame));
    assert!(proposed.is_none(), "PROPOSED A CHILD: of a waiting frame");
    assert_eq!(source.proof_awaited_frame(), Some(1));
    // The vote and the proposal lacked the same verdict: its check is still
    // the frame's.
    let queue = crate::admission_verify::global();
    assert!(queue.keeps_finalized(&operation(&voter, &frame)));
    voter.say(80);
    publish(&voter, &frame);
    assert!(voter.answer(&child), "it votes once the frame is published");
    assert!(comes(PROGRESS_LIMIT, || !voter.rig.executor.busy()));
}
