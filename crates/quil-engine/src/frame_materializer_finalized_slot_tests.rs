//! A finalized frame whose confidential operation has no verdict here leaves
//! GLOBAL execution free, and the node up, for as long as the check takes.
use super::*;
use crate::global_finalization::{
    FinalizationStep, FinalizedFrameAnnouncer, GlobalFinalizationLimits, GlobalFinalizationPipeline,
};

/// Within which execution must come free while a check runs: it is asked
/// again meanwhile, so only a held one takes this long.
const FREE_WITHIN: Duration = Duration::from_secs(20);

/// Whether `true_now` is true at one of the looks within `limit`.
pub(super) fn comes(limit: Duration, mut true_now: impl FnMut() -> bool) -> bool {
    let begun = Instant::now();
    loop {
        if true_now() {
            return true;
        }
        if begun.elapsed() >= limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Wait for `true_now`, the progress `what` names.
pub(super) fn until(what: &str, true_now: impl FnMut() -> bool) {
    assert!(comes(PROGRESS_LIMIT, true_now), "never: {what}");
}

/// Frame 1 carrying `messages`, finalized.
pub(super) fn finalized(voter: &Voter, messages: &[Vec<u8>]) -> GlobalFrame {
    let mut frame = ancestor_of(&voter.rig, messages);
    certify(&mut frame, &voter.rig.signer, 0);
    frame
}

/// Publish `frame` as the finalization worker does: until it is.
pub(super) fn publish(voter: &Voter, frame: &GlobalFrame) {
    let mut last = String::new();
    let published = comes(PROGRESS_LIMIT, || {
        match voter
            .rig
            .executor
            .attempt_finalization(frame, &voter.rig.verifier)
        {
            GlobalFinalizationAttempt::Published(_) => true,
            GlobalFinalizationAttempt::Unavailable { error, .. }
            | GlobalFinalizationAttempt::Rejected(error) => {
                last = error.to_string();
                false
            }
            _ => false,
        }
    });
    assert!(published, "the finalized frame never published: {last}");
}

pub(super) fn pipeline(voter: &Voter) -> GlobalFinalizationPipeline {
    let rig = &voter.rig;
    GlobalFinalizationPipeline::new(
        rig.executor.clone(),
        rig.verifier.clone(),
        rig.clock.clone(),
        FinalizedFrameAnnouncer::new(Arc::new(|_, _| {}), None, Vec::new()),
        GlobalFinalizationLimits {
            max_queued: 8,
            max_attempts: 3,
            busy_patience: Duration::from_secs(60),
            retry: Duration::from_millis(1),
            max_ahead: 32,
        },
    )
}

/// While the check of a finalized frame's operation runs, neither the
/// execution slot nor the frame lock is held, and a vote takes the slot.
#[test]
fn a_finalized_frames_check_leaves_the_execution_slot_to_votes() {
    let voter = Voter::new();
    let frame = finalized(&voter, &[raw(shield())]);
    let empty = voter.proposed(VIEW, &[]);
    let (slot, lock, vote) = std::thread::scope(|scope| {
        scope.spawn(|| publish(&voter, &frame));
        until("the worker is asked", || voter.runs() == 1);
        let slot = comes(FREE_WITHIN, || !voter.rig.executor.busy());
        let lock = comes(FREE_WITHIN, || {
            voter.rig.source.frame_execution.try_lock().is_ok()
        });
        let vote = slot && comes(FREE_WITHIN, || voter.vote(&empty) == Some(true));
        voter.say(80);
        (slot, lock, vote)
    });
    assert!(
        slot,
        "SLOT HELD: by a finalized frame while its operation was checked"
    );
    assert!(
        lock,
        "FRAME LOCK HELD: by a finalized frame while its operation was checked"
    );
    assert!(vote, "NO VOTE: while a finalized frame's check ran");
    assert_eq!(voter.runs(), 1, "one check");
    assert_eq!(voter.rig.source.last_materialized_frame(), 1);
}

/// A check that keeps failing counts as no failed attempt at the frame: it is
/// neither given to the in-place path, which stops the node, nor given up. It
/// publishes once a check ends.
#[test]
fn a_check_that_keeps_failing_neither_spends_attempts_nor_ends_the_wait() {
    let voter = Voter::new();
    voter.say(1);
    let pipeline = pipeline(&voter);
    assert!(pipeline.offer(finalized(&voter, &[raw(shield())])));
    let mut steps = 0;
    until("the check failed three times", || {
        steps += 1;
        let step = pipeline.step(1);
        assert!(
            matches!(step, FinalizationStep::Retry(_)),
            "ATTEMPTS SPENT: step {steps} ended as {step:?}"
        );
        assert!(
            !pipeline.attempted(1),
            "MISSED VERDICT COUNTED: as a failed attempt at step {steps}"
        );
        steps >= 10 && voter.runs() >= 3
    });
    voter.say(80);
    let queue = crate::admission_verify::global();
    until("the frame publishes", || {
        queue.end_pauses();
        matches!(pipeline.step(1), FinalizationStep::Published { .. })
    });
    assert_eq!(voter.rig.source.last_materialized_frame(), 1);
}
