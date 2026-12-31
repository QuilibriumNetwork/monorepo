//! How a vote gets the verdicts it waits for: which checks it runs again,
//! what its proofs may displace, and what lifts a refusal.
use super::*;
use quil_lattice_ct::confidential::relation::backend::worker_client::FrameCheck;

impl Voter {
    /// The operations `proposed` carries, by the queue's name for each.
    fn operations(&self, proposed: &Proposed) -> Vec<[u8; 32]> {
        let frame = crate::consensus_wire::decode_global_frame(&proposed.bytes).unwrap();
        let routed = self.rig.executor.routed_bundles(&frame).unwrap();
        let number = frame.header.unwrap().frame_number;
        let asked = self.rig.executor.vote_operations(number, &routed);
        asked.iter().map(|operation| operation.digest).collect()
    }
}

/// While its operation has no verdict the vote never takes the GLOBAL
/// execution slot; its full checks run when the proposal comes and once more
/// before the yes, not at every ask between them.
#[test]
fn a_waiting_vote_takes_no_slot_and_repeats_no_check() {
    let voter = Voter::new();
    let proposed = voter.proposed(VIEW, &[raw(shield())]);
    assert_eq!(voter.waits(&proposed), Ok(()));
    let taken = voter.rig.executor.times_taken();
    assert_eq!(taken, 0, "SLOT TAKEN: by a vote without a verdict");
    let checked = voter.seam.times_checked();
    assert_eq!(checked, 1, "CHECKED AGAIN: at each of {ASKS} asks");
    voter.say(80);
    assert!(voter.answer(&proposed));
    assert_eq!(voter.rig.executor.times_taken(), 1, "the yes executes once");
    assert_eq!(
        voter.seam.times_checked(),
        2,
        "a full check precedes the yes"
    );
}

/// A check that failed as often as it is tried at once is tried again later,
/// while the operation is still carried, and its verdict ends the wait.
#[test]
fn a_spent_check_is_tried_again_and_ends_in_a_yes() {
    let voter = Voter::new();
    voter.say(1);
    let proposed = voter.proposed(VIEW, &[raw(shield())]);
    assert_eq!(voter.waits(&proposed), Ok(()));
    queue_ran();
    let runs = voter.runs();
    assert_eq!(runs, 3, "setup: the check is spent");
    let queue = crate::admission_verify::global();
    let operation = voter.operations(&proposed)[0];
    assert_eq!(queue.failures(&operation), 3);
    assert_eq!(voter.waits(&proposed), Ok(()), "failures are no verdict");
    voter.say(80);
    queue.end_pauses();
    let begun = Instant::now();
    while voter.runs() == runs {
        assert!(
            begun.elapsed() < RETURN_WITHIN,
            "NEVER TRIED AGAIN: the operation has no verdict and nothing seeks one"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(voter.answer(&proposed));
}

/// The place the proof worker's memory keeps for finalized frames is not a
/// vote's, whichever of its proofs asks: any leader chooses those.
#[test]
fn a_votes_checks_take_no_place_kept_for_finalized_frames() {
    let told = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = told.clone();
    let voter = Voter::with(move |dir| {
        let worker = answering_worker(dir).with_memory_admission(Arc::new(move |_, frame| {
            seen.lock().unwrap().push(frame);
            Some(Box::new(()) as _)
        }));
        Some(worker)
    });
    voter.say(80);
    let messages = [0, 1].map(|n| raw(shield_of(COINS.start + n)));
    assert!(voter.answer(&voter.proposed(VIEW, &messages)));
    let told = told.lock().unwrap();
    assert!(told.len() >= 2, "setup: both asked for memory: {told:?}");
    assert!(
        told.iter().all(|&frame| frame == FrameCheck::No),
        "PLACE OF A FINALIZED FRAME TAKEN: a vote's checks were told {told:?}"
    );
}

/// The declining line names the frame, the operation, where it stands and
/// what to check, and nothing of its content.
#[test]
fn a_vote_declined_for_a_missing_verdict_names_the_operation() {
    let voter = Voter::new();
    let proposed = voter.proposed(VIEW, &[raw(shield())]);
    assert_eq!(voter.waits(&proposed), Ok(()));
    let logs = crate::frame_materializer::tests::logged(|| {
        let patience = quil_cw_consensus::adapters::VERIFY_PATIENCE;
        voter
            .seam
            .verify_patience_ran_out(proposed.context, patience)
    });
    let operation = hex::encode(&voter.operations(&proposed)[0][..8]);
    for part in [
        "GLOBAL vote declined",
        "frame 1 carries",
        &operation,
        "standing: unchecked",
        "failed checks: 0",
        "check=",
    ] {
        assert!(
            logs.contains(part),
            "DECLINE UNNAMED: no {part:?} in {logs}"
        );
    }
}

/// A vote reads where an operation stands in the published state. One that
/// only an earlier operation of its own frame admits is refused there, so
/// the vote waits and nothing is checked: the frame is lost.
#[test]
fn an_operation_its_own_frame_admits_waits_like_a_refused_one() {
    let (_, voter, messages) = deploying();
    voter.say(80);
    let waited = voter.waits(&voter.proposed(VIEW, &messages));
    assert_eq!(waited, Ok(()), "LIFTED IN THE FRAME: no verdict here");
    queue_ran();
    assert_eq!(voter.runs(), 0, "nothing was checked");
}

/// One that an unfinalized ancestor admits waits until that ancestor is
/// published; then it is checked, and the vote is a yes.
#[test]
fn an_operation_an_ancestor_admits_is_checked_once_that_is_published() {
    let (pair, voter, [deploy, mint]) = deploying();
    voter.say(80);
    let mut ancestor = ancestor_of(&voter.rig, &[deploy]);
    voter.rig.put(&ancestor);
    voter.seam.note_frame(id(&ancestor), 1);
    // A node of its own that executed the deployment, which needs no proof.
    let expected = token_fixture_seeded(voter.rig.signer.public_key(), None, |crdt| {
        pair.deploy.seed(crdt);
        pair.mint.seed(crdt);
    });
    save(expected.clock.as_ref(), &voter.genesis);
    let outcome = expected.source.materialize(&ancestor).unwrap();
    assert_eq!(outcome.processed, 1, "setup: the token is deployed");
    let child = voter.child(&expected.source, &ancestor, VIEW, &[mint]);
    assert_eq!(
        voter.waits(&child),
        Ok(()),
        "LIFTED BY AN ANCESTOR: the published state refuses it"
    );
    assert_eq!(voter.runs(), 0, "nothing was checked");
    certify_parent(&mut ancestor, &voter.rig.signer, 0, 0);
    let published = voter
        .rig
        .executor
        .attempt_finalization(&ancestor, &voter.rig.verifier);
    assert!(
        matches!(published, GlobalFinalizationAttempt::Published(_)),
        "setup: the ancestor is published"
    );
    assert!(voter.answer(&child), "publication lifted the refusal");
    assert_eq!(voter.runs(), 1, "the worker judged it");
}

/// A deployable token, a voter, and the two messages of a sender who deploys
/// the token and mints on it.
pub(super) fn deploying() -> (Pair, Voter, [Vec<u8>; 2]) {
    let pair = Pair::new();
    let dir = tempfile::tempdir().unwrap();
    let rig = pair.rig(answering_worker(dir.path()));
    let messages = pair.bundles(&rig).map(|bundle| canonical(&bundle));
    (pair, Voter::over(dir, rig), messages)
}
