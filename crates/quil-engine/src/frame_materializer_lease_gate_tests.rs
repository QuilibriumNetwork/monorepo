//! The GLOBAL leader's gate on confidential proofs it has not verified, and
//! the cached-only scope of a proposal's ancestry: what keeps the proof
//! worker off the GLOBAL execution lease.
use super::*;
use crate::frame_materializer::selected_parent::ANCESTRY_MISSES;
use crate::global_proof_lane::GlobalProofLane;
use crate::leader_provider::{ConfidentialGate, NO_VERIFIER};
use quil_execution::manager::{is_not_verified_here_yet, NOT_VERIFIED_HERE_YET};
use std::sync::atomic::Ordering;

/// A worker that counts each verification in `runs` and rejects it.
fn rejecting_worker(dir: &Path) -> WorkerVerifier {
    let script = dir.join("reject.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat > /dev/null\necho run >> '{}'\nexit 81\n",
            dir.join("runs").display(),
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    WorkerVerifier::new(script, 600, Duration::from_secs(600))
        .and_then(|w| w.with_concurrency(2))
        .unwrap()
}

fn runs(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join("runs"))
        .map(|text| text.lines().count())
        .unwrap_or(0)
}

/// The leader's gate on `message` for the frame after the deployment,
/// offering to `lane`.
fn gate(rig: &Rig, lane: &Arc<GlobalProofLane>, message: &[u8]) -> ConfidentialGate {
    rig.leader
        .confidential_gate_with(Some(lane), &rig.source.execution_manager, 2, message)
}

/// T2: a GLOBAL message whose proof this node has not verified is held
/// out of the proposal and offered to the GLOBAL proof lane, and nothing
/// verifies it on the leader's thread.
#[test]
fn an_unverified_proof_is_held_and_offered_to_the_lane() {
    let dir = tempfile::tempdir().unwrap();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let rig = Rig::over(
        signer.clone(),
        token_fixture(signer.public_key(), held_worker(dir.path())),
    );
    let lane = GlobalProofLane::new(1, false);
    let message = raw(shield());
    let gated = gate(&rig, &lane, &message);
    std::fs::write(dir.path().join("release"), b"").unwrap();
    assert_eq!(
        gated,
        ConfidentialGate::Hold(NOT_VERIFIED_HERE_YET),
        "UNVERIFIED NOT HELD: the leader did not hold an unverified proof"
    );
    assert!(
        lane.pending(&crate::admission_verify::digest(&message)),
        "T2: the held message is offered to the lane"
    );
    assert!(
        !dir.path().join("started").exists(),
        "T2: nothing verified it on the leader's thread"
    );
}

/// T3: a message whose proof this node's verifier rejected is refused at
/// once, from the cached verdict, without verifying it again.
#[test]
fn a_cached_rejection_is_refused_without_verifying_again() {
    let dir = tempfile::tempdir().unwrap();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let rig = Rig::over(
        signer.clone(),
        token_fixture(signer.public_key(), rejecting_worker(dir.path())),
    );
    let lane = GlobalProofLane::new(1, false);
    let message = raw(shield());
    assert_eq!(
        gate(&rig, &lane, &message),
        ConfidentialGate::Hold(NOT_VERIFIED_HERE_YET),
        "T3 SETUP: held until verified"
    );
    assert!(lane.run_one(), "T3 SETUP: the lane verified it");
    assert_eq!(runs(dir.path()), 1, "T3 SETUP: the worker ran once");
    assert_eq!(
        gate(&rig, &lane, &message),
        ConfidentialGate::Refuse,
        "REJECTED NOT REFUSED: a cached rejection was not refused"
    );
    assert_eq!(
        runs(dir.path()),
        1,
        "T3: the refusal verified nothing again"
    );
}

/// T11: a leader without a proof worker holds a confidential message under
/// its own reason, queueing nothing.
#[test]
fn a_leader_without_a_verifier_holds_a_confidential_message() {
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let rig = Rig::over(
        signer.clone(),
        token_fixture_with(signer.public_key(), None),
    );
    let lane = GlobalProofLane::new(1, false);
    let message = raw(shield());
    assert_eq!(
        gate(&rig, &lane, &message),
        ConfidentialGate::Hold(NO_VERIFIER),
        "NO VERIFIER RODE: a leader without a verifier carried an unverified proof"
    );
    assert!(
        !lane.pending(&crate::admission_verify::digest(&message)),
        "T11: nothing is queued without a verifier"
    );
}

/// `rig`'s canonical registry.
fn canonical(rig: &Rig) -> &quil_execution::SharedProverRegistry {
    rig.source
        .prover_registry
        .as_any()
        .and_then(|r| r.downcast_ref())
        .unwrap()
}

/// REGISTRY-ERROR-RETRIES, a proposal: a leader that cannot tell which venue
/// executes a message holds it and says what to do, at the first message and
/// at every 100th; once it can tell, the message takes its usual gate.
#[test]
fn a_leader_with_an_unreadable_registry_holds_the_message() {
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let rig = Rig::over(
        signer.clone(),
        token_fixture_with(signer.public_key(), None),
    );
    let lane = GlobalProofLane::new(1, false);
    let message = raw(shield());
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _logs = logs.install();

    canonical(&rig).poison_for_tests();
    for _ in 0..200 {
        let gated = gate(&rig, &lane, &message);
        assert!(
            matches!(gated, ConfidentialGate::Hold(reason)
                if reason.contains("prover registry unreadable")),
            "ROUTED BLIND: {gated:?}"
        );
    }
    let lines = logs
        .lines_with("the frame or message is not at fault")
        .len();
    // The count is the process's, and nothing else here fails so.
    assert_eq!(lines, 3, "UNBOUNDED OR SILENT: the 1st, 100th and 200th");

    canonical(&rig).repair_for_tests();
    assert_eq!(
        gate(&rig, &lane, &message),
        ConfidentialGate::Hold(NO_VERIFIER)
    );
}

/// REGISTRY-ERROR-RETRIES, proof intake: an arriving message whose venue
/// cannot be told is not offered to a verifier it may not need.
#[test]
fn an_unreadable_registry_offers_no_arrival() {
    let dir = tempfile::tempdir().unwrap();
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let rig = Rig::over(
        signer.clone(),
        token_fixture(signer.public_key(), rejecting_worker(dir.path())),
    );
    let offer = || {
        crate::global_proof_lane::offer_arrival(
            &rig.source.execution_manager,
            &*rig.source.prover_registry,
            &raw(shield()),
            2,
            crate::global_proof_lane::Sender::Other,
        )
    };
    canonical(&rig).poison_for_tests();
    assert!(offer().is_none(), "OFFERED BLIND");
    canonical(&rig).repair_for_tests();
    assert!(offer().is_some(), "a readable registry offers it");
}

/// T10: the leader's route of a collected message agrees with the
/// materializer's for a frame carrying it.
#[test]
fn the_leader_routes_a_message_as_the_materializer_does() {
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let rig = Rig::over(
        signer.clone(),
        token_fixture_with(signer.public_key(), None),
    );
    let message = raw(shield());
    let number = 2;
    let route = crate::frame_materializer::global_message_route(
        &message,
        number,
        rig.source.execution_manager.pricing_network(),
        &*rig.source.prover_registry,
    )
    .unwrap()
    .expect("T10 SETUP: the message decodes");
    let frame = GlobalFrame {
        header: Some(GlobalFrameHeader {
            frame_number: number,
            ..Default::default()
        }),
        requests: vec![
            crate::consensus_wire::decode_message_bundle_at(&message, Some(number)).unwrap(),
        ],
    };
    let routed = rig.source.routed_global_bundles(&frame).unwrap();
    assert_eq!(routed.len(), 1, "T10 SETUP: the frame routes one bundle");
    assert_eq!(
        hex::encode(&route),
        hex::encode(&routed[0].0),
        "ROUTES DIFFER: the leader routes the message elsewhere than the materializer"
    );
}

/// T9, a member's arm: a vote over an ancestor whose proofs this node has not
/// verified gives up as the proposal before it did, leaving the execution
/// lease free while the queue verifies them, and can execute the ancestor
/// once that is done. A queued check reads the source's engines for a moment
/// as it starts, and a vote capturing them just then ends as busy: it is
/// asked again, as the consensus adapter asks a deferred vote.
#[test]
fn a_vote_after_a_proposal_gave_up_gives_up_too_until_the_queue_verified() {
    let dir = tempfile::tempdir().unwrap();
    let (rig, parent, executor) = ancestor_rig(dir.path());
    let context = rig.context(&parent);
    let (blocks, verifier) = (&rig.blocks, &*rig.verifier);
    let misses = ANCESTRY_MISSES.load(Ordering::Relaxed);
    let begun = Instant::now();
    let prepare = |for_proposal| loop {
        match executor.prepare(context, 1, blocks, verifier, for_proposal) {
            Err(error) if quil_execution::source_busy(&error) => {
                assert!(
                    begun.elapsed() < PROGRESS_LIMIT,
                    "T9: still busy: {error:#}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            ended => break ended.map(|_| ()),
        }
    };
    // Off this thread: a call that verified would wait for the held worker.
    let (sent, asked) = std::sync::mpsc::channel();
    let answers = std::thread::scope(|scope| {
        let prepare = &prepare;
        scope.spawn(move || {
            for for_proposal in [true, false] {
                let ended = prepare(for_proposal);
                let missed = ended.err().is_some_and(|e| is_not_verified_here_yet(&e));
                let leaked = quil_execution::token_intrinsic::dispatch::executing_cached_only();
                let _ = sent.send((missed, leaked));
            }
        });
        let answers: Vec<_> = (0..2)
            .map_while(|_| asked.recv_timeout(PROGRESS_LIMIT).ok())
            .collect();
        // The queue asked the worker, which is held; the lease is not.
        let checking = || dir.path().join("started").exists() && !executor.busy();
        while answers.len() == 2 && !checking() && begun.elapsed() < PROGRESS_LIMIT {
            std::thread::sleep(Duration::from_millis(20));
        }
        let free = checking();
        std::fs::write(dir.path().join("release"), b"").unwrap();
        (answers, free)
    });
    assert_eq!(
        answers,
        (vec![(true, false); 2], true),
        "VERIFIED ON A VOTE: whether the proposal and the vote missed and leaked their \
         cached-only scope, and whether the worker was asked with the lease free"
    );
    assert!(
        ANCESTRY_MISSES.load(Ordering::Relaxed) > misses,
        "T9: the ancestor's proofs were queued"
    );
    while let Err(error) = prepare(false) {
        assert!(
            is_not_verified_here_yet(&error) && begun.elapsed() < PROGRESS_LIMIT,
            "T9: the ancestor's proofs are verified: {error:#}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}
