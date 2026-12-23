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

/// T9, a member's arm: on the thread whose proposal over the ancestor gave
/// up (its proofs queued), a vote over the same ancestor verifies them as
/// every member does: the cached-only scope covered the proposal's call
/// only. The queued proofs' job reads the source's engines for a moment as
/// it starts, and a vote capturing them just then ends as busy: it is asked
/// again, as the consensus adapter asks a deferred vote.
#[test]
fn a_vote_after_a_proposal_gave_up_verifies_the_ancestor() {
    let dir = tempfile::tempdir().unwrap();
    let (rig, parent, executor) = ancestor_rig(dir.path());
    let context = rig.context(&parent);
    let (blocks, verifier) = (&rig.blocks, &*rig.verifier);
    let misses = ANCESTRY_MISSES.load(Ordering::Relaxed);
    let (proposed_tx, proposed) = std::sync::mpsc::channel();
    let (voted_tx, voted) = std::sync::mpsc::channel();
    let (ended, busy) = std::thread::scope(|scope| {
        let executor = &executor;
        scope.spawn(move || {
            let proposal = executor.prepare(context, 1, blocks, verifier, true);
            let missed = proposal.err().is_some_and(|e| is_not_verified_here_yet(&e));
            let leaked = quil_execution::token_intrinsic::dispatch::executing_cached_only();
            let _ = proposed_tx.send((missed, leaked));
            let begun = Instant::now();
            let vote = loop {
                match executor.prepare(context, 1, blocks, verifier, false) {
                    Err(error)
                        if quil_execution::source_busy(&error)
                            && begun.elapsed() < PROGRESS_LIMIT =>
                    {
                        eprintln!("T9: the vote is asked again: {error:#}");
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    vote => break vote.map(|_| ()).map_err(|error| format!("{error:#}")),
                }
            };
            let _ = voted_tx.send(vote);
        });
        let Ok((missed, leaked)) = proposed.recv_timeout(PROGRESS_LIMIT) else {
            std::fs::write(dir.path().join("release"), b"").unwrap();
            panic!("T9 SETUP: the proposal did not give up");
        };
        // Progress: the worker is asked, or the vote ends first. A vote
        // that verifies waits on the held worker until released.
        let begun = Instant::now();
        let ended = loop {
            if !missed || leaked {
                break None;
            }
            if dir.path().join("started").exists() {
                break voted.recv_timeout(RETURN_WITHIN).ok();
            }
            if let Ok(vote) = voted.try_recv() {
                break Some(vote);
            }
            assert!(
                begun.elapsed() < PROGRESS_LIMIT,
                "the vote neither reached the worker nor ended"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        let busy = executor.busy();
        std::fs::write(dir.path().join("release"), b"").unwrap();
        assert!(missed, "T9: the proposal gave up as not verified here yet");
        assert!(
            !leaked,
            "CACHED-ONLY LEAKED TO A VOTE: the scope outlived the proposal's call"
        );
        (ended, busy)
    });
    assert!(
        ANCESTRY_MISSES.load(Ordering::Relaxed) > misses,
        "T9: the ancestor's proofs were queued"
    );
    assert!(
        ended.is_none() && busy,
        "CACHED-ONLY LEAKED TO A VOTE: a vote over the ancestor did not verify its proof: \
         it ended as {ended:?}, the lease held: {busy}"
    );
}
