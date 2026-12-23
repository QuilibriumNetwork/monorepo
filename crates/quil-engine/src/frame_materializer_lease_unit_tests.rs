//! A shard frame header, or fee vote fence evidence, submitted in one bundle
//! with a token request: the header reaches GLOBAL whatever becomes of its
//! companion, and the companion meets the leader's gate on confidential
//! proofs.
use super::*;
use crate::global_proof_lane::{GlobalProofLane, LaneVerdict, Sender};
use crate::leader_provider::ConfidentialGate;
use crate::message_collector::{fee_fence_keys, ShardFrameVerdict, SubmitOutcome};
use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
use quil_execution::manager::NOT_VERIFIED_HERE_YET;
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

const ACCEPT: u8 = 80;
const REJECT: u8 = 81;

/// A worker that counts each verification in `runs` and answers `verdict`.
fn planted_worker(dir: &Path, verdict: u8) -> WorkerVerifier {
    let script = dir.join("verdict.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat > /dev/null\necho run >> '{}'\nexit {verdict}\n",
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

/// A rig holding the shield's coin whose collector verifies shard frames,
/// as an archive's does, and finds each valid.
fn rig(dir: &Path, verdict: u8) -> Rig {
    let signer = Arc::new(quil_crypto::FalconSigner::generate());
    let fixture = token_fixture(signer.public_key(), planted_worker(dir, verdict));
    let rig = Rig::over(signer, fixture);
    rig.collector
        .set_shard_frame_verifier(Arc::new(|_: &[u8]| ShardFrameVerdict::Valid));
    rig
}

fn bundle(requests: Vec<Option<CanonicalMessageRequest>>) -> Vec<u8> {
    CanonicalMessageBundle {
        requests,
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// A shard frame header anchored in frame 2's window. Its vote of 0 makes it
/// fee vote fence evidence where votes are bounded at its anchor.
fn header() -> Option<CanonicalMessageRequest> {
    let header = FrameHeader {
        address: vec![0x11; 32],
        frame_number: 3,
        global_frame_number: 1,
        ..Default::default()
    };
    Some(CanonicalMessageRequest {
        inner_type_prefix: TYPE_FRAME_HEADER,
        inner_bytes: header.to_canonical_bytes().unwrap(),
    })
}

/// The header alone, the token request alone, and both in one bundle.
fn header_token_mixed() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let token = CanonicalMessageBundle::from_canonical_bytes(&raw(shield()))
        .unwrap()
        .requests;
    (
        bundle(vec![header()]),
        bundle(token.clone()),
        bundle([vec![header()], token].concat()),
    )
}

/// The messages frame 2's proposal carries.
fn propose(rig: &Rig) -> Vec<Vec<u8>> {
    let parent = rig.deploy();
    rig.put(&parent);
    let executor = GlobalParentExecutor::new(
        rig.source.clone(),
        rig.leader.clone(),
        0,
        0,
        rig.genesis,
        GlobalParentLimits::default(),
    );
    let state = executor
        .prepare(rig.context(&parent), 1, &rig.blocks, &rig.verifier, true)
        .unwrap()
        .prove(&[])
        .unwrap();
    crate::cw_global_seams::global_frame_from_state(&state)
        .requests
        .iter()
        .map(|b| crate::consensus_wire::proto_message_bundle_to_canonical_bytes(b).unwrap())
        .collect()
}

/// The leader's gate on `message` for frame 2, offering to `lane`.
fn gate(rig: &Rig, lane: &Arc<GlobalProofLane>, message: &[u8]) -> ConfidentialGate {
    rig.leader
        .confidential_gate_with(Some(lane), &rig.source.execution_manager, 2, message)
}

/// What the collector holds, sorted.
fn held(rig: &Rig) -> Vec<Vec<u8>> {
    let mut held = rig.collector.collect_for_rank(1);
    held.sort();
    held
}

fn sorted(mut messages: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    messages.sort();
    messages
}

/// T15 (i): a header submitted with an unverified token request rides the
/// next proposal, while the token request is held for its proof and offered
/// to the lane. Held whole, the bundle went past the gate, the proposal's
/// trial left it out, and the header's own bundle was a duplicate of it.
#[test]
fn a_header_rides_while_its_unverified_companion_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path(), ACCEPT);
    let (alone, token, mixed) = header_token_mixed();
    assert_eq!(
        rig.collector.add_message_outcome(1, mixed),
        SubmitOutcome::Accepted,
        "T15 SETUP: the bundle is taken in"
    );
    assert_eq!(
        rig.collector.add_message_outcome(1, alone.clone()),
        SubmitOutcome::Duplicate,
        "T15 SETUP: the header is held already"
    );
    assert_eq!(
        propose(&rig),
        vec![alone],
        "HEADER LOST ITS PLACE: the proposal carries the header, and it alone"
    );
    assert!(
        held(&rig).contains(&token),
        "T15: the token request waits in the mempool"
    );
    let lane = GlobalProofLane::new(1, false);
    assert_eq!(
        gate(&rig, &lane, &token),
        ConfidentialGate::Hold(NOT_VERIFIED_HERE_YET),
        "T15: the token request is held for its proof"
    );
    assert!(
        lane.pending(&crate::admission_verify::digest(&token)),
        "T15: the token request is offered to the lane"
    );
    assert_eq!(runs(dir.path()), 0, "T15: the leader verified nothing");
}

/// T15 (i), its companion refused: a header submitted with a token request
/// whose proof this node rejected rides without it.
#[test]
fn a_header_rides_without_its_rejected_companion() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path(), REJECT);
    let (alone, token, mixed) = header_token_mixed();
    let (_, job) = crate::global_proof_lane::verification_job(
        &rig.source.execution_manager,
        &APPLICATION,
        &token,
        2,
    )
    .unwrap();
    assert_eq!(job(), LaneVerdict::Rejected, "T15 SETUP: the verdict");
    assert_eq!(
        rig.collector.add_message_outcome(1, mixed),
        SubmitOutcome::Accepted,
        "T15 SETUP: the bundle is taken in"
    );
    assert_eq!(
        propose(&rig),
        vec![alone],
        "HEADER REFUSED WITH ITS COMPANION: the proposal carries the header, and it alone"
    );
    assert_eq!(runs(dir.path()), 1, "T15: the planted verdict was read");
}

/// T15 (ii): fee vote fence evidence submitted with an unverified token
/// request is held alone and passes the leader's gate, while the token
/// request is held for its proof. Judged whole, the evidence waited with it.
#[test]
fn fence_evidence_passes_the_gate_its_unverified_companion_waits_at() {
    struct Unbound;
    impl Drop for Unbound {
        fn drop(&mut self) {
            crate::fees::set_fee_vote_bound_frame_for_thread(None);
        }
    }
    crate::fees::set_fee_vote_bound_frame_for_thread(Some(0));
    let _unbound = Unbound;
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path(), ACCEPT);
    let (evidence, token, mixed) = header_token_mixed();
    assert_eq!(
        fee_fence_keys(&evidence),
        vec![(vec![0x11; 32], 3)],
        "T15 SETUP: the header is fence evidence"
    );
    assert_eq!(
        rig.collector.add_message_outcome(1, mixed),
        SubmitOutcome::Accepted,
        "T15 SETUP: the bundle is taken in"
    );
    assert_eq!(
        held(&rig),
        sorted(vec![evidence.clone(), token.clone()]),
        "EVIDENCE HELD WITH ITS COMPANION: each is held alone"
    );
    let lane = GlobalProofLane::new(1, false);
    assert_eq!(
        gate(&rig, &lane, &evidence),
        ConfidentialGate::Proceed,
        "T15: the evidence passes the gate"
    );
    assert_eq!(
        gate(&rig, &lane, &token),
        ConfidentialGate::Hold(NOT_VERIFIED_HERE_YET),
        "T15: the token request is held for its proof"
    );
    assert!(
        lane.pending(&crate::admission_verify::digest(&token)),
        "T15: the token request is offered to the lane"
    );
}

/// An arriving bundle is offered to the lane as the collector filed it: the
/// token request without the header. Offered whole, its verdict was cached
/// under a digest no leader asks about, and the token request rode with no
/// margin for the other archives to verify it.
#[test]
fn an_arriving_bundle_is_offered_as_the_collector_filed_it() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path(), ACCEPT);
    let (_, token, mixed) = header_token_mixed();
    assert_eq!(
        rig.collector.add_message_outcome(1, mixed.clone()),
        SubmitOutcome::Accepted,
        "ARRIVAL SETUP: the bundle is taken in"
    );
    crate::global_proof_lane::offer_arrival(
        &rig.source.execution_manager,
        &*rig.source.prover_registry,
        &mixed,
        2,
        Sender::Other,
    )
    .expect("ARRIVAL SETUP: the lane was asked");
    let lane = crate::global_proof_lane::global();
    assert!(
        lane.retains(&token) && !lane.retains(&mixed),
        "ARRIVAL OFFERED WHOLE: the lane took a digest the collector does not hold"
    );
}
