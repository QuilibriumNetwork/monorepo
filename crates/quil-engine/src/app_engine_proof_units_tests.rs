//! What one application shard proposal may carry of operations with a proof
//! (`frame_bound::MAX_PROOF_UNITS`): a leader proposes 64 units and keeps
//! the rest collected, and a voter refuses more from the proof cap frame.
//! The tests of a leader and a voter use no name the cap adds.
use super::proof_backlog_tests::{busy_voter, proposal, BusyVoter};
use super::shield_hold_tests::{bundle, half, rig, turn, Proofs, Rig};
use quil_execution::token_engine::{TYPE_LATTICE_SHIELD, TYPE_LATTICE_TRANSACTION};
use quil_types::consensus::{ProverAllocationInfo, ProverInfo, ProverStatus};
use quil_types::proto::global::{message_request::Request, MessageBundle, MessageRequest};

const TRANSFER: (u32, &[u8; 8]) = (TYPE_LATTICE_TRANSACTION, b"QCT3TX\0\x02");
const BATCH_SHIELD: (u32, &[u8; 8]) = (TYPE_LATTICE_SHIELD, b"QCT3SH\0\x03");

/// The carrier of an operation of type and version `tag`, told apart by
/// `n`: arbitrary bytes follow its header.
fn carrier(tag: (u32, &[u8; 8]), n: u64) -> Vec<u8> {
    let mut inner = tag.0.to_be_bytes().to_vec();
    inner.extend_from_slice(tag.1);
    inner.extend_from_slice(
        &quil_execution::token_intrinsic::dispatch::TokenPolicy::for_network(0).network,
    );
    inner.extend_from_slice(&quil_execution::domains::QUIL_TOKEN);
    inner.extend_from_slice(&[9; 57]);
    inner.extend_from_slice(&1u16.to_le_bytes());
    inner.extend_from_slice(&[8; 32]);
    inner.extend_from_slice(&n.to_be_bytes());
    inner.resize(inner.len() + 64, 0x55);
    inner
}

/// The proof cap frame of the test network; nextest runs each test in its
/// own process.
fn cap_from(frame: u64) {
    std::env::set_var("QUIL_PROOF_CAP_FRAME", frame.to_string());
}

/// The requests of each bundle the leader proposes in its turn at `rank`.
fn proposed(rig: &Rig, rank: u64) -> Vec<usize> {
    rig.leader.frame_requests.lock().unwrap().clear();
    turn(&rig.leader, rank);
    let proposals = rig.leader.frame_requests.lock().unwrap();
    assert_eq!(proposals.len(), 1, "setup: the leader built one proposal");
    proposals
        .values()
        .flatten()
        .map(|bundle| bundle.requests.len())
        .collect()
}

/// Make GLOBAL frame `frame` the latest, and so the leader's anchor, where
/// the leader holds a seat: past genesis only a seated member proposes.
fn anchor_at(rig: &Rig, frame: u64) {
    rig.registry.set_prover(ProverInfo {
        public_key: vec![],
        address: rig.leader.local_prover_address.clone(),
        status: ProverStatus::Active,
        kick_frame_number: 0,
        allocations: vec![ProverAllocationInfo {
            status: ProverStatus::Active,
            confirmation_filter: rig.leader.filter.clone(),
            rejection_filter: vec![],
            join_frame_number: 0,
            leave_frame_number: 0,
            pause_frame_number: 0,
            resume_frame_number: 0,
            kick_frame_number: 0,
            join_confirm_frame_number: 0,
            join_reject_frame_number: 0,
            leave_confirm_frame_number: 0,
            leave_reject_frame_number: 0,
            last_active_frame_number: frame,
            last_signed_frame_number: 0,
            epoch: u64::MAX,
            ring: 0,
            vertex_address: vec![],
        }],
        available_storage: 0,
        seniority: 0,
        delegate_address: vec![],
    });
    let store = &rig.leader.global_anchor_store;
    let txn = store.new_transaction(false).unwrap();
    store
        .put_global_clock_frame(
            &quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: frame,
                    output: vec![frame as u8; 516],
                    ..Default::default()
                }),
                ..Default::default()
            },
            txn.as_ref(),
        )
        .unwrap();
    txn.commit().unwrap();
    assert_eq!(rig.leader.committee_anchor_gfn(), frame, "setup: anchor");
}

/// Of 65 collected bundles with one proof each, a leader proposes 64. The
/// last stays collected and rides the next frame, ahead of a bundle
/// collected after it.
#[tokio::test]
async fn a_leader_proposes_sixty_four_one_proof_bundles() {
    let rig = rig(half(false), Proofs::Unconfigured);
    let bundles: Vec<Vec<u8>> = (0..65)
        .map(|n| bundle(vec![carrier(TRANSFER, n)]))
        .collect();
    for bundle in &bundles {
        assert!(rig.collector.add_message(0, bundle.clone()));
    }
    assert_eq!(
        proposed(&rig, 1).len(),
        64,
        "LEADER-CAP: proofs in one proposal"
    );
    assert_eq!(rig.collector.total_pending(), 65, "a deferred bundle stays");

    let carried: Vec<Vec<u8>> = rig
        .leader
        .frame_requests
        .lock()
        .unwrap()
        .values()
        .flatten()
        .map(|bundle| crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).unwrap())
        .collect();
    rig.collector.mark_skipped(&carried);
    assert_eq!(rig.collector.total_pending(), 1, "setup: 64 left the pool");
    for n in 100..164 {
        assert!(rig
            .collector
            .add_message(1, bundle(vec![carrier(TRANSFER, n)])));
    }
    let left: Vec<&Vec<u8>> = bundles.iter().filter(|b| !carried.contains(b)).collect();
    assert_eq!(proposed(&rig, 2).len(), 64);
    let next = rig.leader.frame_requests.lock().unwrap();
    assert!(
        next.values().flatten().any(|bundle| {
            crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).unwrap() == *left[0]
        }),
        "a deferred bundle was passed over for later ones"
    );
}

/// A batch shield counts eight: a leader proposes eight of nine, and
/// operations without a proof take no room beside them.
#[tokio::test]
async fn a_leader_proposes_eight_batch_shields() {
    let rig = rig(half(false), Proofs::Unconfigured);
    for n in 0..9 {
        assert!(rig
            .collector
            .add_message(0, bundle(vec![carrier(BATCH_SHIELD, n)])));
    }
    // A request of a type no converter reads carries no proof.
    let mut unproven = 0x0000_0201u32.to_be_bytes().to_vec();
    unproven.extend_from_slice(&[1; 8]);
    assert!(rig
        .collector
        .add_message(0, bundle(vec![unproven.clone(), unproven])));
    let proposed = proposed(&rig, 1);
    let shields = proposed.iter().filter(|requests| **requests == 1).count();
    assert_eq!(shields, 8, "LEADER-CAP: batch shields in one proposal");
    assert_eq!(proposed.len(), 9, "an operation without a proof was held");
}

/// Below the proof cap frame a bundle of 65 units, which no build refuses
/// yet, is proposed with no other proof beside it: it is never left to age
/// out.
#[tokio::test]
async fn a_bundle_past_the_cap_is_proposed_alone_below_the_frame() {
    cap_from(101);
    let rig = rig(half(false), Proofs::Unconfigured);
    anchor_at(&rig, 100);
    let large = bundle((0..65).map(|n| carrier(TRANSFER, n)).collect());
    assert!(rig.collector.add_message(0, large));
    assert!(rig
        .collector
        .add_message(1, bundle(vec![carrier(TRANSFER, 100)])));
    assert_eq!(
        proposed(&rig, 2),
        [65],
        "LEADER-CAP: a bundle past the cap rides alone"
    );
    assert_eq!(rig.collector.total_pending(), 2);
}

/// From the proof cap frame members refuse any proposal carrying it, so the
/// leader drops it for good and proposes the bundles behind it.
#[tokio::test]
async fn a_bundle_past_the_cap_is_dropped_from_the_frame() {
    cap_from(100);
    let rig = rig(half(false), Proofs::Unconfigured);
    anchor_at(&rig, 100);
    let large = bundle((0..65).map(|n| carrier(TRANSFER, n)).collect());
    assert!(rig.collector.add_message(0, large.clone()));
    assert!(rig
        .collector
        .add_message(1, bundle(vec![carrier(TRANSFER, 100)])));
    assert_eq!(
        proposed(&rig, 2),
        [1],
        "LEADER-DROP: a bundle members refuse was proposed"
    );
    assert_eq!(rig.collector.total_pending(), 1);
    assert!(
        !rig.collector.add_message(2, large),
        "a dropped bundle was collected again"
    );
}

/// `count` one-request bundles of `tag` operations, as a proposal has them.
fn bodies(tag: (u32, &[u8; 8]), count: u64) -> Vec<MessageBundle> {
    (0..count)
        .map(|n| MessageBundle {
            requests: vec![MessageRequest {
                timestamp: 0,
                request: Some(Request::TokenOperation(
                    quil_types::proto::token::TokenOperation {
                        canonical_bytes: carrier(tag, n),
                    },
                )),
            }],
            timestamp: n as i64,
        })
        .collect()
}

/// `voter`'s verdict on a proposal of `requests` anchored at `anchor`.
fn verdict(
    voter: &BusyVoter,
    anchor: u64,
    requests: Vec<MessageBundle>,
) -> std::result::Result<(), &'static str> {
    let mut frame = proposal(voter, 1, requests);
    frame.header.as_mut().unwrap().global_frame_number = anchor;
    (voter.check)(&frame).map_err(|(reason, _)| reason)
}

/// At the proof cap frame a voter refuses 65 units, in one bundle or many,
/// and nine batch shields, and takes 64 and eight.
#[test]
fn a_voter_refuses_proposals_past_the_proof_cap() {
    cap_from(100);
    let voter = busy_voter();
    assert_eq!(verdict(&voter, 100, bodies(TRANSFER, 64)), Ok(()));
    assert_eq!(verdict(&voter, 100, bodies(BATCH_SHIELD, 8)), Ok(()));
    let refused = Err("more proofs than a proposal may carry");
    assert_eq!(
        verdict(&voter, 100, bodies(TRANSFER, 65)),
        refused,
        "VOTER-CAP: 65 proofs"
    );
    assert_eq!(
        verdict(&voter, 100, bodies(BATCH_SHIELD, 9)),
        refused,
        "VOTER-CAP: 9 batch shields"
    );
    let one = MessageBundle {
        requests: bodies(TRANSFER, 65)
            .into_iter()
            .flat_map(|bundle| bundle.requests)
            .collect(),
        timestamp: 1,
    };
    assert_eq!(
        verdict(&voter, 100, vec![one]),
        refused,
        "VOTER-CAP: 65 proofs in one bundle"
    );
}

/// The proposal's own anchor decides: one anchored before the proof cap
/// frame is judged as every earlier build judges it.
#[test]
fn a_voter_takes_any_proofs_below_the_proof_cap_frame() {
    cap_from(101);
    let voter = busy_voter();
    assert_eq!(
        verdict(&voter, 100, bodies(TRANSFER, 65)),
        Ok(()),
        "VOTER-GATE: refused below the frame"
    );
}
