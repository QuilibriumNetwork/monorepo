//! What one application shard proposal may carry of operations with a proof
//! (`frame_bound::MAX_PROOF_UNITS`): a leader proposes 64 units and keeps
//! the rest collected, and a voter refuses more from the proof cap frame.
//! The tests of a leader and a voter use no name the cap adds.
use super::proof_backlog_tests::{busy_voter, proposal, BusyVoter};
use super::shield_hold_tests::{
    bundle, formed_batch_shield_with, formed_shield, formed_shield_with, half, rig, turn, Proofs,
    Rig,
};
use quil_execution::token_engine::{
    TYPE_LATTICE_MINT_CLAIM, TYPE_LATTICE_SHIELD, TYPE_LATTICE_TRANSACTION,
};
use quil_types::consensus::{ProverAllocationInfo, ProverInfo, ProverStatus};
use quil_types::proto::global::{message_request::Request, MessageBundle, MessageRequest};

pub(super) const TRANSFER: (u32, &[u8; 8]) = (TYPE_LATTICE_TRANSACTION, b"QCT3TX\0\x02");
const BATCH_SHIELD: (u32, &[u8; 8]) = (TYPE_LATTICE_SHIELD, b"QCT3SH\0\x03");

/// The carrier of an operation of type and version `tag`, told apart by
/// `n`: arbitrary bytes follow its header.
pub(super) fn carrier(tag: (u32, &[u8; 8]), n: u64) -> Vec<u8> {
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
pub(super) fn cap_from(frame: u64) {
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
pub(super) fn anchor_at(rig: &Rig, frame: u64) {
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
    global_frame(rig, frame);
    assert_eq!(
        rig.leader.committee_anchor_gfn().unwrap(),
        frame,
        "setup: anchor"
    );
}

/// Store GLOBAL frame `frame`, the latest.
pub(super) fn global_frame(rig: &Rig, frame: u64) {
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
    // Past the time a leader holds a long bundle for its committee.
    let arrived = std::time::Instant::now()
        .checked_sub(super::MAX_PROOF_HOLD)
        .unwrap();
    for n in 0..9 {
        let shield = bundle(vec![carrier(BATCH_SHIELD, n)]);
        super::stamp_arrival(&rig.leader.routing_seen, &shield, arrived, &|_| false);
        assert!(rig.collector.add_message(0, shield));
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

/// While no proof cap frame is set a bundle of 65 units, which no build
/// refuses yet, is proposed with no other proof beside it: it is never left
/// to age out.
#[tokio::test]
async fn a_bundle_past_the_cap_is_proposed_alone_while_no_frame_is_set() {
    cap_from(u64::MAX);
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

/// The `n`th bundle of `count` requests that carry no proof, of a type the
/// frame's encoding keeps whole, so a finalized frame's copy matches it.
fn proofless(n: u32, count: usize) -> Vec<u8> {
    bundle(
        (0..count as u32)
            .map(|i| {
                let mut inner = TYPE_LATTICE_MINT_CLAIM.to_be_bytes().to_vec();
                inner.extend_from_slice(b"QCT3MC\0\x02");
                inner.extend_from_slice(&[0; 32]);
                inner.extend_from_slice(&quil_execution::domains::QUIL_TOKEN);
                inner.extend_from_slice(&n.to_be_bytes());
                inner.extend_from_slice(&i.to_be_bytes());
                inner
            })
            .collect(),
    )
}

/// The canonical bytes of each bundle the leader proposes in its turn at
/// `rank`, which then leave the pool as a finalized frame's do.
fn taken(rig: &Rig, rank: u64) -> Vec<Vec<u8>> {
    proposed(rig, rank);
    let taken: Vec<Vec<u8>> = rig
        .leader
        .frame_requests
        .lock()
        .unwrap()
        .values()
        .flatten()
        .map(|bundle| crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).unwrap())
        .collect();
    rig.collector.mark_finalized(&taken);
    taken
}

/// What a leader proposes over its turns at `ranks`, each more than the
/// collector's retention after the last, of `bundles` one peer relayed.
fn taken_over(ranks: &[u64], bundles: &[Vec<u8>]) -> Vec<Vec<Vec<u8>>> {
    let rig = rig(half(false), Proofs::Unconfigured);
    for bundle in bundles {
        assert!(rig
            .collector
            .add_message_newest_by(bundle.clone(), b"a relay"));
    }
    let turns: Vec<Vec<Vec<u8>>> = ranks.iter().map(|rank| taken(&rig, *rank)).collect();
    assert!(
        turns.iter().flatten().all(|taken| bundles.contains(taken)),
        "setup: a frame's copy of a bundle is the collected one, so finalizing it removes it"
    );
    turns
}

/// More proofs than two proposals take, and a leader whose turns are 19
/// ranks apart: each turn proposes the next 64 in the order they arrived,
/// and none ages out between the turns.
#[tokio::test]
async fn bundles_past_the_proofs_wait_for_turns_far_apart() {
    let bundles: Vec<Vec<u8>> = (0..130)
        .map(|n| bundle(vec![carrier(TRANSFER, n)]))
        .collect();
    let turns = taken_over(&[1, 20, 39], &bundles);
    assert_eq!(
        turns.iter().map(Vec::len).collect::<Vec<_>>(),
        [64, 64, 2],
        "CARRY-UNITS: a bundle past the proofs aged out between two turns"
    );
    assert!(
        turns.concat() == bundles,
        "CARRY-UNITS: bundles proposed out of order"
    );
}

/// The same for bundles past the bundles and requests a frame may carry.
#[tokio::test]
async fn bundles_past_the_items_wait_for_turns_far_apart() {
    let more_than_half = crate::frame_bound::MAX_COLLECTED_ITEMS / 2 + 1;
    let bundles: Vec<Vec<u8>> = (0..3).map(|n| proofless(n, more_than_half)).collect();
    let turns = taken_over(&[1, 20, 39], &bundles);
    assert_eq!(
        turns.iter().map(Vec::len).collect::<Vec<_>>(),
        [1, 1, 1],
        "CARRY-ITEMS: a bundle past the items aged out between two turns"
    );
    assert!(
        turns.concat() == bundles,
        "CARRY-ITEMS: bundles proposed out of order"
    );
}

/// Bundles that different limits hold back in one turn keep the order they
/// arrived in: the next turn proposes them in it.
#[tokio::test]
async fn what_two_limits_hold_back_keeps_its_order() {
    let more_than_half = crate::frame_bound::MAX_COLLECTED_ITEMS / 2 + 1;
    let mut bundles: Vec<Vec<u8>> = (0..2).map(|n| proofless(n, more_than_half)).collect();
    bundles.extend((0..66).map(|n| bundle(vec![carrier(TRANSFER, n)])));
    let turns = taken_over(&[1, 2], &bundles);
    assert_eq!(
        turns.iter().map(Vec::len).collect::<Vec<_>>(),
        [65, 3],
        "setup: the first turn holds one bundle for its items and two for their proofs"
    );
    assert!(
        turns[1] == [&bundles[1..2], &bundles[66..]].concat(),
        "CARRY-ORDER: what two limits held back changed places"
    );
}

/// A bundle past the cap whose proofs this node has not verified, ahead of
/// another: from the proof cap frame it is dropped before it can take the
/// verification budget, and the other rides the same proposal.
#[tokio::test]
async fn a_bundle_past_the_cap_takes_no_verification_budget() {
    cap_from(100);
    let rig = rig(half(false), Proofs::Accepting);
    anchor_at(&rig, 100);
    // Measure what an operation of this size takes to verify here, so that
    // one is known to fit the budget and 65 are not.
    let measured = formed_shield(&rig);
    let size = measured.len();
    let manager = rig.leader.execution_engine.clone().unwrap();
    manager.preverify_bundles(&[(
        quil_execution::domains::QUIL_TOKEN.to_vec(),
        bundle(vec![measured]),
    )]);
    let budget = manager.token_verification_budget().unwrap();
    assert!(
        quil_execution::ExecutionEngineManager::verification_known_to_fit(size, budget)
            && quil_execution::ExecutionEngineManager::estimated_verify_secs(size) * 65.0 > budget,
        "setup: one operation fits the budget of {budget} s and 65 do not"
    );
    // Copies of one shield told apart by their proofs, each of which costs
    // a verification: the collector takes one statement per coin.
    let shield = |n: u8| formed_shield_with(&rig, 2, &[n]);
    let large = bundle((1..=65).map(shield).collect());
    assert_eq!(
        manager
            .unverified_confidential_operations(&[(
                quil_execution::domains::QUIL_TOKEN.to_vec(),
                large.clone(),
            )])
            .len(),
        65,
        "setup: each operation of the large bundle is still to verify"
    );
    assert!(rig.collector.add_message(0, large));
    // One bundle behind it: a proposal takes the first of any cost, so a
    // loaded host that measured a slow verification changes nothing.
    assert!(rig.collector.add_message(0, bundle(vec![shield(101)])));
    assert_eq!(
        proposed(&rig, 1),
        [1],
        "EARLY-DROP: a bundle members refuse delayed the bundle behind it"
    );
    assert_eq!(rig.collector.total_pending(), 1);
}

/// A well-formed bundle of nine batch shields: 72 proof units.
fn nine_batch_shields(rig: &Rig) -> Vec<u8> {
    use quil_lattice_ct::confidential::relation::membership::IDENTITY_BYTES;
    bundle(
        (0..9)
            .map(|n| formed_batch_shield_with(rig, [5; IDENTITY_BYTES], &[n]))
            .collect(),
    )
}

/// Once a proof cap frame is set, an arriving bundle past the cap is neither
/// collected nor queued for verification.
#[tokio::test]
async fn a_bundle_past_the_cap_is_refused_on_arrival() {
    cap_from(100);
    let mut rig = rig(half(false), Proofs::Absent);
    global_frame(&rig, 104);
    let large = nine_batch_shields(&rig);
    rig.engine.handle_prover_message(&large);
    let seen = crate::admission_verify::arrival(&crate::admission_verify::digest(&large));
    assert!(
        rig.collector.total_pending() == 0 && seen.is_none(),
        "ARRIVAL: a bundle no proposal can carry was taken: {} collected, {seen:?}",
        rig.collector.total_pending()
    );
}

/// While no proof cap frame is set, an arriving bundle past the cap is taken
/// and proposed.
#[tokio::test]
async fn a_bundle_past_the_cap_still_arrives_while_no_frame_is_set() {
    cap_from(u64::MAX);
    let mut rig = rig(half(false), Proofs::Unconfigured);
    anchor_at(&rig, 99);
    global_frame(&rig, 103);
    assert_eq!(
        rig.leader.committee_anchor_gfn().unwrap(),
        99,
        "setup: anchor"
    );
    let large = bundle((0..65).map(|n| carrier(TRANSFER, n)).collect());
    rig.engine.handle_prover_message(&large);
    assert_eq!(
        rig.collector.total_pending(),
        1,
        "ARRIVAL-GATE: refused with no proof cap frame set"
    );
    assert_eq!(proposed(&rig, 1), [65]);
}
