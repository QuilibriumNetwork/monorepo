//! The coin deliveries one application shard proposal may carry
//! (`MAX_DELIVERIES_PER_FRAME`, 64): a leader keeps to it over its collected
//! bundles and the shard's own pending deliveries together, and a voter
//! refuses more from the delivery cap frame, however they are bundled. No
//! test here uses a name the leader's drop adds, so all build without it.
use super::moved_delivery_tests::delivery;
use super::payment_rule_tests::Voter;
use super::proof_backlog_tests::{busy_voter, proposal, BusyVoter};
use super::proof_units_tests::anchor_at;
use super::shield_hold_tests::{bundle, rig, turn, Proofs, Rig};
use super::started_leader_tests::shield;
use quil_execution::domains::QUIL_TOKEN;
use quil_execution::hypergraph_state::HypergraphState;
use quil_execution::token_intrinsic::{
    constants::{TYPE_COIN_DELIVERY, TYPE_LATTICE_SHIELD},
    delivery::delivered_addresses,
    global_commit,
};
use quil_types::execution::ShardPath;
use quil_types::proto::global::{message_request::Request, MessageBundle};

/// The delivery cap frame of the test network; nextest runs each test in its
/// own process.
fn cap_from(frame: u64) {
    std::env::set_var("QUIL_DELIVERY_CAP_FRAME", frame.to_string());
}

/// A bundle of the deliveries `seqs` of one block.
fn deliveries(seqs: std::ops::Range<u64>) -> Vec<u8> {
    bundle(seqs.map(|seq| delivery(0, seq, true)).collect())
}

/// `bundles` as a shard frame carries them.
fn carried(bundles: &[Vec<u8>]) -> Vec<MessageBundle> {
    bundles
        .iter()
        .map(|bundle| crate::consensus_wire::decode_app_message_bundle(bundle).unwrap())
        .collect()
}

/// `voter`'s verdict on a proposal of `bundles` anchored at `anchor`.
fn verdict(
    voter: &BusyVoter,
    anchor: u64,
    bundles: &[Vec<u8>],
) -> std::result::Result<(), &'static str> {
    let mut frame = proposal(voter, 1, carried(bundles));
    frame.header.as_mut().unwrap().global_frame_number = anchor;
    (voter.check)(&frame).map_err(|(reason, _)| reason)
}

/// One bundle for each of `count` deliveries, as a leader proposes them.
fn alone(count: u64) -> Vec<Vec<u8>> {
    (0..count).map(|seq| deliveries(seq..seq + 1)).collect()
}

const REFUSED: std::result::Result<(), &str> =
    Err("more coin deliveries than a proposal may carry");

/// From the delivery cap frame a voter refuses 65 deliveries and takes 64.
#[test]
fn a_voter_refuses_proposals_past_the_delivery_cap() {
    cap_from(100);
    let voter = busy_voter();
    assert_eq!(verdict(&voter, 100, &alone(64)), Ok(()));
    assert_eq!(
        verdict(&voter, 100, &alone(65)),
        REFUSED,
        "VOTER-CAP: 65 deliveries"
    );
}

/// A voter counts the deliveries of the whole frame: one bundle past the cap
/// by itself is refused, as are two that pass it together.
#[test]
fn a_voter_refuses_an_oversize_delivery_bundle() {
    cap_from(100);
    let voter = busy_voter();
    assert_eq!(verdict(&voter, 100, &[deliveries(0..64)]), Ok(()));
    assert_eq!(
        verdict(&voter, 100, &[deliveries(0..65)]),
        REFUSED,
        "VOTER-OVERSIZE: 65 deliveries in one bundle"
    );
    assert_eq!(
        verdict(&voter, 100, &[deliveries(0..64), deliveries(64..65)]),
        REFUSED,
        "VOTER-OVERSIZE: 65 deliveries in two bundles"
    );
}

/// The proposal's own anchor decides: one anchored before the delivery cap
/// frame is judged as every earlier build judges it.
#[test]
fn a_voter_takes_any_deliveries_below_the_delivery_cap_frame() {
    cap_from(101);
    let voter = busy_voter();
    for bundles in [alone(65), vec![deliveries(0..65)]] {
        assert_eq!(
            verdict(&voter, 100, &bundles),
            Ok(()),
            "VOTER-GATE: refused below the frame"
        );
    }
}

/// The deliveries of each bundle the leader proposes in its turn at `rank`.
fn proposed(rig: &Rig, rank: u64) -> Vec<usize> {
    rig.leader.frame_requests.lock().unwrap().clear();
    turn(&rig.leader, rank);
    let proposals = rig.leader.frame_requests.lock().unwrap();
    assert_eq!(proposals.len(), 1, "setup: the leader built one proposal");
    proposals
        .values()
        .flatten()
        .map(|bundle| {
            bundle
                .requests
                .iter()
                .filter(|request| match &request.request {
                    Some(Request::TokenOperation(operation)) => operation
                        .canonical_bytes
                        .starts_with(&TYPE_COIN_DELIVERY.to_be_bytes()),
                    _ => false,
                })
                .count()
        })
        .collect()
}

/// The whole-application QUIL shard's leader, with a forest for its state.
fn leader() -> Rig {
    let rig = rig(QUIL_TOKEN.to_vec(), Proofs::Absent);
    let crdt = rig.leader.execution_engine.as_ref().unwrap().crdt();
    crdt.set_forest(quil_forest::Forest::in_memory());
    rig
}

/// The frame that executed the operations [`commit_deliveries`] commits.
const SOURCE_FRAME: u64 = 40;

/// [`commit_deliveries`], whose operations the leader holds.
fn pend_deliveries(rig: &Rig, count: u8) {
    for operation in commit_deliveries(rig, count) {
        rig.leader
            .delivery_operations
            .hold_for_test(&QUIL_TOKEN, SOURCE_FRAME, &operation);
    }
}

/// Commit to GLOBAL state `count` operations of the leader's shard, each with
/// one output it is still to deliver, and anchor it at GLOBAL frame 103, which
/// names the root that holds them. The operations.
fn commit_deliveries(rig: &Rig, count: u8) -> Vec<Vec<u8>> {
    const COMMITTED: u64 = 100;
    let manager = rig.leader.execution_engine.as_ref().unwrap();
    let crdt = manager.crdt();
    let network =
        quil_lattice_ct::confidential::transfer::network_identifier(manager.pricing_network());
    let state = HypergraphState::new(crdt.clone());
    let mut operations = Vec::new();
    for n in 0..count {
        let operation = shield(network, n);
        let outputs = delivered_addresses(
            &network,
            &QUIL_TOKEN,
            TYPE_LATTICE_SHIELD,
            &operation,
            SOURCE_FRAME,
        );
        let entry = global_commit::SpendEntry {
            kind: TYPE_LATTICE_SHIELD,
            tx_id: quil_execution::token_intrinsic::global_commit_tx_id(&operation),
            source_frame: SOURCE_FRAME,
            context: quil_lattice_ct::confidential::transfer::parameter_context(
                &network,
                &QUIL_TOKEN,
            ),
            root_digest: None,
            consumptions: vec![[n + 1; 32]],
            outputs: outputs.into_iter().map(|(_, address)| address).collect(),
            escrow_create: None,
            escrow_claim: None,
            fee: 2,
            settlement: None,
        };
        let outcome =
            global_commit::commit_entry(&state, COMMITTED, &QUIL_TOKEN, &entry, ShardPath::WHOLE)
                .unwrap();
        assert!(
            matches!(&outcome, global_commit::Outcome::Committed { placements, .. } if placements.len() == 1),
            "setup: output {n} is committed: {outcome:?}"
        );
        operations.push(operation);
    }
    state.commit().unwrap();
    crdt.commit(COMMITTED).unwrap();
    let root = crdt.compute_shard_root(
        "vertex",
        "adds",
        &quil_hypergraph::addressing::shard_key_for_location(
            &quil_hypergraph::addressing::Location {
                app_address: quil_execution::domains::GLOBAL,
                data_address: [0; 32],
            },
        ),
    );
    anchor_at(rig, 102);
    let store = &rig.leader.global_anchor_store;
    let txn = store.new_transaction(false).unwrap();
    store
        .put_global_clock_frame(
            &quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: 103,
                    output: vec![103; 516],
                    prover_tree_commitment: root,
                    ..Default::default()
                }),
                ..Default::default()
            },
            txn.as_ref(),
        )
        .unwrap();
    txn.commit().unwrap();
    assert_eq!(
        rig.leader.committee_anchor_gfn().unwrap(),
        103,
        "setup: anchor"
    );
    operations
}

/// A leader proposes the outputs of operations that a GLOBAL frame executed
/// once its store holds that frame with its requests, not its header alone.
#[tokio::test]
async fn a_leader_delivers_what_a_global_frame_executed() {
    let rig = leader();
    let operations = commit_deliveries(&rig, 2);
    let mut executed = quil_types::proto::global::GlobalFrame {
        header: Some(quil_types::proto::global::GlobalFrameHeader {
            frame_number: SOURCE_FRAME,
            output: vec![SOURCE_FRAME as u8; 516],
            requests_root: vec![7; 32],
            ..Default::default()
        }),
        ..Default::default()
    };
    let store = |frame: &quil_types::proto::global::GlobalFrame| {
        let store = &rig.leader.global_anchor_store;
        let txn = store.new_transaction(false).unwrap();
        store.put_global_clock_frame(frame, txn.as_ref()).unwrap();
        txn.commit().unwrap();
    };
    store(&executed);
    assert_eq!(proposed(&rig, 1), [0; 0], "LEADER-GLOBAL: header alone");
    executed.requests = carried(&[bundle(operations)]);
    store(&executed);
    assert_eq!(proposed(&rig, 2), [1; 2], "LEADER-GLOBAL: whole frame");
}

/// The shard's own pending deliveries take the room the collected ones
/// leave, so the leader's proposal is one its voters take.
#[tokio::test]
async fn a_leaders_deliveries_fill_the_room_collected_ones_leave() {
    let rig = leader();
    pend_deliveries(&rig, 64);
    assert_eq!(
        proposed(&rig, 1),
        [1; 64],
        "setup: each pending delivery is proposed"
    );
    assert!(rig.collector.add_message(1, deliveries(0..3)));
    let proposed = proposed(&rig, 2);
    assert_eq!(proposed[0], 3, "the collected bundle is proposed");
    assert_eq!(
        proposed.iter().sum::<usize>(),
        64,
        "LEADER-ROOM: deliveries in one proposal"
    );
}

/// Collected bundles past the room stay collected, however far apart the
/// leader's turns are, and a later frame proposes them.
#[tokio::test]
async fn collected_deliveries_past_the_room_wait_for_a_later_turn() {
    let rig = leader();
    anchor_at(&rig, 103);
    let bundles = [deliveries(0..40), deliveries(40..70), deliveries(70..80)];
    for bundle in &bundles {
        assert!(rig.collector.add_message(0, bundle.clone()));
    }
    // The turn that ages a bundle out proposes it one last time, so only the
    // turn after that one shows whether the leader kept it.
    for rank in [1, 20] {
        assert_eq!(
            proposed(&rig, rank),
            [40, 10],
            "LEADER-BUDGET: collected deliveries in one proposal (rank {rank})"
        );
    }
    rig.collector
        .mark_finalized(&[bundles[0].clone(), bundles[2].clone()]);
    assert!(rig.collector.add_message(20, deliveries(80..81)));
    assert_eq!(
        proposed(&rig, 40),
        [30, 1],
        "LEADER-CARRY: a deferred bundle aged out between two turns"
    );
}

/// While no cap frame is set, as on mainnet, no leader proposes a bundle past
/// the cap by itself either: the bundle behind it is, one line says why, and
/// it ages out.
#[tokio::test]
async fn a_leader_never_proposes_an_oversize_delivery_bundle() {
    cap_from(u64::MAX);
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _capture = logs.install();
    let rig = leader();
    anchor_at(&rig, 103);
    assert!(rig.collector.add_message(0, deliveries(0..65)));
    assert!(rig.collector.add_message(0, deliveries(65..67)));
    for rank in 1..=2 {
        assert_eq!(
            proposed(&rig, rank),
            [2],
            "LEADER-OVERSIZE: a bundle of 65 deliveries was proposed (rank {rank})"
        );
    }
    assert_eq!(
        rig.collector.total_pending(),
        2,
        "LEADER-UNSET: it left the pool with no cap frame set"
    );
    let lines = logs.lines_with("no leader of this build proposes it");
    assert_eq!(lines.len(), 1, "LEADER-LINE: {lines:?}");
    assert!(
        lines[0].contains("WARN") && lines[0].contains("deliveries=65"),
        "{}",
        lines[0]
    );
    proposed(&rig, 40);
    assert_eq!(rig.collector.total_pending(), 0, "it never aged out");
}

/// On mainnet the delivery cap frame is not scheduled, so a voter judges any
/// proposal as every earlier build does.
#[test]
fn a_voter_takes_any_deliveries_while_the_cap_is_unscheduled() {
    assert_eq!(
        crate::frame_bound::init_delivery_cap_frame(0),
        u64::MAX,
        "VOTER-INERT: scheduled on mainnet"
    );
    let voter = busy_voter();
    for bundles in [alone(65), vec![deliveries(0..65)]] {
        assert_eq!(
            verdict(&voter, 10_000_000, &bundles),
            Ok(()),
            "VOTER-INERT: refused while unscheduled"
        );
    }
}

/// A leader 30 GLOBAL frames behind its voters, which are past the delivery
/// cap frame while it is not: a bundle past the cap by itself leaves its pool
/// for good, the others keep to the cap together, and the voters vote for its
/// proposal.
#[tokio::test]
async fn a_leader_far_behind_the_delivery_cap_is_not_refused() {
    const HEAD: u64 = 103;
    cap_from(HEAD + 20);
    let rig = leader();
    anchor_at(&rig, HEAD);
    let anchor = rig.leader.committee_anchor_gfn().unwrap();
    assert!(anchor <= HEAD, "setup: the leader is behind the frame");
    let bundles = [deliveries(0..65), deliveries(65..95), deliveries(95..130)];
    for bundle in &bundles {
        assert!(rig.collector.add_message(0, bundle.clone()));
    }
    assert_eq!(
        proposed(&rig, 1),
        [30],
        "LAG-PROPOSED: deliveries a leader behind the frame proposes"
    );
    assert_eq!(
        rig.collector.total_pending(),
        2,
        "OVERSIZE-KEPT: 65 deliveries in one bundle stayed collected once the frame is set"
    );
    let proposals = rig.leader.frame_requests.lock().unwrap();
    let proposal: Vec<MessageBundle> = proposals.values().flatten().cloned().collect();
    assert_eq!(
        Voter::holding(anchor..=HEAD + 30).verdict(anchor, &proposal),
        None,
        "LEADER-REFUSED: voters 30 GLOBAL frames ahead refused the leader's proposal"
    );
}

/// While no cap frame is set a voter votes for any deliveries, however far its
/// latest GLOBAL frame is past the proposal's anchor.
#[test]
fn a_stale_anchor_carries_any_deliveries_while_no_cap_frame_is_set() {
    cap_from(u64::MAX);
    assert_eq!(
        Voter::holding(100..=200).verdict(100, &carried(&[deliveries(0..65)])),
        None,
        "VOTER-UNSET: a voter refused a proposal with no cap frame set"
    );
}
