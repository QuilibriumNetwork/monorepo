//! A pooled delivery into a block GLOBAL moved: a voter refuses every
//! proposal that carries one, so a leader that proposed it again each turn
//! would stop its shard. The leader judges a pooled bundle as the voter does
//! and drops it, and an arriving one is not collected: only the proposer
//! builds deliveries.
use super::proof_units_tests::anchor_at;
use super::shield_hold_tests::{bundle, rig, turn, Proofs, Rig};
use quil_execution::domains::QUIL_TOKEN;
use quil_execution::global_schema::GLOBAL_INTRINSIC_ADDRESS;
use quil_execution::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
use quil_execution::token_intrinsic::{
    coin_blocks,
    delivery::{CoinDelivery, Delivered, DELIVERY_VERSION},
    dispatch::TokenPolicy,
    global_commit,
};
use quil_types::execution::ShardPath;
use quil_types::proto::global::{AppShardFrame, FrameHeader, MessageBundle};
use std::sync::Arc;

const TX: [u8; 32] = [9; 32];

/// An output address in the six-bit block 0b101011.
fn address(seed: u8) -> [u8; 32] {
    let mut address = [seed; 32];
    address[0] = 0b1010_1100;
    address
}

/// The whole-application QUIL shard's leader, anchored at GLOBAL frame 103,
/// whose GLOBAL state moved the output at seq 1 of `moved` to `target`.
struct Moved {
    rig: Rig,
    moved: u64,
    target: u64,
}

impl Moved {
    fn new() -> Self {
        let rig = rig(QUIL_TOKEN.to_vec(), Proofs::Absent);
        let crdt = rig.leader.execution_engine.as_ref().unwrap().crdt();
        crdt.set_forest(quil_forest::Forest::in_memory());
        let global = HypergraphState::new(crdt.clone());
        let block = |bits, seed| coin_blocks::block_for_address(bits, &address(seed)).unwrap();
        let moved = block(coin_blocks::INITIAL_BLOCK_BITS, 1);
        assert_eq!(block(coin_blocks::INITIAL_BLOCK_BITS, 2), moved, "setup");
        let mut marker = TX;
        marker[31] = 1;
        let outcome = global_commit::commit_entry(
            &global,
            100,
            &QUIL_TOKEN,
            &global_commit::SpendEntry {
                kind: 0x0512,
                tx_id: TX,
                source_frame: 5,
                context: [8; 32],
                root_digest: None,
                consumptions: vec![marker],
                outputs: vec![address(1), address(2)],
                escrow_create: None,
                escrow_claim: None,
                fee: 0,
                settlement: None,
            },
            ShardPath::from_bits(&[false; 6]),
        )
        .unwrap();
        assert!(
            matches!(outcome, global_commit::Outcome::Committed { .. }),
            "setup: {outcome:?}"
        );
        global.commit().unwrap();
        crdt.commit(100).unwrap();
        // A split orphans the block, its holder attests one coin, and GLOBAL
        // moves the other to the block its address selects at width seven.
        let path = coin_blocks::block_path(moved);
        let halves: Vec<Vec<bool>> = [false, true]
            .iter()
            .map(|bit| path.iter().copied().chain([*bit]).collect())
            .collect();
        global_commit::reconcile_orphans(&global, 102, &QUIL_TOKEN, &halves, &[]).unwrap();
        global_commit::raise_placement_width(&global, 102, &QUIL_TOKEN, 7).unwrap();
        assert!(
            global_commit::apply_orphan_attestation(&global, 102, &QUIL_TOKEN, moved, 1, 0)
                .unwrap(),
            "setup: nothing moved"
        );
        global.commit().unwrap();
        crdt.commit(102).unwrap();
        let target = block(7, 2);
        assert_ne!(target, moved, "setup");
        anchor_at(&rig, 103);
        Self { rig, moved, target }
    }

    /// Overwrite the moved block's orphan record in GLOBAL state.
    fn write_orphan(&self, record: Vec<u8>) {
        let crdt = self.rig.leader.execution_engine.as_ref().unwrap().crdt();
        let state = HypergraphState::new(crdt.clone());
        state
            .set(
                &GLOBAL_INTRINSIC_ADDRESS,
                &global_commit::orphan_address(&QUIL_TOKEN, self.moved).unwrap(),
                &vertex_adds_discriminator().unwrap(),
                103,
                record,
            )
            .unwrap();
        state.commit().unwrap();
        crdt.commit(103).unwrap();
    }

    /// What a voter with the leader's GLOBAL state finds in a proposal of
    /// `requests`: it refuses unless this is `Ok(None)`.
    fn voter_finds(&self, requests: &[MessageBundle]) -> quil_types::error::Result<Option<u64>> {
        crate::frame_validator::BlsAppFrameValidator::new(
            Arc::new(crate::test_support::TestProverRegistry::default()),
            Arc::new(quil_crypto::FalconKeyConstructor),
            Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        )
        .with_handoff_authority(self.rig.leader.execution_engine.as_ref().unwrap().crdt())
        .delivery_into_moved_block_now(&AppShardFrame {
            header: Some(FrameHeader {
                address: QUIL_TOKEN.to_vec(),
                ..Default::default()
            }),
            requests: requests.to_vec(),
            ..Default::default()
        })
    }

    /// The bundles the leader proposes in its turn at `rank`.
    fn proposed(&self, rank: u64) -> Vec<MessageBundle> {
        self.rig.leader.frame_requests.lock().unwrap().clear();
        turn(&self.rig.leader, rank);
        let proposals = self.rig.leader.frame_requests.lock().unwrap();
        assert_eq!(proposals.len(), 1, "setup: the leader built one proposal");
        proposals.values().flatten().cloned().collect()
    }

    fn collect(&self, bundles: &[&Vec<u8>]) {
        for bundle in bundles {
            assert!(
                self.rig.collector.add_message(0, (*bundle).clone()),
                "setup: not collected"
            );
        }
    }
}

/// `bundles` as a shard frame carries them.
fn carried(bundles: &[&Vec<u8>]) -> Vec<MessageBundle> {
    bundles
        .iter()
        .map(|bundle| crate::consensus_wire::decode_app_message_bundle(bundle).unwrap())
        .collect()
}

/// A free operation of the shard's own application, told apart by `n`.
fn ordinary(n: u8) -> Vec<u8> {
    quil_execution::compute_intrinsic::CodeExecute {
        proof_of_payment: vec![vec![0u8; 57]],
        domain: QUIL_TOKEN,
        rendezvous: [n; 32],
        execute_operations: Vec::new(),
    }
    .to_canonical_bytes()
    .unwrap()
}

/// A delivery into `block` at `seq`: an escrow's, or with `coin` the coin
/// envelope, whose header differs in its version only.
pub(super) fn delivery(block: u64, seq: u64, coin: bool) -> Vec<u8> {
    let mut inner = CoinDelivery {
        network: TokenPolicy::for_network(0).network,
        application: QUIL_TOKEN,
        cited_global_frame: 101,
        global_root: [3; 32],
        block,
        seq,
        source_frame: 5,
        tx_id: TX,
        source_shard: ShardPath::from_bits(&[false; 6]),
        delivered: Delivered::Escrow(vec![5; 8]),
        forest_proof: vec![4; 16],
    }
    .encode()
    .unwrap();
    if coin {
        inner[4..12].copy_from_slice(DELIVERY_VERSION);
    }
    inner
}

/// The leader leaves the delivery out for good and proposes the rest.
#[tokio::test]
async fn a_leader_drops_a_pooled_delivery_into_a_moved_block() {
    for coin in [false, true] {
        let shard = Moved::new();
        let ordinary = bundle(vec![ordinary(1)]);
        let into_moved = bundle(vec![delivery(shard.moved, 1, coin)]);
        shard.collect(&[&ordinary, &into_moved]);
        let proposed = shard.proposed(1);
        assert_eq!(
            shard.voter_finds(&proposed).unwrap(),
            None,
            "the leader proposed a delivery its voters refuse (coin envelope: {coin})"
        );
        assert!(
            proposed == carried(&[&ordinary]),
            "the ordinary bundle was not proposed alone"
        );
        assert_eq!(shard.rig.collector.total_pending(), 1, "it stayed pooled");
        assert!(
            !shard.rig.collector.add_message(2, into_moved),
            "a dropped delivery was collected again"
        );
    }
}

/// A bundle is judged as a whole, whatever else it carries and wherever its
/// delivery stands; one delivering into the block the output moved to is
/// proposed.
#[tokio::test]
async fn a_leader_judges_a_bundle_with_a_delivery_as_a_whole() {
    let shard = Moved::new();
    let last = bundle(vec![ordinary(1), delivery(shard.moved, 1, true)]);
    let between = bundle(vec![
        delivery(shard.target, 0, true),
        delivery(shard.moved, 1, true),
        ordinary(2),
    ]);
    let kept = bundle(vec![ordinary(3), delivery(shard.target, 0, true)]);
    for refused in [&last, &between] {
        assert_eq!(
            shard.voter_finds(&carried(&[refused])).unwrap(),
            Some(shard.moved),
            "setup: a voter refuses the bundle"
        );
    }
    shard.collect(&[&last, &kept, &between]);
    assert!(
        shard.proposed(1) == carried(&[&kept]),
        "the leader did not judge mixed bundles as its voters do"
    );
    assert_eq!(shard.rig.collector.total_pending(), 1, "one stayed pooled");
}

/// While the orphan record cannot be read, voters refuse the delivery and it
/// may still be deliverable: the leader holds it, proposes the rest, and
/// proposes it once the record reads and shows no move.
#[tokio::test]
async fn a_leader_holds_a_delivery_while_the_orphan_record_is_unreadable() {
    let shard = Moved::new();
    let mut foreign = quil_tries::VectorCommitmentTree::new();
    foreign
        .insert(&[1], b"not an orphan record", &[], &1.into())
        .unwrap();
    shard.write_orphan(quil_tries::serialize_go_tree(foreign.root.as_ref()).unwrap());
    let ordinary = bundle(vec![ordinary(1)]);
    let held = bundle(vec![delivery(shard.moved, 1, true)]);
    assert!(
        shard.voter_finds(&carried(&[&held])).is_err(),
        "setup: the record reads"
    );
    shard.collect(&[&ordinary, &held]);
    // Past the ranks an uncarried message is retained.
    for rank in 1..=20 {
        let proposed = shard.proposed(rank);
        assert!(
            shard.voter_finds(&proposed).is_ok(),
            "the leader proposed a delivery whose orphan record is unreadable (rank {rank})"
        );
        if rank == 1 {
            assert!(
                proposed == carried(&[&ordinary]),
                "the ordinary bundle was not proposed alone"
            );
        }
    }
    shard.write_orphan(Vec::new());
    assert!(
        shard.proposed(21).contains(&carried(&[&held])[0]),
        "the held delivery was dropped"
    );
}

/// No client, wallet or peer builds a delivery, so an arriving one is not
/// collected, alone or among other operations.
#[tokio::test]
async fn an_arriving_delivery_is_not_collected() {
    let mut shard = Moved::new();
    shard.rig.engine.add_app_message(&bundle(vec![ordinary(1)]));
    assert_eq!(shard.rig.collector.total_pending(), 1, "setup");
    for (n, block) in [(2, shard.moved), (3, shard.target)] {
        for coin in [false, true] {
            let alone = bundle(vec![delivery(block, 1, coin)]);
            let among = bundle(vec![ordinary(n), delivery(block, 1, coin)]);
            shard.rig.engine.add_app_message(&alone);
            shard.rig.engine.add_app_message(&among);
        }
    }
    assert_eq!(
        shard.rig.collector.total_pending(),
        1,
        "an arriving delivery was collected"
    );
}
