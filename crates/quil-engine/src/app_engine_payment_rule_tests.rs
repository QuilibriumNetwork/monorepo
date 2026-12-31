//! The payment rules that start at a GLOBAL frame: a claim's marker is looked
//! up among the written vertices, and an application's creation pays a
//! floor. Execution judges both by the shard frame's GLOBAL anchor, which the
//! shard's leader picks, so a voter that reached such a frame refuses a
//! proposal anchored before it that a rule would judge, and a leader holds
//! those bundles back until it anchors at the frame.
use super::proof_units_tests::{anchor_at, global_frame};
use super::shield_hold_tests::{bundle, rig, turn, Proofs, Rig};
use super::under_anchor_floor;
use crate::cw_app_seams::{app_frame_digest, AppSeamProposer};
use quil_consensus::models::{Identity, State};
use quil_crypto::FalconSigner;
use quil_cw_consensus::adapters::{digest_from_identity, GlobalProposer as _, Liveness, Step};
use quil_execution::hypergraph_intrinsic as hg;
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
use quil_execution::token_intrinsic::settlement_claim::{
    bundle_context, consumption_marker, request_cost, set_app_creation_floor_frame_for_thread,
    set_marker_read_frame_for_thread, SettlementClaim,
};
use quil_execution::token_intrinsic::settlement_record::{create_record, SettlementEntry};
use quil_types::crypto::{NoopInclusionProver, Signer as _};
use quil_types::execution::{FrameExecutionContext, ShardExecutionEngine as _, ShardPath};
use quil_types::proto::global::{
    AppShardFrame, FrameHeader, GlobalFrame, GlobalFrameHeader, MessageBundle,
};
use std::sync::Arc;

pub(super) const APP: [u8; 32] = [0xAA; 32];
const NETWORK: [u8; 32] = [1; 32];
const RECEIPT: [u8; 32] = [0x5E; 32];
/// The GLOBAL frame a rule starts at.
const FROM: u64 = 100;
/// The GLOBAL frame the settlement is certified at.
const CITED: u64 = 98;
const PRICE: u64 = 3;
/// The reason a voter notes for its refusal.
const REFUSED: &str = "frame anchored before a payment rule";

struct NoProposal;
impl quil_consensus::leader_provider::LeaderProvider<super::AppShardState> for NoProposal {
    fn get_next_leaders(
        &self,
        _: Option<&State<super::AppShardState>>,
    ) -> quil_types::error::Result<Vec<Identity>> {
        unreachable!("a voter selects no leader")
    }

    fn prove_next_state(
        &self,
        _: u64,
        _: &[u8],
        _: u64,
        _: &Identity,
    ) -> quil_types::error::Result<State<super::AppShardState>> {
        unreachable!("a voter produces no proposal")
    }
}

/// A voter of shard [`APP`] and the GLOBAL frames it holds.
pub(super) struct Voter {
    clock: Arc<dyn quil_types::store::ClockStore>,
    proposer: AppSeamProposer,
    liveness: Arc<Liveness>,
}

impl Voter {
    /// One that holds the GLOBAL frames `held`.
    pub(super) fn holding(held: impl IntoIterator<Item = u64>) -> Self {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let validator = crate::frame_validator::BlsAppFrameValidator::new(
            Arc::new(crate::test_support::TestProverRegistry::default()),
            Arc::new(quil_crypto::FalconKeyConstructor),
            Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
        )
        .with_clock_store(clock.clone());
        let voter = Self::judging_with(Arc::new(validator), clock);
        held.into_iter().for_each(|number| voter.reach(number));
        voter
    }

    /// One that judges with `validator`, whose clock is `clock`.
    pub(super) fn judging_with(
        validator: Arc<crate::frame_validator::BlsAppFrameValidator>,
        clock: Arc<dyn quil_types::store::ClockStore>,
    ) -> Self {
        let liveness = Arc::new(Liveness::default());
        let proposer = AppSeamProposer::new(
            Arc::new(NoProposal),
            validator,
            Arc::new(|_| unreachable!()),
            APP.to_vec(),
            Some(Arc::new(|_| Ok(()))),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        )
        .with_liveness(Some(liveness.clone()));
        // The parent [`Voter::verdict`] names, one below its frame.
        proposer.note_frame(digest_from_identity([7; 32]), 6);
        Self {
            clock,
            proposer,
            liveness,
        }
    }

    pub(super) fn reach(&self, number: u64) {
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: number,
                output: vec![number as u8; 516],
                ..Default::default()
            }),
            ..Default::default()
        };
        let txn = self.clock.new_transaction(false).unwrap();
        self.clock
            .put_global_clock_frame(&frame, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
    }

    /// Whether it votes for a frame anchored at `anchor` carrying `bundles`.
    /// A refusal must be the payment rules' or the owner key check's.
    fn votes_for(&self, anchor: u64, bundles: &[MessageBundle]) -> bool {
        match self.verdict(anchor, bundles) {
            None => true,
            Some(reason) => {
                assert!(
                    [REFUSED, "frame deploys without the owner"].contains(&reason.as_str()),
                    "harness: refused for another reason: {reason}"
                );
                false
            }
        }
    }

    /// The reason it notes for refusing a frame anchored at `anchor` that
    /// carries `bundles`; `None` when it votes for it.
    pub(super) fn verdict(&self, anchor: u64, bundles: &[MessageBundle]) -> Option<String> {
        let frame = shard_frame(7, anchor, bundles);
        let voted = self.proposer.verify(
            43,
            digest_from_identity([7; 32]),
            app_frame_digest(&frame).unwrap(),
            Some(prost::Message::encode_to_vec(&frame)),
        );
        if voted {
            return None;
        }
        self.liveness.settle(Step::Verify, 43, false);
        let refused = self.liveness.decisions().refused;
        assert_eq!(refused.len(), 1, "harness: one reason: {refused:?}");
        refused.keys().next().map(|reason| reason.to_string())
    }
}

/// A frame of shard [`APP`] numbered `number` in view 43.
fn shard_frame(number: u64, anchor: u64, bundles: &[MessageBundle]) -> AppShardFrame {
    let mut header = FrameHeader {
        address: APP.to_vec(),
        frame_number: number,
        rank: 43,
        parent_selector: vec![7; 32],
        state_roots: vec![vec![0; 32]; 4],
        global_frame_number: anchor,
        timestamp: 1_000,
        fee_multiplier_vote: 100,
        ..Default::default()
    };
    let output = match anchor {
        0 => Vec::new(),
        anchor => vec![anchor as u8; 516],
    };
    header.output = quil_crypto::porep::deterministic_app_frame_output(
        &header.parent_selector,
        &header.requests_root,
        &header.state_roots,
        &quil_crypto::porep::derive_storage_beacon(anchor, &output),
        header.frame_number,
        header.rank,
        &header.prover,
        header.difficulty,
        header.fee_multiplier_vote,
        header.timestamp,
        &header.storage_attestation_root,
        0,
        &header.settlements,
        &header.accumulator,
        &header.spends,
    );
    AppShardFrame {
        header: Some(header),
        requests: bundles.to_vec(),
        ..Default::default()
    }
}

/// `canonical` as a shard frame carries it.
pub(super) fn carried(canonical: &[u8]) -> MessageBundle {
    let carried = crate::consensus_wire::decode_app_message_bundle(canonical).unwrap();
    assert_eq!(
        crate::consensus_wire::app_bundle_to_canonical_bytes(&carried).unwrap(),
        canonical,
        "harness: the bundle did not survive the frame encoding"
    );
    carried
}

/// A free CodeExecute of the shard's own application, told apart by `n`: no
/// payment rule judges it.
fn free(n: u8) -> Vec<u8> {
    bundle(vec![quil_execution::compute_intrinsic::CodeExecute {
        proof_of_payment: vec![vec![0u8; 57]],
        domain: APP,
        rendezvous: [n; 32],
        execute_operations: Vec::new(),
    }
    .to_canonical_bytes()
    .unwrap()])
}

/// A token deploy: it creates an application.
fn creation() -> Vec<u8> {
    let deploy = quil_execution::token_intrinsic::TokenDeploy {
        config: Vec::new(),
        rdf_schema: b"schema".to_vec(),
    };
    bundle(vec![deploy.to_canonical_bytes().unwrap()])
}

struct Resolver(Vec<u8>);
impl hg::HypergraphConfigResolver for Resolver {
    fn write_public_key(&self, _domain: &[u8]) -> Option<Vec<u8>> {
        Some(self.0.clone())
    }
}

/// A settlement certified at [`CITED`], the bundle claiming it, and the
/// GLOBAL frame whose root proves its record.
fn paid_claim() -> (Vec<u8>, GlobalFrame) {
    let mut paid = CanonicalMessageBundle {
        requests: vec![None],
        timestamp: 7,
    };
    let mut claim = SettlementClaim {
        network: NETWORK,
        application: APP,
        cited_global_frame: CITED,
        global_root: [0; 32],
        receipt: RECEIPT,
        settlement: 0,
        context: bundle_context(&paid).unwrap(),
        payment_address: [0; 32],
        payment: 0,
        forest_proof: Vec::new(),
        claimant_key_type: 0,
        claimant_public_key: Vec::new(),
        claimant_signature: Vec::new(),
    };
    // More than the marker's growth costs.
    claim.settlement = u128::from(PRICE) * 10_000;
    let blob = create_record(&SettlementEntry {
        receipt: RECEIPT,
        parameter_context: quil_lattice_ct::confidential::transfer::parameter_context(
            &NETWORK,
            &quil_execution::domains::QUIL_TOKEN,
        ),
        destination: APP,
        context: claim.context,
        settlement: claim.settlement,
        payment_address: [0; 32],
        payment: 0,
        claimant: [0; 32],
    })
    .unwrap();
    let forest = quil_forest::Forest::in_memory();
    claim.global_root = forest
        .commit_shard_phase_raw(
            b"payment-rule",
            quil_forest::Phase::VertexAdds,
            0,
            [(
                RECEIPT.to_vec(),
                quil_tries::vertex_leaf_value(&blob).unwrap(),
            )],
        )
        .unwrap();
    let membership = forest
        .build_vertex_membership_proof(
            b"payment-rule",
            quil_forest::Phase::VertexAdds,
            0,
            &[quil_execution::domains::GLOBAL, RECEIPT].concat(),
            &blob,
        )
        .unwrap();
    claim.forest_proof = quil_forest::MembershipProof {
        inputs: vec![membership],
    }
    .to_bytes();
    let request = CanonicalMessageRequest::wrap(claim.encode().unwrap()).unwrap();
    assert!(u128::from(request_cost(&request).unwrap() * PRICE) <= claim.settlement);
    paid.requests[0] = Some(request);
    let certified = GlobalFrame {
        header: Some(GlobalFrameHeader {
            frame_number: CITED,
            prover_tree_commitment: claim.global_root.to_vec(),
            ..Default::default()
        }),
        ..Default::default()
    };
    (paid.to_canonical_bytes().unwrap(), certified)
}

/// A settlement whose marker's address carries a removal record is claimed
/// once from the marker read frame on. Execution judges a frame anchored
/// before it by the old read, which misses that marker and credits the
/// settlement again: a voter that reached the frame refuses such a proposal.
#[test]
fn a_stale_anchor_does_not_pay_a_settlement_twice() {
    set_marker_read_frame_for_thread(Some(FROM));
    let (paid, certified) = paid_claim();
    let signer = FalconSigner::generate();
    let mut engine = quil_execution::engines::HypergraphExecutionEngine::new_with_state(
        quil_execution::ExecutionMode::Application,
        Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_hypergraph::testing::MemStore::new()),
            Arc::new(NoopInclusionProver),
        )),
        Arc::new(Resolver(signer.public_key().to_vec())),
    );
    let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
    clock.seed_frame(certified);
    engine.set_global_clock_store(clock);
    engine.set_network(1);
    let execute = |anchor: u64, price: u64, message: &[u8]| {
        let context = FrameExecutionContext {
            frame_number: 7,
            finalized_global_frame: Some(anchor),
            venue: None,
            shard: ShardPath::WHOLE,
            pomw_basis: None,
        };
        engine
            .process_message_with_context(context, &price.into(), &APP, message)
            .map(|_| ())
    };
    let marker = consumption_marker(&APP, &RECEIPT).unwrap();
    let separator = hg::vertex_remove_domain_separator(&APP).unwrap();
    let signed = hg::vertex_remove_signing_message(&APP, &marker).unwrap();
    let remove = hg::VertexRemove {
        domain: APP.to_vec(),
        data_address: marker.to_vec(),
        signature: signer
            .sign_with_domain(&[separator, signed].concat(), &[])
            .unwrap(),
    };
    execute(FROM, 0, &bundle(vec![remove.to_canonical_bytes().unwrap()])).unwrap();
    execute(FROM, PRICE, &paid).unwrap();
    let again = execute(FROM, PRICE, &paid);
    assert!(
        again
            .as_ref()
            .is_err_and(|e| e.to_string().contains("already consumed")),
        "setup: the marker read refuses the second claim: {again:?}"
    );
    execute(FROM - 1, PRICE, &paid).expect("setup: the old read credits the second claim");

    let claim = carried(&paid);
    let voter = Voter::holding([FROM - 1]);
    assert!(
        voter.votes_for(FROM - 1, std::slice::from_ref(&claim)),
        "EARLY: a voter refused a claim before the marker read frame"
    );
    voter.reach(FROM);
    assert!(
        !voter.votes_for(FROM - 1, std::slice::from_ref(&claim)),
        "PAID-TWICE: a voter accepted a stale anchor under which a settlement is credited again"
    );
    assert!(
        !voter.votes_for(FROM - 1, &[carried(&free(1)), claim.clone()]),
        "ANY-BUNDLE: a voter read only the first bundle of a stale frame"
    );
    assert!(
        voter.votes_for(FROM, std::slice::from_ref(&claim)),
        "a voter refused a claim anchored at the marker read frame"
    );
    assert!(
        voter.votes_for(FROM - 1, &[carried(&free(1)), carried(&creation())]),
        "a voter refused a stale anchor whose bundles the marker rule does not judge"
    );
    set_marker_read_frame_for_thread(None);
    assert!(
        voter.votes_for(FROM - 1, &[claim]),
        "UNSET: a voter refused a claim on a network that sets no marker read frame"
    );
}

/// From the creation floor frame a voter refuses a proposal anchored before
/// it that creates an application: execution would admit the creation for
/// its growth alone.
#[test]
fn a_stale_anchor_does_not_create_an_application_below_the_floor() {
    set_app_creation_floor_frame_for_thread(Some(FROM));
    let created = carried(&creation());
    let voter = Voter::holding([FROM - 1]);
    assert!(
        voter.votes_for(FROM - 1, std::slice::from_ref(&created)),
        "EARLY: a voter refused a creation before the floor frame"
    );
    voter.reach(FROM);
    assert!(
        !voter.votes_for(FROM - 1, std::slice::from_ref(&created)),
        "FLOOR-ESCAPED: a voter accepted a stale anchor under which a creation pays no floor"
    );
    assert!(voter.votes_for(FROM, std::slice::from_ref(&created)));
    let (paid, _) = paid_claim();
    assert!(
        voter.votes_for(FROM - 1, &[carried(&free(1)), carried(&paid)]),
        "a voter refused a stale anchor whose bundles the floor does not judge"
    );
    set_app_creation_floor_frame_for_thread(None);
    assert!(
        voter.votes_for(FROM - 1, &[created]),
        "UNSET: a voter refused a creation on a network that sets no floor frame"
    );
}

/// The bundles `rig`'s leader proposes in its turn at `rank`.
pub(super) fn proposed(rig: &Rig, rank: u64) -> Vec<MessageBundle> {
    rig.leader.frame_requests.lock().unwrap().clear();
    turn(&rig.leader, rank);
    let proposals = rig.leader.frame_requests.lock().unwrap();
    assert_eq!(proposals.len(), 1, "setup: the leader built one proposal");
    proposals.values().flatten().cloned().collect()
}

/// A shard whose parent is anchored well before the rules' frame proposes at
/// every GLOBAL frame across it, and a voter at the leader's GLOBAL frame or
/// two past it votes for each proposal. A claim and a creation ride until the
/// leader's GLOBAL frame is two short of that frame, wait, and ride again
/// once the leader anchors at it; nothing else waits.
#[tokio::test]
async fn a_shard_crosses_the_payment_rules_without_a_refusal() {
    const PARENT_ANCHOR: u64 = FROM - 20;
    let margin = quil_execution::token_intrinsic::constants::GLOBAL_ANCHOR_SAFETY_MARGIN;
    set_marker_read_frame_for_thread(Some(FROM));
    set_app_creation_floor_frame_for_thread(Some(FROM));
    let rig = rig(APP.to_vec(), Proofs::Unconfigured);
    let first = FROM - 10;
    anchor_at(&rig, first - margin);
    for head in first - margin + 1..first {
        global_frame(&rig, head);
    }
    let judged = [carried(&paid_claim().0), carried(&creation())];
    assert!(rig.collector.add_message(0, paid_claim().0));
    assert!(rig.collector.add_message(0, creation()));
    let mut waited = 0;
    for (rank, head) in (first..=FROM + margin + 2).enumerate() {
        global_frame(&rig, head);
        let anchor = rig.leader.committee_anchor_gfn().unwrap();
        assert_eq!(anchor, head - margin, "setup: the leader's anchor");
        assert!(!under_anchor_floor(anchor, 1, PARENT_ANCHOR));
        let other = free(head as u8);
        assert!(rig.collector.add_message(rank as u64, other.clone()));
        let bundles = proposed(&rig, rank as u64 + 1);
        assert!(
            bundles.contains(&carried(&other)),
            "HALT: the leader left out a bundle no payment rule judges at {head}"
        );
        for ahead in [0, 2] {
            let voter = Voter::holding(first - margin..=head + ahead);
            assert!(
                voter.votes_for(anchor, &bundles),
                "LEADER-REFUSED: a voter {ahead} ahead refused the leader's proposal at {head}"
            );
        }
        let held = head + 2 >= FROM && anchor < FROM;
        waited += u64::from(held);
        for bundle in &judged {
            assert_eq!(
                bundles.contains(bundle),
                !held,
                "HELD: what a payment rule judges, anchored at {anchor} under GLOBAL frame {head}"
            );
        }
    }
    assert_eq!(waited, margin + 2, "the wait is bounded by the anchor lag");
    set_marker_read_frame_for_thread(None);
    set_app_creation_floor_frame_for_thread(None);
}

/// A hypergraph deploy naming an owner waits in the leader's pool while a
/// proposal carrying it would be refused, from two GLOBAL frames before the
/// owner key frame until the leader anchors at that frame, and then rides;
/// nothing else waits, and voters at the leader's GLOBAL frame or two past
/// it vote for every proposal.
#[tokio::test]
async fn a_deploy_naming_an_owner_waits_for_the_owner_key_frame() {
    let margin = quil_execution::token_intrinsic::constants::GLOBAL_ANCHOR_SAFETY_MARGIN;
    quil_execution::owner_key::set_owner_key_frame_for_thread(Some(FROM));
    quil_execution::config_replay::set_config_replay_frame_for_thread(Some(0));
    let deploy = bundle(vec![hg::HypergraphDeploy {
        config: Some(hg::HypergraphConfiguration {
            read_public_key: vec![0x11; 1158],
            write_public_key: vec![0x22; 897],
            owner_public_key: vec![0x33; 897],
        }),
        rdf_schema: b"schema".to_vec(),
    }
    .to_canonical_bytes()
    .unwrap()]);
    let rig = rig(APP.to_vec(), Proofs::Unconfigured);
    let first = FROM - 6;
    anchor_at(&rig, first - margin);
    for head in first - margin + 1..first {
        global_frame(&rig, head);
    }
    assert!(rig.collector.add_message(0, deploy.clone()));
    let deploy = carried(&deploy);
    let mut waited = 0;
    for (rank, head) in (first..=FROM + margin + 2).enumerate() {
        global_frame(&rig, head);
        let anchor = rig.leader.committee_anchor_gfn().unwrap();
        assert_eq!(anchor, head - margin, "setup: the leader's anchor");
        let other = free(head as u8);
        assert!(rig.collector.add_message(rank as u64, other.clone()));
        let bundles = proposed(&rig, rank as u64 + 1);
        assert!(
            bundles.contains(&carried(&other)),
            "OWNER-HOLDS-OTHERS: the leader left out a bundle without a deploy at {head}"
        );
        for ahead in [0, 2] {
            assert!(
                Voter::holding(first - margin..=head + ahead).votes_for(anchor, &bundles),
                "OWNER-LEADER-REFUSED: a voter {ahead} ahead refused the proposal at {head}"
            );
        }
        let held = head + 2 >= FROM && anchor < FROM;
        waited += u64::from(held);
        assert_eq!(
            bundles.contains(&deploy),
            !held,
            "OWNER-HELD: the deploy, anchored at {anchor} under GLOBAL frame {head}"
        );
    }
    assert_eq!(waited, margin + 2, "the wait is bounded by the anchor lag");
    quil_execution::config_replay::set_config_replay_frame_for_thread(None);
    quil_execution::owner_key::set_owner_key_frame_for_thread(None);
}

/// With neither frame set, the leader holds nothing back.
#[tokio::test]
async fn a_leader_holds_no_claim_while_no_payment_rule_is_set() {
    let rig = rig(APP.to_vec(), Proofs::Unconfigured);
    anchor_at(&rig, FROM);
    assert!(rig.collector.add_message(0, paid_claim().0));
    assert!(rig.collector.add_message(0, creation()));
    assert_eq!(
        proposed(&rig, 1).len(),
        2,
        "UNSET: a leader held a bundle back with no payment rule set"
    );
}
