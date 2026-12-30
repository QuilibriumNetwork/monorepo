//! The content rules that start at a GLOBAL frame: the proof cap, the
//! delivery cap, whose leader's side is tested with the cap itself, and the
//! refusal of a write to a hypergraph application's metadata vertex. A shard
//! frame is judged by its GLOBAL anchor, which its leader picks, so a voter
//! that reached such a frame refuses a proposal anchored before it that
//! carries what the rule refuses, and leaders and admission leave those
//! bundles out once the frame is set. No test here uses a name the refusal
//! adds, so all of them build without it.
use super::compute_domain_tests::deploy_app;
use super::payment_rule_tests::{carried, proposed, Voter, APP};
use super::proof_units_tests::{anchor_at, cap_from, carrier, global_frame, TRANSFER};
use super::shield_hold_tests::{bundle, rig, Proofs, Rig};
use quil_execution::hypergraph_intrinsic as hg;
use quil_types::consensus::{epoch_length_frames, set_strict_validation_epoch_for_thread};
use quil_types::crypto::Signer as _;
use quil_types::proto::global::MessageBundle;

/// The strict validation epoch of these tests, and its first GLOBAL frame.
const EPOCH: u64 = 10;
fn from() -> u64 {
    EPOCH * epoch_length_frames()
}

/// The reason a voter notes for its refusal.
const REFUSED: &str = "frame anchored before a content rule";

const METADATA: [u8; 32] = [0xFF; 32];

/// A bundle of `units` operations with one proof each, told apart by `n`.
pub(crate) fn proofs(units: u64, n: u64) -> Vec<u8> {
    bundle(
        (0..units)
            .map(|i| carrier(TRANSFER, n * 1_000 + i))
            .collect(),
    )
}

/// A bundle of `count` coin deliveries into one block, from `seq` on.
pub(crate) fn coin_deliveries(seq: u64, count: u64) -> Vec<u8> {
    bundle(
        (seq..seq + count)
            .map(|seq| super::moved_delivery_tests::delivery(0, seq, true))
            .collect(),
    )
}

/// A signed vertex write at `address` of `app`.
pub(crate) fn vertex_add(app: &[u8; 32], address: &[u8; 32]) -> Vec<u8> {
    let reader = quil_crypto::sntrup761::Sntrup761KeyPair::generate();
    let field = hg::confidential::seal(b"note", &reader.public, &[0x11; 32], &[0x22; 12]).unwrap();
    let chunks = vec![hg::confidential::encode(&field)];
    let message = [
        hg::vertex_add_domain_separator(app).unwrap(),
        hg::vertex_add_signing_message(app, address, &chunks).unwrap(),
    ]
    .concat();
    hg::VertexAdd {
        domain: app.to_vec(),
        data_address: address.to_vec(),
        data: hg::conversions::pack_vertex_add_proof_chunks(&chunks).unwrap(),
        signature: quil_crypto::FalconSigner::generate()
            .sign_with_domain(&message, &[])
            .unwrap(),
    }
    .to_canonical_bytes()
    .unwrap()
}

/// A signed vertex removal at `address` of `app`.
fn vertex_remove(app: &[u8; 32], address: &[u8; 32]) -> Vec<u8> {
    let message = [
        hg::vertex_remove_domain_separator(app).unwrap(),
        hg::vertex_remove_signing_message(app, address).unwrap(),
    ]
    .concat();
    hg::VertexRemove {
        domain: app.to_vec(),
        data_address: address.to_vec(),
        signature: quil_crypto::FalconSigner::generate()
            .sign_with_domain(&message, &[])
            .unwrap(),
    }
    .to_canonical_bytes()
    .unwrap()
}

/// A bundle writing the metadata vertex of `app`.
pub(crate) fn metadata_write(app: &[u8; 32]) -> Vec<u8> {
    bundle(vec![vertex_add(app, &METADATA)])
}

/// A rig of shard [`APP`], deployed as an application of `type_domain`.
fn deployed(type_domain: &[u8; 32]) -> Rig {
    let rig = rig(APP.to_vec(), Proofs::Unconfigured);
    deploy_app(&rig, &APP, type_domain);
    rig
}

fn refused() -> Option<String> {
    Some(REFUSED.to_string())
}

/// A frame over the proof cap, anchored one GLOBAL frame before the cap's:
/// a voter votes for it until it reaches that frame. One of exactly 64 proof
/// units passes on either side.
#[test]
fn a_stale_anchor_does_not_carry_proofs_past_the_cap() {
    const FROM: u64 = 100;
    cap_from(FROM);
    let over = [carried(&proofs(40, 1)), carried(&proofs(25, 2))];
    let at = [carried(&proofs(40, 1)), carried(&proofs(24, 2))];
    let voter = Voter::holding([FROM - 1]);
    assert_eq!(
        voter.verdict(FROM - 1, &over),
        None,
        "EARLY: a voter applied the proof cap before its frame"
    );
    voter.reach(FROM);
    assert_eq!(
        voter.verdict(FROM - 1, &over),
        refused(),
        "CAP-ESCAPED: a voter accepted a stale anchor with 65 proof units"
    );
    assert_eq!(
        voter.verdict(FROM - 1, &at),
        None,
        "a voter refused a stale anchor with 64 proof units"
    );
}

/// The same for the delivery cap, over the deliveries of the whole frame.
#[test]
fn a_stale_anchor_does_not_carry_deliveries_past_the_cap() {
    const FROM: u64 = 100;
    std::env::set_var("QUIL_DELIVERY_CAP_FRAME", FROM.to_string());
    let of = |second: u64| {
        [
            carried(&coin_deliveries(0, 40)),
            carried(&coin_deliveries(40, second)),
        ]
    };
    let voter = Voter::holding([FROM - 1]);
    assert_eq!(
        voter.verdict(FROM - 1, &of(25)),
        None,
        "EARLY: a voter applied the delivery cap before its frame"
    );
    voter.reach(FROM);
    assert_eq!(
        voter.verdict(FROM - 1, &of(25)),
        refused(),
        "DELIVERY-ESCAPED: a voter accepted a stale anchor with 65 coin deliveries"
    );
    assert_eq!(
        voter.verdict(FROM - 1, &of(24)),
        None,
        "a voter refused a stale anchor with 64 coin deliveries"
    );
}

/// A write to or removal of a hypergraph application's metadata vertex,
/// anchored one GLOBAL frame before the strict validation epoch: a voter
/// votes for it until it reaches the epoch, then refuses it wherever the
/// frame carries it. A write to another address passes, and so do the same
/// bytes on a shard whose engine never runs them.
#[tokio::test]
async fn a_stale_anchor_does_not_write_the_metadata_vertex() {
    set_strict_validation_epoch_for_thread(Some(EPOCH));
    let first = from();
    let wired = |type_domain: &[u8; 32]| {
        let mut rig = deployed(type_domain);
        let validator = rig.engine.frame_validator();
        let clock = rig.leader.global_anchor_store.clone();
        (Voter::judging_with(validator, clock), rig)
    };
    let (voter, _rig) = wired(&hg::hypergraph_base_domain());
    let ops = [
        bundle(vec![vertex_add(&APP, &METADATA)]),
        bundle(vec![vertex_remove(&APP, &METADATA)]),
    ];
    let other = carried(&bundle(vec![vertex_add(&APP, &[0xBB; 32])]));
    voter.reach(first - 1);
    for op in &ops {
        assert_eq!(
            voter.verdict(first - 1, &[carried(op)]),
            None,
            "EARLY: a voter refused a metadata write before the strict validation epoch"
        );
    }
    voter.reach(first);
    for op in &ops {
        assert_eq!(
            voter.verdict(first - 1, &[carried(op)]),
            refused(),
            "METADATA-ESCAPED: a voter accepted a stale anchor under which the metadata vertex is written"
        );
        assert_eq!(
            voter.verdict(first - 1, &[other.clone(), carried(op)]),
            refused(),
            "ANY-BUNDLE: a voter read only the first bundle of a stale frame"
        );
    }
    assert_eq!(
        voter.verdict(first - 1, std::slice::from_ref(&other)),
        None,
        "OTHER-ADDRESS: a voter refused a data write"
    );
    for type_domain in [
        quil_execution::domains::COMPUTE,
        quil_execution::domains::QUIL_TOKEN,
    ] {
        let (voter, _rig) = wired(&type_domain);
        voter.reach(first - 1);
        voter.reach(first);
        for op in &ops {
            assert_eq!(
                voter.verdict(first - 1, &[carried(op)]),
                None,
                "OTHER-ENGINE: a voter refused bytes its shard's engine never runs"
            );
        }
    }
    set_strict_validation_epoch_for_thread(None);
}

/// The rule that refuses each bundle of [`judged`].
const RULES: [&str; 2] = ["proof cap", "metadata vertex"];

/// What the proof cap and the metadata vertex rule refuse, told apart by `n`.
fn judged(n: u64) -> [Vec<u8>; 2] {
    [proofs(65, n), metadata_write(&APP)]
}

/// One turn of `rig`'s leader at `rank`, with new judged bundles and another
/// bundle collected: it proposes the other and neither judged one, which
/// leave the pool for good. The proposal's bundles.
fn proposes_without_judged(rig: &Rig, rank: u64, head: u64) -> Vec<MessageBundle> {
    let judged = judged(rank + 1);
    for judged in &judged {
        assert!(rig.collector.add_message(rank, judged.clone()));
    }
    let mut address = [0xBB; 32];
    address[..8].copy_from_slice(&rank.to_be_bytes());
    let other = bundle(vec![vertex_add(&APP, &address)]);
    assert!(rig.collector.add_message(rank, other.clone()));
    let bundles = proposed(rig, rank + 1);
    for (rule, judged) in RULES.iter().zip(&judged) {
        assert!(
            !bundles.contains(&carried(judged)),
            "JUDGED-PROPOSED ({rule}): a bundle no voter at the rule's frame accepts, at {head}"
        );
        assert!(
            !rig.collector.add_message(rank + 1, judged.clone()),
            "JUDGED-KEPT: a dropped bundle was collected again at {head}"
        );
    }
    assert!(
        bundles.contains(&carried(&other)),
        "HALT: the leader left out a bundle no content rule judges at {head}"
    );
    bundles
}

/// A shard proposes at every GLOBAL frame across the content rules' frame,
/// and a voter at the leader's GLOBAL frame or two past it votes for each
/// proposal. Judged bundles are never proposed; every other bundle rides.
#[tokio::test]
async fn a_shard_crosses_the_content_rules_without_a_refusal() {
    let from = from();
    cap_from(from);
    set_strict_validation_epoch_for_thread(Some(EPOCH));
    let margin = quil_execution::token_intrinsic::constants::GLOBAL_ANCHOR_SAFETY_MARGIN;
    let rig = deployed(&hg::hypergraph_base_domain());
    let first = from - 10;
    anchor_at(&rig, first - margin);
    for head in first - margin + 1..first {
        global_frame(&rig, head);
    }
    for (rank, head) in (first..=from + margin + 2).enumerate() {
        global_frame(&rig, head);
        let anchor = rig.leader.committee_anchor_gfn().unwrap();
        assert_eq!(anchor, head - margin, "setup: the leader's anchor");
        let bundles = proposes_without_judged(&rig, rank as u64, head);
        for ahead in [0, 2] {
            let voter = Voter::holding(first - margin..=head + ahead);
            assert_eq!(
                voter.verdict(anchor, &bundles),
                None,
                "LEADER-REFUSED: a voter {ahead} ahead refused the leader's proposal at {head}"
            );
        }
    }
    set_strict_validation_epoch_for_thread(None);
}

/// A leader 30 GLOBAL frames behind its voters, which are past the rules'
/// frame while it is not: they vote for its proposal.
#[tokio::test]
async fn a_leader_far_behind_the_content_rules_is_not_refused() {
    let from = from();
    cap_from(from);
    set_strict_validation_epoch_for_thread(Some(EPOCH));
    let rig = deployed(&hg::hypergraph_base_domain());
    let head = from - 10;
    anchor_at(&rig, head - 4);
    for frame in head - 3..=head {
        global_frame(&rig, frame);
    }
    let anchor = rig.leader.committee_anchor_gfn().unwrap();
    let bundles = proposes_without_judged(&rig, 0, head);
    let voter = Voter::holding(anchor..=head + 30);
    assert_eq!(
        voter.verdict(anchor, &bundles),
        None,
        "LEADER-REFUSED: voters 30 GLOBAL frames ahead refused the leader's proposal"
    );
    set_strict_validation_epoch_for_thread(None);
}

/// How many bundles `rig`'s engine collected of `bundles`, each arriving
/// alone.
fn collected<const N: usize>(rig: &mut Rig, bundles: [Vec<u8>; N]) -> [usize; N] {
    bundles.map(|bundle| {
        let before = rig.collector.total_pending();
        rig.engine.handle_prover_message(&bundle);
        rig.collector.total_pending() - before
    })
}

/// Once the rules' frames are set, far ahead, neither judged bundle is
/// collected on arrival; other bundles are, and so is a metadata write on a
/// shard whose engine never runs it.
#[tokio::test]
async fn judged_bundles_are_refused_on_arrival_once_the_frames_are_set() {
    cap_from(from());
    set_strict_validation_epoch_for_thread(Some(EPOCH));
    let mut hypergraph = deployed(&hg::hypergraph_base_domain());
    global_frame(&hypergraph, 100);
    let other = bundle(vec![vertex_add(&APP, &[0xBB; 32])]);
    let [over, write] = judged(1);
    assert_eq!(
        collected(&mut hypergraph, [over, write.clone(), other]),
        [0, 0, 1],
        "ARRIVAL: over the cap, metadata write, other write"
    );
    let mut compute = deployed(&quil_execution::domains::COMPUTE);
    global_frame(&compute, 100);
    assert_eq!(
        collected(&mut compute, [write]),
        [1],
        "ARRIVAL-ROUTE: a shard refused bytes its engine never runs"
    );
    set_strict_validation_epoch_for_thread(None);
}

/// While no rule's frame is set, as on mainnet, judged bundles are collected
/// and proposed as before, and a voter takes them.
#[tokio::test]
async fn judged_bundles_ride_while_no_frame_is_set() {
    cap_from(u64::MAX);
    set_strict_validation_epoch_for_thread(Some(u64::MAX));
    let mut rig = deployed(&hg::hypergraph_base_domain());
    anchor_at(&rig, 100);
    let judged = judged(1);
    assert_eq!(
        collected(&mut rig, judged.clone()),
        [1, 1],
        "ARRIVAL-UNSET: refused with no frame set"
    );
    let bundles = proposed(&rig, 1);
    for judged in &judged {
        assert!(
            bundles.contains(&carried(judged)),
            "LEADER-UNSET: a leader left a bundle out with no frame set"
        );
    }
    assert_eq!(
        Voter::holding(100..=200).verdict(100, &bundles),
        None,
        "VOTER-UNSET: a voter refused a proposal with no frame set"
    );
    set_strict_validation_epoch_for_thread(None);
}
