//! Sequenced ingest vouches for exactly the headers execution can act on, and
//! every wait it imposes ends: a body that arrives, or an anchor this archive
//! was missing inside the frame's window. Built on the reproducers' rig.

use quil_engine::{global_finalization::FinalizationStep, message_collector::anchor_in_lockstep};
use quil_execution::hypergraph_state::HypergraphState;
use quil_types::{
    proto::global::{FrameHeader, GlobalFrame},
    store::ClockStore,
};

use super::{
    body_availability_holding,
    fh_r1_tests::{frame_carrying, single, Rig, StubFrameProver},
    live_header_judge, shard_body_availability, shard_body_fetch, vouch_shard_header,
    vouched_shard_headers, HeaderVouch, VoteVerdicts, VouchedHeaders,
};
use quil_engine::leader_provider::{ShardBodyAsk, ShardBodyNeed};

/// A GLOBAL frame whose window is `[7, 19]`.
const FRAME: u64 = 20;

/// This thread's strict vouch frame, until dropped. Its absence is a build
/// that never schedules it.
pub(super) struct StrictVouch;

impl StrictVouch {
    pub(super) fn from(frame: u64) -> Self {
        quil_execution::global_intrinsic::handoff::set_strict_vouch_frame_for_thread(Some(frame));
        Self
    }
}

impl Drop for StrictVouch {
    fn drop(&mut self) {
        quil_execution::global_intrinsic::handoff::set_strict_vouch_frame_for_thread(None);
    }
}

fn vouched(rig: &Rig, frame: &GlobalFrame) -> VouchedHeaders {
    vouched_shard_headers(
        frame,
        frame.header.as_ref().unwrap().frame_number,
        rig.clock.as_ref(),
        &HypergraphState::new(rig.crdt.clone()),
        &StubFrameProver,
        rig.registry.as_ref(),
    )
    .unwrap()
}

/// A copy with a rewritten field, in either order, never takes the genuine
/// header's place, so the empty-frame rebuild reads the header the committee
/// certified (the map keeps the last copy of a number).
#[test]
fn fh_fix_a_tampered_copy_never_replaces_the_genuine_header() {
    let rig = Rig::new();
    rig.hold(FRAME - 1);
    let genuine = rig.certified(1, FRAME - 1);
    let tampered = FrameHeader {
        timestamp: genuine.timestamp + 1,
        ..genuine.clone()
    };
    let renumbered = Rig::rewritten(&rig.certified(2, FRAME - 1), 1);
    for headers in [
        vec![genuine.clone(), tampered.clone(), renumbered.clone()],
        vec![renumbered, tampered, genuine.clone()],
    ] {
        let found = vouched(&rig, &frame_carrying(FRAME, headers));
        assert!(found.unheld_anchors.is_empty());
        let shard = found.shards.get(&rig.session.filter).unwrap();
        assert_eq!(shard.len(), 1, "FH FIX: only the genuine header counts");
        assert_eq!(shard.get(&1), Some(&genuine));
    }
    eprintln!("FH FIX: a tampered copy never replaces the genuine header");
}

/// Honest leaders are never refused: the hook vouches for every anchor they
/// pack, at both edges of the window, by the predicate they pack by, and waits
/// for its body. It vouches for no other, certified or not.
#[test]
fn fh_liveness_hook_vouches_exactly_the_anchors_an_honest_leader_packs() {
    for anchor in [6, 7, 19, 20, 21, 1_000_000] {
        let rig = Rig::new();
        rig.hold(anchor);
        let genuine = rig.certified(1, anchor);
        let input = frame_carrying(FRAME, vec![genuine.clone()]);
        if anchor_in_lockstep(anchor, FRAME) {
            assert!(
                matches!((rig.hook)(&input), Ok(false)),
                "FH LIVENESS: anchor {anchor} is in the window: the frame waits for the body"
            );
            assert_eq!(rig.height(), 0);
            rig.admit_body(&genuine);
            let ready = (rig.hook)(&input);
            assert!(
                matches!(ready, Ok(true)),
                "FH LIVENESS: anchor {anchor}: the body arrived and the wait must end: {ready:?}"
            );
            assert_eq!(rig.height(), 1, "materialized through the honest header");
        } else {
            rig.admit_body(&genuine);
            let ready = (rig.hook)(&input);
            assert!(
                matches!(ready, Ok(true)),
                "FH FIX: anchor {anchor} is outside the window: execution skips the header, so \
                 nothing waits for it: {ready:?}"
            );
            assert_eq!(
                rig.height(),
                0,
                "FH FIX: anchor {anchor} is outside the window: the header sequences nothing"
            );
        }
    }
    eprintln!("FH LIVENESS: the hook vouches for exactly what an honest leader packs");
}

/// An anchor inside the window that this archive lacks is a wait, as in
/// execution, which cannot judge the header either: nothing moves until the
/// record arrives, whatever the header claims, and then the header is judged.
/// Refused instead, an archive with a hole would split from those without.
#[test]
fn fh_liveness_hook_waits_for_an_in_window_anchor_it_lacks_and_recovers() {
    let anchor = FRAME - 5;
    let rig = Rig::new();
    let genuine = rig.certified(1, anchor);
    rig.admit_body(&genuine);
    let forged = Rig::rewritten(&rig.certified(2, anchor), 1 << 60);
    let input = frame_carrying(FRAME, vec![genuine, forged]);
    for _ in 0..3 {
        assert!(
            matches!((rig.hook)(&input), Ok(false)),
            "FH LIVENESS: the anchor is in the window and this archive lacks it: a wait"
        );
        assert_eq!(rig.height(), 0, "nothing moves while the anchor is missing");
    }
    let found = vouched(&rig, &input);
    assert_eq!(
        found.unheld_anchors.into_iter().collect::<Vec<_>>(),
        [anchor]
    );
    rig.hold(anchor);
    let ready = (rig.hook)(&input);
    assert!(
        matches!(ready, Ok(true)),
        "FH LIVENESS: the anchor arrived and the wait must end: {ready:?}"
    );
    assert_eq!(rig.height(), 1, "and the genuine header alone decided");
    eprintln!("FH LIVENESS: an in-window anchor gap waits and recovers");
}

/// The hook sequences nothing for a certified header whose relays or report
/// GLOBAL execution refuses (`edit` makes it so before the committee signs):
/// its body is held and stays unmaterialized, and the shard then advances
/// through a valid frame of the same number.
fn hook_refuses_a_certified_header(case: &str, edit: impl FnOnce(&mut FrameHeader)) {
    hook_refuses_on(&Rig::new(), case, edit);
}

/// [`hook_refuses_a_certified_header`] on `rig`'s state and shard.
fn hook_refuses_on(rig: &Rig, case: &str, edit: impl FnOnce(&mut FrameHeader)) {
    let _strict = StrictVouch::from(0);
    use quil_execution::global_intrinsic::{
        conversions, intrinsic::GlobalIntrinsic, prover_shard_update,
    };
    let anchor = FRAME - 1;
    rig.hold(anchor);
    let malformed = rig.certified_as(1, anchor, vec![0x33; 32], edit);
    let op = conversions::frame_header_from_proto(&malformed);
    GlobalIntrinsic::check_anchor_and_output(Some(rig.clock.as_ref()), FRAME, &op)
        .expect("setup: the output must cover the malformed field");
    prover_shard_update::verify_frame_header_session(
        &HypergraphState::new(rig.crdt.clone()),
        &op,
        &StubFrameProver,
        &quil_crypto::FalconKeyConstructor,
        rig.registry.as_ref(),
        anchor,
        FRAME,
    )
    .expect("setup: the certificate must verify");

    rig.admit_body(&malformed);
    let input = frame_carrying(FRAME, vec![malformed.clone()]);
    let ready = (rig.hook)(&input);
    assert!(
        matches!(ready, Ok(true)),
        "{case}: execution skips the header, so nothing waits for it: {ready:?}"
    );
    assert_eq!(
        rig.height(),
        0,
        "{case}: a header execution refuses must materialize nothing"
    );
    let verdict = vouch_shard_header(
        &malformed,
        FRAME,
        rig.clock.as_ref(),
        &HypergraphState::new(rig.crdt.clone()),
        &StubFrameProver,
        rig.registry.as_ref(),
        true,
    );
    assert!(
        matches!(verdict, HeaderVouch::Refused(_)),
        "{case}: the verdict must be a refusal: {verdict:?}"
    );

    let genuine = rig.certified(1, anchor);
    rig.admit_body(&genuine);
    let ready = (rig.hook)(&frame_carrying(FRAME + 1, vec![genuine]));
    assert!(
        matches!(ready, Ok(true)),
        "{case}: the valid frame must not wait: {ready:?}"
    );
    assert_eq!(
        rig.height(),
        1,
        "{case}: the valid frame must materialize after the refused one"
    );
}

/// Settlements relayed by a shard that is no QUIL token shard.
fn malformed_settlements(header: &mut FrameHeader) {
    header.settlements = vec![0xff; 3];
}

/// An accumulator report that does not decode.
pub(super) fn malformed_report(header: &mut FrameHeader) {
    header.accumulator = vec![0xff; 3];
}

/// A spend relay that does not decode.
fn malformed_spends(header: &mut FrameHeader) {
    header.spends = vec![0xff; 3];
}

#[test]
fn hook_refuses_a_certified_header_with_a_malformed_settlement_relay() {
    hook_refuses_a_certified_header("settlement relay", malformed_settlements);
}

#[test]
fn hook_refuses_a_certified_header_with_a_malformed_accumulator_report() {
    hook_refuses_a_certified_header("accumulator report", malformed_report);
}

#[test]
fn hook_refuses_a_certified_header_with_a_malformed_spend_relay() {
    hook_refuses_a_certified_header("spend relay", malformed_spends);
}

/// Storage attestation bytes that do not decode. No output binds them, so a
/// relayer can write them beside a genuine certificate.
fn malformed_attestation(header: &mut FrameHeader) {
    header.storage_attestation = vec![0xff; 3];
}

/// Execution refuses undecodable storage attestation bytes before the hash
/// storage epoch. The refusal is of this copy: the genuine one, with the same
/// output, still moves the shard.
#[test]
fn hook_refuses_a_certified_header_with_undecodable_attestation_bytes() {
    hook_refuses_a_certified_header("storage attestation", malformed_attestation);
}

/// From the hash storage epoch execution does not read the bytes, so a header
/// is vouched for whatever they hold.
#[test]
fn attestation_bytes_are_not_read_from_the_hash_storage_epoch() {
    let anchor = FRAME - 1;
    let rig = Rig::new();
    rig.hold(anchor);
    let header = rig.certified_as(1, anchor, vec![0x33; 32], malformed_attestation);
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(0));
    let verdict = vouch_shard_header(
        &header,
        FRAME,
        rig.clock.as_ref(),
        &HypergraphState::new(rig.crdt.clone()),
        &StubFrameProver,
        rig.registry.as_ref(),
        true,
    );
    quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    assert!(
        matches!(verdict, HeaderVouch::Vouched),
        "hash epoch: execution ignores the attestation bytes: {verdict:?}"
    );
}

/// A well-formed report of a whole application: `coins` under a root made of
/// `root`.
pub(super) fn report(context: u8, coins: u64, root: u8) -> Vec<u8> {
    use quil_execution::token_intrinsic::shard_accumulator::{ShardReport, SubtreeReport};
    use quil_lattice_ct::confidential::relation::membership::{Node, NODE_BYTES};
    let mut bytes = [0; NODE_BYTES];
    bytes[0] = root;
    ShardReport {
        context: [context; 32],
        subtrees: vec![SubtreeReport {
            width: quil_execution::token_intrinsic::coin_blocks::INITIAL_BLOCK_BITS,
            coins,
            root: Node::from_bytes(&bytes).unwrap(),
        }],
        attestations: Vec::new(),
    }
    .encode()
    .unwrap()
}

/// What execution answers to `report` from the rig's shard, on its state.
fn executed_report(rig: &Rig, report: &[u8]) -> quil_types::error::Result<bool> {
    quil_execution::token_intrinsic::global_accumulator::materialize_report(
        &HypergraphState::new(rig.crdt.clone()),
        FRAME,
        &rig.session.filter,
        report,
    )
}

/// Commit `report` from the rig's shard, as an executed header left it.
fn commit_report(rig: &Rig, report: &[u8]) {
    let state = HypergraphState::new(rig.crdt.clone());
    quil_execution::token_intrinsic::global_accumulator::materialize_report(
        &state,
        0,
        &rig.session.filter,
        report,
    )
    .unwrap();
    state.commit().unwrap();
    state.abort();
    rig.crdt
        .commit_with_global_cursor(0, &quil_store::encoding::global_materialized_cursor_key())
        .unwrap();
}

/// A report attesting a block before the orphan re-placement frame decodes
/// and names a block its shard holds, and execution refuses it.
#[test]
fn hook_refuses_a_certified_header_attesting_a_block_too_early() {
    use quil_execution::token_intrinsic::{
        coin_blocks,
        global_commit::holds_block_records,
        shard_accumulator::{BlockAttestation, ShardReport},
    };
    let path = |value: u64, bits: u32| -> Vec<bool> {
        (0..bits)
            .map(|bit| (value >> (bits - 1 - bit)) & 1 == 1)
            .collect()
    };
    let block = coin_blocks::block_id(coin_blocks::INITIAL_BLOCK_BITS, 0).unwrap();
    let bits = u32::from(coin_blocks::INITIAL_BLOCK_BITS) + 1;
    let shard = (0..1u64 << bits)
        .map(|value| path(value, bits))
        .find(|shard| holds_block_records(shard, block))
        .unwrap();
    let rig = Rig::on(quil_forest::encode_shard_bit_path(&[0x68; 32], &shard));
    let early = ShardReport {
        context: [0x11; 32],
        subtrees: Vec::new(),
        attestations: vec![BlockAttestation {
            block,
            coins: 0,
            escrows: 0,
        }],
    }
    .encode()
    .unwrap();
    let refused = executed_report(&rig, &early).expect_err("setup: execution must refuse it");
    assert!(
        refused
            .to_string()
            .contains("before the orphan re-placement"),
        "setup: {refused}"
    );
    hook_refuses_on(&rig, "early attestation", |header| {
        header.accumulator = early;
    });
}

/// A report under another context than the one its application is recorded
/// under: execution refuses it whatever else the GLOBAL frame carries.
#[test]
fn hook_refuses_a_certified_header_reporting_under_another_context() {
    let rig = Rig::new();
    commit_report(&rig, &report(0x11, 5, 1));
    let other = report(0x22, 6, 2);
    let refused = executed_report(&rig, &other).expect_err("setup: execution must refuse it");
    assert!(
        refused.to_string().contains("context differs"),
        "setup: {refused}"
    );
    hook_refuses_on(&rig, "report context", |header| header.accumulator = other);
}

/// The rig's shard frame `frame` over `parent`, anchored to GLOBAL frame 2
/// and carrying `accumulator`, its body held.
pub(super) fn reporting(rig: &Rig, frame: u64, parent: &[u8], accumulator: Vec<u8>) -> FrameHeader {
    let header = rig.certified_as(frame, 2, parent.to_vec(), |header| {
        header.accumulator = accumulator;
    });
    rig.admit_body(&header);
    header
}

/// What a child of `header` names as its parent.
pub(super) fn named(header: &FrameHeader) -> [u8; 32] {
    quil_crypto::poseidon::hash_bytes_to_32(&header.output).unwrap()
}

/// A report equivocating with the one its shard's last frame carried, whether
/// an earlier GLOBAL frame committed that or the same frame carries it: the
/// shard stays where execution leaves it, the next GLOBAL frames publish, and
/// the valid frame of the same number moves it.
#[test]
fn the_shard_does_not_move_through_an_equivocating_report() {
    let _strict = StrictVouch::from(0);
    for together in [false, true] {
        let case = if together { "same frame" } else { "committed" };
        let rig = Rig::new();
        let pipeline = rig.pipeline();
        let mut parent = rig.publish_through(&pipeline, 2);
        let mut publish = |headers: Vec<FrameHeader>| {
            let input = rig.next_frame(&parent, headers.into_iter().map(single).collect());
            let number = input.header.as_ref().unwrap().frame_number;
            assert!(pipeline.offer(input.clone()));
            assert!(
                matches!(pipeline.step(number), FinalizationStep::Published { .. }),
                "{case}: GLOBAL frame {number} must publish"
            );
            parent = input;
        };
        let first = reporting(&rig, 1, &[0x33; 32], report(0x11, 5, 1));
        let other = reporting(&rig, 2, &named(&first), report(0x11, 5, 2));
        if together {
            publish(vec![first.clone(), other]);
        } else {
            publish(vec![first.clone()]);
            publish(vec![other]);
        }
        assert_eq!(
            executed_tip(&rig),
            Some(1),
            "{case}: execution must skip the equivocating header"
        );
        assert_eq!(
            rig.height(),
            1,
            "{case}: the shard moved through an equivocating report"
        );
        publish(Vec::new());
        assert_eq!(
            rig.height(),
            1,
            "{case}: a held header execution refused must stay unmaterialized"
        );
        let genuine = reporting(&rig, 2, &named(&first), report(0x11, 6, 2));
        publish(vec![genuine]);
        assert_eq!(executed_tip(&rig), Some(2), "{case}: the valid frame");
        assert_eq!(rig.height(), 2, "{case}: the valid frame must materialize");
    }
}

/// A header whose report equivocates with the committed one, and which an
/// earlier header of the same GLOBAL frame makes merely stale: execution
/// accepts it, so the shard has moved through it by the next GLOBAL frame,
/// which carries nothing of the shard.
#[test]
fn a_header_execution_accepted_moves_the_shard_by_the_next_global_frame() {
    let _strict = StrictVouch::from(0);
    let rig = Rig::new();
    let pipeline = rig.pipeline();
    let parent = rig.publish_through(&pipeline, 2);
    let first = reporting(&rig, 1, &[0x33; 32], report(0x11, 5, 1));
    let second = reporting(&rig, 2, &named(&first), report(0x11, 6, 2));
    let stale = reporting(&rig, 3, &named(&second), report(0x11, 5, 3));
    let opening = rig.next_frame(&parent, vec![single(first)]);
    assert!(pipeline.offer(opening.clone()));
    assert!(matches!(
        pipeline.step(3),
        FinalizationStep::Published { .. }
    ));
    let carrying = rig.next_frame(&opening, vec![single(second), single(stale)]);
    assert!(pipeline.offer(carrying.clone()));
    assert!(matches!(
        pipeline.step(4),
        FinalizationStep::Published { .. }
    ));
    assert_eq!(
        executed_tip(&rig),
        Some(3),
        "setup: execution must accept the stale report"
    );
    let next = rig.next_frame(&carrying, Vec::new());
    // Without the record of frame 4 nothing tells which header it held.
    rig.db
        .inner()
        .delete(quil_store::encoding::clock_global_frame_key(4))
        .unwrap();
    let ready = (rig.hook)(&next);
    assert!(
        matches!(ready, Ok(false)),
        "hold: the missing record of the executed frame must be waited for: {ready:?}"
    );
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .put_global_clock_frame(&carrying, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    assert!(pipeline.offer(next));
    assert!(matches!(
        pipeline.step(5),
        FinalizationStep::Published { .. }
    ));
    assert_eq!(
        rig.height(),
        3,
        "hold: a header execution accepted must move the shard by the next GLOBAL frame"
    );
}

/// A seal's drain headers report before the headers after the seal, so a
/// report contradicting a drained one is held.
#[test]
fn a_drained_report_counts_against_the_later_headers() {
    use quil_cw_consensus::handoff::{Checkpoint, Seal};
    use quil_execution::global_intrinsic::{conversions, handoff};
    use quil_types::proto::global::{message_request::Request, MessageBundle, MessageRequest};
    let rig = Rig::new();
    let certified = |coins, root| {
        rig.certified_as(1, FRAME - 1, vec![0x33; 32], |header| {
            header.accumulator = report(0x11, coins, root);
        })
    };
    let seal = handoff::SealSubmission {
        submission: handoff::CertificateSubmission {
            seal: Seal {
                request: [1; 32],
                session: rig.session.id().unwrap(),
                view: 9,
                checkpoint: Checkpoint {
                    frame: 1,
                    view: 5,
                    digest: [0x33; 32],
                    state_roots: [[0x40; 32]; 4],
                    history_root: [0x44; 32],
                },
            },
            certificate: vec![1],
        },
        drain: vec![conversions::frame_header_from_proto(&certified(5, 1))
            .to_canonical_bytes()
            .unwrap()],
    };
    let mut frame = frame_carrying(FRAME, vec![certified(5, 1), certified(5, 2)]);
    frame.requests.insert(
        0,
        MessageBundle {
            requests: vec![MessageRequest {
                request: Some(Request::CommitteeHandoff(
                    seal.to_canonical_bytes().unwrap(),
                )),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    let state = HypergraphState::new(rig.crdt.clone());
    // The first header is certain to be refused, so only the drain counts.
    let held = super::held_reports(&frame, FRAME, &state, |position| position == 0).unwrap();
    assert_eq!(
        held.keys().copied().collect::<Vec<_>>(),
        [1],
        "drain: a report contradicting a drained one must be held: {held:?}"
    );
}

/// GLOBAL accepts frame N+1 of a shard without asking whether N executed, so
/// after a refused N an archive follows N+1 and never halts. N+1 is built on
/// N, so its body needs N's: the shard moves through both. Stopping it there
/// would freeze a shard GLOBAL goes on rewarding.
#[test]
fn a_shard_follows_the_header_global_accepts_after_a_refused_one() {
    let _strict = StrictVouch::from(0);
    let rig = Rig::new();
    let pipeline = rig.pipeline();
    let parent = rig.publish_through(&pipeline, 2);
    let refused = rig.certified_as(1, 2, vec![0x33; 32], malformed_report);
    rig.admit_body(&refused);
    let next = rig.certified_over(2, 2, named(&refused).to_vec());
    rig.admit_body(&next);
    let input = rig.next_frame(&parent, vec![single(refused)]);
    assert!(pipeline.offer(input.clone()));
    assert!(matches!(
        pipeline.step(3),
        FinalizationStep::Published { .. }
    ));
    assert_eq!(executed_tip(&rig), None, "execution refuses frame 1");
    assert_eq!(rig.height(), 0, "and the shard does not move through it");
    assert!(pipeline.offer(rig.next_frame(&input, vec![single(next)])));
    assert!(
        matches!(pipeline.step(4), FinalizationStep::Published { .. }),
        "no halt: the GLOBAL frame carrying frame 2 must publish"
    );
    assert_eq!(executed_tip(&rig), Some(2), "GLOBAL accepts frame 2");
    assert_eq!(rig.height(), 2, "no halt: the shard must follow frame 2");
}

/// A GLOBAL voter refuses a certified header whose relays or attestation
/// bytes execution refuses, and asks for no body of it.
#[test]
fn a_voter_refuses_a_certified_header_with_malformed_relays() {
    let _strict = StrictVouch::from(0);
    type Edit = fn(&mut FrameHeader);
    let cases: [(&str, Edit); 4] = [
        ("settlement relay", malformed_settlements),
        ("accumulator report", malformed_report),
        ("spend relay", malformed_spends),
        ("storage attestation", malformed_attestation),
    ];
    let rig = Rig::new();
    rig.hold(FRAME - 1);
    rig.crdt
        .commit_with_global_cursor(
            FRAME - 1,
            &quil_store::encoding::global_materialized_cursor_key(),
        )
        .unwrap();
    let fetch = shard_body_fetch(
        rig.ingest.clone(),
        live_header_judge(
            rig.crdt.clone(),
            std::sync::Arc::new(StubFrameProver),
            rig.registry.clone(),
            rig.clock.clone(),
        ),
    );
    for (case, edit) in cases {
        let malformed = rig.certified_as(1, FRAME - 1, vec![0x33; 32], edit);
        assert_eq!(
            fetch(&malformed, FRAME),
            ShardBodyAsk::Refused,
            "vote {case}: the voter must refuse the header"
        );
    }
    assert_eq!(
        fetch(&rig.certified(1, FRAME - 1), FRAME),
        ShardBodyAsk::Asked,
        "the valid header of the same number is asked for"
    );
}

/// The highest frame of the rig's session that GLOBAL execution committed.
pub(super) fn executed_tip(rig: &Rig) -> Option<u64> {
    let state = HypergraphState::new(rig.crdt.clone());
    let id = rig.session.id().unwrap();
    let tip = quil_execution::global_intrinsic::handoff::session_tip(&state, &id).unwrap();
    tip.map(|tip| tip.frame)
}

/// The same on the whole path: execution skips each such header and the hook
/// moves the shard no further than execution does, so the frame publishes
/// with the shard where it was, and the next frame carries a valid header.
/// The session's tip says what executed: a refused operation rolls back and
/// its message may still count as processed.
#[test]
fn finalization_skips_a_malformed_relay_and_leaves_the_shard_unmoved() {
    let _strict = StrictVouch::from(0);
    type Edit = fn(&mut FrameHeader);
    let cases: [(&str, Edit); 4] = [
        ("settlement relay", malformed_settlements),
        ("accumulator report", malformed_report),
        ("spend relay", malformed_spends),
        ("storage attestation", malformed_attestation),
    ];
    for (case, edit) in cases {
        let rig = Rig::new();
        let pipeline = rig.pipeline();
        let parent = rig.publish_through(&pipeline, 2);
        let malformed = rig.certified_as(1, 2, vec![0x33; 32], edit);
        rig.admit_body(&malformed);
        let input = rig.next_frame(&parent, vec![single(malformed)]);
        assert!(pipeline.offer(input.clone()));
        assert!(
            matches!(pipeline.step(3), FinalizationStep::Published { .. }),
            "{case}: GLOBAL frame 3 must publish"
        );
        assert_eq!(
            executed_tip(&rig),
            None,
            "{case}: execution must skip the header"
        );
        assert_eq!(
            rig.height(),
            0,
            "{case}: the shard moved through a header execution skipped"
        );

        let genuine = rig.certified(1, 2);
        rig.admit_body(&genuine);
        assert!(pipeline.offer(rig.next_frame(&input, vec![single(genuine)])));
        assert!(
            matches!(pipeline.step(4), FinalizationStep::Published { .. }),
            "{case}: GLOBAL frame 4 must publish"
        );
        assert_eq!(rig.height(), 1, "{case}: the valid frame must materialize");
        assert_eq!(
            executed_tip(&rig),
            Some(1),
            "{case}: execution must act on the valid header"
        );
    }
}

/// The same wait on the whole path: finalization retries while the record is
/// missing, never handing a frame it cannot judge to the legacy materializer,
/// and publishes once the record is back.
#[test]
fn fh_liveness_finalization_recovers_when_an_in_window_anchor_returns() {
    let rig = Rig::new();
    let pipeline = rig.pipeline();
    let parent = rig.publish_through(&pipeline, 3);
    let genuine = rig.certified(1, 2);
    rig.admit_body(&genuine);
    let record = rig.clock.get_global_clock_frame(2).unwrap();
    rig.db
        .inner()
        .delete(quil_store::encoding::clock_global_frame_key(2))
        .unwrap();
    assert!(
        rig.clock.get_global_clock_frame_header(2).is_err(),
        "FH SETUP: the record must be gone"
    );
    assert!(pipeline.offer(rig.next_frame(&parent, vec![single(genuine)])));
    for _ in 0..8 {
        assert!(
            matches!(pipeline.step(4), FinalizationStep::Retry(_)),
            "FH LIVENESS: finalization waits for the anchor, past its atomic attempts"
        );
    }
    assert_eq!(rig.source.last_materialized_frame(), 3);
    assert_eq!(rig.height(), 0);
    let txn = rig.clock.new_transaction(false).unwrap();
    rig.clock
        .put_global_clock_frame(&record, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
    assert!(
        matches!(pipeline.step(4), FinalizationStep::Published { .. }),
        "FH LIVENESS: the record is back: GLOBAL frame 4 must publish"
    );
    assert_eq!(rig.source.last_materialized_frame(), 4);
    assert_eq!(rig.height(), 1);
    eprintln!("FH LIVENESS: finalization waits for an in-window anchor and recovers");
}

/// A GLOBAL voter asks for the bodies of exactly the shard headers GLOBAL
/// execution would vouch for. A refused header (its frame number rewritten,
/// or certified by keys its session does not name) is never asked for:
/// asking publishes the shard it names, so the ingest would track any shard
/// a leader writes. A header anchored to a GLOBAL frame this archive lacks is
/// not judged yet, never refused for good: it is asked for once the anchor
/// arrives. The ask never waits for a held ingest. A verdict is remembered,
/// so asking again about a judged header verifies nothing again.
#[test]
fn a_voter_asks_only_for_the_bodies_of_headers_execution_vouches_for() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let rig = Rig::new();
    let judged = std::sync::Arc::new(AtomicUsize::new(0));
    let fetch = {
        let judge = live_header_judge(
            rig.crdt.clone(),
            std::sync::Arc::new(StubFrameProver),
            rig.registry.clone(),
            rig.clock.clone(),
        );
        let judged = judged.clone();
        shard_body_fetch(rig.ingest.clone(), move |header, frame_number| {
            judged.fetch_add(1, Ordering::SeqCst);
            judge(header, frame_number)
        })
    };
    let ingest = rig.ingest.get().unwrap();
    let held = quil_engine::archive_ingest::lock_ingest(ingest).held_bodies();
    let filter = rig.session.filter.clone();
    assert_eq!(held.cursor(&filter), None, "setup: no shard published yet");

    let refused_anchor = FRAME - 5;
    rig.hold(refused_anchor);
    let renumbered = Rig::rewritten(&rig.certified(2, refused_anchor), 1 << 40);
    rig.check_forged_setup(&renumbered, FRAME);
    let foreign = Rig::new().certified(1, refused_anchor);
    let set_executed = |frame: u64| {
        rig.crdt
            .commit_with_global_cursor(
                frame,
                &quil_store::encoding::global_materialized_cursor_key(),
            )
            .unwrap();
    };
    set_executed(FRAME - 1);
    let asks: Vec<(ShardBodyAsk, ShardBodyAsk)> = [&renumbered, &foreign]
        .into_iter()
        .map(|header| (fetch(header, FRAME), fetch(header, FRAME)))
        .collect();
    assert!(
        asks.iter()
            .all(|(first, _)| *first == ShardBodyAsk::Refused),
        "vote_fetch_unvouched: the voter says it refused the header: {asks:?}"
    );
    assert_eq!(
        judged.load(Ordering::SeqCst),
        2,
        "vote_verdict_uncached: a second ask about a refused header is answered from the cache"
    );
    assert!(
        asks.iter()
            .all(|(_, again)| *again == ShardBodyAsk::RefusedBefore),
        "vote_refused_counted: a remembered refusal says so, and costs no ask: {asks:?}"
    );
    {
        let off_parent = shard_body_fetch(
            rig.ingest.clone(),
            live_header_judge(
                rig.crdt.clone(),
                std::sync::Arc::new(StubFrameProver),
                rig.registry.clone(),
                rig.clock.clone(),
            ),
        );
        set_executed(FRAME - 2);
        assert_eq!(
            off_parent(&renumbered, FRAME),
            ShardBodyAsk::Unavailable,
            "vote_refusal_off_parent: a refusal against another state than the proposal's \
             parent's is not judged yet, so it holds the vote"
        );
        set_executed(FRAME - 1);
    }
    assert_eq!(
        held.cursor(&filter),
        None,
        "vote_fetch_unvouched: a header execution refuses must not be asked for"
    );

    let anchor = FRAME - 6;
    let genuine = rig.certified(1, anchor);
    assert_eq!(
        fetch(&genuine, FRAME),
        ShardBodyAsk::UnheldAnchor { anchor },
        "vote_fetch_unjudged: a header whose anchor is missing is not judged yet"
    );
    assert_eq!(
        held.cursor(&filter),
        None,
        "an unjudged header (its anchor missing) is not asked for yet"
    );
    rig.hold(anchor);
    let guard = quil_engine::archive_ingest::lock_ingest(ingest);
    assert_eq!(
        fetch(&genuine, FRAME),
        ShardBodyAsk::IngestUnavailable,
        "vote_fetch_unjudged: the held ingest is named, not a refusal"
    );
    drop(guard);
    assert_eq!(
        held.cursor(&filter),
        None,
        "the ingest was held: the voter skipped the ask instead of waiting"
    );
    let before = judged.load(Ordering::SeqCst);
    assert_eq!(fetch(&genuine, FRAME), ShardBodyAsk::Asked);
    assert_eq!(
        judged.load(Ordering::SeqCst),
        before,
        "vote_verdict_uncached: the header vouched for on the last ask is not verified again"
    );
    assert_eq!(
        held.cursor(&filter),
        Some(0),
        "vote_fetch_unjudged: once its anchor arrived the header is judged again and its \
         bodies asked for"
    );
    eprintln!("VOTE FETCH: only headers execution vouches for are asked for");
}

/// A GLOBAL voter's body check records nothing for the ingest: a
/// proposal's headers are not verified when it checks them, so a forged
/// header naming any shard must not reach the wanted list, whose retry pass
/// would publish that shard and make the ingest take its frames. The
/// leader's check of the same need does record it, as its headers were
/// verified: the observable works.
#[test]
fn a_voters_body_availability_check_wants_no_shard() {
    let rig = Rig::new();
    let available = shard_body_availability(rig.ingest.clone(), 0);
    let ingest = rig.ingest.get().unwrap();
    let held = quil_engine::archive_ingest::lock_ingest(ingest).held_bodies();
    let forged = vec![0xab; 32];
    let need = |vote| ShardBodyNeed {
        address: forged.clone(),
        frame_number: 5,
        empty: false,
        anchor: FRAME - 6,
        vote,
        ..Default::default()
    };

    assert_eq!(available(&[need(true)]), vec![None]);
    quil_engine::archive_ingest::lock_ingest(ingest).look_into_wanted();
    assert_eq!(
        held.cursor(&forged),
        None,
        "vote_avail_records: a voter's check must not want the shard a proposal's header names"
    );

    assert_eq!(available(&[need(false)]), vec![None]);
    quil_engine::archive_ingest::lock_ingest(ingest).look_into_wanted();
    assert_eq!(
        held.cursor(&forged),
        Some(0),
        "setup: a leader's check wants the shard, and the retry pass publishes it"
    );
    eprintln!("VOTE AVAILABILITY: a voter's body check wants no shard");
}

/// A GLOBAL voter remembers its last [`VoteVerdicts::KEPT`] definite
/// verdicts, oldest out first, so a proposal crammed with headers cannot
/// grow it without a bound, and a recheck of a remembered header verifies
/// nothing again.
#[test]
fn a_voter_remembers_its_last_verdicts_only() {
    use std::cell::Cell;
    let verdicts = VoteVerdicts::default();
    let now = std::time::Instant::now();
    let judged = Cell::new(0);
    let ask = |n: u64| {
        verdicts.vouched(([0; 32], n), now, |_| {
            judged.set(judged.get() + 1);
            HeaderVouch::Vouched
        })
    };
    let kept = VoteVerdicts::KEPT as u64;
    for n in 0..kept {
        assert_eq!(ask(n), Ok(true));
    }
    assert_eq!(judged.get(), VoteVerdicts::KEPT);
    assert_eq!(ask(0), Ok(true));
    assert_eq!(
        judged.get(),
        VoteVerdicts::KEPT,
        "vote_verdict_uncached: a remembered header is not judged again"
    );
    assert_eq!(ask(kept), Ok(true));
    assert_eq!(ask(1), Ok(true));
    assert_eq!(
        judged.get(),
        VoteVerdicts::KEPT + 1,
        "only the oldest verdict made room for the newest"
    );
    assert_eq!(ask(0), Ok(true));
    assert_eq!(
        judged.get(),
        VoteVerdicts::KEPT + 2,
        "vote_verdicts_unbounded: past {} verdicts the oldest is forgotten and judged again",
        VoteVerdicts::KEPT
    );
}

/// A header whose certificate could not be checked yet is answered as such
/// without being judged again for [`VoteVerdicts::UNJUDGED_RETRY`], then
/// judged again; one whose anchor this archive lacks is judged on every
/// check, as its clock lookup is cheap and the anchor may arrive at any
/// time. Only the first judgment of a header is told it is the first, so
/// its line is logged once.
#[test]
fn a_voter_judges_an_unchecked_header_again_after_the_retry() {
    use quil_engine::leader_provider::ShardBodyAsk;
    use std::cell::{Cell, RefCell};
    use std::time::Duration;
    let verdicts = VoteVerdicts::default();
    let start = std::time::Instant::now();
    let retry = VoteVerdicts::UNJUDGED_RETRY;
    let firsts = RefCell::new(Vec::new());
    let answer = Cell::new(Some(HeaderVouch::Unavailable("registry".into())));
    let ask = |key: u64, at: std::time::Duration| {
        verdicts.vouched(([1; 32], key), start + at, |first| {
            firsts.borrow_mut().push(first);
            answer
                .take()
                .unwrap_or_else(|| HeaderVouch::Unavailable("still".into()))
        })
    };

    assert_eq!(ask(1, Duration::ZERO), Err(ShardBodyAsk::Unavailable));
    assert_eq!(
        ask(1, retry - Duration::from_millis(1)),
        Err(ShardBodyAsk::Unavailable),
        "vote_unjudged_eager: not judged again before the retry"
    );
    assert_eq!(
        *firsts.borrow(),
        vec![true],
        "vote_unjudged_eager: judged once before the retry"
    );
    answer.set(Some(HeaderVouch::Vouched));
    assert_eq!(
        ask(1, retry),
        Ok(true),
        "vote_unjudged_stuck: judged again once the retry passed"
    );
    assert_eq!(*firsts.borrow(), vec![true, false]);
    assert_eq!(ask(1, retry * 10), Ok(true), "then remembered");

    for at in [Duration::ZERO, Duration::from_millis(1)] {
        answer.set(Some(HeaderVouch::UnheldAnchor(7)));
        assert_eq!(
            ask(2, at),
            Err(ShardBodyAsk::UnheldAnchor { anchor: 7 }),
            "an unheld anchor is judged on every check"
        );
    }
    assert_eq!(*firsts.borrow(), vec![true, false, true, true]);
}

/// A devnet holding shard headers back with
/// `QUIL_DEVNET_HOLD_SHARD_HEADERS_FILE` holds them back from this archive's
/// proposals only: a voter's check is answered as without the file. Held
/// there too, an archive holding headers declined every proposal carrying
/// one, so a devnet holding on some archives stalled GLOBAL.
#[test]
fn a_devnet_hold_keeps_headers_from_proposals_not_from_votes() {
    let rig = Rig::new();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("hold");
    let available = body_availability_holding(rig.ingest.clone(), Some(file.clone()), None);
    let need = held_next_frame(&rig);

    std::fs::write(&file, b"").unwrap();
    assert_eq!(
        available(&[need(false)]),
        vec![None],
        "the hold keeps the header from this archive's proposals"
    );
    assert_eq!(
        available(&[need(true)]),
        vec![Some(1)],
        "vote_hold_answers_vote: the hold must not answer a voter's check"
    );
    std::fs::remove_file(&file).unwrap();
    assert_eq!(available(&[need(false)]), vec![Some(1)], "released");
}

/// A devnet making voters lack bodies with
/// `QUIL_DEVNET_HOLD_VOTE_BODIES_FILE` answers this archive's voter that it
/// holds no shard body, and leaves its proposals alone: devnets check how
/// GLOBAL fares when some voters lack the bodies a proposal's headers need.
#[test]
fn a_devnet_vote_hold_answers_votes_not_proposals() {
    let rig = Rig::new();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("hold-votes");
    let available = body_availability_holding(rig.ingest.clone(), None, Some(file.clone()));
    let need = held_next_frame(&rig);

    std::fs::write(&file, b"").unwrap();
    assert_eq!(
        available(&[need(true)]),
        vec![None],
        "vote_hold_ignored: the vote hold must answer a voter's check"
    );
    assert_eq!(
        available(&[need(false)]),
        vec![Some(1)],
        "the vote hold leaves this archive's proposals alone"
    );
    std::fs::remove_file(&file).unwrap();
    assert_eq!(available(&[need(true)]), vec![Some(1)], "released");
}

/// The rig's next shard frame, provably empty and so held, as a leader's
/// (`false`) or a voter's (`true`) body need.
fn held_next_frame(rig: &Rig) -> impl Fn(bool) -> ShardBodyNeed {
    let ingest = rig.ingest.get().unwrap();
    let filter = rig.session.filter.clone();
    {
        let mut ingest = quil_engine::archive_ingest::lock_ingest(ingest);
        let cursor = ingest.materialized_height(&filter).unwrap();
        assert!(
            ingest
                .holds_bodies_through(&filter, cursor + 1, true)
                .unwrap(),
            "setup: a provably empty next frame is held"
        );
    }
    let held = quil_engine::archive_ingest::lock_ingest(ingest).held_bodies();
    let cursor = held.cursor(&filter).unwrap();
    move |vote| ShardBodyNeed {
        address: filter.clone(),
        frame_number: cursor + 1,
        empty: true,
        anchor: FRAME - 6,
        vote,
        ..Default::default()
    }
}
