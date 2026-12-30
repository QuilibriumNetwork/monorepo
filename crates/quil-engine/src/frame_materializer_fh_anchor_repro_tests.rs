//! Base reproducers at the GLOBAL materializer and its voters: a GLOBAL frame
//! carrying a shard frame header whose GLOBAL anchor no store holds is voted
//! for (voters execute only the parent, `cw_global_seams.rs`), and then fails
//! as a whole wherever it executes: the header's validation reads the anchor
//! before any window check and returns `ExecutionUnavailable`, which the
//! materializer returns for the frame (`frame_materializer.rs`, the
//! sequential validate step and the parallel header pre-pass), so the cursor
//! never passes it. The header needs no key. The control shows a header
//! refused deterministically is skipped instead.
use super::*;

/// An anchor no GLOBAL frame in these rigs reaches.
const UNHELD_ANCHOR: u64 = 1_000_000;

/// The frame-header dependencies an archive installs on its GLOBAL engine
/// (`install_global_frame_header_deps`); without them validation refuses
/// every header before reading its anchor.
fn install_header_deps(source: &FrameMaterializer) {
    source
        .execution_manager
        .install_global_frame_header_deps(
            source.prover_registry.clone(),
            Arc::new(crate::rewards::OptRewardIssuance),
            Arc::new(quil_crypto::FalconKeyConstructor),
            Arc::new(quil_tries::ShaInclusionProver),
            Arc::new(TestFrameProver),
        )
        .unwrap();
}

/// A shard frame header anyone can write, anchored to GLOBAL frame `anchor`:
/// no certificate or signature, an output that matches nothing.
fn junk_header_bundle(anchor: u64) -> quil_types::proto::global::MessageBundle {
    junk_header_bundle_voting(anchor, 0)
}

/// [`junk_header_bundle`] voting inside the fee bounds: at no anchor is it
/// fee vote fence evidence, which a collector files without verifying it
/// (`fee_fence_keys`), so a collector verifies it for every anchor.
fn junk_header_bundle_in_bounds(anchor: u64) -> quil_types::proto::global::MessageBundle {
    junk_header_bundle_voting(anchor, crate::fees::MIN_FEE_MULTIPLIER_VOTE as i64)
}

/// [`junk_header_bundle`] voting `vote`.
fn junk_header_bundle_voting(anchor: u64, vote: i64) -> quil_types::proto::global::MessageBundle {
    junk_header_bundle_of(0x77, 9, anchor, vote)
}

/// [`junk_header_bundle_voting`] as frame `frame` of the shard whose
/// address repeats `shard`.
fn junk_header_bundle_of(
    shard: u8,
    frame: u64,
    anchor: u64,
    vote: i64,
) -> quil_types::proto::global::MessageBundle {
    let header = quil_execution::global_intrinsic::frame_header::FrameHeader {
        address: vec![shard; 32],
        frame_number: frame,
        rank: frame,
        global_frame_number: anchor,
        output: vec![0x5a; 32],
        parent_selector: vec![0x11; 32],
        requests_root: vec![0; 32],
        state_roots: vec![vec![0; 32]; 4],
        fee_multiplier_vote: vote,
        ..Default::default()
    };
    quil_types::proto::global::MessageBundle {
        requests: vec![quil_types::proto::global::MessageRequest {
            request: Some(quil_types::proto::global::message_request::Request::Shard(
                quil_execution::global_intrinsic::conversions::frame_header_to_proto(&header),
            )),
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// The steps before validation must let the header through, and validation
/// must run with an archive's dependencies (a header anchored to 0 reaches
/// its output check), or a reproducer would pass for another reason.
fn check_setup(source: &FrameMaterializer, frame_number: u64) {
    let manager = &source.execution_manager;
    let global = quil_execution::domains::GLOBAL;
    for anchor in [UNHELD_ANCHOR, 0] {
        let bundle = junk_header_bundle(anchor);
        let bytes = crate::consensus_wire::proto_message_bundle_to_canonical_bytes(&bundle)
            .unwrap_or_else(|error| panic!("FH SETUP: the header does not encode: {error}"));
        assert_eq!(
            bundle_global_route(&bundle, false, |_| Ok(false)).unwrap(),
            global.to_vec(),
            "FH SETUP: the header must take the GLOBAL route"
        );
        if let Err(error) = manager.get_cost(&bytes) {
            panic!("FH SETUP: pricing refused the header before validation: {error}");
        }
        if anchor == 0 {
            match manager.validate_message(frame_number, &global, &bytes) {
                Err(error) if error.to_string().contains("does not match") => {}
                other => panic!(
                    "FH SETUP: an unanchored junk header must reach its output check: {other:?}"
                ),
            }
        }
    }
}

fn materializer_with_header_deps() -> (Fixture, [u8; 32]) {
    let signer = quil_crypto::FalconSigner::generate();
    let fixture = Fixture::new(Some(signer.public_key()));
    install_header_deps(&fixture.source);
    let root = fixture
        .source
        .hypergraph
        .current_forest_phase_root(&[0xff; 32], 0)
        .unwrap();
    (fixture, root)
}

fn halt_or_finish(
    source: &FrameMaterializer,
    input: &quil_types::proto::global::GlobalFrame,
    what: &str,
) {
    let number = input.header.as_ref().unwrap().frame_number;
    let first = source.materialize(input);
    let retry = source.materialize(input);
    match first {
        Ok(result) => assert_eq!(
            (result.processed, source.last_materialized_frame()),
            (0, number),
            "the refused header is skipped and the frame completes"
        ),
        Err(error) => panic!(
            "FH HALT: the GLOBAL materializer failed frame {number} as a whole on {what} \
             (unavailable class: {}); cursor stays at {}, retry: {:?}; error: {error}",
            error.is_execution_unavailable(),
            source.last_materialized_frame(),
            retry.err().map(|e| e.to_string()),
        ),
    }
}

#[test]
fn fh_halt_global_materializer_must_finish_a_frame_whose_header_anchor_no_store_holds() {
    let (fixture, root) = materializer_with_header_deps();
    check_setup(&fixture.source, 1);
    let mut input = frame(1, root);
    input.requests = vec![junk_header_bundle(UNHELD_ANCHOR)];
    halt_or_finish(
        &fixture.source,
        &input,
        "a shard header no key signed, anchored to a frame no store holds",
    );
}

#[test]
fn fh_halt_global_header_pre_pass_must_finish_a_frame_whose_header_anchor_no_store_holds() {
    // Two headers take the parallel pre-pass instead of the sequential step.
    let (fixture, root) = materializer_with_header_deps();
    check_setup(&fixture.source, 1);
    let mut input = frame(1, root);
    input.requests = vec![junk_header_bundle(UNHELD_ANCHOR), junk_header_bundle(0)];
    halt_or_finish(
        &fixture.source,
        &input,
        "two shard headers no key signed, one anchored to a frame no store holds (pre-pass)",
    );
}

#[test]
fn fh_control_global_materializer_skips_a_refused_header_and_finishes_the_frame() {
    let (fixture, root) = materializer_with_header_deps();
    check_setup(&fixture.source, 1);
    let mut input = frame(1, root);
    // Without an anchor the junk header fails its output check: InvalidArgument-class.
    input.requests = vec![junk_header_bundle(0)];
    let result = fixture.source.materialize(&input).unwrap_or_else(|error| {
        panic!("control: a deterministically refused header must not fail the frame: {error}")
    });
    assert_eq!(
        (
            result.processed,
            result.skipped,
            fixture.source.last_materialized_frame()
        ),
        (0, 1, 1),
        "control: the refused header is skipped and the cursor passes frame 1"
    );
    eprintln!("FH CONTROL: a refused header is skipped and the GLOBAL frame completes");
}

#[test]
fn fh_halt_voters_certify_a_frame_carrying_the_header_and_it_never_executes() {
    // A leader proposes GLOBAL frame 2 carrying the header. Voters check the
    // header, VDF, requests root and parent state, executing only the parent:
    // they vote for it. Every node executing it then fails the frame.
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let mut child = state_frame(&expected.source, 2, context.view, context.parent);
    child.requests.push(junk_header_bundle(UNHELD_ANCHOR));
    body_root(&mut child);
    let seam = rig.seam(&parent);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    assert!(
        seam.verify_with_context(context, id(&child), Some(encoded)),
        "FH SETUP: GLOBAL voters refused the proposal carrying the header (they would not \
         certify it)"
    );
    install_header_deps(&expected.source);
    check_setup(&expected.source, 2);
    halt_or_finish(
        &expected.source,
        &child,
        "a voted GLOBAL frame carrying a shard header no key signed, anchored to a frame no \
         store holds",
    );
}

/// The warning of a header anchored outside its window is due once per
/// interval and counts the refusals it quieted meanwhile.
#[test]
fn fh_fix_anchor_refusal_warning_is_bounded_and_counts_the_quieted() {
    use crate::frame_materializer::{
        unpackable_header_warning_due, UNPACKABLE_HEADER_WARN_INTERVAL,
    };
    let start = std::time::Instant::now();
    let mut last = None;
    assert_eq!(unpackable_header_warning_due(&mut last, start), Some(0));
    for _ in 0..3 {
        assert_eq!(unpackable_header_warning_due(&mut last, start), None);
    }
    assert_eq!(
        unpackable_header_warning_due(&mut last, start + UNPACKABLE_HEADER_WARN_INTERVAL),
        Some(3),
        "FH FIX: the next warning counts the three quieted refusals"
    );
}

/// The warnings of a refused header captured while `input` materializes.
fn refusal_warnings(
    source: &FrameMaterializer,
    input: &quil_types::proto::global::GlobalFrame,
) -> Vec<String> {
    use crate::outage::test_logs::CapturedLogs;
    *crate::frame_materializer::UNPACKABLE_HEADER_WARNED
        .lock()
        .unwrap() = None;
    let logs = CapturedLogs::default();
    let _logs = logs.install();
    source.materialize(input).unwrap();
    logs.lines_with("skipped it, the frame goes on")
}

fn prover_named(
    mut input: quil_types::proto::global::GlobalFrame,
) -> quil_types::proto::global::GlobalFrame {
    input.header.as_mut().unwrap().prover = vec![0xab; 32];
    input
}

/// A header refused on the sequential path warns, naming the frame, its
/// prover and the refusal.
#[test]
fn fh_fix_sequential_validation_warns_of_a_header_outside_its_window() {
    let (fixture, root) = materializer_with_header_deps();
    let mut input = prover_named(frame(1, root));
    input.requests = vec![junk_header_bundle(UNHELD_ANCHOR)];
    let lines = refusal_warnings(&fixture.source, &input);
    assert_eq!(lines.len(), 1, "FH FIX: one warning: {lines:?}");
    for field in [
        "frame=1",
        "prover=abababababababab",
        "anchor out of lockstep",
    ] {
        assert!(lines[0].contains(field), "FH FIX: no {field}: {}", lines[0]);
    }
}

/// So does one refused in the parallel pre-pass (two headers take it), and
/// the second refusal of the frame is quieted.
#[test]
fn fh_fix_pre_pass_warns_of_a_header_outside_its_window() {
    let (fixture, root) = materializer_with_header_deps();
    let mut input = prover_named(frame(1, root));
    input.requests = vec![
        junk_header_bundle(UNHELD_ANCHOR),
        junk_header_bundle(UNHELD_ANCHOR + 1),
    ];
    let lines = refusal_warnings(&fixture.source, &input);
    assert_eq!(lines.len(), 1, "FH FIX: one warning: {lines:?}");
    for field in [
        "frame=1",
        "prover=abababababababab",
        "anchor out of lockstep",
    ] {
        assert!(lines[0].contains(field), "FH FIX: no {field}: {}", lines[0]);
    }
}

/// A header whose fields do not reproduce its output warns too: sequenced
/// ingest requires nothing for it, and this line is what remains of it.
#[test]
fn fh_fix_an_output_its_fields_do_not_reproduce_warns() {
    let (fixture, root) = materializer_with_header_deps();
    let mut input = prover_named(frame(1, root));
    input.requests = vec![junk_header_bundle(0)];
    let lines = refusal_warnings(&fixture.source, &input);
    assert_eq!(lines.len(), 1, "FH FIX: one warning: {lines:?}");
    assert!(
        lines[0].contains("does not match"),
        "FH FIX: no refusal in {}",
        lines[0]
    );
}

/// What an archive's collector does with each anchor, through the verifier it
/// installs: it holds what a later GLOBAL frame can carry, ahead of the
/// window within the leader's bound or a local gap inside it, and refuses
/// what none can, behind the window or far ahead of it, so its sender hears
/// it. The anchors are junk: anyone can send one.
#[test]
fn fh_fix_a_collector_holds_only_anchors_a_later_frame_can_carry() {
    use crate::execution_deferral::{collector_verifier, CollectorDeferrals};
    use crate::message_collector::{
        MessageCollector, Provenance, Refusal, ShardFrameVerdict, SubmitOutcome,
    };
    use quil_execution::global_intrinsic::frame_header::ANCHOR_OUTSIDE_WINDOW;
    let (fixture, _) = materializer_with_header_deps();
    // The head: the next GLOBAL frame's window is [88, 100].
    fixture.current.observe(100);
    let verifier = collector_verifier(
        fixture.source.execution_manager.clone(),
        fixture.current.clone(),
        fixture.source.hypergraph.clone(),
        Arc::new(CollectorDeferrals::default()),
    );
    let collector = MessageCollector::new();
    collector.set_shard_frame_verifier_with_provenance(verifier.clone());
    for (anchor, held) in [
        (101, true),
        (UNHELD_ANCHOR, false),
        (u64::MAX, false),
        (88, true),
        (100, true),
        (87, false),
        (1, false),
    ] {
        let bytes = crate::consensus_wire::proto_message_bundle_to_canonical_bytes(
            &junk_header_bundle_in_bounds(anchor),
        )
        .unwrap();
        let verdict = verifier(&bytes, Provenance::Other);
        let outcome = collector.add_message_outcome(1, bytes);
        if held {
            assert!(
                matches!(verdict, ShardFrameVerdict::Unavailable(_)),
                "FH FIX: anchor {anchor} must be held unverified, got {verdict:?}"
            );
            assert_eq!(outcome, SubmitOutcome::Accepted, "FH FIX: anchor {anchor}");
        } else {
            assert!(
                matches!(&verdict, ShardFrameVerdict::Invalid(reason) if reason.contains(ANCHOR_OUTSIDE_WINDOW)),
                "FH FIX: anchor {anchor} rides no later frame: refused, got {verdict:?}"
            );
            assert_eq!(
                outcome,
                SubmitOutcome::Filtered(Refusal::InvalidShardFrame),
                "FH FIX: anchor {anchor}"
            );
        }
    }
    eprintln!("FH FIX: a collector holds only anchors a later frame can carry");
}

/// An archive's collector holds a header anchored ahead of the window only
/// as far as the leader does (`bundle_shard_frames_ahead`): the newest anchor
/// plus `RETENTION_WINDOW` is held unverified, and one past it, or at
/// `u64::MAX`, is refused, so its sender hears it and it never waits in the
/// mempool with its certificate unchecked. Held (until 2026-11-21), every
/// anchor ahead of the window was, until a leading archive refused it.
#[test]
fn fh_fix_a_collector_refuses_an_anchor_past_the_leaders_bound() {
    use crate::execution_deferral::{collector_verifier, CollectorDeferrals};
    use crate::message_collector::{
        MessageCollector, Provenance, Refusal, ShardFrameVerdict, SubmitOutcome, RETENTION_WINDOW,
    };
    use quil_execution::global_intrinsic::frame_header::{anchor_window, ANCHOR_AHEAD_OF_WINDOW};
    let (fixture, _) = materializer_with_header_deps();
    fixture.current.observe(100);
    let (_, newest) = anchor_window(101);
    assert_eq!(
        newest, 100,
        "the next GLOBAL frame's window ends at the head"
    );
    let edge = newest + RETENTION_WINDOW;
    let verifier = collector_verifier(
        fixture.source.execution_manager.clone(),
        fixture.current.clone(),
        fixture.source.hypergraph.clone(),
        Arc::new(CollectorDeferrals::default()),
    );
    let collector = MessageCollector::new();
    collector.set_shard_frame_verifier_with_provenance(verifier.clone());
    for (anchor, held) in [(edge, true), (edge + 1, false), (u64::MAX, false)] {
        let bytes = crate::consensus_wire::proto_message_bundle_to_canonical_bytes(
            &junk_header_bundle_in_bounds(anchor),
        )
        .unwrap();
        assert!(
            crate::message_collector::fee_fence_keys(&bytes).is_empty(),
            "anchor {anchor}: fence evidence would skip verification"
        );
        let verdict = verifier(&bytes, Provenance::Other);
        let outcome = collector.add_message_outcome(1, bytes);
        if held {
            assert!(
                matches!(verdict, ShardFrameVerdict::Unavailable(ref reason) if reason.contains(ANCHOR_AHEAD_OF_WINDOW)),
                "ADMIT-EDGE: anchor {anchor}, the leader's bound, must be held unverified as \
                 ahead of the window, got {verdict:?}"
            );
            assert_eq!(
                outcome,
                SubmitOutcome::Accepted,
                "ADMIT-EDGE: anchor {anchor}"
            );
        } else {
            assert!(
                matches!(verdict, ShardFrameVerdict::Invalid(ref reason) if reason.contains(ANCHOR_AHEAD_OF_WINDOW)),
                "ADMIT-UNBOUNDED: anchor {anchor} is past the leader's bound {edge} and rides no \
                 frame before it ages out: refused as ahead of the window, got {verdict:?}"
            );
            assert_eq!(
                outcome,
                SubmitOutcome::Filtered(Refusal::InvalidShardFrame),
                "ADMIT-UNBOUNDED: anchor {anchor}: its sender hears the refusal"
            );
        }
    }
    eprintln!("FH FIX: a collector holds an ahead anchor only within the leader's bound");
}

/// Forged shard frame headers anchored ahead of the window within the
/// leader's bound, from senders that are not active provers, leave an
/// archive's collector room for a prover's header at their rank. Its
/// verifier cannot judge such an anchor yet, and that verdict held a header
/// unverified from any sender: a rank's count of them, which anyone can
/// write, refused every shard header at the rank. Each comes from its own
/// peer, so no peer's share of the rank binds before that gate does.
#[test]
fn forged_headers_anchored_ahead_leave_a_rank_room_for_a_provers_header() {
    use crate::execution_deferral::{collector_verifier, CollectorDeferrals};
    use crate::message_collector::{
        fee_fence_keys, MessageCollector, Provenance, ShardFrameVerdict, SubmitOutcome,
        RETENTION_WINDOW,
    };
    use quil_execution::global_intrinsic::frame_header::{anchor_window, ANCHOR_AHEAD_OF_WINDOW};
    // A rank's message count (the collector's `MAX_MESSAGES_PER_RANK`).
    const RANK_COUNT: u64 = 65_536;
    let (fixture, _) = materializer_with_header_deps();
    fixture.current.observe(100);
    let (_, newest) = anchor_window(101);
    let edge = newest + RETENTION_WINDOW;
    let verifier = collector_verifier(
        fixture.source.execution_manager.clone(),
        fixture.current.clone(),
        fixture.source.hypergraph.clone(),
        Arc::new(CollectorDeferrals::default()),
    );
    let collector = MessageCollector::new();
    collector.set_shard_frame_verifier_with_provenance(verifier.clone());
    let vote = crate::fees::MIN_FEE_MULTIPLIER_VOTE as i64;
    let encode = |bundle: quil_types::proto::global::MessageBundle| {
        crate::consensus_wire::proto_message_bundle_to_canonical_bytes(&bundle)
    };
    // Frames of 64 shards, distinct, none fence evidence.
    let forged = |n: u64| {
        encode(junk_header_bundle_of(
            0x80 | (n % 64) as u8,
            10 + n / 64,
            edge,
            vote,
        ))
        .unwrap()
    };
    for n in [0, RANK_COUNT - 1] {
        let bytes = forged(n);
        assert!(
            fee_fence_keys(&bytes).is_empty(),
            "premise: forged header {n} is fence evidence"
        );
        let verdict = verifier(&bytes, Provenance::Other);
        assert!(
            matches!(verdict, ShardFrameVerdict::Unavailable(ref reason) if reason.contains(ANCHOR_AHEAD_OF_WINDOW)),
            "premise: forged header {n} anchored at {edge} is not judged ahead of the window \
             within the leader's bound: {verdict:?}"
        );
    }
    let held = (0..RANK_COUNT)
        .filter(|n| {
            let forger = format!("forger {n}");
            collector.add_message_outcome_by(1, forged(*n), Provenance::Other, forger.as_bytes())
                == SubmitOutcome::Accepted
        })
        .count();
    let pending = collector.total_pending();
    eprintln!("HELD-SEAL-FILL rank=1 headers ahead held={held} pending={pending}");
    let prover = encode(junk_header_bundle_of(0x77, 9, edge, vote)).unwrap();
    assert_eq!(
        collector.add_message_outcome_by(1, prover, Provenance::Prover, b"prover"),
        SubmitOutcome::Accepted,
        "HELD-HEADER-AHEAD-FILL: {held} forged headers anchored at {edge}, ahead of the window \
         within the leader's bound, held unverified from senders that are no active prover \
         left rank 1 holding {pending} messages, and a prover's header was refused"
    );
}

/// Fee vote fence evidence passes the admission a shard frame does: a
/// header voting 0, out of bounds at every anchor here, is held unverified
/// at the leader's bound and refused one past it and at `u64::MAX`, and one
/// naming no known shard is refused before any verification. Whether a
/// header is evidence rests on its own vote, which anyone sets. Filed
/// unverified (until 2026-11-21), such a header skipped the address check,
/// the verifier and every anchor check.
#[test]
fn fh_fix_a_collector_admits_fence_evidence_as_a_shard_frame() {
    use crate::execution_deferral::{collector_verifier, CollectorDeferrals};
    use crate::message_collector::{
        fee_fence_keys, MessageCollector, Refusal, SubmitOutcome, RETENTION_WINDOW,
    };
    use quil_execution::global_intrinsic::frame_header::anchor_window;
    struct Unbound;
    impl Drop for Unbound {
        fn drop(&mut self) {
            crate::fees::set_fee_vote_bound_frame_for_thread(None);
        }
    }
    crate::fees::set_fee_vote_bound_frame_for_thread(Some(0));
    let _unbound = Unbound;
    let (fixture, _) = materializer_with_header_deps();
    fixture.current.observe(100);
    let (_, newest) = anchor_window(101);
    assert_eq!(
        newest, 100,
        "the next GLOBAL frame's window ends at the head"
    );
    let edge = newest + RETENTION_WINDOW;
    let verifier = collector_verifier(
        fixture.source.execution_manager.clone(),
        fixture.current.clone(),
        fixture.source.hypergraph.clone(),
        Arc::new(CollectorDeferrals::default()),
    );
    let evidence = |anchor: u64| {
        let bytes = crate::consensus_wire::proto_message_bundle_to_canonical_bytes(
            &junk_header_bundle(anchor),
        )
        .unwrap();
        assert_eq!(
            fee_fence_keys(&bytes),
            vec![(vec![0x77; 32], 9)],
            "anchor {anchor}: the header voting 0 is fence evidence"
        );
        bytes
    };
    let collector = MessageCollector::new();
    collector.set_shard_frame_verifier_with_provenance(verifier.clone());
    for (anchor, held) in [(edge, true), (edge + 1, false), (u64::MAX, false)] {
        let outcome = collector.add_message_outcome(1, evidence(anchor));
        let expected = if held {
            SubmitOutcome::Accepted
        } else {
            SubmitOutcome::Filtered(Refusal::InvalidShardFrame)
        };
        assert_eq!(
            outcome, expected,
            "ADMIT-EVIDENCE: fence evidence anchored at {anchor} (leader's bound {edge}) is \
             admitted as a shard frame anchored there would be"
        );
    }
    let known = MessageCollector::new();
    known.set_shard_frame_verifier_with_provenance(verifier);
    known.set_valid_shard_addresses(std::collections::HashSet::from([vec![0x55; 32]]));
    assert_eq!(
        known.add_message_outcome(1, evidence(edge)),
        SubmitOutcome::Filtered(Refusal::UnknownShard),
        "ADMIT-EVIDENCE: fence evidence naming no known shard is refused"
    );
    eprintln!("FH FIX: a collector admits fence evidence as a shard frame");
}

// FH-R13, the member route. A GLOBAL member leading a view packs shard frame
// headers no key signed, claiming a shard's next frame numbers. Voters certify
// the frame (they do not execute carried headers) and every node executing it
// skips them, yet the materializer hands every bundle of the frame to the
// collector as carried, and the collector records a carried shard frame by the
// number its header claims. The genuine frame of that number is then taken for
// a duplicate and dropped by every collector, so no honest leader carries it.
// No collector admits the junk headers, so admission checks cannot stop it.

/// A copy of the junk header's shard frame (shard 0x77, frame 9) other than
/// the junk one: the frame the shard's committee made, as far as a collector
/// can tell, which keys a carried frame by shard and number.
fn other_copy_of_frame_nine(output: u8) -> Vec<u8> {
    let header = quil_execution::global_intrinsic::frame_header::FrameHeader {
        address: vec![0x77; 32],
        frame_number: 9,
        rank: 9,
        output: vec![output; 32],
        parent_selector: vec![0x11; 32],
        requests_root: vec![0; 32],
        state_roots: vec![vec![0; 32]; 4],
        ..Default::default()
    };
    let bundle = quil_types::proto::global::MessageBundle {
        requests: vec![quil_types::proto::global::MessageRequest {
            request: Some(quil_types::proto::global::message_request::Request::Shard(
                quil_execution::global_intrinsic::conversions::frame_header_to_proto(&header),
            )),
            ..Default::default()
        }],
        ..Default::default()
    };
    crate::consensus_wire::proto_message_bundle_to_canonical_bytes(&bundle).unwrap()
}

/// A collector given `consumed` as a finalized frame's bundles, the way an
/// archive's finalization hands them over, must keep the copy of shard frame
/// 9 it held and admit one arriving later.
fn assert_frame_nine_not_censored(consumed: &[Vec<u8>], path: &str) {
    use crate::message_collector::{MessageCollector, SubmitOutcome};
    let collector = MessageCollector::new();
    let held = other_copy_of_frame_nine(0xa5);
    assert_eq!(
        collector.add_message_outcome(1, held.clone()),
        SubmitOutcome::Accepted,
        "FH-R13 SETUP: the collector must hold shard frame 9 before the frame is finalized"
    );
    collector.mark_finalized(consumed);
    let later = collector.add_message_outcome(2, other_copy_of_frame_nine(0xa6));
    let still_held = collector.collect_for_rank(5).contains(&held);
    assert!(
        later == SubmitOutcome::Accepted && still_held,
        "FH-R13 CENSORED ({path}): a junk header the GLOBAL leader packed and execution \
         skipped was recorded as carrying shard frame 9; the collector answered the shard's \
         own frame 9 {later:?} and kept the held copy: {still_held}, so no honest leader \
         carries it"
    );
}

/// The in-place path (`materialize`, then `mark_finalized` with its result):
/// a frame a member proposed and voters certified.
#[test]
fn fh_r13_member_a_skipped_header_a_leader_packed_must_not_censor_the_genuine_frame() {
    let rig = Rig::new();
    let parent = rig.deploy();
    rig.put(&parent);
    let expected = Fixture::new(Some(rig.signer.public_key()));
    expected.source.materialize(&parent).unwrap();
    let context = rig.context(&parent);
    let mut child = state_frame(&expected.source, 2, context.view, context.parent);
    child.requests.push(junk_header_bundle(0));
    body_root(&mut child);
    let seam = rig.seam(&parent);
    let encoded = crate::consensus_wire::encode_global_frame(&child).unwrap();
    assert!(
        seam.verify_with_context(context, id(&child), Some(encoded)),
        "FH-R13 SETUP: GLOBAL voters refused the proposal carrying the junk header"
    );
    install_header_deps(&expected.source);
    check_setup(&expected.source, 2);
    let result = expected.source.materialize(&child).unwrap();
    assert_eq!(
        (
            result.processed,
            result.skipped,
            expected.source.last_materialized_frame()
        ),
        (0, 1, 2),
        "FH-R13 SETUP: execution must skip the junk header and finish the frame"
    );
    assert_frame_nine_not_censored(&result.finalized_bundles, "in-place execution");
}

/// The publication path: a branch's execution, whose consumed bundles the
/// finalization pipeline hands to `mark_finalized`.
#[test]
fn fh_r13_member_a_branch_consuming_a_skipped_header_must_not_censor_the_genuine_frame() {
    let (fixture, _) = materializer_with_header_deps();
    let mut branch = fixture.source.capture_execution_branch(limits()).unwrap();
    let mut input = frame(1, branch.prover_root().unwrap());
    input.requests = vec![junk_header_bundle(0)];
    let result = branch.materialize(&input).unwrap();
    assert_eq!(
        (result.processed, result.skipped),
        (0, 1),
        "FH-R13 SETUP: execution must skip the junk header"
    );
    assert_frame_nine_not_censored(&result.consumed_bundles, "branch execution");
}

/// A skipped bundle still leaves the mempool for good while the frame it
/// claims stays open for the genuine copy. A processed bundle's frames still
/// count as carried: `a_shard_frame_a_finalized_frame_carried_is_not_held_again`.
#[test]
fn fh_r13_fix_a_skipped_bundle_is_consumed_but_carries_no_frame() {
    use crate::consensus_wire::proto_message_bundle_to_canonical_bytes as canonical;
    use crate::message_collector::{MessageCollector, SubmitOutcome};
    let (fixture, root) = materializer_with_header_deps();
    let mut input = frame(1, root);
    input.requests = vec![junk_header_bundle(0)];
    let junk = canonical(&input.requests[0]).unwrap();
    let collector = MessageCollector::new();
    let genuine = other_copy_of_frame_nine(0xa5);
    for held in [&junk, &genuine] {
        assert_eq!(
            collector.add_message_outcome(1, held.clone()),
            SubmitOutcome::Accepted
        );
    }
    let result = fixture.source.materialize(&input).unwrap();
    assert!(
        result.finalized_bundles.is_empty(),
        "FH-R13 FIX: execution processed nothing"
    );
    assert_eq!(
        result.skipped_bundles,
        vec![junk.clone()],
        "FH-R13 FIX: the junk bundle is listed as skipped"
    );
    collector.mark_finalized(&result.finalized_bundles);
    collector.mark_skipped(&result.skipped_bundles);
    assert_eq!(
        collector.collect_for_rank(5),
        vec![genuine],
        "FH-R13 FIX: the skipped bundle leaves, the genuine frame stays"
    );
    assert_eq!(
        collector.add_message_outcome(2, junk),
        SubmitOutcome::Duplicate,
        "FH-R13 FIX: a consumed bundle is never held again"
    );
    assert_eq!(
        collector.add_message_outcome(2, other_copy_of_frame_nine(0xa6)),
        SubmitOutcome::Accepted,
        "FH-R13 FIX: another copy of the frame is admitted"
    );
}
