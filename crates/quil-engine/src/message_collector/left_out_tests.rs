//! The shard headers a GLOBAL proposal's copy of the mempool leaves out, each
//! with its reason.

use super::*;

const SHARD: u8 = 0x11;

/// GLOBAL frame 101 carries anchors 88 to 100.
const PROPOSED: u64 = 101;

/// A bundle of the header of `shard`'s `frame`, anchored to GLOBAL `anchor`.
fn header(shard: u8, frame: u64, anchor: u64) -> Vec<u8> {
    use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
    use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
    let header = FrameHeader {
        address: vec![shard; 32],
        frame_number: frame,
        global_frame_number: anchor,
        ..Default::default()
    };
    CanonicalMessageBundle {
        requests: vec![Some(CanonicalMessageRequest {
            inner_type_prefix: TYPE_FRAME_HEADER,
            inner_bytes: header.to_canonical_bytes().unwrap(),
        })],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// What the copy for GLOBAL frame `frame`, of at most `items` messages after
/// ancestors that carried `consumed`, leaves out.
fn left_out(
    mc: &MessageCollector,
    frame: u64,
    items: usize,
    consumed: &[Vec<u8>],
) -> Vec<(u8, u64, Reason)> {
    mc.snapshot_for_proposal(1, 1 << 20, items, Some(frame), consumed)
        .unwrap();
    let pool = mc.take_proposal_pool().expect("the copy's pool");
    pool.left_out.reasons()
}

/// A header replaced in the mempool is named once: for one GLOBAL frame,
/// however often this node proposes that frame.
#[test]
fn a_header_replaced_by_a_newer_one_is_left_out_of_one_frame() {
    let mc = MessageCollector::new();
    assert!(mc.add_verified_message(1, header(SHARD, 5, 100)));
    assert!(mc.add_verified_message(1, header(SHARD, 6, 100)));
    for _ in 0..2 {
        assert_eq!(
            left_out(&mc, PROPOSED, 100, &[]),
            vec![(SHARD, 5, Reason::ReplacedHeld)],
            "LEFT-REPLACED: the replaced header has no reason"
        );
    }
    assert!(left_out(&mc, PROPOSED + 1, 100, &[]).is_empty());
}

#[test]
fn a_header_that_arrives_below_a_newer_one_is_left_out_as_late() {
    let mc = MessageCollector::new();
    assert!(mc.add_verified_message(1, header(SHARD, 6, 100)));
    // Dropped before it is verified: from an unknown sender it may be forged.
    let forged = header(SHARD, 4, 100);
    assert!(!mc.add_message_from(1, forged, Provenance::Other));
    assert!(!mc.add_message(1, header(SHARD, 5, 100)));
    assert_eq!(
        left_out(&mc, PROPOSED, 100, &[]),
        vec![(SHARD, 5, Reason::ArrivedLate)],
        "LEFT-LATE: the late header has no reason"
    );
}

/// A replaced header an executed ancestor or a finalized frame carried is
/// not left out.
#[test]
fn a_replaced_header_a_frame_carried_is_not_left_out() {
    let carried = header(SHARD, 5, 100);
    let replaced = || {
        let mc = MessageCollector::new();
        assert!(mc.add_verified_message(1, carried.clone()));
        assert!(mc.add_verified_message(1, header(SHARD, 6, 100)));
        mc
    };
    let ancestors = std::slice::from_ref(&carried);
    assert!(left_out(&replaced(), PROPOSED, 100, ancestors).is_empty());
    let mc = replaced();
    mc.mark_finalized(ancestors);
    assert!(left_out(&mc, PROPOSED, 100, &[]).is_empty());
}

#[test]
fn a_header_behind_unverified_ones_is_left_out_unchecked() {
    let mc = MessageCollector::new();
    for frame in 5..=8 {
        assert!(mc.add_message(1, header(SHARD, frame, 100)));
    }
    assert_eq!(
        left_out(&mc, PROPOSED, 100, &[]),
        vec![(SHARD, 5, Reason::Unchecked)],
        "LEFT-UNCHECKED: the header behind unverified ones has no reason"
    );
}

#[test]
fn a_header_set_aside_is_left_out() {
    let mc = MessageCollector::new();
    let raw = header(SHARD, 5, 100);
    assert!(mc.add_verified_message(1, raw.clone()));
    assert!(left_out(&mc, PROPOSED, 100, &[]).is_empty(), "it rides");
    mc.set_aside(&raw);
    assert_eq!(
        left_out(&mc, PROPOSED, 100, &[]),
        vec![(SHARD, 5, Reason::SetAside)],
        "LEFT-ASIDE: the header set aside has no reason"
    );
}

#[test]
fn a_header_above_the_proposals_rank_is_left_out() {
    let mc = MessageCollector::new();
    assert!(mc.add_verified_message(2, header(SHARD, 5, 100)));
    assert_eq!(
        left_out(&mc, PROPOSED, 100, &[]),
        vec![(SHARD, 5, Reason::AboveRank)],
        "LEFT-RANK: the header above the rank has no reason"
    );
}

#[test]
fn a_header_anchored_behind_the_window_is_left_out() {
    let mc = MessageCollector::new();
    assert!(mc.add_verified_message(1, header(SHARD, 5, 50)));
    assert_eq!(
        left_out(&mc, PROPOSED, 100, &[]),
        vec![(SHARD, 5, Reason::AnchorOut)],
        "LEFT-OLD: the header behind the window has no reason"
    );
}

#[test]
fn a_header_anchored_ahead_of_the_window_is_left_out() {
    let mc = MessageCollector::new();
    assert!(mc.add_verified_message(1, header(SHARD, 5, PROPOSED)));
    assert_eq!(
        left_out(&mc, PROPOSED, 100, &[]),
        vec![(SHARD, 5, Reason::AnchorAhead)],
        "LEFT-AHEAD: the header ahead of the window has no reason"
    );
}

#[test]
fn a_header_past_the_proposals_budget_is_left_out() {
    let mc = MessageCollector::new();
    assert!(mc.add_verified_message(1, header(SHARD, 5, 100)));
    assert!(mc.add_verified_message(1, header(0x22, 5, 100)));
    let left = left_out(&mc, PROPOSED, 1, &[]);
    assert!(
        matches!(left[..], [(_, 5, Reason::ProposalBudget)]),
        "LEFT-BUDGET: the header past the budget has no reason: {left:?}"
    );
}

/// More late headers than are remembered.
const FLOOD: u64 = 4096 + 64;

/// Deliver [`FLOOD`] headers of `SHARD` anchored to `anchor`, each below its
/// verified tip.
fn flood(mc: &MessageCollector, anchor: u64) {
    for frame in 1_000..1_000 + FLOOD {
        assert!(!mc.add_message(1, header(SHARD, frame, anchor)));
    }
}

/// A collector whose `SHARD` has a verified tip above every [`flood`].
fn tipped() -> MessageCollector {
    let mc = MessageCollector::new();
    assert!(mc.add_verified_message(1, header(SHARD, 100_000, 100)));
    mc
}

/// With frame 100 finalized, a header is noted up to anchor 110. One prover's
/// headers anchored past it push out no other's.
#[test]
fn late_headers_anchored_far_ahead_push_out_no_other() {
    let mc = tipped();
    mc.note_finalized_frame(100);
    assert!(!mc.add_message(1, header(SHARD, 5, 100)));
    assert!(!mc.add_message(1, header(SHARD, 6, 110)));
    flood(&mc, 111);
    assert_eq!(
        left_out(&mc, PROPOSED, 100, &[]),
        vec![(SHARD, 5, Reason::ArrivedLate)],
        "LEFT-FAR: headers anchored far ahead pushed out an earlier one"
    );
    assert_eq!(
        left_out(&mc, 112, 100, &[]),
        vec![(SHARD, 6, Reason::ArrivedLate)],
        "LEFT-EDGE: the notes do not end at the last anchor held"
    );
}

/// Before a node sees a frame finalized it cannot tell an anchor far ahead:
/// the newest leave first, and the rest of them once it can.
#[test]
fn late_headers_anchored_far_ahead_push_out_no_other_before_a_frame_finalizes() {
    let mc = tipped();
    assert!(!mc.add_message(1, header(SHARD, 5, 100)));
    flood(&mc, 1_000_000);
    mc.note_finalized_frame(100);
    assert!(!mc.add_message(1, header(SHARD, 6, 100)));
    assert_eq!(
        left_out(&mc, PROPOSED, 100, &[]),
        vec![
            (SHARD, 5, Reason::ArrivedLate),
            (SHARD, 6, Reason::ArrivedLate)
        ],
        "LEFT-UNKNOWN: headers anchored far ahead pushed out an earlier one"
    );
}

/// At anchors a frame admits, the cap bounds the late headers, and they push
/// out none this mempool held.
#[test]
fn late_headers_keep_to_their_cap_and_push_out_none_held() {
    let mc = MessageCollector::new();
    mc.note_finalized_frame(100);
    assert!(mc.add_verified_message(1, header(SHARD, 5, 90)));
    assert!(mc.add_verified_message(1, header(SHARD, 100_000, 100)));
    flood(&mc, 100);
    let left = left_out(&mc, PROPOSED, 100, &[]);
    assert!(
        left.contains(&(SHARD, 5, Reason::ReplacedHeld)),
        "LEFT-HELD: late headers pushed out one that was held"
    );
    let late = left.iter().filter(|l| l.2 == Reason::ArrivedLate).count();
    assert_eq!(late, 4096, "LEFT-CAP: the late headers pass their cap");
}
