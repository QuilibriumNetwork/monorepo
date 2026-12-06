//! A refusal of a storage epoch proof for room in the active provers' share
//! tells its sender when frames next free room there, and room kept for
//! another proof is refused as kept, not as a full share. Until 2026-12-05
//! refused senders were told neither and sent again every 12-15 s, refused
//! again about 88% of the time.

use super::seal_starvation_tests::{archive, fill, settlement};
use super::*;

const LARGE: usize = 4_000_000;
const SMALL: usize = 1_000_000;

/// The share refusing `outcome`, if a share refused it.
fn share(outcome: &SubmitOutcome) -> Option<Share> {
    match outcome {
        SubmitOutcome::Filtered(Refusal::ShareFull(share)) => Some(*share),
        _ => None,
    }
}

/// Frames free the share's room at `start` and each of `after`, each
/// carrying one held proof from `held`.
fn drains(mc: &MessageCollector, held: &[Vec<u8>], start: Instant, after: &[u64]) {
    mc.mark_finalized_at(&held[..1], start);
    for (n, secs) in after.iter().enumerate() {
        mc.mark_finalized_at(&held[n + 1..n + 2], start + Duration::from_secs(*secs));
    }
}

/// A full share's refusal tells when the next frame is due to free room:
/// the last drain plus the shorter middle gap between drains.
#[test]
fn a_full_share_refusal_tells_when_frames_free_room() {
    let mc = archive();
    let (held, _) = fill(&mc, 1, SMALL);
    let start = Instant::now();
    drains(&mc, &held, start, &[20, 50]);
    let (_, refused) = fill(&mc, 200, SMALL);
    let outcome = mc.add_message_outcome(1, refused);
    let refusal = match outcome {
        SubmitOutcome::Filtered(refusal) => refusal,
        other => panic!("premise: the full share refuses: {other:?}"),
    };
    assert_eq!(
        refusal,
        Refusal::ShareFull(Share::Seals),
        "premise: refused for the provers' share"
    );
    let at = start + Duration::from_secs(55);
    let hint = mc.seal_room_in(refusal, at);
    eprintln!("REACH seal-room full hint={hint:?}");
    assert_eq!(
        hint,
        Some(Duration::from_secs(15)),
        "SEAL-ROOM-FULL: drains 20 s then 30 s apart, the last 5 s ago: room in 15 s"
    );
    assert_eq!(
        mc.seal_room_in(refusal, start + Duration::from_secs(90)),
        Some(Duration::ZERO),
        "SEAL-ROOM-FULL: a drain overdue is due now"
    );
}

/// Room the share has, kept for a refused proof due no later, is refused
/// as kept room with the full share's retry text, and tells when frames
/// free room as a full share's refusal does.
#[test]
fn kept_room_is_refused_as_kept_not_full() {
    let mc = archive();
    let (held, _) = fill(&mc, 1, SMALL);
    let large = settlement(1000, LARGE);
    for _ in 0..2 {
        assert_eq!(
            share(&mc.add_message_outcome(1, large.clone())),
            Some(Share::Seals),
            "premise: the full share refuses the large proof"
        );
    }
    let start = Instant::now();
    drains(&mc, &held, start, &[30]);
    let outcome = mc.add_message_outcome(1, settlement(2000, SMALL));
    let refused = share(&outcome);
    let reason = match outcome {
        SubmitOutcome::Filtered(refusal) => refusal.reason(),
        _ => "",
    };
    eprintln!("REACH seal-room kept share={refused:?} reason={reason:?}");
    assert_eq!(
        refused.map(share_label),
        Some("seals_kept"),
        "SEAL-ROOM-KEPT: a proof fitting the share's free room, kept for another, refused as {refused:?}"
    );
    assert!(
        reason.contains("rank buffer full") && reason.contains("room kept"),
        "SEAL-ROOM-KEPT: kept room's reason {reason:?}"
    );
    let refusal = Refusal::ShareFull(refused.unwrap());
    assert_eq!(
        mc.seal_room_in(refusal, start + Duration::from_secs(40)),
        Some(Duration::from_secs(20)),
        "SEAL-ROOM-KEPT: kept room tells when frames free room"
    );
}

/// No hint before frames freed room twice, nor for a refusal other than the
/// active provers' share's; frames freeing no room in it do not count.
#[test]
fn no_hint_without_a_drain_gap() {
    let mc = archive();
    let (held, refused) = fill(&mc, 1, SMALL);
    let refusal = match mc.add_message_outcome(1, refused) {
        SubmitOutcome::Filtered(refusal) => refusal,
        other => panic!("premise: the full share refuses: {other:?}"),
    };
    let start = Instant::now();
    let none = mc.seal_room_in(refusal, start);
    mc.mark_finalized_at(&held[..1], start);
    let one = mc.seal_room_in(refusal, start);
    // A frame carrying nothing the share holds frees no room in it.
    mc.mark_finalized_at(&[settlement(5000, SMALL)], start + Duration::from_secs(5));
    let unrelated = mc.seal_room_in(refusal, start + Duration::from_secs(5));
    mc.mark_finalized_at(&held[1..2], start + Duration::from_secs(25));
    let two = mc.seal_room_in(refusal, start + Duration::from_secs(25));
    let other = [
        Refusal::RankFull,
        Refusal::ShareFull(Share::OtherSeals),
        Refusal::ShareFull(Share::Sender),
        Refusal::ShareFull(Share::Capacity),
    ]
    .map(|other| mc.seal_room_in(other, start + Duration::from_secs(25)));
    eprintln!(
        "REACH seal-room absent none={none:?} one={one:?} unrelated={unrelated:?} two={two:?} other={other:?}"
    );
    assert_eq!(
        (none, one, unrelated),
        (None, None, None),
        "SEAL-ROOM-ABSENT: a hint without a gap between drains"
    );
    assert_eq!(
        two,
        Some(Duration::from_secs(25)),
        "SEAL-ROOM-ABSENT: two drains 25 s apart, the last just now"
    );
    assert_eq!(
        other, [None; 4],
        "SEAL-ROOM-ABSENT: a hint for a refusal other than the provers' share"
    );
}
