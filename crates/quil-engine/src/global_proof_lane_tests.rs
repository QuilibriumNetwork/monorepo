//! The GLOBAL proof lane's order, bounds, settlement and retention.

use super::*;
use crate::message_collector::{MessageCollector, RETENTION_WINDOW};
use std::sync::atomic::{AtomicUsize, Ordering};

fn key(n: u16) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[..2].copy_from_slice(&n.to_be_bytes());
    k
}

/// A job that records the digest it ran for and returns `verdict`.
fn job(ran: &Arc<Mutex<Vec<[u8; 32]>>>, digest: [u8; 32], verdict: LaneVerdict) -> LaneJob {
    let ran = ran.clone();
    Arc::new(move || {
        ran.lock().unwrap().push(digest);
        verdict
    })
}

fn counting(count: &Arc<AtomicUsize>, verdict: LaneVerdict) -> LaneJob {
    let count = count.clone();
    Arc::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
        verdict
    })
}

/// T7a: with one lane thread, 16 garbage submissions from other senders
/// and one prover's honest message, the honest one is verified within two
/// turns. Fails with "P BEHIND O" when the prover's message waits in the
/// random O order.
#[test]
fn a_prover_message_is_verified_within_two_turns_of_a_garbage_flood() {
    let lane = GlobalProofLane::new(7, false);
    let ran = Arc::new(Mutex::new(Vec::new()));
    for n in 0..16 {
        let offered = lane.offer(
            key(n),
            100,
            vec![key(n)],
            job(&ran, key(n), LaneVerdict::Rejected),
            Sender::Other,
        );
        assert_eq!(offered, Offered::Queued, "T7a SETUP: garbage {n} queued");
    }
    let honest = key(1000);
    let offered = lane.offer(
        honest,
        100,
        vec![honest],
        job(&ran, honest, LaneVerdict::Accepted),
        Sender::Prover(b"prover".to_vec()),
    );
    assert_eq!(offered, Offered::Queued, "T7a SETUP: honest queued");
    assert!(lane.run_one() && lane.run_one(), "T7a SETUP: two turns ran");
    assert!(
        ran.lock().unwrap().contains(&honest),
        "P BEHIND O: the prover's message was not verified within two turns: {:?}",
        ran.lock().unwrap().len()
    );
    assert!(lane.held(&honest), "T7a: the accepted message is held");
}

/// T7b: garbage offered again after its turn, its verdict gone from the
/// cache, is not verified again. Fails with "GARBAGE RETURNED" when the
/// lane forgets turned digests.
#[test]
fn garbage_offered_again_after_its_turn_is_not_verified_again() {
    let lane = GlobalProofLane::new(11, false);
    let count = Arc::new(AtomicUsize::new(0));
    for _ in 0..3 {
        for n in 0..16 {
            lane.offer(
                key(n),
                100,
                vec![key(n)],
                counting(&count, LaneVerdict::Rejected),
                Sender::Other,
            );
        }
        while lane.run_one() {}
    }
    assert_eq!(
        count.load(Ordering::SeqCst),
        16,
        "GARBAGE RETURNED: 16 garbage digests offered 3 times ran more than once each"
    );
    assert_eq!(
        lane.stats().refused_turned,
        32,
        "T7b: the repeats are counted"
    );
}

/// T8: a digest pending as O and offered by a prover takes P's place.
/// Fails with "DEDUPE KEPT O" when the first class sticks.
#[test]
fn a_digest_offered_by_other_then_by_a_prover_is_served_as_the_prover_s() {
    let lane = GlobalProofLane::new(3, false);
    let ran = Arc::new(Mutex::new(Vec::new()));
    for n in 0..16 {
        lane.offer(
            key(n),
            100,
            vec![key(n)],
            job(&ran, key(n), LaneVerdict::Rejected),
            Sender::Other,
        );
    }
    let both = key(500);
    assert_eq!(
        lane.offer(
            both,
            100,
            vec![both],
            job(&ran, both, LaneVerdict::Accepted),
            Sender::Other
        ),
        Offered::Queued
    );
    assert_eq!(
        lane.offer(
            both,
            100,
            vec![both],
            job(&ran, both, LaneVerdict::Accepted),
            Sender::Prover(b"prover".to_vec())
        ),
        Offered::Pending,
        "T8 SETUP: the second offer dedupes"
    );
    assert!(lane.run_one());
    assert_eq!(
        ran.lock().unwrap().first(),
        Some(&both),
        "DEDUPE KEPT O: the prover's copy did not take the first (P) turn"
    );
}

/// T12: a held set full of prover submissions refuses an O acceptance and
/// evicts no P entry. Fails with "P EVICTED FOR O" otherwise.
#[test]
fn a_full_held_set_of_prover_submissions_refuses_an_other_acceptance() {
    let lane = GlobalProofLane::new(5, false);
    let now = Instant::now();
    for n in 0..MAX_HELD as u16 {
        lane.hold_at(key(n), Class::P, 10, now);
    }
    let other = key(9000);
    let count = Arc::new(AtomicUsize::new(0));
    lane.offer(
        other,
        10,
        vec![other],
        counting(&count, LaneVerdict::Accepted),
        Sender::Other,
    );
    assert!(lane.run_one(), "T12 SETUP: the O entry ran");
    assert!(!lane.held(&other), "T12: the O acceptance is refused");
    let kept = (0..MAX_HELD as u16).filter(|n| lane.held(&key(*n))).count();
    assert_eq!(
        kept, MAX_HELD,
        "P EVICTED FOR O: a P entry left for an O acceptance"
    );
    assert_eq!(lane.stats().held_refused, 1, "T12: the refusal is counted");
}

/// T4: three worker failures release a digest: it leaves the lane, its
/// retention exemption ends and an offer again is answered `Released`.
/// Fails with "RELEASED REQUEUED" when the release is ignored.
#[test]
fn three_worker_failures_release_a_digest() {
    let lane = GlobalProofLane::new(9, false);
    let raw = b"a GLOBAL bundle its worker fails".to_vec();
    let d = digest(&raw);
    let count = Arc::new(AtomicUsize::new(0));
    lane.offer(
        d,
        raw.len(),
        vec![d],
        counting(&count, LaneVerdict::Failed),
        Sender::Other,
    );
    for turn in 1..=2 {
        assert!(lane.run_one());
        assert!(lane.pending(&d), "T4: requeued after failure {turn}");
        assert!(lane.retains(&raw), "T4: retained after failure {turn}");
    }
    assert!(lane.run_one());
    assert!(lane.released(&d), "T4: released after 3 failures");
    assert!(!lane.retains(&raw), "T4: the retention exemption ended");
    assert_eq!(
        lane.offer(
            d,
            raw.len(),
            vec![d],
            counting(&count, LaneVerdict::Failed),
            Sender::Other
        ),
        Offered::Released,
        "RELEASED REQUEUED: a released digest was queued again"
    );
    assert!(
        !lane.run_one(),
        "RELEASED REQUEUED: a released digest ran again"
    );
    assert_eq!(count.load(Ordering::SeqCst), 3);
}

/// A turn that ends with state refusing the operation judged nothing: the
/// digest is not held or retained, its prover is not demoted, and it queues
/// again when offered. Fails with "REFUSAL SPENT ITS TURN" when it does not.
#[test]
fn a_turn_refused_by_state_can_be_offered_again() {
    let lane = GlobalProofLane::new(3, false);
    let raw = b"a GLOBAL bundle state refuses for now".to_vec();
    let d = digest(&raw);
    let count = Arc::new(AtomicUsize::new(0));
    let offer = |verdict| {
        lane.offer(
            d,
            raw.len(),
            vec![d],
            counting(&count, verdict),
            Sender::Prover(vec![7; 32]),
        )
    };
    assert_eq!(offer(LaneVerdict::Refused), Offered::Queued);
    assert!(lane.run_one());
    assert!(!lane.held(&d), "a refusal by state is not an acceptance");
    assert!(!lane.retains(&raw), "it stays no longer than any message");
    let stats = lane.stats();
    assert_eq!((stats.refused_by_state, stats.accepted), (1, 0));
    assert_eq!((stats.failed, stats.demoted), (0, 0));
    assert_eq!(
        offer(LaneVerdict::Accepted),
        Offered::Queued,
        "REFUSAL SPENT ITS TURN: it cannot be verified once state stops refusing it"
    );
    assert!(lane.run_one());
    assert!(lane.held(&d));
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

/// T5: a verdict settled T after its first offer here rides only once 2T
/// passed. Fails with "RODE EARLY" when the margin is dropped.
#[test]
fn a_verdict_rides_only_after_twice_its_verification_time() {
    let lane = GlobalProofLane::new(1, false);
    let d = key(1);
    let queued = Instant::now();
    let t = Duration::from_secs(100);
    lane.stamp_at(d, queued, Some(queued + t));
    assert_eq!(
        lane.settlement(&d, queued + t + Duration::from_secs(1)),
        Settlement::Unsettled,
        "RODE EARLY: settled at queued+T, it rode at queued+T+1s"
    );
    assert_eq!(
        lane.settlement(&d, queued + t * 2 - Duration::from_secs(1)),
        Settlement::Unsettled,
        "RODE EARLY: it rode before queued+2T"
    );
    assert_eq!(
        lane.settlement(&d, queued + t * 2),
        Settlement::Settled,
        "T5: rides at queued+2T"
    );
    assert_eq!(
        lane.settlement(&key(2), queued),
        Settlement::Settled,
        "T5: a verdict cached before any offer here rides"
    );
}

/// T6 (lane): a held entry ends `HELD_LIMIT` past its margin, counted.
/// Fails with "HELD FOREVER" when the limit is ignored.
#[test]
fn a_held_entry_ends_at_its_held_limit() {
    let lane = GlobalProofLane::new(1, false);
    let d = key(1);
    let queued = Instant::now();
    let t = Duration::from_secs(10);
    lane.stamp_at(d, queued, Some(queued + t));
    lane.hold_at(d, Class::P, 10, queued + t);
    let margin = queued + t * 2;
    lane.expire(margin + HELD_LIMIT - Duration::from_secs(1));
    assert!(lane.held(&d), "T6: held before its limit");
    lane.expire(margin + HELD_LIMIT);
    assert!(
        !lane.held(&d),
        "HELD FOREVER: held past HELD_LIMIT after its margin"
    );
    assert_eq!(
        lane.stats().held_expired,
        1,
        "T6: the HELD_LIMIT end is counted"
    );
}

/// T6 (collector): a held GLOBAL message survives past the collector's
/// retention window and is collected; once carried it ages out. Fails with
/// "HELD AGED OUT" without the exemption.
#[test]
fn a_held_message_survives_the_retention_window_until_carried() {
    let lane = GlobalProofLane::new(1, false);
    let mc = MessageCollector::new();
    mc.set_proof_lane(lane.clone());
    let held = b"held GLOBAL bundle".to_vec();
    let queued = b"queued GLOBAL bundle".to_vec();
    let plain = b"plain GLOBAL bundle".to_vec();
    for raw in [&held, &queued, &plain] {
        assert!(mc.add_message(1, raw.clone()), "T6 SETUP: admitted");
    }
    lane.hold_at(digest(&held), Class::O, held.len(), Instant::now());
    let count = Arc::new(AtomicUsize::new(0));
    lane.offer(
        digest(&queued),
        queued.len(),
        vec![digest(&queued)],
        counting(&count, LaneVerdict::Accepted),
        Sender::Other,
    );
    for rank in 2..=RETENTION_WINDOW + 3 {
        mc.prune_after_finalization(rank);
    }
    let collected = mc.collect_for_rank(RETENTION_WINDOW + 4);
    assert!(
        collected.contains(&held),
        "HELD AGED OUT: an accepted, uncarried message left after {} frames",
        RETENTION_WINDOW + 2
    );
    assert!(
        collected.contains(&queued),
        "HELD AGED OUT: a pending message left after {} frames",
        RETENTION_WINDOW + 2
    );
    assert!(
        !collected.contains(&plain),
        "T6: an unretained message aged out"
    );
    mc.mark_finalized(std::slice::from_ref(&held));
    assert!(
        !lane.held(&digest(&held)),
        "T6: carried, it leaves the held set"
    );
    assert_eq!(lane.stats().held_carried, 1, "T6: the carry is counted");
}

/// Offer `count` distinct digests from `first` as an unverified sender.
fn flood(lane: &Arc<GlobalProofLane>, first: u16, count: usize) {
    let never = Arc::new(AtomicUsize::new(0));
    for n in 0..count as u16 {
        lane.offer(
            key(first + n),
            10,
            vec![key(first + n)],
            counting(&never, LaneVerdict::Rejected),
            Sender::Other,
        );
    }
}

/// Offer distinct digests until they evict pending O digest `x`.
fn flood_out(lane: &Arc<GlobalProofLane>, x: &[u8; 32]) {
    let mut offers: u16 = 0;
    while lane.pending(x) && offers < 20_000 {
        flood(lane, offers, 1);
        offers += 1;
    }
    assert!(!lane.pending(x), "SETUP: evicted within {offers} offers");
}

/// T13: `SETTLE_ENTRIES` + 1 unverified offers, before and after a
/// prover's message is accepted, neither cut its settlement margin nor
/// leave it turned once its cached verdict is gone. Fails with "MARGIN
/// LOST" when its stamp starts at its verdict, and "TURNED AFTER FLOOD"
/// when the offers evict its stamp.
#[test]
fn a_verdict_keeps_its_margin_after_settle_entries_other_offers() {
    let lane = GlobalProofLane::new(13, false);
    let ran = Arc::new(Mutex::new(Vec::new()));
    let x = key(60_000);
    let offered = lane.offer(
        x,
        10,
        vec![x],
        job(&ran, x, LaneVerdict::Accepted),
        Sender::Prover(b"prover".to_vec()),
    );
    assert_eq!(offered, Offered::Queued, "T13 SETUP: queued");
    let after_offer = Instant::now();
    flood(&lane, 0, SETTLE_ENTRIES + 1);
    assert!(lane.run_one(), "T13 SETUP: a turn ran");
    assert_eq!(
        ran.lock().unwrap().as_slice(),
        &[x],
        "T13 SETUP: the prover's message took the first turn"
    );
    assert!(lane.held(&x), "T13 SETUP: accepted and held");
    let (queued, settled) = lane
        .stamp_of(&x)
        .expect("T13: an accepted verdict is stamped");
    let settled = settled.expect("T13: stamped settled at its verdict");
    assert!(
        queued <= after_offer,
        "MARGIN LOST: its stamp starts {:?} after its first offer, at its verdict",
        queued.saturating_duration_since(after_offer)
    );
    let t = settled.saturating_duration_since(queued);
    assert!(t > Duration::ZERO, "T13 SETUP: the flood took time");
    assert_eq!(
        lane.settlement(&x, settled + t - Duration::from_nanos(1)),
        Settlement::Unsettled,
        "MARGIN LOST: it rode before twice its verification time"
    );
    assert_eq!(
        lane.settlement(&x, queued + t * 2),
        Settlement::Settled,
        "T13: rides at twice its verification time"
    );
    flood(&lane, 10_000, SETTLE_ENTRIES + 1);
    assert_eq!(
        lane.stamp_of(&x).map(|(q, _)| q),
        Some(queued),
        "TURNED AFTER FLOOD: unverified offers evicted an accepted verdict's stamp"
    );
    assert_eq!(
        lane.offer(
            x,
            10,
            vec![x],
            job(&ran, x, LaneVerdict::Accepted),
            Sender::Prover(b"prover".to_vec())
        ),
        Offered::Queued,
        "TURNED AFTER FLOOD: an accepted digest offered again after its verdict left the cache"
    );
}

/// T14: a pending digest whose verdict another path cached keeps the
/// margin of its first offer here. Fails with "PENDING RODE" when it rides
/// at once.
#[test]
fn a_pending_verdict_cached_elsewhere_keeps_its_margin() {
    let lane = GlobalProofLane::new(14, false);
    let count = Arc::new(AtomicUsize::new(0));
    let x = key(7);
    lane.offer(
        x,
        10,
        vec![x],
        counting(&count, LaneVerdict::Accepted),
        Sender::Other,
    );
    let after_offer = Instant::now();
    let at = after_offer + Duration::from_secs(10);
    assert_eq!(
        lane.settlement(&x, at),
        Settlement::Unsettled,
        "PENDING RODE: a pending digest's cached verdict rode at once"
    );
    let (queued, settled) = lane.stamp_of(&x).expect("T14: stamped at its verdict");
    assert!(queued <= after_offer, "T14: from its first offer");
    assert_eq!(settled, Some(at), "T14: settled when first seen cached");
}

/// T15: a turn that finds no worker slot is counted and requeued; its wait
/// ends, counted, at its verdict. Fails with "BUSY UNCOUNTED" otherwise.
#[test]
fn a_busy_turn_is_counted_and_its_wait_ends_at_a_verdict() {
    let lane = GlobalProofLane::new(15, false);
    let turns = Arc::new(AtomicUsize::new(0));
    let x = key(3);
    let seen = turns.clone();
    let busy_then_accepted: LaneJob = Arc::new(move || {
        if seen.fetch_add(1, Ordering::SeqCst) < 2 {
            LaneVerdict::Busy
        } else {
            LaneVerdict::Accepted
        }
    });
    lane.offer(x, 10, vec![x], busy_then_accepted, Sender::Other);
    for turn in 1..=2 {
        assert!(lane.run_one(), "T15 SETUP: busy turn {turn} ran");
        assert!(lane.pending(&x), "T15: requeued after busy turn {turn}");
    }
    assert_eq!(
        lane.stats().busy,
        2,
        "BUSY UNCOUNTED: two busy turns were not counted"
    );
    assert_eq!(lane.stats().busy_ended, 0, "T15: still waiting");
    assert!(lane.run_one(), "T15 SETUP: the third turn ran");
    assert!(lane.held(&x), "T15: accepted at its third turn");
    assert_eq!(
        lane.stats().busy_ended,
        1,
        "BUSY UNCOUNTED: the busy wait's end was not counted"
    );
    assert_eq!(lane.stats().busy, 2, "T15: no busy turn added");
    assert!(!lane.released(&x), "T15: busy turns are no failures");
}

/// T16: an O digest evicted by other offers and offered again keeps its
/// first offer, so a verdict another path caches meanwhile keeps its full
/// margin. Fails with "MARGIN RESTARTED" when the offer again restarts it.
#[test]
fn an_evicted_digest_offered_again_keeps_its_first_offer() {
    let lane = GlobalProofLane::new(16, false);
    let count = Arc::new(AtomicUsize::new(0));
    let x = key(60_000);
    let offer_x = || {
        lane.offer(
            x,
            10,
            vec![x],
            counting(&count, LaneVerdict::Accepted),
            Sender::Other,
        )
    };
    assert_eq!(offer_x(), Offered::Queued, "T16 SETUP: queued");
    let first = lane.offered_of(&x).expect("T16 SETUP: pending");
    flood_out(&lane, &x);
    assert_eq!(offer_x(), Offered::Queued, "T16 SETUP: queued again");
    assert_eq!(
        lane.offered_of(&x),
        Some(first),
        "MARGIN RESTARTED: an evicted digest offered again lost its first offer"
    );
    let at = Instant::now() + Duration::from_secs(10);
    assert_eq!(lane.settlement(&x, at), Settlement::Unsettled, "T16: held");
    assert_eq!(
        lane.stamp_of(&x).map(|(queued, _)| queued),
        Some(first),
        "MARGIN RESTARTED: a verdict cached elsewhere is stamped from its offer again"
    );
    assert_eq!(count.load(Ordering::SeqCst), 0, "T16: never verified here");
}

/// T18: an O digest evicted by other offers and not offered again keeps
/// the margin of its first offer when another path caches its verdict.
/// Fails with "EVICTED RODE" when it rides at once.
#[test]
fn an_evicted_digest_not_offered_again_keeps_its_margin() {
    let lane = GlobalProofLane::new(18, false);
    let count = Arc::new(AtomicUsize::new(0));
    let x = key(60_000);
    let offered = lane.offer(
        x,
        10,
        vec![x],
        counting(&count, LaneVerdict::Accepted),
        Sender::Other,
    );
    assert_eq!(offered, Offered::Queued, "T18 SETUP: queued");
    let first = lane.offered_of(&x).expect("T18 SETUP: pending");
    flood_out(&lane, &x);
    let at = Instant::now() + Duration::from_secs(10);
    assert_eq!(
        lane.settlement(&x, at),
        Settlement::Unsettled,
        "EVICTED RODE: an evicted digest's cached verdict rode at once"
    );
    assert_eq!(
        lane.stamp_of(&x),
        Some((first, Some(at))),
        "T18: stamped from its first offer, settled when first seen cached"
    );
    let rides = first + at.saturating_duration_since(first) * SETTLE_MARGIN;
    assert_eq!(
        lane.settlement(&x, rides - Duration::from_nanos(1)),
        Settlement::Unsettled,
        "EVICTED RODE: it rode inside its margin"
    );
    assert_eq!(
        lane.settlement(&x, rides),
        Settlement::Settled,
        "T18: rides once its margin passed"
    );
    assert_eq!(count.load(Ordering::SeqCst), 0, "T18: never verified here");
}

/// An O digest evicted by other offers, whose first offer further ones then
/// push out too, still waits when another path caches its verdict: at most
/// [`HELD_LIMIT`]. Fails with "FLOODED OUT RODE" when it rides at once.
#[test]
fn a_first_offer_pushed_out_by_a_flood_still_waits() {
    let lane = GlobalProofLane::new(19, false);
    let count = Arc::new(AtomicUsize::new(0));
    let x = key(60_000);
    let offered = lane.offer(
        x,
        10,
        vec![x],
        counting(&count, LaneVerdict::Accepted),
        Sender::Other,
    );
    assert_eq!(offered, Offered::Queued, "FLOOD SETUP: queued");
    flood_out(&lane, &x);
    flood(&lane, 20_000, SETTLE_ENTRIES + MAX_PENDING);
    let at = Instant::now() + Duration::from_secs(10);
    assert_eq!(
        lane.settlement(&x, at),
        Settlement::Unsettled,
        "FLOODED OUT RODE: a verdict whose first offer was pushed out rode at once"
    );
    assert_eq!(
        lane.settlement(&x, at + HELD_LIMIT),
        Settlement::Settled,
        "FLOOD: it rides within the held limit"
    );
}

/// Such a bundle stays collected past the retention window until it may ride,
/// and leaves once carried. Fails with "AGED OUT BEFORE IT RODE" when nothing
/// keeps it.
#[test]
fn a_flooded_out_bundle_stays_collected_until_it_may_ride() {
    let lane = GlobalProofLane::new(22, false);
    let mc = MessageCollector::new();
    mc.set_proof_lane(lane.clone());
    let raw = b"flooded out GLOBAL bundle".to_vec();
    let plain = b"plain GLOBAL bundle".to_vec();
    for raw in [&raw, &plain] {
        assert!(mc.add_message(1, raw.clone()), "WAIT SETUP: admitted");
    }
    let x = digest(&raw);
    let never = Arc::new(AtomicUsize::new(0));
    let job = counting(&never, LaneVerdict::Accepted);
    lane.offer(x, raw.len(), vec![x], job, Sender::Other);
    flood_out(&lane, &x);
    flood(&lane, 20_000, SETTLE_ENTRIES + MAX_PENDING);
    let at = Instant::now() + Duration::from_secs(10);
    let held_back = lane.settlement(&x, at);
    assert_eq!(held_back, Settlement::Unsettled, "WAIT SETUP: held back");
    for rank in 2..=RETENTION_WINDOW + 3 {
        mc.prune_after_finalization(rank);
    }
    for rank in RETENTION_WINDOW + 4..=RETENTION_WINDOW + 5 {
        let collected = mc.collect_for_rank(rank);
        assert!(
            collected.contains(&raw),
            "AGED OUT BEFORE IT RODE: gone at rank {rank}, inside its margin"
        );
        assert!(!collected.contains(&plain), "WAIT: others age out");
    }
    let rides = at + HELD_LIMIT;
    assert_eq!(lane.settlement(&x, rides), Settlement::Settled);
    mc.mark_finalized(std::slice::from_ref(&raw));
    assert!(!lane.retains(&raw), "WAIT: carried, it is kept no longer");
}

/// A bundle kept for its margin ends [`HELD_LIMIT`] past it. Fails with
/// "KEPT FOREVER" when the limit is ignored.
#[test]
fn a_bundle_kept_for_its_margin_ends_at_the_held_limit() {
    let lane = GlobalProofLane::new(23, false);
    let raw = b"GLOBAL bundle nobody carries".to_vec();
    let d = digest(&raw);
    let queued = Instant::now();
    let t = Duration::from_secs(10);
    lane.stamp_at(d, queued, Some(queued + t));
    assert!(!lane.retains(&raw), "LIMIT SETUP: not held back yet");
    assert_eq!(lane.settlement(&d, queued + t), Settlement::Unsettled);
    let end = queued + t * SETTLE_MARGIN + HELD_LIMIT;
    lane.expire(end - Duration::from_secs(1));
    assert!(lane.retains(&raw), "LIMIT: kept before its end");
    lane.expire(end);
    assert!(
        !lane.retains(&raw),
        "KEPT FOREVER: kept past HELD_LIMIT after its margin"
    );
    assert_eq!(lane.settlement(&d, end), Settlement::Settled);
    assert!(
        !lane.retains(&raw),
        "KEPT FOREVER: settled, it is kept again"
    );
}

/// Ask `lane` at `at` about bundle `raw`, whose `operations` are verified.
fn ask(
    lane: &Arc<GlobalProofLane>,
    raw: &[u8],
    operations: &[[u8; 32]],
    at: Instant,
) -> Settlement {
    lane.settlement_of(&digest(raw), raw.len(), operations, at)
}

/// A lane that forgot first offers lately, as anyone can make it, and when.
fn lane_after_a_loss(seed: u64) -> (Arc<GlobalProofLane>, Instant) {
    let lane = GlobalProofLane::new(seed, false);
    flood(&lane, 0, SETTLE_ENTRIES + MAX_PENDING + 8);
    (lane, Instant::now() + Duration::from_secs(10))
}

/// Bundle `n` around an operation verified once.
fn wrapper(n: usize) -> Vec<u8> {
    format!("the same operation, bundle {n}").into_bytes()
}

/// Any number of bundles around one verified operation puts no bundle of
/// another out of the set kept for a margin. Fails with "FLOODED OUT" when
/// the set is counted by bundle: the other one waited without a place and
/// aged out of the collector, where it once rode at once.
#[test]
fn bundles_around_one_operation_put_no_other_out() {
    let (lane, at) = lane_after_a_loss(40);
    let mc = MessageCollector::new();
    mc.set_proof_lane(lane.clone());
    let (one, other) = (key(50_000), key(50_001));
    for n in 0..MAX_HELD {
        let asked = ask(&lane, &wrapper(n), &[one], at);
        assert_eq!(asked, Settlement::Unsettled, "FLOOD SETUP: bundle {n}");
    }
    let honest = b"another operation's bundle".to_vec();
    assert!(mc.add_message(1, honest.clone()), "FLOOD SETUP: admitted");
    let waits = ask(&lane, &honest, &[other], at) == Settlement::Unsettled;
    for n in MAX_HELD..MAX_HELD + 8 {
        ask(&lane, &wrapper(n), &[one], at);
    }
    for rank in 2..=RETENTION_WINDOW + 3 {
        mc.prune_after_finalization(rank);
    }
    let held = mc.collect_for_rank(RETENTION_WINDOW + 4).contains(&honest);
    assert!(
        held || !waits,
        "FLOODED OUT: {MAX_HELD} bundles around one operation, and another's leaves before it may \
         ride"
    );
    assert!(
        !waits || lane.waiting() <= MAX_HELD,
        "WAITING UNBOUNDED: {}",
        lane.waiting()
    );
}

/// An operation waits once, whichever bundle carries it: sent again in
/// another it waits for the margin of its first. Fails with "WRAPPED AGAIN"
/// when the wait is the bundle's.
#[test]
fn an_operation_in_another_bundle_waits_as_in_its_first() {
    let lane = GlobalProofLane::new(41, false);
    let (operation, queued) = (key(50_000), Instant::now());
    let (first, second) = (wrapper(1), wrapper(2));
    let job = counting(&Arc::default(), LaneVerdict::Busy);
    lane.offer(digest(&first), 30, vec![operation], job, Sender::Other);
    let t = Duration::from_secs(10);
    let settled = queued + t;
    assert_eq!(
        ask(&lane, &first, &[operation], settled),
        Settlement::Unsettled,
        "WRAP SETUP: its first bundle waits"
    );
    assert_eq!(
        ask(&lane, &second, &[operation], settled + t / 2),
        Settlement::Unsettled,
        "WRAPPED AGAIN: a second bundle rode inside the margin of its operation"
    );
    let over = queued + (t + Duration::from_secs(1)) * SETTLE_MARGIN;
    for bundle in [&first, &second] {
        assert_eq!(
            ask(&lane, bundle, &[operation], over),
            Settlement::Settled,
            "WRAPPED AGAIN: a second bundle renewed the wait"
        );
    }
}

/// As many different verified operations as the set keeps fill it, each at
/// the cost of its own proof: another operation's bundle then rides at once,
/// as before the set was. Fails with "WORSE THAN NO WAIT" when it waits
/// without a place: it ages out before it may ride.
#[test]
fn a_bundle_others_leave_no_room_rides_at_once() {
    let (lane, at) = lane_after_a_loss(42);
    for n in 0..MAX_HELD {
        let operation = key(50_000 + n as u16);
        let asked = ask(&lane, &wrapper(n), &[operation], at);
        assert_eq!(asked, Settlement::Unsettled, "FULL SETUP: bundle {n}");
    }
    let late = b"one more operation's bundle";
    assert_eq!(
        ask(&lane, late, &[key(60_000)], at),
        Settlement::Settled,
        "WORSE THAN NO WAIT: unkept, and not let ride"
    );
    let first = digest(&wrapper(0));
    assert!(lane.retains_digest(&first), "PUSHED OUT: an older one");
}

/// Large bundles of one operation fill the kept bytes: they make room for
/// another operation's. Fails with "BYTES FLOODED OUT" when only the count
/// gives way.
#[test]
fn large_bundles_around_one_operation_give_way() {
    let (lane, at) = lane_after_a_loss(43);
    let size = MAX_HELD_BYTES / 4;
    for n in 0..4u16 {
        let asked = lane.settlement_of(&key(40_000 + n), size, &[key(50_000)], at);
        assert_eq!(asked, Settlement::Unsettled, "BYTES SETUP: bundle {n}");
    }
    let other = key(40_100);
    let asked = lane.settlement_of(&other, size, &[key(50_001)], at);
    let kept = (0..4u16).map(|n| lane.retains_digest(&key(40_000 + n)));
    assert_eq!(
        (asked, lane.retains_digest(&other), kept.collect()),
        (Settlement::Unsettled, true, vec![true, true, true, false]),
        "BYTES FLOODED OUT: the newest of the operation with most gives way"
    );
}

/// Bundles around one operation, more than the lane keeps stamps of, leave
/// another's stamp: only a verified operation makes one. Fails with "STAMP
/// PER BUNDLE" when each bundle does, as anyone could then renew a wait.
#[test]
fn bundles_around_one_operation_take_one_stamp() {
    let (lane, at) = lane_after_a_loss(44);
    let (one, other) = (key(50_000), key(50_001));
    ask(&lane, b"another operation's bundle", &[other], at);
    lane.note_ended(b"another operation's bundle", false);
    let stamp = lane.stamp_of(&other);
    assert!(stamp.is_some(), "STAMP SETUP");
    for n in 0..=SETTLE_ENTRIES {
        ask(&lane, &wrapper(n), &[one], at);
    }
    assert_eq!(
        lane.stamp_of(&other),
        stamp,
        "STAMP PER BUNDLE: bundles of one operation pushed out another's stamp"
    );
}

/// The bundles kept for their margin are bounded in number and bytes, and
/// later ones push none out. Fails with "WAITING UNBOUNDED" without a bound.
#[test]
fn bundles_kept_for_their_margin_are_bounded() {
    let hold_back = |lane: &Arc<GlobalProofLane>, raw: &[u8]| {
        let queued = Instant::now();
        let at = queued + Duration::from_secs(10);
        lane.stamp_at(digest(raw), queued, Some(at));
        let asked = ask(lane, raw, &[digest(raw)], at);
        assert_eq!(asked, Settlement::Unsettled);
    };
    let lane = GlobalProofLane::new(24, false);
    let raws: Vec<Vec<u8>> = (0..=MAX_HELD as u32)
        .map(|n| n.to_be_bytes().to_vec())
        .collect();
    for raw in &raws {
        hold_back(&lane, raw);
    }
    let kept: Vec<bool> = raws.iter().map(|raw| lane.retains(raw)).collect();
    assert!(kept[..MAX_HELD].iter().all(|kept| *kept), "PUSHED OUT");
    assert!(!kept[MAX_HELD], "WAITING UNBOUNDED: more than {MAX_HELD}");
    // One that leaves the collector makes room.
    lane.note_ended(&raws[0], false);
    hold_back(&lane, &raws[MAX_HELD]);
    assert!(lane.retains(&raws[MAX_HELD]), "NO ROOM after one left");

    let lane = GlobalProofLane::new(25, false);
    let large = [1u8, 2].map(|n| vec![n; MAX_HELD_BYTES / 2 + 1]);
    for raw in &large {
        hold_back(&lane, raw);
    }
    assert!(lane.retains(&large[0]) && lane.retains(&large[0]));
    assert!(
        !lane.retains(&large[1]),
        "WAITING UNBOUNDED: more than {MAX_HELD_BYTES} bytes"
    );
    lane.note_ended(&large[0], true);
    hold_back(&lane, &large[1]);
    assert!(lane.retains(&large[1]), "NO ROOM after one was carried");
}

/// Verdicts of other digests, held back after a loss too, do not push out
/// the stamp of one kept here. Fails with "WAIT RENEWED" when they do: its
/// margin would start again with each such flood.
#[test]
fn a_flood_of_verdicts_renews_no_wait() {
    let lane = GlobalProofLane::new(26, false);
    flood(&lane, 0, SETTLE_ENTRIES + MAX_PENDING + 8);
    let at = Instant::now() + Duration::from_secs(10);
    let (waiting, held) = (key(60_000), key(60_001));
    assert_eq!(lane.settlement(&waiting, at), Settlement::Unsettled);
    lane.hold_at(held, Class::O, 10, at);
    assert_eq!(lane.settlement(&held, at), Settlement::Unsettled);
    let stamps = [waiting, held].map(|d| lane.stamp_of(&d));
    assert!(stamps.iter().all(Option::is_some), "RENEW SETUP: stamped");
    for n in 0..=SETTLE_ENTRIES as u16 {
        lane.settlement(&key(20_000 + n), at);
    }
    let last = key(20_000 + SETTLE_ENTRIES as u16);
    assert!(lane.stamp_of(&last).is_some(), "RENEW SETUP: stamped");
    assert_eq!(
        [waiting, held].map(|d| lane.stamp_of(&d)),
        stamps,
        "WAIT RENEWED: other verdicts pushed out the stamp of a kept digest"
    );
}

/// A digest never offered here rides at once while the lane forgot no first
/// offer, and again once the last one it forgot is older than
/// [`HELD_LIMIT`]; a flood that goes on holds it no longer than that.
#[test]
fn an_unknown_digest_waits_only_after_a_lost_offer() {
    let lane = GlobalProofLane::new(20, false);
    let now = Instant::now();
    assert_eq!(
        lane.settlement(&key(60_001), now),
        Settlement::Settled,
        "NO LOSS: it rides"
    );
    flood(&lane, 0, SETTLE_ENTRIES + MAX_PENDING + 8);
    let later = Instant::now();
    assert_eq!(
        lane.settlement(&key(60_002), later + HELD_LIMIT),
        Settlement::Settled,
        "OLD LOSS HELD: it rides once the lost offers are old"
    );
    let at = later + HELD_LIMIT / 2;
    assert_eq!(
        lane.settlement(&key(60_003), at),
        Settlement::Unsettled,
        "FLOODED OUT RODE: an unknown digest rode right after a loss"
    );
    flood(&lane, 30_000, SETTLE_ENTRIES + MAX_PENDING);
    assert_eq!(
        lane.settlement(&key(60_003), at + HELD_LIMIT),
        Settlement::Settled,
        "FLOOD HELD FOREVER: a later flood moved its margin"
    );
}

/// Full lane tables say so, once each however many entries they drop.
/// Fails with "SILENT DROPS" without the line.
#[test]
fn a_full_lane_table_logs_one_line() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _guard = logs.install();
    let lane = GlobalProofLane::new(21, false);
    flood(&lane, 0, SETTLE_ENTRIES + MAX_PENDING + 64);
    let lines = logs.lines_with("GLOBAL proof lane first offers");
    assert_eq!(
        lines.len(),
        1,
        "SILENT DROPS: a full table logs one bounded line: {lines:?}"
    );
    assert!(
        lines[0].contains("limit=4096") && lines[0].contains("check="),
        "SILENT DROPS: the line names the size and what to check: {lines:?}"
    );
}

/// T17: busy waits that end, at any verdict, log no line per entry; the
/// summary carries their count, longest wait and most busy turns. Fails
/// with "PER-ENTRY LINE" when each logs its own line.
#[test]
fn ended_busy_waits_log_only_in_the_summary() {
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _guard = logs.install();
    let lane = GlobalProofLane::new(17, false);
    let entries = 8u16;
    for n in 0..entries {
        let turns = Arc::new(AtomicUsize::new(0));
        let busy_then_rejected: LaneJob = Arc::new(move || {
            if turns.fetch_add(1, Ordering::SeqCst) == 0 {
                LaneVerdict::Busy
            } else {
                LaneVerdict::Rejected
            }
        });
        lane.offer(key(n), 10, vec![key(n)], busy_then_rejected, Sender::Other);
    }
    let mut ran = 0;
    while ran < 100 && lane.run_one() {
        ran += 1;
    }
    assert_eq!(
        ran,
        2 * entries as usize,
        "T17 SETUP: a busy turn, then a verdict each"
    );
    assert_eq!(
        lane.stats().busy_ended,
        entries as usize,
        "T17: every ended wait counted"
    );
    assert_eq!(
        logs.lines_with("busy wait ended"),
        Vec::<String>::new(),
        "PER-ENTRY LINE: an ended busy wait logged its own line"
    );
    {
        let mut state = lane.lock();
        lane.summarize(&mut state, Instant::now() + SUMMARY_INTERVAL * 2);
    }
    let summary = logs.lines_with("GLOBAL proof lane summary");
    assert_eq!(summary.len(), 1, "T17: one summary");
    for field in ["busy_ended=8", "busy_turns_max=1", "busy_wait_max_secs="] {
        assert!(
            summary[0].contains(field),
            "T17: the summary carries {field}"
        );
    }
}
