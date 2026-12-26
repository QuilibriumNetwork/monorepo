//! Held storage epoch proofs ride in turn: a proof a proposal passed over
//! rides the next one ahead of newer proofs due at the same frame, a proof
//! whose window ends within an epoch outlives the retention window, and
//! what is dropped or refused is counted once in bounded lines.

use super::seat_density_tests::{collector, member, peer, seat, send, settling, sized, EPOCH, LEN};
use super::*;
use crate::outage::test_logs::CapturedLogs;
use quil_execution::global_intrinsic::storage_epoch_proof::SeatProof;
use quil_execution::global_intrinsic::storage_seat::settlement_window;

/// The messages a proposal of `frame` at `rank` takes, within a GLOBAL
/// proposal's 12 MiB.
fn propose(mc: &MessageCollector, rank: u64, frame: u64) -> Vec<Vec<u8>> {
    propose_within(mc, rank, frame, 12 << 20)
}

/// As `propose`, within `max_bytes`.
fn propose_within(mc: &MessageCollector, rank: u64, frame: u64, max_bytes: usize) -> Vec<Vec<u8>> {
    mc.snapshot_for_proposal(rank, max_bytes, 10_000, Some(frame), &[])
        .unwrap()
        .into_iter()
        .map(|(data, _)| data)
        .collect()
}

/// Members' own first proofs from id `*next` on, until the share refuses
/// one.
fn fill_with_firsts(mc: &MessageCollector, next: &mut u32) {
    loop {
        let id = *next;
        *next += 1;
        if send(mc, id, &settling(id, 1)) != SubmitOutcome::Accepted {
            return;
        }
    }
}

/// The value of `name` in a log line, 0 if absent.
fn field(line: &str, name: &str) -> u64 {
    line.split_whitespace()
        .find_map(|part| part.strip_prefix(&format!("{name}=")))
        .and_then(|value| value.trim_matches('"').parse().ok())
        .unwrap_or(0)
}

/// A share-full line's detail naming no seat and no refused proof.
fn no_detail() -> ShareFullDetail {
    ShareFullDetail {
        seat: String::new(),
        refused_held: (0, 0),
    }
}

/// `line` holds `name` with the text `value`.
fn has(line: &str, name: &str, value: &str) -> bool {
    line.split_whitespace()
        .filter_map(|part| part.strip_prefix(&format!("{name}=")))
        .any(|found| found.trim_matches('"') == value)
}

/// A member's proof not its first, passed over by a proposal while
/// members' first proofs filled its storage proof budget, rides this
/// node's next proposal ahead of first proofs that arrived since: each
/// frame's room went to newer firsts, and it aged out though it was
/// accepted.
#[test]
fn a_proof_a_proposal_passed_over_rides_the_next_one() {
    let mc = collector();
    let start = settlement_window(EPOCH).0;
    assert_eq!(send(&mc, 700, &settling(700, 1)), SubmitOutcome::Accepted);
    let later = sized(700, vec![seat(1, true, false)], LEN);
    assert_eq!(send(&mc, 700, &later), SubmitOutcome::Accepted);
    let mut next = 1;
    fill_with_firsts(&mc, &mut next);
    let first = propose(&mc, 1, start + 1);
    assert!(
        !first.is_empty() && !first.contains(&later),
        "members' first proofs ride ahead of member 700's later one in the first proposal"
    );
    // The frame finalizes; members' new first proofs fill the room it freed.
    mc.mark_finalized(&first);
    fill_with_firsts(&mc, &mut next);
    let second = propose(&mc, 1, start + 5);
    eprintln!(
        "REACH held-seal passed first={} second={} members={}",
        first.len(),
        second.len(),
        next - 1
    );
    assert!(
        second.contains(&later),
        "passed_over_rides: a proof the proposal of frame {} passed over waited behind {} newer first proofs in the next",
        start + 1,
        second.len()
    );
}

/// The ranks `1..=last` finalized at frames from `start` on.
fn finalize(mc: &MessageCollector, start: u64, last: u64) {
    for rank in 2..=last {
        mc.note_finalized_frame(start + rank);
        mc.prune_after_finalization(rank);
    }
}

/// A held proof whose window is open stays past `RETENTION_WINDOW`
/// finalized frames and rides the next proposal; one with no known window
/// still ages out.
#[test]
fn a_held_proof_with_an_open_window_outlives_the_retention_window() {
    let mc = collector();
    let start = settlement_window(EPOCH).0;
    let open = settling(1, 1);
    assert_eq!(send(&mc, 1, &open), SubmitOutcome::Accepted);
    let unknown = sized(2, Vec::new(), LEN);
    assert_eq!(send(&mc, 2, &unknown), SubmitOutcome::Accepted);
    let last = RETENTION_WINDOW + 3;
    finalize(&mc, start, last);
    let taken = propose(&mc, last + 1, start + last + 1);
    eprintln!(
        "REACH held-seal retention taken={} aged={}",
        taken.len(),
        mc.seals_aged_out()
    );
    assert!(
        taken.contains(&open),
        "retention_carry: a proof due after frame {} left after {} finalized frames",
        start + last,
        last - 1
    );
    assert!(
        !taken.contains(&unknown),
        "unknown_aged: a proof with no known window outlived the retention window"
    );
    assert_eq!(mc.seals_aged_out(), 1, "unknown_aged: aged-out count");
}

/// Proofs carried past the retention window keep their turn: the older
/// rides first.
#[test]
fn carried_proofs_keep_their_turn() {
    let mc = collector();
    let start = settlement_window(EPOCH).0;
    // One fits a proposal's bytes, two do not. This node's own: only a
    // proof vouched for is carried.
    let len = 1_000_000;
    let older = sized(101, vec![seat(0, true, false)], len);
    let newer = sized(102, vec![seat(0, true, false)], len);
    for (rank, proof) in [(1, &older), (2, &newer)] {
        assert_eq!(
            mc.add_message_outcome(rank, proof.clone()),
            SubmitOutcome::Accepted
        );
    }
    let last = RETENTION_WINDOW + 3;
    finalize(&mc, start, last);
    let taken = propose_within(&mc, last + 1, start + last + 1, len * 3 / 2);
    eprintln!("REACH held-seal carried_order taken={}", taken.len());
    assert!(
        !taken.is_empty(),
        "retention_carry: both proofs aged out with their windows open"
    );
    assert!(
        taken.contains(&older) && !taken.contains(&newer),
        "carried_order: the frame took the newer of two carried proofs"
    );
}

/// A share full of held storage epoch proofs refuses and accepts in turn,
/// as each frame frees room the next submits fill: its lines count every
/// refusal once, by share, in at most one line per interval.
#[test]
fn share_full_lines_count_every_refusal_once() {
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = MessageCollector::new();
    let state = || ShareFullState {
        rank: 1,
        share: Share::Seals,
        unreserved: (0, 0),
        handoff: (0, 0),
        fill: Fill::default(),
        capacity: (0, 0),
        other_capacity: (0, 0),
        seals: Seals::default(),
        member: None,
        capacity_sender: None,
        sender: None,
        unverified: (0, 0),
        unverified_why: UnverifiedWhy::default(),
        unverified_sender: None,
    };
    let t0 = Instant::now();
    let mut refused = 0u64;
    let stretches = [(0, 5, 7), (RANK_FULL_LOG_EVERY.as_secs() + 10, 3, 4)];
    for (at, turns, each) in stretches {
        for turn in 0..turns {
            let now = t0 + Duration::from_secs(at + turn * 5);
            for _ in 0..each {
                mc.note_share_full(now, state(), no_detail);
                refused += 1;
            }
            mc.note_share_accepting(now + Duration::from_secs(1), 1);
        }
    }
    mc.note_share_accepting(t0 + 4 * RANK_FULL_LOG_EVERY, 1);
    let refusing = logs.lines_with("refusing submits over their class share");
    let ended = logs.lines_with("refusals over class shares ended");
    let counted: u64 = refusing
        .iter()
        .chain(&ended)
        .map(|line| field(line, "seal_refused"))
        .sum();
    eprintln!(
        "REACH held-seal share_full refused={refused} counted={counted} lines={}+{}",
        refusing.len(),
        ended.len()
    );
    assert_eq!(
        counted, refused,
        "share_full_counts: the lines counted {counted} of {refused} refusals by share: {refusing:?} {ended:?}"
    );
    assert_eq!(
        refusing.len(),
        2,
        "share_full_bound: refusals over two intervals logged {refusing:?}"
    );
    assert_eq!(ended.len(), 1, "share_full_end: {ended:?}");
    assert_eq!(field(&ended[0], "refused_total"), refused, "{}", ended[0]);
}

/// A share-full line names the refused proof's share and first seat, and
/// the held proofs a GLOBAL proposal refused for good that were sent again,
/// here one a relay delivered: it has the room no prover's proof needs.
#[test]
fn a_share_full_line_names_the_seat_its_share_and_refused_held_bytes() {
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = collector();
    let refused = settling(1, 1);
    let relayed = || mc.add_message_outcome_by(1, refused.clone(), Provenance::Other, b"relay");
    assert_eq!(relayed(), SubmitOutcome::Accepted);
    mc.remove_refused(std::slice::from_ref(&refused), u64::MAX);
    assert_eq!(
        relayed(),
        SubmitOutcome::Accepted,
        "removed, its seat takes it again"
    );
    let mut next = 2;
    fill_with_firsts(&mc, &mut next);
    let last = next - 1;
    let lines = logs.lines_with("refusing submits over their class share");
    eprintln!("REACH share_full detail lines={}", lines.len());
    let [line] = lines.as_slice() else {
        panic!("share_full_line: one line expected, got {lines:?}");
    };
    let seat = format!(
        "{}/{}/{EPOCH}/settle",
        hex::encode(last.to_be_bytes()),
        "00000000"
    );
    assert!(
        has(line, "latest_share", "seals"),
        "share_full_share: {line}"
    );
    assert!(
        has(line, "latest_seat", &seat),
        "share_full_seat {seat}: {line}"
    );
    assert_eq!(
        (
            field(line, "refused_held_pending"),
            field(line, "refused_held_bytes")
        ),
        (1, refused.len() as u64),
        "share_full_refused_held: {line}"
    );
}

/// Proofs dropped without riding a frame are summarized in one line that
/// names, for one a proposal passed over, its rank, window end, how many
/// proposals left it and why; an active prover's proof lost so warns.
#[test]
fn a_dropped_proof_a_proposal_passed_over_is_named_in_the_summary() {
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = collector();
    let end = settlement_window(EPOCH).1;
    let relayed = settling(101, 1);
    assert_eq!(send(&mc, 700, &relayed), SubmitOutcome::Accepted);
    // Members' own first proofs, as many as fit beside it: one more would
    // drop it, not vouched for.
    let firsts = (SEAL_BYTES_HELD / LEN - 1) as u32;
    for id in 1..=firsts {
        assert_eq!(send(&mc, id, &settling(id, 1)), SubmitOutcome::Accepted);
    }
    let taken = propose(&mc, 1, end - 3);
    assert!(!taken.contains(&relayed));
    // No frame carries them; the window ends with the next to finalize.
    mc.note_finalized_frame(end - 1);
    for rank in 2..=RETENTION_WINDOW + 2 {
        mc.prune_after_finalization(rank);
    }
    let lines = logs.lines_with("held storage epoch proofs dropped without riding a frame");
    eprintln!("REACH held-seal drop_line lines={}", lines.len());
    assert_eq!(lines.len(), 1, "drop_line: {lines:?}");
    let line = &lines[0];
    let held = u64::from(firsts) + 1;
    let named = [
        has(line, "latest_drop", "closed"),
        has(line, "latest_skip", "seal_budget"),
        field(line, "latest_passed_by") == 1,
        field(line, "latest_first_passed") == end - 3,
        field(line, "latest_window_end") == end,
        field(line, "latest_rank") == 1,
        // The relayed proof, not vouched for, is not carried past
        // retention: it ages out with its rank.
        field(line, "closed") == held - 1 && field(line, "aged_out") == 1,
        field(line, "passed_over") == held - taken.len() as u64,
    ];
    assert!(
        named.iter().all(|ok| *ok),
        "drop_line_named: {named:?} in {line}"
    );
    assert!(line.contains("WARN"), "drop_line_warns: {line}");
}

/// Member 1's proof settling a seat of `EPOCH + 1`, held with the next
/// frame to finalize `past` frames before its window ends one epoch ahead,
/// through `prunes` finalized ranks: whether a proposal then takes it, and
/// how many held proofs aged out.
fn carried_with_lead(past: u64, prunes: u64) -> (bool, usize) {
    let mc = collector();
    let seat = SeatProof {
        shard_filter: vec![0; 32],
        epoch: EPOCH + 1,
        settles: true,
        ..Default::default()
    };
    let proof = sized(1, vec![seat], LEN);
    assert_eq!(send(&mc, 1, &proof), SubmitOutcome::Accepted);
    let end = settlement_window(EPOCH + 1).1;
    let frame = end - quil_types::consensus::epoch_length_frames() - past;
    mc.note_finalized_frame(frame - 1);
    for rank in 2..2 + prunes {
        mc.prune_after_finalization(rank);
    }
    let taken = propose(&mc, prunes + 2, settlement_window(EPOCH + 1).0);
    let aged = mc.seals_aged_out();
    eprintln!(
        "REACH held-seal lead past={past} prunes={prunes} taken={} aged={aged}",
        taken.len()
    );
    (taken.contains(&proof), aged)
}

/// A held proof whose window ends one epoch past the next frame to
/// finalize, the longest carried lead, is carried past the
/// retention window.
#[test]
fn a_held_proof_due_an_epoch_ahead_is_carried() {
    let (taken, aged) = carried_with_lead(0, RETENTION_WINDOW + 1);
    assert!(
        taken && aged == 0,
        "lead_carried: a proof due one epoch ahead was taken {taken}, aged out {aged}"
    );
}

/// A held proof whose window ends a frame beyond that lead ages out as
/// before, with its rank after `RETENTION_WINDOW` finalized frames.
#[test]
fn a_held_proof_due_beyond_an_epoch_ages_out_as_before() {
    let (held, before) = carried_with_lead(1, RETENTION_WINDOW);
    let (taken, aged) = carried_with_lead(1, RETENTION_WINDOW + 1);
    assert!(
        held && before == 0 && !taken && aged == 1,
        "lead_aged: a proof due beyond the lead was held {held} ({before} aged) within the retention window, then taken {taken} ({aged} aged)"
    );
}

/// After a restart, no frame known, a held proof with a known window ages
/// out with its rank as before.
#[test]
fn a_restarted_collector_ages_held_proofs_out_as_before() {
    let mc = MessageCollector::new();
    mc.set_class_shares();
    mc.set_sender_member(|peer| {
        let id: [u8; 4] = peer.strip_prefix(&b"peer"[..])?.try_into().ok()?;
        let mut member = [0u8; 32];
        member[..4].copy_from_slice(&id);
        Some(member)
    });
    mc.set_seat_claims(|_, _| true);
    let proof = settling(1, 1);
    assert_eq!(
        mc.add_message_outcome_by(1, proof.clone(), Provenance::Prover, &peer(1)),
        SubmitOutcome::Accepted
    );
    for rank in 2..=RETENTION_WINDOW + 2 {
        mc.prune_after_finalization(rank);
    }
    let taken = propose(&mc, RETENTION_WINDOW + 3, settlement_window(EPOCH).0);
    let aged = mc.seals_aged_out();
    eprintln!("REACH held-seal restart taken={} aged={aged}", taken.len());
    assert!(
        !taken.contains(&proof) && aged == 1,
        "restart_aged: with no frame known, a proof with a known window stayed ({aged} aged)"
    );
}

/// Proofs carried from several ranks move to one, which holds no more than
/// a rank: the rest age out, counted.
#[test]
fn the_carried_rank_holds_no_more_than_a_rank() {
    let len = 1 << 20;
    let per_rank = 40u32;
    let mut buffers: HashMap<u64, RankBuffer> = HashMap::new();
    for rank in 1..=2u32 {
        let buffer = buffers
            .entry(u64::from(rank))
            .or_insert_with(RankBuffer::new);
        for i in 0..per_rank {
            let proof = sized(rank * 1_000 + i, vec![seat(0, true, false)], len);
            // Vouched for: only those are carried.
            let mut message = CollectedMessage::new(proof);
            message.vouched = true;
            assert!(matches!(buffer.add(message), AddOutcome::Added));
        }
    }
    let mut drops = SealDrops::default();
    age_ranks(
        &mut buffers,
        3,
        settlement_window(EPOCH).0 + 1,
        &mut drops,
        &mut Vec::new(),
    );
    let kept: usize = buffers.values().map(RankBuffer::len).sum();
    let fits = MAX_BYTES_PER_RANK / len;
    let aged = drops.aged.prover.0;
    eprintln!("REACH held-seal carried_cap kept={kept} aged={aged}");
    assert!(
        buffers.len() == 1 && kept == fits && aged == 2 * per_rank as usize - fits,
        "carried_cap: {} ranks kept {kept} proofs of {}, {aged} aged out",
        buffers.len(),
        2 * per_rank
    );
}

/// A carried proof past its window makes room in a full share for a proof
/// that can still ride.
#[test]
fn a_carried_proof_past_its_window_makes_room() {
    let mc = collector();
    let start = settlement_window(EPOCH).0;
    // As many as the held share takes: one more does not fit.
    let len = 2_500_000;
    let held = SEAL_BYTES_HELD / len;
    for id in 1..=held as u32 {
        let proof = sized(id, vec![seat(0, true, false)], len);
        assert_eq!(send(&mc, id, &proof), SubmitOutcome::Accepted);
    }
    let last = RETENTION_WINDOW + 3;
    finalize(&mc, start, last);
    let seat = SeatProof {
        shard_filter: vec![0; 32],
        epoch: EPOCH + 1,
        settles: true,
        ..Default::default()
    };
    // All carried with their window open: the share is full for a proof
    // due later.
    let early = sized(101, vec![seat.clone()], len);
    let full = mc.add_message_outcome_by(last + 1, early, Provenance::Prover, &peer(101));
    assert_ne!(
        full,
        SubmitOutcome::Accepted,
        "carried_full: the share took a proof due later beside {held} carried proofs due sooner"
    );
    // The frame of their window's end finalizes.
    mc.note_finalized_frame(settlement_window(EPOCH).1);
    let later = sized(100, vec![seat], len);
    let outcome = mc.add_message_outcome_by(last + 1, later, Provenance::Prover, &peer(100));
    eprintln!("REACH held-seal carried_evicted held={held} full={full:?} outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "carried_evicted: a full share kept carried proofs past their window"
    );
}

/// At an equal window end, a member's second proof a proposal passed over
/// rides the next one ahead of another member's only proof, though that
/// one carries more seats per byte.
#[test]
fn a_passed_over_second_rides_ahead_of_another_members_only_proof() {
    let mc = collector();
    let start = settlement_window(EPOCH).0;
    // One fits a proposal's bytes, two do not; both fit one sender's
    // share of held proofs (`SEAL_BYTES_PER_SENDER`).
    let len = 1_000_000;
    let first = sized(1, vec![seat(0, true, false)], len);
    let second = sized(1, vec![seat(1, true, false)], len);
    for proof in [&first, &second] {
        assert_eq!(send(&mc, 1, proof), SubmitOutcome::Accepted);
    }
    let taken = propose_within(&mc, 1, start + 1, len * 3 / 2);
    assert!(taken.contains(&first) && !taken.contains(&second));
    mc.mark_finalized(&taken);
    let only = sized(2, vec![seat(0, true, false), seat(1, true, false)], len);
    assert_eq!(send(&mc, 2, &only), SubmitOutcome::Accepted);
    let next = propose_within(&mc, 1, start + 5, len * 3 / 2);
    eprintln!("REACH held-seal passed_first taken={}", next.len());
    assert!(
        next.contains(&second) && !next.contains(&only),
        "passed_over_rides_first: the next proposal took another member's only proof ahead of a second passed over"
    );
}

/// An active prover's proof that reaches the end of its window held, with
/// no proposal of this node passing it over, warns.
#[test]
fn a_closed_active_provers_proof_warns() {
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = collector();
    assert_eq!(send(&mc, 1, &settling(1, 1)), SubmitOutcome::Accepted);
    mc.note_finalized_frame(settlement_window(EPOCH).1 - 1);
    for rank in 2..=RETENTION_WINDOW + 2 {
        mc.prune_after_finalization(rank);
    }
    let lines = logs.lines_with("held storage epoch proofs dropped without riding a frame");
    eprintln!("REACH held-seal closed_warns lines={}", lines.len());
    assert_eq!(lines.len(), 1, "closed_lines: {lines:?}");
    let line = &lines[0];
    assert!(
        field(line, "closed") == 1 && field(line, "passed_over") == 0,
        "closed_counts: {line}"
    );
    assert!(line.contains("WARN"), "closed_warns: {line}");
}

/// A refusal over a class share a whole interval after the last, with no
/// submit accepted in between, ends that episode and begins another.
#[test]
fn a_refusal_after_a_quiet_interval_begins_an_episode() {
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    let mc = MessageCollector::new();
    let state = || ShareFullState {
        rank: 1,
        share: Share::Seals,
        unreserved: (0, 0),
        handoff: (0, 0),
        fill: Fill::default(),
        capacity: (0, 0),
        other_capacity: (0, 0),
        seals: Seals::default(),
        member: None,
        capacity_sender: None,
        sender: None,
        unverified: (0, 0),
        unverified_why: UnverifiedWhy::default(),
        unverified_sender: None,
    };
    let t0 = Instant::now();
    for _ in 0..3 {
        mc.note_share_full(t0, state(), no_detail);
    }
    let later = t0 + RANK_FULL_LOG_EVERY + Duration::from_secs(5);
    for _ in 0..2 {
        mc.note_share_full(later, state(), no_detail);
    }
    mc.note_share_accepting(later + 2 * RANK_FULL_LOG_EVERY, 1);
    let refusing = logs.lines_with("refusing submits over their class share");
    let ended = logs.lines_with("refusals over class shares ended");
    eprintln!(
        "REACH held-seal quiet_episode lines={}+{}",
        refusing.len(),
        ended.len()
    );
    let totals: Vec<u64> = ended.iter().map(|l| field(l, "refused_total")).collect();
    assert_eq!(totals, [3, 2], "quiet_episode: {ended:?}");
    assert!(
        refusing.len() == 2 && field(&refusing[1], "for_secs") == 0,
        "quiet_episode_start: {refusing:?}"
    );
}

/// The refused keys a share-full line reads are bounded: past
/// [`REFUSED_KEYS_KEPT`] the oldest is forgotten first, a key noted again
/// takes no second place, and the set and its order name the same keys.
#[test]
fn refused_keys_forget_the_oldest_past_their_bound() {
    let key = |i: usize| -> [u8; 32] {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&(i as u64).to_be_bytes());
        key
    };
    let mut refused = RefusedKeys::default();
    for i in 0..REFUSED_KEYS_KEPT {
        refused.note(key(i), 0);
    }
    refused.note(key(0), 0);
    assert_eq!(refused.order.len(), REFUSED_KEYS_KEPT, "a key noted again");
    refused.note(key(REFUSED_KEYS_KEPT), 0);
    assert_eq!(
        (refused.keys.len(), refused.order.len()),
        (REFUSED_KEYS_KEPT, REFUSED_KEYS_KEPT),
        "REFUSED-BOUND: the refused keys outgrew their bound"
    );
    assert!(
        !refused.keys.contains_key(&key(0)),
        "the oldest is forgotten"
    );
    assert!(
        refused.keys.contains_key(&key(1)) && refused.keys.contains_key(&key(REFUSED_KEYS_KEPT))
    );
    assert_eq!(refused.order.front(), Some(&key(1)));
    assert!(
        refused
            .order
            .iter()
            .all(|key| refused.keys.contains_key(key)),
        "the set and its order name the same keys"
    );
}

/// What `mc` holds, as (rank, arrival, key), once its counts of it are
/// checked exact: each rank's bytes, keys and storage epoch proof counts
/// are those of the messages it holds.
fn held_exactly(mc: &MessageCollector) -> Vec<(u64, u64, [u8; 32])> {
    fn counts(shares: &Shares) -> String {
        let counts = |shares: &SealShares| {
            let mut senders: Vec<_> = shares.senders.iter().collect();
            senders.sort();
            let mut seats: Vec<_> = shares.seats.keys().collect();
            seats.sort();
            let mut keys: Vec<_> = shares.keys.iter().collect();
            keys.sort();
            format!(
                "{:?}",
                (shares.seals, shares.oversize, senders, seats, keys)
            )
        };
        let ends = [true, false].map(|prover| {
            let every = shares.seal_ends.ended(prover, u64::MAX);
            every.collect::<Vec<_>>()
        });
        format!(
            "{} refused {} ends {ends:?}",
            counts(&shares.seals),
            counts(&shares.refused)
        )
    }
    let mut held = Vec::new();
    for (&rank, buffer) in mc.buffers.read().unwrap().iter() {
        let (mut shares, mut bytes) = (Shares::default(), 0);
        for (arrival, message) in buffer.iter() {
            shares.add(message);
            shares.seal_ends.add(arrival, message);
            bytes += message.data.len();
            assert_eq!(buffer.seen.get(&message.hash), Some(&arrival));
            held.push((rank, arrival, message.hash));
        }
        assert_eq!(
            buffer.seen.len(),
            buffer.len(),
            "REFUSED-HELD-COUNTS: keys at rank {rank}"
        );
        assert_eq!(
            buffer.bytes, bytes,
            "REFUSED-HELD-COUNTS: bytes at rank {rank}"
        );
        assert_eq!(
            counts(&buffer.shares),
            counts(&shares),
            "REFUSED-HELD-COUNTS: shares at rank {rank}"
        );
    }
    held.sort();
    held
}

/// `mc` holds `bytes`.
fn holds(mc: &MessageCollector, bytes: &[u8]) -> bool {
    let key = message_key(bytes);
    mc.buffers
        .read()
        .unwrap()
        .values()
        .any(|b| b.contains(&key))
}

/// Member 1's settlement of its seat on shard 0, `len` bytes long.
fn seat0(len: usize) -> Vec<u8> {
    sized(1, vec![seat(0, true, false)], len)
}

/// Member 1's `bytes`, held, refused by a proposal and held again, as a
/// resend or a replay is.
fn held_again(mc: &MessageCollector, bytes: &Vec<u8>) {
    assert_eq!(send(mc, 1, bytes), SubmitOutcome::Accepted);
    assert_eq!(mc.remove_refused(std::slice::from_ref(bytes), u64::MAX), 1);
    assert_eq!(
        send(mc, 1, bytes),
        SubmitOutcome::Accepted,
        "a refused proof sent again is held again"
    );
}

/// A refused proof held again gives its seats to its sender's next proof of
/// them, at its rank or another, over a frame's seal budget or not: holding
/// them, a replay anyone can send kept the corrected proof out until a
/// proposal of this archive judged the replay.
#[test]
fn a_refused_proof_held_again_gives_its_seats_to_its_senders_next() {
    let over = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME + 1;
    for (rank, len) in [(1, LEN), (2, LEN), (1, over)] {
        let mc = collector();
        let new = seat0(len + 1);
        held_again(&mc, &seat0(len));
        assert_eq!(
            mc.add_message_outcome_by(rank, new.clone(), Provenance::Prover, &peer(1)),
            SubmitOutcome::Accepted,
            "REFUSED-HELD-SEAT: a refused proof held again kept its sender's corrected proof of {len} bytes out at rank {rank}"
        );
        let held = held_exactly(&mc);
        assert_eq!(held.len(), 1, "REFUSED-HELD-LEFT: the refused proof stayed");
        assert_eq!((held[0].0, held[0].2), (rank, message_key(&new)));
        assert_eq!(
            mc.buffers.read().unwrap().len(),
            1,
            "REFUSED-HELD-EMPTY: the rank the refused proof left stayed, empty"
        );
    }
    // Two refused proofs of a seat each, replaced by one of both.
    let mc = collector();
    for shard in 0..2 {
        held_again(&mc, &sized(1, vec![seat(shard, true, false)], LEN));
    }
    assert_eq!(
        send(&mc, 1, &settling(1, 2)),
        SubmitOutcome::Accepted,
        "REFUSED-HELD-SEATS: two refused proofs held again kept the proof of both seats out"
    );
    assert_eq!(held_exactly(&mc).len(), 1);
}

/// A prover's copy of a proof another sender delivered takes the seat of
/// that prover's refused proof held again, as a plain submit does.
#[test]
fn a_promoted_proof_takes_the_seat_of_its_senders_refused_one() {
    let mc = collector();
    let new = seat0(LEN - 1);
    held_again(&mc, &seat0(LEN));
    assert_eq!(
        mc.add_message_outcome_by(1, new.clone(), Provenance::Other, b"relay"),
        SubmitOutcome::Accepted
    );
    assert_eq!(
        send(&mc, 1, &new),
        SubmitOutcome::Duplicate,
        "REFUSED-HELD-PROMOTE: a refused proof held again kept its sender's copy of a relayed proof out of the provers' share"
    );
    assert_eq!(held_exactly(&mc).len(), 1, "the refused proof stayed");
    let seals = Seals::held(&mc.buffers.read().unwrap());
    assert_eq!((seals.prover.0, seals.other.0), (1, 0));
}

/// A proof another check refuses takes no refused proof's place: that one
/// stays held where it was, and every count with it.
#[test]
fn a_replacement_another_check_refuses_leaves_the_refused_proof_held() {
    let full = |share| SubmitOutcome::Filtered(Refusal::ShareFull(share));
    let old = seat0(LEN);

    // The provers' share, with less room than the larger proof needs.
    let mc = collector();
    held_again(&mc, &old);
    for id in 2..=(SEAL_BYTES_HELD / LEN) as u32 {
        assert_eq!(send(&mc, id, &settling(id, 1)), SubmitOutcome::Accepted);
    }
    assert!(holds(&mc, &old), "premise: the share has room for it");
    let before = held_exactly(&mc);
    let large = seat0(2 * LEN);
    assert_eq!(
        send(&mc, 1, &large),
        full(Share::Seals),
        "REFUSED-HELD-SHARE: the refused proof's seat, not the full share, refused its replacement"
    );
    assert_eq!(
        held_exactly(&mc),
        before,
        "REFUSED-HELD-KEPT: a proof refused for the provers' share took the refused proof's place"
    );
    // The same for the prover's copy of a proof a relay delivered.
    assert_eq!(
        mc.add_message_outcome_by(1, large.clone(), Provenance::Other, b"relay"),
        SubmitOutcome::Accepted
    );
    assert!(holds(&mc, &old), "premise: a relay's share is another");
    let before = held_exactly(&mc);
    assert_eq!(send(&mc, 1, &large), full(Share::Seals));
    assert_eq!(
        held_exactly(&mc),
        before,
        "REFUSED-HELD-PROMOTE-KEPT: a copy refused for the provers' share took the refused proof's place"
    );

    // Its sender's share, with another seat's proof held beside it.
    let mc = collector();
    held_again(&mc, &old);
    let beside = sized(1, vec![seat(1, true, false)], LEN);
    assert_eq!(send(&mc, 1, &beside), SubmitOutcome::Accepted);
    let before = held_exactly(&mc);
    assert_eq!(
        send(&mc, 1, &seat0(SEAL_BYTES_PER_SENDER - LEN + 1)),
        full(Share::Sender)
    );
    assert_eq!(
        held_exactly(&mc),
        before,
        "REFUSED-HELD-SENDER-KEPT: a proof refused for its sender's share took the refused proof's place"
    );
    // A proof of both seats: no proposal refused the one beside.
    assert_eq!(
        send(&mc, 1, &settling(1, 2)),
        full(Share::Sender),
        "REFUSED-HELD-BESIDE: a proof took the place of one no proposal refused"
    );
    assert_eq!(held_exactly(&mc), before);

    // Its rank, another than the refused proof's.
    let mut filled = RankBuffer::new();
    filled.bytes = MAX_BYTES_PER_RANK;
    mc.buffers.write().unwrap().insert(2, filled);
    assert_eq!(
        mc.add_message_outcome_by(2, seat0(LEN - 1), Provenance::Prover, &peer(1)),
        SubmitOutcome::Filtered(Refusal::RankFull),
        "REFUSED-HELD-RANK: the refused proof's seat, not the full rank, refused its replacement"
    );
    mc.buffers.write().unwrap().remove(&2);
    assert_eq!(
        held_exactly(&mc),
        before,
        "REFUSED-HELD-RANK-KEPT: a proof its full rank refused took the refused proof's place"
    );
}

/// Only its own sender's proof takes a refused proof's place, and one a
/// proposal refused takes none: two refused proofs of a seat sent in turn
/// do not trade it.
#[test]
fn a_refused_proof_yields_to_its_senders_unrefused_proof_alone() {
    let mc = collector();
    let old = seat0(LEN);
    held_again(&mc, &old);
    assert_eq!(
        send(&mc, 2, &seat0(LEN - 1)),
        SubmitOutcome::Accepted,
        "another sender's proof has a share of its own"
    );
    assert!(
        holds(&mc, &old),
        "REFUSED-HELD-OTHERS: another sender's proof took the refused proof's place"
    );
    let before = held_exactly(&mc);
    let refused = seat0(LEN - 2);
    assert_eq!(
        mc.remove_refused(std::slice::from_ref(&refused), u64::MAX),
        0
    );
    assert_eq!(
        send(&mc, 1, &refused),
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
        "REFUSED-HELD-TRADE: a refused proof took another refused proof's place"
    );
    assert_eq!(held_exactly(&mc), before);
    assert_eq!(
        send(&mc, 1, &seat0(LEN - 3)),
        SubmitOutcome::Accepted,
        "REFUSED-HELD-OWN: its sender's unrefused proof was kept out"
    );
    assert!(!holds(&mc, &old));
    assert_eq!(held_exactly(&mc).len(), 2);
}

/// The active provers' and others' held proofs stay within every cap, the
/// refused ones counted: the bound on what the collector keeps in memory.
fn within_caps(mc: &MessageCollector) {
    held_exactly(mc);
    let buffers = mc.buffers.read().unwrap();
    let (mut prover, mut other, mut oversize) = ((0, 0), (0, 0), 0);
    let mut senders: HashMap<[u8; 32], (usize, usize)> = HashMap::new();
    for message in buffers.values().flat_map(|b| b.messages.values()) {
        let sender = senders.entry(message.sender.unwrap_or_default());
        let share = if message.prover {
            &mut prover
        } else {
            &mut other
        };
        for held in [share, sender.or_default()] {
            held.0 += 1;
            held.1 += message.data.len();
        }
        oversize += usize::from(message.takes_seal_place());
    }
    assert!(
        prover.0 <= SEALS_HELD && prover.1 <= SEAL_BYTES_HELD,
        "REFUSED-BOUND: provers hold {prover:?}"
    );
    assert!(
        other.0 <= OTHER_SEALS_HELD && other.1 <= OTHER_SEAL_BYTES_HELD,
        "REFUSED-BOUND: others hold {other:?}"
    );
    assert!(oversize <= 1, "REFUSED-BOUND: {oversize} oversize places");
    for held in senders.values() {
        assert!(
            held.0 == 1 || (held.0 <= SEALS_PER_SENDER && held.1 <= SEAL_BYTES_PER_SENDER),
            "REFUSED-BOUND: a sender holds {held:?}"
        );
    }
}

/// Sender `id`'s `bytes`, refused for good by a proposal and sent again by
/// `provenance`; what the collector answers.
fn refused_again(
    mc: &MessageCollector,
    id: u32,
    provenance: Provenance,
    bytes: &Vec<u8>,
) -> SubmitOutcome {
    mc.remove_refused(std::slice::from_ref(bytes), u64::MAX);
    mc.add_message_outcome_by(1, bytes.clone(), provenance, &peer(id))
}

/// How a proof reaches the provers' share: sent by its prover, or held as a
/// relay's and then moved there by its prover's own copy.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reaches {
    Submitted,
    Promoted,
}

/// Member `id`'s unrefused `bytes` join the provers' share by `way`, and
/// every cap holds with them.
fn joins(mc: &MessageCollector, id: u32, bytes: &[u8], way: Reaches, name: &str) {
    let mut expected = SubmitOutcome::Accepted;
    if way == Reaches::Promoted {
        let relayed = mc.add_message_outcome_by(1, bytes.to_vec(), Provenance::Other, b"the relay");
        assert_eq!(relayed, SubmitOutcome::Accepted, "premise: a relay's copy");
        expected = SubmitOutcome::Duplicate;
    }
    assert_eq!(
        send(mc, id, bytes),
        expected,
        "{name}: refused proofs kept a good one out, {way:?}"
    );
    let key = message_key(bytes);
    let prover = mc
        .buffers
        .read()
        .unwrap()
        .values()
        .find_map(|b| b.held_prover(&key));
    assert_eq!(prover, Some(true), "{name}: {way:?}");
    within_caps(mc);
}

const WAYS: [Reaches; 2] = [Reaches::Submitted, Reaches::Promoted];

/// A sender's refused proofs, at its share's count, leave room for its next
/// proof of another seat; only as many leave as it needs.
#[test]
fn refused_proofs_yield_their_senders_count() {
    for way in WAYS {
        let mc = collector();
        for shard in 0..SEALS_PER_SENDER as u8 {
            let refused = sized(1, vec![seat(shard, true, false)], 2_000);
            assert_eq!(
                refused_again(&mc, 1, Provenance::Prover, &refused),
                SubmitOutcome::Accepted
            );
        }
        let good = sized(1, vec![seat(200, true, false)], 2_000);
        joins(&mc, 1, &good, way, "YIELD-SENDER-COUNT");
        assert_eq!(mc.total_pending(), SEALS_PER_SENDER, "one left for it");
    }
}

/// The same for its share's bytes.
#[test]
fn refused_proofs_yield_their_senders_bytes() {
    for way in WAYS {
        let mc = collector();
        let refused = seat0(SEAL_BYTES_PER_SENDER - LEN + 1);
        assert_eq!(
            refused_again(&mc, 1, Provenance::Prover, &refused),
            SubmitOutcome::Accepted
        );
        let good = sized(1, vec![seat(1, true, false)], LEN);
        joins(&mc, 1, &good, way, "YIELD-SENDER-BYTES");
        assert!(!holds(&mc, &refused));
    }
}

/// The one place for a proof over a frame's seal budget, held by a refused
/// proof of one prover, goes to another's.
#[test]
fn a_refused_proof_yields_the_oversize_place() {
    let over = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME + 1;
    for way in WAYS {
        let mc = collector();
        let refused = seat0(over);
        assert_eq!(
            refused_again(&mc, 1, Provenance::Prover, &refused),
            SubmitOutcome::Accepted
        );
        let good = sized(2, vec![seat(0, true, false)], over);
        joins(&mc, 2, &good, way, "YIELD-OVERSIZE");
        assert!(!holds(&mc, &refused));
    }
}

/// The provers' share full of refused proofs of many provers takes another
/// prover's; the unrefused ones beside them stay.
#[test]
fn refused_proofs_yield_the_provers_share() {
    for way in WAYS {
        let mc = collector();
        let live = settling(1, 1);
        assert_eq!(send(&mc, 1, &live), SubmitOutcome::Accepted);
        let mut id = 2;
        while refused_again(&mc, id, Provenance::Prover, &settling(id, 1))
            == SubmitOutcome::Accepted
        {
            id += 1;
        }
        assert!(id > 3, "premise: several refused proofs");
        let held = mc.total_pending();
        let good = settling(900, 1);
        joins(&mc, 900, &good, way, "YIELD-PROVERS");
        assert_eq!(mc.total_pending(), held, "only one refused proof left");
        assert!(holds(&mc, &live), "YIELD-LIVE: an unrefused proof left");
    }
}

/// The same for the share of other senders.
#[test]
fn refused_proofs_yield_the_other_senders_share() {
    let mc = collector();
    let mut id = 1;
    while refused_again(&mc, id, Provenance::Other, &settling(id, 1)) == SubmitOutcome::Accepted {
        id += 1;
    }
    assert!(id > 2, "premise: several refused proofs");
    assert_eq!(
        mc.add_message_outcome_by(1, settling(900, 1), Provenance::Other, &peer(900)),
        SubmitOutcome::Accepted,
        "YIELD-OTHERS: refused proofs kept a good one out"
    );
    within_caps(&mc);
}

/// The room the provers' share keeps for a proof it refused is let go once
/// a proposal refuses a relay's copy of that proof for good.
#[test]
fn a_refused_proof_keeps_no_waiting_room() {
    let mc = collector();
    let mut next = 1;
    fill_with_firsts(&mc, &mut next);
    let last = next - 1;
    let waits = settling(last, 1);
    let full = |share| SubmitOutcome::Filtered(Refusal::ShareFull(share));
    for _ in 0..3 {
        assert_eq!(send(&mc, last, &waits), full(Share::Seals));
    }
    assert_eq!(
        mc.add_message_outcome_by(1, waits.clone(), Provenance::Other, b"relay"),
        SubmitOutcome::Accepted
    );
    mc.mark_finalized(&[settling(1, 1)]);
    let good = settling(900, 1);
    assert_eq!(
        send(&mc, 900, &good),
        full(Share::SealsKept),
        "premise: the room freed is kept for the waiting proof"
    );
    assert_eq!(mc.remove_refused(std::slice::from_ref(&waits), u64::MAX), 1);
    assert_eq!(
        send(&mc, 900, &good),
        SubmitOutcome::Accepted,
        "YIELD-WAITING: the share kept room for a proof refused for good"
    );
    within_caps(&mc);
}

/// Refused proofs leave a full rank for the next message it takes.
#[test]
fn refused_proofs_yield_their_ranks_room() {
    let mc = collector();
    let refused = settling(1, 1);
    assert_eq!(
        refused_again(&mc, 1, Provenance::Prover, &refused),
        SubmitOutcome::Accepted
    );
    mc.buffers.write().unwrap().get_mut(&1).unwrap().bytes = MAX_BYTES_PER_RANK;
    assert_eq!(
        send(&mc, 2, &settling(2, 1)),
        SubmitOutcome::Accepted,
        "YIELD-RANK: a refused proof kept a good one out of its full rank"
    );
    assert!(!holds(&mc, &refused));
}

/// A proof refused for good takes only room no other proof needs: it drops
/// no held proof due later, no other refused one, and waits for none.
#[test]
fn a_refused_proof_takes_only_free_room() {
    let mc = collector();
    let later = |id: u32| {
        let seat = SeatProof {
            epoch: EPOCH + 1,
            ..seat(0, true, false)
        };
        sized(id, vec![seat], LEN)
    };
    let mut id = 1;
    while send(&mc, id, &later(id)) == SubmitOutcome::Accepted {
        id += 1;
    }
    let before = held_exactly(&mc);
    let refused = settling(900, 1);
    for _ in 0..4 {
        assert_eq!(
            refused_again(&mc, 900, Provenance::Prover, &refused),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals)),
            "REFUSED-FREE-ROOM: a refused proof took a held one's room"
        );
    }
    assert_eq!(held_exactly(&mc), before);
    mc.mark_finalized(&[later(1)]);
    assert_eq!(
        send(&mc, 901, &later(901)),
        SubmitOutcome::Accepted,
        "REFUSED-NO-WAIT: the share keeps room for a proof refused for good"
    );
}

/// A proposal takes a refused proof held again after every other storage
/// epoch proof, though it was held first and the other came by a relay.
#[test]
fn a_refused_proof_rides_behind_every_other() {
    for good_from in [Provenance::Prover, Provenance::Other] {
        let mc = collector();
        let (refused, good) = (settling(1, 1), settling(2, 1));
        assert_eq!(
            refused_again(&mc, 1, Provenance::Prover, &refused),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            mc.add_message_outcome_by(1, good.clone(), good_from, &peer(2)),
            SubmitOutcome::Accepted
        );
        let frame = settlement_window(EPOCH).0 + 1;
        assert_eq!(
            propose_within(&mc, 1, frame, LEN + LEN / 2),
            vec![good.clone()],
            "REFUSED-LAST: a refused proof took a good one's place in a proposal"
        );
        assert_eq!(propose(&mc, 1, frame).len(), 2, "the room left takes it");
    }
}

/// Drop `raw` from `mc` as a proposal does that refused it for a reason a
/// later frame may mend, its seat too early for one.
fn refused_for_now(mc: &MessageCollector, raw: &Vec<u8>) {
    let copy = MessageCollector::new();
    let raw = std::slice::from_ref(raw);
    let left =
        crate::leader_provider::release_applied(&copy, Some((mc, 9_000)), raw, |_| Vec::new());
    assert_eq!(left, 1, "premise: it leaves the mempool");
}

/// A good proof refused only for now and held again keeps its seat against
/// a replay of its sender's older proof of it.
#[test]
fn a_proof_refused_for_now_keeps_its_seat_from_an_older_one() {
    let mc = collector();
    let (good, older) = (seat0(LEN), seat0(LEN - 1));
    assert_eq!(send(&mc, 1, &good), SubmitOutcome::Accepted);
    refused_for_now(&mc, &good);
    assert_eq!(send(&mc, 1, &good), SubmitOutcome::Accepted);
    let before = held_exactly(&mc);
    assert_eq!(
        send(&mc, 1, &older),
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
        "TEMPORARY-KEEPS: a refusal for now gave a good proof's seat to an older one"
    );
    assert_eq!(held_exactly(&mc), before);
}

/// A corrected proof refused once only for now still replaces its sender's
/// proof refused for good.
#[test]
fn a_proof_refused_for_now_still_replaces_one_refused_for_good() {
    let mc = collector();
    let (bad, corrected) = (seat0(LEN), seat0(LEN - 1));
    assert_eq!(send(&mc, 1, &corrected), SubmitOutcome::Accepted);
    refused_for_now(&mc, &corrected);
    held_again(&mc, &bad);
    assert_eq!(
        send(&mc, 1, &corrected),
        SubmitOutcome::Accepted,
        "TEMPORARY-REPLACES: a refusal for now barred a corrected proof from replacing a bad one"
    );
    assert!(!holds(&mc, &bad));
    within_caps(&mc);
}

/// Refused and unrefused proofs of many senders, sizes and seats, by every
/// path and in a fixed pseudo-random order: each count stays exact, every
/// cap holds, and a submit refused drops nothing.
#[test]
fn refused_and_other_proofs_together_stay_within_every_cap() {
    let mc = collector();
    let over = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME + 1;
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut draw = |n: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % n
    };
    let (mut accepted, mut refused) = (0, 0);
    for _ in 0..400 {
        let id = 1 + draw(12) as u32;
        let len = [2_000, 150_000, LEN, 2 * LEN, over][draw(5) as usize];
        let bytes = sized(id, vec![seat(draw(6) as u8, true, false)], len);
        if draw(2) == 0 {
            mc.remove_refused(std::slice::from_ref(&bytes), u64::MAX);
        }
        let provenance = [Provenance::Prover, Provenance::Other][draw(2) as usize];
        let before = held_exactly(&mc);
        let rank = 1 + draw(2);
        match mc.add_message_outcome_by(rank, bytes, provenance, &peer(id)) {
            SubmitOutcome::Accepted => accepted += 1,
            SubmitOutcome::Duplicate => {}
            SubmitOutcome::Filtered(_) => {
                refused += 1;
                assert_eq!(
                    held_exactly(&mc),
                    before,
                    "REFUSED-DROPPED: a submit refused"
                );
            }
        }
        within_caps(&mc);
    }
    eprintln!("REACH refused mix accepted={accepted} refused={refused}");
    assert!(accepted > 50 && refused > 50, "premise: both happen");
}

/// A registration of a seat after the frame a refusal for good was judged
/// over ends it: the proof may have been made for that registration, by a
/// node ahead of this one. Held when the registration is learned or sent
/// after it, the proof then counts as any other. One of another seat, or
/// one the refusal already saw, ends nothing.
#[test]
fn a_later_registration_ends_a_refusal_for_good() {
    const JUDGED: u64 = 10;
    let registered = |shard: u8, frame: u64| SeatPartChange {
        member: member(1),
        shard: vec![shard; 32],
        kind: SeatPartKind::Registered,
        epoch: EPOCH,
        frame,
    };
    let (refused, next) = (seat0(LEN), seat0(LEN - 1));
    for held in [true, false] {
        for (change, ends) in [
            (registered(0, JUDGED + 1), true),
            (registered(0, JUDGED), false),
            (registered(1, JUDGED + 1), false),
        ] {
            let mc = collector();
            assert_eq!(send(&mc, 1, &refused), SubmitOutcome::Accepted);
            let raw = std::slice::from_ref(&refused);
            assert_eq!(mc.remove_refused(raw, JUDGED), 1);
            if held {
                assert_eq!(send(&mc, 1, &refused), SubmitOutcome::Accepted);
            }
            mc.learn_applied(std::slice::from_ref(&change));
            if !held {
                assert_eq!(send(&mc, 1, &refused), SubmitOutcome::Accepted);
            }
            within_caps(&mc);
            let expected = if ends {
                SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender))
            } else {
                SubmitOutcome::Accepted
            };
            assert_eq!(
                send(&mc, 1, &next),
                expected,
                "REGISTERED-ENDS: {change:?}, held when it was learned: {held}"
            );
            within_caps(&mc);
        }
    }
}
