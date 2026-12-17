//! A held storage epoch proof's window end is read from the seats it
//! claims; nothing verifies it before a GLOBAL frame carries it. An active
//! prover whose identity names the member its proof names, claiming seats
//! no committed state shows it owing, due soonest, drops no held proof,
//! makes none yield, waits for no room and rides no earlier than the proofs
//! held before it. A relayed proof due sooner is held once room exists.

use super::seal_starvation_tests::{archive, fill, settlement};
use super::seat_density_tests::{seat, sized, EPOCH, LEN};
use super::*;
use quil_execution::global_intrinsic::storage_epoch_proof::SeatProof;
use quil_execution::global_intrinsic::storage_seat::settlement_window;

/// The member the forger's identity names.
const FORGER: u32 = 900;
/// The forger's identity, an active prover's.
const FORGER_PEER: &[u8] = b"forger";
/// This node's proposals that pass over a held proof before it yields its
/// room to one due with it (`SEAL_PASSES_TO_YIELD`).
const PASSES: u64 = 12;

/// The member [`sized`] names for `id`.
fn member_of(id: u32) -> [u8; 32] {
    let mut member = [0u8; 32];
    member[..4].copy_from_slice(&id.to_be_bytes());
    member
}

/// An archive ([`archive`]) whose sender [`FORGER_PEER`] is member
/// [`FORGER`].
fn forger_known() -> MessageCollector {
    let mc = archive();
    mc.set_sender_member(|peer| (peer == FORGER_PEER).then(|| member_of(FORGER)));
    mc
}

/// `bytes` from the forger, an active prover.
fn forge(mc: &MessageCollector, bytes: &[u8]) -> SubmitOutcome {
    mc.add_message_outcome_by(1, bytes.to_vec(), Provenance::Prover, FORGER_PEER)
}

/// Member `id`'s settlement of one seat of `EPOCH`, due soonest.
fn soon(id: u32) -> Vec<u8> {
    sized(id, vec![seat(0, true, false)], LEN)
}

/// Member `id`'s seal of its seat of `EPOCH + 1`, due an epoch later.
fn late(id: u32) -> Vec<u8> {
    let seal = SeatProof {
        epoch: EPOCH + 1,
        ..seat(0, false, true)
    };
    sized(id, vec![seal], LEN)
}

/// Whether `mc` holds `bytes` at any rank.
fn holds(mc: &MessageCollector, bytes: &[u8]) -> bool {
    let key = message_key(bytes);
    mc.buffers
        .read()
        .unwrap()
        .values()
        .any(|b| b.contains(&key))
}

/// The provers' share filled with this node's [`late`] proofs: those held.
fn fill_late(mc: &MessageCollector) -> Vec<Vec<u8>> {
    let mut held = Vec::new();
    for id in 1..=100 {
        match mc.add_message_outcome(1, late(id)) {
            SubmitOutcome::Accepted => held.push(late(id)),
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals)) => break,
            other => panic!("proof {id}: {other:?}"),
        }
    }
    assert_eq!(
        held.len(),
        SEAL_BYTES_HELD / LEN,
        "premise: this node's proofs fill the provers' share"
    );
    assert!(
        storage_kinds(&soon(0)).window_end < storage_kinds(&late(0)).window_end,
        "premise: a settlement is due before every held seal"
    );
    held
}

/// A proposal of this node for `frame` that carries nothing.
fn pass(mc: &MessageCollector, frame: u64) {
    let taken = mc.snapshot_for_proposal(1, 0, 0, Some(frame), &[]).unwrap();
    assert!(taken.is_empty(), "premise: the proposal carried nothing");
}

/// The proof waiting for room, as (bytes, keeping room).
fn waiting(mc: &MessageCollector) -> Option<(usize, bool)> {
    let waiting = mc.seal_waiting.lock().unwrap().waiting();
    waiting.map(|(len, _, active)| (len, active))
}

/// The forger's own proof claiming a seat due soonest drops none of the
/// proofs filling the provers' share, all due later.
#[test]
fn a_forged_proof_due_soonest_drops_no_held_proof() {
    let mc = forger_known();
    let held = fill_late(&mc);
    let forged = soon(FORGER);
    let outcome = forge(&mc, &forged);
    let kept = held.iter().filter(|p| holds(&mc, p)).count();
    eprintln!(
        "REACH seal-claim evict outcome={outcome:?} kept={kept}/{}",
        held.len()
    );
    assert!(
        outcome == SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals))
            && kept == held.len()
            && !holds(&mc, &forged),
        "SEAL-CLAIM-EVICT: a claim due soonest, its seats unchecked, dropped {} of {} held \
         proofs due later ({outcome:?})",
        held.len() - kept,
        held.len()
    );
}

/// A proof due sooner an active prover relays, of another member, drops no
/// held proof either; it is held once room exists.
#[test]
fn a_relayed_proof_due_sooner_is_held_once_room_exists() {
    let mc = forger_known();
    let held = fill_late(&mc);
    let relayed = soon(101);
    let relay = || mc.add_message_outcome_by(1, relayed.clone(), Provenance::Prover, b"relay");
    let outcome = relay();
    let kept = held.iter().filter(|p| holds(&mc, p)).count();
    eprintln!(
        "REACH seal-claim relay outcome={outcome:?} kept={kept}/{}",
        held.len()
    );
    assert!(
        outcome == SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals)) && kept == held.len(),
        "SEAL-CLAIM-RELAY: a relayed proof due sooner dropped {} of {} held proofs ({outcome:?})",
        held.len() - kept,
        held.len()
    );
    mc.mark_finalized(&held[..1]);
    assert_eq!(
        relay(),
        SubmitOutcome::Accepted,
        "SEAL-CLAIM-RELAY: a relayed proof was refused once room existed"
    );
}

/// Other senders' share: a proof due sooner relayed by a sender not its
/// member drops none of the proofs filling it.
#[test]
fn another_senders_relayed_proof_due_sooner_drops_no_held_proof() {
    let mc = forger_known();
    let mut held = Vec::new();
    for id in 1..=100u32 {
        let proof = late(id);
        match mc.add_message_outcome_by(1, proof.clone(), Provenance::Other, &id.to_be_bytes()) {
            SubmitOutcome::Accepted => held.push(proof),
            SubmitOutcome::Filtered(Refusal::ShareFull(_)) => break,
            other => panic!("proof {id}: {other:?}"),
        }
    }
    assert!(held.len() > 1, "premise: other senders fill their share");
    let relayed = soon(101);
    let outcome = mc.add_message_outcome_by(1, relayed, Provenance::Other, b"relay");
    let kept = held.iter().filter(|p| holds(&mc, p)).count();
    eprintln!(
        "REACH seal-claim other outcome={outcome:?} kept={kept}/{}",
        held.len()
    );
    assert!(
        matches!(outcome, SubmitOutcome::Filtered(Refusal::ShareFull(_))) && kept == held.len(),
        "SEAL-CLAIM-OTHER: a relayed proof due sooner dropped {} of {} other senders' proofs \
         ({outcome:?})",
        held.len() - kept,
        held.len()
    );
}

/// The forger's own proof claiming a seat due soonest rides after the
/// proofs a proposal's seal budget takes, held before it, all due later.
#[test]
fn a_forged_proof_due_soonest_does_not_ride_first() {
    let mc = forger_known();
    let honest: Vec<_> = (1..=(SEAL_BYTES_PER_PROPOSAL / LEN) as u32)
        .map(late)
        .collect();
    for proof in &honest {
        assert_eq!(
            mc.add_message_outcome(1, proof.clone()),
            SubmitOutcome::Accepted
        );
    }
    let forged = soon(FORGER);
    assert_eq!(
        forge(&mc, &forged),
        SubmitOutcome::Accepted,
        "premise: the share holds the claim"
    );
    let taken = mc
        .snapshot_for_proposal(1, SEAL_BYTES_PER_PROPOSAL, 10_000, None, &[])
        .unwrap();
    let rode = taken.iter().any(|(data, _)| *data == forged);
    eprintln!("REACH seal-claim order rode={rode} taken={}", taken.len());
    assert!(
        !rode,
        "SEAL-CLAIM-ORDER: a claim due soonest, its seats unchecked, rode ahead of proofs held \
         before it"
    );
}

/// The forger's own proof claiming a seat due with held proofs passed over
/// by twelve of this node's proposals makes none of them yield.
#[test]
fn a_forged_proof_makes_no_passed_proof_yield() {
    let mc = forger_known();
    let (held, _) = fill(&mc, 1, LEN);
    let start = settlement_window(EPOCH).0 + 1;
    for frame in start..start + PASSES {
        pass(&mc, frame);
    }
    let outcome = forge(&mc, &settlement(FORGER, LEN));
    eprintln!("REACH seal-claim yield outcome={outcome:?}");
    assert!(
        outcome == SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals))
            && mc.pending_count(1) == held.len(),
        "SEAL-CLAIM-YIELD: a claim, its seats unchecked, made a passed proof yield ({outcome:?})"
    );
}

/// The forger's own proof refused twice from a full share does not wait:
/// the room frames free keeps no bytes for it.
#[test]
fn a_forged_proof_does_not_wait() {
    let mc = forger_known();
    for id in 1..=14 {
        assert_eq!(
            mc.add_message_outcome(1, settlement(id, 1_000_000)),
            SubmitOutcome::Accepted,
            "premise: the provers' share holds fourteen 1 MB proofs"
        );
    }
    let forged = settlement(FORGER, 4_000_000);
    for _ in 0..2 {
        assert!(
            matches!(forge(&mc, &forged), SubmitOutcome::Filtered(_)),
            "premise: the provers' share refuses the claim"
        );
    }
    let waits = waiting(&mc);
    eprintln!("REACH seal-claim wait waiting={waits:?}");
    assert_eq!(
        waits, None,
        "SEAL-CLAIM-WAIT: a claim, its seats unchecked, waited for room"
    );
}

/// The forger's own proof claiming five seats rides no earlier than the
/// relayed proofs held before it, due with it.
#[test]
fn a_forged_dense_proof_rides_no_earlier_than_older_relays() {
    let mc = forger_known();
    let relays: Vec<_> = (1..=(SEAL_BYTES_PER_PROPOSAL / LEN) as u32)
        .map(soon)
        .collect();
    for (id, proof) in relays.iter().enumerate() {
        let relay = [&b"relay"[..], &id.to_be_bytes()].concat();
        assert_eq!(
            mc.add_message_outcome_by(1, proof.clone(), Provenance::Prover, &relay),
            SubmitOutcome::Accepted
        );
    }
    let five = (10..15).map(|s| seat(s, true, false)).collect();
    let forged = sized(FORGER, five, LEN);
    assert_eq!(
        storage_kinds(&forged).window_end,
        storage_kinds(&relays[0]).window_end,
        "premise: the claim is due with the relayed proofs"
    );
    assert_eq!(
        forge(&mc, &forged),
        SubmitOutcome::Accepted,
        "premise: the share holds the claim"
    );
    let taken = mc
        .snapshot_for_proposal(1, SEAL_BYTES_PER_PROPOSAL, 10_000, None, &[])
        .unwrap();
    let rode = taken.iter().any(|(data, _)| *data == forged);
    eprintln!("REACH seal-claim density rode={rode} taken={}", taken.len());
    assert!(
        !rode,
        "SEAL-CLAIM-DENSITY: a dense claim, its seats unchecked, rode ahead of relayed proofs \
         held before it"
    );
}

/// Active provers, each its member's identity, fill the provers' share
/// with claims due at the next deadline, as many as it takes: this node's
/// proof due an epoch later still finds room, the claims' room. Claims
/// filling the share would refuse every proof due after them until their
/// window ended, and their senders could claim the next window then.
#[test]
fn colluding_claims_due_sooner_refuse_no_later_proof() {
    let mc = archive();
    mc.set_sender_member(|peer| {
        let id = peer.strip_prefix(&b"colluder"[..])?;
        Some(member_of(u32::from_be_bytes(id.try_into().ok()?)))
    });
    let colluder = |id: u32| [&b"colluder"[..], &id.to_be_bytes()].concat();
    let (mut claims, mut full) = (Vec::new(), false);
    'colluders: for id in FORGER..FORGER + 40 {
        for shard in 0..8 {
            let claim = sized(id, vec![seat(shard, true, false)], LEN);
            match mc.add_message_outcome_by(1, claim.clone(), Provenance::Prover, &colluder(id)) {
                SubmitOutcome::Accepted => claims.push(claim),
                SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals)) => {
                    full = true;
                    break 'colluders;
                }
                // This colluder's own share is full.
                SubmitOutcome::Filtered(_) => break,
                other => panic!("claim {id}/{shard}: {other:?}"),
            }
        }
    }
    let later = late(1);
    assert!(
        full && storage_kinds(&claims[0]).window_end < storage_kinds(&later).window_end,
        "premise: claims due sooner fill the provers' share"
    );
    let outcome = mc.add_message_outcome(1, later.clone());
    let kept = claims.iter().filter(|c| holds(&mc, c)).count();
    eprintln!(
        "REACH seal-claim collude outcome={outcome:?} kept={kept}/{}",
        claims.len()
    );
    assert!(
        outcome == SubmitOutcome::Accepted && holds(&mc, &later) && kept < claims.len(),
        "SEAL-CLAIM-COLLUDE: {} claims due sooner, their seats unchecked, refused a proof due \
         later ({outcome:?})",
        claims.len()
    );
}

/// A claim held past `RETENTION_WINDOW` finalized frames ages out with its
/// rank, though the window it claims ends within a carry's lead; this
/// node's own proof due then is carried to its window's end.
#[test]
fn a_forged_proof_is_not_carried_past_retention() {
    let mc = forger_known();
    let (own, forged) = (soon(1), soon(FORGER));
    assert_eq!(
        (mc.add_message_outcome(1, own.clone()), forge(&mc, &forged)),
        (SubmitOutcome::Accepted, SubmitOutcome::Accepted),
        "premise: both are held"
    );
    for rank in 1..=RETENTION_WINDOW + 2 {
        mc.prune_after_finalization(rank);
    }
    let carried = (holds(&mc, &own), holds(&mc, &forged));
    eprintln!("REACH seal-claim carry carried={carried:?}");
    assert!(carried.0, "premise: this node's proof due soon is carried");
    assert!(
        !carried.1,
        "SEAL-CLAIM-CARRY: a claim, its seats unchecked, was carried past retention"
    );
}

/// A proof whose seats committed state shows owing each part it claims,
/// from the member it names, makes room in a full share for being due
/// sooner, as this node's own does; that member's claim committed state
/// does not show owed makes none.
#[test]
fn a_members_proof_its_seats_owe_makes_room() {
    let mc = forger_known();
    let owed = soon(FORGER);
    let unowed = sized(FORGER, vec![seat(1, true, false)], LEN);
    mc.set_seat_claims({
        let owed = owed.clone();
        move |message, _| message == owed.as_slice()
    });
    let held = fill_late(&mc);
    let refused = forge(&mc, &unowed);
    let outcome = forge(&mc, &owed);
    eprintln!("REACH seal-claim checked unowed={refused:?} owed={outcome:?}");
    assert_eq!(
        refused,
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals)),
        "SEAL-CLAIM-CHECKED: a claim its seats do not owe made room"
    );
    assert!(
        outcome == SubmitOutcome::Accepted && mc.pending_count(1) == held.len(),
        "SEAL-CLAIM-CHECKED: a member's proof its seats owe made no room ({outcome:?})"
    );
}

/// A copy of a proof held vouched for reads no seats, even once another
/// frame finalizes: the held one stands for it. A copy of one held
/// unvouched reads them again only once another frame finalizes, which may
/// vouch for it.
#[test]
fn a_copy_of_a_vouched_proof_reads_no_seats() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mc = forger_known();
    let owed = soon(FORGER);
    let unowed = sized(FORGER, vec![seat(1, true, false)], LEN);
    let reads = std::sync::Arc::new(AtomicUsize::new(0));
    mc.set_seat_claims({
        let (owed, reads) = (owed.clone(), reads.clone());
        move |message, _| {
            reads.fetch_add(1, Ordering::Relaxed);
            message == owed.as_slice()
        }
    });
    let first = forge(&mc, &owed);
    // No seat verdict of this frame stands for the copy.
    finalize_next(&mc);
    let copy = forge(&mc, &owed);
    let vouched = reads.load(Ordering::Relaxed);
    let unvouched = (forge(&mc, &unowed), forge(&mc, &unowed));
    let unvouched_reads = reads.load(Ordering::Relaxed) - vouched;
    eprintln!("REACH seal-claim reread first={first:?} copy={copy:?} reads={vouched}");
    assert_eq!(
        (first, copy, &unvouched),
        (
            SubmitOutcome::Accepted,
            SubmitOutcome::Duplicate,
            &(SubmitOutcome::Accepted, SubmitOutcome::Duplicate)
        ),
        "premise: each proof is held once"
    );
    assert_eq!(
        vouched, 1,
        "SEAL-CLAIM-REREAD: a copy of a proof held vouched for read its seats ({vouched} reads)"
    );
    assert_eq!(
        unvouched_reads, 1,
        "a copy of a proof held unvouched reads its seats again ({unvouched_reads} reads)"
    );
}

/// The next GLOBAL frame finalizes: what committed state shows may change.
fn finalize_next(mc: &MessageCollector) {
    let frame = mc
        .finalized_frame
        .load(std::sync::atomic::Ordering::Acquire);
    mc.note_finalized_frame(frame + 1);
}

/// This node's [`late`] proofs, as many as the provers' share takes beside
/// what it holds: how many it took.
fn fill_late_beside(mc: &MessageCollector) -> usize {
    for id in 1..=100 {
        match mc.add_message_outcome(1, late(id)) {
            SubmitOutcome::Accepted => {}
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals)) => return id as usize - 1,
            other => panic!("proof {id}: {other:?}"),
        }
    }
    panic!("premise: this node's proofs fill the provers' share");
}

/// An archive ([`forger_known`]) holding [`soon`]`(FORGER)` from its member,
/// sent as `provenance`, not vouched for: committed state shows its seats
/// owed only once the returned flag is set.
fn held_unowed(
    provenance: Provenance,
) -> (
    MessageCollector,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    Vec<u8>,
) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let mc = forger_known();
    let claim = soon(FORGER);
    let owes = std::sync::Arc::new(AtomicBool::new(false));
    mc.set_seat_claims({
        let (owes, claim) = (owes.clone(), claim.clone());
        move |message, _| owes.load(Ordering::Relaxed) && message == claim.as_slice()
    });
    let first = mc.add_message_outcome_by(1, claim.clone(), provenance, FORGER_PEER);
    assert!(
        first == SubmitOutcome::Accepted && !mc.holds_vouched(&message_key(&claim)),
        "premise: held, not vouched for ({first:?})"
    );
    (mc, owes, claim)
}

/// A member's proof held unvouched is vouched for once committed state
/// shows its seats owed and its member resends it, by another route
/// ([`vouch_held`]) or as an active prover
/// ([`MessageCollector::promote_seal`]), after another frame finalized: no
/// proof of this node due later takes its room then.
#[test]
fn a_held_claim_resent_once_its_seats_owe_is_vouched() {
    for provenance in [Provenance::Other, Provenance::Prover] {
        let (mc, owes, claim) = held_unowed(Provenance::Prover);
        owes.store(true, std::sync::atomic::Ordering::Relaxed);
        finalize_next(&mc);
        let resent = mc.add_message_outcome_by(1, claim.clone(), provenance, FORGER_PEER);
        let vouched = mc.holds_vouched(&message_key(&claim));
        let taken = fill_late_beside(&mc);
        eprintln!(
            "REACH seal-claim resend as={provenance:?} resent={resent:?} vouched={vouched} \
             taken={taken}"
        );
        assert_eq!(resent, SubmitOutcome::Duplicate, "premise: held once");
        assert!(
            vouched && holds(&mc, &claim),
            "SEAL-CLAIM-RESEND: a proof its seats owe, resent as {provenance:?}, was not \
             vouched for (vouched={vouched})"
        );
    }
}

/// A member's proof another route delivered, held unvouched among other
/// senders' proofs, moves to the provers' share vouched for once committed
/// state shows its seats owed and its member resends it as an active
/// prover ([`MessageCollector::promote_seal`]), after another frame
/// finalized: no proof of this node due later takes its room then.
#[test]
fn a_relayed_claim_promoted_once_its_seats_owe_is_vouched() {
    let (mc, owes, claim) = held_unowed(Provenance::Other);
    owes.store(true, std::sync::atomic::Ordering::Relaxed);
    finalize_next(&mc);
    let promoted = forge(&mc, &claim);
    let key = message_key(&claim);
    let vouched = mc.holds_vouched(&key);
    let prover = mc
        .buffers
        .read()
        .unwrap()
        .values()
        .any(|b| b.contains(&key) && !b.holds_other_seal(&key));
    let taken = fill_late_beside(&mc);
    eprintln!(
        "REACH seal-claim promote promoted={promoted:?} vouched={vouched} prover={prover} \
         taken={taken}"
    );
    assert!(
        prover,
        "premise: promoted to the provers' share ({promoted:?})"
    );
    assert!(
        vouched && holds(&mc, &claim),
        "SEAL-CLAIM-PROMOTE: a proof its seats owe, promoted, was not vouched for \
         (vouched={vouched})"
    );
}

/// A seat read counter for `mc`, each read showing the claims `owed`.
fn count_reads(
    mc: &MessageCollector,
    owed: bool,
) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
    let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    mc.set_seat_claims({
        let reads = reads.clone();
        move |_, _| {
            reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            owed
        }
    });
    reads
}

/// A member's claim its seats do not owe, refused for a full share, reads
/// them once however often it is resent, until another frame finalizes:
/// committed state changes only then.
#[test]
fn an_unowed_claim_reads_its_seats_once_a_frame() {
    use std::sync::atomic::Ordering;
    let mc = forger_known();
    let reads = count_reads(&mc, false);
    fill_late(&mc);
    let claim = soon(FORGER);
    let refused: Vec<_> = (0..5).map(|_| forge(&mc, &claim)).collect();
    let once = reads.load(Ordering::Relaxed);
    finalize_next(&mc);
    let again = forge(&mc, &claim);
    let after = reads.load(Ordering::Relaxed) - once;
    eprintln!("REACH seal-claim unowed reads={once} after_frame={after}");
    let full = SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals));
    assert!(
        refused.iter().chain([&again]).all(|o| *o == full),
        "premise: every copy is refused ({refused:?}, {again:?})"
    );
    assert_eq!(
        once, 1,
        "SEAL-CLAIM-UNOWED: five copies of an unowed claim read its seats {once} times"
    );
    assert_eq!(
        after, 1,
        "SEAL-CLAIM-UNOWED: a copy after a frame finalized read its seats {after} times"
    );
}

/// A member's claim its seats owe, refused for a full share, reads them
/// once however often it is resent, until another frame finalizes, as one
/// they do not owe does.
#[test]
fn an_owed_claim_refused_reads_its_seats_once_a_frame() {
    use std::sync::atomic::Ordering;
    let mc = forger_known();
    let reads = count_reads(&mc, true);
    fill_late(&mc);
    // Due with every held proof: it drops none.
    let claim = late(FORGER);
    let refused: Vec<_> = (0..5).map(|_| forge(&mc, &claim)).collect();
    let once = reads.load(Ordering::Relaxed);
    finalize_next(&mc);
    let again = forge(&mc, &claim);
    let after = reads.load(Ordering::Relaxed) - once;
    eprintln!("REACH seal-claim owed-once reads={once} after_frame={after} outcome={again:?}");
    assert!(
        refused
            .iter()
            .chain([&again])
            .all(|o| matches!(o, SubmitOutcome::Filtered(_)))
            && !holds(&mc, &claim),
        "premise: every copy is refused ({refused:?}, {again:?})"
    );
    assert_eq!(
        once, 1,
        "SEAL-CLAIM-OWED-ONCE: five copies of an owed claim read its seats {once} times"
    );
    assert_eq!(
        after, 1,
        "SEAL-CLAIM-OWED-ONCE: a copy after a frame finalized read its seats {after} times"
    );
}

/// A read at a frame older than the verdicts remembered, as by a thread
/// that loaded the finalized frame before another stored the next one's,
/// leaves them: a message read at the newer frame is not read again.
#[test]
fn an_older_frames_read_keeps_the_newer_verdicts() {
    use std::sync::atomic::Ordering;
    let mc = forger_known();
    let reads = count_reads(&mc, true);
    let frame = mc.finalized_frame.load(Ordering::Acquire);
    assert!(frame > 0, "premise: a frame finalized");
    let (newer, older) = ([1u8; 32], [2u8; 32]);
    // Another thread read `newer` once the next frame finalized.
    *mc.seat_verdicts.lock().unwrap() = (frame + 1, HashMap::from([(newer, true)]));
    let read = mc.owed_now(&older, b"older");
    mc.note_finalized_frame(frame + 1);
    let before = reads.load(Ordering::Relaxed);
    let kept = mc.owed_now(&newer, b"newer");
    let after = reads.load(Ordering::Relaxed) - before;
    eprintln!("REACH seal-claim frame-back read={read} kept={kept} reads={after}");
    assert!(read && kept, "premise: both owed");
    assert_eq!(
        after, 0,
        "SEAL-CLAIM-FRAME-BACK: a read at an older frame dropped the newer frame's verdicts"
    );
}

/// The collector remembers [`SEAT_VERDICTS_REMEMBERED`] messages' verdicts a
/// frame, the last of them included, and reads one more on each copy.
#[test]
fn seat_verdicts_are_remembered_up_to_their_cap() {
    use std::sync::atomic::Ordering;
    let mc = forger_known();
    let reads = count_reads(&mc, false);
    let hash = |i: usize| {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&(i as u64).to_be_bytes());
        hash
    };
    for round in 0..2 {
        for i in 0..SEAT_VERDICTS_REMEMBERED {
            assert!(
                !mc.owed_now(&hash(i), b""),
                "premise: not owed ({round}, {i})"
            );
        }
    }
    let at_cap = reads.load(Ordering::Relaxed);
    let past = hash(SEAT_VERDICTS_REMEMBERED);
    mc.owed_now(&past, b"");
    mc.owed_now(&past, b"");
    let past_cap = reads.load(Ordering::Relaxed) - at_cap;
    eprintln!("REACH seal-claim cap at_cap={at_cap} past_cap={past_cap}");
    assert_eq!(
        at_cap, SEAT_VERDICTS_REMEMBERED,
        "SEAL-CLAIM-CAP: {SEAT_VERDICTS_REMEMBERED} messages read twice: {at_cap} reads"
    );
    assert_eq!(
        past_cap, 2,
        "SEAL-CLAIM-CAP: a message past the cap, read twice: {past_cap} reads"
    );
}

/// A claim past the window it claims, not vouched for, counts once toward
/// the room a proof due later needs: one needing more than it drops
/// nothing.
#[test]
fn a_claim_past_its_window_counts_once_toward_room() {
    let mc = forger_known();
    let claim = soon(FORGER);
    assert_eq!(forge(&mc, &claim), SubmitOutcome::Accepted, "premise: held");
    // As many of this node's proofs as fit beside it: one more would drop
    // it, not vouched for.
    let taken = SEAL_BYTES_HELD / LEN - 1;
    for id in 1..=taken as u32 {
        assert_eq!(
            mc.add_message_outcome(1, late(id)),
            SubmitOutcome::Accepted,
            "premise: room for proof {id}"
        );
    }
    let ended = storage_kinds(&claim).window_end.unwrap();
    mc.note_finalized_frame(ended);
    let frame = mc.next_seal_frame();
    let due = |bytes: &[u8]| storage_kinds(bytes).window_end.unwrap();
    // Room for half of a proof more than the claim frees, kept room
    // included: due later than every held proof.
    let keep = waiting(&mc).filter(|w| w.1).map_or(0, |w| w.0);
    let held = LEN * (1 + taken);
    let len = SEAL_BYTES_HELD + keep + LEN * 3 / 2 - held;
    let seal = SeatProof {
        epoch: EPOCH + 2,
        ..seat(0, false, true)
    };
    let later = sized(2, vec![seal], len);
    assert!(
        window_ended(ended, frame)
            && !window_ended(due(&late(1)), frame)
            && due(&late(1)) < due(&later),
        "premise: only the claim's window ended, and the proof is due last"
    );
    let outcome = mc.add_message_outcome(1, later);
    let kept = holds(&mc, &claim);
    eprintln!("REACH seal-claim twice outcome={outcome:?} kept={kept} keep={keep}");
    assert_eq!(
        outcome,
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals)),
        "premise: no room"
    );
    assert!(
        kept,
        "SEAL-CLAIM-TWICE: a claim past its window counted twice toward room, and was dropped \
         for a proof refused"
    );
}
