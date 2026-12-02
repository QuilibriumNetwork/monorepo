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
