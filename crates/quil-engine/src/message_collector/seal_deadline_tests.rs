//! Held storage epoch proofs by the end of their window: a proposal takes
//! the proof due soonest first, a full share makes room for one due sooner,
//! and a proof past its window rides no frame.

use super::seat_density_tests::encoded;
use super::*;
use quil_execution::global_intrinsic::storage_epoch_proof::{
    SeatProof, StorageEpochProof, MAX_PROOF_LEN, TYPE_STORAGE_EPOCH_PROOF,
};
use quil_execution::global_intrinsic::storage_seat::settlement_window;
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

/// The epoch the settlements below settle.
const EPOCH: u64 = 1478;
/// About the size of a settlement proof on mainnet.
const LEN: usize = 650_000;

/// Member `id`'s proof for one seat of `epoch`: its settlement, or the seal
/// of its registration for `epoch + 2`. A settlement's window ends as epoch
/// `EPOCH + 2` begins; a seal of epoch `EPOCH + 1`'s seat an epoch later.
fn proof(id: u32, epoch: u64, settles: bool) -> Vec<u8> {
    sized(id, epoch, settles, LEN)
}

/// [`proof`] with `len` proof bytes.
fn sized(id: u32, epoch: u64, settles: bool, len: usize) -> Vec<u8> {
    of_shard(id, &member_of(id), epoch, settles, len)
}

/// The member [`proof`] `id` names.
fn member_of(id: u32) -> [u8; 32] {
    let mut member = [0u8; 32];
    member[..4].copy_from_slice(&id.to_be_bytes());
    member
}

/// [`sized`], for member `id`'s seat on `shard`.
fn of_shard(id: u32, shard: &[u8], epoch: u64, settles: bool, len: usize) -> Vec<u8> {
    let member = member_of(id);
    let mut bytes = vec![0u8; len];
    bytes[..4].copy_from_slice(&id.to_be_bytes());
    let proof = StorageEpochProof {
        member,
        seats: vec![SeatProof {
            shard_filter: shard.to_vec(),
            epoch,
            seals: !settles,
            settles,
            ..Default::default()
        }],
        proof: bytes,
    };
    CanonicalMessageBundle {
        requests: vec![Some(CanonicalMessageRequest {
            inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
            inner_bytes: encoded(&proof),
        })],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// A settlement due as `EPOCH + 2` begins.
fn soon(id: u32) -> Vec<u8> {
    proof(id, EPOCH, true)
}

/// A seal due an epoch later.
fn late(id: u32) -> Vec<u8> {
    proof(id, EPOCH + 1, false)
}

fn global_collector() -> MessageCollector {
    let mc = MessageCollector::new();
    mc.set_class_shares();
    mc
}

/// A frame of epoch `EPOCH + 1`, before every window above ends.
fn now() -> u64 {
    settlement_window(EPOCH).0
}

/// A collector that saw `frame` finalized, so it knows the current frame.
fn knowing(frame: u64) -> MessageCollector {
    let mc = global_collector();
    mc.note_finalized_frame(frame);
    mc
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

/// Fill `provenance`'s share at `rank` with `make(id)` proofs, ids from
/// `first` on; how many it holds. The provers' proofs are this node's;
/// each other sender is a peer of its own, within its share
/// ([`SEAL_BYTES_PER_SENDER`]).
fn fill(
    mc: &MessageCollector,
    rank: u64,
    provenance: Provenance,
    first: u32,
    make: impl Fn(u32) -> Vec<u8>,
) -> usize {
    for id in first..first + 40 {
        let outcome = match provenance {
            Provenance::Prover => mc.add_message_outcome_from(rank, make(id), provenance),
            Provenance::Other => {
                mc.add_message_outcome_by(rank, make(id), provenance, &id.to_be_bytes())
            }
        };
        match outcome {
            SubmitOutcome::Accepted => {}
            SubmitOutcome::Filtered(Refusal::ShareFull(_)) => return (id - first) as usize,
            other => panic!("proof {id}: {other:?}"),
        }
    }
    panic!("40 proofs did not fill the share");
}

/// The ids of the proofs in a proposal.
fn ids(taken: &[(Vec<u8>, bool)], of: &HashMap<[u8; 32], u32>) -> Vec<u32> {
    taken
        .iter()
        .filter_map(|(data, _)| of.get(&sha256(data)).copied())
        .collect()
}

/// Proofs held with frames to spare do not hold a frame's seal budget ahead
/// of settlements due sooner that arrived after them.
#[test]
fn a_proposal_carries_the_proofs_due_soonest_first() {
    let mc = global_collector();
    let per_frame = SEAL_BYTES_PER_PROPOSAL / soon(0).len();
    let mut of = HashMap::new();
    for id in 1..=per_frame as u32 {
        let bytes = late(id);
        of.insert(sha256(&bytes), id);
        assert_eq!(mc.add_message_outcome(1, bytes), SubmitOutcome::Accepted);
    }
    for id in [101, 102] {
        let bytes = soon(id);
        of.insert(sha256(&bytes), id);
        assert_eq!(mc.add_message_outcome(1, bytes), SubmitOutcome::Accepted);
    }
    let taken = mc
        .snapshot_for_proposal(1, SEAL_BYTES_PER_PROPOSAL, 10_000, None, &[])
        .unwrap();
    let taken = ids(&taken, &of);
    eprintln!("REACH seal-deadline order taken={taken:?}");
    assert!(
        taken.contains(&101) && taken.contains(&102),
        "seal-deadline order: the frame took {taken:?}, not the settlements 101 and 102 due before the seals"
    );
    assert_eq!(taken.len(), per_frame, "the budget still fills");
}

/// A full share of held proofs makes room for a proof due sooner than some
/// it holds: the one due latest, newest first, leaves. A proof due no sooner
/// than every held one is refused for now, as before.
#[test]
fn a_full_share_makes_room_for_a_proof_due_sooner() {
    let mc = knowing(now());
    let mut of = HashMap::new();
    let mut held = 0u32;
    for id in 1..=40u32 {
        let bytes = late(id);
        of.insert(sha256(&bytes), id);
        match mc.add_message_outcome(1, bytes) {
            SubmitOutcome::Accepted => held = id,
            SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals)) => break,
            other => panic!("seal {id}: {other:?}"),
        }
    }
    assert_eq!(
        held as usize,
        SEAL_BYTES_HELD / late(0).len(),
        "seal-deadline equal: a proof due with the held ones took room while filling the share"
    );
    assert_eq!(
        mc.add_message_outcome(1, late(1000)),
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals)),
        "seal-deadline equal: a proof due with the held ones takes no room"
    );
    let bytes = soon(101);
    of.insert(sha256(&bytes), 101);
    let outcome = mc.add_message_outcome(1, bytes);
    eprintln!("REACH seal-deadline evict outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "seal-deadline evict: a settlement due before every held seal was refused"
    );
    assert_eq!(mc.pending_count(1), held as usize, "one seal left for it");
    let taken = mc
        .snapshot_for_proposal(1, SEAL_BYTES_PER_PROPOSAL, 10_000, None, &[])
        .unwrap();
    let taken = ids(&taken, &of);
    assert_eq!(taken.first(), Some(&1), "the oldest seal stays");
    assert!(
        taken.contains(&101) && !taken.contains(&held),
        "seal-deadline evict-latest: the frame took {taken:?}; the newest seal {held} should have left for 101"
    );
}

/// A proof whose window has ended at the frame proposed rides no frame
/// (GLOBAL refuses it), and leaves at the next finalization; it cannot make
/// room for itself either.
#[test]
fn a_proof_past_its_window_rides_no_frame() {
    let end = settlement_window(EPOCH).1;
    let mc = global_collector();
    assert_eq!(mc.add_message_outcome(50, soon(1)), SubmitOutcome::Accepted);
    let taken = mc
        .snapshot_for_proposal(50, SEAL_BYTES_PER_PROPOSAL, 10_000, Some(end), &[])
        .unwrap();
    eprintln!("REACH seal-deadline closed taken={}", taken.len());
    assert!(
        taken.is_empty(),
        "seal-deadline closed: a proposal of frame {end} carried a settlement whose window ended there"
    );
    mc.note_finalized_frame(end - 1);
    for rank in 1..=RETENTION_WINDOW + 1 {
        mc.prune_after_finalization(rank);
    }
    assert_eq!(
        mc.pending_count(50),
        0,
        "seal-deadline closed-drop: a proof due by the next frame to finalize is still held"
    );
}

/// A proof whose window ends by the next frame to finalize takes no room
/// from held proofs: it is refused for good.
#[test]
fn a_proof_past_its_window_makes_no_room() {
    let end = settlement_window(EPOCH).1;
    let mc = global_collector();
    for id in 1..=40u32 {
        if mc.add_message_outcome(1, late(id)) != SubmitOutcome::Accepted {
            break;
        }
    }
    let held = mc.pending_count(1);
    mc.note_finalized_frame(end - 1);
    let outcome = mc.add_message_outcome(1, soon(101));
    eprintln!("REACH seal-deadline closed-room outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Filtered(Refusal::WindowEnded),
        "seal-deadline closed-room: a settlement past its window took room"
    );
    assert_eq!(mc.pending_count(1), held);
}

/// A proof arriving after its window ended, the next frame to finalize
/// being the frame it ends at, is refused for good, from any sender: it is
/// never held, so it never counts toward a share, never takes room, and no
/// finalization drops it as closed. Its line counts it.
#[test]
fn a_proof_past_its_window_is_refused_for_good() {
    let end = settlement_window(EPOCH).1;
    let mc = knowing(end - 1);
    let (own, relayed) = (soon(1), soon(2));
    let outcomes = [
        mc.add_message_outcome(1, own.clone()),
        mc.add_message_outcome_by(1, relayed.clone(), Provenance::Prover, b"relay"),
    ];
    eprintln!("REACH window-ended refused outcomes={outcomes:?}");
    for outcome in outcomes {
        assert_eq!(
            outcome,
            SubmitOutcome::Filtered(Refusal::WindowEnded),
            "window-ended: a proof whose window ended at the next frame to finalize was not refused for good"
        );
    }
    assert!(!Refusal::WindowEnded.retryable());
    assert!(
        !holds(&mc, &own) && !holds(&mc, &relayed),
        "window-ended: a refused proof is held"
    );
    assert_eq!(
        Seals::held(&mc.buffers.read().unwrap()),
        Seals::default(),
        "window-ended: a refused proof counts toward a share"
    );
    let mut late = mc.late_seals.lock().unwrap();
    assert_eq!(
        (late.refused, late.provers),
        (1, 1),
        "window-ended: the first refusal is logged at once and the second counted for the next line"
    );
    assert_eq!(
        late.report(Instant::now() + LATE_SEAL_LINE_EVERY),
        Some((1, 1))
    );
}

/// A proof whose window ends one frame after the next frame to finalize
/// still rides that frame: it is held, in the provers' share.
#[test]
fn a_proof_due_one_frame_after_the_next_is_held() {
    let end = settlement_window(EPOCH).1;
    let mc = knowing(end - 2);
    let outcome = mc.add_message_outcome(50, soon(1));
    eprintln!("REACH window-ended boundary outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "window-ended boundary: a proof the next frame to finalize can carry was refused"
    );
    assert!(holds(&mc, &soon(1)));
    assert_eq!(
        Seals::held(&mc.buffers.read().unwrap()).prover,
        (1, soon(1).len())
    );
    let taken = mc
        .snapshot_for_proposal(50, SEAL_BYTES_PER_PROPOSAL, 10_000, Some(end - 1), &[])
        .unwrap();
    assert_eq!(
        taken.len(),
        1,
        "window-ended boundary: the next frame does not carry it"
    );
}

/// The line for proofs refused past their window: the first at once, then
/// at most one a minute, each counting those since the one before, and the
/// last count once they stop.
#[test]
fn proofs_refused_past_their_window_log_a_bounded_count() {
    let late = |frame| LateSeal {
        member: None,
        sender: "local".into(),
        window_end: frame,
        frame,
    };
    let start = Instant::now();
    let mut seals = LateSeals::default();
    seals.note(start, true, late(1));
    assert_eq!(
        (seals.refused, seals.logged),
        (0, Some(start)),
        "the first at once"
    );
    seals.note(start + Duration::from_secs(1), false, late(2));
    seals.note(start + Duration::from_secs(59), true, late(3));
    let quiet = seals.report(start + Duration::from_secs(59));
    let end = seals.report(start + LATE_SEAL_LINE_EVERY);
    eprintln!("REACH window-ended line quiet={quiet:?} end={end:?}");
    assert_eq!(quiet, None, "window-ended line: two lines within a minute");
    assert_eq!(
        end,
        Some((2, 1)),
        "window-ended line: the last count is not logged once they stop"
    );
    assert_eq!(
        seals.report(start + 3 * LATE_SEAL_LINE_EVERY),
        None,
        "nothing to log"
    );
}

/// A frame finalized while a proof is filed, after its window was first
/// judged, ends its window: judged again under the buffers' lock, it is
/// refused for good, never held for that finalization to drop as closed.
#[test]
fn a_proof_whose_window_ends_while_it_is_filed_is_refused() {
    let end = settlement_window(EPOCH).1;
    let mc = std::sync::Arc::new(knowing(end - 2));
    let racer = mc.clone();
    set_file_gap_hook(Box::new(move || racer.note_finalized_frame(end - 1)));
    let outcome = mc.add_message_outcome(50, soon(1));
    eprintln!("REACH window-ended race outcome={outcome:?}");
    assert_eq!(mc.next_seal_frame(), end, "the hook finalized no frame");
    assert_eq!(
        outcome,
        SubmitOutcome::Filtered(Refusal::WindowEnded),
        "window-ended race: a proof whose window ended while it was filed was held"
    );
    assert!(!holds(&mc, &soon(1)));
}

/// A persistent-sector capacity message for `epoch` from member `member`,
/// carrying a certificate.
fn capacity(member: u8, epoch: u64) -> Vec<u8> {
    use quil_crypto::persistent_storage::{Certificate, Profile};
    use quil_execution::global_intrinsic::persistent_storage::CapacityMessage;
    let message = CapacityMessage {
        member: [member; 32],
        epoch,
        certificate: Certificate {
            profile: Profile::Eleven,
            sector: [member; 32],
            n: 32,
            columns: [0; 32],
            labels: [0; 32],
        },
        signed_at: 0,
        signature: Vec::new(),
        proof: vec![member; 1_000],
    };
    CanonicalMessageBundle {
        requests: vec![Some(CanonicalMessageRequest {
            inner_type_prefix: TYPE_STORAGE_EPOCH_PROOF,
            inner_bytes: message.envelope().to_canonical_bytes(),
        })],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// A capacity message is no held storage epoch proof: the seal window its
/// envelope names refuses nothing, as GLOBAL takes a certificate for an
/// epoch until three epochs later. One whose envelope's window ended by
/// the next frame to finalize is held.
#[test]
fn a_capacity_message_is_not_refused_by_its_envelopes_window() {
    let bytes = capacity(9, EPOCH + 2);
    let message = CollectedMessage::new(bytes.clone());
    let end = message
        .window_end
        .expect("a capacity message's envelope names a window end");
    let mc = knowing(end);
    assert!(!message.held_seal());
    assert!(window_ended(end, mc.next_seal_frame()));
    let outcome = mc.add_message_outcome(1, bytes.clone());
    eprintln!("REACH window-ended capacity outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "window-ended capacity: a capacity message was refused by its envelope's window"
    );
    assert!(holds(&mc, &bytes));
}

/// The line for proofs refused past their window names the member a proof
/// names only for a proof that may wait: this node's own proof, or one its
/// member sent. Another sender's late proof names its sender alone.
#[test]
fn a_late_proofs_line_names_its_member_only_from_that_member() {
    let end = settlement_window(EPOCH).1;
    let mc = knowing(end - 1);
    let mut member = [0u8; 32];
    member[..4].copy_from_slice(&1u32.to_be_bytes());
    mc.set_sender_member(move |peer| (peer == b"m").then_some(member));
    // Within a minute of a line: the latest stays to be read.
    mc.late_seals.lock().unwrap().logged = Some(Instant::now());
    let latest = |peer: &[u8]| {
        assert_eq!(
            mc.add_message_outcome_by(1, soon(1), Provenance::Prover, peer),
            SubmitOutcome::Filtered(Refusal::WindowEnded)
        );
        let seals = mc.late_seals.lock().unwrap();
        let latest = seals.latest.as_ref().expect("a refusal is the latest");
        (latest.member, latest.sender.clone())
    };
    let (own, _) = latest(b"m");
    let (relayed, sender) = latest(b"r");
    assert_eq!(
        mc.add_message_outcome(1, soon(1)),
        SubmitOutcome::Filtered(Refusal::WindowEnded)
    );
    let (local, local_sender) = {
        let seals = mc.late_seals.lock().unwrap();
        let latest = seals.latest.as_ref().expect("a refusal is the latest");
        (latest.member, latest.sender.clone())
    };
    eprintln!("REACH window-ended member own={own:?} relayed={relayed:?} local={local:?}");
    assert_eq!(
        own,
        Some(member),
        "a member's own late proof does not name it"
    );
    assert_eq!(
        (local, local_sender),
        (Some(member), sender_label(Sender::Local)),
        "window-ended member local: this node's own late proof does not name its member"
    );
    assert_eq!(
        relayed, None,
        "window-ended member: another sender's late proof names the member it claims"
    );
    assert_eq!(sender, sender_label(Sender::Peer(b"r")));
}

/// A late proof's count left within a minute of the last line is logged by
/// the node's timer ([`MessageCollector::report_counts_left`]) once that
/// minute has passed, though no frame finalizes: a GLOBAL stall keeps it.
#[test]
fn a_late_proofs_count_is_logged_by_the_timer_through_a_global_stall() {
    let end = settlement_window(EPOCH).1;
    let mc = knowing(end - 1);
    let frame = mc.next_seal_frame();
    for peer in [&b"a"[..], b"b"] {
        assert_eq!(
            mc.add_message_outcome_by(1, soon(1), Provenance::Prover, peer),
            SubmitOutcome::Filtered(Refusal::WindowEnded)
        );
    }
    let pending = mc.late_seals.lock().unwrap().refused;
    assert_eq!(
        pending, 1,
        "the first is logged at once, the second pending"
    );
    let quiet = mc.report_counts_left_at(Instant::now() + LATE_SEAL_LINE_EVERY / 2);
    let logged =
        mc.report_counts_left_at(Instant::now() + LATE_SEAL_LINE_EVERY + Duration::from_secs(1));
    eprintln!("REACH window-ended drain quiet={quiet:?} logged={logged:?}");
    assert_eq!(mc.next_seal_frame(), frame, "a frame finalized");
    assert_eq!(quiet, None, "window-ended drain: two lines within a minute");
    assert_eq!(
        logged,
        Some((1, 1)),
        "window-ended drain: a count pending over a minute is not logged without a finalization"
    );
}

/// Until the collector knows the current frame (none proposed or
/// finalized, as after a restart), a proof's own window end proves nothing:
/// one whose window ended long ago takes no held proof's room.
#[test]
fn a_full_share_makes_no_room_before_the_frame_is_known() {
    let mc = global_collector();
    let held = fill(&mc, 1, Provenance::Prover, 1, late);
    let outcome = mc.add_message_outcome(1, proof(101, 0, true));
    eprintln!("REACH seal-deadline unknown-frame outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals)),
        "seal-deadline unknown-frame: a proof of epoch 0 took room before the frame was known"
    );
    assert_eq!(
        mc.pending_count(1),
        held,
        "seal-deadline unknown-frame: a held proof left before the frame was known"
    );
}

/// A finalized frame tells a collector that has proposed none, as after a
/// restart, the current frame: a full share makes room for a proof due
/// sooner than some it holds, and none for one whose window that frame
/// ended.
#[test]
fn a_finalized_frame_tells_the_collector_the_current_frame() {
    let mc = global_collector();
    let held = fill(&mc, 1, Provenance::Prover, 1, late);
    mc.note_finalized_frame(settlement_window(EPOCH).1 - 1);
    let outcome = mc.add_message_outcome(1, soon(101));
    eprintln!("REACH seal-deadline finalized-closed outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Filtered(Refusal::WindowEnded),
        "seal-deadline finalized-closed: a settlement due by the next frame to finalize took room"
    );
    assert_eq!(mc.pending_count(1), held);
    let mc = global_collector();
    let held = fill(&mc, 1, Provenance::Prover, 1, late);
    mc.note_finalized_frame(now());
    let outcome = mc.add_message_outcome(1, soon(101));
    eprintln!("REACH seal-deadline finalized outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "seal-deadline finalized: a settlement due before every held seal was refused after a finalized frame"
    );
    assert_eq!(mc.pending_count(1), held, "one seal left for it");
}

/// Names member `id` the sender `id.to_be_bytes()` ([`fill`]'s other
/// senders), whose seats owe every part its proofs claim.
fn senders_are_members(mc: &MessageCollector) {
    mc.set_sender_member(|peer| Some(member_of(u32::from_be_bytes(peer.try_into().ok()?))));
    mc.set_seat_claims(|_, _| true);
}

/// Other senders' share makes room for a proof due sooner its member sends,
/// as the active provers' does.
#[test]
fn an_other_senders_full_share_makes_room_for_a_proof_due_sooner() {
    let mc = knowing(now());
    senders_are_members(&mc);
    let held = fill(&mc, 1, Provenance::Other, 1, late);
    let outcome = mc.add_message_outcome_by(1, soon(101), Provenance::Other, &101u32.to_be_bytes());
    eprintln!("REACH seal-deadline other-evict outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "seal-deadline other-evict: another sender's settlement due before every held seal was refused"
    );
    assert_eq!(mc.pending_count(1), held, "one seal left for it");
}

/// Another sender's proof over a frame's seal budget due sooner, its
/// member's, takes the room of one held due later, as any proof does: other
/// senders' share holds one such proof by its bytes alone, so a far-window
/// one keeps no sooner one out until it ends. Each carries the longest
/// proof field a proof decodes with, so its window end is read: one longer
/// decodes as no proof, and a proof of unknown window takes no room.
#[test]
fn an_other_senders_proof_over_a_frame_due_sooner_takes_a_later_ones_room() {
    let budget = quil_types::consensus::STORAGE_SEAL_BYTES_PER_FRAME;
    let longest = MAX_PROOF_LEN as usize;
    let mc = knowing(now());
    senders_are_members(&mc);
    let later = sized(1, EPOCH + 1, false, longest);
    let sooner = sized(2, EPOCH, true, longest);
    for message in [&later, &sooner] {
        assert!(
            message.len() > budget && storage_kinds(message).window_end.is_some(),
            "a proof over a frame's seal budget that decodes, of {} bytes",
            message.len()
        );
    }
    assert_eq!(
        mc.add_message_outcome_by(1, later.clone(), Provenance::Other, &1u32.to_be_bytes()),
        SubmitOutcome::Accepted,
        "another sender's proof over a frame's seal budget, due later, held first"
    );
    let outcome =
        mc.add_message_outcome_by(1, sooner.clone(), Provenance::Other, &2u32.to_be_bytes());
    eprintln!("REACH seal-deadline other-oversize-evict outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "SEAL-SEAT-OTHERS: another sender's proof over a frame's seal budget due sooner waited for one due later"
    );
    assert!(
        holds(&mc, &sooner) && !holds(&mc, &later),
        "the one due later left for it"
    );
}

/// A full share makes room only from its own proofs: a proof due sooner
/// than the other share's takes none of its room.
#[test]
fn a_full_share_takes_no_room_from_the_other_share() {
    for (own, other) in [
        (Provenance::Prover, Provenance::Other),
        (Provenance::Other, Provenance::Prover),
    ] {
        let mc = knowing(now());
        let held = fill(&mc, 1, own, 1, soon) + fill(&mc, 1, other, 100, late);
        let outcome = mc.add_message_outcome_from(1, soon(200), own);
        eprintln!("REACH seal-deadline shares-apart {own:?} outcome={outcome:?}");
        let share = if own == Provenance::Prover {
            Share::Seals
        } else {
            Share::OtherSeals
        };
        assert_eq!(outcome, SubmitOutcome::Filtered(Refusal::ShareFull(share)));
        assert_eq!(
            mc.pending_count(1),
            held,
            "seal-deadline shares-apart: a {own:?} proof took room from the other share"
        );
    }
}

/// When the proofs due later cannot free the room a proof needs, none of
/// them leaves.
#[test]
fn a_share_that_cannot_make_room_drops_nothing() {
    let mc = knowing(now());
    let held = fill(&mc, 1, Provenance::Prover, 1, soon);
    assert_eq!(
        mc.add_message_outcome(1, sized(500, EPOCH + 1, false, 1_000)),
        SubmitOutcome::Accepted,
        "a small seal fits beside the settlements"
    );
    let outcome = mc.add_message_outcome(1, soon(101));
    eprintln!("REACH seal-deadline short outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals))
    );
    assert_eq!(
        mc.pending_count(1),
        held + 1,
        "seal-deadline short: a held seal left though its room could not take the settlement"
    );
}

/// A proposal's frame may be abandoned, as one built on ancestors not yet
/// finalized: only a finalized frame ends a held proof's window. A proof
/// due after the next frame to finalize stays held, takes no other's room
/// as past its window, and rides that frame.
#[test]
fn an_abandoned_proposal_ends_no_window() {
    let end = settlement_window(EPOCH).1;
    let mc = knowing(end - 3);
    let held = fill(&mc, 1, Provenance::Prover, 1, soon);
    // A proposal of a frame past the settlements' windows, never finalized.
    mc.snapshot_for_proposal(1, 0, 0, Some(end + 1), &[])
        .unwrap();
    let outcome = mc.add_message_outcome(1, late(200));
    eprintln!("REACH seal-deadline abandoned outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Seals)),
        "seal-deadline abandoned: a seal took the room of settlements an abandoned proposal passed"
    );
    for rank in 1..=RETENTION_WINDOW + 1 {
        mc.prune_after_finalization(rank);
    }
    assert_eq!(
        mc.pending_count(1),
        held,
        "seal-deadline abandoned: settlements an abandoned proposal passed left"
    );
    let taken = mc
        .snapshot_for_proposal(1, SEAL_BYTES_PER_PROPOSAL, 10_000, Some(end - 2), &[])
        .unwrap();
    assert!(!taken.is_empty(), "the next frame carries the settlements");
}

/// A full share makes room first from proofs past their window, before
/// any due later than the proof it takes.
#[test]
fn a_full_share_makes_room_from_proofs_past_their_window_first() {
    let mc = global_collector();
    let closed = proof(1, EPOCH - 1, true);
    assert_eq!(
        mc.add_message_outcome(1, closed.clone()),
        SubmitOutcome::Accepted
    );
    let held = 1 + fill(&mc, 1, Provenance::Prover, 2, late);
    let newest = late(1 + held as u32);
    assert!(holds(&mc, &late(held as u32)) && !holds(&mc, &newest));
    mc.note_finalized_frame(now());
    let outcome = mc.add_message_outcome(1, soon(101));
    eprintln!("REACH seal-deadline closed-first outcome={outcome:?}");
    assert_eq!(outcome, SubmitOutcome::Accepted);
    assert!(
        !holds(&mc, &closed) && holds(&mc, &late(held as u32)),
        "seal-deadline closed-first: a seal due later left before the settlement past its window"
    );
}

/// A proof another sender delivered and an active prover then sent moves
/// to the provers' share: proofs due sooner take its room there.
#[test]
fn a_promoted_proof_makes_room_in_the_provers_share() {
    let mc = knowing(now());
    let promoted = late(1);
    assert_eq!(
        mc.add_message_outcome_from(1, promoted.clone(), Provenance::Other),
        SubmitOutcome::Accepted
    );
    assert_eq!(
        mc.add_message_outcome_from(1, promoted.clone(), Provenance::Prover),
        SubmitOutcome::Duplicate
    );
    let held = fill(&mc, 1, Provenance::Prover, 100, soon);
    eprintln!("REACH seal-deadline promote-index held={held}");
    assert!(
        !holds(&mc, &promoted),
        "seal-deadline promote-index: settlements found no room in the seal promoted to the provers' share"
    );
    assert_eq!(mc.pending_count(1), held);
}

/// An active prover's copy of a proof another sender delivered makes room
/// in the provers' full share as its submit would, so it rides with theirs.
#[test]
fn a_promotion_into_a_full_share_makes_room_for_a_proof_due_sooner() {
    let mc = knowing(now());
    let mut of = HashMap::new();
    let promoted = soon(101);
    of.insert(sha256(&promoted), 101);
    assert_eq!(
        mc.add_message_outcome_from(1, promoted.clone(), Provenance::Other),
        SubmitOutcome::Accepted
    );
    let held = 1 + fill(&mc, 1, Provenance::Prover, 1, late);
    let outcome = mc.add_message_outcome_from(1, promoted, Provenance::Prover);
    eprintln!("REACH seal-deadline promote-evict outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Duplicate,
        "seal-deadline promote-evict: a prover's copy of a settlement due before every held seal was refused"
    );
    assert_eq!(mc.pending_count(1), held - 1, "one seal left for it");
    let taken = mc
        .snapshot_for_proposal(1, SEAL_BYTES_PER_PROPOSAL, 10_000, None, &[])
        .unwrap();
    assert_eq!(ids(&taken, &of), [101], "the settlement rides first");
}

/// A sender over its share of held proofs makes no room in a full share:
/// its member's proofs due sooner would otherwise drop every member's proof
/// due later, one submit at a time. Its proofs within its share make room.
#[test]
fn a_sender_over_its_share_makes_no_room() {
    let mc = knowing(now());
    let held = fill(&mc, 1, Provenance::Prover, 1, late);
    let sender = &101u32.to_be_bytes();
    senders_are_members(&mc);
    let mut made_room = 0;
    let outcome = loop {
        let seat = of_shard(101, &[made_room as u8; 32], EPOCH, true, LEN);
        let outcome = mc.add_message_outcome_by(1, seat, Provenance::Prover, sender);
        if outcome != SubmitOutcome::Accepted || made_room == 8 {
            break outcome;
        }
        made_room += 1;
    };
    eprintln!("REACH seal-deadline sender-evict made_room={made_room} outcome={outcome:?}");
    assert!(
        (1..8).contains(&made_room),
        "the sender's proofs within its share make room"
    );
    assert_eq!(
        outcome,
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender))
    );
    let late_held = (1..=held as u32)
        .filter(|&id| holds(&mc, &late(id)))
        .count();
    assert_eq!(
        late_held,
        held - made_room as usize,
        "SEAL-EVICT-SENDER: a proof over its sender's share dropped a held proof"
    );
}

/// A prover's copy over its own share promotes nothing and makes no room
/// in the provers' full share: its copies of other senders' proofs due
/// sooner would otherwise drop every member's proof due later.
#[test]
fn a_promotion_over_its_senders_share_makes_no_room() {
    let mc = knowing(now());
    let promoted = soon(101);
    assert_eq!(
        mc.add_message_outcome_by(1, promoted.clone(), Provenance::Other, b"relay"),
        SubmitOutcome::Accepted
    );
    let prover = b"one prover";
    let mut own = 0;
    let refused = loop {
        let outcome = mc.add_message_outcome_by(1, late(1 + own), Provenance::Prover, prover);
        if outcome != SubmitOutcome::Accepted || own == 8 {
            break outcome;
        }
        own += 1;
    };
    assert!(
        (1..8).contains(&own)
            && refused == SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender)),
        "the prover holds its share of proofs due later"
    );
    // This node's proofs fill the room left: one more would drop one of
    // the prover's, not vouched for.
    let filled = SEAL_BYTES_HELD / late(1).len() - own as usize;
    for id in 100..100 + filled as u32 {
        assert_eq!(
            mc.add_message_outcome_from(1, late(id), Provenance::Prover),
            SubmitOutcome::Accepted,
            "premise: room for this node's proof {id}"
        );
    }
    let late_held = || {
        (1..=own)
            .chain(100..100 + filled as u32)
            .filter(|&id| holds(&mc, &late(id)))
            .count()
    };
    let before = late_held();
    assert_eq!(
        before,
        own as usize + filled,
        "the provers' share is full of later proofs"
    );
    let outcome = mc.add_message_outcome_by(1, promoted.clone(), Provenance::Prover, prover);
    eprintln!("REACH seal-deadline promote-sender outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Sender))
    );
    assert_eq!(
        late_held(),
        before,
        "SEAL-PROMOTE-EVICT-SENDER: a copy over its sender's share dropped a held proof"
    );
    assert!(holds(&mc, &promoted), "the other sender's proof stays held");
}

/// A shard frame header for shard `addr`, about `len` bytes.
fn header(addr: u8, len: usize) -> Vec<u8> {
    use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
    let header = FrameHeader {
        address: vec![addr; 32],
        frame_number: 1,
        global_frame_number: 99,
        output: vec![addr; len],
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

/// A proof due sooner takes no held proof's room when its own rank has no
/// room for it: that rank refuses it all the same.
#[test]
fn a_full_rank_makes_no_room() {
    let mc = knowing(now());
    let held = fill(&mc, 1, Provenance::Prover, 1, late);
    // Rank 2 full: other messages fill their part, verified shard headers
    // the rest (unverified ones stop at their share, `UNVERIFIED_PER_RANK`).
    for i in 0..70u32 {
        let mut filler = vec![0u8; 1 << 20];
        filler[..4].copy_from_slice(&i.to_be_bytes());
        mc.add_message_outcome(2, filler);
    }
    let mut addr = 0u8;
    for len in [1 << 20, 1 << 18, 1 << 16] {
        loop {
            addr += 1;
            match mc.admit(
                2,
                header(addr, len),
                true,
                Provenance::Prover,
                Sender::Local,
            ) {
                SubmitOutcome::Accepted => {}
                SubmitOutcome::Filtered(Refusal::RankFull | Refusal::ShareFull(_)) => break,
                other => panic!("header {addr}: {other:?}"),
            }
        }
    }
    let outcome = mc.add_message_outcome(2, soon(101));
    eprintln!("REACH seal-deadline rank-room outcome={outcome:?}");
    assert!(
        matches!(
            outcome,
            SubmitOutcome::Filtered(Refusal::RankFull | Refusal::ShareFull(_))
        ),
        "{outcome:?}"
    );
    assert_eq!(
        mc.pending_count(1),
        held,
        "seal-deadline rank-room: a held seal left for a settlement its full rank refused"
    );
}

/// Settlements due at their window's end and seals with an epoch to spare
/// arrive over the window's first two thirds, together 110% of what its
/// frames carry (12 proofs of 650 KB in a proposal's 8 MiB share). Archives
/// take turns to lead; a sender sends each proof not yet taken to every
/// archive each frame, and one taken again ten frames on while no frame
/// carried it (a worker's next attempt). Every settlement rides before its
/// window ends; the seals take the room left and the frames after.
#[test]
fn settlements_ride_before_their_window_ends_under_110_percent_demand() {
    const ARCHIVES: usize = 2;
    const WINDOW: u64 = 24;
    const RESEND: u64 = 10;
    let end = settlement_window(EPOCH).1;
    let start = end - WINDOW;
    let per_frame = SEAL_BYTES_PER_PROPOSAL / soon(0).len();
    let capacity = WINDOW as usize * per_frame;
    let demand = capacity * 11 / 10;
    struct Sent {
        id: u32,
        settles: bool,
        bytes: Vec<u8>,
        arrives: u64,
        taken_at: Option<u64>,
        carried_at: Option<u64>,
    }
    let mut proofs: Vec<Sent> = (0..demand as u32)
        .map(|id| {
            let settles = id % 5 < 3;
            let bytes = if settles { soon(id) } else { late(id) };
            let arrives = start + u64::from(sha256(&id.to_be_bytes())[0]) % (WINDOW * 2 / 3);
            Sent {
                id,
                settles,
                bytes,
                arrives,
                taken_at: None,
                carried_at: None,
            }
        })
        .collect();
    proofs.sort_by_key(|p| (p.arrives, p.id));
    let of: HashMap<[u8; 32], usize> = proofs
        .iter()
        .enumerate()
        .map(|(index, p)| (sha256(&p.bytes), index))
        .collect();
    let archives: Vec<MessageCollector> = (0..ARCHIVES).map(|_| global_collector()).collect();
    let mut submits = 0usize;
    for frame in start..end + 2 * WINDOW {
        // A refusal for now refuses every proof due no sooner this frame.
        let mut refused: HashSet<(usize, bool)> = HashSet::new();
        for p in proofs.iter_mut() {
            let due = p.carried_at.is_none()
                && p.arrives <= frame
                && (!p.settles || frame < end)
                && p.taken_at.is_none_or(|at| frame >= at + RESEND);
            if !due {
                continue;
            }
            for (a, archive) in archives.iter().enumerate() {
                if refused.contains(&(a, p.settles)) || (!p.settles && refused.contains(&(a, true)))
                {
                    continue;
                }
                submits += 1;
                match archive.add_message_outcome_from(frame, p.bytes.clone(), Provenance::Prover) {
                    SubmitOutcome::Accepted | SubmitOutcome::Duplicate => p.taken_at = Some(frame),
                    SubmitOutcome::Filtered(Refusal::RankFull | Refusal::ShareFull(_)) => {
                        refused.insert((a, p.settles));
                    }
                    other => panic!("proof {}: {other:?}", p.id),
                }
            }
        }
        let leader = &archives[frame as usize % ARCHIVES];
        let taken: Vec<Vec<u8>> = leader
            .snapshot_for_proposal(frame, SEAL_BYTES_PER_PROPOSAL, 10_000, Some(frame), &[])
            .unwrap()
            .into_iter()
            .map(|(data, _)| data)
            .collect();
        for data in &taken {
            if let Some(&index) = of.get(&sha256(data)) {
                proofs[index].carried_at.get_or_insert(frame);
            }
        }
        for archive in &archives {
            archive.mark_finalized(&taken);
            archive.note_finalized_frame(frame);
            archive.prune_after_finalization(frame);
        }
    }
    let settles = proofs.iter().filter(|p| p.settles).count();
    let in_time = proofs
        .iter()
        .filter(|p| p.settles && p.carried_at.is_some_and(|at| at < end))
        .count();
    let seals = proofs.len() - settles;
    let seals_carried = proofs
        .iter()
        .filter(|p| !p.settles && p.carried_at.is_some())
        .count();
    eprintln!(
        "REACH seal-deadline sim capacity={capacity} demand={demand} settles={settles} settled_in_time={in_time} \
         missed={} seals={seals} seals_carried={seals_carried} submits={submits}",
        settles - in_time
    );
    assert_eq!(
        in_time,
        settles,
        "seal-deadline sim: {} of {settles} settlements missed their window at 110% demand",
        settles - in_time
    );
}

/// A rebase files every held proof anew at rank 0, in rank order: a proof
/// held at a later rank than proofs that arrived after it is no newer for
/// it. A full share makes room from the proof taken last, not the one the
/// rebase filed last.
#[test]
fn a_rebased_proof_keeps_its_age_for_room() {
    let mc = knowing(now());
    let oldest = late(1);
    assert_eq!(
        mc.add_message_outcome(5, oldest.clone()),
        SubmitOutcome::Accepted
    );
    let held = 1 + fill(&mc, 2, Provenance::Prover, 2, late);
    let newest = late(held as u32);
    assert!(holds(&mc, &newest), "the share filled through {held}");
    mc.rebase_ranks();
    let outcome = mc.add_message_outcome(0, soon(101));
    eprintln!("REACH seal-age rebase evict outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "a settlement due sooner takes room"
    );
    assert!(
        holds(&mc, &oldest) && !holds(&mc, &newest),
        "REBASED SEAL EVICTED: the rebase made the oldest seal the newest; it left before seal {held}"
    );
}

/// A carry moves a held proof to a later rank: the proofs taken after it
/// at earlier ranks stay the newer. A full share makes room from the
/// proof taken last.
#[test]
fn a_carried_proof_keeps_its_age_for_room() {
    let mc = knowing(now());
    let oldest = late(1);
    assert_eq!(
        mc.add_message_outcome(1, oldest.clone()),
        SubmitOutcome::Accepted
    );
    let held = 1 + fill(&mc, 2, Provenance::Prover, 2, late);
    let newest = late(held as u32);
    assert!(holds(&mc, &newest), "the share filled through {held}");
    mc.carry_forward(3, std::slice::from_ref(&oldest));
    assert!(holds(&mc, &oldest), "the carry keeps the seal");
    let outcome = mc.add_message_outcome(3, soon(101));
    eprintln!("REACH seal-age carry evict outcome={outcome:?}");
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "a settlement due sooner takes room"
    );
    assert!(
        holds(&mc, &oldest) && !holds(&mc, &newest),
        "CARRIED SEAL EVICTED: the carry made the oldest seal the newest; it left before seal {held}"
    );
}

/// Proofs due together ride oldest first: a rebase, which files them anew
/// in rank order, leaves a proof held at a later rank than proofs that
/// arrived after it; a full budget still takes it and leaves the newest.
/// (A frame carries what it takes in filing order.)
#[test]
fn a_rebased_proof_rides_before_later_ones() {
    let mc = global_collector();
    let per_frame = SEAL_BYTES_PER_PROPOSAL / late(0).len();
    let mut of = HashMap::new();
    of.insert(sha256(&late(1)), 1);
    assert_eq!(mc.add_message_outcome(5, late(1)), SubmitOutcome::Accepted);
    for id in 2..=per_frame as u32 + 1 {
        let bytes = late(id);
        of.insert(sha256(&bytes), id);
        assert_eq!(mc.add_message_outcome(2, bytes), SubmitOutcome::Accepted);
    }
    mc.rebase_ranks();
    let taken = mc
        .snapshot_for_proposal(0, SEAL_BYTES_PER_PROPOSAL, 10_000, None, &[])
        .unwrap();
    let taken = ids(&taken, &of);
    eprintln!("REACH seal-age rebase order taken={taken:?}");
    assert_eq!(taken.len(), per_frame, "the budget still fills");
    let newest = per_frame as u32 + 1;
    assert!(
        taken.contains(&1) && !taken.contains(&newest),
        "REBASED SEAL BEHIND LATER: the frame took {taken:?}; the oldest seal 1 should ride before seal {newest}"
    );
}
