//! Reserved messages and a rank's room for shard headers. Held storage
//! epoch proofs and shard headers are reserved messages, which no class
//! share of a rank refuses. A held proof decodes at about a hundred bytes,
//! and the shares of held proofs bound only their bytes, so proofs from
//! signer keys anyone can mint could fill a rank's count of 65,536 messages
//! and every shard header at that rank was refused. A header that arrives
//! while every verification slot is taken is held unverified, from any
//! sender, so forged headers could fill a rank's count the same way. So
//! could one active prover's, whether the verifier was busy, committed
//! state could not judge them yet or the collector had no verifier.

use super::*;
use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
use quil_execution::global_intrinsic::storage_epoch_proof::{
    SeatProof, StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
};
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

/// The epoch whose seats the proofs below seal.
const EPOCH: u64 = 2000;

fn bundle(inner_type_prefix: u32, inner_bytes: Vec<u8>) -> Vec<u8> {
    CanonicalMessageBundle {
        requests: vec![Some(CanonicalMessageRequest {
            inner_type_prefix,
            inner_bytes,
        })],
        timestamp: 0,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// The member whose own signer key is `signer`, four bytes.
fn member(signer: &[u8]) -> [u8; 32] {
    let mut member = [0u8; 32];
    member[..4].copy_from_slice(signer);
    member
}

/// Member `id`'s seal proof for one seat of `epoch`, as small as one
/// decodes: no shard filter and no proof bytes.
fn tiny(id: u32, epoch: u64) -> Vec<u8> {
    let proof = StorageEpochProof {
        member: member(&id.to_be_bytes()),
        seats: vec![SeatProof {
            epoch,
            seals: true,
            ..Default::default()
        }],
        proof: Vec::new(),
    };
    bundle(TYPE_STORAGE_EPOCH_PROOF, proof.to_canonical_bytes())
}

/// Shard `addr`'s frame header, anchored to GLOBAL frame 99.
fn header(addr: u8) -> Vec<u8> {
    header_at(u32::from(addr) * 0x0101_0101, 5)
}

/// Frame `frame` of the shard whose address repeats `id`, anchored to
/// GLOBAL frame 99.
fn header_at(id: u32, frame: u64) -> Vec<u8> {
    copy_at(id, frame, Vec::new())
}

/// [`header_at`] with `output`: another copy of the same shard frame.
fn copy_at(id: u32, frame: u64, output: Vec<u8>) -> Vec<u8> {
    let header = FrameHeader {
        address: id.to_be_bytes().repeat(8),
        frame_number: frame,
        global_frame_number: 99,
        output,
        ..Default::default()
    };
    bundle(TYPE_FRAME_HEADER, header.to_canonical_bytes().unwrap())
}

fn global_collector() -> MessageCollector {
    let mc = MessageCollector::new();
    mc.set_class_shares();
    mc
}

/// [`global_collector`], where a signer key names its [`member`] and every
/// seat owes its proof: one its member's key sends is vouched for
/// ([`CollectedMessage::vouched`]).
fn knowing_members() -> MessageCollector {
    let mc = global_collector();
    mc.set_sender_member(|peer| Some(member(peer)));
    mc.set_seat_claims(|_, _| true);
    mc
}

/// Sends a rank's count of tiny proofs of `epoch` at `rank` as
/// `provenance` delivers them, numbered from `first`, each signer key
/// sending as many as a sender is held; returns how many were held and the
/// signer keys used.
fn flood(
    mc: &MessageCollector,
    rank: u64,
    first: u32,
    epoch: u64,
    provenance: Provenance,
) -> (usize, u32) {
    flood_by(mc, rank, first, epoch, provenance, SEALS_PER_SENDER as u32)
}

/// [`flood`], each signer key sending `per` proofs: at one, each is its
/// own member's.
fn flood_by(
    mc: &MessageCollector,
    rank: u64,
    first: u32,
    epoch: u64,
    provenance: Provenance,
    per: u32,
) -> (usize, u32) {
    let count = MAX_MESSAGES_PER_RANK as u32;
    let held = (first..first + count)
        .filter(|id| {
            let signer = (id / per).to_be_bytes();
            mc.add_message_outcome_by(rank, tiny(*id, epoch), provenance, &signer)
                == SubmitOutcome::Accepted
        })
        .count();
    (held, count / per)
}

/// The premise: a tiny proof decodes as a held storage epoch proof of
/// other senders' share, and a rank's count of them fits that share's bytes.
fn assert_premise() -> usize {
    let proof = CollectedMessage::new(tiny(1, EPOCH));
    assert!(
        proof.class == Class::Reserved && proof.held_seal(),
        "premise: a tiny proof is no reserved held storage epoch proof"
    );
    let len = proof.data.len();
    assert!(
        len * MAX_MESSAGES_PER_RANK <= OTHER_SEAL_BYTES_HELD,
        "premise: {MAX_MESSAGES_PER_RANK} proofs of {len} bytes overrun other senders' share"
    );
    len
}

/// A rank's count of tiny proofs from signer keys anyone can mint leaves
/// room for a shard header at that rank.
#[test]
fn tiny_proofs_from_minted_signers_leave_a_rank_room_for_a_header() {
    let len = assert_premise();
    let mc = global_collector();
    let (held, signers) = flood(&mc, 1, 0, EPOCH, Provenance::Other);
    let pending = mc.pending_count(1);
    eprintln!("HELD-SEAL-FILL rank=1 held={held} pending={pending} len={len} signers={signers}");
    assert_eq!(
        mc.add_message_outcome(1, header(0x11)),
        SubmitOutcome::Accepted,
        "HELD-SEAL-RANK-FILL: {held} proofs of {len} bytes from {signers} minted signer keys \
         left rank 1 holding {pending} messages, and a shard header was refused"
    );
}

/// Members' own tiny proofs due sooner take the room of the earlier rank's
/// at the next rank, and that rank still leaves room for a shard header.
/// Each one held there evicts one of the earlier rank's, whose windows end
/// later: the share full by count, a proof vouched for due sooner still
/// takes a place. One that only claims to be due sooner takes none.
#[test]
fn tiny_proofs_moving_up_a_rank_leave_it_room_for_a_header() {
    let len = assert_premise();
    let mc = knowing_members();
    let (first, _) = flood(&mc, 1, 0, EPOCH, Provenance::Other);
    mc.note_finalized_frame(1);
    let (claims, _) = flood(&mc, 2, 1 << 25, EPOCH - 1, Provenance::Other);
    assert_eq!(
        (claims, mc.pending_count(1)),
        (0, first),
        "HELD-SEAL-RANK-CLAIM: {claims} proofs no member's key sent took the places of rank 1's"
    );
    let (held, signers) = flood_by(&mc, 2, 1 << 24, EPOCH - 1, Provenance::Other, 1);
    let (pending, below) = (mc.pending_count(2), mc.pending_count(1));
    eprintln!(
        "HELD-SEAL-FILL rank=2 held={held} pending={pending} rank1={below} len={len} \
         signers={signers}"
    );
    assert_eq!(
        mc.add_message_outcome(2, header(0x22)),
        SubmitOutcome::Accepted,
        "HELD-SEAL-RANK-MOVE: {held} proofs due sooner took the room of rank 1's ({below} left) \
         and left rank 2 holding {pending} messages, and a shard header was refused"
    );
    assert_eq!(
        (held, below),
        (first, 0),
        "HELD-SEAL-RANK-EVICT: rank 1 held {first}; rank 2's proofs due sooner were held {held} \
         times and left rank 1 {below}: each should take the place of one due later"
    );
}

/// Active provers' own tiny proofs due sooner, at the next rank, each take
/// the place of one due later while the provers' share is full by its
/// count: a share full by count alone keeps room for the proof due first.
#[test]
fn tiny_proofs_from_active_provers_moving_up_a_rank_take_the_places_of_later_ones() {
    let len = assert_premise();
    let mc = knowing_members();
    let (first, _) = flood(&mc, 1, 0, EPOCH, Provenance::Prover);
    assert_eq!(
        first, SEALS_HELD,
        "premise: the provers' share holds its count of tiny proofs"
    );
    mc.note_finalized_frame(1);
    let (held, signers) = flood_by(&mc, 2, 1 << 24, EPOCH - 1, Provenance::Prover, 1);
    let (pending, below) = (mc.pending_count(2), mc.pending_count(1));
    eprintln!(
        "HELD-SEAL-FILL rank=2 prover held={held} pending={pending} rank1={below} len={len} \
         signers={signers}"
    );
    assert_eq!(
        (held, below),
        (first, 0),
        "HELD-SEAL-PROVER-EVICT: rank 1 held {first} provers' proofs; rank 2's due sooner were \
         held {held} times and left rank 1 {below}: each should take the place of one due later"
    );
}

/// Tiny proofs from active provers, sixteen from each key, leave a rank
/// room for a shard header: the provers' share holds a bounded count, far
/// below the rank's reserved room.
#[test]
fn tiny_proofs_from_active_provers_leave_a_rank_room_for_a_header() {
    let len = assert_premise();
    let mc = global_collector();
    let (held, signers) = flood(&mc, 1, 0, EPOCH, Provenance::Prover);
    let pending = mc.pending_count(1);
    eprintln!(
        "HELD-SEAL-FILL rank=1 prover held={held} pending={pending} len={len} signers={signers}"
    );
    assert_eq!(
        mc.add_message_outcome(1, header(0x11)),
        SubmitOutcome::Accepted,
        "HELD-SEAL-PROVER-FILL: {held} proofs of {len} bytes from {signers} active prover keys \
         left rank 1 holding {pending} messages, and a shard header was refused"
    );
    assert!(
        held < RESERVED_MESSAGES_PER_RANK / 16,
        "HELD-SEAL-PROVER-FILL: the provers' share held {held} proofs of {len} bytes"
    );
}

/// Shard headers from senders that are not active provers, arriving while
/// every verification slot is taken, leave a rank room for an active
/// prover's header: only a prover's may be held unverified.
#[test]
fn forged_headers_while_the_verifier_is_busy_leave_a_rank_room_for_a_header() {
    use std::sync::atomic::Ordering::SeqCst;
    use std::sync::{mpsc, Arc, Mutex};
    let mc = Arc::new(global_collector());
    let (entered_tx, entered) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (entered_tx, released) = (Mutex::new(entered_tx), Mutex::new(released));
    mc.set_shard_frame_verifier(Arc::new(move |_: &[u8]| {
        let _ = entered_tx.lock().unwrap().send(());
        let _ = released.lock().unwrap().recv();
        ShardFrameVerdict::Valid
    }));
    let busy: Vec<_> = (0..MAX_CONCURRENT_VERIFICATIONS as u32)
        .map(|shard| {
            let mc = mc.clone();
            let handle =
                std::thread::spawn(move || mc.add_message_outcome(1, header_at(0x7000 + shard, 5)));
            entered.recv().unwrap();
            handle
        })
        .collect();
    let forged = CollectedMessage::new(header_at(1, 6));
    assert!(
        forged.class == Class::Reserved && forged.shard.is_some(),
        "premise: a forged header is no reserved shard frame"
    );
    assert_eq!(
        mc.verifications.load(SeqCst),
        MAX_CONCURRENT_VERIFICATIONS,
        "premise: every verification slot is taken"
    );
    // Frames of 64 shards, distinct, none below a verified frame.
    let count = MAX_MESSAGES_PER_RANK as u64;
    let held = (0..count)
        .filter(|n| {
            let data = header_at(1 + (*n % 64) as u32, 6 + n / 64);
            mc.add_message_outcome_by(1, data, Provenance::Other, b"forger")
                == SubmitOutcome::Accepted
        })
        .count();
    let pending = mc.pending_count(1);
    eprintln!("HELD-SEAL-FILL rank=1 headers held={held} pending={pending}");
    let outcome = mc.add_message_outcome(1, header(0x11));
    drop(release);
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "HELD-HEADER-RANK-FILL: {held} forged headers held unverified while the verifier was \
         busy left rank 1 holding {pending} messages, and an active prover's header was refused"
    );
    assert_eq!(
        held, 0,
        "HELD-HEADER-GATE: {held} headers from a sender that is no active prover were held \
         unverified while the verifier was busy"
    );
    for handle in busy {
        assert_eq!(handle.join().unwrap(), SubmitOutcome::Accepted);
    }
}

/// Why the headers [`one_prover_floods`] sends are held unverified.
#[derive(Clone, Copy, Debug)]
enum Unverified {
    /// Every verification slot is taken.
    Busy,
    /// Committed state cannot judge them yet.
    Unavailable,
    /// The collector has no verifier (it feeds no proposal it verifies).
    NoVerifier,
}

/// One active prover floods a rank's count of distinct forged shard frame
/// headers, held unverified because of `why`; another prover's header and
/// a verified one are then accepted at that rank.
fn one_prover_floods(why: Unverified) {
    use std::sync::atomic::Ordering::SeqCst;
    use std::sync::{mpsc, Arc, Mutex};
    let mc = Arc::new(global_collector());
    let (entered_tx, entered) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (entered_tx, released) = (Mutex::new(entered_tx), Mutex::new(released));
    let mut busy = Vec::new();
    match why {
        Unverified::Busy => {
            mc.set_shard_frame_verifier(Arc::new(move |_: &[u8]| {
                let _ = entered_tx.lock().unwrap().send(());
                let _ = released.lock().unwrap().recv();
                ShardFrameVerdict::Valid
            }));
            for shard in 0..MAX_CONCURRENT_VERIFICATIONS as u32 {
                let mc = mc.clone();
                busy.push(std::thread::spawn(move || {
                    mc.add_message_outcome(1, header_at(0x7000 + shard, 5))
                }));
                entered.recv().unwrap();
            }
            assert_eq!(
                mc.verifications.load(SeqCst),
                MAX_CONCURRENT_VERIFICATIONS,
                "premise: every verification slot is taken"
            );
        }
        Unverified::Unavailable => mc.set_shard_frame_verifier(Arc::new(|_: &[u8]| {
            ShardFrameVerdict::Unavailable("state cannot judge it yet".into())
        })),
        Unverified::NoVerifier => {}
    }
    // Frames of 64 shards, distinct, none below a verified frame.
    let forged = |n: u64| header_at(1 + (n % 64) as u32, 6 + n / 64);
    let count = MAX_MESSAGES_PER_RANK as u64;
    let held = (0..count)
        .filter(|n| {
            mc.add_message_outcome_by(1, forged(*n), Provenance::Prover, b"prover-a")
                == SubmitOutcome::Accepted
        })
        .count();
    assert!(
        held > 0 && !mc.is_verified(&forged(0)),
        "premise ({why:?}): the prover's first forged header is held unverified (held {held})"
    );
    let pending = mc.pending_count(1);
    eprintln!("HELD-SEAL-FILL rank=1 one prover's headers ({why:?}) held={held} pending={pending}");
    let other = mc.add_message_outcome_by(1, header(0x11), Provenance::Prover, b"prover-b");
    let verified = mc.add_verified_message(1, header(0x22));
    drop(release);
    for handle in busy {
        let _ = handle.join().unwrap();
    }
    assert_eq!(
        other,
        SubmitOutcome::Accepted,
        "HELD-HEADER-PROVER-FILL ({why:?}): {held} forged headers from one active prover held \
         unverified left rank 1 holding {pending} messages, and another prover's header was \
         refused"
    );
    assert!(
        verified,
        "HELD-HEADER-PROVER-FILL ({why:?}): {held} forged headers from one active prover held \
         unverified left rank 1 holding {pending} messages, and a verified header was refused"
    );
}

/// One active prover's forged headers, held unverified while every
/// verification slot is taken, leave a rank room for other headers.
#[test]
fn one_provers_forged_headers_on_a_busy_verifier_leave_a_rank_room_for_headers() {
    one_prover_floods(Unverified::Busy);
}

/// One active prover's forged headers, held unverified because committed
/// state cannot judge them yet, leave a rank room for other headers.
#[test]
fn one_provers_forged_headers_state_cannot_judge_leave_a_rank_room_for_headers() {
    one_prover_floods(Unverified::Unavailable);
}

/// One active prover's forged headers, held unverified by a collector with
/// no verifier, leave a rank room for other headers.
#[test]
fn one_provers_forged_headers_without_a_verifier_leave_a_rank_room_for_headers() {
    one_prover_floods(Unverified::NoVerifier);
}

/// A sender that is no active prover is refused only while every
/// verification slot is taken: once one frees, the same header is verified
/// and accepted, so the refusal's retry ends.
#[test]
fn a_busy_verifiers_refusal_ends_when_a_slot_frees() {
    use std::sync::atomic::Ordering::SeqCst;
    use std::sync::{mpsc, Arc, Mutex};
    let mc = Arc::new(global_collector());
    let retried = header_at(1, 6);
    let (entered_tx, entered) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (entered_tx, released) = (Mutex::new(entered_tx), Mutex::new(released));
    let free = retried.clone();
    mc.set_shard_frame_verifier(Arc::new(move |data: &[u8]| {
        if data != free.as_slice() {
            let _ = entered_tx.lock().unwrap().send(());
            let _ = released.lock().unwrap().recv();
        }
        ShardFrameVerdict::Valid
    }));
    let busy: Vec<_> = (0..MAX_CONCURRENT_VERIFICATIONS as u32)
        .map(|shard| {
            let mc = mc.clone();
            let handle =
                std::thread::spawn(move || mc.add_message_outcome(1, header_at(0x7000 + shard, 5)));
            entered.recv().unwrap();
            handle
        })
        .collect();
    assert_eq!(
        mc.verifications.load(SeqCst),
        MAX_CONCURRENT_VERIFICATIONS,
        "premise: every verification slot is taken"
    );
    let submit = || mc.add_message_outcome_by(1, retried.clone(), Provenance::Other, b"peer");
    assert_eq!(
        submit(),
        SubmitOutcome::Filtered(Refusal::VerifierBusy),
        "premise: a sender that is no active prover is refused while the verifier is busy"
    );
    release.send(()).unwrap();
    while mc.verifications.load(SeqCst) >= MAX_CONCURRENT_VERIFICATIONS {
        std::thread::yield_now();
    }
    let outcome = submit();
    eprintln!("HELD-SEAL-FILL rank=1 busy gate end, after a slot freed: {outcome:?}");
    drop(release);
    for handle in busy {
        assert_eq!(handle.join().unwrap(), SubmitOutcome::Accepted);
    }
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "BUSY-GATE-END: a slot freed, yet the header refused while the verifier was busy was \
         refused again"
    );
    assert!(
        mc.is_verified(&retried),
        "BUSY-GATE-END: accepted unverified"
    );
}

/// A sender that is no active prover is refused while another copy of its
/// frame is under verification past [`VERIFICATION_WAIT`], with slots free:
/// once that copy's claim ends (refused as invalid here), the same copy is
/// verified and accepted, so the refusal's retry ends.
#[test]
fn a_slow_copys_busy_refusal_ends_when_its_claim_does() {
    use std::sync::atomic::Ordering::SeqCst;
    use std::sync::{mpsc, Arc, Mutex};
    let mc = Arc::new(global_collector());
    let slow = copy_at(1, 6, vec![0x5a; 32]);
    let retried = header_at(1, 6);
    let (entered_tx, entered) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (entered_tx, released) = (Mutex::new(entered_tx), Mutex::new(released));
    let forged = slow.clone();
    mc.set_shard_frame_verifier(Arc::new(move |data: &[u8]| {
        if data != forged.as_slice() {
            return ShardFrameVerdict::Valid;
        }
        let _ = entered_tx.lock().unwrap().send(());
        let _ = released.lock().unwrap().recv();
        ShardFrameVerdict::Invalid("a forged copy".into())
    }));
    let claimant = {
        let mc = mc.clone();
        std::thread::spawn(move || mc.add_message_outcome(1, slow))
    };
    entered.recv().unwrap();
    assert_eq!(
        mc.verifications.load(SeqCst),
        1,
        "premise: one verification slot is taken, by the slow copy"
    );
    let submit = || mc.add_message_outcome_by(1, retried.clone(), Provenance::Other, b"peer");
    assert_eq!(
        submit(),
        SubmitOutcome::Filtered(Refusal::VerifierBusy),
        "premise: a sender that is no active prover is refused while another copy of its frame \
         is under verification"
    );
    release.send(()).unwrap();
    assert_eq!(
        claimant.join().unwrap(),
        SubmitOutcome::Filtered(Refusal::InvalidShardFrame),
        "premise: the slow copy is refused, its claim ending"
    );
    let outcome = submit();
    eprintln!(
        "HELD-SEAL-FILL rank=1 claim gate end, after the slow copy's claim ended: {outcome:?}"
    );
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "CLAIM-GATE-END: the slow copy's claim ended, yet the copy refused while it was under \
         verification was refused again"
    );
    assert!(
        mc.is_verified(&retried),
        "CLAIM-GATE-END: accepted unverified"
    );
}
