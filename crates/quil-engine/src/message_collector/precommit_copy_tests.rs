//! Which copy of a precommit the collector holds when they differ in their
//! signature or in when they were signed. The signature check is a stand-in
//! that counts its calls; the node's own is tested where it is wired.

use super::*;
use quil_execution::global_intrinsic::persistent_storage::CapacityMessage;
use quil_execution::global_intrinsic::storage_epoch_proof::{
    StorageEpochProof, TYPE_STORAGE_EPOCH_PROOF,
};
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// The member every precommit here names.
const MEMBER: [u8; 32] = [7; 32];
/// The first byte of a signature the stand-in finds signed.
const SIGNED: u8 = 1;

/// [`MEMBER`]'s precommit of `sector` signed at `signed_at`, with a
/// signature of byte `signature`.
fn precommit_of(sector: u8, signed_at: u64, signature: u8) -> Vec<u8> {
    use quil_crypto::persistent_storage::{Certificate, Profile};
    let message = CapacityMessage {
        member: MEMBER,
        epoch: 1500,
        certificate: Certificate {
            profile: Profile::Eleven,
            sector: [sector; 32],
            n: 32,
            columns: [0; 32],
            labels: [0; 32],
        },
        signed_at,
        signature: vec![signature; 666],
        proof: Vec::new(),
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

/// A signed precommit of sector 1.
fn signed(signed_at: u64) -> Vec<u8> {
    precommit_of(1, signed_at, SIGNED)
}

/// The same precommit, its signature not the member's: `id` tells forged
/// copies apart.
fn forged(signed_at: u64, id: u8) -> Vec<u8> {
    assert_ne!(id, SIGNED);
    precommit_of(1, signed_at, id)
}

/// Whether the precommit `data` carries has a [`SIGNED`] signature.
fn is_signed(data: &[u8]) -> bool {
    let bundle = CanonicalMessageBundle::from_canonical_bytes(data).unwrap();
    let request = bundle.requests[0].as_ref().unwrap();
    let proof = StorageEpochProof::from_canonical_bytes(&request.inner_bytes).unwrap();
    CapacityMessage::decode(&proof).unwrap().signature[0] == SIGNED
}

/// `mc` checks signatures by [`is_signed`]; the count is of its checks.
fn checking(mc: MessageCollector) -> (Arc<MessageCollector>, Arc<AtomicUsize>) {
    let checks = Arc::new(AtomicUsize::new(0));
    let count = checks.clone();
    mc.set_precommit_signed(move |data| {
        count.fetch_add(1, Ordering::SeqCst);
        is_signed(data)
    });
    mc.set_sender_member(|peer| (peer == b"member").then_some(MEMBER));
    (Arc::new(mc), checks)
}

/// The GLOBAL mempool of an archive whose last finalized frame is `frame`.
fn global(frame: u64) -> (Arc<MessageCollector>, Arc<AtomicUsize>) {
    let mc = MessageCollector::new();
    mc.set_class_shares();
    mc.note_finalized_frame(frame);
    checking(mc)
}

fn by(mc: &MessageCollector, rank: u64, data: Vec<u8>, peer: &[u8]) -> SubmitOutcome {
    mc.add_message_outcome_by(rank, data, Provenance::Other, peer)
}

/// Every message `mc` holds.
fn held(mc: &MessageCollector) -> Vec<Vec<u8>> {
    let buffers = mc.buffers.read().unwrap();
    buffers
        .values()
        .flat_map(|b| b.messages.values().map(|m| m.data.clone()))
        .collect()
}

/// What `mc` counts of what it holds, rank by rank, ranks holding nothing
/// left out.
fn accounts(mc: &MessageCollector) -> Vec<String> {
    let buffers = mc.buffers.read().unwrap();
    let mut ranks: Vec<_> = buffers.iter().filter(|(_, b)| !b.is_empty()).collect();
    ranks.sort_by_key(|(rank, _)| **rank);
    ranks
        .into_iter()
        .map(|(rank, b)| {
            let s = &b.shares;
            let seen: BTreeSet<_> = b.seen.keys().collect();
            let members: BTreeMap<_, _> = s.members.iter().collect();
            let senders: BTreeMap<_, _> = s.senders.iter().collect();
            let carried: BTreeMap<_, _> = s.carried.iter().collect();
            let precommits: BTreeSet<_> = s.precommits.keys().collect();
            format!(
                "rank {rank}: {} messages of {} bytes; seen {seen:?}; capacity {:?}, unreserved \
                 {:?}, members {members:?}; senders {senders:?}, carried {carried:?} {:?}; \
                 precommits {precommits:?}",
                b.len(),
                b.bytes,
                s.capacity,
                s.unreserved,
                s.carried_total,
            )
        })
        .collect()
}

/// A forged copy that came first gives its place to the member's own, which
/// is what a proposal carries.
#[test]
fn a_signed_precommit_replaces_a_forged_copy() {
    let (mc, _) = global(100);
    assert_eq!(
        by(&mc, 1, forged(101, 2), b"other"),
        SubmitOutcome::Accepted
    );
    let own = signed(100);
    let outcome = by(&mc, 2, own.clone(), b"member");
    assert_eq!(
        outcome,
        SubmitOutcome::Accepted,
        "PRECOMMIT-FORGED-HELD: a forged copy kept the member's own out"
    );
    let copy = mc.proposal_copy(2, 8 << 20, 1000, 101, &[], &[]).unwrap();
    assert!(
        held(&copy) == [own],
        "PRECOMMIT-FORGED-HELD: the proposal carries another copy than the member's own"
    );
}

/// A signed copy too old to be accepted gives its place to one signed since;
/// until then it keeps it.
#[test]
fn a_fresh_precommit_replaces_one_too_old() {
    let (mc, _) = global(100);
    let old = signed(100);
    assert_eq!(by(&mc, 1, old.clone(), b"member"), SubmitOutcome::Accepted);
    mc.note_finalized_frame(109);
    assert_eq!(
        by(&mc, 2, signed(109), b"member"),
        SubmitOutcome::Duplicate,
        "PRECOMMIT-STILL-FRESH: frame 110 takes a copy signed at 100"
    );
    assert!(held(&mc) == [old]);
    mc.note_finalized_frame(110);
    let fresh = signed(110);
    assert_eq!(
        by(&mc, 2, fresh.clone(), b"member"),
        SubmitOutcome::Accepted,
        "PRECOMMIT-OLD-HELD: a copy no frame takes any more kept a fresh one out"
    );
    assert!(held(&mc) == [fresh]);
}

/// A signed copy too old to be accepted, sent again, takes no place, not
/// even a forged copy's.
#[test]
fn a_precommit_too_old_displaces_nothing() {
    let (mc, _) = global(110);
    let first = forged(110, 2);
    assert_eq!(by(&mc, 1, first.clone(), b"other"), SubmitOutcome::Accepted);
    let outcome = by(&mc, 2, signed(100), b"other");
    assert!(
        outcome == SubmitOutcome::Duplicate && held(&mc) == [first],
        "PRECOMMIT-OLD-NEW: a copy no frame takes any more took a place: {outcome:?}"
    );
}

/// A forged copy takes no place: not a signed one's, fresh or too old, and
/// not another forged one's.
#[test]
fn a_forged_copy_displaces_nothing() {
    for (first, finalized) in [(signed(100), 100), (signed(80), 100), (forged(100, 2), 100)] {
        let (mc, _) = global(finalized);
        assert_eq!(
            mc.add_message_outcome(1, first.clone()),
            SubmitOutcome::Accepted
        );
        let before = accounts(&mc);
        for signed_at in [100, 101, 5_000_000] {
            let outcome = by(&mc, 2, forged(signed_at, 3), b"other");
            assert!(
                outcome == SubmitOutcome::Duplicate && accounts(&mc) == before,
                "PRECOMMIT-FORGED-NEW: a forged copy took a held one's place: {outcome:?}"
            );
        }
        assert!(held(&mc) == [first]);
    }
}

/// What the collector counts after a copy took another's place is what it
/// counts after taking that copy alone, with class shares and without.
#[test]
fn a_replacement_counts_as_a_fresh_admission() {
    let collector = |shared: bool| {
        let mc = MessageCollector::new();
        if shared {
            mc.set_class_shares();
        }
        mc.note_finalized_frame(100);
        checking(mc).0
    };
    for (shared, rank) in [(true, 1), (true, 2), (false, 1), (false, 2)] {
        let (replaced, fresh) = (collector(shared), collector(shared));
        assert_eq!(
            by(&replaced, 1, forged(100, 2), b"other"),
            SubmitOutcome::Accepted
        );
        for mc in [&replaced, &fresh] {
            assert_eq!(
                by(mc, rank, signed(101), b"member"),
                SubmitOutcome::Accepted,
                "PRECOMMIT-ACCOUNTS: the signed copy was not taken"
            );
        }
        assert_eq!(
            accounts(&replaced),
            accounts(&fresh),
            "PRECOMMIT-ACCOUNTS: a replacement left other counts than a fresh admission"
        );
    }
}

/// Copies beside a signed and fresh one cost one check in all, the held
/// copy's, whatever signs them.
#[test]
fn copies_beside_a_signed_one_cost_one_check() {
    let (mc, checks) = global(100);
    let own = signed(100);
    assert_eq!(by(&mc, 1, own.clone(), b"member"), SubmitOutcome::Accepted);
    assert_eq!(checks.load(Ordering::SeqCst), 0, "a first copy costs none");
    for id in 2..60 {
        assert_eq!(
            by(&mc, 1, forged(101, id), b"other"),
            SubmitOutcome::Duplicate
        );
        assert_eq!(
            by(&mc, 1, precommit_of(1, 101, SIGNED), b"member"),
            SubmitOutcome::Duplicate,
            "PRECOMMIT-STAYS: a second signed copy displaced a signed and fresh one"
        );
    }
    assert!(held(&mc) == [own]);
    let checks = checks.load(Ordering::SeqCst);
    assert_eq!(
        checks, 1,
        "PRECOMMIT-REMEMBERED: the held copy was checked again"
    );
}

/// Forged copies buy a sender a bounded number of checks a finalized frame,
/// and any number of senders too; the member's own copy still goes in.
#[test]
fn forged_copies_buy_a_bounded_number_of_checks() {
    let (mc, checks) = global(100);
    assert_eq!(
        by(&mc, 1, forged(100, 2), b"other"),
        SubmitOutcome::Accepted
    );
    let flood = |peer: &[u8]| {
        let before = checks.load(Ordering::SeqCst);
        for id in 3..=60 {
            assert_eq!(by(&mc, 1, forged(100, id), peer), SubmitOutcome::Duplicate);
        }
        checks.load(Ordering::SeqCst) - before
    };
    let one = flood(b"other");
    assert!(
        one <= 33,
        "PRECOMMIT-CHECKS-BOUNDED: one sender bought {one} checks in a frame"
    );
    assert_eq!(flood(b"other"), 0, "its checks are spent");
    let many: usize = (0..100u32).map(|peer| flood(&peer.to_be_bytes())).sum();
    assert!(
        many <= 64 * 32,
        "PRECOMMIT-CHECKS-BOUNDED: 100 senders bought {many} checks in a frame"
    );
    mc.note_finalized_frame(101);
    assert_eq!(flood(b"other"), 32, "another frame, other checks");
    for peer in 0..100u32 {
        flood(&peer.to_be_bytes());
    }
    let own = signed(101);
    assert_eq!(
        by(&mc, 1, own.clone(), b"member"),
        SubmitOutcome::Accepted,
        "PRECOMMIT-MEMBER-CHECKED: other senders' forged copies spent the member's check"
    );
    assert!(held(&mc) == [own]);
}

/// A signed copy its sender's share has no room for leaves the held one in
/// place.
#[test]
fn a_refused_replacement_leaves_the_held_copy() {
    let (mc, _) = global(100);
    for sector in 2..2 + CAPACITY_MESSAGES_PER_MEMBER as u8 {
        assert_eq!(
            by(&mc, 1, precommit_of(sector, 100, SIGNED), b"member"),
            SubmitOutcome::Accepted
        );
    }
    let first = forged(100, 2);
    assert_eq!(by(&mc, 1, first.clone(), b"other"), SubmitOutcome::Accepted);
    let before = accounts(&mc);
    assert_eq!(
        by(&mc, 1, signed(100), b"member"),
        SubmitOutcome::Filtered(Refusal::ShareFull(Share::Member))
    );
    assert!(
        accounts(&mc) == before && held(&mc).contains(&first),
        "PRECOMMIT-PUT-BACK: a refused copy took the held one out"
    );
}

/// A signed copy filed while another's signatures are checked keeps it out.
#[test]
fn a_copy_filed_during_the_checks_is_looked_at_again() {
    let (mc, _) = global(100);
    assert_eq!(
        by(&mc, 1, forged(100, 2), b"other"),
        SubmitOutcome::Accepted
    );
    let first = signed(100);
    let (inner, between) = (mc.clone(), first.clone());
    set_file_gap_hook(Box::new(move || {
        assert_eq!(
            by(&inner, 1, between, b"member"),
            SubmitOutcome::Accepted,
            "PRECOMMIT-LOOKED-AGAIN: premise"
        );
    }));
    assert_eq!(
        by(&mc, 1, signed(101), b"member"),
        SubmitOutcome::Duplicate,
        "PRECOMMIT-LOOKED-AGAIN: a copy displaced a signed one filed since the check"
    );
    assert!(held(&mc) == [first]);
}
