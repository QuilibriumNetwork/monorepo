//! A GLOBAL proposal's copy of the mempool counts each bundle's requests
//! toward the block it makes, and the GLOBAL collector refuses for good a
//! bundle no block carries. A bundle's requests were counted nowhere
//! before: one bundle of empty requests made a block every member refused.
//! Nor does one bundle, or many, take the room of shard proofs, storage
//! epoch proofs and other senders' prover operations.

use super::seal_starvation_tests::{archive, settlement};
use super::*;
use crate::frame_bound::{
    global_message_requests, MAX_GLOBAL_FRAME_ITEMS, MAX_GOSSIP_GLOBAL_BUNDLES,
    MAX_GOSSIP_GLOBAL_REQUESTS,
};
use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
use quil_execution::global_intrinsic::prover_filter_ops::ProverLeave;
use quil_execution::global_intrinsic::storage_seat::settlement_window;
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

/// The most requests a bundle carries and still rides in its turn.
const IN_TURN: usize = 16;

/// Distinct requests of a type GLOBAL does not execute, from number `first`.
fn requests(first: usize, count: usize) -> Vec<Option<CanonicalMessageRequest>> {
    (first..first + count)
        .map(|n| {
            let mut inner = 0x7f00_0001u32.to_be_bytes().to_vec();
            inner.extend_from_slice(&(n as u64).to_be_bytes());
            Some(CanonicalMessageRequest::wrap(inner).unwrap())
        })
        .collect()
}

/// A bundle of `requests`.
fn bundled(requests: Vec<Option<CanonicalMessageRequest>>, timestamp: i64) -> Vec<u8> {
    CanonicalMessageBundle {
        requests,
        timestamp,
    }
    .to_canonical_bytes()
    .unwrap()
}

/// A bundle of `filled` requests of a type GLOBAL does not execute, then
/// `empty` empty requests.
fn bundle(filled: usize, empty: usize) -> Vec<u8> {
    let mut all = requests(0, filled);
    all.resize(filled + empty, None);
    bundled(all, 1)
}

/// A GLOBAL proposal copies bundles while their block stays within the
/// 65,536 requests a follower takes over gossip: of two bundles of 40,000
/// requests, the first; once a frame carried it, the second.
#[test]
fn a_proposal_copy_counts_requests_toward_its_block() {
    let mc = MessageCollector::new();
    let first = bundle(0, 40_000);
    let second = bundle(0, 40_001);
    assert!(mc.add_message(1, first.clone()));
    assert!(mc.add_message(1, second.clone()));
    let copy = mc
        .proposal_copy(1, 64 << 20, 100_000, 9_002, &[], &[])
        .unwrap();
    let copied = copy.collect_for_rank(1);
    assert_eq!(
        copied.len(),
        1,
        "COPY-PAST-BLOCK: a proposal copied more requests than its block carries"
    );
    mc.mark_finalized(&copied);
    let rest = if copied[0] == first { second } else { first };
    let copy = mc
        .proposal_copy(1, 64 << 20, 100_000, 9_002, &[], &[])
        .unwrap();
    assert_eq!(
        copy.collect_for_rank(1),
        vec![rest],
        "COPY-DEFERRED-NEVER-COPIED: the bundle left for a later frame was never copied"
    );
}

/// The GLOBAL collector refuses for good a bundle carrying an empty
/// request, which GLOBAL executes as nothing, or more requests than any
/// block carries; a bundle of requests at the bound is held.
#[test]
fn a_global_collector_refuses_bundles_no_block_carries() {
    let mc = MessageCollector::new();
    mc.set_class_shares();
    let refused = |outcome: SubmitOutcome| match outcome {
        SubmitOutcome::Filtered(refusal) => {
            refusal.reason().contains("no GLOBAL frame") && !refusal.retryable()
        }
        _ => false,
    };
    assert!(
        refused(mc.add_message_outcome(1, bundle(1, 1))),
        "ADMIT-EMPTY-HELD: a bundle carrying an empty request was not refused for good"
    );
    let most = MAX_GOSSIP_GLOBAL_REQUESTS;
    assert!(
        refused(mc.add_message_outcome(1, bundle(most + 1, 0))),
        "ADMIT-PAST-BLOCK-HELD: a bundle no block carries was not refused for good"
    );
    assert_eq!(
        mc.add_message_outcome(1, bundle(most, 0)),
        SubmitOutcome::Accepted,
        "a bundle a block carries is held"
    );
}

/// An archive's collector, which verifies shard frames and checks the
/// signatures of precommit copies, and two bundles no block carries: one of
/// 2^20 empty requests, and one of a storage epoch proof before as many.
fn collector_and_unproposable() -> (MessageCollector, [Vec<u8>; 2]) {
    let mc = archive();
    mc.set_shard_frame_verifier(std::sync::Arc::new(|_: &[u8]| ShardFrameVerdict::Valid));
    mc.set_precommit_signed(|_| true);
    let empties = 1 << 20;
    let mut proof = CanonicalMessageBundle::from_canonical_bytes(&settlement(1, 650_000))
        .unwrap()
        .requests;
    proof.resize(proof.len() + empties, None);
    (mc, [bundle(0, empties), bundled(proof, 0)])
}

/// Whether to admit a message off the runtime is decided without decoding a
/// bundle no block carries: decoded, each empty request, four bytes of the
/// message, takes a whole request slot.
#[test]
fn a_look_at_a_bundle_no_block_carries_decodes_nothing() {
    let (mc, unproposable) = collector_and_unproposable();
    for data in &unproposable {
        let (verifies, held) =
            crate::test_alloc::peak_by(|| mc.requires_verification_by(data, b"peer"));
        assert!(
            held < isize::try_from(data.len()).unwrap(),
            "LOOK-DECODED: a look at a bundle of {} bytes held {held} bytes",
            data.len()
        );
        assert!(!verifies, "its refusal verifies nothing");
    }
    assert!(
        mc.requires_verification_by(&bundled(vec![header(1, 0)], 0), b"peer"),
        "LOOK-SKIPPED: a shard frame a block carries is verified on the runtime"
    );
}

/// The GLOBAL collector refuses such a bundle without decoding it.
#[test]
fn a_bundle_no_block_carries_is_refused_undecoded() {
    let (mc, unproposable) = collector_and_unproposable();
    for data in unproposable {
        let bytes = data.len();
        let (outcome, held) = crate::test_alloc::peak_by(|| {
            mc.add_message_outcome_by(1, data, Provenance::Other, b"peer")
        });
        assert!(
            held < isize::try_from(bytes).unwrap(),
            "ADMIT-DECODED: refusing a bundle of {bytes} bytes held {held} bytes"
        );
        assert_eq!(
            outcome,
            SubmitOutcome::Filtered(Refusal::UnproposableBundle)
        );
    }
}

/// The frame [`archive`]'s next proposal makes.
fn next_frame() -> u64 {
    settlement_window(1478).0 + 1
}

/// Shard `shard`'s frame header, its copy `copy`, which [`next_frame`] may
/// carry.
fn header(shard: u8, copy: u64) -> Option<CanonicalMessageRequest> {
    let header = FrameHeader {
        address: vec![shard; 32],
        frame_number: 5,
        rank: copy,
        global_frame_number: next_frame() - 4,
        ..Default::default()
    };
    Some(CanonicalMessageRequest {
        inner_type_prefix: TYPE_FRAME_HEADER,
        inner_bytes: header.to_canonical_bytes().unwrap(),
    })
}

/// A prover operation: a leave.
fn leave() -> Vec<u8> {
    let leave = ProverLeave {
        filters: vec![vec![1; 32]],
        frame_number: next_frame() - 1,
        public_key_signature_bls48581: None,
    };
    let request = CanonicalMessageRequest::wrap(leave.to_canonical_bytes().unwrap()).unwrap();
    bundled(vec![Some(request)], 0)
}

/// Hold `message` as peer `peer` sent it.
fn hold(mc: &MessageCollector, message: &[u8], peer: &[u8]) {
    assert_eq!(
        mc.add_message_outcome_by(1, message.to_vec(), Provenance::Prover, peer),
        SubmitOutcome::Accepted,
        "premise: the message is held"
    );
}

/// What a GLOBAL proposal copies from `mc`, within a proposal's 12 MiB.
fn copied(mc: &MessageCollector) -> Vec<Vec<u8>> {
    mc.proposal_copy(1, 12 << 20, 100_000, next_frame(), &[], &[])
        .unwrap()
        .collect_for_rank(1)
}

/// Hold bundles of [`IN_TURN`] requests, as many as fill a block.
fn fill_with_bundles(mc: &MessageCollector) -> usize {
    let count = MAX_GOSSIP_GLOBAL_REQUESTS / IN_TURN;
    for n in 0..count {
        hold(mc, &bundled(requests(n * IN_TURN, IN_TURN), 0), b"one");
    }
    count
}

/// One bundle carrying every request a block has room for, copied first,
/// left each shard proof out of the block, frame after frame.
#[test]
fn a_shard_proof_rides_beside_the_largest_bundle() {
    let mc = archive();
    let largest = bundled(requests(0, MAX_GOSSIP_GLOBAL_REQUESTS), 0);
    let proof = bundled(vec![header(1, 0)], 0);
    hold(&mc, &largest, b"one");
    hold(&mc, &proof, b"two");
    assert!(
        copied(&mc).contains(&proof),
        "LARGEST-TOOK-SHARD-PROOF: one bundle left a shard proof no room"
    );
    mc.mark_finalized(&[proof]);
    assert!(
        copied(&mc) == [largest],
        "LARGEST-NEVER-RODE: the largest bundle did not ride once it fit"
    );
}

/// Nor may it leave out a storage epoch proof or another sender's prover
/// operation.
#[test]
fn a_storage_epoch_proof_and_a_prover_operation_ride_beside_the_largest_bundle() {
    let mc = archive();
    let largest = bundled(requests(0, MAX_GOSSIP_GLOBAL_REQUESTS), 0);
    let seal = settlement(1, 650_000);
    let operation = leave();
    hold(&mc, &largest, b"one");
    hold(&mc, &seal, b"two");
    hold(&mc, &operation, b"three");
    let copied = copied(&mc);
    assert!(
        copied.contains(&seal),
        "LARGEST-TOOK-SEAL: one bundle left a storage epoch proof no room"
    );
    assert!(
        copied.contains(&operation),
        "LARGEST-TOOK-OPERATION: one bundle left a prover operation no room"
    );
}

/// With no proof held, so no room kept for one, a bundle of many requests
/// still goes behind another sender's prover operation.
#[test]
fn a_prover_operation_rides_before_a_bundle_of_many_requests() {
    let mc = archive();
    let largest = bundled(requests(0, MAX_GOSSIP_GLOBAL_REQUESTS), 0);
    let operation = leave();
    hold(&mc, &largest, b"one");
    hold(&mc, &operation, b"two");
    assert!(
        copied(&mc).contains(&operation),
        "LARGE-TOOK-OPERATION: one bundle left a prover operation no room"
    );
    // Both fit: the leader validates the operation first.
    let mc = archive();
    let large = bundled(requests(0, IN_TURN + 1), 0);
    hold(&mc, &large, b"one");
    hold(&mc, &operation, b"two");
    assert!(
        copied(&mc) == [operation, large],
        "LARGE-FIRST: a leader validates a bundle of many requests before the rest"
    );
}

/// Hold four bundles that fill a block, each from a sender of its own and
/// opening with the headers `headers` gives for its number: the collector
/// holds 512 KiB of unverified headers' bundles from one sender.
fn fill_with_padded(
    mc: &MessageCollector,
    headers: impl Fn(u8) -> Vec<Option<CanonicalMessageRequest>>,
) {
    let each = MAX_GOSSIP_GLOBAL_REQUESTS / 4;
    for n in 0..4u8 {
        let mut padded = headers(n);
        padded.extend(requests(usize::from(n) * each, each - padded.len()));
        hold(mc, &bundled(padded, 0), &[b'a' + n]);
    }
}

/// Shard headers in bundles of many requests do not take them ahead of shard
/// proofs.
#[test]
fn a_shard_proof_rides_before_a_large_bundle_carrying_headers() {
    let mc = archive();
    fill_with_padded(&mc, |n| vec![header(10 + 2 * n, 0), header(11 + 2 * n, 0)]);
    let proof = bundled(vec![header(1, 0)], 0);
    hold(&mc, &proof, b"two");
    assert!(
        copied(&mc).contains(&proof),
        "PADDED-TOOK-SHARD-PROOF: a bundle padded with requests left a shard proof no room"
    );
}

/// Copies of a shard's header in bundles of many requests do not take the
/// shard's own proof out with them: a shard's candidates ride together.
#[test]
fn a_shard_proof_rides_without_a_large_copy_of_its_header() {
    let mc = archive();
    fill_with_padded(&mc, |n| vec![header(1, 1 + u64::from(n))]);
    let proof = bundled(vec![header(1, 0)], 0);
    hold(&mc, &proof, b"two");
    assert!(
        copied(&mc).contains(&proof),
        "COPY-TOOK-SHARD-PROOF: a padded copy of its header left a shard's proof out"
    );
}

/// Many bundles that each ride in their turn leave a shard proof the room
/// kept for it, and take what it leaves.
#[test]
fn a_shard_proof_keeps_its_share_from_many_bundles() {
    let mc = archive();
    let bundles = fill_with_bundles(&mc);
    let proof = bundled(vec![header(1, 0)], 0);
    hold(&mc, &proof, b"two");
    let copied = copied(&mc);
    assert!(
        copied.contains(&proof),
        "MANY-TOOK-SHARD-PROOF: many bundles left a shard proof no room"
    );
    let requests: usize = copied.iter().map(|m| global_message_requests(m)).sum();
    assert_eq!(
        (copied.len(), requests),
        (bundles, (bundles - 1) * IN_TURN + 1),
        "RESERVE-WASTED: the bundles did not take the room the proof left"
    );
}

/// They leave a storage epoch proof the room kept for it too.
#[test]
fn a_storage_epoch_proof_keeps_its_share_from_many_bundles() {
    let mc = archive();
    let bundles = fill_with_bundles(&mc);
    let seal = settlement(1, 650_000);
    hold(&mc, &seal, b"two");
    let copied = copied(&mc);
    assert!(
        copied.contains(&seal),
        "MANY-TOOK-SEAL: many bundles left a storage epoch proof no room"
    );
    assert_eq!(
        copied.len(),
        bundles,
        "RESERVE-WASTED: the bundles did not take the room the proof left"
    );
}

/// A GLOBAL proposal copies at most the 65,536 bundles a follower takes
/// over gossip and every node stores. The messages here carry no requests:
/// with one each, the total of bundles and requests binds first.
#[test]
fn a_proposal_copies_at_most_the_bundles_a_block_carries() {
    let mc = MessageCollector::new();
    for n in 0..=MAX_GOSSIP_GLOBAL_BUNDLES {
        // One rank holds 65,536 messages.
        let rank = 1 + (n / MAX_GOSSIP_GLOBAL_BUNDLES) as u64;
        assert!(mc.add_message(rank, (n as u64).to_be_bytes().to_vec()));
    }
    let copied = mc
        .snapshot_for_proposal(2, 12 << 20, 100_000, Some(9_002), &[])
        .unwrap();
    assert_eq!(
        copied.len(),
        MAX_GOSSIP_GLOBAL_BUNDLES,
        "BLOCK-PAST-BUNDLES: a proposal copied more bundles than its block carries"
    );
}

/// A GLOBAL proposal copies at most the 100,000 bundles and requests,
/// counted together, that its members admit.
#[test]
fn a_proposal_copies_at_most_the_items_a_block_carries() {
    let mc = MessageCollector::new();
    let half = MAX_GLOBAL_FRAME_ITEMS / 2;
    for n in 0..=half {
        assert!(mc.add_message(1, bundled(requests(n, 1), 0)));
    }
    let copied = mc
        .snapshot_for_proposal(1, 12 << 20, 100_000, Some(9_002), &[])
        .unwrap();
    assert_eq!(
        copied.len(),
        half,
        "BLOCK-PAST-ITEMS: a proposal copied more items than its block carries"
    );
}
