//! A GLOBAL proposal's copy of the mempool counts each bundle's requests
//! toward the block it makes, and the GLOBAL collector refuses for good a
//! bundle no block carries. A bundle's requests were counted nowhere
//! before: one bundle of empty requests made a block every member refused.

use super::*;
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};

/// A bundle of `filled` requests of a type GLOBAL does not execute, then
/// `empty` empty requests.
fn bundle(filled: usize, empty: usize) -> Vec<u8> {
    let request = |n: usize| {
        let mut inner = 0x7f00_0001u32.to_be_bytes().to_vec();
        inner.extend_from_slice(&(n as u64).to_be_bytes());
        Some(CanonicalMessageRequest::wrap(inner).unwrap())
    };
    CanonicalMessageBundle {
        requests: (0..filled)
            .map(request)
            .chain((0..empty).map(|_| None))
            .collect(),
        timestamp: 1,
    }
    .to_canonical_bytes()
    .unwrap()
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
    let most = crate::frame_bound::MAX_GOSSIP_GLOBAL_REQUESTS;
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
