//! What a shard does with the submissions that reach it while this node's
//! shards are halted. Only interfaces of the release base, so the same file
//! shows the lost submission there.
use super::shield_hold_tests::{
    bundle, formed_shield, formed_shield_with, half, junk_shield, rig, turn, unconverted, Proofs,
    Rig, REFUTED_PROOF,
};
use super::*;

/// Submission `n`, told apart by how many requests it has: the canonical form
/// of one no converter reads is empty, and a bundle's time does not count.
pub(super) fn submission(n: u32) -> Vec<u8> {
    bundle(unconverted(0, n as usize + 1))
}

/// Halt this node's shards, or end it, as the engine and its leader see it.
pub(super) fn halt(rig: &Rig, halted: bool) {
    use std::sync::atomic::Ordering::Relaxed;
    rig.engine.halted.store(halted, Relaxed);
    rig.leader.halted.store(halted, Relaxed);
}

/// The canonical bytes of what the leader proposes at `rank`.
pub(super) fn proposed(rig: &Rig, rank: u64) -> Vec<Vec<u8>> {
    rig.leader.frame_requests.lock().unwrap().clear();
    turn(&rig.leader, rank);
    let proposals = rig.leader.frame_requests.lock().unwrap();
    proposals
        .values()
        .flatten()
        .map(|bundle| crate::consensus_wire::app_bundle_to_canonical_bytes(bundle).unwrap())
        .collect()
}

/// Both intakes collect while halted, and nothing is proposed until it ends.
#[tokio::test]
async fn a_submission_during_a_halt_is_collected_and_not_proposed() {
    let mut rig = rig(half(false), Proofs::Unconfigured);
    halt(&rig, true);
    rig.engine
        .handle_prover_message_by(&submission(1), b"relay");
    rig.engine
        .handle_dispatch_message_by(&submission(2), b"relay");
    let held = rig.collector.total_pending();
    assert_eq!(
        held, 2,
        "HALTED INTAKE: {held} of 2 submissions that arrived during a halt are held"
    );
    for rank in 1..=20 {
        assert!(proposed(&rig, rank).is_empty(), "PROPOSED WHILE HALTED");
    }
    assert_eq!(rig.collector.total_pending(), 2, "a halt's turns lost one");
}

/// A shield sent twice during a halt is in the first proposal after it once,
/// and in none after the frame carrying it is finalized.
#[tokio::test]
async fn a_submission_during_a_halt_is_proposed_once_after_it() {
    let mut rig = rig(half(false), Proofs::Accepting);
    halt(&rig, true);
    let data = bundle(vec![formed_shield_with(&rig, 2, b"HALTED")]);
    rig.engine.handle_prover_message_by(&data, b"one relay");
    rig.engine.handle_prover_message_by(&data, b"another relay");
    let exec = rig.engine.execution_engine.clone().unwrap();
    let pair = vec![(quil_execution::domains::QUIL_TOKEN.to_vec(), data.clone())];
    while !exec.unverified_confidential_operations(&pair).is_empty() {
        exec.preverify_bundles(&pair);
    }
    halt(&rig, false);
    let first = proposed(&rig, 1);
    assert_eq!(
        first,
        vec![canonical_app_message(&data)],
        "LOST AT RECOVERY: the first proposal after a halt holds {} submissions, not the one",
        first.len()
    );
    rig.collector.mark_finalized(&first);
    assert!(proposed(&rig, 2).is_empty(), "proposed again");
    rig.engine.handle_prover_message_by(&data, b"one relay");
    assert!(proposed(&rig, 3).is_empty(), "proposed again");
}

/// A halt fills the rank's 65,536 messages and no more, and the operator is
/// told while it lasts that the rank is full.
#[tokio::test]
async fn the_message_cap_holds_during_a_halt() {
    const MESSAGE_CAP: u32 = 65_536;
    // Clear of every type prefix.
    let message = |n: u32| (0x8000_0000 | n).to_be_bytes();
    let mut rig = rig(half(false), Proofs::Unconfigured);
    halt(&rig, true);
    for n in 0..MESSAGE_CAP {
        rig.engine.handle_prover_message(&message(n));
    }
    assert_eq!(rig.collector.total_pending(), MESSAGE_CAP as usize);
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _guard = logs.install();
    rig.engine.handle_prover_message(&message(MESSAGE_CAP));
    let held = rig.collector.total_pending();
    assert_eq!(
        held, MESSAGE_CAP as usize,
        "CAP PASSED: {held} messages held during a halt"
    );
    let full = logs.lines_with("refusing submits, rank buffer full");
    assert!(
        full.len() == 1 && full[0].contains("WARN"),
        "FULL RANK UNNAMED during a halt: {full:?}"
    );
}

/// A halt lets nothing in that an arrival is refused for at any other time.
#[tokio::test]
async fn a_malformed_or_rejected_submission_is_refused_during_a_halt() {
    let mut rig = rig(half(false), Proofs::Refuting);
    let rejected = bundle(vec![formed_shield_with(&rig, 1, REFUTED_PROOF)]);
    rig.engine.handle_prover_message(&rejected);
    assert_eq!(rig.collector.total_pending(), 1, "setup: collected");
    let exec = rig.engine.execution_engine.clone().unwrap();
    let pair = vec![(
        quil_execution::domains::QUIL_TOKEN.to_vec(),
        rejected.clone(),
    )];
    while !exec.unverified_confidential_operations(&pair).is_empty() {
        exec.preverify_bundles(&pair);
    }
    turn(&rig.leader, 1);
    assert_eq!(rig.collector.total_pending(), 0, "setup: rejected");
    halt(&rig, true);
    let junk = junk_shield(1, [0x3f; 32], 0);
    for (name, data) in [
        ("rejected here before", rejected),
        ("too short", vec![1, 2, 3]),
        ("malformed", bundle(vec![junk.clone()])),
        ("malformed in part", bundle(vec![formed_shield(&rig), junk])),
    ] {
        rig.engine.handle_prover_message(&data);
        rig.engine.handle_dispatch_message(&data);
        assert_eq!(
            rig.collector.total_pending(),
            0,
            "REFUSABLE COLLECTED during a halt: {name}"
        );
    }
}
