//! What a stall does to a verified shield, and what ends the wait: a shard
//! whose leader turns collect and finalize nothing must keep what it alone
//! can propose, and stop keeping it once frames had their chance or hours
//! passed. Only interfaces of the release base, so the same file shows the
//! lost shield there. The worker is a stand-in accepting every proof: a real
//! proof takes minutes of CPU and reaches the same cache.
use super::shield_hold_tests::{bundle, formed_shield_with, half, rig, turn, Proofs, Rig};
use super::*;

/// Two hours of 10 s ranks.
const STALL_RANKS: u64 = 720;

/// A shield of the rig's coin, told apart from other tests' by `tail` (its
/// verdict is cached for the process), collected and verified to execute.
fn verified_shield(rig: &mut Rig, tail: &[u8]) -> Vec<u8> {
    let data = bundle(vec![formed_shield_with(rig, 2, tail)]);
    rig.engine.handle_prover_message(&data);
    assert_eq!(
        rig.collector.total_pending(),
        1,
        "setup: the shield is collected"
    );
    let exec = rig.engine.execution_engine.clone().unwrap();
    let pair = vec![(quil_execution::domains::QUIL_TOKEN.to_vec(), data.clone())];
    exec.preverify_bundles(&pair);
    assert!(
        exec.unverified_confidential_operations(&pair).is_empty(),
        "setup: the shield's proof has its verdict here"
    );
    data
}

/// Whether the mempool takes another shield of the coin now.
fn takes_another_shield(rig: &mut Rig) -> bool {
    let before = rig.collector.total_pending();
    let another = bundle(vec![formed_shield_with(rig, 3, b"ANOTHER")]);
    rig.engine.handle_prover_message(&another);
    rig.collector.total_pending() > before
}

/// Move every arrival stamp `by` into the past.
fn backdate(rig: &Rig, by: std::time::Duration) {
    let earlier = std::time::Instant::now().checked_sub(by).unwrap();
    for entry in rig.leader.routing_seen.lock().unwrap().values_mut() {
        entry.arrived = earlier;
    }
}

fn hours(h: u64) -> std::time::Duration {
    std::time::Duration::from_secs(h * 3600)
}

/// A verified shield on the only shard that can propose it, through two hours
/// of ranks whose turns collect it and finalize nothing.
#[tokio::test]
async fn a_verified_shield_survives_a_stall_of_turns_that_collect() {
    let mut rig = rig(half(false), Proofs::Accepting);
    verified_shield(&mut rig, b"SURVIVES");
    for rank in 1..=STALL_RANKS {
        turn(&rig.leader, rank);
        assert_eq!(
            rig.collector.total_pending(),
            1,
            "a verified shield was lost in a stall: it left the only shard that can propose it \
             at rank {rank}, after {rank} leader turns that collected it and finalized nothing"
        );
    }
    assert_eq!(rig.collector.collect_for_rank(STALL_RANKS + 1).len(), 1);
}

/// Frames ran and did not take it: ten materialized frames end the carry, and
/// the coin takes a shield again.
#[tokio::test]
async fn finalized_frames_end_the_carry() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut rig = rig(half(false), Proofs::Accepting);
    verified_shield(&mut rig, b"FRAMES");
    turn(&rig.leader, 1);
    rig.leader.shard_mat_frame.store(9, SeqCst);
    for rank in 2..=21 {
        turn(&rig.leader, rank);
    }
    assert_eq!(
        rig.collector.total_pending(),
        1,
        "nine frames do not end it"
    );
    rig.leader.shard_mat_frame.store(10, SeqCst);
    for rank in 22..=33 {
        turn(&rig.leader, rank);
    }
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "ten frames did not end the carry"
    );
    assert!(
        takes_another_shield(&mut rig),
        "the coin takes a shield again"
    );
}

/// With no frame at all, six hours since arrival end the carry, and the coin
/// takes a shield again.
#[tokio::test]
async fn the_time_bound_ends_the_carry_without_any_frame() {
    let mut rig = rig(half(false), Proofs::Accepting);
    verified_shield(&mut rig, b"HOURS");
    backdate(&rig, hours(5));
    for rank in 1..=20 {
        turn(&rig.leader, rank);
    }
    assert_eq!(rig.collector.total_pending(), 1, "five hours do not end it");
    backdate(&rig, hours(6));
    for rank in 21..=32 {
        turn(&rig.leader, rank);
    }
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "six hours did not end the carry"
    );
    assert!(
        takes_another_shield(&mut rig),
        "the coin takes a shield again"
    );
}

/// The engine's cleanup timer expires arrival stamps after an hour; a carried
/// shield's must stay, or its next turn stamps it anew and its bounds restart.
#[tokio::test]
async fn the_time_bound_holds_through_the_cleanup_timer() {
    let mut rig = rig(half(false), Proofs::Accepting);
    verified_shield(&mut rig, b"CLEANUP");
    turn(&rig.leader, 1);
    backdate(&rig, hours(6) + std::time::Duration::from_secs(60));
    rig.engine.cleanup_tick(std::time::Instant::now()).await;
    for rank in 2..=14 {
        turn(&rig.leader, rank);
    }
    assert_eq!(
        rig.collector.total_pending(),
        0,
        "the cleanup timer restarted a carried shield's time bound"
    );
}

fn aged_lines(logs: &crate::outage::test_logs::CapturedLogs) -> Vec<String> {
    logs.lines_with("left this shard's mempool by age")
}

/// A verified bundle that leaves by age is a warning naming it, so a lost
/// shield can be traced from the logs.
#[tokio::test]
async fn a_verified_bundle_leaving_by_age_is_a_warning_naming_it() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut rig = rig(half(false), Proofs::Accepting);
    let data = verified_shield(&mut rig, b"NAMED");
    turn(&rig.leader, 1);
    rig.leader.shard_mat_frame.store(10, SeqCst);
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _guard = logs.install();
    for rank in 2..=20 {
        turn(&rig.leader, rank);
    }
    assert_eq!(rig.collector.total_pending(), 0, "setup: the carry ended");
    let hash = routing_key(&canonical_app_message(&data));
    let lines = aged_lines(&logs);
    assert_eq!(
        lines.len(),
        1,
        "a verified shield left by age without its line: {lines:?}"
    );
    assert!(lines[0].contains("WARN"), "{}", lines[0]);
    assert!(lines[0].contains("verified=1"), "{}", lines[0]);
    assert!(lines[0].contains(&hex::encode(&hash[..4])), "{}", lines[0]);
}

/// What holds no confidential operation leaving is routine: counted at info,
/// named nowhere.
#[tokio::test]
async fn an_unverified_message_leaving_by_age_is_only_counted() {
    let mut rig = rig(half(false), Proofs::Accepting);
    rig.engine.handle_prover_message(&[0xa5; 4096]);
    assert_eq!(rig.collector.total_pending(), 1, "setup: it is collected");
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _guard = logs.install();
    for rank in 1..=12 {
        turn(&rig.leader, rank);
    }
    assert_eq!(rig.collector.total_pending(), 0);
    let lines = aged_lines(&logs);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("INFO"), "{}", lines[0]);
    assert!(lines[0].contains("messages=1"), "{}", lines[0]);
    assert!(lines[0].contains("verified=0"), "{}", lines[0]);
}

/// A jump past retention prunes what the same turn files again: that one has
/// not left, and no line says so.
#[tokio::test]
async fn a_bundle_filed_again_by_the_same_turn_is_not_reported() {
    let mut rig = rig(half(false), Proofs::Accepting);
    verified_shield(&mut rig, b"REFILED");
    let logs = crate::outage::test_logs::CapturedLogs::default();
    let _guard = logs.install();
    turn(&rig.leader, 1000);
    assert_eq!(rig.collector.total_pending(), 1, "filed again");
    assert!(aged_lines(&logs).is_empty(), "{:?}", aged_lines(&logs));
}
