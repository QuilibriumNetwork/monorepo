//! How long a submission collected while halted is kept, what the node says of
//! it, and when a bundle routed to another shard is proposed after recovery.
use super::halted_intake_tests::{halt, proposed, submission};
use super::shield_hold_tests::{half, rig, Proofs, Rig};
use super::stall_ageing_tests::{routed_junk, two_shard_rig, verify_all, KNOWN_ROOT};
use super::*;
use crate::outage::test_logs::CapturedLogs;

const DROPPED: &str = "collected while halted dropped by age";
const COLLECTED: &str = "submission collected while halted";

fn name(data: &[u8]) -> String {
    hex::encode(&routing_key(&canonical_app_message(data))[..4])
}

/// A rig that collected `submission(n)` for each `n` while halted.
fn halted_with(submissions: std::ops::Range<u32>) -> Rig {
    let mut rig = rig(half(false), Proofs::Unconfigured);
    halt(&rig, true);
    for n in submissions.clone() {
        let data = submission(n);
        rig.engine.handle_prover_message_by(&data, b"relay");
    }
    assert_eq!(
        rig.collector.total_pending(),
        submissions.len(),
        "setup: collected while halted"
    );
    rig
}

/// One that waited [`STALL_CARRY_MAX`] by the first proposal after recovery
/// leaves unproposed, and one line names it, its shard and its age; one that
/// arrived just inside the bound is proposed.
#[tokio::test]
async fn one_too_old_at_recovery_is_dropped_and_named() {
    let mut rig = halted_with(1..2);
    rig.collector.backdate_halted(STALL_CARRY_MAX);
    let later = submission(2);
    rig.engine.handle_prover_message_by(&later, b"relay");
    let margin = std::time::Duration::from_secs(600);
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    halt(&rig, false);
    let first = proposed(&rig, 1);
    assert_eq!(
        first,
        vec![canonical_app_message(&later)],
        "TOO OLD PROPOSED: the first proposal after recovery holds {} submissions",
        first.len()
    );
    let lines = logs.lines_with(DROPPED);
    let old = name(&submission(1));
    assert!(
        lines.len() == 1
            && lines[0].contains("WARN")
            && lines[0].contains("dropped=1")
            && lines[0].contains(&format!("{old}:{}s", STALL_CARRY_MAX.as_secs()))
            && lines[0].contains(&hex::encode(half(false))),
        "DROP UNNAMED: {lines:?}"
    );
    // The bound outlives the first proposal.
    rig.collector.backdate_halted(STALL_CARRY_MAX - margin);
    assert_eq!(proposed(&rig, 2).len(), 1, "DROPPED EARLY");
    rig.collector.backdate_halted(margin);
    assert_eq!(proposed(&rig, 3).len(), 0, "TOO OLD PROPOSED later");
    assert_eq!(rig.collector.total_pending(), 0);
}

/// However many are dropped, one line counts them and names the first few.
#[tokio::test]
async fn the_line_of_dropped_submissions_is_bounded() {
    let rig = halted_with(0..40);
    rig.collector.backdate_halted(STALL_CARRY_MAX);
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    halt(&rig, false);
    assert!(proposed(&rig, 1).is_empty(), "TOO OLD PROPOSED");
    let lines = logs.lines_with(DROPPED);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let named = (0..40).filter(|n| lines[0].contains(&name(&submission(*n))));
    assert!(
        lines[0].contains("dropped=40") && named.count() == AGED_OUT_NAMED,
        "{}",
        lines[0]
    );
}

/// A submission that was collected before the halt keeps the rules it had: no
/// age of its own drops it.
#[tokio::test]
async fn one_collected_before_the_halt_is_not_dropped_by_its_age() {
    let mut rig = rig(half(false), Proofs::Unconfigured);
    let data = submission(1);
    rig.engine.handle_prover_message(&data);
    halt(&rig, true);
    // Sent again during the halt.
    rig.engine.handle_prover_message(&data);
    rig.collector.backdate_halted(STALL_CARRY_MAX);
    halt(&rig, false);
    assert_eq!(proposed(&rig, 1), vec![canonical_app_message(&data)]);
}

/// The operator gets one line for a halt's submissions, not one each, with
/// the shard, a bundle, the reason and what to check; none without a halt.
#[tokio::test]
async fn a_submission_during_a_halt_is_one_bounded_warning() {
    let mut rig = rig(half(false), Proofs::Unconfigured);
    let logs = CapturedLogs::default();
    let _guard = logs.install();
    rig.engine.handle_prover_message(&submission(9));
    assert!(logs.lines_with(COLLECTED).is_empty(), "no halt, no line");
    halt(&rig, true);
    for n in 0..20 {
        rig.engine.handle_prover_message(&submission(n));
    }
    let lines = logs.lines_with(COLLECTED);
    assert_eq!(lines.len(), 1, "HALTED ARRIVAL UNNAMED: {lines:?}");
    for part in [
        "WARN",
        &hex::encode(half(false)),
        &name(&submission(0)),
        "halted for too few provers",
        "waits here for recovery",
        "older versions may not keep",
        "action=",
    ] {
        assert!(lines[0].contains(part), "no {part:?} in {}", lines[0]);
    }
}

/// A halt longer than the routing fallback leaves every waiting bundle past
/// it on every shard. The first proposal after recovery still leaves one to
/// its designated shard; this shard takes it a fallback later.
#[tokio::test]
async fn a_bundle_routed_elsewhere_waits_its_turn_from_recovery() {
    let mut rig = two_shard_rig();
    let sent = routed_junk(&mut 0, KNOWN_ROOT, 40, 1);
    halt(&rig, true);
    rig.engine.handle_prover_message_by(&sent[0], b"relay");
    assert_eq!(rig.collector.total_pending(), 1, "setup: collected");
    verify_all(&rig, &sent);
    let backdate = |by: std::time::Duration| {
        for entry in rig.leader.routing_seen.lock().unwrap().values_mut() {
            entry.arrived = entry.arrived.checked_sub(by).unwrap();
        }
    };
    backdate(ROUTED_FALLBACK * 10);
    halt(&rig, false);
    assert!(
        proposed(&rig, 1).is_empty(),
        "ROUTED BUNDLE TAKEN EARLY: every shard would propose it at recovery"
    );
    backdate(ROUTED_FALLBACK);
    assert_eq!(proposed(&rig, 2), vec![canonical_app_message(&sent[0])]);
}
