//! Refused proposals' prover states, on an injected clock.
use quil_types::proto::global::GlobalFrameHeader;

use super::*;

const VIEW: Duration = Duration::from_secs(17);

fn declared(byte: u8, frame: u64) -> ForkTarget {
    ForkTarget {
        root: vec![byte; 32],
        frame,
    }
}

/// The proposal's frame number, not that of the parent whose state it
/// declares, is compared to the highest finalized frame.
#[test]
fn a_refused_state_is_dropped_once_its_proposals_number_finalizes() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    // Frame 101 over the finalized 100.
    assert!(refusals.record(declared(7, 100), 100, 100, start));
    let due = refusals.due(100, start + FORK_TARGET_AGE);
    assert_eq!(
        due,
        Some(DueForkTarget {
            target: declared(7, 100),
            age: FORK_TARGET_AGE,
            finalized: 100,
        }),
        "COMPARES_PARENT: the state of the finalized frame 100 is what frame 101 declares"
    );
    assert_eq!(
        refusals.due(101, start + FORK_TARGET_AGE),
        None,
        "PULLS_FINALIZED: frame 101 is finalized"
    );
    assert!(!refusals.record(declared(7, 100), 101, 100, start));
}

/// A leader whose every proposal is refused starts no pull while GLOBAL
/// finalizes a frame at each number.
#[test]
fn no_refused_state_is_due_while_frames_finalize() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    for frame in 1..=200u64 {
        let now = start + VIEW * u32::try_from(frame).unwrap();
        refusals.record(declared(7, frame - 1), frame - 1, frame - 1, now);
        assert_eq!(
            refusals.due(frame, now + FORK_TARGET_AGE),
            None,
            "PULLS_WHILE_FINALIZING: frame {frame} finalized"
        );
        assert!(!refusals.take_wake(frame, now + FORK_TARGET_AGE));
    }
    assert!(refusals.heights.len() <= 2, "finalized numbers are dropped");
}

/// Later views refuse at the same number: the age counts from the first.
#[test]
fn later_refusals_do_not_restart_the_age() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    for view in 0..4u8 {
        let first = refusals.record(
            declared(7 + view, 100),
            100,
            100,
            start + VIEW * u32::from(view),
        );
        assert_eq!(first, view == 0);
    }
    let just_before = start + FORK_TARGET_AGE - Duration::from_millis(1);
    assert_eq!(refusals.due(100, just_before), None, "TOO_EARLY");
    let due = refusals
        .due(100, start + FORK_TARGET_AGE)
        .expect("RESTARTS_AGE: due 60 s after the first refusal");
    assert_eq!(due.target, declared(10, 100), "the state declared last");
    assert_eq!(due.age, FORK_TARGET_AGE);
}

/// Headers that differ only in the leader's timestamp age alike.
#[test]
fn a_leaders_timestamp_does_not_change_the_age() {
    let start = Instant::now();
    let due = |timestamp| {
        let mut refusals = ForkRefusals::default();
        let header = GlobalFrameHeader {
            frame_number: 101,
            timestamp,
            prover_tree_commitment: vec![7; 32],
            ..Default::default()
        };
        refusals.record(ForkTarget::declared_by(&header), 100, 100, start);
        [0, 59, 60].map(|secs| {
            refusals
                .due(100, start + Duration::from_secs(secs))
                .is_some()
        })
    };
    for timestamp in [0, 1, i64::MAX] {
        assert_eq!(
            due(timestamp),
            [false, false, true],
            "READS_TIMESTAMP: {timestamp}"
        );
    }
}

/// The pull loop is woken once a number, and a pull that converged leaves
/// nothing due until the proposers declare again.
#[test]
fn a_due_state_wakes_the_pull_once_and_ends_with_a_converged_pull() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    refusals.record(declared(7, 100), 100, 100, start);
    assert!(!refusals.take_wake(100, start));
    let due = start + FORK_TARGET_AGE;
    assert!(refusals.take_wake(100, due), "NOT_WOKEN");
    assert!(!refusals.take_wake(100, due + VIEW), "WOKEN_TWICE");
    assert!(refusals.due(100, due).is_some(), "a failed pull is retried");
    refusals.settle();
    assert_eq!(refusals.due(100, due), None);
    refusals.record(declared(8, 100), 100, 100, due + VIEW);
    assert_eq!(
        refusals.due(100, due + VIEW).map(|due| due.target),
        Some(declared(8, 100)),
        "the age is kept"
    );
}

/// Memory is bounded however many numbers are refused.
#[test]
fn the_least_recently_refused_number_makes_room() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    for number in 0..1000u32 {
        refusals.record(
            declared(7, u64::from(number)),
            0,
            0,
            start + Duration::from_secs(number.into()),
        );
        assert!(refusals.heights.len() <= MAX_HEIGHTS, "UNBOUNDED");
    }
    assert!(refusals.heights.contains_key(&1000));
    assert!(!refusals.heights.contains_key(&1));
}
