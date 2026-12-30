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

/// Another leader than `ONE`.
const TWO: Leader = Some([2; 32]);
const ONE: Leader = Some([1; 32]);

/// A proposal by `ONE`, then one by `TWO`, are refused for `state` at `now`;
/// whether the first is held back as the first at its number.
fn both_declare(
    refusals: &mut ForkRefusals,
    state: ForkTarget,
    at: (u64, u64),
    now: Instant,
) -> bool {
    let first = refusals.record(DeclaredState::refused(state.clone(), ONE), at.0, at.1, now);
    refusals.record(DeclaredState::refused(state, TWO), at.0, at.1, now);
    first
}

/// The proposal's frame number, not that of the parent whose state it
/// declares, is compared to the highest finalized frame.
#[test]
fn a_refused_state_is_dropped_once_its_proposals_number_finalizes() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    // Frame 101 over the finalized 100.
    assert!(both_declare(
        &mut refusals,
        declared(7, 100),
        (100, 100),
        start
    ));
    let due = refusals.due(100, start + FORK_TARGET_AGE);
    assert_eq!(
        due,
        Some(DueForkTarget {
            target: declared(7, 100),
            age: FORK_TARGET_AGE,
            finalized: 100,
            declarers: 2,
        }),
        "COMPARES_PARENT: the state of the finalized frame 100 is what frame 101 declares"
    );
    assert_eq!(
        refusals.due(101, start + FORK_TARGET_AGE),
        None,
        "PULLS_FINALIZED: frame 101 is finalized"
    );
    assert!(!both_declare(
        &mut refusals,
        declared(7, 100),
        (101, 100),
        start
    ));
}

/// A leader whose every proposal is refused starts no pull while GLOBAL
/// finalizes a frame at each number.
#[test]
fn no_refused_state_is_due_while_frames_finalize() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    for frame in 1..=200u64 {
        let now = start + VIEW * u32::try_from(frame).unwrap();
        both_declare(
            &mut refusals,
            declared(7, frame - 1),
            (frame - 1, frame - 1),
            now,
        );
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
        let first = both_declare(
            &mut refusals,
            declared(7 + view, 100),
            (100, 100),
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
        both_declare(
            &mut refusals,
            ForkTarget::declared_by(&header),
            (100, 100),
            start,
        );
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
    both_declare(&mut refusals, declared(7, 100), (100, 100), start);
    assert!(!refusals.take_wake(100, start));
    let due = start + FORK_TARGET_AGE;
    assert!(refusals.take_wake(100, due), "NOT_WOKEN");
    assert!(!refusals.take_wake(100, due + VIEW), "WOKEN_TWICE");
    assert!(refusals.due(100, due).is_some(), "a failed pull is retried");
    refusals.settle();
    assert_eq!(refusals.due(100, due), None);
    both_declare(&mut refusals, declared(8, 100), (100, 100), due + VIEW);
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
        both_declare(
            &mut refusals,
            declared(7, u64::from(number)),
            (0, 0),
            start + Duration::from_secs(number.into()),
        );
        assert!(refusals.heights.len() <= MAX_HEIGHTS, "UNBOUNDED");
    }
    assert!(refusals.heights.contains_key(&1000));
    assert!(!refusals.heights.contains_key(&1));
}

/// In a halt one leader goes on declaring a state of its own, such as an older
/// frame's, which peers still serve. Its word alone is not taken at the age
/// two leaders' is, however often it is given.
#[test]
fn one_leaders_state_is_not_due_at_the_age_of_twos() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    let mut now = start;
    while now < start + FORK_TARGET_AGE * 2 {
        refusals.record(DeclaredState::refused(declared(7, 100), ONE), 100, 100, now);
        assert_eq!(
            refusals.due(100, now),
            None,
            "ONE_LEADER_ADOPTED: {:?} after its first proposal",
            now - start
        );
        assert!(!refusals.take_wake(100, now));
        now += VIEW;
    }
    refusals.record(DeclaredState::refused(declared(7, 100), TWO), 100, 100, now);
    let due = refusals
        .due(100, now)
        .expect("a second leader vouches for it");
    assert_eq!((due.target, due.declarers), (declared(7, 100), 2));
}

/// No other leader may be up to vouch: the refusal ends all the same, and one
/// that declares another state each time never comes to that.
#[test]
fn a_lone_leaders_state_is_due_in_the_end() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    let refuse = |refusals: &mut ForkRefusals, byte, now| {
        refusals.record(
            DeclaredState::refused(declared(byte, 100), ONE),
            100,
            100,
            now,
        );
    };
    refuse(&mut refusals, 7, start);
    refuse(&mut refusals, 7, start + VIEW);
    let end = start + LONE_FORK_TARGET_AGE;
    let early = end - Duration::from_millis(1);
    assert_eq!(refusals.due(100, early), None, "TOO_EARLY");
    let due = refusals.due(100, end).expect("REFUSED_FOR_EVER: lone");
    assert_eq!((due.target, due.declarers), (declared(7, 100), 1));
    refuse(&mut refusals, 8, end);
    assert_eq!(
        refusals.due(100, end + VIEW),
        None,
        "AGE_OF_ANOTHER_STATE: the new one was not declared that long"
    );
}

/// Another leader's proposal declares the state here: one word against one.
/// The refused state then waits longest, but not for ever, and a leader that
/// declares it after all makes two.
#[test]
fn a_state_another_leader_contradicts_waits_longest() {
    let start = Instant::now();
    let halt = |contradicts: bool| {
        let mut refusals = ForkRefusals::default();
        refusals.record(
            DeclaredState::refused(declared(7, 100), ONE),
            100,
            100,
            start,
        );
        if contradicts {
            refusals.record(
                DeclaredState::agreed(declared(3, 100), TWO),
                100,
                100,
                start,
            );
        }
        refusals
    };
    let lone = start + LONE_FORK_TARGET_AGE;
    assert!(halt(false).due(100, lone).is_some(), "SETUP");
    let mut contested = halt(true);
    assert_eq!(contested.due(100, lone), None, "CONTESTED_ADOPTED");
    let last = start + CONTESTED_FORK_TARGET_AGE;
    assert!(
        contested.due(100, last).is_some(),
        "REFUSED_FOR_EVER: contested"
    );
    contested.record(
        DeclaredState::refused(declared(7, 100), TWO),
        100,
        100,
        lone,
    );
    assert!(
        contested.due(100, lone).is_some(),
        "the second leader came round"
    );
}

/// A leader's latest word counts, not its earlier one: a refused leader that
/// proposes on the state here no longer vouches for the other.
#[test]
fn a_leader_that_comes_round_no_longer_declares_the_refused_state() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    both_declare(&mut refusals, declared(7, 100), (100, 100), start);
    refusals.record(
        DeclaredState::agreed(declared(3, 100), TWO),
        100,
        100,
        start + VIEW,
    );
    assert_eq!(
        refusals.due(100, start + FORK_TARGET_AGE),
        None,
        "STALE_WORD: one leader still declares it"
    );
    assert!(refusals.refused(101, &[7; 32]), "it was refused here");
}

/// A state two leaders declared goes before one a single leader declared
/// later: a faulty leader cannot turn the pull to its own.
#[test]
fn a_vouched_state_goes_before_a_later_lone_one() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    both_declare(&mut refusals, declared(7, 100), (100, 100), start);
    let three = Some([3; 32]);
    for now in [start, start + LONE_FORK_TARGET_AGE] {
        refusals.record(
            DeclaredState::refused(declared(9, 100), three),
            100,
            100,
            now,
        );
        refusals.record(
            DeclaredState::refused(declared(9, 101), three),
            100,
            100,
            now,
        );
    }
    let due = refusals.due(100, start + LONE_FORK_TARGET_AGE);
    assert_eq!(
        due.map(|due| due.target),
        Some(declared(7, 100)),
        "LONE_FIRST"
    );
}
