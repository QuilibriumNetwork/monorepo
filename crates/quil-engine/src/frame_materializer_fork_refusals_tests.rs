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

/// The pull loop is woken once a state, and a pull that converged leaves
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
    refusals.settle(&[7; 32]);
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

/// How many leaders vouch for a state is told with it: two are too few where
/// both may be faulty, and one is enough for a certified state. The wait of
/// each leader of a state not vouched for is logged.
#[test]
fn a_state_is_vouched_for_by_as_many_leaders_as_it_takes() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    let mut refuse = |leader: u8, byte: u8, enough: usize| {
        let state = DeclaredState::refused(declared(byte, 100), Some([leader; 32]));
        refusals.record(state.vouched_by(enough), 100, 100, start);
        due_byte(&refusals, start + FORK_TARGET_AGE)
    };
    assert_eq!(refuse(1, 7, 3), None);
    assert_eq!(refuse(2, 7, 3), None, "TOO_FEW: two leaders of three");
    assert_eq!(
        refuse(3, 7, 3),
        Some(7),
        "NOT_ENOUGH: three leaders of three"
    );
    assert_eq!(refuse(3, 8, 3), None, "TOO_FEW: the third gave it up");
    assert_eq!(refuse(4, 9, 1), Some(9), "NOT_ENOUGH: a certified state");
    let waits = refusals.waits_to_log(100, start + FORK_TARGET_AGE);
    let waits: Vec<_> = waits.iter().map(|w| (w.root[0], w.declarers)).collect();
    assert_eq!(waits, [(7, 2), (7, 2), (8, 1)], "UNLOGGED");
    let late = start + LONE_FORK_TARGET_AGE;
    refusals.settle(&[9; 32]);
    let state = DeclaredState::refused(declared(7, 100), ONE).vouched_by(usize::MAX);
    refusals.record(state, 100, 100, late);
    assert_eq!(
        due_byte(&refusals, late + CONTESTED_FORK_TARGET_AGE),
        Some(7),
        "WAITS_FOR_EVER: no number of leaders is enough"
    );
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

/// `leader`'s proposal is refused for the state `byte` at `now`.
fn refuse(refusals: &mut ForkRefusals, leader: u8, byte: u8, now: Instant) {
    let state = DeclaredState::refused(declared(byte, 100), Some([leader; 32]));
    refusals.record(state, 100, 100, now);
}

fn due_byte(refusals: &ForkRefusals, now: Instant) -> Option<u8> {
    refusals.due(100, now).map(|due| due.target.root[0])
}

/// A faulty leader declares an older served state, and another one after each
/// pull, always before the honest leader's next turn. The honest one's state
/// does not wait anew for each: it is pulled after the first of them.
#[test]
fn a_pull_does_not_restart_the_wait_for_the_other_states() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    let (mut pulled, mut turn) = (Vec::new(), 0u32);
    for view in 0..100 {
        let now = start + VIEW * view;
        if turn % 2 == 0 {
            let another = 9 + u8::try_from(pulled.len()).unwrap();
            refuse(&mut refusals, 2, another, now);
        } else {
            refuse(&mut refusals, 1, 7, now);
        }
        turn += 1;
        if let Some(due) = refusals.due(100, now) {
            refusals.note_pull(due.target.clone(), now);
            refusals.settle(&due.target.root);
            pulled.push(due.target.root[0]);
            turn = 0;
        }
    }
    assert_eq!(
        pulled.get(..2),
        Some(&[9, 7][..]),
        "WAITS ANEW: the honest leader's state is held off by each pull of another: {pulled:?}"
    );
}

/// The age of the state a pull adopted starts again, and so does that of a
/// state its leader gave up in between.
#[test]
fn an_adopted_or_withdrawn_state_waits_anew() {
    let start = Instant::now();
    let end = start + LONE_FORK_TARGET_AGE;
    for withdrawn in [false, true] {
        let mut refusals = ForkRefusals::default();
        refuse(&mut refusals, 1, 7, start);
        if withdrawn {
            refusals.record(DeclaredState::agreed(declared(3, 100), ONE), 100, 100, end);
        } else {
            assert_eq!(due_byte(&refusals, end), Some(7), "SETUP");
        }
        refusals.settle(if withdrawn { &[3; 32] } else { &[7; 32] });
        refuse(&mut refusals, 1, 7, end + VIEW);
        assert_eq!(
            due_byte(&refusals, end + VIEW),
            None,
            "AGE KEPT: withdrawn {withdrawn}"
        );
        let anew = end + VIEW + LONE_FORK_TARGET_AGE;
        assert_eq!(
            due_byte(&refusals, anew),
            Some(7),
            "CONTESTS ITSELF: withdrawn {withdrawn}"
        );
    }
}

/// The pull of a lone leader's state failed. The state two leaders declare
/// after it wakes the pull loop too, once.
#[test]
fn each_state_due_wakes_the_pull_loop() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    refuse(&mut refusals, 3, 9, start);
    let lone = start + LONE_FORK_TARGET_AGE;
    assert!(refusals.take_wake(100, lone), "SETUP: a lone state is due");
    refusals.note_pull(declared(9, 100), lone);
    assert!(!refusals.take_wake(100, lone + VIEW), "WOKEN_TWICE: lone");
    both_declare(&mut refusals, declared(7, 100), (100, 100), lone + VIEW);
    assert_eq!(due_byte(&refusals, lone + VIEW), Some(7), "SETUP");
    assert!(
        refusals.take_wake(100, lone + VIEW),
        "NOT WOKEN: the state two leaders declare waits for the period"
    );
    assert!(!refusals.take_wake(100, lone + VIEW * 2), "WOKEN_TWICE");
}

/// The oldest state goes first, and no peer may serve it: the pull that failed
/// leaves the next one its turn, and its wake.
#[test]
fn a_state_no_peer_serves_does_not_keep_the_others_waiting() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    refuse(&mut refusals, 2, 9, start);
    refuse(&mut refusals, 1, 7, start + VIEW);
    // Later views do not make the oldest any younger.
    refuse(&mut refusals, 2, 9, start + VIEW * 2);
    let mut now = start + VIEW + LONE_FORK_TARGET_AGE;
    let mut pulled = Vec::new();
    for _ in 0..4 {
        let woken = refusals.take_wake(100, now);
        let due = refusals.due(100, now).expect("SETUP: both are due");
        pulled.push((due.target.root[0], woken));
        refusals.note_pull(due.target, now);
        now += VIEW;
    }
    assert_eq!(
        pulled,
        [(9, true), (7, true), (9, false), (7, false)],
        "NO TURN: the oldest first, then each in turn"
    );
}

/// `leader`'s proposal declares the state `byte`, the one here, at `now`.
fn agree(refusals: &mut ForkRefusals, leader: u8, byte: u8, now: Instant) {
    let state = DeclaredState::agreed(declared(byte, 100), Some([leader; 32]));
    refusals.record(state, 100, 100, now);
}

/// A faulty leader alone declares one state, two honest ones another, which is
/// adopted after some failed pulls. From then on the two agree with this node:
/// the faulty leader's state waits longest, whoever's turn comes first.
#[test]
fn the_leaders_of_an_adopted_state_contest_the_others() {
    let start = Instant::now();
    let adopted = start + Duration::from_secs(700);
    for order in [
        [1, 2, 3],
        [1, 3, 2],
        [2, 1, 3],
        [3, 1, 2],
        [2, 3, 1],
        [3, 2, 1],
    ] {
        let mut refusals = ForkRefusals::default();
        for leader in [1, 2, 3] {
            refuse(
                &mut refusals,
                leader,
                if leader == 1 { 7 } else { 8 },
                start,
            );
        }
        assert_eq!(due_byte(&refusals, adopted), Some(8), "SETUP");
        refusals.settle(&[8; 32]);
        let mut now = adopted;
        for leader in order {
            now += VIEW;
            if leader == 1 {
                refuse(&mut refusals, 1, 7, now);
            } else {
                agree(&mut refusals, leader, 8, now);
            }
            assert_eq!(
                due_byte(&refusals, now),
                None,
                "CONTEST LOST: at the turn of {leader} in {order:?}"
            );
        }
        let last = start + CONTESTED_FORK_TARGET_AGE;
        let early = last - Duration::from_millis(1);
        assert_eq!(due_byte(&refusals, early), None, "TOO_EARLY: {order:?}");
        assert_eq!(due_byte(&refusals, last), Some(7), "AGE LOST: {order:?}");
    }
}

/// A vote prepared before a pull adopted the state it refuses is recorded
/// after it: its leader still speaks for the state here.
#[test]
fn a_refusal_recorded_after_the_adoption_still_contests() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    refuse(&mut refusals, 1, 7, start);
    refuse(&mut refusals, 2, 8, start);
    refusals.settle(&[8; 32]);
    refuse(&mut refusals, 2, 8, start + VIEW);
    refuse(&mut refusals, 1, 7, start + VIEW);
    let lone = start + LONE_FORK_TARGET_AGE;
    assert_eq!(
        due_byte(&refusals, lone),
        None,
        "CONTEST LOST: to a late record of a vote"
    );
    let contested = start + CONTESTED_FORK_TARGET_AGE;
    assert_eq!(due_byte(&refusals, contested), Some(7), "AGE LOST");
}

/// Whom an adoption makes agree: each leader whose latest word is the adopted
/// root, however it was given, and none that says otherwise after it.
#[test]
fn an_adoption_goes_by_each_leaders_latest_word() {
    let start = Instant::now();
    let now = start + LONE_FORK_TARGET_AGE;
    let due_after = |words: &dyn Fn(&mut ForkRefusals)| {
        let mut refusals = ForkRefusals::default();
        refuse(&mut refusals, 1, 7, start);
        words(&mut refusals);
        refuse(&mut refusals, 1, 7, now);
        due_byte(&refusals, now)
    };
    let again = due_after(&|refusals| {
        agree(refusals, 2, 3, start);
        refusals.settle(&[3; 32]);
    });
    assert_eq!(
        again, None,
        "AGREEMENT LOST: the state here was adopted again"
    );
    let back = due_after(&|refusals| {
        agree(refusals, 2, 3, start);
        refusals.settle(&[8; 32]);
        refusals.settle(&[3; 32]);
    });
    assert_eq!(back, None, "AGREEMENT LOST: the state here came back");
    let earlier = due_after(&|refusals| {
        refuse(refusals, 2, 8, start);
        agree(refusals, 2, 3, start);
        refusals.settle(&[8; 32]);
    });
    assert_eq!(earlier, Some(7), "STALE_WORD: it gave up the adopted root");
    let otherwise = due_after(&|refusals| {
        refuse(refusals, 2, 8, start);
        refusals.settle(&[8; 32]);
        refuse(refusals, 2, 9, now);
    });
    assert_eq!(otherwise, Some(7), "STALE_WORD: it says otherwise since");
}

/// A wrong state is adopted after the right one, which two leaders declare
/// again: it is due at once, and wakes the pull loop once more.
#[test]
fn an_adopted_state_wakes_the_pull_loop_again() {
    let start = Instant::now();
    let mut refusals = ForkRefusals::default();
    both_declare(&mut refusals, declared(7, 100), (100, 100), start);
    let first = start + FORK_TARGET_AGE;
    assert!(refusals.take_wake(100, first), "SETUP");
    refusals.settle(&[7; 32]);
    refusals.settle(&[9; 32]);
    let soon = first + VIEW;
    both_declare(&mut refusals, declared(7, 100), (100, 100), soon);
    assert_eq!(due_byte(&refusals, soon), Some(7), "SETUP");
    assert!(
        !refusals.take_wake(100, soon),
        "NO REST: woken a view later"
    );
    let rested = first + Duration::from_secs(300);
    assert!(refusals.take_wake(100, rested), "NOT WOKEN AGAIN");
    let later = rested + Duration::from_secs(300);
    assert!(!refusals.take_wake(100, later), "WOKEN_TWICE: not adopted");
}

/// Two states are adopted in turn for an hour, each declared by two leaders as
/// soon as the other is here: by two pairs, or by one that changes its word.
/// Each wakes the pull loop again, but no more than once in its period.
#[test]
fn states_adopted_in_turn_do_not_keep_the_pull_loop_awake() {
    let start = Instant::now();
    for pairs in [[1, 3], [1, 1]] {
        let mut refusals = ForkRefusals::default();
        let (mut here, mut woken) = (0, 0);
        for view in 0..3600 / 17 {
            let now = start + VIEW * view;
            let other = 1 - here;
            for leader in [pairs[other], pairs[other] + 1] {
                refuse(&mut refusals, leader, [7, 8][other], now);
            }
            if refusals.take_wake(100, now) {
                woken += 1;
                let root = due_byte(&refusals, now).expect("SETUP: woken for it");
                refusals.settle(&[root; 32]);
                here = other;
            }
        }
        assert!(woken > 4, "NOT WOKEN AGAIN: {woken} by {pairs:?}");
        assert!(woken <= 26, "NO REST: woken {woken} times by {pairs:?}");
    }
}

/// The tree is listed as partly pulled after two leaders each declared a state
/// over the whole one: only the state whose own pull listed it still comes due
/// on one leader's word, and only that wait is logged.
#[test]
fn a_lone_state_is_due_on_a_partly_pulled_tree_only_if_its_pull_left_it_so() {
    let start = Instant::now();
    for contested in [false, true] {
        let mut refusals = ForkRefusals::default();
        refuse(&mut refusals, 1, 7, start);
        refuse(&mut refusals, 2, 8, start + VIEW);
        let mut age = LONE_FORK_TARGET_AGE;
        if contested {
            agree(&mut refusals, 3, 5, start);
            age = CONTESTED_FORK_TARGET_AGE;
        }
        let waiting = start + VIEW + FORK_TARGET_AGE;
        let late = start + VIEW + age;
        assert_eq!(due_byte(&refusals, late), Some(7), "SETUP: a whole tree");

        for other in [None, Some(declared(6, 100)), Some(declared(7, 99))] {
            refusals.note_whole_tree_pull(other.clone());
            refusals.note_tree(true);
            assert_eq!(
                due_byte(&refusals, late),
                None,
                "LISTED_LONE: {other:?} was pulled, contested {contested}"
            );
            assert!(!refusals.take_wake(100, late), "LISTED_LONE: woken");
            assert!(refusals.waits_to_log(100, waiting).is_empty());
        }
        refusals.note_whole_tree_pull(Some(declared(8, 100)));
        assert_eq!(
            due_byte(&refusals, late),
            Some(8),
            "OWN_PULL: nothing else may end the hold, contested {contested}"
        );
        let waits = refusals.waits_to_log(100, waiting);
        assert_eq!(waits.len(), 1, "the other does not come due");

        refuse(&mut refusals, 4, 7, late);
        assert_eq!(due_byte(&refusals, late), Some(7), "VOUCHED: by two");
        refusals.settle(&[6; 32]);
        refuse(&mut refusals, 2, 8, late);
        assert_eq!(
            due_byte(&refusals, late),
            None,
            "SETTLED: a pull ended whole since"
        );
        refusals.note_tree(false);
        assert_eq!(due_byte(&refusals, late), Some(8), "WHOLE_AGAIN");
    }
}
