//! How long a frame waits for the prover-tree reconcile, at injected times.
use super::*;

const FIRST: Duration = FIRST_RECONCILE_WAIT;
const LONGEST: Duration = LONGEST_RECONCILE_WAIT;
const SECOND: Duration = Duration::from_secs(1);

const BEGINS: Refuted = Refuted::Waits { began: true };
const GOES_ON: Refuted = Refuted::Waits { began: false };
const EXECUTES: Refuted = Refuted::Executes { expired: None };

fn expired(after: Duration) -> Refuted {
    Refuted::Executes {
        expired: Some(after),
    }
}

/// A wait begins once and ends at its limit, however the head moves on.
#[test]
fn a_wait_begins_once_and_ends_at_its_limit() {
    let (mut wait, start) = (ReconcileWait::default(), Instant::now());
    assert_eq!(wait.refuted(true, start), BEGINS);
    assert_eq!(wait.refuted(true, start + SECOND), GOES_ON);
    assert_eq!(wait.refuted(false, start + FIRST - SECOND), GOES_ON);
    assert_eq!(
        wait.refuted(true, start + FIRST),
        expired(FIRST),
        "WAITS FOR EVER: a frame no pull was adopted for"
    );
}

/// A wait that expired is followed by as long without one, and the next one
/// lasts twice as long, up to the longest.
#[test]
fn an_expired_wait_rests_and_the_next_one_is_longer() {
    let (mut wait, mut now) = (ReconcileWait::default(), Instant::now());
    let mut limit = FIRST;
    for _ in 0..8 {
        assert_eq!(wait.refuted(true, now), BEGINS);
        assert_eq!(wait.refuted(true, now + limit - SECOND), GOES_ON);
        now += limit;
        assert_eq!(wait.refuted(true, now), expired(limit));
        assert_eq!(
            wait.refuted(true, now + limit - SECOND),
            EXECUTES,
            "NO REST: the frames after an expired wait do not execute"
        );
        now += limit;
        limit = (limit * 2).min(LONGEST);
    }
    assert_eq!(limit, LONGEST, "setup: the longest wait was reached");
}

/// Far below the latest frame none waits: a catch-up executes on.
#[test]
fn a_frame_far_below_the_head_does_not_wait() {
    let mut wait = ReconcileWait::default();
    assert_eq!(wait.refuted(false, Instant::now()), EXECUTES);
}

/// A tree that matches while a frame waits is a pull's not adopted yet: the
/// frame waits for the adoption, within its limit. Without a wait a match
/// forgets the ones before.
#[test]
fn a_matching_tree_waits_for_its_adoption() {
    let (mut wait, start) = (ReconcileWait::default(), Instant::now());
    assert!(!wait.matched(start));
    assert_eq!(wait.refuted(true, start), BEGINS);
    assert!(
        wait.matched(start + SECOND),
        "EXECUTES UNADOPTED: the tree was installed and nothing adopted yet"
    );
    assert!(!wait.matched(start + FIRST), "WAITS FOR EVER");
    let next = start + FIRST;
    assert_eq!(wait.refuted(true, next), BEGINS);
    assert_eq!(wait.refuted(true, next + FIRST), expired(FIRST), "forgot");
}

/// An adoption ends the wait at once. The next one, for a tree that diverged
/// again, is longer.
#[test]
fn an_adoption_ends_the_wait() {
    let (mut wait, start) = (ReconcileWait::default(), Instant::now());
    assert_eq!(wait.refuted(true, start), BEGINS);
    wait.adopted();
    assert!(!wait.take_wake(start), "WAKES FOR NOTHING");
    assert_eq!(wait.refuted(true, start + SECOND), BEGINS);
    let limit = start + SECOND + FIRST;
    assert_eq!(wait.refuted(true, limit), GOES_ON);
    assert_eq!(wait.refuted(true, limit + FIRST), expired(FIRST * 2));
}

/// The pull loop is woken when a wait begins and once a minute after, until
/// the wait's limit.
#[test]
fn a_waiting_frame_wakes_the_pull_loop_every_minute() {
    let (mut wait, start) = (ReconcileWait::default(), Instant::now());
    assert!(!wait.take_wake(start));
    assert_eq!(wait.refuted(true, start), BEGINS);
    let woken: Vec<_> = (0..=FIRST.as_secs() + 60)
        .filter(|&at| wait.take_wake(start + SECOND * at as u32))
        .collect();
    assert_eq!(woken, [0, 60], "the pull loop was woken at these seconds");
}

/// Every pull is refused until the frame that changes the shard grid has
/// executed: the wait ends then and there, no frame up to that one waits, and
/// the one after waits no longer than it would have.
#[test]
fn a_refused_pull_ends_the_wait_until_the_refused_frame_has_executed() {
    let (mut wait, start) = (ReconcileWait::default(), Instant::now());
    assert!(!wait.refused(9, 12), "no frame waits");
    assert!(wait.may_begin(10), "BLOCKS UNASKED");
    assert_eq!(wait.refuted(true, start), BEGINS);
    assert!(!wait.refused(12, 12), "the refused frame has executed");
    assert_eq!(wait.refuted(true, start), GOES_ON);
    assert!(wait.refused(9, 12), "GOES ON: no pull is adopted for it");
    assert!(!wait.take_wake(start + SECOND), "WAKES FOR NOTHING");
    assert_eq!(
        [10, 12, 13].map(|frame| wait.may_begin(frame)),
        [false, false, true],
        "WAITS FOR NOTHING: a frame no pull is adopted for"
    );
    let next = start + SECOND;
    assert_eq!(wait.refuted(true, next), BEGINS);
    assert_eq!(wait.refuted(true, next + FIRST), expired(FIRST), "DOUBLED");
}
