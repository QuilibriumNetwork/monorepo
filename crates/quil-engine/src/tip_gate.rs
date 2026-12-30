//! The propose/vote gate of a worker whose cursor is the frame GLOBAL last
//! committed for its shard. No archive frame above it can arrive to open
//! the gate, so the start check reopens it from the state held here, or has
//! the archive recovery install the committed frame
//! (`AppConsensusEngine::reopen_at_tip`); this keeps their pace and the
//! warning while the gate stays shut.

use std::future::Future;
use std::time::{Duration, Instant};

/// How often a shut gate is looked at, as an owed re-anchor's attempts are
/// at first: a look reads GLOBAL's state, an attempt this shard's.
const LOOK_EVERY: Duration = Duration::from_secs(5 * 60);

/// The first wait after a check that found the state not whole; it doubles
/// up to [`NOT_WHOLE_MAX`]. The check may read every leaf, and only a
/// download changes its answer.
const NOT_WHOLE_FIRST: Duration = LOOK_EVERY;
const NOT_WHOLE_MAX: Duration = Duration::from_secs(60 * 60);

/// A check of the state that runs longer is logged: the worker waits for it.
const CHECK_OVERRUN: Duration = Duration::from_secs(10);

/// A gate shut this long, over this many requested recoveries, is warned
/// about: a new worker's first download is neither.
const WARN_AFTER: Duration = Duration::from_secs(5 * 60);
const WARN_RECOVERIES: u32 = 3;

/// How often the warning repeats while the gate stays shut.
const WARN_REPEAT: Duration = Duration::from_secs(30 * 60);

/// Why the gate is shut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Shut {
    /// A merged or split shard's inherited data is still owed.
    Inheriting,
    /// Downloads of the subtree are listed as interrupted, each as phase
    /// and depth ([`scope_label`]).
    Incomplete(Vec<String>),
    /// No committed data in the subtree.
    Empty,
    /// The data is there; the gate opens at the next check, or once an owed
    /// re-anchor is installed.
    Unproven,
}

impl Shut {
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::Inheriting => "the shard's inherited data is not here yet",
            Self::Incomplete(_) => "a download of the shard's state is listed as interrupted",
            Self::Empty => "no committed data in the shard's subtree",
            Self::Unproven => "the shard's state is not proven to be the committed frame's yet",
        }
    }

    /// The interrupted downloads, as one log field.
    pub(crate) fn scopes(&self) -> String {
        match self {
            Self::Incomplete(scopes) => scopes.join(", "),
            _ => "none".into(),
        }
    }

    pub(crate) fn count(&self) -> usize {
        match self {
            Self::Incomplete(scopes) => scopes.len(),
            _ => 0,
        }
    }
}

/// An interrupted download's phase and depth: no path, which would place
/// the shard.
pub(crate) fn scope_label(phase: u8, bits: &[bool]) -> String {
    let phase = match phase {
        0 => "vertex adds",
        1 => "vertex removes",
        2 => "hyperedge adds",
        3 => "hyperedge removes",
        quil_hypergraph::crdt::SYNC_INSTALL_SCOPE => "unfinished install",
        _ => "held sync",
    };
    format!("{phase} at depth {}", bits.len())
}

/// The tries made at one cursor. Only a stored frame that names no usable
/// state ends them ([`Self::ended`]): a refused install, an error and a
/// missing piece of the state can each pass.
#[derive(Default)]
struct Tries {
    cursor: u64,
    ended: bool,
    /// The shard was put back to the state before the cursor. Not done
    /// again: it would undo what a download has staged since.
    rewound: bool,
    not_whole: u32,
    next: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct TipGate {
    /// When the gate was last looked at.
    looked: Option<Instant>,
    /// What the tries of the state held here came to.
    tries: Tries,
    /// This start's overrun check, and its state found not whole, were
    /// logged.
    pub(crate) overrun_logged: bool,
    pub(crate) not_whole_logged: bool,
    /// The cursor the recoveries below ended at.
    cursor: u64,
    since: Option<Instant>,
    recoveries: u32,
    warned: Option<Instant>,
}

impl TipGate {
    /// Whether to look at the gate at `now`: at once, then every
    /// [`LOOK_EVERY`].
    pub(crate) fn look_due(&mut self, now: Instant) -> bool {
        if self
            .looked
            .is_some_and(|at| now.saturating_duration_since(at) < LOOK_EVERY)
        {
            return false;
        }
        self.looked = Some(now);
        true
    }

    /// The next look is due at once.
    pub(crate) fn look_again(&mut self) {
        self.looked = None;
    }

    fn tries_at(&mut self, cursor: u64) -> &mut Tries {
        if self.tries.cursor != cursor {
            self.tries = Tries {
                cursor,
                ..Tries::default()
            };
        }
        &mut self.tries
    }

    /// Whether to try the state held here for `cursor` at `now`.
    pub(crate) fn try_due(&mut self, cursor: u64, now: Instant) -> bool {
        let tries = self.tries_at(cursor);
        !tries.ended && tries.next.is_none_or(|next| now >= next)
    }

    /// The stored frame at `cursor` names no usable state.
    pub(crate) fn end_tries(&mut self, cursor: u64) {
        self.tries_at(cursor).ended = true;
    }

    /// The state for `cursor` was not whole, as a check that ended at `at`
    /// found.
    pub(crate) fn not_whole(&mut self, cursor: u64, at: Instant) {
        let tries = self.tries_at(cursor);
        let wait = NOT_WHOLE_FIRST
            .saturating_mul(1 << tries.not_whole.min(8))
            .min(NOT_WHOLE_MAX);
        tries.not_whole = tries.not_whole.saturating_add(1);
        tries.next = Some(at + wait);
    }

    pub(crate) fn rewound(&mut self, cursor: u64) -> bool {
        self.tries_at(cursor).rewound
    }

    pub(crate) fn set_rewound(&mut self, cursor: u64) {
        self.tries_at(cursor).rewound = true;
    }

    /// The owed re-anchor was installed: a later one is tried afresh.
    pub(crate) fn forget_tries(&mut self) {
        self.tries = Tries::default();
    }

    /// A recovery was requested at `now` with the gate shut at `cursor`.
    pub(crate) fn recovery(&mut self, cursor: u64, now: Instant) {
        if self.since.is_none() || self.cursor != cursor {
            self.cursor = cursor;
            self.since = Some(now);
            self.recoveries = 0;
        }
        self.recoveries = self.recoveries.saturating_add(1);
    }

    /// If a warning is due at `now`, the recoveries requested at this cursor
    /// and since when.
    pub(crate) fn warn_due(&self, now: Instant) -> Option<(u32, Duration)> {
        let shut = now.saturating_duration_since(self.since?);
        let repeated = self
            .warned
            .is_some_and(|at| now.saturating_duration_since(at) < WARN_REPEAT);
        (!repeated && self.recoveries >= WARN_RECOVERIES && shut >= WARN_AFTER)
            .then_some((self.recoveries, shut))
    }

    pub(crate) fn warned(&mut self, now: Instant) {
        self.warned = Some(now);
    }

    /// The gate is `open`, or the cursor is `cursor`, at `now`: if that ends
    /// what was counted, forget it, and return for how long it was shut if
    /// that was warned about.
    pub(crate) fn ended(&mut self, open: bool, cursor: u64, now: Instant) -> Option<Duration> {
        let since = self.since?;
        if !open && cursor == self.cursor {
            return None;
        }
        self.since = None;
        self.recoveries = 0;
        self.warned
            .take()
            .map(|_| now.saturating_duration_since(since))
    }
}

/// `check`'s result; `overrun` is called once if it runs past
/// [`CHECK_OVERRUN`], while it runs.
pub(crate) async fn watched<T>(check: impl Future<Output = T>, overrun: impl FnOnce()) -> T {
    let mut check = std::pin::pin!(check);
    if let Ok(done) = tokio::time::timeout(CHECK_OVERRUN, check.as_mut()).await {
        return done;
    }
    overrun();
    check.await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_found_not_whole_is_checked_again_ever_more_rarely() {
        let mut now = Instant::now();
        let mut gate = TipGate::default();
        assert!(gate.try_due(4, now));
        for minutes in [5, 10, 20, 40, 60, 60] {
            gate.not_whole(4, now);
            let next = now + Duration::from_secs(minutes * 60);
            assert!(
                !gate.try_due(4, next - Duration::from_secs(1)),
                "gate_not_whole_backs_off: {minutes}"
            );
            assert!(
                gate.try_due(4, next),
                "gate_not_whole_is_tried_again: {minutes}"
            );
            now = next;
        }
        gate.not_whole(4, now);
        assert!(gate.try_due(5, now), "another frame is tried at once");
    }

    #[test]
    fn only_a_frame_naming_no_usable_state_ends_the_tries() {
        let now = Instant::now();
        let mut gate = TipGate::default();
        gate.end_tries(4);
        assert!(
            !gate.try_due(4, now + Duration::from_secs(1 << 20)),
            "gate_unusable_frame_ends_the_tries"
        );
        gate.forget_tries();
        assert!(gate.try_due(4, now), "gate_tries_are_forgotten");
        gate.set_rewound(4);
        assert!(gate.rewound(4));
        assert!(!gate.rewound(5), "another frame's state is its own");
        gate.set_rewound(4);
        gate.forget_tries();
        assert!(!gate.rewound(4), "a later re-anchor rewinds afresh");
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_check_is_reported_once_while_it_runs() {
        let ended = std::cell::Cell::new(false);
        let mut overran = 0;
        let check = |secs| {
            let ended = &ended;
            async move {
                tokio::time::sleep(Duration::from_secs(secs)).await;
                ended.set(true);
                secs
            }
        };
        assert_eq!(watched(check(9), || overran += 1).await, 9);
        assert_eq!(overran, 0, "under the limit");
        ended.set(false);
        let done = watched(check(3600), || {
            assert!(!ended.get(), "gate_overrun_is_reported: while it runs");
            overran += 1;
        })
        .await;
        assert_eq!((done, overran), (3600, 1), "gate_overrun_is_reported");
    }

    #[test]
    fn a_gate_shut_at_one_frame_is_warned_about_at_a_bounded_rate_and_its_end_once() {
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut gate = TipGate::default();
        assert_eq!(gate.warn_due(at(0)), None);
        gate.recovery(4, at(0));
        gate.recovery(4, at(10));
        assert_eq!(gate.warn_due(at(400)), None, "two recoveries");
        gate.recovery(4, at(20));
        assert_eq!(gate.warn_due(at(299)), None, "under five minutes");
        assert_eq!(
            gate.warn_due(at(300)),
            Some((3, Duration::from_secs(300))),
            "gate_warns_once_recoveries_keep_ending_there"
        );
        gate.warned(at(300));
        assert_eq!(
            gate.warn_due(at(300 + 1799)),
            None,
            "gate_warning_repeats_are_bounded"
        );
        assert!(gate.warn_due(at(300 + 1800)).is_some());
        assert_eq!(gate.ended(false, 4, at(2200)), None, "still shut");
        assert_eq!(
            gate.ended(true, 4, at(2200)),
            Some(Duration::from_secs(2200)),
            "gate_end_is_logged"
        );
        assert_eq!(gate.ended(true, 4, at(2201)), None);
    }

    #[test]
    fn recoveries_that_advance_the_cursor_are_not_a_shut_gate() {
        let start = Instant::now();
        let mut gate = TipGate::default();
        for cursor in 4..10 {
            let now = start + Duration::from_secs(200 * cursor);
            assert_eq!(gate.ended(false, cursor, now), None);
            gate.recovery(cursor, now);
            assert_eq!(gate.warn_due(now), None);
        }
    }

    #[test]
    fn a_gate_is_looked_at_at_once_then_every_five_minutes() {
        let start = Instant::now();
        let mut gate = TipGate::default();
        assert!(gate.look_due(start));
        assert!(!gate.look_due(start + Duration::from_secs(299)));
        assert!(gate.look_due(start + Duration::from_secs(300)));
        gate.look_again();
        assert!(gate.look_due(start + Duration::from_secs(301)));
    }

    #[test]
    fn a_shut_gate_names_the_phase_and_depth_of_an_interrupted_download() {
        let shut = Shut::Incomplete(vec![
            scope_label(0, &[true, false, true]),
            scope_label(0xff, &[]),
        ]);
        assert_eq!(
            shut.scopes(),
            "vertex adds at depth 3, held sync at depth 0"
        );
        assert_eq!(shut.count(), 2);
        assert_eq!(Shut::Empty.scopes(), "none");
    }
}
