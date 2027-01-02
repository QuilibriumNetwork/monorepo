//! A finalized GLOBAL frame waits a bounded time for the prover-tree reconcile
//! when its header refutes the state here.
//!
//! The latest header commits the state before its own frame, so a pull
//! pinned to it syncs the frame below. Executed at once, the latest frame
//! would leave that state below the cursor, where it is not adopted
//! ([`FrameMaterializer::adopt_reconciled_head`]), and every later pull would
//! end the same way. While the frame waits, the latest header's state is at or
//! above the cursor, and the pull is adopted.
//!
//! No archive may hold that state any more, or none may answer: the wait ends
//! by itself then, and the frame executes on the state here, as it did before
//! there was a wait. The next wait is twice as long, for a pull that takes
//! longer than the last one lasted. It ends at once when the pull is refused
//! for good: the state to adopt is past a shard-grid change, and every later
//! header's is too ([`FrameMaterializer::end_refused_reconcile_wait`]).

use std::time::{Duration, Instant};

use super::*;
use quil_types::proto::global::GlobalFrame;

/// How soon a waiting frame is looked at again.
pub const RECONCILE_WAIT_POLL: Duration = Duration::from_secs(1);

/// How long the first wait lasts at most.
pub const FIRST_RECONCILE_WAIT: Duration = Duration::from_secs(120);

/// How long any wait lasts at most.
pub const LONGEST_RECONCILE_WAIT: Duration = Duration::from_secs(3600);

/// How often the pull loop is woken while a frame waits.
const WAKE_EVERY: Duration = Duration::from_secs(60);

struct Wait {
    since: Instant,
    limit: Duration,
    woken: Option<Instant>,
    /// [`ReconcileWait::last`] before this wait.
    before: Option<Duration>,
}

/// What a frame whose header refutes the state here does.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refuted {
    /// It waits; `began` on the first look.
    Waits { began: bool },
    /// It executes. `expired` after a wait of that length ended without an
    /// adoption.
    Executes { expired: Option<Duration> },
}

/// The wait of the frame above the cursor. A leaf lock guards it.
#[derive(Default)]
pub(super) struct ReconcileWait {
    wait: Option<Wait>,
    /// The limit of the last wait since a header last matched the state here.
    last: Option<Duration>,
    /// No wait begins before this: one that expired is followed by as long
    /// without one, so an archive nothing reconciles still executes frames.
    rests_until: Option<Instant>,
    /// No wait begins for a frame up to this one: the pull is refused until it
    /// has executed.
    refused_through: u64,
}

impl ReconcileWait {
    /// Every pull is refused until frame `change` has executed: the wait of a
    /// frame up to it ends, and none begins for one. It proved nothing of how
    /// long a pull takes, so the next is no longer for it. Whether one ended.
    pub(super) fn refused(&mut self, cursor: u64, change: u64) -> bool {
        if cursor >= change {
            return false;
        }
        let Some(wait) = self.wait.take() else {
            return false;
        };
        self.last = wait.before;
        self.refused_through = change;
        true
    }

    /// Whether a wait may begin for frame `number`.
    pub(super) fn may_begin(&self, number: u64) -> bool {
        number > self.refused_through
    }

    /// A header refuted the state here at `now`. A wait begins only for a
    /// frame that `may_begin` one, near the head and not refused; one that
    /// began goes on however far the head moves.
    pub(super) fn refuted(&mut self, may_begin: bool, now: Instant) -> Refuted {
        if let Some(wait) = self.wait.as_ref() {
            if now.saturating_duration_since(wait.since) < wait.limit {
                return Refuted::Waits { began: false };
            }
            let expired = wait.limit;
            self.wait = None;
            self.rests_until = now.checked_add(expired);
            return Refuted::Executes {
                expired: Some(expired),
            };
        }
        if !may_begin || self.rests_until.is_some_and(|until| now < until) {
            return Refuted::Executes { expired: None };
        }
        let limit = self.last.map_or(FIRST_RECONCILE_WAIT, |last| {
            last.saturating_mul(2).min(LONGEST_RECONCILE_WAIT)
        });
        let before = self.last.replace(limit);
        self.wait = Some(Wait {
            since: now,
            limit,
            woken: None,
            before,
        });
        Refuted::Waits { began: true }
    }

    /// A header matched the state here at `now`. A wait it finds goes on: the
    /// pull installed the tree and has yet to refresh the prover registry and
    /// to adopt it. Whether the frame still waits.
    pub(super) fn matched(&mut self, now: Instant) -> bool {
        if let Some(wait) = self.wait.as_ref() {
            if now.saturating_duration_since(wait.since) < wait.limit {
                return true;
            }
        }
        *self = Self::default();
        false
    }

    /// A pulled state was adopted: the frame waits no longer. If the next
    /// header refutes that state too, the next wait is longer.
    pub(super) fn adopted(&mut self) {
        self.wait = None;
        self.rests_until = None;
    }

    /// Whether the pull loop is to look again at `now`.
    pub(super) fn take_wake(&mut self, now: Instant) -> bool {
        let Some(wait) = self
            .wait
            .as_mut()
            .filter(|wait| now.saturating_duration_since(wait.since) < wait.limit)
        else {
            return false;
        };
        let wake = wait
            .woken
            .is_none_or(|woken| now.saturating_duration_since(woken) >= WAKE_EVERY);
        if wake {
            wait.woken = Some(now);
        }
        wake
    }
}

impl FrameMaterializer {
    /// Whether finalized `frame`, the next to execute, waits for the prover
    /// tree its header commits. The caller holds neither the execution lease
    /// nor the frame lock.
    pub fn awaits_reconcile(&self, frame: &GlobalFrame) -> bool {
        self.awaits_reconcile_at(frame, Instant::now())
    }

    /// [`Self::awaits_reconcile`] at `now`. Reads the live tree, not the root
    /// recorded at the cursor: a pull may have replaced it since. A header that
    /// refutes it flags the mismatch the pull loop acts on.
    pub fn awaits_reconcile_at(&self, frame: &GlobalFrame, now: Instant) -> bool {
        let Some(header) = frame.header.as_ref() else {
            return false;
        };
        let number = header.frame_number;
        let _execution = self
            .frame_execution
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cursor = self.last_materialized_frame();
        if !self.archive_mode
            || cursor == 0
            || cursor.checked_add(1) != Some(number)
            || self.skips_frozen_era(number)
            || self.execution_unfinished()
        {
            return false;
        }
        let expected = &header.prover_tree_commitment;
        let live = self.read_local_prover_root();
        if expected.is_empty() || live.is_empty() {
            return false;
        }
        let matches = *expected == live && self.verify_refused_aux_roots(header).unwrap_or(true);
        if matches {
            if self.reconcile_wait.lock().unwrap().matched(now) {
                return true;
            }
            // The record may be of a tree a pull has replaced since, and a
            // mismatch this header disproves would keep the pulls going.
            if self.hypergraph.prover_root_at(cursor).as_ref() != Some(&live) {
                self.record_current_prover_root();
            }
            if self.prover_root_mismatch.load(Ordering::Relaxed) {
                self.verify_prover_root(number, expected, &live, &header.prover);
            }
            return false;
        }
        let near_head = self.near_record_head(number);
        let (refuted, limit) = {
            let mut wait = self.reconcile_wait.lock().unwrap();
            let may_begin = near_head && wait.may_begin(number);
            (wait.refuted(may_begin, now), wait.last)
        };
        match refuted {
            Refuted::Waits { began } => {
                if began {
                    self.record_current_prover_root();
                    self.verify_prover_root(number, expected, &live, &header.prover);
                    warn!(
                        frame = number,
                        wait_at_most_secs = limit.map_or(0, |limit| limit.as_secs()),
                        scope = "this node",
                        action = "wait",
                        "GLOBAL execution waits for the prover tree: a finalized header commits \
                         another one than this archive's, which a pull is to replace first"
                    );
                }
                true
            }
            Refuted::Executes { expired } => {
                // Its check in place reads the record, which may be of the tree
                // a pull replaced and would then pass.
                self.record_current_prover_root();
                if let Some(waited) = expired {
                    warn!(
                        frame = number,
                        waited_secs = waited.as_secs(),
                        scope = "this node",
                        action = "check that this archive reaches other archives; the reconcile \
                                  is tried again",
                        "GLOBAL execution no longer waits for the prover tree: no pull was \
                         adopted in time, and the frame executes on the diverged one"
                    );
                }
                false
            }
        }
    }

    /// The pull was refused for the shard-grid change at frame `change`, which
    /// `reason` names. Its state and every later header's are past that frame,
    /// so no pull is adopted until it has executed here, and a frame that waits
    /// for one waits for nothing: it executes on the state here, as after a
    /// wait that expired. The frame after `change` may wait again.
    pub fn end_refused_reconcile_wait(&self, change: u64, reason: &str) {
        let cursor = self.last_materialized_frame();
        let ended = self.reconcile_wait.lock().unwrap().refused(cursor, change);
        if ended {
            warn!(
                frame = cursor.saturating_add(1),
                refused_through = change,
                reason,
                scope = "this node",
                action = concat!(
                    "once the refused frames have executed, compare this archive with others: if \
                     its prover root still differs, or if digest, pending_digest or quil_digest \
                     in its next `local shard grid` line (at the first frame of an epoch) differs \
                     from theirs at that frame (the grid can differ under a matching prover \
                     root), stop the node and restore its store from a healthy archive: ",
                    quil_forest::restore_keeps!()
                ),
                "GLOBAL execution no longer waits for the prover tree: the pull is refused \
                 until the frames through a shard-grid change have executed here, and they \
                 execute on the diverged one"
            );
        }
    }

    /// Whether, at `now`, a frame waits for a pull the loop was not woken for
    /// within the last minute.
    pub fn take_reconcile_wake(&self, now: Instant) -> bool {
        self.reconcile_wait.lock().unwrap().take_wake(now)
    }

    /// Whether frame `number` is close enough to the latest stored one for its
    /// parent state to be compared with its header ([`PROVER_ROOT_CHECK_MARGIN`]).
    pub(super) fn near_record_head(&self, number: u64) -> bool {
        let head = self
            .clock_store
            .get_latest_global_clock_frame()
            .ok()
            .and_then(|frame| frame.header.map(|header| header.frame_number))
            .unwrap_or(number);
        number.saturating_add(PROVER_ROOT_CHECK_MARGIN) >= head
    }
}

#[cfg(test)]
#[path = "frame_materializer_reconcile_wait_tests.rs"]
mod tests;
