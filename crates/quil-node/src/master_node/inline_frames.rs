//! The GLOBAL frames a node without a materializer executes itself, as gossip
//! brings them and as its poller stores them. Each executes on the shard
//! layouts the one before it left. When those do not load (a brief store
//! fault), the frames after it wait, unexecuted, and the poller executes them
//! in order once they do. When they do not for longer than a brief fault, the
//! node stops, as one with a materializer does.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use quil_engine::frame_materializer::{layout_retry_wait, LAYOUT_RUNBOOK};
use quil_types::error::{QuilError, Result};
use quil_types::proto::global::GlobalFrame;

const WITHHELD: &str = "execution of the GLOBAL frames withheld for their shard layouts";

/// What the poller does for a frame.
pub(super) struct InlineSteps<'a> {
    /// Reset the prover tree if it is due at a frame gossip left waiting.
    pub(super) reset: &'a dyn Fn(u64),
    /// Load what the frame executes on; stages nothing when it fails.
    pub(super) prepare: &'a dyn Fn(u64) -> Result<()>,
    /// Execute and commit the frame. Returns whether it changed state.
    pub(super) execute: &'a dyn Fn(u64, &GlobalFrame) -> bool,
    /// Bring the layouts to the current shard rows.
    pub(super) refresh_layouts: &'a dyn Fn(u64) -> Result<()>,
    /// The stored frame, for one that waited.
    pub(super) stored: &'a dyn Fn(u64) -> Result<GlobalFrame>,
}

#[derive(Default)]
struct InlineFrames {
    /// The last executed frame could not refresh the layouts.
    owed: bool,
    /// The stored frames that wait, and whether gossip left each: the reset
    /// due at it then runs before it. The poller may have passed one of those
    /// without executing it, or have executed it; it executes (again) in its
    /// place, as gossip would have.
    withheld: BTreeMap<u64, bool>,
    /// The failed tries since a frame last executed or a state jump.
    tries: u32,
    /// Failures before this are not counted: a backlog brings many frames at
    /// once.
    next_try: Option<Instant>,
    /// Why this node stops.
    given_up: String,
}

/// The one state of a node's inline execution, for its poller, its gossip and
/// its state jumps.
#[derive(Clone, Default)]
pub(super) struct SharedInlineFrames {
    frames: Arc<Mutex<InlineFrames>>,
    /// Cancelled once the frames that wait are given up.
    stop: tokio_util::sync::CancellationToken,
}

impl SharedInlineFrames {
    /// Held through an execution, so none starts between a commit and the
    /// layouts it leaves.
    fn lock(&self) -> std::sync::MutexGuard<'_, InlineFrames> {
        self.frames.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Execute the frames that wait and then `frame`, or let it wait too.
    /// Returns whether this node's state has reached `frame`.
    pub(super) fn run(&self, number: u64, frame: &GlobalFrame, steps: &InlineSteps) -> bool {
        self.run_at(number, frame, steps, Instant::now())
    }

    /// [`Self::run`] at `now`.
    pub(super) fn run_at(
        &self,
        number: u64,
        frame: &GlobalFrame,
        steps: &InlineSteps,
        now: Instant,
    ) -> bool {
        let mut frames = self.lock();
        let caught_up = frames.run(number, frame, steps);
        if let Err(error) = &caught_up {
            if !self.stop.is_cancelled() && frames.is_lasting(now) {
                tracing::error!(
                    frame = number,
                    waiting = frames.withheld.len(),
                    tries = frames.tries,
                    %error,
                    scope = "this node",
                    action = LAYOUT_RUNBOOK,
                    "GLOBAL frames cannot execute for longer than a brief fault; the node stops"
                );
                frames.given_up = format!(
                    "GLOBAL frame {number} not executed in {} tries: {error}. Next: {LAYOUT_RUNBOOK}",
                    frames.tries
                );
                self.stop.cancel();
            }
        }
        caught_up.is_ok()
    }

    /// Run `poller`; an error, which stops the node, once the frames that wait
    /// are given up.
    pub(super) async fn run_poller(
        &self,
        poller: impl std::future::Future<Output = ()>,
    ) -> anyhow::Result<()> {
        tokio::select! {
            () = poller => Ok(()),
            () = self.stop.cancelled() => Err(anyhow::anyhow!(self.lock().given_up.clone())),
        }
    }

    /// Execute a stored frame gossip brought, or let it wait for the poller's
    /// next frame: `None` while the layouts are owed or other frames wait.
    pub(super) fn run_gossiped<T>(&self, number: u64, execute: impl FnOnce() -> T) -> Option<T> {
        let mut frames = self.lock();
        if frames.owed || !frames.withheld.is_empty() {
            frames.withheld.insert(number, true);
            tracing::debug!(
                frame = number,
                waiting = frames.withheld.len(),
                "GLOBAL frame from gossip waits for the shard layouts"
            );
            return None;
        }
        Some(execute())
    }

    /// A state jump replaced this node's state by the one frame `installed`
    /// left: the waiting frames up to it are part of it and must not execute
    /// on it, and the tries that failed before it are over.
    pub(super) fn state_jumped(&self, installed: u64) {
        let mut frames = self.lock();
        frames.tries = 0;
        frames.next_try = None;
        let waiting = frames.withheld.len();
        frames.withheld.retain(|&number, _| number > installed);
        let dropped = waiting - frames.withheld.len();
        if dropped > 0 {
            tracing::info!(
                dropped,
                installed,
                "GLOBAL frames that waited for the shard layouts are part of the state jumped to; not executed"
            );
        }
    }
}

impl InlineFrames {
    /// [`SharedInlineFrames::run`].
    fn run(&mut self, number: u64, frame: &GlobalFrame, steps: &InlineSteps) -> Result<()> {
        let caught_up = self.try_run(number, frame, steps);
        if let Err(error) = &caught_up {
            self.withheld.entry(number).or_default();
            tracing::debug!(
                frame = number,
                waiting = self.withheld.len(),
                %error,
                "GLOBAL frame waits for the shard layouts"
            );
        }
        quil_engine::bounded_warn::note_retry(WITHHELD, number, caught_up.as_ref().err());
        caught_up
    }

    /// Whether the try that failed at `now` is the last of the schedule a
    /// materializer waits out ([`layout_retry_wait`]).
    fn is_lasting(&mut self, now: Instant) -> bool {
        if self.next_try.is_some_and(|at| now < at) {
            return false;
        }
        self.tries += 1;
        self.next_try = layout_retry_wait(self.tries).map(|wait| now + wait);
        self.next_try.is_none()
    }

    fn try_run(&mut self, number: u64, frame: &GlobalFrame, steps: &InlineSteps) -> Result<()> {
        if self.owed {
            (steps.refresh_layouts)(number)?;
            self.owed = false;
        }
        // Those after `number` wait for the poller to reach them.
        while let Some((&waiting, _)) = self.withheld.range(..number).next() {
            match (steps.stored)(waiting) {
                Ok(stored) => self.execute(waiting, &stored, steps)?,
                Err(QuilError::NotFound(_)) => tracing::warn!(
                    frame = waiting,
                    "GLOBAL frame that waited for the shard layouts is no longer stored; not executed"
                ),
                Err(error) => return Err(error),
            }
            self.withheld.remove(&waiting);
            if self.owed {
                return Err(QuilError::ExecutionUnavailable(format!(
                    "the shard layouts after GLOBAL frame {waiting} did not load"
                )));
            }
        }
        self.execute(number, frame, steps)?;
        self.withheld.remove(&number);
        Ok(())
    }

    /// An error means the frame did not execute.
    fn execute(&mut self, number: u64, frame: &GlobalFrame, steps: &InlineSteps) -> Result<()> {
        if let Some(left_by_gossip @ true) = self.withheld.get_mut(&number) {
            *left_by_gossip = false;
            (steps.reset)(number);
        }
        (steps.prepare)(number)?;
        self.tries = 0;
        self.next_try = None;
        if (steps.execute)(number, frame) {
            self.owed = (steps.refresh_layouts)(number).is_err();
        }
        Ok(())
    }
}
