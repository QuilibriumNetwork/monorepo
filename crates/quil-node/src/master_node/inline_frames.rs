//! The GLOBAL frames a node without a materializer executes itself, as gossip
//! brings them and as its poller stores them. Each executes on the shard
//! layouts the one before it left. When those do not load (a brief store
//! fault), the frames after it wait, unexecuted, and the poller executes them
//! in order once they do.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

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
    /// The stored frames that wait, in the order they came.
    withheld: VecDeque<u64>,
    /// The frames gossip brought meanwhile and left to the poller.
    from_gossip: BTreeSet<u64>,
}

/// The one state of a node's inline execution, for its poller, its gossip and
/// its state jumps.
#[derive(Clone, Default)]
pub(super) struct SharedInlineFrames(Arc<Mutex<InlineFrames>>);

impl SharedInlineFrames {
    /// Held through an execution, so none starts between a commit and the
    /// layouts it leaves.
    fn lock(&self) -> std::sync::MutexGuard<'_, InlineFrames> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Execute the frames that wait and then `frame`, or let it wait too.
    /// Returns whether this node's state has reached `frame`.
    pub(super) fn run(&self, number: u64, frame: &GlobalFrame, steps: &InlineSteps) -> bool {
        self.lock().run(number, frame, steps)
    }

    /// Execute a frame gossip brought, or leave it to the poller, which stores
    /// it too: `None` while the layouts are owed or earlier frames wait.
    pub(super) fn run_gossiped<T>(&self, number: u64, execute: impl FnOnce() -> T) -> Option<T> {
        let mut frames = self.lock();
        if frames.owed || !frames.withheld.is_empty() {
            frames.from_gossip.insert(number);
            tracing::debug!(
                frame = number,
                waiting = frames.withheld.len(),
                "GLOBAL frame from gossip waits for the shard layouts"
            );
            return None;
        }
        Some(execute())
    }

    /// A state jump replaced this node's state by that of frame `target`: the
    /// waiting frames up to it are part of it and must not execute on it.
    pub(super) fn state_jumped(&self, target: u64) {
        let mut frames = self.lock();
        let waiting = frames.withheld.len();
        frames.withheld.retain(|&number| number > target);
        frames.from_gossip.retain(|&number| number > target);
        let dropped = waiting - frames.withheld.len();
        if dropped > 0 {
            tracing::info!(
                dropped,
                target,
                "GLOBAL frames that waited for the shard layouts are part of the state jumped to; not executed"
            );
        }
    }
}

impl InlineFrames {
    /// [`SharedInlineFrames::run`].
    fn run(&mut self, number: u64, frame: &GlobalFrame, steps: &InlineSteps) -> bool {
        let caught_up = self.try_run(number, frame, steps);
        if let Err(error) = &caught_up {
            if self.withheld.back() != Some(&number) {
                self.withheld.push_back(number);
            }
            tracing::debug!(
                frame = number,
                waiting = self.withheld.len(),
                %error,
                "GLOBAL frame waits for the shard layouts"
            );
        }
        quil_engine::bounded_warn::note_retry(WITHHELD, number, caught_up.as_ref().err());
        caught_up.is_ok()
    }

    fn try_run(&mut self, number: u64, frame: &GlobalFrame, steps: &InlineSteps) -> Result<()> {
        if self.owed {
            (steps.refresh_layouts)(number)?;
            self.owed = false;
        }
        while let Some(&waiting) = self.withheld.front() {
            match (steps.stored)(waiting) {
                Ok(stored) => self.execute(waiting, &stored, steps)?,
                Err(QuilError::NotFound(_)) => tracing::warn!(
                    frame = waiting,
                    "GLOBAL frame that waited for the shard layouts is no longer stored; not executed"
                ),
                Err(error) => return Err(error),
            }
            self.withheld.pop_front();
            if self.owed {
                return Err(QuilError::ExecutionUnavailable(format!(
                    "the shard layouts after GLOBAL frame {waiting} did not load"
                )));
            }
        }
        self.execute(number, frame, steps)
    }

    /// An error means the frame did not execute.
    fn execute(&mut self, number: u64, frame: &GlobalFrame, steps: &InlineSteps) -> Result<()> {
        while let Some(&due) = self.from_gossip.first().filter(|&&due| due <= number) {
            self.from_gossip.remove(&due);
            (steps.reset)(due);
        }
        (steps.prepare)(number)?;
        if (steps.execute)(number, frame) {
            self.owed = (steps.refresh_layouts)(number).is_err();
        }
        Ok(())
    }
}
