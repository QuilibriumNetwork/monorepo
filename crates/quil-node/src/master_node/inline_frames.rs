//! The GLOBAL frames a node without a materializer executes itself, as its
//! poller stores them. Each executes on the shard layouts the one before it
//! left. When those do not load (a brief store fault), the frames after it
//! wait, unexecuted, and execute in order once they do.

use std::collections::VecDeque;

use quil_types::error::{QuilError, Result};
use quil_types::proto::global::GlobalFrame;

const WITHHELD: &str = "execution of the GLOBAL frames withheld for their shard layouts";

/// What the poller does for a frame.
pub(super) struct InlineSteps<'a> {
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
pub(super) struct InlineFrames {
    /// The last executed frame could not refresh the layouts.
    owed: bool,
    /// The stored frames that wait, in the order they came.
    withheld: VecDeque<u64>,
}

impl InlineFrames {
    /// Execute the frames that wait and then `frame`, or let it wait too.
    /// Returns whether this node's state has reached `frame`.
    pub(super) fn run(&mut self, number: u64, frame: &GlobalFrame, steps: &InlineSteps) -> bool {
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
        (steps.prepare)(number)?;
        if (steps.execute)(number, frame) {
            self.owed = (steps.refresh_layouts)(number).is_err();
        }
        Ok(())
    }
}
