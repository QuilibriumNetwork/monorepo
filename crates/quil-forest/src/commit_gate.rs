//! A gate tests close inside a canonical execution commit: after its last
//! check, with the write barrier held, before its batch is written.
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

/// Only turns a hang into a failure: every wait below ends on a signal.
const HANG: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Armed,
    Entered,
    Released,
    Failed,
}

type Shared = Arc<(Mutex<Step>, Condvar)>;

/// Holds the next execution commit of one database at the gate until
/// [`Self::release`] or [`Self::fail`]; dropping it releases the commit.
pub struct CommitGate(Shared);

/// The commit's side of a [`CommitGate`].
pub(crate) struct GatedCommit(Shared);

impl CommitGate {
    pub(crate) fn armed() -> (Self, GatedCommit) {
        let shared: Shared = Arc::new((Mutex::new(Step::Armed), Condvar::new()));
        (Self(shared.clone()), GatedCommit(shared))
    }

    /// Wait until the commit stands at the gate.
    pub fn entered(&self) {
        let (step, changed) = &*self.0;
        let step = step.lock().unwrap_or_else(PoisonError::into_inner);
        let (step, _) = changed
            .wait_timeout_while(step, HANG, |step| *step == Step::Armed)
            .unwrap_or_else(PoisonError::into_inner);
        assert!(*step != Step::Armed, "no commit reached the gate");
    }

    /// Let the commit write its batch.
    pub fn release(&self) {
        self.open(Step::Released);
    }

    /// Fail the commit before it writes anything, leaving the database
    /// writable.
    pub fn fail(&self) {
        self.open(Step::Failed);
    }

    fn open(&self, to: Step) {
        let (step, changed) = &*self.0;
        let mut step = step.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*step, Step::Armed | Step::Entered) {
            *step = to;
            changed.notify_all();
        }
    }
}

impl Drop for CommitGate {
    fn drop(&mut self) {
        self.release();
    }
}

impl GatedCommit {
    /// Stand at the gate until it opens; whether the commit may write.
    pub(crate) fn pass(self) -> bool {
        let (step, changed) = &*self.0;
        let mut step = step.lock().unwrap_or_else(PoisonError::into_inner);
        if *step == Step::Armed {
            *step = Step::Entered;
            changed.notify_all();
        }
        let (step, _) = changed
            .wait_timeout_while(step, HANG, |step| *step == Step::Entered)
            .unwrap_or_else(PoisonError::into_inner);
        *step == Step::Released
    }
}
