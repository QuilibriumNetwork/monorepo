//! When a worker that does not start is worth reporting: at the first failure,
//! then at most once per [`REPEAT_AFTER`] with the failures since, whether or
//! not a worker started in between. A worker that starts again is reported once,
//! if its run of failures was. The caller logs.
use std::{
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

/// How long after a report further failed starts are only counted.
pub const REPEAT_AFTER: Duration = Duration::from_secs(600);

/// What to log of a start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartReport {
    /// A start failed, `failed` of them since the last such report, the present
    /// run of failures holding for `lasted`.
    Failing { failed: u64, lasted: Duration },
    /// A worker started after a run of `failed` failures in all.
    Recovered { failed: u64, lasted: Duration },
}

/// One run of failed starts, no worker started in between.
struct Run {
    since: Instant,
    failed: u64,
    /// Whether a [`StartReport::Failing`] was given for it.
    reported: bool,
}

#[derive(Default)]
struct State {
    shard: Option<Vec<u8>>,
    run: Option<Run>,
    /// The last [`StartReport::Failing`]. It outlives its run, so starts that
    /// fail and succeed in turn stay within the limit.
    reported: Option<Instant>,
    /// Failures since then, of every run.
    unreported: u64,
}

/// The starts of one execution manager's workers, shared by the clones of its
/// client.
#[derive(Default)]
pub struct WorkerStarts(Mutex<State>);

impl WorkerStarts {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Name the shard these workers verify for by its `filter`.
    pub fn name_shard(&self, filter: &[u8]) {
        self.state().shard = Some(filter.to_vec());
    }

    /// The filter given to [`Self::name_shard`] last.
    pub fn shard(&self) -> Option<Vec<u8>> {
        self.state().shard.clone()
    }

    /// Count a start that failed at `now`.
    pub fn failed(&self, now: Instant) -> Option<StartReport> {
        let mut guard = self.state();
        let state = &mut *guard;
        let run = state.run.get_or_insert(Run {
            since: now,
            failed: 0,
            reported: false,
        });
        run.failed += 1;
        state.unreported += 1;
        if state
            .reported
            .is_some_and(|last| now.saturating_duration_since(last) < REPEAT_AFTER)
        {
            return None;
        }
        run.reported = true;
        state.reported = Some(now);
        Some(StartReport::Failing {
            failed: std::mem::take(&mut state.unreported),
            lasted: now.saturating_duration_since(run.since),
        })
    }

    /// A worker started at `now`: the end of a run of failures, if one held,
    /// reported if the run was.
    pub fn started(&self, now: Instant) -> Option<StartReport> {
        let run = self.state().run.take()?;
        run.reported.then(|| StartReport::Recovered {
            failed: run.failed,
            lasted: now.saturating_duration_since(run.since),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failing(failed: u64, secs: u64) -> Option<StartReport> {
        Some(StartReport::Failing {
            failed,
            lasted: Duration::from_secs(secs),
        })
    }

    fn recovered(failed: u64, secs: u64) -> Option<StartReport> {
        Some(StartReport::Recovered {
            failed,
            lasted: Duration::from_secs(secs),
        })
    }

    #[test]
    fn a_run_of_failed_starts_is_reported_once_per_interval_and_at_its_end() {
        let starts = WorkerStarts::default();
        let begin = Instant::now();
        let at = |secs| begin + Duration::from_secs(secs);
        assert_eq!(starts.started(at(0)), None, "nothing failed yet");
        assert_eq!(starts.failed(at(0)), failing(1, 0));
        assert_eq!(starts.failed(at(1)), None, "a repeat was reported at once");
        assert_eq!(starts.failed(at(599)), None);
        assert_eq!(starts.failed(at(600)), failing(3, 600));
        assert_eq!(starts.failed(at(601)), None);
        assert_eq!(starts.started(at(700)), recovered(5, 700));
        assert_eq!(starts.started(at(701)), None, "a recovery is reported once");
        assert_eq!(
            starts.failed(at(702)),
            None,
            "a new run within the interval"
        );
        assert_eq!(starts.failed(at(1200)), failing(3, 498));
    }

    #[test]
    fn starts_that_fail_and_succeed_in_turn_are_reported_once_per_interval() {
        let starts = WorkerStarts::default();
        let begin = Instant::now();
        let at = |secs| begin + Duration::from_secs(secs);
        assert_eq!(starts.failed(at(0)), failing(1, 0));
        assert_eq!(starts.started(at(1)), recovered(1, 1));
        assert_eq!(
            starts.failed(at(2)),
            None,
            "LIMIT-RESET: a recovery let the next failure be reported at once"
        );
        assert_eq!(starts.started(at(3)), None, "its failure was not reported");
        assert_eq!(starts.failed(at(599)), None);
        assert_eq!(starts.failed(at(600)), failing(3, 1), "all since the last");
        assert_eq!(starts.started(at(602)), recovered(2, 3), "its run's own");
    }
}
