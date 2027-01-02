//! Step timing for GLOBAL work that is normally a second or two. A clock
//! records the time spent in each named step. Work that ran longer than the
//! clock's `slow` is counted in a summary logged every `SUMMARY_INTERVAL`
//! (count, max and median per kind of work); only work that ran longer than
//! `WARN_AFTER` is warned about with its steps. It logs nothing for fast
//! work, so it can stay on everywhere.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use quil_forest::WRITE_BARRIER;
use quil_types::lock_wait::{Collecting, LockWait};

/// Work that took longer than this is logged with its steps.
const SLOW: Duration = Duration::from_secs(5);

/// Work that took longer than this is warned about with its steps: a whole
/// frame interval (10 s on mainnet), so the next frame's votes and proposal
/// were late. Work between a clock's `slow` and this is only counted in the
/// summary: on a loaded archive that is most frames, and a warn each is noise.
pub(crate) const WARN_AFTER: Duration = Duration::from_secs(10);

/// How often slow work is summarized (as `inclusion_summary` does).
const SUMMARY_INTERVAL: Duration = Duration::from_secs(600);

/// For work that holds this node's single GLOBAL execution slot: at a 10 s
/// frame cadence, a second of it already delays votes and proposals.
pub(crate) const SLOW_EXECUTION: Duration = Duration::from_secs(1);

/// Slow work seen since the last summary, by kind.
struct SlowSummary {
    since: Instant,
    durations_ms: BTreeMap<&'static str, Vec<u64>>,
}

/// One kind of slow work in a summary.
#[derive(Debug, PartialEq, Eq)]
struct KindSummary {
    what: &'static str,
    count: usize,
    max_ms: u64,
    p50_ms: u64,
}

impl SlowSummary {
    fn new(now: Instant) -> Self {
        Self {
            since: now,
            durations_ms: BTreeMap::new(),
        }
    }

    fn note(&mut self, what: &'static str, elapsed: Duration) {
        self.durations_ms
            .entry(what)
            .or_default()
            .push(elapsed.as_millis() as u64);
    }

    /// The summary of the interval ending at `now`, if it is over and slow
    /// work was seen; starts the next interval.
    fn take_due(&mut self, now: Instant, interval: Duration) -> Option<(u64, Vec<KindSummary>)> {
        let window = now.saturating_duration_since(self.since);
        if window < interval {
            return None;
        }
        self.since = now;
        let kinds = std::mem::take(&mut self.durations_ms)
            .into_iter()
            .map(|(what, mut ms)| {
                ms.sort_unstable();
                KindSummary {
                    what,
                    count: ms.len(),
                    max_ms: ms.last().copied().unwrap_or(0),
                    p50_ms: ms[ms.len() / 2],
                }
            })
            .collect::<Vec<_>>();
        (!kinds.is_empty()).then_some((window.as_secs(), kinds))
    }
}

static SLOW_STEPS: Mutex<Option<SlowSummary>> = Mutex::new(None);

fn with_summary<T>(f: impl FnOnce(&mut SlowSummary) -> T) -> T {
    let mut guard = SLOW_STEPS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(guard.get_or_insert_with(|| SlowSummary::new(Instant::now())))
}

/// Counts work of kind `what` that took `elapsed`, over its `slow`, in the
/// summary; logs the summary when its interval is over.
pub(crate) fn note_slow(what: &'static str, elapsed: Duration) {
    let due = with_summary(|summary| {
        summary.note(what, elapsed);
        summary.take_due(Instant::now(), SUMMARY_INTERVAL)
    });
    log_summary(due);
}

fn log_summary(due: Option<(u64, Vec<KindSummary>)>) {
    let Some((window_secs, kinds)) = due else {
        return;
    };
    for kind in kinds {
        tracing::info!(
            what = kind.what,
            window_secs,
            count = kind.count,
            max_ms = kind.max_ms,
            p50_ms = kind.p50_ms,
            warn_after_ms = WARN_AFTER.as_millis() as u64,
            scope = "local",
            "slow GLOBAL steps in the last interval: this node's GLOBAL work ran past its usual second or \
             two; a step over warn_after_ms is warned about separately, and a rising count or max with \
             late votes or proposals points at this node's load (CPU, disk) or a large frame"
        );
    }
}

/// What one step spent outside its own work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StepSplit {
    pub(crate) step: &'static str,
    /// By lock: a lock found free is not among them.
    pub(crate) locks: Vec<LockWait>,
    /// In the store's own writes, their sync to the drive included.
    pub(crate) commit: Duration,
}

impl StepSplit {
    pub(crate) fn lock_wait(&self) -> Duration {
        self.locks.iter().map(|wait| wait.waited).sum()
    }
}

/// Divides the steps of work that stays on one thread. Work it hands to
/// other threads counts as the step's own.
struct Split {
    waits: Collecting,
    /// [`quil_forest::thread_store_write_time`] when the last step closed.
    written: Duration,
    /// The steps with a lock wait or a store write, in order.
    steps: Vec<StepSplit>,
}

impl Split {
    fn start() -> Self {
        Self {
            waits: quil_types::lock_wait::collect(),
            written: quil_forest::thread_store_write_time(),
            steps: Vec::new(),
        }
    }

    fn mark(&mut self, step: &'static str) {
        let written = quil_forest::thread_store_write_time();
        let split = StepSplit {
            step,
            locks: self.waits.take(),
            commit: written.saturating_sub(self.written),
        };
        self.written = written;
        if !split.locks.is_empty() || !split.commit.is_zero() {
            self.steps.push(split);
        }
    }

    fn lock_wait(&self) -> Duration {
        self.steps.iter().map(StepSplit::lock_wait).sum()
    }

    fn commit(&self) -> Duration {
        self.steps.iter().map(|split| split.commit).sum()
    }

    /// (step, lock, ms, holder), where a wait reached a millisecond.
    fn lock_waits(&self) -> Vec<(&'static str, &'static str, u64, &str)> {
        let waits = self.steps.iter().flat_map(|split| {
            split.locks.iter().map(move |wait| {
                let holder = wait.holder.as_deref().unwrap_or("holder not known");
                (split.step, wait.lock, ms(wait.waited), holder)
            })
        });
        waits.filter(|(_, _, ms, _)| *ms > 0).collect()
    }

    /// (step, ms), where the store's writes reached a millisecond.
    fn commits(&self) -> Vec<(&'static str, u64)> {
        let commits = self
            .steps
            .iter()
            .map(|split| (split.step, ms(split.commit)));
        commits.filter(|(_, ms)| *ms > 0).collect()
    }

    /// What the operator should look at, by the largest part of `total`.
    fn check(&self, total: Duration) -> &'static str {
        let (locks, commit) = (self.lock_wait(), self.commit());
        let rest = total.saturating_sub(locks + commit);
        if commit >= locks && commit >= rest {
            return "the drive this node's store is on: the store's own commit and sync took the \
                    largest part";
        }
        if rest > locks {
            return "nothing if it stays rare: the largest part was this node's own work, no \
                    recorded lock and no store commit; if it repeats, this node's load (CPU, \
                    drive reads)";
        }
        let mut by_lock = BTreeMap::<_, Duration>::new();
        for wait in self.steps.iter().flat_map(|split| &split.locks) {
            *by_lock.entry(wait.lock).or_default() += wait.waited;
        }
        match by_lock.into_iter().max_by_key(|(_, waited)| *waited) {
            Some((WRITE_BARRIER | "CRDT commit" | "forest writer", _)) => {
                "nothing if it stays rare: another write to this node's store was in the way; if \
                 it repeats, the drive the store is on"
            }
            _ => {
                "nothing: this node's other work held a lock the publication needs, and it goes on \
                 when that work lets go"
            }
        }
    }
}

fn ms(duration: Duration) -> u64 {
    duration.as_millis() as u64
}

pub(crate) struct StageClock {
    what: &'static str,
    frame: u64,
    started: Instant,
    last: Instant,
    steps: Vec<(&'static str, u128)>,
    slow: Duration,
    split: Option<Split>,
}

impl StageClock {
    pub(crate) fn start(what: &'static str, frame: u64) -> Self {
        Self::start_after(what, frame, SLOW)
    }

    /// Logs when the work took longer than `slow`.
    pub(crate) fn start_after(what: &'static str, frame: u64, slow: Duration) -> Self {
        let now = Instant::now();
        Self {
            what,
            frame,
            started: now,
            last: now,
            steps: Vec::new(),
            slow,
            split: None,
        }
    }

    /// [`Self::start_after`], for a canonical publication: its line also
    /// tells lock waits and store commits from the steps' own work. The work
    /// and the clock stay on the calling thread.
    pub(crate) fn start_publication(what: &'static str, frame: u64, slow: Duration) -> Self {
        let mut clock = Self::start_after(what, frame, slow);
        clock.split = Some(Split::start());
        clock
    }

    /// How long the closed step `name` took, if the work reached it.
    pub(crate) fn step_ms(&self, name: &str) -> Option<u64> {
        let (_, ms) = self.steps.iter().find(|(step, _)| *step == name)?;
        Some(*ms as u64)
    }

    /// Close the step that ends now.
    pub(crate) fn mark(&mut self, step: &'static str) {
        let now = Instant::now();
        self.steps
            .push((step, now.duration_since(self.last).as_millis()));
        self.last = now;
        if let Some(split) = &mut self.split {
            split.mark(step);
        }
    }
}

impl Drop for StageClock {
    fn drop(&mut self) {
        let total = self.started.elapsed();
        if let Some(split) = &mut self.split {
            split.mark("after last step");
            #[cfg(test)]
            tests::LAST_SPLIT.set(split.steps.clone());
        }
        if total < self.slow {
            let due = with_summary(|summary| summary.take_due(Instant::now(), SUMMARY_INTERVAL));
            log_summary(due);
            return;
        }
        note_slow(self.what, total);
        if total >= WARN_AFTER.max(self.slow) {
            let unfinished = self.last.elapsed().as_millis();
            let split = self.split.as_ref();
            tracing::warn!(
                what = self.what,
                frame = self.frame,
                total_ms = total.as_millis() as u64,
                steps = ?self.steps,
                after_last_step_ms = unfinished as u64,
                lock_wait_ms = split.map(|split| ms(split.lock_wait())),
                lock_waits = split.map(|split| tracing::field::debug(split.lock_waits())),
                store_commit_ms = split.map(|split| ms(split.commit())),
                store_commits = split.map(|split| tracing::field::debug(split.commits())),
                check = split.map(|split| split.check(total)),
                "slow GLOBAL step"
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    thread_local! {
        /// The split of the last publication clock dropped on this thread.
        pub(super) static LAST_SPLIT: std::cell::RefCell<Vec<StepSplit>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    /// Runs `publish` and returns how the publication in it was split.
    pub(crate) fn split_of(publish: impl FnOnce()) -> Vec<StepSplit> {
        LAST_SPLIT.set(Vec::new());
        publish();
        LAST_SPLIT.take()
    }

    fn split(step: &'static str, lock: &'static str, waited: u64, commit: u64) -> StepSplit {
        let holder = (lock == "frame lock").then(|| "execution in place".to_owned());
        let waited = ms(waited);
        StepSplit {
            step,
            locks: vec![LockWait {
                lock,
                holder,
                waited,
            }],
            commit: ms(commit),
        }
    }

    /// The line a clock with `steps` logs when it drops after `total_s`.
    fn line(what: &'static str, total_s: u64, steps: Vec<StepSplit>) -> String {
        crate::frame_materializer::tests::logged(|| {
            let mut clock = StageClock::start_publication(what, 7, SLOW_EXECUTION);
            clock.started -= Duration::from_secs(total_s);
            clock.split.as_mut().unwrap().steps = steps;
            drop(clock);
        })
    }

    #[test]
    fn a_slow_publications_line_tells_lock_waits_from_store_commits() {
        let steps = || {
            vec![
                split("execute frame", "frame lock", 1500, 0),
                split("publish", WRITE_BARRIER, 2500, 9000),
            ]
        };
        let slow = line("split line", 20, steps());
        for part in [
            "slow GLOBAL step",
            "lock_wait_ms=4000",
            r#"("execute frame", "frame lock", 1500, "execution in place")"#,
            r#"("publish", "store write barrier", 2500, "holder not known")"#,
            "store_commit_ms=9000",
            r#"store_commits=[("publish", 9000)]"#,
        ] {
            assert!(slow.contains(part), "SPLIT-LINE: no {part} in {slow}");
        }
        let fast = line("fast split line", 5, steps());
        assert!(
            !fast.contains("slow GLOBAL step ") && !fast.contains("lock_wait_ms"),
            "the split logs no earlier than the line did: {fast}"
        );
        let plain = crate::frame_materializer::tests::logged(|| {
            let mut clock = StageClock::start("plain line", 7);
            clock.started -= Duration::from_secs(20);
        });
        assert!(
            plain.contains("slow GLOBAL step") && !plain.contains("lock_wait_ms"),
            "work that may change threads claims no split: {plain}"
        );
    }

    #[test]
    fn the_line_names_the_drive_only_for_the_stores_own_time() {
        let check = |lock, waited, commit| {
            let mut split_of = Split::start();
            split_of.steps = vec![split("publish", lock, waited, commit)];
            split_of.check(ms(10_000))
        };
        let commit = check("frame lock", 1000, 8000);
        assert!(commit.starts_with("the drive"), "CHECK commit: {commit}");
        for name in [WRITE_BARRIER, "CRDT commit", "forest writer"] {
            let writer = check(name, 8000, 1000);
            assert!(
                writer.starts_with("nothing if it stays rare") && writer.contains("the drive"),
                "CHECK {name}: {writer}"
            );
        }
        let lock = check("frame lock", 8000, 1000);
        assert!(
            lock.starts_with("nothing:") && !lock.contains("drive"),
            "CHECK lock: {lock}"
        );
        let own = check("frame lock", 1000, 1000);
        assert!(own.contains("own work"), "CHECK own: {own}");
    }

    #[test]
    fn steps_are_recorded_in_order() {
        let mut clock = StageClock::start("test", 7);
        clock.mark("first");
        clock.mark("second");
        let names: Vec<_> = clock.steps.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["first", "second"]);
        assert!(
            clock.started.elapsed() < SLOW,
            "a fast clock logs nothing when dropped"
        );
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn slow_work_is_summarized_once_per_interval_with_count_max_and_median() {
        let start = Instant::now();
        let interval = Duration::from_secs(600);
        let mut summary = SlowSummary::new(start);
        for n in [1500, 1100, 4000, 2000, 1200] {
            summary.note("proposal", ms(n));
        }
        summary.note("execution", ms(1300));
        assert!(
            summary
                .take_due(start + Duration::from_secs(599), interval)
                .is_none(),
            "nothing before the interval is over"
        );
        let (window, kinds) = summary
            .take_due(start + interval, interval)
            .expect("due once the interval is over");
        assert_eq!(window, 600);
        assert_eq!(
            kinds,
            vec![
                KindSummary {
                    what: "execution",
                    count: 1,
                    max_ms: 1300,
                    p50_ms: 1300
                },
                KindSummary {
                    what: "proposal",
                    count: 5,
                    max_ms: 4000,
                    p50_ms: 1500
                },
            ]
        );
        assert!(
            summary.take_due(start + interval * 2, interval).is_none(),
            "an interval without slow work logs nothing and the counts restart"
        );
    }
}
