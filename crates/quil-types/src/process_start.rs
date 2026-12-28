//! When this process started, and which of its once-per-start log lines are
//! out. A fresh node's log names each step of its start once, with the
//! seconds since the process started, so an operator reads what the start
//! waited for from the lines alone.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

static STARTED: OnceLock<Instant> = OnceLock::new();

/// Records the process's start; `main` calls it first. The first call wins.
pub fn mark() {
    STARTED.get_or_init(Instant::now);
}

/// Seconds from the process's start to `at`. In a process that never called
/// [`mark`] (a test, a tool), from the first call.
pub fn secs_at(at: Instant) -> u64 {
    let started = *STARTED.get_or_init(Instant::now);
    at.saturating_duration_since(started).as_secs()
}

/// Seconds since the process started ([`secs_at`]).
pub fn secs() -> u64 {
    secs_at(Instant::now())
}

/// One step of the start, logged the first time it happens.
#[derive(Debug, Default)]
pub struct Once(AtomicBool);

impl Once {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// Whether this is the step's first time.
    pub fn first(&self) -> bool {
        !self.0.swap(true, Ordering::Relaxed)
    }
}

/// One step of the start of each shard, logged the first time it happens
/// to the shard.
#[derive(Debug, Default)]
pub struct OncePerShard(Mutex<BTreeSet<Vec<u8>>>);

impl OncePerShard {
    pub const fn new() -> Self {
        Self(Mutex::new(BTreeSet::new()))
    }

    /// Whether this is the step's first time for the shard of `filter`.
    pub fn first(&self, filter: &[u8]) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(filter.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// The start is the first mark, whatever is marked later, and an
    /// instant before it reads as zero.
    #[test]
    fn seconds_count_from_the_first_mark() {
        let before = Instant::now();
        mark();
        let after = Instant::now();
        mark();
        assert_eq!(secs_at(before), 0);
        // The mark lies between the two, less than a second apart or not.
        let gap = after.duration_since(before);
        let late = after + Duration::from_secs(90);
        assert!((90..=90 + gap.as_secs() + 1).contains(&secs_at(late)));
    }

    /// A step is first once, and once per shard for a step of each shard.
    #[test]
    fn a_step_is_first_once() {
        let step = Once::new();
        assert_eq!([step.first(), step.first()], [true, false]);
        let step = OncePerShard::new();
        assert_eq!(
            [step.first(&[1]), step.first(&[2]), step.first(&[1])],
            [true, true, false]
        );
    }
}
