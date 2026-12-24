//! Logs when an async runtime stops running its tasks on time. A task that
//! waits for a lock or the disk without yielding holds a worker thread of its
//! runtime; once every worker thread is held, nothing on that runtime runs, and
//! no other line says so.
//!
//! One task per runtime sleeps for a second and measures how late it wakes.

use std::time::{Duration, Instant};

use tracing::{info, warn};

const TICK: Duration = Duration::from_secs(1);
/// A wake this late means that tasks waited for seconds.
const LATE: Duration = Duration::from_secs(5);

/// Watch the current runtime, named `runtime` in the log, for as long as it
/// runs.
pub(crate) fn watch(runtime: &'static str) {
    tokio::spawn(async move {
        let mut lateness = Lateness::default();
        loop {
            let asked = Instant::now();
            tokio::time::sleep(TICK).await;
            let late = asked.elapsed().saturating_sub(TICK);
            match lateness.woke(late) {
                Some(Change::Began) => warn!(
                    runtime,
                    late_ms = late.as_millis() as u64,
                    bound_ms = LATE.as_millis() as u64,
                    scope = "this node",
                    action = "none if it ends at once: look in the seconds before this line for \
                              'slow execution publication' and 'master task blocked', which name \
                              what the runtime waited for; if it repeats without them, compare \
                              the host's CPU load and report this line",
                    "async runtime ran its tasks late"
                ),
                Some(Change::Ended { wakes, longest }) => info!(
                    runtime,
                    late_wakes = wakes,
                    longest_ms = longest.as_millis() as u64,
                    scope = "this node",
                    "async runtime runs its tasks on time again"
                ),
                None => {}
            }
        }
    });
}

/// Consecutive late wakes.
#[derive(Default)]
struct Lateness {
    wakes: u64,
    longest: Duration,
}

#[derive(Debug, PartialEq, Eq)]
enum Change {
    Began,
    Ended { wakes: u64, longest: Duration },
}

impl Lateness {
    /// The task woke `late`: what changed, if anything did.
    fn woke(&mut self, late: Duration) -> Option<Change> {
        if late > LATE {
            self.wakes += 1;
            self.longest = self.longest.max(late);
            return (self.wakes == 1).then_some(Change::Began);
        }
        let ended = std::mem::take(self);
        (ended.wakes > 0).then_some(Change::Ended {
            wakes: ended.wakes,
            longest: ended.longest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lateness_reports_its_start_and_its_end_once() {
        let mut lateness = Lateness::default();
        assert_eq!(lateness.woke(LATE), None, "within the bound");
        assert_eq!(lateness.woke(LATE * 2), Some(Change::Began));
        assert_eq!(lateness.woke(LATE * 3), None, "still late");
        assert_eq!(
            lateness.woke(Duration::ZERO),
            Some(Change::Ended {
                wakes: 2,
                longest: LATE * 3
            })
        );
        assert_eq!(lateness.woke(Duration::ZERO), None);
        assert_eq!(lateness.woke(LATE * 2), Some(Change::Began));
    }
}
