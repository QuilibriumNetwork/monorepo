//! GLOBAL votes and what they waited for, as one line per interval. A deferral
//! that ends in time leaves no line of its own; only a declined vote warns.
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How often the counts are logged, at the first vote event after it.
const REPORT_EVERY: Duration = Duration::from_secs(300);

/// A waiting view this far below the newest one ended without an answer.
const OPEN_VIEWS: u64 = 16;

/// What a vote waited for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cause {
    OwnExecution,
    Publication,
    SequencedPublication,
    Settling,
    UnheldParent,
    ShardBody,
    Confidential,
    BusySource,
}

const CAUSES: usize = Cause::BusySource as usize + 1;

/// The counts of one interval. A view counts once per cause it waited for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Votes {
    pub voted: u64,
    pub refused: u64,
    pub deferred: [u64; CAUSES],
    /// Waits that ended because what they waited for arrived and the vote was
    /// given, with a refusal, with the patience running out, and with their
    /// view.
    pub arrived: u64,
    pub ended_refused: u64,
    pub declined: u64,
    pub view_ended: u64,
    /// Among waits that ended with an answer or a decline.
    pub longest: Duration,
}

struct Wait {
    since: Instant,
    causes: [bool; CAUSES],
}

#[derive(Default)]
pub(crate) struct VoteTally {
    since: Option<Instant>,
    counts: Votes,
    open: BTreeMap<u64, Wait>,
}

impl VoteTally {
    /// `view`'s vote waits for `cause`.
    pub(crate) fn deferred(&mut self, view: u64, cause: Cause, now: Instant) {
        self.since.get_or_insert(now);
        let floor = view.saturating_sub(OPEN_VIEWS);
        let held = self.open.len();
        self.open.retain(|waiting, _| *waiting >= floor);
        self.counts.view_ended += (held - self.open.len()) as u64;
        let wait = self.open.entry(view).or_insert(Wait {
            since: now,
            causes: [false; CAUSES],
        });
        if !std::mem::replace(&mut wait.causes[cause as usize], true) {
            self.counts.deferred[cause as usize] += 1;
        }
    }

    /// `view`'s vote was given or refused.
    pub(crate) fn answered(&mut self, view: u64, voted: bool, now: Instant) {
        self.since.get_or_insert(now);
        if voted {
            self.counts.voted += 1;
        } else {
            self.counts.refused += 1;
        }
        if let Some(wait) = self.open.remove(&view) {
            if voted {
                self.counts.arrived += 1;
            } else {
                self.counts.ended_refused += 1;
            }
            self.ended(wait, now);
        }
    }

    /// `view`'s vote still waited when its patience ran out.
    pub(crate) fn declined(&mut self, view: u64, now: Instant) {
        self.since.get_or_insert(now);
        self.counts.declined += 1;
        if let Some(wait) = self.open.remove(&view) {
            self.ended(wait, now);
        }
    }

    fn ended(&mut self, wait: Wait, now: Instant) {
        let waited = now.saturating_duration_since(wait.since);
        self.counts.longest = self.counts.longest.max(waited);
    }

    /// The interval's counts and length once it is over; the next one starts.
    pub(crate) fn take_due(&mut self, now: Instant) -> Option<(Votes, Duration)> {
        let length = now.saturating_duration_since(self.since?);
        if length < REPORT_EVERY {
            return None;
        }
        self.since = Some(now);
        Some((std::mem::take(&mut self.counts), length))
    }

    /// Log the interval's counts once it is over.
    pub(crate) fn report(&mut self, now: Instant) {
        let Some((votes, length)) = self.take_due(now) else {
            return;
        };
        let deferred = |cause: Cause| votes.deferred[cause as usize];
        tracing::info!(
            interval_s = length.as_secs(),
            voted = votes.voted,
            refused = votes.refused,
            deferred_own_execution = deferred(Cause::OwnExecution),
            deferred_publication = deferred(Cause::Publication),
            deferred_sequenced_publication = deferred(Cause::SequencedPublication),
            deferred_settling = deferred(Cause::Settling),
            deferred_unheld_parent = deferred(Cause::UnheldParent),
            deferred_shard_body = deferred(Cause::ShardBody),
            deferred_confidential = deferred(Cause::Confidential),
            deferred_busy_source = deferred(Cause::BusySource),
            ended_by_arrival = votes.arrived,
            ended_by_refusal = votes.ended_refused,
            ended_by_decline = votes.declined,
            ended_with_view = votes.view_ended,
            waiting = self.open.len(),
            longest_wait_ms = votes.longest.as_millis() as u64,
            "GLOBAL votes: views answered, and the views whose vote waited, by cause"
        );
    }

    #[cfg(test)]
    pub(crate) fn counts(&self) -> Votes {
        self.counts.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_wait_counts_once_per_cause_and_by_how_it_ended() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut tally = VoteTally::default();
        // View 5 waits for two things and is answered in time.
        tally.deferred(5, Cause::OwnExecution, at(0));
        tally.deferred(5, Cause::OwnExecution, at(200));
        tally.deferred(5, Cause::Settling, at(400));
        tally.answered(5, true, at(700));
        // View 6 never waits, 7 runs out of patience, 8 ends unanswered.
        tally.answered(6, false, at(800));
        tally.deferred(7, Cause::ShardBody, at(1000));
        tally.declined(7, at(9000));
        // View 9 waits, and what it waited for shows the proposal is wrong.
        tally.deferred(9, Cause::ShardBody, at(9000));
        tally.answered(9, false, at(9050));
        tally.deferred(8, Cause::Settling, at(9100));
        tally.deferred(8 + OPEN_VIEWS + 1, Cause::Publication, at(9200));

        let mut expected = Votes {
            voted: 1,
            refused: 2,
            arrived: 1,
            ended_refused: 1,
            declined: 1,
            view_ended: 1,
            longest: Duration::from_millis(8000),
            ..Votes::default()
        };
        expected.deferred[Cause::OwnExecution as usize] = 1;
        expected.deferred[Cause::Settling as usize] = 2;
        expected.deferred[Cause::ShardBody as usize] = 2;
        expected.deferred[Cause::Publication as usize] = 1;
        assert_eq!(
            tally.counts(),
            expected,
            "REFUSAL-COUNTED-AS-ARRIVAL: one wait ended each way"
        );

        assert_eq!(
            tally.take_due(start + REPORT_EVERY - Duration::from_millis(1)),
            None
        );
        let due = start + REPORT_EVERY;
        assert_eq!(tally.take_due(due), Some((expected, REPORT_EVERY)));
        assert_eq!(tally.counts(), Votes::default());
        assert_eq!(tally.take_due(due + Duration::from_secs(1)), None);
    }
}
