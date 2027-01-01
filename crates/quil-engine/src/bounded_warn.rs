//! Bounded warnings for a duty that is retried until it succeeds: one line
//! when a condition starts, a repeat at most every [`WARN_REPEAT`] while it
//! continues, and one line when it ends. Without it a per-retry warning
//! fires at the retry rate for as long as the condition lasts.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How often a continuing condition warns again.
pub(crate) const WARN_REPEAT: Duration = Duration::from_secs(10 * 60);

/// Conditions tracked at once; the least recently failing one is dropped
/// beyond it, so the map cannot grow without bound.
const MAX_STREAMS: usize = 256;

/// The shards or peers one [`due`] reason names at once; the others share
/// one line, so a reason logs at most one more than this per [`WARN_REPEAT`]
/// however many fail.
const NAMED_LINES: usize = 16;

/// [`due`]'s lines tracked at once: room for every reason at its most, since
/// a line dropped while its condition lasts warns again at the next attempt.
const MAX_LINES: usize = 4096;

/// What a change of a [`WarnLimiter`] logs.
#[derive(Debug, PartialEq, Eq)]
pub enum Report {
    /// The condition started, or continues: `attempts` failures since the
    /// previous line (the first line counts one), `duration` since onset.
    Failing { attempts: u64, duration: Duration },
    /// The next success after a warned condition: all its failures and
    /// its total duration.
    Recovered { attempts: u64, duration: Duration },
}

#[derive(Debug)]
struct Stream {
    since: Instant,
    last_failure: Instant,
    warned: Instant,
    unreported: u64,
    attempts: u64,
    /// The highest position (a frame number) that failed.
    position: u64,
}

/// Ongoing failure conditions by key.
#[derive(Debug)]
pub(crate) struct WarnLimiter<K> {
    streams: BTreeMap<K, Stream>,
    capacity: usize,
}

impl<K: Ord + Clone> WarnLimiter<K> {
    pub(crate) const fn new() -> Self {
        Self::with_capacity(MAX_STREAMS)
    }

    const fn with_capacity(capacity: usize) -> Self {
        Self {
            streams: BTreeMap::new(),
            capacity,
        }
    }

    /// An attempt for `key` failed at `now`.
    pub(crate) fn failed(&mut self, key: &K, now: Instant) -> Option<Report> {
        self.failed_at(key, 0, now)
    }

    /// An attempt for `key` failed at `position`, such as a frame number,
    /// at `now`.
    pub(crate) fn failed_at(&mut self, key: &K, position: u64, now: Instant) -> Option<Report> {
        if let Some(stream) = self.streams.get_mut(key) {
            stream.position = stream.position.max(position);
            stream.attempts += 1;
            stream.unreported += 1;
            stream.last_failure = now;
            if now.saturating_duration_since(stream.warned) < WARN_REPEAT {
                return None;
            }
            stream.warned = now;
            return Some(Report::Failing {
                attempts: std::mem::take(&mut stream.unreported),
                duration: now.saturating_duration_since(stream.since),
            });
        }
        if self.streams.len() >= self.capacity {
            let oldest = self
                .streams
                .iter()
                .min_by_key(|(_, s)| s.last_failure)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                self.streams.remove(&oldest);
            }
        }
        self.streams.insert(
            key.clone(),
            Stream {
                since: now,
                last_failure: now,
                warned: now,
                unreported: 0,
                attempts: 1,
                position,
            },
        );
        Some(Report::Failing {
            attempts: 1,
            duration: Duration::ZERO,
        })
    }

    /// An attempt for `key` succeeded at `now`: the end of its condition.
    #[cfg(test)]
    pub(crate) fn succeeded(&mut self, key: &K, now: Instant) -> Option<Report> {
        self.succeeded_at(key, 0, now)
    }

    /// An attempt for `key` succeeded at `position` at `now`: the end of its
    /// condition, unless a later position failed. A batch that interleaves
    /// failing and passing frames is one ongoing condition until it passes
    /// the highest failing one.
    pub(crate) fn succeeded_at(&mut self, key: &K, position: u64, now: Instant) -> Option<Report> {
        if self.streams.get(key)?.position > position {
            return None;
        }
        let stream = self.streams.remove(key)?;
        Some(Report::Recovered {
            attempts: stream.attempts,
            duration: now.saturating_duration_since(stream.since),
        })
    }

    /// The failures of `key`'s ongoing condition.
    fn attempts(&self, key: &K) -> Option<u64> {
        self.streams.get(key).map(|stream| stream.attempts)
    }
}

/// Which retried duty a condition belongs to, its shard filter and two
/// generations (zero where the duty has none).
pub type Key = (&'static str, Vec<u8>, u64, u64);

static CONDITIONS: Mutex<WarnLimiter<Key>> = Mutex::new(WarnLimiter::new());

/// [`WarnLimiter::failed_at`] on the process-wide conditions, at the current time.
pub fn failed(key: &Key, position: u64) -> Option<Report> {
    CONDITIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .failed_at(key, position, Instant::now())
}

/// [`WarnLimiter::succeeded_at`] on the process-wide conditions, at the current time.
pub fn succeeded(key: &Key, position: u64) -> Option<Report> {
    CONDITIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .succeeded_at(key, position, Instant::now())
}

/// What a [`due`] line reports: its reason, and the shard filter it concerns
/// with its source (a peer, a leader), each empty where it has none. `None`
/// is the line the shards and sources past [`NAMED_LINES`] share.
type LineKey = (&'static str, Option<(Vec<u8>, Vec<u8>)>);

static LINES: Mutex<WarnLimiter<LineKey>> = Mutex::new(WarnLimiter::with_capacity(MAX_LINES));

impl WarnLimiter<LineKey> {
    /// The line an occurrence at `now` counts to: its own while the reason
    /// names fewer than [`NAMED_LINES`], or in place of one silent for
    /// [`WARN_REPEAT`]; else the shared one.
    fn line(
        &mut self,
        reason: &'static str,
        filter: &[u8],
        source: &[u8],
        now: Instant,
    ) -> LineKey {
        let own = (reason, Some((filter.to_vec(), source.to_vec())));
        if self.streams.contains_key(&own) {
            return own;
        }
        let named = || {
            self.streams
                .range((reason, None)..)
                .take_while(|(key, _)| key.0 == reason)
                .filter(|(key, _)| key.1.is_some())
        };
        if named().count() < NAMED_LINES {
            return own;
        }
        let silent = named()
            .find(|(_, s)| now.saturating_duration_since(s.last_failure) >= WARN_REPEAT)
            .map(|(key, _)| key.clone());
        let Some(silent) = silent else {
            return (reason, None);
        };
        self.streams.remove(&silent);
        own
    }
}

/// Whether a line for `reason` is due: at its first occurrence for `filter`
/// and `source`, then at most every [`WARN_REPEAT`], with the occurrences
/// since the previous line. Past [`NAMED_LINES`] shards or sources at once the
/// others share one line, its count theirs together. For a condition with no
/// success that ends it (a refused proposal, a peer that fails); a retried
/// duty uses [`note_retry`].
pub fn due(reason: &'static str, filter: &[u8], source: &[u8]) -> Option<u64> {
    due_at(reason, filter, source, Instant::now())
}

pub(crate) fn due_at(
    reason: &'static str,
    filter: &[u8],
    source: &[u8],
    now: Instant,
) -> Option<u64> {
    let (shared, report) = {
        let mut lines = LINES.lock().unwrap_or_else(|e| e.into_inner());
        let key = lines.line(reason, filter, source, now);
        (key.1.is_none(), lines.failed(&key, now))
    };
    let Some(Report::Failing { attempts, .. }) = report else {
        return None;
    };
    if shared {
        tracing::info!(
            reason,
            named = NAMED_LINES,
            attempts,
            "more shards or peers fail this way than get a line of their own; the next line names \
             one of the others and counts them all"
        );
    }
    Some(attempts)
}

/// `table`, which holds `limit` entries, dropped or refused one to stay in
/// its bound: one line per table as [`due`] spaces them, with what to
/// `check` or expect.
pub fn note_full(table: &'static str, limit: usize, check: &'static str) {
    if let Some(dropped) = due(table, &[], &[]) {
        tracing::info!(
            table,
            limit,
            dropped,
            check,
            "a bounded table is full and dropped entries"
        );
    }
}

/// `errors` in one line, or None without any: a step that goes on after a
/// failure reports each one.
pub(crate) fn joined<E: std::fmt::Display>(errors: impl IntoIterator<Item = E>) -> Option<String> {
    let errors: Vec<String> = errors.into_iter().map(|e| e.to_string()).collect();
    (!errors.is_empty()).then(|| errors.join("; then "))
}

/// [`note_retry`] for a duty of the shard `filter`, its condition kept apart
/// from other shards'.
pub fn note_shard_retry<E: std::fmt::Display + ?Sized>(
    duty: &'static str,
    filter: &[u8],
    frame: u64,
    error: Option<&E>,
) {
    note(duty, filter, frame, error, Instant::now());
}

/// [`note_retry_at`] at the current time.
pub fn note_retry<E: std::fmt::Display + ?Sized>(
    duty: &'static str,
    frame: u64,
    error: Option<&E>,
) {
    note_retry_at(duty, frame, error, Instant::now());
}

/// Log the outcome of one attempt of `duty` (a store write retried by the
/// next frame or retry) for `frame` at `now`. A store that refuses writes
/// fails every attempt: an operator sees one line at the first failure, one
/// per [`WARN_REPEAT`] with the failures since, and one at the next attempt
/// that succeeds at or above the highest failed frame. Without a success
/// the condition ends with the process (a latched store exits or stays
/// refused until it is reopened).
pub fn note_retry_at<E: std::fmt::Display + ?Sized>(
    duty: &'static str,
    frame: u64,
    error: Option<&E>,
    now: Instant,
) {
    note(duty, &[], frame, error, now);
}

fn note<E: std::fmt::Display + ?Sized>(
    duty: &'static str,
    filter: &[u8],
    frame: u64,
    error: Option<&E>,
    now: Instant,
) {
    let key: Key = (duty, filter.to_vec(), 0, 0);
    let report = {
        let mut conditions = CONDITIONS.lock().unwrap_or_else(|e| e.into_inner());
        match error {
            Some(_) => conditions.failed_at(&key, frame, now),
            None => conditions.succeeded_at(&key, frame, now),
        }
    };
    let filter = (!filter.is_empty()).then(|| tracing::field::display(hex::encode(filter)));
    match (report, error) {
        (Some(Report::Failing { attempts, duration }), Some(error)) if duration.is_zero() => {
            tracing::warn!(
                filter,
                frame,
                attempts,
                %error,
                scope = "this node",
                until = "an attempt succeeds; a store that refuses writes needs the node restarted \
                         (see its \"store write failed\" line)",
                repeat_every_s = WARN_REPEAT.as_secs(),
                "{duty} failed; retrying"
            );
        }
        (Some(Report::Failing { attempts, duration }), Some(error)) => {
            tracing::warn!(
                filter,
                frame,
                attempts,
                duration_s = duration.as_secs(),
                %error,
                scope = "this node",
                "{duty} still failing; retrying"
            );
        }
        (Some(Report::Recovered { attempts, duration }), _) => {
            tracing::info!(
                filter,
                frame,
                attempts,
                duration_s = duration.as_secs(),
                "{duty} succeeded after failures"
            );
        }
        _ => {}
    }
}

/// The failures of `duty` since its condition started, or None when none
/// is ongoing: what tests of a duty's callers in other crates check.
#[doc(hidden)]
pub fn failing_attempts(duty: &'static str) -> Option<u64> {
    CONDITIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .attempts(&(duty, Vec::new(), 0, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn onset_warns_once_and_repeats_are_suppressed() {
        let t0 = Instant::now();
        let mut limiter = WarnLimiter::new();
        assert_eq!(
            limiter.failed(&"a", t0),
            Some(Report::Failing {
                attempts: 1,
                duration: Duration::ZERO
            })
        );
        for i in 1..60 {
            assert_eq!(limiter.failed(&"a", t0 + 10 * S * i), None, "retry {i}");
        }
    }

    #[test]
    fn repeat_after_the_interval_counts_failures_since_the_last_line() {
        let t0 = Instant::now();
        let mut limiter = WarnLimiter::new();
        limiter.failed(&"a", t0);
        for i in 1..=59 {
            limiter.failed(&"a", t0 + 10 * S * i);
        }
        assert_eq!(
            limiter.failed(&"a", t0 + WARN_REPEAT),
            Some(Report::Failing {
                attempts: 60,
                duration: WARN_REPEAT
            }),
        );
        assert_eq!(limiter.failed(&"a", t0 + WARN_REPEAT + 10 * S), None);
        assert_eq!(
            limiter.failed(&"a", t0 + 2 * WARN_REPEAT),
            Some(Report::Failing {
                attempts: 2,
                duration: 2 * WARN_REPEAT
            }),
        );
    }

    #[test]
    fn success_ends_a_condition_once_and_a_new_failure_is_a_new_onset() {
        let t0 = Instant::now();
        let mut limiter = WarnLimiter::new();
        assert_eq!(limiter.succeeded(&"a", t0), None);
        limiter.failed(&"a", t0);
        limiter.failed(&"a", t0 + 30 * S);
        assert_eq!(
            limiter.succeeded(&"a", t0 + 90 * S),
            Some(Report::Recovered {
                attempts: 2,
                duration: 90 * S
            }),
        );
        assert_eq!(limiter.succeeded(&"a", t0 + 100 * S), None);
        assert_eq!(
            limiter.failed(&"a", t0 + 110 * S),
            Some(Report::Failing {
                attempts: 1,
                duration: Duration::ZERO
            }),
        );
    }

    #[test]
    fn distinct_keys_are_independent() {
        let t0 = Instant::now();
        let mut limiter = WarnLimiter::new();
        limiter.failed(&"a", t0);
        assert_eq!(
            limiter.failed(&"b", t0 + S),
            Some(Report::Failing {
                attempts: 1,
                duration: Duration::ZERO
            })
        );
        assert_eq!(limiter.failed(&"a", t0 + 2 * S), None);
        assert_eq!(
            limiter.succeeded(&"b", t0 + 3 * S),
            Some(Report::Recovered {
                attempts: 1,
                duration: 2 * S
            })
        );
        assert_eq!(
            limiter.failed(&"a", t0 + WARN_REPEAT),
            Some(Report::Failing {
                attempts: 2,
                duration: WARN_REPEAT
            })
        );
    }

    #[test]
    fn a_pass_below_the_highest_failure_does_not_end_the_condition() {
        let t0 = Instant::now();
        let mut limiter = WarnLimiter::new();
        assert_eq!(
            limiter.failed_at(&"a", 10, t0),
            Some(Report::Failing {
                attempts: 1,
                duration: Duration::ZERO
            })
        );
        assert_eq!(limiter.succeeded_at(&"a", 9, t0 + S), None);
        assert_eq!(limiter.failed_at(&"a", 11, t0 + 2 * S), None);
        assert_eq!(limiter.succeeded_at(&"a", 10, t0 + 3 * S), None);
        assert_eq!(
            limiter.succeeded_at(&"a", 12, t0 + 4 * S),
            Some(Report::Recovered {
                attempts: 2,
                duration: 4 * S
            }),
        );
        assert_eq!(limiter.succeeded_at(&"a", 13, t0 + 5 * S), None);
    }

    /// Each reason, shard and source has its own line; a repeat waits for the
    /// interval and counts what it left out.
    #[test]
    fn a_due_line_repeats_per_interval_with_its_count() {
        let t0 = Instant::now();
        let at = |source: &[u8], now| due_at("due-test", &[1], source, now);
        assert_eq!(at(&[7], t0), Some(1));
        for i in 1..=9 {
            assert_eq!(at(&[7], t0 + i * S), None, "UNBOUNDED-WARN due {i}");
        }
        assert_eq!(at(&[8], t0 + S), Some(1), "another source");
        assert_eq!(at(&[7], t0 + WARN_REPEAT), Some(10));
        assert_eq!(due_at("due-test", &[2], &[7], t0 + S), Some(1));
    }

    /// Many more failing shards than the table has room for: one line each
    /// for a few, one for all the others, and no other reason's line is lost.
    #[test]
    fn lines_are_bounded_whatever_the_shard_count() {
        let t0 = Instant::now();
        const SHARDS: u32 = 5000;
        assert_eq!(due_at("bound-test other", &[9], &[], t0), Some(1));
        let interval = |start: Instant| {
            let (mut lines, mut counted) = (0, 0);
            for round in 0..3 {
                for shard in 0..SHARDS {
                    let due = due_at("bound-test", &shard.to_be_bytes(), &[], start + round * S);
                    lines += usize::from(due.is_some());
                    counted += due.unwrap_or(0);
                }
            }
            (lines, counted)
        };
        let (lines, _) = interval(t0);
        assert_eq!(lines, NAMED_LINES + 1, "UNBOUNDED-WARN shards");
        assert_eq!(
            due_at("bound-test other", &[9], &[], t0 + 5 * S),
            None,
            "UNBOUNDED-WARN evicted"
        );
        // Each later line counts every failure left out since the previous.
        let (lines, counted) = interval(t0 + WARN_REPEAT);
        assert_eq!(lines, NAMED_LINES + 1, "UNBOUNDED-WARN repeat");
        let left_out = 3 * u64::from(SHARDS) - (NAMED_LINES as u64 + 1);
        assert_eq!(counted, left_out + lines as u64);
        // A shard gets a line of its own once a named one has stayed silent.
        let later = t0 + 3 * WARN_REPEAT;
        assert_eq!(
            due_at("bound-test", &SHARDS.to_be_bytes(), &[], later),
            Some(1)
        );
    }

    /// One shard's success does not end another shard's condition.
    #[test]
    fn shard_conditions_are_independent() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logs = logs.install();
        const DUTY: &str = "shard-condition test duty";
        for _ in 0..5 {
            note_shard_retry(DUTY, &[1], 4, Some("refused"));
            note_shard_retry(DUTY, &[2], 4, None::<&str>);
        }
        let failing = logs.lines_with("failed; retrying");
        assert_eq!(failing.len(), 1, "UNBOUNDED-WARN shared: {failing:?}");
        assert!(logs.lines_with("succeeded after failures").is_empty());
        note_shard_retry(DUTY, &[1], 4, None::<&str>);
        let ended = logs.lines_with("succeeded after failures");
        assert_eq!(ended.len(), 1);
        assert!(ended[0].contains("filter=01"), "{ended:?}");
        assert!(ended[0].contains("attempts=5"), "{ended:?}");
    }

    #[test]
    fn tracked_conditions_are_bounded() {
        let t0 = Instant::now();
        let mut limiter = WarnLimiter::new();
        for i in 0..(MAX_STREAMS as u64 * 2) {
            limiter.failed(&i, t0 + S * u32::try_from(i).unwrap());
        }
        assert_eq!(limiter.streams.len(), MAX_STREAMS);
        assert!(!limiter.streams.contains_key(&0));
        assert!(limiter.streams.contains_key(&(MAX_STREAMS as u64 * 2 - 1)));
    }
}
