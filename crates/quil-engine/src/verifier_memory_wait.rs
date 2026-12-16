//! The proof verifier's waits for memory. On macOS each verifier child
//! reserves its memory from the storage jobs' admission and host ledger
//! ([`crate::storage_jobs::reserve_verifier_until`]) before it starts. Its
//! callers ask again after every short admission deadline, so one wait for
//! memory spans many reservations. The admission tracks that wait as its
//! proof checks' starvation (`storage_jobs::Starved`, the one source of its
//! edges): this logs each starvation's start and end as the verifier's own
//! lines, never a storage job's, with what its reservations saw. While it
//! lasts, the admission's warning on starved proof checks repeats.

use std::time::{Duration, Instant};

use tracing::info;

/// What one verifier reservation saw when it waited for memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sample {
    /// Memory it asks for.
    pub bytes: u64,
    /// What binds (`storage_jobs::binding_limit`).
    pub limit: &'static str,
    /// The ledger's available memory at its last look.
    pub available: Option<u64>,
    /// Available memory with this node's jobs given back.
    pub idle_available: Option<u64>,
    /// The share of it jobs may hold.
    pub share: Option<u64>,
    /// Memory this process's jobs hold.
    pub reserved: u64,
    /// Memory the host's other node processes hold, as their records say.
    pub other_processes_bytes: u64,
    /// This process's jobs holding memory.
    pub jobs: usize,
    /// The jobs this process may run at once.
    pub slots: usize,
    /// The kernel's memory pressure level (macOS), when it gave one.
    pub pressure: Option<u32>,
    /// Bytes a job running alone may take (macOS), when reported.
    pub capacity: Option<u64>,
}

/// One starvation of proof checks, as its reservations saw it.
#[derive(Clone, Copy, Debug)]
struct Episode {
    /// When the starvation began (`Starved`'s span).
    since: Instant,
    /// When a check last waited in it (`Starved`'s span).
    seen: Instant,
    /// Reservations seen waiting in it.
    waits: u64,
    /// Reservations that left the queue without memory in it.
    gave_up: u64,
    available_min: Option<u64>,
    last: Sample,
}

/// How a wait ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ending {
    /// A verifier reservation got its memory: the starvation is over.
    Granted,
    /// No verification waited within the starvation's gap.
    Idle,
}

/// One line to log about a wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Line {
    Start {
        sample: Sample,
    },
    End {
        waited: Duration,
        waits: u64,
        gave_up: u64,
        available_min: Option<u64>,
        bytes: u64,
        ending: Ending,
    },
}

/// The logged wait of one admission ([`crate::storage_jobs::Admission`]),
/// following its starvation's span: no edges of its own.
#[derive(Debug, Default)]
pub(crate) struct Waits {
    episode: Option<Episode>,
}

impl Waits {
    /// A verifier reservation waits within the starvation `span` (since,
    /// seen now); `first`: its first look. A span other than the logged
    /// one began after that one lapsed: that one ended idle. `sample` is
    /// read only for a new wait or a reservation's first look.
    pub(crate) fn waiting(
        &mut self,
        span: (Instant, Instant),
        first: bool,
        sample: impl FnOnce() -> Sample,
    ) -> Vec<Line> {
        let (since, seen) = span;
        let mut lines = Vec::new();
        if self.episode.is_some_and(|episode| episode.since != since) {
            lines.extend(self.lapsed());
        }
        match &mut self.episode {
            None => {
                let sample = sample();
                self.episode = Some(Episode {
                    since,
                    seen,
                    waits: 1,
                    gave_up: 0,
                    available_min: sample.available,
                    last: sample,
                });
                lines.push(Line::Start { sample });
            }
            Some(episode) => {
                episode.seen = seen;
                if first {
                    let sample = sample();
                    episode.waits += 1;
                    episode.available_min = match (episode.available_min, sample.available) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    episode.last = sample;
                }
            }
        }
        lines
    }

    /// A verifier reservation that waited leaves the queue without memory.
    pub(crate) fn gave_up(&mut self) {
        if let Some(episode) = &mut self.episode {
            episode.gave_up += 1;
        }
    }

    /// A verifier reservation got its memory at `now`, which ends the
    /// starvation (`Starved::admitted`).
    pub(crate) fn admitted(&mut self, now: Instant) -> Option<Line> {
        self.episode
            .take()
            .map(|episode| end(episode, now, Ending::Granted))
    }

    /// The starvation lapsed, no verification waiting within its gap: the
    /// wait ended when one last waited.
    pub(crate) fn lapsed(&mut self) -> Option<Line> {
        self.episode
            .take()
            .map(|episode| end(episode, episode.seen, Ending::Idle))
    }
}

#[cfg(test)]
impl Waits {
    /// When the logged wait began, if one is.
    pub(crate) fn since(&self) -> Option<Instant> {
        self.episode.map(|episode| episode.since)
    }

    /// The logged wait's reservations seen waiting and given up, if one is.
    pub(crate) fn counts(&self) -> Option<(u64, u64)> {
        self.episode.map(|episode| (episode.waits, episode.gave_up))
    }
}

fn end(episode: Episode, at: Instant, ending: Ending) -> Line {
    Line::End {
        waited: at.saturating_duration_since(episode.since),
        waits: episode.waits,
        gave_up: episode.gave_up,
        available_min: episode.available_min,
        bytes: episode.last.bytes,
        ending,
    }
}

/// Log `line`; `frame` is the oldest frame waiting for its proofs in this
/// process (`app_engine::oldest_proof_deferral`).
pub(crate) fn log(line: Line, frame: Option<&crate::app_engine::HeldFrame>) {
    let core_id = frame.map(|held| held.core_id);
    let filter = frame.map(|held| hex::encode(&held.filter));
    let frame_number = frame.map(|held| held.frame);
    let frames_waiting = frame.map_or(0, |held| held.frames);
    match line {
        Line::Start { sample } => info!(
            bytes = sample.bytes,
            available = sample.available,
            idle_available = sample.idle_available,
            share = sample.share,
            reserved = sample.reserved,
            other_processes_bytes = sample.other_processes_bytes,
            jobs = sample.jobs,
            slots = sample.slots,
            pressure = sample.pressure,
            capacity = sample.capacity,
            limit = sample.limit,
            core_id,
            filter,
            frame = frame_number,
            frames_waiting,
            scope = "this node's proof verifier",
            action = "an expected wait: a verifier child starts once the host's memory ledger has bytes \
                      available beside the jobs it holds; frames_waiting frames wait for its verdicts \
                      (frame is the oldest); past 10 minutes the line on proof checks starved warns",
            "proof verifier waits for memory to start a verification"
        ),
        Line::End {
            waited,
            waits,
            gave_up,
            available_min,
            bytes,
            ending,
        } => info!(
            waited_secs = waited.as_secs(),
            bytes,
            available_min,
            waits,
            gave_up,
            ended = match ending {
                Ending::Granted => "granted",
                Ending::Idle => "no verification asked for memory",
            },
            core_id,
            filter,
            frame = frame_number,
            frames_waiting,
            "proof verifier's wait for memory ended"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(available: u64) -> Sample {
        Sample {
            bytes: 3 << 30,
            limit: "memory",
            available: Some(available),
            pressure: Some(2),
            ..Sample::default()
        }
    }

    /// The first reservation waiting in a starvation logs its start, with
    /// the bytes it wants and those available; the next looks and
    /// reservations in the same span log nothing more.
    #[test]
    fn a_verifier_wait_logs_its_start_once() {
        let since = Instant::now();
        let mut waits = Waits::default();
        assert_eq!(
            waits.waiting((since, since), true, || sample(1 << 30)),
            vec![Line::Start {
                sample: sample(1 << 30)
            }],
            "first_wait_logged_no_start"
        );
        let next = since + Duration::from_millis(1500);
        waits.gave_up();
        let no_sample = || -> Sample { unreachable!("no sample on a later look") };
        assert_eq!(waits.waiting((since, next), false, no_sample), Vec::new());
        assert_eq!(waits.waiting((since, next), true, || sample(0)), Vec::new());
    }

    /// A grant ends the wait with how long it lasted, the reservations it
    /// saw and the lowest availability; a grant with none logged is silent.
    #[test]
    fn a_verifier_wait_logs_its_end() {
        let since = Instant::now();
        let mut waits = Waits::default();
        waits.waiting((since, since), true, || sample(2 << 30));
        let next = since + Duration::from_secs(1);
        waits.waiting((since, next), true, || sample(1 << 30));
        waits.gave_up();
        let granted = since + Duration::from_secs(7);
        assert_eq!(
            waits.admitted(granted),
            Some(Line::End {
                waited: Duration::from_secs(7),
                waits: 2,
                gave_up: 1,
                available_min: Some(1 << 30),
                bytes: 3 << 30,
                ending: Ending::Granted,
            }),
            "grant_logged_no_end"
        );
        assert_eq!(waits.admitted(granted), None);
    }

    /// A wait whose starvation lapsed ends idle when a check last waited:
    /// at the admission's next look, or when a new span begins, which
    /// starts a new wait.
    #[test]
    fn a_lapsed_starvation_ends_its_wait_idle() {
        let since = Instant::now();
        let seen = since + Duration::from_secs(4);
        let ended = Line::End {
            waited: Duration::from_secs(4),
            waits: 1,
            gave_up: 0,
            available_min: Some(1 << 30),
            bytes: 3 << 30,
            ending: Ending::Idle,
        };
        let mut waits = Waits::default();
        waits.waiting((since, since), true, || sample(1 << 30));
        waits.waiting((since, seen), false, || sample(0));
        assert_eq!(waits.lapsed(), Some(ended), "lapse_logged_no_end");
        assert_eq!(waits.lapsed(), None);
        let mut waits = Waits::default();
        waits.waiting((since, since), true, || sample(1 << 30));
        waits.waiting((since, seen), false, || sample(0));
        let again = seen + Duration::from_secs(120);
        assert_eq!(
            waits.waiting((again, again), true, || sample(0)),
            vec![ended, Line::Start { sample: sample(0) }],
            "new_span_logged_no_idle_end"
        );
    }
}
