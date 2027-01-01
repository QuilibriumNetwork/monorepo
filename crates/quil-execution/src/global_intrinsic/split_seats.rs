//! The seats provers gain when splits apply.
//!
//! A split moves each seat on its parent to one child, and a prover installs
//! the child's tree before it can produce there. Many splits applying at one
//! epoch boundary can therefore stall shards on provers that hold many of
//! their seats. One line an epoch tells who gained how many, and on which
//! release. Splits that wait for their committee's seal apply later in the
//! epoch: the line is then written again with the epoch's totals, at most
//! every [`REPEAT_INTERVAL`].

use super::prover_release::Release;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How often an epoch's totals are written again while more splits apply.
pub const REPEAT_INTERVAL: Duration = Duration::from_secs(600);

/// Provers a line names, those with the most seats first.
const LISTED_PROVERS: usize = 8;

/// A prover that gained a seat, and the release its allocation records.
pub type Seat = (Vec<u8>, Option<Release>);

/// The seats gained in one epoch.
#[derive(Debug, Default)]
struct Seats {
    epoch: u64,
    /// By the split's parent, so a frame executed again counts once.
    splits: BTreeMap<Vec<u8>, Vec<Seat>>,
    /// When the last line was written, and the splits it counted.
    logged: Option<(Instant, usize)>,
}

/// One epoch's seats, as logged.
#[derive(Debug, PartialEq, Eq)]
struct Report {
    epoch: u64,
    splits: usize,
    seats: usize,
    provers: usize,
    most_seats: usize,
    /// `<address> <seats> seats (release <release>)`, the most seats first.
    by_prover: String,
    unlisted_provers: usize,
}

impl Seats {
    /// Count the split of `parent`, applied in `epoch`. Returns what an
    /// earlier epoch it replaces had not logged yet.
    fn record(&mut self, epoch: u64, parent: &[u8], seats: Vec<Seat>) -> Option<Report> {
        if seats.is_empty() || epoch < self.epoch {
            return None;
        }
        let mut ended = None;
        if epoch > self.epoch {
            ended = self.unlogged().then(|| self.report());
            *self = Self {
                epoch,
                ..Self::default()
            };
        }
        self.splits.insert(parent.to_vec(), seats);
        ended
    }

    fn unlogged(&self) -> bool {
        self.splits.len() > self.logged.map_or(0, |(_, splits)| splits)
    }

    /// The totals to log at a frame of `epoch`, if any are due.
    fn take_due(&mut self, epoch: u64, now: Instant) -> Option<Report> {
        let due = self.logged.is_none_or(|(at, _)| {
            epoch > self.epoch || now.saturating_duration_since(at) >= REPEAT_INTERVAL
        });
        if !due || !self.unlogged() {
            return None;
        }
        self.logged = Some((now, self.splits.len()));
        Some(self.report())
    }

    fn report(&self) -> Report {
        let mut provers: BTreeMap<&[u8], (usize, Option<Release>)> = BTreeMap::new();
        for (address, release) in self.splits.values().flatten() {
            let prover = provers.entry(address).or_default();
            prover.0 += 1;
            prover.1 = prover.1.max(*release);
        }
        let mut ranked: Vec<_> = provers.into_iter().collect();
        ranked.sort_by_key(|(address, (seats, _))| (std::cmp::Reverse(*seats), *address));
        let by_prover = ranked
            .iter()
            .take(LISTED_PROVERS)
            .map(|(address, (seats, release))| {
                let release = release.map_or("not recorded".to_string(), |r| r.to_string());
                format!("{} {seats} seats (release {release})", hex::encode(address))
            })
            .collect::<Vec<_>>()
            .join("; ");
        Report {
            epoch: self.epoch,
            splits: self.splits.len(),
            seats: self.splits.values().map(Vec::len).sum(),
            provers: ranked.len(),
            most_seats: ranked.first().map_or(0, |(_, (seats, _))| *seats),
            by_prover,
            unlisted_provers: ranked.len().saturating_sub(LISTED_PROVERS),
        }
    }
}

static SEATS: std::sync::LazyLock<std::sync::Mutex<Seats>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Seats::default()));

/// Count the seats the split of `parent` moved at `frame`.
pub fn note(frame: u64, parent: &[u8], seats: Vec<Seat>) {
    let epoch = quil_types::consensus::epoch_for_frame(frame);
    let ended = match SEATS.lock() {
        Ok(mut tally) => tally.record(epoch, parent, seats),
        Err(_) => return,
    };
    log(frame, ended);
}

/// The seats counted for the split of `parent`.
#[cfg(test)]
pub(super) fn counted(parent: &[u8]) -> Vec<Seat> {
    let tally = SEATS.lock().unwrap();
    tally.splits.get(parent).cloned().unwrap_or_default()
}

/// Write the epoch's line if it is due. Called once per GLOBAL frame executed,
/// after its splits applied.
pub fn flush_due(frame: u64) {
    let epoch = quil_types::consensus::epoch_for_frame(frame);
    let report = match SEATS.lock() {
        Ok(mut tally) => tally.take_due(epoch, Instant::now()),
        Err(_) => return,
    };
    log(frame, report);
}

fn log(frame: u64, report: Option<Report>) {
    let Some(report) = report else {
        return;
    };
    tracing::info!(
        frame,
        epoch = report.epoch,
        splits = report.splits,
        seats = report.seats,
        provers = report.provers,
        most_seats = report.most_seats,
        by_prover = %report.by_prover,
        unlisted_provers = report.unlisted_provers,
        scope = "network",
        action = "none while the new shards produce; if they stall, the provers with the most seats \
            are still installing trees, or their release cannot follow",
        "shard splits applied this epoch: each seat gained is a tree its prover installs before it \
         produces there",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(subpatch: u16) -> Option<Release> {
        Some(Release {
            subpatch,
            ..Release::current()
        })
    }

    #[test]
    fn a_frame_executed_again_counts_its_seats_once() {
        let mut seats = Seats::default();
        let one = vec![(vec![1; 32], release(4)), (vec![2; 32], None)];
        seats.record(5, b"a", one.clone());
        seats.record(5, b"a", one);
        seats.record(5, b"b", vec![(vec![1; 32], release(7))]);
        let report = seats.take_due(5, Instant::now()).unwrap();
        assert_eq!(
            report,
            Report {
                epoch: 5,
                splits: 2,
                seats: 3,
                provers: 2,
                most_seats: 2,
                by_prover: format!(
                    "{} 2 seats (release {}); {} 1 seats (release not recorded)",
                    hex::encode([1; 32]),
                    release(7).unwrap(),
                    hex::encode([2; 32])
                ),
                unlisted_provers: 0,
            },
            "SEATS-ONCE: an executed-again frame counted twice"
        );
    }

    #[test]
    fn an_epoch_is_logged_at_once_then_at_most_once_an_interval() {
        let t0 = Instant::now();
        let mut seats = Seats::default();
        let seat = |prover: u8| vec![(vec![prover; 32], None)];
        assert_eq!(seats.take_due(5, t0), None, "nothing applied");
        seats.record(5, b"a", seat(1));
        assert_eq!(seats.take_due(5, t0).unwrap().splits, 1);
        assert_eq!(seats.take_due(5, t0 + REPEAT_INTERVAL), None, "nothing new");
        seats.record(5, b"b", seat(2));
        let soon = t0 + REPEAT_INTERVAL / 2;
        assert_eq!(
            seats.take_due(5, soon),
            None,
            "SEATS-BOUND: a second line within the interval"
        );
        assert_eq!(seats.take_due(5, t0 + REPEAT_INTERVAL).unwrap().splits, 2);

        // What an epoch's last splits added is told once the epoch ends, also
        // when the next epoch starts with splits of its own.
        seats.record(5, b"c", seat(3));
        let ended = seats.record(6, b"d", seat(4)).expect("the ended epoch");
        assert_eq!((ended.epoch, ended.splits), (5, 3));
        let next = seats.take_due(6, soon).unwrap();
        assert_eq!((next.epoch, next.splits), (6, 1));
        seats.record(6, b"e", seat(5));
        assert_eq!(seats.take_due(7, soon).unwrap().splits, 2);
        // An older frame executed again changes nothing.
        assert_eq!(seats.record(5, b"a", seat(1)), None);
        assert_eq!(seats.take_due(7, t0 + 9 * REPEAT_INTERVAL), None);
    }

    #[test]
    fn a_line_names_a_bounded_number_of_provers() {
        let mut seats = Seats::default();
        let many = (0..LISTED_PROVERS as u8 + 3).map(|i| (vec![i; 32], None));
        seats.record(5, b"a", many.collect());
        let report = seats.take_due(5, Instant::now()).unwrap();
        assert_eq!(
            report.by_prover.matches(" seats ").count(),
            LISTED_PROVERS,
            "SEATS-LISTED: the line's length follows the provers"
        );
        assert_eq!((report.provers, report.unlisted_provers), (11, 3));
    }
}
