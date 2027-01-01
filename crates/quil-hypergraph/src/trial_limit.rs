//! What one message may cost a GLOBAL leader's trial of its own proposal.
//!
//! Only the leader's choice of what to propose rests on it. A CRDT has one
//! while such a trial executes on it ([`HypergraphCrdt::limit_trial`]) and
//! never otherwise: members, replay and finalization execute a frame whole,
//! however long it takes.
//!
//! [`HypergraphCrdt::limit_trial`]: crate::HypergraphCrdt::limit_trial

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use quil_types::error::{QuilError, Result};

/// The time since a fixed instant.
pub type TrialClock = Arc<dyn Fn() -> Duration + Send + Sync>;

/// Why a trial stopped a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialStop {
    /// Its own writes pass one frame's budget.
    Writes,
    /// It alone took all the time a message may.
    Time,
    /// It had no room left, for what the turn and the messages before it had
    /// taken: time, or the budget with their writes in it.
    Turn,
}

/// What one message cost a trial.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrialMessage {
    pub time: Duration,
    /// Rows it wrote, and the delta bytes they are estimated to cost.
    pub writes: u64,
    pub bytes: u64,
    pub stop: Option<TrialStop>,
}

/// What one message, and all those a trial executes, may cost.
#[derive(Clone, Copy, Debug)]
pub struct TrialBudget {
    pub bytes: u64,
    pub writes: u64,
    /// For the messages executed together. The first may pass it alone.
    pub summed_bytes: u64,
    pub summed_writes: u64,
    /// Delta bytes a write costs besides its id and value.
    pub write_bytes: u64,
    pub time: Duration,
    /// The clock's reading from which each message may take only one part in
    /// [`LATE_PART`] of what is left of the trial, so that no number of heavy
    /// ones keeps the light ones behind them out.
    pub late: Duration,
    /// The clock's reading past which no message executes.
    pub end: Duration,
}

/// See [`TrialBudget::late`].
const LATE_PART: u32 = 4;

/// A message whose turn ends after this part of the time one may take did
/// not merely lack a quick parent: one that fills the write budget takes
/// less. Left pending, it would cost every turn behind a busy parent as much.
const NEARLY: f64 = 0.9;

/// A message that rides last and ran out of time is executed again only in
/// this much more: however slowly the room for it grows, all its attempts
/// together take no more than a few of its last.
const MORE_TIME: f64 = 1.25;

/// Stops a message of a trial once it passes the [`TrialBudget`]. Stopped, a
/// message fails its every later write with [`QuilError::TrialStopped`], so it
/// is rolled back and the messages after it are still measured. Checked
/// between messages and at each write: a proof that verifies for longer is
/// not interrupted.
///
/// A message that rides last ([`Self::riding_last`]) meets little room in
/// every proposal while lighter ones keep coming, so it is judged by its own
/// cost: it executes past what the messages kept leave of the budget until
/// its own ends it or it is done, and is refused then
/// ([`Self::admit_commit`]). What an earlier trial learned of its cost keeps
/// it from being executed again where that does not fit.
pub struct TrialLimit {
    budget: TrialBudget,
    clock: TrialClock,
    /// By position in the trial, the least each message that rides last is
    /// known to cost.
    last: HashMap<usize, TrialMessage>,
    progress: Mutex<Progress>,
}

#[derive(Default)]
struct Progress {
    /// When the current message started, and the reading that ends its turn.
    message: Duration,
    until: Duration,
    /// The writes and bytes of the messages that executed.
    kept: Option<(u64, u64)>,
    messages: Vec<TrialMessage>,
    /// The last message is done: what follows is the frame's own work.
    done: bool,
    /// Hashes of the rows the current message wrote, no more than its budget.
    rows: HashSet<u64>,
    hasher: RandomState,
}

impl TrialLimit {
    pub fn new(budget: TrialBudget, clock: TrialClock) -> Self {
        Self {
            budget,
            clock,
            last: HashMap::new(),
            progress: Default::default(),
        }
    }

    /// The messages at these positions ride last, each known to cost at least
    /// this much: nothing, before a trial stopped it.
    pub fn riding_last(mut self, last: HashMap<usize, TrialMessage>) -> Self {
        self.last = last;
        self
    }

    fn progress(&self) -> std::sync::MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Start the trial's next message, or say why it is not executed.
    pub fn begin_message(&self) -> Result<()> {
        let now = (self.clock)();
        let mut progress = self.progress();
        self.settle(&mut progress, now);
        progress.message = now;
        let late = now.max(self.budget.late);
        progress.until = late + self.budget.end.saturating_sub(late) / LATE_PART;
        progress.rows.clear();
        progress.messages.push(TrialMessage::default());
        self.stop_late(&mut progress, now);
        if let Some(least) = self.last.get(&(progress.messages.len() - 1)) {
            let room = progress.until.saturating_sub(now);
            if self.crowded(progress.kept, least) || room < self.time_to_try(least) {
                if let Some(message) = progress.messages.last_mut() {
                    message.stop.get_or_insert(TrialStop::Turn);
                }
            }
        }
        refusal(&progress)
    }

    /// The time a message of this `least` cost is worth executing again in.
    /// One that has nearly all a message may take is always tried: it is
    /// then done or [`TrialStop::Time`].
    fn time_to_try(&self, least: &TrialMessage) -> Duration {
        least
            .time
            .mul_f64(MORE_TIME)
            .min(self.budget.time.mul_f64(NEARLY))
    }

    /// Whether `message` does not fit beside the writes `kept`.
    fn crowded(&self, kept: Option<(u64, u64)>, message: &TrialMessage) -> bool {
        kept.is_some_and(|(writes, bytes)| {
            writes.saturating_add(message.writes) > self.budget.summed_writes
                || bytes.saturating_add(message.bytes) > self.budget.summed_bytes
        })
    }

    /// The current message's writes are about to stay: refuse them if it is
    /// stopped, whatever its steps made of that, or if they do not fit beside
    /// those kept, which no write of one that rides last was refused for. Its
    /// cost is then known whole. The clock is not read: its last write was
    /// checked against it.
    pub(crate) fn admit_commit(&self) -> Result<()> {
        let mut progress = self.progress();
        if progress.done {
            return Ok(());
        }
        let kept = progress.kept;
        if let Some(message) = progress.messages.last_mut() {
            if self.crowded(kept, message) {
                message.stop.get_or_insert(TrialStop::Turn);
            }
        }
        refusal(&progress)
    }

    /// Refuse the current message once it is stopped.
    pub fn check(&self) -> Result<()> {
        let now = (self.clock)();
        let mut progress = self.progress();
        if progress.done {
            return Ok(());
        }
        self.settle(&mut progress, now);
        self.stop_late(&mut progress, now);
        refusal(&progress)
    }

    /// The current message executed: its writes stay.
    pub fn keep(&self) {
        let mut progress = self.progress();
        if let Some(message) = progress.messages.last().copied() {
            let (writes, bytes) = progress.kept.unwrap_or_default();
            progress.kept = Some((
                writes.saturating_add(message.writes),
                bytes.saturating_add(message.bytes),
            ));
        }
    }

    /// The trial's last message is done. The writes after it are the frame's
    /// own, which no message's stop may refuse: the trial would fail, and
    /// its proposal go out as collected.
    pub fn finish(&self) {
        let now = (self.clock)();
        let mut progress = self.progress();
        self.settle(&mut progress, now);
        progress.done = true;
    }

    /// Stop the current message if its turn has ended or its writes do not
    /// fit beside those kept; for the writes, not one that rides last. Not
    /// for one that is done, which the proposal can carry.
    fn stop_late(&self, progress: &mut Progress, now: Duration) {
        let late = now >= progress.until;
        let kept = progress.kept;
        let at = progress.messages.len().wrapping_sub(1);
        let last = self.last.contains_key(&at);
        if let Some(message) = progress.messages.last_mut() {
            let crowded = !last && self.crowded(kept, message);
            if late && message.time >= self.budget.time.mul_f64(NEARLY) {
                message.stop.get_or_insert(TrialStop::Time);
            } else if late || crowded {
                message.stop.get_or_insert(TrialStop::Turn);
            }
        }
    }

    /// Count a write of `bytes` to `row` that the current message asks for,
    /// or refuse it. A row it wrote before costs nothing more: the delta
    /// holds a row once, and a message that fits alone must not be stopped.
    pub(crate) fn admit_write(&self, row: [&[u8]; 3], bytes: usize) -> Result<()> {
        let mut progress = self.progress();
        if progress.done {
            return Ok(());
        }
        let row = progress.hasher.hash_one(row);
        let new = progress.rows.insert(row);
        if let Some(message) = progress.messages.last_mut().filter(|_| new) {
            message.writes = message.writes.saturating_add(1);
            message.bytes = message
                .bytes
                .saturating_add(bytes as u64)
                .saturating_add(self.budget.write_bytes);
        }
        drop(progress);
        self.check()
    }

    /// Bring the current message's time and stop up to `now`.
    fn settle(&self, progress: &mut Progress, now: Duration) {
        let time = now.saturating_sub(progress.message);
        let Some(message) = progress.messages.last_mut() else {
            return;
        };
        if message.stop.is_some() {
            return;
        }
        message.time = time;
        if message.bytes > self.budget.bytes || message.writes > self.budget.writes {
            message.stop = Some(TrialStop::Writes);
        } else if time >= self.budget.time {
            message.stop = Some(TrialStop::Time);
        }
    }

    /// What each message cost, in the trial's order.
    pub fn messages(&self) -> Vec<TrialMessage> {
        self.progress().messages.clone()
    }
}

/// The current message's stop as an error.
fn refusal(progress: &Progress) -> Result<()> {
    match progress.messages.last().and_then(|message| message.stop) {
        Some(stop) => Err(QuilError::TrialStopped(format!("{stop:?}"))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A limit of 10 s a message and 12 s a trial, the last 2 s in parts, and
    /// its clock in seconds, which reads 100 as the turn starts.
    fn limit() -> (TrialLimit, Arc<Mutex<u64>>) {
        let now = Arc::new(Mutex::new(100));
        let clock = now.clone();
        let budget = TrialBudget {
            bytes: 1000,
            writes: 4,
            write_bytes: 100,
            summed_bytes: 1000,
            summed_writes: 4,
            time: Duration::from_secs(10),
            late: Duration::from_secs(110),
            end: Duration::from_secs(112),
        };
        let limit = TrialLimit::new(
            budget,
            Arc::new(move || Duration::from_secs(*clock.lock().unwrap())),
        );
        (limit, now)
    }

    fn stops(limit: &TrialLimit) -> Vec<Option<TrialStop>> {
        limit.messages().iter().map(|m| m.stop).collect()
    }

    #[test]
    fn a_message_is_stopped_by_its_own_writes_alone() {
        let (limit, _) = limit();
        let write = |row: u8, bytes| limit.admit_write([&[1], &[row], &[2]], bytes);
        limit.begin_message().unwrap();
        write(0, 900).unwrap();
        write(0, 900).expect("REWRITE: a row written again was counted again");
        let stopped = write(1, 0).unwrap_err();
        assert!(
            !matches!(stopped, QuilError::InvalidArgument(_))
                && !stopped.is_execution_unavailable(),
            "STOP-KIND: a step takes {stopped:?} for a refusal, or it ends the trial"
        );
        assert!(write(1, 0).is_err(), "it stays stopped");
        limit.begin_message().unwrap();
        for row in 0..4 {
            write(row, 1).unwrap();
        }
        assert!(write(4, 1).is_err(), "WRITE-COUNT: not counted");
        limit.begin_message().unwrap();
        limit.finish();
        let writes = Some(TrialStop::Writes);
        assert_eq!(stops(&limit), [writes, writes, None]);
        assert_eq!(limit.messages()[0].bytes, 1100);
    }

    #[test]
    fn time_stops_the_message_that_took_it_and_the_turn_those_behind() {
        let (limit, now) = limit();
        limit.begin_message().unwrap();
        *now.lock().unwrap() += 10;
        assert!(limit.check().is_err());
        limit.begin_message().unwrap();
        *now.lock().unwrap() += 2;
        assert!(limit.check().is_err(), "TRIAL-TIME: the trial went on");
        assert!(limit.begin_message().is_err());
        limit.finish();
        let turn = Some(TrialStop::Turn);
        assert_eq!(stops(&limit), [Some(TrialStop::Time), turn, turn]);
        assert_eq!(limit.messages()[0].time, Duration::from_secs(10));
    }

    #[test]
    fn a_message_that_does_not_fit_beside_those_kept_waits_for_its_turn() {
        let (limit, _) = limit();
        let write = |row: u8, bytes| limit.admit_write([&[1], &[row], &[2]], bytes);
        limit.begin_message().unwrap();
        write(0, 500).unwrap();
        limit.keep();
        // Refused for another reason: nothing of it stays.
        limit.begin_message().unwrap();
        write(0, 250).unwrap();
        limit.begin_message().unwrap();
        assert!(write(0, 301).is_err(), "SUMMED: it passes the budget");
        limit.begin_message().unwrap();
        write(0, 300).expect("SUMMED: one behind it fits");
        limit.keep();
        limit.finish();
        assert_eq!(stops(&limit), [None, None, Some(TrialStop::Turn), None]);
    }

    /// [`limit`] with a message that rides last, at the second position.
    fn limit_with_last(least: TrialMessage) -> (TrialLimit, Arc<Mutex<u64>>) {
        let (limit, now) = limit();
        (limit.riding_last(HashMap::from([(1, least)])), now)
    }

    fn keep_one_of(limit: &TrialLimit, bytes: usize) {
        limit.begin_message().unwrap();
        limit.admit_write([&[1], &[0], &[2]], bytes).unwrap();
        limit.admit_commit().unwrap();
        limit.keep();
    }

    #[test]
    fn a_message_riding_last_is_judged_by_its_own_writes() {
        for (own, stop) in [(901, TrialStop::Writes), (500, TrialStop::Turn)] {
            let (limit, _) = limit_with_last(TrialMessage::default());
            keep_one_of(&limit, 500);
            limit.begin_message().unwrap();
            let written = limit.admit_write([&[1], &[1], &[2]], own);
            assert_eq!(
                written.is_err(),
                stop == TrialStop::Writes,
                "OWN-COST: stopped for the writes before it"
            );
            assert!(limit.admit_commit().is_err(), "COMMIT: it was let stay");
            limit.finish();
            assert_eq!(stops(&limit), [None, Some(stop)]);
            assert_eq!(limit.messages()[1].bytes, own as u64 + 100);
        }
        let (limit, _) = limit_with_last(TrialMessage::default());
        keep_one_of(&limit, 500);
        keep_one_of(&limit, 300);
        limit.finish();
        assert_eq!(stops(&limit), [None, None], "one that fits stays");
    }

    /// Alone in the trial, it is past nothing kept.
    #[test]
    fn a_stopped_message_never_commits() {
        let (limit, _) = limit();
        limit.begin_message().unwrap();
        assert!(limit.admit_write([&[1], &[1], &[2]], 1000).is_err());
        assert!(
            limit.admit_commit().is_err(),
            "STOPPED-STAYS: a stopped message's writes were let stay"
        );
    }

    #[test]
    fn a_message_riding_last_is_not_begun_where_its_writes_do_not_fit() {
        for (least, begun) in [((1, 400), true), ((1, 401), false), ((4, 0), false)] {
            let (limit, _) = limit_with_last(TrialMessage {
                writes: least.0,
                bytes: least.1,
                ..Default::default()
            });
            keep_one_of(&limit, 500);
            assert_eq!(limit.begin_message().is_ok(), begun, "LEAST-WRITES");
        }
    }

    /// Its turn ends 10.5 s after the trial starts.
    #[test]
    fn a_message_riding_last_is_begun_again_only_in_more_time() {
        // Seconds the first message takes and the second is known to need.
        for (first, least, begun) in [
            (4, 5, true),
            (4, 6, false),
            // Nearly all a message may take is enough for any.
            (1, 9, true),
            (2, 9, false),
        ] {
            let (limit, now) = limit_with_last(TrialMessage {
                time: Duration::from_secs(least),
                ..Default::default()
            });
            limit.begin_message().unwrap();
            *now.lock().unwrap() += first;
            assert_eq!(
                limit.begin_message().is_ok(),
                begun,
                "LEAST-TIME: {least} s known after {first} s"
            );
            limit.begin_message().expect("one behind it is begun");
        }
    }

    /// Both started behind a parent and were cut at the same reading.
    #[test]
    fn a_message_cut_late_after_nearly_all_of_its_time_took_too_much() {
        for (parent, stop) in [(2, TrialStop::Time), (3, TrialStop::Turn)] {
            let (limit, now) = limit();
            *now.lock().unwrap() += parent;
            limit.begin_message().unwrap();
            *now.lock().unwrap() = 111;
            assert!(limit.check().is_err());
            assert_eq!(stops(&limit), [Some(stop)], "NEARLY: after {parent} s");
        }
    }

    /// Fifteen messages in a row that would take any time they are given.
    #[test]
    fn heavy_messages_leave_time_to_those_behind_them() {
        let (limit, now) = limit();
        let budget = limit.budget;
        let now = Arc::new(Mutex::new(Duration::from_secs(*now.lock().unwrap())));
        let clock = now.clone();
        let limit = TrialLimit::new(budget, Arc::new(move || *clock.lock().unwrap()));
        for heavy in 0..15 {
            let begun = limit.begin_message();
            assert!(begun.is_ok(), "LATE-PART: none left at {heavy}");
            while limit.check().is_ok() {
                *now.lock().unwrap() += Duration::from_millis(1);
            }
        }
        limit.begin_message().expect("LATE-PART: none left");
        *now.lock().unwrap() += Duration::from_millis(2);
        limit.check().expect("LATE-PART: a light one has no time");
        assert!(*now.lock().unwrap() < budget.end);
    }

    #[test]
    fn a_message_done_as_the_trial_ends_is_not_stopped() {
        let (limit, now) = limit();
        limit.begin_message().unwrap();
        *now.lock().unwrap() += 6;
        limit.begin_message().unwrap();
        *now.lock().unwrap() += 7;
        limit.finish();
        assert_eq!(stops(&limit), [None, None], "DONE-LATE: it was stopped");
    }

    #[test]
    fn the_last_message_is_stopped_for_time_once_done() {
        let (limit, now) = limit();
        limit.begin_message().unwrap();
        *now.lock().unwrap() += 11;
        limit.finish();
        assert_eq!(
            stops(&limit),
            [Some(TrialStop::Time)],
            "LAST-TIME: it was not stopped"
        );
    }

    #[test]
    fn the_writes_after_the_last_message_are_not_its_own() {
        let (limit, _) = limit();
        limit.begin_message().unwrap();
        assert!(limit.admit_write([&[1], &[1], &[2]], 1000).is_err());
        let stopped = limit.messages();
        limit.finish();
        limit
            .admit_write([&[1], &[2], &[2]], 1000)
            .expect("FRAME-WRITE: the frame's own write was refused");
        assert_eq!(limit.messages(), stopped);
    }
}
