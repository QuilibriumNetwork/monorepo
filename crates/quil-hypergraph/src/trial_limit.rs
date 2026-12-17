//! What one message may cost a GLOBAL leader's trial of its own proposal.
//!
//! Only the leader's choice of what to propose rests on it. A CRDT has one
//! while such a trial executes on it ([`HypergraphCrdt::limit_trial`]) and
//! never otherwise: members, replay and finalization execute a frame whole,
//! however long it takes.
//!
//! [`HypergraphCrdt::limit_trial`]: crate::HypergraphCrdt::limit_trial

use std::collections::HashSet;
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
    /// The trial's time ended before it did, for what the messages before it
    /// had taken.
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

/// What one message may cost.
#[derive(Clone, Copy, Debug)]
pub struct TrialBudget {
    pub bytes: u64,
    pub writes: u64,
    /// Delta bytes a write costs besides its id and value.
    pub write_bytes: u64,
    pub time: Duration,
    /// For the trial: no message executes past it.
    pub trial_time: Duration,
}

/// Stops a message of a trial once it passes the [`TrialBudget`]. Stopped, a
/// message fails its every later write, so it is refused and rolled back
/// like any other and the messages after it are still measured. Checked
/// between messages and at each write: a proof that verifies for longer is
/// not interrupted.
pub struct TrialLimit {
    budget: TrialBudget,
    clock: TrialClock,
    progress: Mutex<Progress>,
}

#[derive(Default)]
struct Progress {
    /// When the trial's first message started, and its current one.
    trial: Option<Duration>,
    message: Duration,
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
            progress: Default::default(),
        }
    }

    fn progress(&self) -> std::sync::MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Start the trial's next message, or say why it is not executed.
    pub fn begin_message(&self) -> Result<()> {
        let now = (self.clock)();
        let mut progress = self.progress();
        self.settle(&mut progress, now);
        progress.trial.get_or_insert(now);
        progress.message = now;
        progress.rows.clear();
        progress.messages.push(TrialMessage::default());
        self.stop_late(&mut progress, now);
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

    /// The trial's last message is done. The writes after it are the frame's
    /// own, which no message's stop may refuse: the trial would fail, and
    /// its proposal go out as collected.
    pub fn finish(&self) {
        let now = (self.clock)();
        let mut progress = self.progress();
        self.settle(&mut progress, now);
        progress.done = true;
    }

    /// Stop the current message if the trial's time has ended. Not for one
    /// that is done, which the proposal can carry.
    fn stop_late(&self, progress: &mut Progress, now: Duration) {
        let trial = now.saturating_sub(progress.trial.unwrap_or(now));
        if let Some(message) = progress.messages.last_mut() {
            if trial >= self.budget.trial_time {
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

/// The current message's stop as an error. Not "unavailable", which would
/// end the whole trial.
fn refusal(progress: &Progress) -> Result<()> {
    match progress.messages.last().and_then(|message| message.stop) {
        Some(stop) => Err(QuilError::InvalidArgument(format!(
            "stopped in this leader's trial: {stop:?}"
        ))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A limit of 10 s a message and 12 s a trial, and its clock in seconds.
    fn limit() -> (TrialLimit, Arc<Mutex<u64>>) {
        let now = Arc::new(Mutex::new(100));
        let clock = now.clone();
        let budget = TrialBudget {
            bytes: 1000,
            writes: 4,
            write_bytes: 100,
            time: Duration::from_secs(10),
            trial_time: Duration::from_secs(12),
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
        assert!(!stopped.is_execution_unavailable());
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
