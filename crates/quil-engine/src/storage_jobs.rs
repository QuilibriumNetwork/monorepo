//! The background jobs of hash storage proofs (decided 2026-10-26): each
//! seat's snapshot captures and encodes, its parts of the member's epoch
//! proof, and the node's epoch proofs.
//!
//! A job runs in a lane, after the jobs queued in that lane before it: a
//! seat's shard, whose jobs run one at a time as a standalone worker runs its
//! own, or the node's epoch proofs ([`EPOCH_PROOF_LANE`]). Lanes run side by
//! side, bounded by memory and cores: before its heavy work a job reserves
//! what it holds at its peak ([`reserve`]), and reservations are granted
//! smallest first, each once it fits in the jobs' share of the memory
//! available to the node ([`MEMORY_SHARE_PERCENT`]) and a core is free of
//! them. A node with the memory encodes every seat at once; one without
//! encodes as many as fit, then the next as each finishes. Work due now
//! alone may exceed the share on platforms without strict admission; macOS
//! requires urgent work and verifier children to fit too. Work done ahead
//! ([`reserve_ahead`]) runs, alone too, only within the jobs' share of what
//! is available ([`Admission::fits`]): admitted alone whatever its size, a
//! leaf labelled ahead reserving 8.0 GB started on a 16 GB host with 0.54 GB
//! available and held its resident memory at 13.1 to 13.5 GB, the host
//! almost unresponsive (2026-11-03). One that does not fit lets later ones
//! that do pass it, a bounded number of times ([`PASS_LIMIT`],
//! [`PASS_WINDOW`]): a large leaf labelled ahead at the head of the queue
//! kept smaller ones that fit waiting for an hour while one job held memory
//! (2026-10-29). A job whose work's window passes while it waits leaves the
//! queue ([`reserve_until`]).
//!
//! Labelling a leaf is one chain of hashes, a core's work for about 80
//! minutes per GiB. With one job at a time for the whole node, a node's
//! later seats missed their renewal's grace. Taken in the order asked, one
//! large leaf held a node's only free core past every other seat's grace
//! (2026-10-28: a leaf of 30 million nodes labelled for 75 minutes of a
//! 54-minute grace); smallest first, the seats with small leaves register.
//!
//! Work done ahead of when it is needed ([`reserve_ahead`]) gives its memory
//! back while more urgent work waits for memory that it holds
//! ([`Reservation::yield_requested`], looked at every few milliseconds of its
//! labelling): a renewal's snapshot waited 40 minutes behind one leaf
//! labelled ahead (2026-10-28). Only as much of it as that work lacks is
//! asked to, the least advanced first: asking all of it whenever any work due
//! now waited gave up 13 leaves' labelling, about 7,800 core-seconds, for
//! epoch proof parts of a few GB each (2026-11-01). Work ahead waits in its
//! own order ([`AheadOrder`]): leaves that cannot be labelled within their
//! renewal's grace first, a seat's together, those of seats needing fewer
//! first, so the memory finishes whole seats; leaves that can fill what is
//! left, and give it back to those. Work that gave its memory back asks for
//! it again at once, in its place, and starts again as soon as it fits:
//! waiting instead until no work due now had held memory for a minute, it
//! waited through every seat's snapshot while the memory was there
//! (2026-11-01).
//!
//! At most [`ahead_jobs_for`] leaves are labelled ahead at once, whatever
//! the memory lets at a moment: one per four of the node's CPUs, and as
//! many of the largest leaves' reservations as the jobs' share of its memory
//! holds beside one such leaf labelled now, never fewer than [`AHEAD_JOBS`]:
//! four of about 4.5 GB each held 17.9 GB of a 32 GB node's 20.5 GB
//! (2026-11-01), and at two, a node of 55 seats registers no more leaves of
//! 30 million nodes than one of 15 (3 an epoch), where without the cap such
//! nodes registered 11 to 49 (2026-11-03). Sized by 16 GiB a leaf, three
//! times what one holds, a 16-thread node of 31 GiB kept two and gave up 8
//! of its 10 seats of such leaves in an epoch (2026-11-06). Persistent
//! sectors, for epochs where persistent storage holds, run ahead on every
//! slot the memory admits, beside those leaves. While a renewal's leaf is
//! labelled now ([`Reservation::labelling_now`]), only [`ahead_beside_due`]
//! go on beside it; the others pause, keeping their memory and layers, and go
//! on once it ends ([`Reservation::wait_while_paused`]): beside three or four
//! leaves labelled ahead, a 16-thread node's renewal leaf ran at under 70% of
//! its estimated pace and missed its grace, where three leaves at a time ran
//! at 85 to 94% (2026-11-01).
//!
//! A node's processes on one host (a master and its standalone workers)
//! admit their jobs together ([`install_host_ledger`],
//! [`crate::storage_ledger`]): each counts what the others' reservations
//! hold against the jobs' share, what their settlements hold against the
//! headroom beside it and the others' leaves labelled ahead against
//! [`ahead_jobs_for`]; work due now waiting in one asks the others'
//! labelling ahead to give its memory back and start no more; and one
//! process at a time runs work due now beyond the share alone. Each
//! process admitting its own, several could hold the share of the host's
//! memory, label leaves ahead up to the cap and run work due now beyond
//! the share at once: a process sees another's jobs only once they have
//! allocated. One process at a time decides ([`Admission::grant_turn`]):
//! two asking in the same instant each read no record of the other, and
//! both took the share.
//!
//! A stopping node stops its jobs ([`shut_down`]) before it exits: they use
//! its stores, which exit tears down under a thread still using them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use quil_crypto::storage_hash::Kernel;
use quil_crypto::storage_proof::{BatchId, Labeller};
use quil_types::error::{QuilError, Result};
use tracing::{info, warn};

use crate::storage_ledger::HostLedger;
use quil_execution::manager::FrameCheck;

#[cfg(any(target_os = "macos", test))]
mod macos_memory;

mod memory_use;

#[cfg(test)]
mod epoch_memory_tests;

#[cfg(test)]
mod frame_verifier_tests;
#[cfg(test)]
pub(crate) use frame_verifier_tests::VerifierLines;

#[cfg(test)]
mod due_near_tests;

#[cfg(test)]
mod behind_due_tests;

#[cfg(test)]
mod settlement_sum_tests;

#[cfg(test)]
mod settlement_expiry_tests;

/// The lane of the node's epoch proofs (`storage_epoch_batch`).
pub const EPOCH_PROOF_LANE: &[u8] = b"epoch proofs";

/// The label of a seat's settlement part, prepared in a lane of its own.
pub const SETTLEMENT_PART: &str = "settlement part";

/// Memory one proof verifier child is given: the largest resident size
/// recorded for a depth-32 child (2.73 GB) plus margin. A Mac reserves it
/// per check from the job admission, and its worker count leaves room for
/// one beside the node's seats ([`crate::worker_count`]).
pub const VERIFIER_RESERVE_BYTES: u64 = 3 << 30;

/// Memory a Mac's admission leaves to the system beyond wired memory, by
/// physical size: 1/32 of it, from 256 MiB to 1 GiB. The worker count
/// leaves it too ([`crate::worker_count`]).
pub fn memory_floor(total: u64) -> u64 {
    (total / 32).clamp(256 << 20, 1 << 30)
}

/// Percent of the memory available to the node the jobs may hold together;
/// the rest is headroom for the node and for the estimates' error.
pub const MEMORY_SHARE_PERCENT: u64 = 75;

/// Leaves labelled ahead at once ([`reserve_ahead`]) on the smallest node,
/// whatever the memory lets; more on a larger one ([`ahead_jobs_for`]). Each
/// takes a core and about 152 bytes a node, 4.9 GB for a leaf of 32 million
/// nodes. One asking beyond them waits in its order and starts once one of
/// them ends: labelled, given back to more urgent work, or given up at its
/// epoch's snapshot frame (`crate::storage_labels`). Work ahead for an epoch
/// where persistent storage holds is not counted against them and may take
/// every slot ([`ahead_in_parallel`]).
pub const AHEAD_JOBS: usize = 2;

/// CPUs of the node per leaf labelled ahead ([`ahead_jobs_for`]): a quarter
/// of its threads at most, half its cores where each has two, the rest left
/// to its workers and to leaves labelled now.
const AHEAD_JOB_CPUS: usize = 4;

/// Nodes of the leaf [`ahead_jobs_for`] sizes a node's memory by: the
/// largest leaves mainnet nodes label ahead, measured at 32,339,852 nodes
/// (2026-11-01; 13 of a 15-seat node's 18 leaves on 2026-11-06).
const AHEAD_JOB_NODES: u64 = 32_339_852;

/// The leaves a node of `cpus` CPUs and `memory` bytes labels ahead at once:
/// one per [`AHEAD_JOB_CPUS`] CPUs, and as many leaves of
/// [`AHEAD_JOB_NODES`] as the jobs' share of the memory
/// ([`MEMORY_SHARE_PERCENT`]) holds at the bytes labelling one ahead
/// reserves (`crate::storage_labels::label_ahead_bytes`, 5.4 GB) beside one
/// labelled now (`crate::storage_snapshot::encoding_bytes`, 8.0 GB); never
/// fewer than [`AHEAD_JOBS`]. The memory available at a moment still bounds
/// them (`Admission::fits`).
pub fn ahead_jobs_for(cpus: usize, memory: u64) -> usize {
    let share = u128::from(memory) * u128::from(MEMORY_SHARE_PERCENT) / 100;
    let now = u128::from(crate::storage_snapshot::encoding_bytes(AHEAD_JOB_NODES));
    let each = u128::from(crate::storage_labels::label_ahead_bytes(AHEAD_JOB_NODES)).max(1);
    let by_memory = usize::try_from(share.saturating_sub(now) / each).unwrap_or(usize::MAX);
    (cpus / AHEAD_JOB_CPUS).min(by_memory).max(AHEAD_JOBS)
}

/// Leaves labelled ahead that go on beside a leaf labelled now on the
/// smallest node ([`ahead_beside_due`]).
pub const AHEAD_JOBS_BESIDE_DUE: usize = 1;

/// Of `ahead_jobs` leaves labelled ahead ([`ahead_jobs_for`]), those that go
/// on while a renewal's leaf is labelled now
/// ([`Reservation::labelling_now`]): the most urgent, then the most advanced.
/// The others pause until no leaf is labelled now
/// ([`Reservation::wait_while_paused`]), at the latest at the renewal's
/// grace frame, where its snapshot stops. With none, a leaf of 32 million
/// nodes could not be labelled ahead in what the window has left after a
/// grace; half of them, and at least [`AHEAD_JOBS_BESIDE_DUE`], keep such
/// leaves going and leave the cores to what is due.
pub fn ahead_beside_due(ahead_jobs: usize) -> usize {
    (ahead_jobs / 2).max(AHEAD_JOBS_BESIDE_DUE)
}

/// How often labelling ahead that pauses ([`Reservation::wait_while_paused`])
/// looks whether its work is still of use, besides whenever a reservation
/// changes.
const PAUSE_RECHECK: Duration = Duration::from_secs(1);

/// How often a reservation that does not fit looks at the memory again,
/// besides whenever another one changes.
const RECHECK: Duration = Duration::from_secs(5);

/// How long one look at the memory beside the reservations held bounds the
/// jobs' share ([`Admission`]). A reservation granted a moment ago has
/// allocated nothing yet, so what is available just after it still holds
/// its memory: the look taken before it bounds the next ones until it has
/// allocated (a leaf's read took about three minutes to, 2026-10-28). Five
/// minutes also hold the node's own peaks, its periodic prover-tree pull
/// among them.
const LOOK_WINDOW: Duration = Duration::from_secs(300);

/// How often later reservations that fit may pass one that does not before
/// none may ([`Admission::admit_waiting`]): it then holds its place until it
/// fits, at the latest once the jobs holding memory end and it runs alone.
/// Each pass is a job that ends within its own run, so the one passed waits
/// at most for those granted before the bound, not for every job asked after
/// it.
const PASS_LIMIT: u32 = 8;

/// How long after a reservation was first passed later ones may still pass
/// it ([`PASS_LIMIT`]): a few small jobs a while apart do not keep a large
/// one waiting for hours.
const PASS_WINDOW: Duration = Duration::from_secs(600);

/// How long work ahead may stay held back for memory before a warning says
/// so, and how often at most it repeats ([`Admission::fits`]): a storage
/// epoch at the ideal frame time, after which the epoch's snapshots have
/// labelled their leaves themselves.
const AHEAD_HELD_BACK_WARN: Duration = Duration::from_millis(
    quil_types::consensus::EPOCH_LENGTH_FRAMES * quil_types::consensus::IDEAL_FRAME_TIME_MS,
);

/// How long a pass waits for its turn to decide
/// ([`crate::storage_ledger::HostLedger::grant_turn`]). A turn lasts about a
/// millisecond: reading the records, a look at the memory, writing a record.
/// This is the most it holds the admission's own lock for one; past it the
/// pass is put off to the next one ([`RECHECK`]).
const GRANT_WAIT: Duration = Duration::from_millis(100);

/// How long another process may keep the turn before this one decides
/// without it ([`Admission::grant_turn`]): the turn of a process stopped or
/// stuck on its disk must not stop the host's storage jobs. Deciding without
/// it risks only what the turn prevents, two grants in one instant.
const GRANT_PATIENCE: Duration = Duration::from_secs(30);

type Job = Box<dyn FnOnce() + Send>;

/// A lane's running job and the jobs queued behind it, by label.
struct Lane {
    running: &'static str,
    queued: VecDeque<(&'static str, Job)>,
}

/// The node's lanes ([`spawn`]), and whether it is stopping ([`shut_down`]).
#[derive(Default)]
struct Jobs {
    lanes: Mutex<HashMap<Vec<u8>, Lane>>,
    /// Notified whenever a lane empties.
    idle: Condvar,
    stopping: AtomicBool,
    /// Whether a job not started for the stop has been logged.
    refused: AtomicBool,
    waits: Mutex<Waits>,
}

/// How often a job that keeps waiting ([`QuilError::StorageWaiting`]) logs
/// that it still waits, after the line of its first wait.
const WAIT_REPEAT: Duration = Duration::from_secs(30 * 60);

/// A job's waits in a row ([`Waits`]).
struct JobWait {
    /// The epoch its job works for, if any: its wait ends with it.
    epoch: Option<u64>,
    /// What its last wait was for.
    why: String,
    /// Whether it is left for its epoch's renewal to read ([`leave_wait`]).
    left: bool,
    since: Instant,
    logged: Instant,
    tries: u64,
}

/// A job's lane and label ([`Waits`]).
type WaitKey = (Vec<u8>, &'static str);

/// Jobs that end waiting ([`QuilError::StorageWaiting`]), by lane and
/// label: each logs its first wait, then at most once per [`WAIT_REPEAT`],
/// and its end (2026-11-19: a seat whose sector GLOBAL had not certified
/// logged a failure warn at each retry, once a minute). An entry lasts
/// until what it waits on is there ([`wait_over`]) or its job of that
/// epoch next ends otherwise, until its epoch's renewal reads it
/// ([`take_wait`]), or until GLOBAL is past its epoch: at most one per
/// lane and label. Jobs of other epochs ending do not end it (2026-11-19:
/// labels ahead, of later epochs, ended about 8,300 times an hour on a
/// node and so ended each seat's wait within a second).
#[derive(Default)]
struct Waits(HashMap<WaitKey, JobWait>);

/// The line a job's wait or end logs ([`Waits`]).
#[derive(Debug, PartialEq)]
enum WaitLine {
    Start,
    Still { tries: u64, seconds: u64 },
    End { tries: u64, seconds: u64 },
}

impl Waits {
    /// Drop the waits of epochs before `epoch`, that of the latest GLOBAL
    /// frame ([`Jobs::waits`]): they ended with them.
    fn epoch_under_way(&mut self, epoch: Option<u64>) {
        if let Some(epoch) = epoch {
            self.0
                .retain(|_, waiting| waiting.epoch.is_none_or(|since| since >= epoch));
        }
    }

    /// One more wait of `key`, for `epoch`, on `why`, at `now`: the line it
    /// logs, if any.
    fn waited(
        &mut self,
        key: WaitKey,
        epoch: Option<u64>,
        why: &str,
        now: Instant,
    ) -> Option<WaitLine> {
        let Some(waiting) = self
            .0
            .get_mut(&key)
            .filter(|waiting| waiting.epoch == epoch)
        else {
            self.0.insert(
                key,
                JobWait {
                    epoch,
                    why: why.to_owned(),
                    left: false,
                    since: now,
                    logged: now,
                    tries: 1,
                },
            );
            return Some(WaitLine::Start);
        };
        why.clone_into(&mut waiting.why);
        waiting.tries = waiting.tries.saturating_add(1);
        if now.saturating_duration_since(waiting.logged) < WAIT_REPEAT {
            return None;
        }
        waiting.logged = now;
        Some(WaitLine::Still {
            tries: waiting.tries,
            seconds: now.saturating_duration_since(waiting.since).as_secs(),
        })
    }

    /// `key`, for `epoch`, waits no more, at `now`: its end, if it waited
    /// in that epoch and its wait is not left for its renewal.
    fn ended(&mut self, key: &WaitKey, epoch: Option<u64>, now: Instant) -> Option<WaitLine> {
        self.0
            .get(key)
            .filter(|waiting| waiting.epoch == epoch && !waiting.left)?;
        let waiting = self.0.remove(key)?;
        Some(WaitLine::End {
            tries: waiting.tries,
            seconds: now.saturating_duration_since(waiting.since).as_secs(),
        })
    }

    /// Leave `key`'s wait for `epoch` to its renewal ([`leave_wait`]).
    fn leave(&mut self, key: &WaitKey, epoch: Option<u64>) {
        if let Some(waiting) = self.0.get_mut(key).filter(|waiting| waiting.epoch == epoch) {
            waiting.left = true;
        }
    }

    /// What a job of `lane` waits on for `epoch`, its entry dropped.
    fn take(&mut self, lane: &[u8], epoch: u64) -> Option<String> {
        let key = self
            .0
            .iter()
            .find(|((of, _), waiting)| of == lane && waiting.epoch == Some(epoch))
            .map(|(key, _)| key.clone())?;
        self.0.remove(&key).map(|waiting| waiting.why)
    }
}

/// What a job of `lane` waited on last for `epoch`, if it still waits
/// ([`QuilError::StorageWaiting`]): a renewal without its storage
/// registration names it as its reason. Its wait ends here.
pub fn take_wait(lane: &[u8], epoch: u64) -> Option<String> {
    jobs().waits().take(lane, epoch)
}

/// The job `label` of `lane`, for `epoch`, running, has what its wait was
/// for (a seat's sectors certified, its slots held): its wait's end is
/// logged now, not when the job ends, and its renewal reads none
/// ([`take_wait`]).
pub fn wait_over(lane: &[u8], label: &'static str, epoch: u64) {
    let key = (lane.to_vec(), label);
    let wait = jobs().waits().ended(&key, Some(epoch), Instant::now());
    if let Some(WaitLine::End { tries, seconds }) = wait {
        log_wait_end(label, &hex::encode(lane), Some(epoch), tries, seconds);
    }
}

/// The job `label` of `lane`, for `epoch`, running, stops at its renewal's
/// grace frame without what its wait was for: its wait is left for that
/// renewal to read ([`take_wait`]), not ended with the job.
pub fn leave_wait(lane: &[u8], label: &'static str, epoch: u64) {
    jobs().waits().leave(&(lane.to_vec(), label), Some(epoch));
}

/// Log that the job `label` of the lane `shown` waits no more ([`Waits`]).
fn log_wait_end(label: &'static str, shown: &str, epoch: Option<u64>, tries: u64, seconds: u64) {
    info!(
        label,
        lane = %shown,
        epoch,
        tries,
        waited_seconds = seconds,
        "storage job waits no more (tries: its waits in a row); its outcome follows"
    );
}

fn jobs() -> &'static Jobs {
    static JOBS: OnceLock<Jobs> = OnceLock::new();
    JOBS.get_or_init(Default::default)
}

/// The job a lane's thread runs ([`Jobs::spawn`]): what its reservation's
/// wait for memory names.
#[derive(Clone)]
struct JobName {
    lane: String,
    label: &'static str,
    epoch: Option<u64>,
    /// The seal it prepares ([`name_seal`]).
    seal: Option<SealName>,
    /// Whether a wait of the job was warned to have ended with its window
    /// ([`Admission::reserve_in_window`]): its leaf threads, which share
    /// this, wait side by side and all end at once.
    wait_ended: Arc<AtomicBool>,
}

/// A seat's seal a job prepares: its filter, shown too, and the epoch its
/// registration is for, as the seal's line keys it ([`crate::seal_report`]).
#[derive(Clone)]
struct SealName {
    filter: Vec<u8>,
    shown: String,
    epoch: u64,
}

/// This thread's job prepares the seal of `filter`'s registration of
/// `epoch` until the guard drops: its reservations' waits for memory name
/// the seal and are noted for its line ([`crate::seal_report`]), on the
/// job's leaf threads too ([`for_each_parallel`]).
pub fn name_seal(filter: &[u8], epoch: u64) -> impl Drop {
    let seal = SealName {
        filter: filter.to_vec(),
        shown: hex::encode(filter),
        epoch,
    };
    let name = match job_name() {
        Some(name) => JobName {
            seal: Some(seal),
            ..name
        },
        None => JobName {
            lane: seal.shown.clone(),
            label: "seal",
            epoch: None,
            seal: Some(seal),
            wait_ended: Arc::default(),
        },
    };
    name_job(Some(name))
}

thread_local! {
    static JOB_NAME: std::cell::RefCell<Option<JobName>> = const { std::cell::RefCell::new(None) };
}

/// The job this thread runs, if a lane's ([`JobName`]).
fn job_name() -> Option<JobName> {
    JOB_NAME.with(|name| name.borrow().clone())
}

/// Name the job this thread runs as `name` until the guard drops, which
/// restores the name before it.
fn name_job(name: Option<JobName>) -> impl Drop {
    struct Restore(Option<JobName>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let before = self.0.take();
            JOB_NAME.with(|name| *name.borrow_mut() = before);
        }
    }
    Restore(JOB_NAME.with(|current| current.replace(name)))
}

/// Run `job` in `lane`, after the jobs queued there before it, on a thread
/// the lane keeps while it has jobs. A job that fails or panics is logged;
/// its caller asks again when it next needs it. Once the node is stopping
/// ([`shut_down`]) the job is dropped.
pub fn spawn(lane: &[u8], label: &'static str, job: impl FnOnce() -> Result<()> + Send + 'static) {
    jobs().spawn(lane, label, None, true, job)
}

/// [`spawn_in_epoch`] a settlement part of `epoch` ([`SETTLEMENT_PART`]);
/// `held` is whether its caller holds the part back after a failure on a
/// replica the store does not hold (sent alone), else it was announced on
/// its first attempt; the failure's line says which
/// ([`missing_replica_next`]).
pub fn spawn_settlement(
    lane: &[u8],
    epoch: u64,
    held: bool,
    job: impl FnOnce() -> Result<()> + Send + 'static,
) {
    jobs().spawn(lane, SETTLEMENT_PART, Some(epoch), held, job)
}

/// What follows a settlement part's failure on a replica its worker's store
/// does not hold, as its lines say it: no attempt prepares it again until
/// the store changes or its window closes. `held`: the part was sent alone,
/// which its caller holds back; else it was announced, on its first attempt
/// only, and every later attempt goes alone and is held.
pub fn missing_replica_next(held: bool) -> &'static str {
    if held {
        "held until the store changes or its window closes"
    } else {
        "its next attempt goes alone and is held until the store changes or its window closes"
    }
}

/// [`spawn`], for `epoch`: the job's waits end with it ([`take_wait`]).
pub fn spawn_in_epoch(
    lane: &[u8],
    label: &'static str,
    epoch: Option<u64>,
    job: impl FnOnce() -> Result<()> + Send + 'static,
) {
    jobs().spawn(lane, label, epoch, true, job)
}

/// Stop the jobs before the process exits: drop the queued ones and any
/// spawned later, and wait up to `grace` for the running ones to end (one
/// working through a seat's leaves stops at the next, [`for_each_parallel`]).
/// Returns the labels of the jobs still running, one per lane.
pub fn shut_down(grace: Duration) -> Vec<&'static str> {
    jobs().shut_down(grace)
}

/// Whether the node is stopping its jobs ([`shut_down`]): long work looks
/// at it to end early.
pub fn stopping() -> bool {
    jobs().stopping()
}

/// Exit the process with `code` at once, skipping the exit handlers and
/// static destructors: RocksDB's, run under a thread still using a store
/// (a storage job, say), abort the process. The stores replay their
/// write-ahead log at the next start. Flush the logs first.
pub fn exit_now(code: i32) -> ! {
    #[cfg(unix)]
    unsafe {
        libc::_exit(code);
    }
    #[cfg(not(unix))]
    std::process::exit(code);
}

impl Jobs {
    fn lanes(&self) -> MutexGuard<'_, HashMap<Vec<u8>, Lane>> {
        self.lanes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// The waits, those of epochs GLOBAL is past dropped: the epoch under
    /// way is that of the latest GLOBAL frame
    /// ([`crate::storage_snapshot::global_frame`]), never that of a job
    /// ending, as jobs of several epochs run side by side.
    fn waits(&self) -> MutexGuard<'_, Waits> {
        let mut waits = self.waits.lock().unwrap_or_else(PoisonError::into_inner);
        waits.epoch_under_way(
            crate::storage_snapshot::global_frame().map(quil_types::consensus::epoch_for_frame),
        );
        waits
    }

    /// Log how the job `label` of `key`, for `epoch`, shown as `shown`,
    /// ended ([`spawn`]): a failure warns; a stop or a wait
    /// ([`QuilError::StorageWaiting`], bounded by [`Waits`]) is logged at
    /// info.
    fn job_ended(
        &self,
        key: WaitKey,
        epoch: Option<u64>,
        label: &'static str,
        held: bool,
        shown: &str,
        started: Instant,
        result: Result<()>,
    ) {
        let wait = match &result {
            Err(QuilError::StorageWaiting(why)) => {
                self.waits().waited(key, epoch, why, Instant::now())
            }
            _ => self.waits().ended(&key, epoch, Instant::now()),
        };
        if let Some(WaitLine::End { tries, seconds }) = wait {
            log_wait_end(label, shown, epoch, tries, seconds);
        }
        match result {
            Ok(()) => info!(
                label,
                lane = %shown,
                seconds = started.elapsed().as_secs_f64(),
                "storage snapshot job done"
            ),
            Err(error) if self.stopping() => {
                info!(label, lane = %shown, %error, "storage snapshot job stopped with the node")
            }
            // Work ahead that gave its memory back to more urgent work
            // ([`Reservation::named_stop`]): an expected wait, not a
            // failure (2026-11-08: logged as one at each renewal's
            // snapshot during sector warmup).
            Err(QuilError::StorageWorkStopped(stopped)) => info!(
                label,
                lane = %shown,
                %stopped,
                seconds = started.elapsed().as_secs_f64(),
                scope = "local",
                "storage job ahead stopped to give its memory back to more urgent work; \
                 when next asked it goes on from what it kept, as `stopped` says, or starts \
                 again where it kept nothing: an expected wait"
            ),
            Err(QuilError::StorageWaiting(why)) => match wait {
                Some(WaitLine::Start) => info!(
                    label,
                    lane = %shown,
                    epoch,
                    %why,
                    scope = "local",
                    "storage job waits for what this node cannot hurry (GLOBAL certifying a \
                     sector, or a sector initialization slot freeing): an expected wait, not \
                     a failure; it is tried again when next asked, and logged again every \
                     30 minutes it still waits and when it ends"
                ),
                Some(WaitLine::Still { tries, seconds }) => info!(
                    label,
                    lane = %shown,
                    epoch,
                    %why,
                    tries,
                    waited_seconds = seconds,
                    "storage job still waits (tries: its waits in a row): an expected wait"
                ),
                _ => {}
            },
            // Warned once by its seat's line
            // (`storage_snapshot::note_settlement_outcome`); what follows
            // is [`missing_replica_next`]'s.
            Err(error)
                if label == SETTLEMENT_PART
                    && crate::storage_snapshot::is_missing_replica(&error) =>
            {
                let next = missing_replica_next(held);
                info!(label, lane = %shown, %error, held,
                    "storage settlement part failed on a replica this worker's store does not hold; {next}")
            }
            Err(error) => {
                warn!(label, lane = %shown, %error, "storage snapshot job failed; it is tried again when next needed")
            }
        }
    }

    fn spawn(
        &'static self,
        lane: &[u8],
        label: &'static str,
        epoch: Option<u64>,
        held: bool,
        job: impl FnOnce() -> Result<()> + Send + 'static,
    ) {
        let shown = hex::encode(lane);
        let key = (lane.to_vec(), label);
        let stable = quil_types::consensus::stable_replica_key_epoch_thread_override();
        let persistent = quil_types::consensus::persistent_storage_epoch_thread_override();
        let profile = quil_types::consensus::storage_seal_profile_thread_override();
        let minimum = quil_types::consensus::min_sector_nodes_thread_override();
        let job: Job = Box::new(move || {
            struct Overrides(
                Option<u64>,
                Option<u64>,
                Option<quil_types::consensus::StorageSealProfile>,
                Option<u64>,
            );
            impl Drop for Overrides {
                fn drop(&mut self) {
                    quil_types::consensus::set_stable_replica_key_epoch_for_thread(self.0);
                    quil_types::consensus::set_persistent_storage_epoch_for_thread(self.1);
                    quil_types::consensus::set_storage_seal_profile_for_thread(self.2);
                    quil_types::consensus::set_min_sector_nodes_for_thread(self.3);
                }
            }
            let _restore = Overrides(
                quil_types::consensus::stable_replica_key_epoch_thread_override(),
                quil_types::consensus::persistent_storage_epoch_thread_override(),
                quil_types::consensus::storage_seal_profile_thread_override(),
                quil_types::consensus::min_sector_nodes_thread_override(),
            );
            quil_types::consensus::set_stable_replica_key_epoch_for_thread(stable);
            quil_types::consensus::set_persistent_storage_epoch_for_thread(persistent);
            quil_types::consensus::set_storage_seal_profile_for_thread(profile);
            quil_types::consensus::set_min_sector_nodes_for_thread(minimum);
            let _named = name_job(Some(JobName {
                lane: shown.clone(),
                label,
                epoch,
                seal: None,
                wait_ended: Arc::default(),
            }));
            let started = Instant::now();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job))
                .unwrap_or_else(|_| Err(QuilError::Internal("the job panicked".into())));
            self.job_ended(key, epoch, label, held, &shown, started, result);
        });
        {
            let mut lanes = self.lanes();
            // Under the lock: the stop empties the queues under it.
            if self.stopping() {
                drop(lanes);
                if !self.refused.swap(true, Ordering::SeqCst) {
                    info!(label, lane = %hex::encode(lane), "storage job not started: the node is stopping; later ones are not either");
                }
                return;
            }
            if let Some(entry) = lanes.get_mut(lane) {
                entry.queued.push_back((label, job));
                return;
            }
            let entry = Lane {
                running: label,
                queued: VecDeque::new(),
            };
            lanes.insert(lane.to_vec(), entry);
        }
        let owned = lane.to_vec();
        if let Err(error) = std::thread::Builder::new()
            .name("storage-jobs".into())
            .spawn(move || {
                on_process_cpus();
                self.run_lane(owned, job)
            })
        {
            self.lanes().remove(lane);
            self.idle.notify_all();
            warn!(label, lane = %hex::encode(lane), %error, "storage job thread not started; the lane's jobs are dropped");
        }
    }

    /// Run `first`, then the lane's queued jobs in order, until none is left
    /// or the node is stopping.
    fn run_lane(&self, lane: Vec<u8>, first: Job) {
        let mut next = Some(first);
        while let Some(job) = next {
            job();
            let mut lanes = self.lanes();
            // A stopping node takes no queued job.
            let entry = lanes.get_mut(&lane).filter(|_| !self.stopping());
            next = entry.and_then(|entry| {
                let (label, job) = entry.queued.pop_front()?;
                entry.running = label;
                Some(job)
            });
            if next.is_none() {
                lanes.remove(&lane);
                self.idle.notify_all();
            }
        }
    }

    /// [`shut_down`].
    fn shut_down(&self, grace: Duration) -> Vec<&'static str> {
        let started = Instant::now();
        let deadline = started + grace;
        self.stopping.store(true, Ordering::SeqCst);
        let (running, queued) = {
            let mut lanes = self.lanes();
            let queued: Vec<(&'static str, Job)> = lanes
                .values_mut()
                .flat_map(|lane| std::mem::take(&mut lane.queued))
                .collect();
            (lanes.len(), queued)
        };
        // Dropped here, not under the lock: a job's store may close as it
        // drops.
        let dropped = queued.len();
        drop(queued);
        let mut lanes = self.lanes();
        while !lanes.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            lanes = self
                .idle
                .wait_timeout(lanes, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        let still: Vec<&'static str> = lanes.values().map(|lane| lane.running).collect();
        drop(lanes);
        if still.is_empty() {
            info!(
                running,
                dropped,
                seconds = started.elapsed().as_secs_f64(),
                "storage jobs stopped before exit"
            );
        }
        still
    }
}

/// Wait until `lane` has no job running or queued, at most `timeout`: a test
/// whose job reads its store must not exit while the job runs, or process
/// exit tears the store down under it.
#[cfg(test)]
pub(crate) fn wait_lane_idle(lane: &[u8], timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while jobs().lanes().contains_key(lane) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

/// The jobs queued in `lane` behind the one running there: a test counts
/// what a lane holds while its running job waits.
#[cfg(test)]
pub(crate) fn queued_in_lane(lane: &[u8]) -> usize {
    jobs().lanes().get(lane).map_or(0, |lane| lane.queued.len())
}

/// The job running in `lane` and how many are queued behind it, if any: a
/// test names them when the lane stalls.
#[cfg(test)]
pub(crate) fn lane_state(lane: &[u8]) -> Option<(&'static str, usize)> {
    let lanes = jobs().lanes();
    let lane = lanes.get(lane)?;
    Some((lane.running, lane.queued.len()))
}

/// Bytes the storage jobs hold now through their reservations: the labelling
/// buffers of the leaves labelled now and ahead, and the replicas of seals
/// and settlements. A job holds its reservation, as a peak, from its grant.
pub fn held_bytes() -> u64 {
    admission().held_bytes()
}

/// The share of reservations held for child processes, outside this process's
/// allocator. Do not report these as resident labelling buffers.
pub fn verifier_bytes() -> u64 {
    admission().state().verifier_bytes
}

/// Reserve `bytes` for a job's work: waits, behind the smaller reservations
/// and those of its size asked for before it, until it fits beside the ones
/// held.
pub fn reserve(bytes: u64) -> Reservation {
    admission().reserve(bytes)
}

/// [`reserve`] for work that is of no use once `expired` says so (a
/// renewal's grace passed): `None` once it does while the reservation
/// waits, which then leaves the queue, holding neither memory nor a place.
pub fn reserve_until(bytes: u64, expired: &dyn Fn() -> bool) -> Option<Reservation> {
    admission().reserve_until(bytes, Urgency::Due, expired)
}

/// [`reserve_until`] for work whose window ends at a known point (a seat's
/// encode by its renewal's grace frame), `near` saying when that end is
/// near, looked at whenever it looks at the memory again. Near it, with
/// nothing else of the node holding memory, strict (macOS) admission starts
/// it alone on the host within the host's room (pressure not critical, the
/// job within capacity: `Admission::due_alone_near`) rather than wait for
/// the pressure to return to normal; never at critical pressure. Its wait's
/// line names `near_from`, the GLOBAL frame from which `near` says so.
pub fn reserve_until_near(
    bytes: u64,
    expired: &dyn Fn() -> bool,
    near: &dyn Fn() -> bool,
    near_from: u64,
) -> Option<Reservation> {
    admission().reserve_due_near(bytes, expired, near, near_from)
}

/// [`reserve_until_near`] for work due now that may come to nothing (the
/// lookup of a leaf too late to label, of use only if the leaf is stored
/// already): granted as work due now is, alone beyond the share too, but
/// behind all other work due now, here and in the host's other processes,
/// whose labelling ahead gives no memory back to it.
pub fn reserve_behind_due(
    bytes: u64,
    expired: &dyn Fn() -> bool,
    near: &dyn Fn() -> bool,
    near_from: u64,
) -> Option<Reservation> {
    admission().reserve_behind_due(bytes, expired, near, near_from)
}

/// When work due now is near its window's end ([`reserve_until_near`]).
#[derive(Clone, Copy)]
struct Near<'a> {
    reached: &'a dyn Fn() -> bool,
    /// The GLOBAL frame it is reached at, where known, for the wait's line.
    from: Option<u64>,
}

/// How long a verification a finalized frame waits on waits for memory in
/// its place, past its caller's short slot deadline
/// ([`Admission::reserve_verifier`]).
pub const FRAME_VERIFIER_MEMORY_WAIT: Duration = Duration::from_secs(300);

/// At most one line per interval for a frame's checks running alone.
const FRAME_ALONE_LOG_EVERY: Duration = Duration::from_secs(60);

/// A proof check starved this long (no check admitted in this process while
/// one waits) warns, then once per this interval while it lasts.
const VERIFIER_STARVED_WARN: Duration = Duration::from_secs(10 * 60);

/// Waits for memory this far apart are one starvation for its warning and
/// [`verifier_starved_secs`]: a refused check's caller asks again within it
/// ([`Starved::span`]). A frame's starvation keeps no gap, for its escape,
/// its warning and [`verifier_starved_secs`] ([`Starved::frames_for`]).
const VERIFIER_STARVED_GAP: Duration = Duration::from_secs(60);

/// A frame's starvation no check a frame waits on asked within this is
/// over ([`Starved::frame_since`]): its frame no longer waits (dropped, or
/// verified elsewhere). Twice the warning's bound, far above how often a
/// waiting frame asks again: a frame's check waits in its place up to
/// [`FRAME_VERIFIER_MEMORY_WAIT`], asking each pass, and one on the
/// engine's thread retries with its frame.
const VERIFIER_FRAME_FORGET: Duration = Duration::from_secs(2 * VERIFIER_STARVED_WARN.as_secs());

/// One log line per interval, counting the occurrences it skipped.
#[derive(Default)]
struct LineEvery(Option<(Instant, u64)>);

impl LineEvery {
    /// `Some(occurrences skipped since the last line)` when a line is due at
    /// `now`, at most one per `every`.
    fn due(&mut self, now: Instant, every: Duration) -> Option<u64> {
        match &mut self.0 {
            Some((at, skipped)) if now.saturating_duration_since(*at) < every => {
                *skipped = skipped.saturating_add(1);
                None
            }
            last => last
                .replace((now, 0))
                .map_or(Some(0), |(_, skipped)| Some(skipped)),
        }
    }
}

/// Since when proof checks have been starved, from the last starvation
/// (`since`, last seen waiting) and a check waiting at `now`: it continues
/// when a check waited within `gap`, else starts at `now`.
fn starved_span(
    last: Option<(Instant, Instant)>,
    now: Instant,
    gap: Duration,
) -> (Instant, Instant) {
    match last {
        Some((since, seen)) if now.saturating_duration_since(seen) <= gap => (since, now),
        _ => (now, now),
    }
}

/// Since when proof checks have been starved ([`State::verifier_starved`]):
/// two spans, noted together ([`Self::note`]) and ended by a check admitted
/// in this process ([`Self::admitted`]) or the process's exit: any check
/// ends [`Self::span`], only a check a frame waits on ends [`Self::frame`].
/// Each also ends when no check asked long enough: [`Self::span`] past the
/// gap, [`Self::frame`] past [`VERIFIER_FRAME_FORGET`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Starved {
    /// Any check's wait, for the warning on a check no frame waits on:
    /// since when, and when one last waited ([`starved_span`]).
    span: Option<(Instant, Instant)>,
    /// Since when a check a finalized frame waits on has waited, for its
    /// escape ([`FrameAlone::Starved`]), and when one was last asked. No
    /// gap: a frame asks for its check again until it runs, however far
    /// apart its asks are; a check no frame waits on starts none. Read only
    /// through [`Self::frame_since`].
    frame: Option<(Instant, Instant)>,
}

impl Starved {
    /// Note a check waiting at `now`, one a frame waits on if `frame`: true
    /// when it starts a new starvation: a new [`Self::span`], none having
    /// waited within `gap`, while no frame's starvation lasts.
    fn note(&mut self, now: Instant, gap: Duration, forget: Duration, frame: bool) -> bool {
        let (since, seen) = starved_span(self.span, now, gap);
        self.span = Some((since, seen));
        let lasting = self.frame_since(now, forget);
        if frame {
            self.frame = Some((lasting.unwrap_or(now), now));
        }
        since == now && lasting.is_none()
    }

    /// Since when a check a frame waits on has been starved at `now`: none
    /// when none is, or none was asked within `forget`, its frame no longer
    /// waiting ([`VERIFIER_FRAME_FORGET`]). Every reader of [`Self::frame`]
    /// goes through this.
    fn frame_since(&self, now: Instant, forget: Duration) -> Option<Instant> {
        self.frame
            .filter(|(_, asked)| now.saturating_duration_since(*asked) <= forget)
            .map(|(since, _)| since)
    }

    /// A check admitted, one a frame waits on if `frame`: it ends
    /// [`Self::span`], and [`Self::frame`] only if `frame`. A check no frame
    /// waits on (a warm) fits only when a frame's would, but a frame's check
    /// refused at critical pressure in between keeps waiting, so a warm's
    /// admission ends none of its starvation.
    fn admitted(&mut self, frame: bool) {
        self.span = None;
        if frame {
            self.frame = None;
        }
    }

    /// How long checks have been starved at `now`, for the warning: zero
    /// when none waited within `gap`.
    fn checks_for(&self, now: Instant, gap: Duration) -> Duration {
        self.span
            .filter(|(_, seen)| now.saturating_duration_since(*seen) <= gap)
            .map_or(Duration::ZERO, |(since, _)| {
                now.saturating_duration_since(since)
            })
    }

    /// How long a check a frame waits on has been starved at `now`, for its
    /// escape ([`Self::frame_since`]).
    fn frame_for(&self, now: Instant, forget: Duration) -> Duration {
        self.frame_since(now, forget)
            .map_or(Duration::ZERO, |since| now.saturating_duration_since(since))
    }

    /// How long checks have been starved at `now`, counting a frame's
    /// starvation however far apart its checks are asked: for the warning
    /// on a frame's check and [`verifier_starved_secs`].
    fn frames_for(&self, now: Instant, gap: Duration, forget: Duration) -> Duration {
        self.checks_for(now, gap).max(self.frame_for(now, forget))
    }
}

/// Since when a frame's checks have run alone past the host's room
/// ([`FrameAlone::Starved`]), none having fit since: the next ones run so
/// too, at once, however far apart they come. Only a frame's check that
/// fits again ends it ([`Admission::frame_fits_again`]): idleness says
/// nothing of the host's room, and a host that stays past it would make
/// each sparse check wait the whole bound again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Escape(Option<Instant>);

impl Escape {
    /// Whether a frame's checks run alone past the room at once.
    fn lasts(&self) -> bool {
        self.0.is_some()
    }
}

/// What a proof check a finalized frame waits on may do beyond the memory
/// share ([`frame_alone_allowed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameAlone {
    /// It waits: another process of the node holds memory, or the host has
    /// no room for it and checks have not been starved long.
    Refused,
    /// It runs alone: the kernel's pressure is not critical and it fits the
    /// host's capacity.
    Fits,
    /// It runs alone although the host has no room for it: checks frames
    /// wait on have been starved [`VERIFIER_STARVED_WARN`] or more
    /// ([`Starved::frame`]), or one already ran so since one last fit
    /// ([`Escape`]).
    /// Nothing in the node shrinks its footprint or the pressure while
    /// frames wait, so waiting longer would never end. Only a frame's
    /// refused check starts that starvation, a check no frame waits on
    /// (a warm) never; a frame dropped after a refusal still lets one later
    /// check escape early, alone and warned, if asked within
    /// [`VERIFIER_FRAME_FORGET`]. The escape warns once; each
    /// check past the room then logs at most once a minute (`past_room`).
    /// It ends only at the next frame's check that fits (the share or the
    /// room) while this process holds no job, logged then; one fitting the
    /// share beside held jobs ends none.
    Starved,
}

/// What the host's memory allows a job running alone, read in one look
/// ([`host_memory`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct HostMemory {
    /// The kernel's memory pressure level, where reported (macOS).
    pressure: Option<u32>,
    /// Bytes a job running alone may take, where reported (macOS's
    /// `Snapshot::capacity`).
    capacity: Option<u64>,
}

/// What refused work due now near its window's end at the last pass
/// ([`State::near_refused`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NearReason {
    /// It is larger than the host's capacity: waiting does not start it.
    OverCapacity,
    /// The kernel's memory pressure is critical.
    CriticalPressure,
    /// Another process of the node holds memory for its jobs.
    HeldElsewhere,
    /// Another process of the node holds the host's alone lock.
    AloneLockHeld,
    /// Jobs of this process hold memory it does not fit beside, or every
    /// slot.
    HeldHere,
    /// Beside a job holding memory, the memory available cannot be read.
    MemoryUnknown,
    /// A finalized frame's proof check waits for memory before it.
    FrameCheckWaits,
    /// Work due now before it in line holds its place.
    QueueOrder,
}

impl NearReason {
    fn name(self) -> &'static str {
        match self {
            Self::OverCapacity => "over_capacity",
            Self::CriticalPressure => "critical_pressure",
            Self::HeldElsewhere => "held_elsewhere",
            Self::AloneLockHeld => "alone_lock_held",
            Self::HeldHere => "held_here",
            Self::MemoryUnknown => "memory_unknown",
            Self::FrameCheckWaits => "frame_check_waits",
            Self::QueueOrder => "queue_order",
        }
    }

    /// What ends the refusal, for the operator.
    fn action(self) -> &'static str {
        match self {
            Self::OverCapacity => {
                "waiting does not start it: `bytes` is more than `capacity` (physical memory less \
                 wired memory, this process's footprint and a floor). Lower the database cache \
                 or the worker count, quit applications that wire memory, or add memory"
            }
            Self::CriticalPressure => {
                "it starts once the kernel's pressure is below critical (4): quit other \
                 applications, or lower the database cache or the worker count"
            }
            Self::HeldElsewhere => {
                "it starts once the jobs of the node's other processes on this host end; if this \
                 recurs, run fewer workers on this host"
            }
            Self::AloneLockHeld => {
                "it starts once the job another process of the node runs alone on this host \
                 ends; if this recurs, run fewer workers on this host"
            }
            Self::HeldHere => {
                "it starts once the jobs this process runs (`jobs`, holding `reserved` bytes) \
                 end; if this recurs, lower the worker count"
            }
            Self::MemoryUnknown => {
                "this process cannot read the host's available memory, so it starts nothing \
                 beside a running job; it starts once that job ends. Report it if it recurs"
            }
            Self::FrameCheckWaits => {
                "it starts once the proof check a finalized frame waits on has run; if this \
                 recurs, free memory on this host"
            }
            Self::QueueOrder => {
                "it starts once the job before it in line starts or gives up: free memory on \
                 this host (other applications, the database cache, the worker count)"
            }
        }
    }
}

/// Work due now near its window's end refused by a pass, and the host's
/// memory as that pass read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NearRefusal {
    reason: NearReason,
    memory: HostMemory,
}

/// Since when a waiting reservation has been refused near its window's end,
/// and what refused it last.
#[derive(Clone, Copy, Debug)]
struct NearWait {
    since: Instant,
    reason: NearReason,
    /// The reason its last warning named.
    logged: NearReason,
}

/// What refused work due now that fits the host's capacity,
/// [`frame_alone_allowed`] or the host's alone lock, with `others` bytes
/// held by other processes.
fn refused_alone(others: u64, memory: HostMemory) -> NearReason {
    if memory.pressure == Some(PRESSURE_CRITICAL) {
        NearReason::CriticalPressure
    } else if others > 0 {
        NearReason::HeldElsewhere
    } else {
        NearReason::AloneLockHeld
    }
}

/// Whether a proof check of `bytes` a finalized frame waits on may run
/// alone beyond the memory share ([`Admission::frame_alone`]): only while no
/// other process of the node holds memory; then within the host's `memory`
/// (pressure not critical, the check within capacity, so wired and this
/// process's memory stay within physical memory), or past it once checks
/// have been starved `starved_for` of `bound` or more, or `escaped` (one ran
/// so and none has fit since: [`Escape::lasts`]).
fn frame_alone_allowed(
    others: u64,
    memory: HostMemory,
    bytes: u64,
    starved_for: Duration,
    bound: Duration,
    escaped: bool,
) -> FrameAlone {
    if others > 0 {
        FrameAlone::Refused
    } else if memory.pressure != Some(PRESSURE_CRITICAL)
        && memory.capacity.is_none_or(|capacity| bytes <= capacity)
    {
        FrameAlone::Fits
    } else if escaped || starved_for >= bound {
        FrameAlone::Starved
    } else {
        FrameAlone::Refused
    }
}

/// Seconds proof checks have been starved in this memory admission (for
/// memory or one of its job slots; never a proof worker slot) in this
/// process now, a frame's however far apart its checks are asked
/// ([`Starved::frames_for`]): 0 when none is ([`VERIFIER_STARVED_WARN`]).
pub fn verifier_starved_secs() -> u64 {
    let admission = admission();
    let gap = admission.verifier_starved_gap;
    let forget = admission.verifier_frame_forget;
    admission
        .state()
        .verifier_starved
        .frames_for(Instant::now(), gap, forget)
        .as_secs()
}

/// Transaction-verifier children share storage jobs' memory and host ledger.
/// They respect their caller's short admission deadline, so a memory wait
/// cannot block frame execution, and never run alone beyond the share;
/// except one a finalized frame waits on (`frame`), which runs alone on the
/// host when it does not fit ([`Urgency::FrameVerification`]), and, verified
/// off the engine's thread by the admission queue ([`FrameCheck::Queued`]),
/// waits up to [`FRAME_VERIFIER_MEMORY_WAIT`] in its place.
pub fn reserve_verifier_until(
    bytes: u64,
    deadline: Instant,
    frame: FrameCheck,
) -> Option<Reservation> {
    admission().reserve_verifier(bytes, deadline, frame)
}

/// A 512 MiB sector's resident labelling reservation is about 2.6 GiB.
/// At most 4 GiB of host RAM per worker leaves too little room for that,
/// the worker's other state, the master and verifiers. Use disk scratch
/// there, irrespective of the Mac's total capacity. Admission still checks
/// the memory actually available before each job starts.
const RESIDENT_LABEL_MEMORY_PER_WORKER: u64 = 4 << 30;

/// Zero means the automatic CPU-based worker count, as in `dataWorkerCount`.
static MEMORY_WORKERS: AtomicUsize = AtomicUsize::new(0);

/// Set the configured local data-worker count before starting storage work.
/// Zero or negative uses the automatic process CPU count less the master's.
/// Standalone workers use their local configuration, not a remote cluster's
/// endpoint count: those endpoints may live on different hosts.
pub fn set_memory_worker_count(configured: i32) {
    MEMORY_WORKERS.store(configured.max(0) as usize, Ordering::Relaxed);
}

/// The worker count storage memory policy sizes by: the one set by
/// [`set_memory_worker_count`], else the job slots.
pub fn memory_worker_count() -> usize {
    match MEMORY_WORKERS.load(Ordering::Relaxed) {
        0 => job_slots(),
        configured => configured,
    }
}

fn memory_per_worker_is_constrained(memory: u64, workers: usize) -> bool {
    u128::from(memory) <= workers.max(1) as u128 * u128::from(RESIDENT_LABEL_MEMORY_PER_WORKER)
}

/// Keep graph and column scratch on disk on Macs with little RAM per worker,
/// leaving two layer buffers resident without changing labels or commitments.
pub(crate) fn constrained_memory() -> bool {
    cfg!(target_os = "macos")
        && total_memory()
            .is_some_and(|bytes| memory_per_worker_is_constrained(bytes, memory_worker_count()))
}

pub(crate) fn label_scratch_bytes(n: u64, params: &quil_crypto::sdr::SdrParams) -> u64 {
    if constrained_memory() && params.optimized() {
        0
    } else {
        quil_crypto::storage_proof::label_scratch_memory_bytes(n, params)
    }
}

/// Reserve `bytes` for work done ahead of when it is needed (labelling a
/// later epoch's leaves, `crate::storage_labels`): like [`reserve`], behind
/// every reservation asked for work due now, whenever asked, and among work
/// ahead in its `order`. Once granted, the work gives the memory back while
/// more urgent work waits for it ([`Reservation::yield_requested`]), so a
/// renewal's snapshot never waits for it for long. `None` once `expired`
/// says the work is of no use any more while it waits ([`reserve_until`]).
/// Work for an `epoch` where persistent storage holds may run on every slot;
/// other work counts against [`AHEAD_JOBS`] ([`ahead_in_parallel`]).
pub fn reserve_ahead(
    bytes: u64,
    order: AheadOrder,
    epoch: u64,
    expired: &dyn Fn() -> bool,
) -> Option<Reservation> {
    let parallel = ahead_in_parallel(epoch);
    admission().reserve_ahead_in(bytes, Some(order), true, parallel, expired)
}

/// Whether work ahead for `epoch` may run on every slot the memory admits
/// rather than within [`AHEAD_JOBS`]: only where persistent storage holds
/// (`quil_types::consensus::persistent_storage_at`), whose sectors are
/// certified side by side. Before it, labelling ahead keeps the cap the
/// legacy leaves were measured with.
pub fn ahead_in_parallel(epoch: u64) -> bool {
    quil_types::consensus::persistent_storage_at(epoch)
}

/// [`reserve_ahead`] for work that holds its memory briefly and is never
/// asked to give it back (reading a leaf's data).
pub fn reserve_ahead_brief(
    bytes: u64,
    order: AheadOrder,
    expired: &dyn Fn() -> bool,
) -> Option<Reservation> {
    admission().reserve_ordered(bytes, Urgency::Ahead, Some(order), false, expired)
}

/// A place for a seat's work ahead ([`AheadOrder::seat`]): seats asking
/// later go later.
pub fn ahead_place() -> u64 {
    admission().next_ticket()
}

/// Where work ahead waits among other work ahead ([`reserve_ahead`]), first
/// lowest, and which work ahead gives its memory back to which.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AheadOrder {
    /// Whether the work could also be done when it is needed (a leaf its
    /// snapshot labels within half the renewal's grace): such work goes
    /// after all that could not, and gives its memory back to it while that
    /// waits.
    pub deferrable: bool,
    /// How many leaves of its seat could not: seats needing fewer go first,
    /// so the memory finishes whole seats.
    pub seat_leaves: u32,
    /// Its seat's place ([`ahead_place`]): a seat's leaves go together, in
    /// the order the seats asked.
    pub seat: u64,
    /// Its leaf's place in its seat.
    pub leaf: u64,
}

static ADMISSION: OnceLock<Admission> = OnceLock::new();

/// GLOBAL's `epoch` ended: log what this process's storage jobs did with
/// their memory in it ([`memory_use`]), if any asked for some yet.
pub(crate) fn epoch_ended(epoch: u64) {
    if let Some(admission) = ADMISSION.get() {
        admission.epoch_ended(epoch);
    }
}

/// The node's admission of storage jobs to memory.
pub(crate) fn admission() -> &'static Admission {
    ADMISSION.get_or_init(|| {
        let slots = job_slots();
        let mut admission = Admission::new(slots, Box::new(available_memory));
        // macOS must not admit urgent work by evicting other applications.
        admission.strict_due = cfg!(target_os = "macos") && !cfg!(test);
        // `job_slots` is one per CPU less the master's.
        let cpus = slots.saturating_add(1);
        // Tests size the node's admission as the smallest node's, whatever
        // the host; those of a larger node's cap build their own.
        let memory = if cfg!(test) { None } else { total_memory() };
        admission.ahead_jobs = memory.map_or(AHEAD_JOBS, |memory| ahead_jobs_for(cpus, memory));
        admission.ahead_beside_due = ahead_beside_due(admission.ahead_jobs);
        info!(
            ahead_jobs = admission.ahead_jobs,
            beside_due = admission.ahead_beside_due,
            cpus,
            memory_bytes = memory.unwrap_or(0),
            "storage labelling ahead sized for this node: up to this many leaves are labelled \
             ahead at once, and this many go on beside a leaf labelled now"
        );
        admission
    })
}

/// Admit this process's storage jobs together with the node's other
/// processes on this host that use `dir` ([`crate::storage_ledger`]). The
/// first call decides; a process that never calls it admits its own alone.
pub fn install_host_ledger(dir: &std::path::Path) {
    match HostLedger::open(dir) {
        Ok(ledger) => {
            if admission().use_ledger(ledger) {
                info!(dir = %dir.display(),
                    "storage jobs are admitted with the node's other processes on this host: \
                     what their jobs hold counts against the jobs' share of the memory");
            }
        }
        Err(error) => warn!(dir = %dir.display(), %error, scope = "this node",
            action = "check that this directory is writable by every process of the node",
            "storage jobs of this process are admitted without the node's other processes on \
             this host: their jobs together may exceed the share of the memory"),
    }
}

/// This process's record among the host's ([`install_host_ledger`]), once
/// in use: the label store counts its labels still to write there
/// (`crate::storage_labels::install`).
pub(crate) fn host_ledger() -> Option<&'static HostLedger> {
    admission().ledger.get()
}

/// [`install_host_ledger`] for a master that runs storage jobs beside
/// standalone workers (a cluster's master proves the node's epoch proofs
/// from their parts), in the ledger directory of the workers' labels
/// (`labels_dir`, [`crate::storage_labels::host_ledger_dir`]). The master
/// keeps no labels itself.
pub fn install_master_ledger(labels_dir: &std::path::Path) {
    install_host_ledger(&crate::storage_labels::host_ledger_dir(labels_dir));
}

/// Whether a reservation's work is due now (a snapshot a renewal waits for,
/// an epoch proof) or done ahead of when it is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Urgency {
    Due,
    /// Due now, but always bounded by memory, including when alone.
    Verification,
    /// A verification a finalized frame waits on: bounded by memory, but
    /// alone on the host beyond it unless the kernel's memory pressure is
    /// critical; else the frame never executes ([`Admission::fits`]).
    FrameVerification,
    Ahead,
}

impl Urgency {
    /// A proof verification's child, whether a frame waits on it or not.
    fn verification(self) -> bool {
        matches!(self, Self::Verification | Self::FrameVerification)
    }

    /// What names a reservation of work no lane's job runs.
    fn label(self) -> &'static str {
        match self {
            Self::Due => "due",
            Self::Verification => "verification",
            Self::FrameVerification => "frame_verification",
            Self::Ahead => "ahead",
        }
    }
}

/// What work ahead was asked to give its memory back to
/// ([`Reservation::yielded_to`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YieldedTo {
    /// Work due now in this process, such as a renewal's snapshot.
    DueNow,
    /// Work ahead more urgent than it: leaves that cannot otherwise be
    /// labelled within their renewal's grace.
    MoreUrgentAhead,
    /// Work due now in another process of the node on this host
    /// ([`install_host_ledger`]).
    OtherProcess,
}

impl YieldedTo {
    pub fn name(self) -> &'static str {
        match self {
            Self::DueNow => "work due now, such as a renewal's snapshot",
            Self::MoreUrgentAhead => "more urgent work ahead",
            Self::OtherProcess => "work due now in another process of the node on this host",
        }
    }
}

/// Jobs that may hold memory at once: one per core the process may use,
/// less the master's. Counted once, on a thread of the process's CPUs: the
/// thread asking is often a data worker's, pinned to one core, and counting
/// its CPUs ran every node's jobs one at a time (2026-10-29).
pub fn job_slots() -> usize {
    #[cfg(test)]
    if let Some(slots) = Some(TEST_SLOTS.load(Ordering::SeqCst)).filter(|&s| s > 0) {
        return slots;
    }
    static SLOTS: OnceLock<usize> = OnceLock::new();
    *SLOTS.get_or_init(|| {
        let counted = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("storage-slots".into())
                .spawn_scoped(scope, || {
                    let process = on_process_cpus();
                    (std::thread::available_parallelism().ok(), process)
                })
                .ok()
                .and_then(|thread| thread.join().ok())
        });
        let (cpus, source) = match counted {
            Some((Some(cpus), true)) => (cpus.get(), "process CPUs"),
            Some((Some(cpus), false)) => (cpus.get(), "the asking thread's CPUs"),
            _ => (1, "unknown"),
        };
        let slots = cpus.saturating_sub(1).max(1);
        info!(
            slots,
            cpus,
            source,
            "storage job slots counted: up to this many jobs hold memory at once, one per CPU \
             the node may use less the master's; each also waits until its memory fits"
        );
        slots
    })
}

/// Move the calling storage job thread onto the process's CPUs: it inherits
/// the set of the thread that started it, often a data worker's single core,
/// where the jobs side by side would share that core. False when it stays on
/// its own set, which is logged once.
fn on_process_cpus() -> bool {
    use quil_lattice_ct::confidential::relation::backend::worker_process::use_process_cpus;
    static WARNED: AtomicBool = AtomicBool::new(false);
    let moved = use_process_cpus();
    if !moved && !WARNED.swap(true, Ordering::Relaxed) {
        warn!(
            "storage job thread stays on the CPUs of the thread that started it, a data \
             worker's core perhaps: the process's CPU set is unknown or was refused; \
             storage jobs side by side may share one core and take longer"
        );
    }
    moved
}

/// Run `work` on each of `items`, on as many threads as jobs may hold
/// memory at once ([`job_slots`]), each item reserving its own ([`reserve`]):
/// the leaves of one seat side by side. Returns each item's result in order;
/// after a failure, or once the node is stopping ([`shut_down`]), items not
/// started yet are not run.
pub fn for_each_parallel<T: Sync, R: Send>(
    items: &[T],
    work: impl Fn(&T) -> Result<R> + Sync,
) -> Result<Vec<R>> {
    use std::sync::atomic::AtomicUsize;
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let results: Mutex<Vec<Option<Result<R>>>> =
        Mutex::new((0..items.len()).map(|_| None).collect());
    // A test's stable replica key epoch, for the work's threads too.
    let stable_key = quil_types::consensus::stable_replica_key_epoch_thread_override();
    let persistent = quil_types::consensus::persistent_storage_epoch_thread_override();
    let profile = quil_types::consensus::storage_seal_profile_thread_override();
    let minimum = quil_types::consensus::min_sector_nodes_thread_override();
    // The job, for its leaves' waits for memory ([`JobName`]).
    let job = job_name();
    std::thread::scope(|scope| {
        for slot in 0..job_slots().min(items.len()) {
            let job = job.clone();
            std::thread::Builder::new()
                .name(format!("stor-leaf-{slot}"))
                .spawn_scoped(scope, || {
                    let _named = name_job(job);
                    quil_types::consensus::set_stable_replica_key_epoch_for_thread(stable_key);
                    quil_types::consensus::set_persistent_storage_epoch_for_thread(persistent);
                    quil_types::consensus::set_storage_seal_profile_for_thread(profile);
                    quil_types::consensus::set_min_sector_nodes_for_thread(minimum);
                    on_process_cpus();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        if index >= items.len()
                            || failed.load(Ordering::Relaxed)
                            || jobs().stopping()
                        {
                            break;
                        }
                        let result = work(&items[index]);
                        if result.is_err() {
                            failed.store(true, Ordering::Relaxed);
                        }
                        results.lock().unwrap_or_else(PoisonError::into_inner)[index] =
                            Some(result);
                    }
                })
                .expect("spawn a storage leaf thread");
        }
    });
    let mut out = Vec::with_capacity(items.len());
    for result in results.into_inner().unwrap_or_else(PoisonError::into_inner) {
        match result {
            Some(result) => out.push(result?),
            None if jobs().stopping() => {
                return Err(QuilError::ExecutionUnavailable(
                    "the node is stopping".into(),
                ))
            }
            None => {
                return Err(QuilError::ExecutionUnavailable(
                    "a storage job stopped at an earlier failure".into(),
                ))
            }
        }
    }
    Ok(out)
}

/// Jobs a test lets the node's admission hold at once
/// ([`set_job_slots_for_test`]); 0 for the host's count ([`job_slots`]).
#[cfg(test)]
static TEST_SLOTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Make the node's admission ([`reserve`]) hold `slots` jobs at once
/// whatever this host's CPUs: a test of leaves side by side needs as many
/// places on a 3-CPU runner as on a larger one. Call it before the
/// process's first storage job, as the admission counts its slots once. For
/// tests that run in a process of their own (nextest).
#[cfg(test)]
pub(crate) fn set_job_slots_for_test(slots: usize) {
    TEST_SLOTS.store(slots, Ordering::SeqCst);
    assert_eq!(
        admission().slots,
        slots.max(1),
        "the job slots are set before the process's first storage job"
    );
}

/// Memory a test sizes the node's jobs against ([`set_available_for_test`]);
/// 0 for the host's.
#[cfg(test)]
static TEST_AVAILABLE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Make the node's admission ([`reserve`]) see `bytes` available to the node,
/// or the host's memory again with `None`: a test of jobs that must or must
/// not fit beside each other sizes them against it. For tests that run in a
/// process of their own (nextest).
#[cfg(test)]
pub(crate) fn set_available_for_test(bytes: Option<u64>) {
    TEST_AVAILABLE.store(bytes.unwrap_or(0), Ordering::SeqCst);
}

/// Leaves the node labels now ([`Reservation::labelling_now`]), for tests.
#[cfg(test)]
pub(crate) fn labelling_now_count() -> usize {
    admission().state().labelling_now
}

/// Leaves labelled ahead that pause now ([`Reservation::wait_while_paused`]),
/// for tests.
#[cfg(test)]
pub(crate) fn pausing_count() -> usize {
    admission().state().pausing
}

/// Bytes available for additional work. macOS uses a pressure-aware process
/// budget; other hosts use available RAM, bounded by their container's limit.
/// `None` means the platform could not be queried, rather than zero headroom.
pub(crate) fn available_memory() -> Option<u64> {
    #[cfg(test)]
    if let Some(bytes) = Some(TEST_AVAILABLE.load(Ordering::SeqCst)).filter(|&b| b > 0) {
        return Some(bytes);
    }
    #[cfg(target_os = "macos")]
    {
        macos_memory::available()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut system = sysinfo::System::new();
        system.refresh_memory();
        let host = system.available_memory();
        if host == 0 {
            return None;
        }
        let container = system
            .cgroup_limits()
            .map(|limits| limits.total_memory.saturating_sub(limits.rss));
        Some(container.map_or(host, |container| container.min(host)))
    }
}

/// The kernel's memory pressure level and the host's capacity for a job
/// running alone, in one look where reported: macOS's pressure (normal 1,
/// warning 2, [`PRESSURE_CRITICAL`] 4) and `Snapshot::capacity`; neither
/// elsewhere.
fn host_memory() -> HostMemory {
    #[cfg(target_os = "macos")]
    {
        macos_memory::host_memory()
    }
    #[cfg(not(target_os = "macos"))]
    {
        HostMemory::default()
    }
}

/// The kernel's critical memory pressure level ([`host_memory`]): a frame's
/// proof check starts alone then only once checks are starved
/// ([`FrameAlone::Starved`]).
const PRESSURE_CRITICAL: u32 = 4;

/// Bytes that must be available for `bytes` of work ahead to fit with no
/// job holding memory ([`Admission::fits`], [`MEMORY_SHARE_PERCENT`]).
fn needs_available(bytes: u64) -> u64 {
    let needed = u128::from(bytes) * 100 / u128::from(MEMORY_SHARE_PERCENT);
    u64::try_from(needed).unwrap_or(u64::MAX)
}

/// Bytes of memory the node has at all: the host's, or its container's limit
/// when less. `None` when the host does not say.
pub(crate) fn total_memory() -> Option<u64> {
    let mut system = sysinfo::System::new();
    system.refresh_memory();
    let host = system.total_memory();
    let container = system.cgroup_limits().map(|limits| limits.total_memory);
    node_memory(host, container)
}

/// A Mac's physical and wired memory.
#[cfg(target_os = "macos")]
pub(crate) fn mac_total_and_wired() -> Option<(u64, u64)> {
    macos_memory::total_and_wired()
}

/// The memory of a host of `host` bytes (0: unknown) under a container
/// limit of `container` bytes, if any: the smaller.
pub(crate) fn node_memory(host: u64, container: Option<u64>) -> Option<u64> {
    if host == 0 {
        return None;
    }
    Some(container.map_or(host, |container| container.min(host)))
}

/// Memory a job holds while it works, granted by [`reserve`] and given back
/// when dropped.
#[must_use = "the memory is given back when the reservation drops"]
pub struct Reservation {
    admission: &'static Admission,
    bytes: u64,
    ticket: u64,
    /// Whether it labels a leaf now ([`Self::labelling_now`]).
    labelling: bool,
    verification: bool,
    /// Its job's label, or its urgency's ([`Urgency::label`]).
    label: &'static str,
}

impl Reservation {
    /// Correct the reservation to `bytes` once the work's size is known.
    /// Never waits: a job holding memory does not wait for more.
    pub fn resize(&mut self, bytes: u64) {
        let mut state = self.admission.state();
        state.reserved = state
            .reserved
            .saturating_sub(self.bytes)
            .saturating_add(bytes);
        if self.verification {
            state.verifier_bytes = state
                .verifier_bytes
                .saturating_sub(self.bytes)
                .saturating_add(bytes);
        }
        self.bytes = bytes;
        let reserved = state.reserved;
        state.memory_use.held(reserved);
        state.memory_use.sized(bytes, self.label);
        if let Some(yielding) = state.yielding.get_mut(&self.ticket) {
            yielding.bytes = bytes;
        }
        if let Some(settling) = state.settling.get_mut(&self.ticket) {
            *settling = bytes;
        }
        state.stale = true;
        self.admission.publish(&state);
        drop(state);
        self.admission.changed.notify_all();
    }

    /// Whether work ahead holding this reservation ([`reserve_ahead`])
    /// should give it back, dropping it, and ask for it again, granted once
    /// it fits: more urgent work waits for memory this holds
    /// ([`Admission::ask_yields`]). Never for work due now, nor for a brief
    /// reservation ([`reserve_ahead_brief`]).
    pub fn yield_requested(&self) -> bool {
        let mut state = self.admission.state();
        self.admission.look_elsewhere(&mut state);
        state
            .yielding
            .get(&self.ticket)
            .is_some_and(|yielding| yielding.asked)
    }

    /// What this reservation was asked to give its memory back to
    /// ([`Self::yield_requested`]); `None` until asked.
    pub fn yielded_to(&self) -> Option<YieldedTo> {
        self.admission
            .state()
            .yielding
            .get(&self.ticket)
            .and_then(|yielding| yielding.to)
    }

    /// `error` of the work holding this reservation: work that stopped when
    /// told to ([`QuilError::StorageWorkStopped`]) after it was asked to give
    /// its memory back names what to ([`Self::yielded_to`]) for its job's
    /// line; any other error is returned as it is.
    pub fn named_stop(&self, error: QuilError) -> QuilError {
        let (QuilError::StorageWorkStopped(work), Some(to)) = (&error, self.yielded_to()) else {
            return error;
        };
        QuilError::StorageWorkStopped(format!("{work}; its memory went to {}", to.name()))
    }

    /// Mark this reservation, for work due now, as labelling a leaf now (a
    /// renewal's snapshot without labels kept ahead for it): while it is
    /// held, labelling ahead beyond [`ahead_beside_due`] pauses and
    /// none more starts, so the leaf has the node's cores (2026-11-01: beside
    /// three or four leaves labelled ahead, a renewal's leaf of 15 million
    /// nodes estimated at 37 minutes was still labelled after 3,137 s, at its
    /// grace).
    pub fn labelling_now(&mut self) {
        if std::mem::replace(&mut self.labelling, true) {
            return;
        }
        let mut state = self.admission.state();
        state.labelling_now += 1;
        state.stale = true;
        drop(state);
        self.admission.changed.notify_all();
    }

    /// What a leaf labelled under this reservation is labelled with: one
    /// labelled ahead may be batched with others, this reservation knowing
    /// with which ([`Admission::pauses`]); one due now never is.
    pub fn labeller(&self) -> Labeller {
        let kernel = Kernel::detect();
        match self.admission.state().yielding.get(&self.ticket) {
            Some(yielding) => Labeller::batched(kernel, &yielding.batch),
            None => Labeller::alone(kernel),
        }
    }

    /// Whether labelling ahead holding this reservation pauses now: a leaf
    /// is labelled now, and [`ahead_beside_due`] leaves labelled ahead
    /// more urgent or more advanced go on beside it.
    pub fn paused(&self) -> bool {
        self.admission.pauses(&self.admission.state(), self.ticket)
    }

    /// Pause, holding the memory, while [`Self::paused`] says so: until no
    /// leaf is labelled now or this goes on beside it, it is asked to give
    /// its memory back ([`Self::yield_requested`]), or `gone` says its work
    /// is of no use any more, looked at every [`PAUSE_RECHECK`]. Returns how
    /// long it paused.
    pub fn wait_while_paused(&self, gone: &dyn Fn() -> bool) -> Duration {
        let started = Instant::now();
        let mut state = self.admission.state();
        if !self.admission.pauses(&state, self.ticket) {
            return Duration::ZERO;
        }
        state.pausing += 1;
        while self.admission.pauses(&state, self.ticket) {
            state = self
                .admission
                .changed
                .wait_timeout(state, PAUSE_RECHECK)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            // Not under the lock: the caller's look may take its own.
            drop(state);
            let gone = gone();
            state = self.admission.state();
            if gone {
                break;
            }
        }
        state.pausing = state.pausing.saturating_sub(1);
        started.elapsed()
    }

    /// Note that the work holding this reservation has done `done` of `of`
    /// parts: of work asked to give memory back, the least advanced is asked
    /// first, losing the least.
    pub fn progress(&self, done: u64, of: u64) {
        let millionths = u128::from(done.min(of)) * 1_000_000 / u128::from(of.max(1));
        if let Some(yielding) = self.admission.state().yielding.get_mut(&self.ticket) {
            yielding.millionths = millionths as u32;
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut state = self.admission.state();
        state.reserved = state.reserved.saturating_sub(self.bytes);
        if self.verification {
            state.verifier_bytes = state.verifier_bytes.saturating_sub(self.bytes);
        }
        state.holders = state.holders.saturating_sub(1);
        state.yielding.remove(&self.ticket);
        state.settling.remove(&self.ticket);
        if self.labelling {
            state.labelling_now = state.labelling_now.saturating_sub(1);
        }
        if state
            .alone
            .as_ref()
            .is_some_and(|(holder, _)| *holder == self.ticket)
        {
            state.alone = None;
        }
        state.stale = true;
        self.admission.publish(&state);
        drop(state);
        self.admission.changed.notify_all();
    }
}

/// Grants the jobs' reservations ([`reserve`]): those for work due now
/// smallest first, then those for work ahead in their order
/// ([`AheadOrder`]), each once it fits ([`Admission::admit_waiting`]).
pub struct Admission {
    strict_due: bool,
    state: Mutex<State>,
    /// [`PASS_WINDOW`], shorter in tests.
    pass_window: Duration,
    /// [`FRAME_VERIFIER_MEMORY_WAIT`], shorter in tests.
    frame_verifier_wait: Duration,
    /// Whether the node is stopping ([`stopping`]); its own in tests.
    stopping: fn() -> bool,
    /// [`host_memory`]; its own in tests.
    memory: fn() -> HostMemory,
    /// [`VERIFIER_STARVED_WARN`], shorter in tests.
    verifier_starved_warn: Duration,
    /// [`VERIFIER_STARVED_GAP`], shorter in tests.
    verifier_starved_gap: Duration,
    /// [`VERIFIER_FRAME_FORGET`], shorter in tests.
    verifier_frame_forget: Duration,
    changed: Condvar,
    slots: usize,
    /// [`ahead_jobs_for`]; more in tests of the memory alone.
    ahead_jobs: usize,
    /// Work ahead in parallel ([`ahead_in_parallel`]) at once: the slots.
    parallel_ahead_jobs: usize,
    /// [`ahead_beside_due`].
    ahead_beside_due: usize,
    available: Box<dyn Fn() -> Option<u64> + Send + Sync>,
    /// [`LOOK_WINDOW`], shorter in tests.
    window: Duration,
    /// [`AHEAD_HELD_BACK_WARN`], shorter in tests.
    held_back_warn: Duration,
    /// The host's other processes' jobs ([`install_host_ledger`]).
    ledger: OnceLock<HostLedger>,
    /// Whether a failed write of this process's record was logged.
    ledger_warned: AtomicBool,
    /// [`GRANT_PATIENCE`], shorter in tests.
    grant_patience: Duration,
    /// [`DUE_WAIT_REPEAT`], shorter in tests.
    due_wait_repeat: Duration,
    /// [`NEAR_REASON_EVERY`], other in tests.
    near_reason_every: Duration,
}

/// How often work due now that still waits for memory logs that it does,
/// after its first line ([`Admission::reserve_until`]): a wait of minutes is
/// expected, one of hours is the node's to see (a macOS node's settlement
/// waited hours with one line).
const DUE_WAIT_REPEAT: Duration = Duration::from_secs(10 * 60);

/// How soon after its last line work refused near its window's end logs that
/// something else refuses it now: an encode's near span is shorter than
/// [`DUE_WAIT_REPEAT`], so its first line's action would stay the only one
/// named. Reasons that alternate log at most one line per this.
const NEAR_REASON_EVERY: Duration = Duration::from_secs(60);

#[derive(Default)]
struct State {
    verifier_bytes: u64,
    /// [`Self::verifier_starved`]'s span logged as the proof verifier's
    /// wait for memory ([`crate::verifier_memory_wait`]).
    verifier_wait: crate::verifier_memory_wait::Waits,
    /// What the host's other processes' jobs hold, read at each pass
    /// ([`Admission::admit_waiting`]).
    others: crate::storage_ledger::Held,
    /// Whether another process holds the host's alone lock, read with
    /// [`State::others`].
    alone_elsewhere: bool,
    /// The host's alone lock and the reservation holding it: work due now
    /// beyond the jobs' share, alone in this process ([`Admission::fits`]).
    alone: Option<(u64, std::fs::File)>,
    /// The alone lock taken by the fit being granted.
    alone_pending: Option<std::fs::File>,
    /// When a frame's check running alone was last logged, and how many
    /// have since ([`Admission::frame_alone`]).
    frame_alone_logged: Option<(Instant, u64)>,
    /// Since when proof checks have waited with none admitted ([`Starved`]);
    /// cleared when one is admitted, over when none asked for long.
    verifier_starved: Starved,
    /// The warning that they have ([`VERIFIER_STARVED_WARN`]), at most one
    /// per interval within a starvation, the first of each due at once.
    verifier_starved_line: LineEvery,
    /// Since when a frame's checks have run alone past the host's room,
    /// none having fit since ([`Escape`]): the next ones do too, at once,
    /// until one fits again.
    frame_alone_escaped: Escape,
    /// Since when another process has kept the turn to decide, and whether
    /// this one has logged deciding without it ([`Admission::grant_turn`]).
    grant_busy: Option<(Instant, bool)>,
    /// Whether this process's labelling ahead gives memory back to another
    /// process's work due now, logged as it begins and ends.
    yielding_elsewhere: bool,
    /// Bytes the reservations held come to.
    reserved: u64,
    /// Reservations held.
    holders: usize,
    /// What the reservations did in the GLOBAL epoch under way.
    memory_use: memory_use::MemoryUse,
    /// The reservations waiting, in the order looked at
    /// ([`Admission::admit_waiting`], [`Waiting::place`]).
    waiting: VecDeque<Waiting>,
    next_ticket: u64,
    /// Memory available when the last reservation granted to no others was,
    /// raised to what is available beside the ones held whenever that is
    /// more: the most the jobs could have.
    idle_available: Option<u64>,
    /// What was available plus the reservations held, at the looks within
    /// [`LOOK_WINDOW`] that were lower than every later one: the front is
    /// the lowest.
    looks: VecDeque<(Instant, u64)>,
    /// The latest look at the memory beside reservations held.
    last_look: Option<Look>,
    /// Looks taken ([`Admission::share`]): which `last_look` is new.
    looks_taken: u64,
    /// Reservations held for work ahead that gives its memory back when
    /// asked ([`Reservation::yield_requested`]), by ticket.
    yielding: HashMap<u64, Yielding>,
    /// The bytes settlements hold, by ticket ([`Admission::settle_beside`]).
    settling: HashMap<u64, u64>,
    /// Tickets granted by a pass over the waiting reservations
    /// ([`Admission::admit_waiting`]) that their jobs have not taken up yet:
    /// counted as held.
    granted: HashSet<u64>,
    /// Waiting reservations later ones passed, by ticket.
    passed: HashMap<u64, Passed>,
    /// Work due now a frame's check waiting for memory held back, by ticket
    /// ([`Admission::frame_held_over`]).
    frame_held: HashMap<u64, FrameHeld>,
    /// Such work held back past its bound and still waiting after the last
    /// pass, by ticket: frames' checks wait for it while it waits
    /// ([`due_overdue`]).
    overdue: Vec<u64>,
    /// What refused the work due now near its window's end that the last
    /// pass left waiting, by ticket.
    near_refused: HashMap<u64, NearRefusal>,
    /// What refused the reservation last looked at, where only
    /// [`Admission::fits`] knows.
    refused: Option<NearRefusal>,
    /// Whether a reservation was asked for, given back, resized or left
    /// since the last pass.
    stale: bool,
    /// When the last pass was.
    last_pass: Option<Instant>,
    /// Passes that took their turn, for tests to wait on a pass rather
    /// than on time.
    #[cfg(test)]
    passes: u64,
    /// The next ticket when the last pass that took its turn began: every
    /// reservation still waiting with a lower ticket was waiting then.
    #[cfg(test)]
    passed_below: u64,
    /// Reservations held for leaves labelled now
    /// ([`Reservation::labelling_now`]).
    labelling_now: usize,
    /// Labelling ahead pausing ([`Reservation::wait_while_paused`]).
    pausing: usize,
    /// Since when work ahead is held back for memory ([`Admission::fits`]),
    /// until some is granted or none waits.
    held_back: Option<HeldBack>,
}

/// Work ahead held back for memory ([`State::held_back`]).
#[derive(Debug, Clone, Copy)]
struct HeldBack {
    since: Instant,
    /// The bytes of the last work ahead that did not fit with no job
    /// holding memory.
    bytes: u64,
    /// When it was last warned of ([`AHEAD_HELD_BACK_WARN`]).
    warned: Option<Instant>,
}

/// A reservation waiting ([`State::waiting`]).
#[derive(Debug, Clone, Copy)]
struct Waiting {
    ticket: u64,
    /// Its job's label, or its urgency's, and when it was asked for: what a
    /// wait an epoch ends in counts as ([`Admission::epoch_ended`]).
    label: &'static str,
    asked: Instant,
    urgency: Urgency,
    bytes: u64,
    /// Its place in line, first lowest: work due now smallest first, those
    /// of one size in the order asked; then work ahead in its order
    /// ([`AheadOrder`]), in the order asked within one, after work due now
    /// that goes behind the rest ([`reserve_behind_due`]).
    place: (u8, u64, u64, u64, u64),
    /// Whether, granted, it gives its memory back when asked.
    yields: bool,
    /// Whether it is work ahead in parallel ([`ahead_in_parallel`]), not
    /// counted against [`AHEAD_JOBS`].
    parallel: bool,
    /// Whether it is a settlement's, which may start in the headroom beside
    /// the jobs' share ([`Admission::settle_beside`]).
    settles: bool,
    /// Whether its work's window ends soon, as its waiter last looked
    /// ([`reserve_until_near`]).
    near: bool,
}

impl Waiting {
    /// How urgent it is, most first: work due now, work ahead that could not
    /// be done when needed (and [`reserve_behind_due`]), work ahead that
    /// could.
    fn rank(&self) -> u8 {
        self.place.0
    }

    /// Whether it is work due now that goes behind no other class.
    fn first_rank(&self) -> bool {
        self.rank() == 0
    }
}

/// Bytes this process's settlements hold.
fn settling_bytes(state: &State) -> u64 {
    state
        .settling
        .values()
        .fold(0, |sum, &bytes| sum.saturating_add(bytes))
}

/// The leaves the host's other processes label ahead.
fn others_ahead(state: &State) -> usize {
    usize::try_from(state.others.ahead).unwrap_or(usize::MAX)
}

/// A reservation held for work ahead that gives its memory back when asked
/// ([`State::yielding`]).
#[derive(Debug, Clone)]
struct Yielding {
    rank: u8,
    bytes: u64,
    /// Its work's progress ([`Reservation::progress`]), in millionths.
    millionths: u32,
    /// Whether it was asked to give its memory back.
    asked: bool,
    /// What it was asked to give its memory back to, once asked.
    to: Option<YieldedTo>,
    /// Whether it is work ahead in parallel ([`ahead_in_parallel`]).
    parallel: bool,
    /// The batch its leaf is labelled in ([`Reservation::labeller`]).
    batch: BatchId,
}

/// A running job of labelling ahead: a leaf's ticket, or the batch that
/// labels several leaves together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum AheadJob {
    Batch(u64),
    Leaf(u64),
}

impl Yielding {
    fn job(&self, ticket: u64) -> AheadJob {
        self.batch
            .get()
            .map_or(AheadJob::Leaf(ticket), AheadJob::Batch)
    }
}

/// How a waiting reservation was passed by later ones that fit while it did
/// not ([`PASS_LIMIT`]).
#[derive(Debug, Clone, Copy)]
struct Passed {
    times: u32,
    first: Instant,
    /// Whether it holds its place now, logged as it began to.
    holding: bool,
}

/// Work due now held back while a frame's check waits for memory
/// ([`State::frame_held`]).
#[derive(Debug, Clone, Copy)]
struct FrameHeld {
    /// When it was first held back: kept until it starts, through passes
    /// no frame's check waits ([`Admission::frame_held_over`]).
    first: Instant,
    /// Frames' checks granted in this process since.
    grants: u32,
    /// Whether it was logged as taking its place.
    logged: bool,
}

/// One look at the memory beside the reservations held ([`Admission`]).
#[derive(Debug, Clone, Copy)]
struct Look {
    available: u64,
    idle_available: u64,
    window_low: u64,
    share: u64,
    /// The reservations held then, this process's and the others'.
    held: u64,
}

/// A seal job's reservation waiting to start, noted for the seal's line
/// from its first refusal until it is granted or leaves, panics included
/// ([`crate::seal_report::MemoryWait`]).
struct SealWait<'a> {
    seal: &'a SealName,
    bytes: u64,
    /// [`State::looks_taken`] when last noted: later looks are new.
    seen: u64,
    /// The [`binding_limit`] it has waited under since it was last noted.
    limit: &'static str,
}

impl<'a> SealWait<'a> {
    /// The wait of `bytes`, queued when `entered` looks had been taken,
    /// begins: the looks that refused it count.
    fn begin(
        seal: &'a SealName,
        bytes: u64,
        entered: u64,
        state: &State,
        limit: &'static str,
    ) -> Self {
        let mut wait = Self {
            seal,
            bytes,
            seen: entered,
            limit,
        };
        wait.note(crate::seal_report::WaitNote::Began);
        wait.look(state);
        wait
    }

    /// It waited on: the latest look taken since its last note, whoever
    /// took it, by whether it found the reservations
    /// held plus this one over the jobs' share. Looks it shares with
    /// earlier notes do not count again.
    fn look(&mut self, state: &State) {
        let fresh = state.looks_taken != self.seen;
        self.seen = state.looks_taken;
        let over = state
            .last_look
            .filter(|_| fresh)
            .map(|look| u128::from(look.held) + u128::from(self.bytes) > u128::from(look.share));
        self.note(crate::seal_report::WaitNote::Looked(over));
    }

    fn note(&self, note: crate::seal_report::WaitNote) {
        crate::seal_report::note_memory_wait(
            &self.seal.filter,
            self.seal.epoch,
            note,
            self.limit,
            Instant::now(),
        );
    }
}

impl Drop for SealWait<'_> {
    fn drop(&mut self) {
        self.note(crate::seal_report::WaitNote::Ended);
    }
}

/// Log the proof verifier's wait `lines`, naming the oldest frame they hold
/// back ([`crate::verifier_memory_wait::log`]).
fn log_verifier_wait(lines: impl IntoIterator<Item = crate::verifier_memory_wait::Line>) {
    let mut lines = lines.into_iter().peekable();
    if lines.peek().is_none() {
        return;
    }
    let frame = crate::app_engine::oldest_proof_deferral();
    for line in lines {
        crate::verifier_memory_wait::log(line, frame.as_ref());
    }
}

/// Whether a check a finalized frame waits on waits for memory, in this
/// process or, as their records last said, the host's others: other work
/// due now waits meanwhile ([`Admission::admit_waiting`]).
fn frame_check_waits(state: &State) -> bool {
    state.others.frame_waiting
        || state
            .waiting
            .iter()
            .any(|waiting| waiting.urgency == Urgency::FrameVerification)
}

/// Whether work due now held back past its bound by frames' checks
/// ([`State::overdue`]) still waits: not once it left its queue or was
/// granted, whichever path wrote the record after.
fn due_overdue(state: &State) -> bool {
    state
        .overdue
        .iter()
        .any(|&ticket| state.waiting.iter().any(|w| w.ticket == ticket))
}

/// The [`binding_limit`] of a job waiting with every slot held.
pub(crate) const JOB_SLOTS: &str = "job_slots";

/// What keeps a waiting job from starting: every slot held (`job_slots`),
/// the reservations held plus its own over the jobs' share or the share
/// unreadable (`memory`), else it would fit and a job ahead of it in order
/// holds its place (`queue_order`).
fn binding_limit(
    holders: usize,
    slots: usize,
    reserved: u64,
    bytes: u64,
    share: Option<u64>,
) -> &'static str {
    if holders >= slots {
        JOB_SLOTS
    } else if share.is_none_or(|share| u128::from(reserved) + u128::from(bytes) > u128::from(share))
    {
        "memory"
    } else {
        "queue_order"
    }
}

impl Admission {
    /// At most `slots` reservations held at once, sharing the memory
    /// `available` reports (`None` when it cannot tell: one at a time).
    pub fn new(slots: usize, available: Box<dyn Fn() -> Option<u64> + Send + Sync>) -> Self {
        Self {
            strict_due: false,
            state: Mutex::new(State::default()),
            pass_window: PASS_WINDOW,
            frame_verifier_wait: FRAME_VERIFIER_MEMORY_WAIT,
            stopping,
            memory: host_memory,
            verifier_starved_warn: VERIFIER_STARVED_WARN,
            verifier_starved_gap: VERIFIER_STARVED_GAP,
            verifier_frame_forget: VERIFIER_FRAME_FORGET,
            changed: Condvar::new(),
            slots: slots.max(1),
            ahead_jobs: AHEAD_JOBS,
            parallel_ahead_jobs: slots.max(1),
            ahead_beside_due: AHEAD_JOBS_BESIDE_DUE,
            available,
            window: LOOK_WINDOW,
            held_back_warn: AHEAD_HELD_BACK_WARN,
            ledger: OnceLock::new(),
            ledger_warned: AtomicBool::new(false),
            grant_patience: GRANT_PATIENCE,
            due_wait_repeat: DUE_WAIT_REPEAT,
            near_reason_every: NEAR_REASON_EVERY,
        }
    }

    /// Admit with the host's other processes from now on; false when a
    /// ledger was in use already.
    pub fn use_ledger(&self, ledger: HostLedger) -> bool {
        self.ledger.set(ledger).is_ok()
    }

    /// This process's turn to decide among the host's
    /// ([`crate::storage_ledger::HostLedger::grant_turn`]), kept from reading
    /// the others' records until its own says what it granted, so two
    /// processes never decide on the same records. `None` when another
    /// process has it: put off to the next pass, up to `grant_patience`.
    /// `Some(None)` to decide without a turn: no ledger, the directory
    /// cannot be used (then neither can the records, so the processes admit
    /// alone, as `install_host_ledger` warns), or past the patience.
    fn grant_turn(&self, state: &mut State) -> Option<Option<std::fs::File>> {
        let Some(ledger) = self.ledger.get() else {
            return Some(None);
        };
        match ledger.grant_turn(GRANT_WAIT) {
            Ok(Some(turn)) => {
                if let Some((since, true)) = state.grant_busy.take() {
                    info!(
                        seconds = since.elapsed().as_secs_f64(),
                        "storage jobs decide in turn again: the node's other process gave up its \
                         turn"
                    );
                }
                Some(Some(turn))
            }
            Err(error) => {
                if !self.ledger_warned.swap(true, Ordering::Relaxed) {
                    warn!(dir = %ledger.dir().display(), %error, scope = "this node",
                        action = "check that this directory is writable by every process of the node",
                        "storage job admission cannot take its turn among the node's other \
                         processes on this host: it decides without them; logged once");
                }
                Some(None)
            }
            Ok(None) => {
                let (since, warned) = state.grant_busy.get_or_insert((Instant::now(), false));
                if since.elapsed() < self.grant_patience {
                    return None;
                }
                if !*warned {
                    *warned = true;
                    warn!(dir = %ledger.dir().display(), seconds = since.elapsed().as_secs_f64(),
                        scope = "this node",
                        action = "check for a stopped or stuck process of the node, or a stalled disk",
                        "storage job admission goes on without its turn: another process of the \
                         node has kept it past the bound, so jobs asked in the same instant could \
                         together exceed the share until it gives it up");
                }
                Some(None)
            }
        }
    }

    /// Read what the host's other processes hold ([`State::others`]).
    fn read_others(&self, state: &mut State) {
        let Some(ledger) = self.ledger.get() else {
            return;
        };
        state.others = ledger.others();
        state.alone_elsewhere = state.alone.is_none() && ledger.alone_elsewhere();
    }

    /// Write what this process's jobs hold to its record, for the host's
    /// other processes.
    fn publish(&self, state: &State) {
        let Some(ledger) = self.ledger.get() else {
            return;
        };
        // With every job slot held, what waits waits for a slot, not for
        // memory: the host's other processes need give none back.
        let for_memory = state.holders < self.slots;
        let held = crate::storage_ledger::Held {
            bytes: state.reserved,
            ahead: state.yielding.len() as u64,
            due_waiting: for_memory && state.waiting.iter().any(Waiting::first_rank),
            frame_waiting: for_memory
                && state
                    .waiting
                    .iter()
                    .any(|waiting| waiting.urgency == Urgency::FrameVerification),
            due_overdue: for_memory && due_overdue(state),
            settling: settling_bytes(state),
        };
        if let Err(error) = ledger.publish(held) {
            if !self.ledger_warned.swap(true, Ordering::Relaxed) {
                warn!(dir = %ledger.dir().display(), %error, scope = "this node",
                    action = "check the free space and permissions of this directory",
                    "storage job admission record not written: the node's other processes on \
                     this host admit their jobs without what this one holds; logged once");
            }
        }
    }

    /// With the host's other processes ([`install_host_ledger`]), a pass
    /// over the waiting reservations ([`Self::admit_waiting`]) periodically,
    /// also with none waiting here: work
    /// due now in another process asks labelling ahead here to give its
    /// memory back.
    fn look_elsewhere(&self, state: &mut State) {
        // Native verifier admission has a short deadline: other processes
        // must see its request and release ahead work before that expires.
        let interval = if self.strict_due {
            Duration::from_millis(250)
        } else {
            RECHECK
        };
        if self.ledger.get().is_some() && state.last_pass.is_none_or(|at| at.elapsed() >= interval)
        {
            self.admit_waiting(state);
        }
    }

    /// While work due now in another process waits for memory, or runs
    /// alone beyond the share, ask this process's labelling ahead to give
    /// its memory back ([`Reservation::yield_requested`]).
    fn yield_to_elsewhere(&self, state: &mut State) {
        let wanted = state.others.due_waiting || state.alone_elsewhere;
        if wanted {
            let mut asked = 0usize;
            for yielding in state.yielding.values_mut() {
                if !yielding.asked {
                    yielding.asked = true;
                    yielding.to = Some(YieldedTo::OtherProcess);
                    asked += 1;
                }
            }
            if asked > 0 || !state.yielding_elsewhere {
                info!(
                    asked,
                    other_processes_bytes = state.others.bytes,
                    alone_elsewhere = state.alone_elsewhere,
                    "storage jobs ahead give memory back to another process of the node on this \
                     host: its work due now waits for memory or runs alone; no more labelling \
                     ahead starts here until it has its memory: an expected wait"
                );
            }
        } else if state.yielding_elsewhere {
            info!(
                "storage jobs ahead may start again: no other process of the node on this \
                   host waits for memory for work due now"
            );
        }
        state.yielding_elsewhere = wanted;
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Log what the reservations did in GLOBAL's `epoch`, which ended: a
    /// wait still under way counts as long as it lasted, and one across
    /// epochs in each of them.
    fn epoch_ended(&self, epoch: u64) {
        let mut state = self.state();
        let State {
            memory_use,
            waiting,
            ..
        } = &mut *state;
        for waiting in waiting.iter() {
            memory_use.waited(waiting.asked.elapsed(), waiting.label);
        }
        let now = memory_use::Now {
            reserved: state.reserved,
            holders: state.holders,
            waiting: state.waiting.len(),
            share: state.last_look.map(|look| look.share),
        };
        let ended = state.memory_use.end_epoch(now);
        drop(state);
        if let Some(ended) = ended {
            ended.log(epoch, now);
        }
    }

    /// Bytes the reservations held come to now.
    pub fn held_bytes(&self) -> u64 {
        self.state().reserved
    }

    /// Reserve `bytes` ([`reserve`]).
    pub fn reserve(&'static self, bytes: u64) -> Reservation {
        self.reserve_with(bytes, Urgency::Due)
    }

    /// Reserve `bytes` for work of `urgency` ([`reserve`], [`reserve_ahead`]):
    /// work ahead in the order asked, giving its memory back when asked.
    pub fn reserve_with(&'static self, bytes: u64, urgency: Urgency) -> Reservation {
        let Some(reservation) = self.reserve_until(bytes, urgency, &|| false) else {
            unreachable!("a reservation whose work never expires does not leave the queue")
        };
        reservation
    }

    /// Reserve `bytes` for work of `urgency`, or `None` once `expired` says
    /// its work is of no use any more while it waits, looked at whenever it
    /// looks at the memory again ([`reserve_until`]): work ahead in the
    /// order asked, giving its memory back when asked.
    pub fn reserve_until(
        &'static self,
        bytes: u64,
        urgency: Urgency,
        expired: &dyn Fn() -> bool,
    ) -> Option<Reservation> {
        self.reserve_ordered(bytes, urgency, None, true, expired)
    }

    /// [`Self::reserve_until`] for work that may start alone near its
    /// window's end, as `near` says ([`reserve_until_near`]).
    #[cfg(test)]
    pub fn reserve_until_near(
        &'static self,
        bytes: u64,
        urgency: Urgency,
        expired: &dyn Fn() -> bool,
        near: &dyn Fn() -> bool,
    ) -> Option<Reservation> {
        let near = Near {
            reached: near,
            from: None,
        };
        self.reserve_classed(
            bytes,
            urgency,
            None,
            true,
            false,
            false,
            expired,
            Some(near),
        )
    }

    /// [`reserve_until_near`] under this admission.
    fn reserve_due_near(
        &'static self,
        bytes: u64,
        expired: &dyn Fn() -> bool,
        near: &dyn Fn() -> bool,
        near_from: u64,
    ) -> Option<Reservation> {
        let near = Near {
            reached: near,
            from: Some(near_from),
        };
        self.reserve_classed(
            bytes,
            Urgency::Due,
            None,
            true,
            false,
            false,
            expired,
            Some(near),
        )
    }

    /// [`reserve_behind_due`] under this admission.
    fn reserve_behind_due(
        &'static self,
        bytes: u64,
        expired: &dyn Fn() -> bool,
        near: &dyn Fn() -> bool,
        near_from: u64,
    ) -> Option<Reservation> {
        let order = AheadOrder {
            deferrable: false,
            seat_leaves: 0,
            seat: self.next_ticket(),
            leaf: 0,
        };
        let near = Near {
            reached: near,
            from: Some(near_from),
        };
        self.reserve_classed(
            bytes,
            Urgency::Due,
            Some(order),
            true,
            false,
            false,
            expired,
            Some(near),
        )
    }

    /// [`reserve_until_near`] for work of `epoch` whose result GLOBAL takes
    /// in the frames from `window.start` until `window.end`, which it
    /// refuses: near its end in the window's last share
    /// ([`crate::storage_snapshot::near_end_from`]). `None` once this
    /// process saw GLOBAL reach that end while it waits, warned here once a
    /// job, or once the node is stopping, not warned: its lane and what it
    /// holds go to work whose result still counts.
    pub(crate) fn reserve_in_window(
        &'static self,
        bytes: u64,
        epoch: u64,
        window: std::ops::Range<u64>,
    ) -> Option<Reservation> {
        let started = Instant::now();
        let reached =
            |at: u64| crate::storage_snapshot::global_frame().is_some_and(|frame| frame >= at);
        let near_from = crate::storage_snapshot::near_end_from(window.start, window.end);
        let reservation = self.reserve_due_near(
            bytes,
            &|| reached(window.end) || (self.stopping)(),
            &|| reached(near_from),
            near_from,
        );
        if reservation.is_none() && !(self.stopping)() {
            let job = job_name();
            let warned = job
                .as_ref()
                .is_some_and(|job| job.wait_ended.swap(true, Ordering::SeqCst));
            if !warned {
                warn!(
                    epoch,
                    window_end = window.end,
                    bytes,
                    waited_seconds = started.elapsed().as_secs(),
                    lane = job.as_ref().map(|job| job.lane.as_str()),
                    label = job.as_ref().map(|job| job.label),
                    "the wait for storage memory ended because its window closed: GLOBAL refuses \
                     the job's result from `window_end`, so it is not made and its lane's next \
                     job runs now. If it repeats, free memory (other applications, the database \
                     cache, the worker count)"
                );
            }
        }
        reservation
    }

    /// What a verifier reservation of `bytes` waiting now sees.
    fn verifier_sample(&self, state: &State, bytes: u64) -> crate::verifier_memory_wait::Sample {
        let look = state.last_look;
        let memory = (self.memory)();
        crate::verifier_memory_wait::Sample {
            bytes,
            limit: binding_limit(
                state.holders,
                self.slots,
                state.reserved.saturating_add(state.others.bytes),
                bytes,
                look.map(|look| look.share),
            ),
            available: look.map(|look| look.available),
            idle_available: look.map(|look| look.idle_available),
            share: look.map(|look| look.share),
            reserved: state.reserved,
            other_processes_bytes: state.others.bytes,
            jobs: state.holders,
            slots: self.slots,
            pressure: memory.pressure,
            capacity: memory.capacity,
        }
    }

    /// [`reserve_verifier_until`] on this admission.
    pub fn reserve_verifier(
        &'static self,
        bytes: u64,
        deadline: Instant,
        frame: FrameCheck,
    ) -> Option<Reservation> {
        let stopping = self.stopping;
        // A frame's check may run alone. Queued, off the engine's thread, it
        // also keeps its place past its caller's deadline: work ahead yields
        // to it, and other work due now waits while it does, here and in the
        // host's other processes, so the jobs holding memory drain and it
        // fits, or runs alone. On the engine's thread, or the
        // lanes it waits on, it keeps its caller's deadline: the engine
        // never blocks for memory, and the frame retries.
        let (deadline, urgency) = match frame {
            FrameCheck::Queued => {
                let place = Instant::now() + self.frame_verifier_wait;
                (deadline.max(place), Urgency::FrameVerification)
            }
            FrameCheck::Inline => (deadline, Urgency::FrameVerification),
            FrameCheck::No => (deadline, Urgency::Verification),
        };
        let expired = || Instant::now() >= deadline || stopping();
        if stopping() {
            return None;
        }
        // Like verifier slot admission, try once even for a zero wait budget.
        // The deadline cancels waiting; it does not forbid an immediate grant.
        self.reserve_until(bytes, urgency, &expired)
            .filter(|_| !stopping())
    }

    /// A ticket: the order reservations and seats ([`ahead_place`]) asked.
    fn next_ticket(&self) -> u64 {
        let mut state = self.state();
        let ticket = state.next_ticket;
        state.next_ticket += 1;
        ticket
    }

    /// [`Self::reserve_until`], work ahead waiting in `order` (the order
    /// asked if none) and giving its memory back when asked if it `yields`;
    /// counted against [`AHEAD_JOBS`].
    pub fn reserve_ordered(
        &'static self,
        bytes: u64,
        urgency: Urgency,
        order: Option<AheadOrder>,
        yields: bool,
        expired: &dyn Fn() -> bool,
    ) -> Option<Reservation> {
        self.reserve_classed(bytes, urgency, order, yields, false, false, expired, None)
    }

    /// [`Self::reserve_ordered`] for work ahead, in parallel
    /// ([`ahead_in_parallel`]) or not.
    pub fn reserve_ahead_in(
        &'static self,
        bytes: u64,
        order: Option<AheadOrder>,
        yields: bool,
        parallel: bool,
        expired: &dyn Fn() -> bool,
    ) -> Option<Reservation> {
        self.reserve_classed(
            bytes,
            Urgency::Ahead,
            order,
            yields,
            parallel,
            false,
            expired,
            None,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "one private entry for every class of reservation; each caller names its own"
    )]
    fn reserve_classed(
        &'static self,
        bytes: u64,
        urgency: Urgency,
        order: Option<AheadOrder>,
        yields: bool,
        parallel: bool,
        settles: bool,
        expired: &dyn Fn() -> bool,
        near: Option<Near<'_>>,
    ) -> Option<Reservation> {
        let parallel = parallel && urgency == Urgency::Ahead;
        let near = near.filter(|_| urgency == Urgency::Due);
        // Strict admission alone waits for it to start work alone.
        let alone_from_frame = near.filter(|_| self.strict_due).and_then(|near| near.from);
        // Not under the lock, as `expired`.
        let mut is_near = near.is_some_and(|near| (near.reached)());
        let job = job_name();
        let label = job.as_ref().map_or(urgency.label(), |job| job.label);
        let started = Instant::now();
        let mut state = self.state();
        self.verifier_wait_lapsed(&mut state, Instant::now());
        let ticket = state.next_ticket;
        state.next_ticket += 1;
        // Work due now goes before every reservation for work ahead, and
        // before larger ones for work due now: the shortest ends first. Given
        // an order, work due now waits in it, behind the rest.
        let place = match (urgency, order) {
            (Urgency::Due | Urgency::Verification | Urgency::FrameVerification, None) => {
                (0, bytes, ticket, 0, 0)
            }
            (_, order) => {
                let order = order.unwrap_or(AheadOrder {
                    deferrable: false,
                    seat_leaves: 0,
                    seat: ticket,
                    leaf: 0,
                });
                (
                    1 + u8::from(order.deferrable),
                    u64::from(order.seat_leaves),
                    order.seat,
                    order.leaf,
                    ticket,
                )
            }
        };
        let position = state
            .waiting
            .iter()
            .position(|waiting| waiting.place > place)
            .unwrap_or(state.waiting.len());
        state.waiting.insert(
            position,
            Waiting {
                ticket,
                label,
                asked: started,
                urgency,
                bytes,
                place,
                yields: yields && urgency == Urgency::Ahead,
                parallel,
                settles,
                near: is_near,
            },
        );
        state.stale = true;
        let entered = state.looks_taken;
        let mut waited = false;
        // A seal's job notes its waits for memory for the seal's line.
        let seal = job
            .as_ref()
            .and_then(|job| job.seal.as_ref())
            .filter(|_| !urgency.verification());
        let mut seal_wait = None;
        let mut logged = started;
        let mut near_wait: Option<NearWait> = None;
        while !self.take_grant(&mut state, ticket) {
            if urgency.verification() {
                // The proof verifier's own lines, not a storage job's: its
                // checks' starvation, over the reservations its callers
                // retry ([`Self::verifier_starved`]).
                let first = !waited;
                waited = true;
                self.verifier_starved(&mut state, bytes, urgency, first);
                // A zero admission wait means try once, then refuse promptly.
                drop(state);
                let gone = expired();
                state = self.state();
                if gone {
                    self.leave(state, ticket, urgency, label, bytes, started, None);
                    return None;
                }
            }
            let refusal = state.near_refused.get(&ticket).copied();
            if !waited {
                waited = true;
                let limit = self.limit(&state, bytes);
                seal_wait = seal.map(|seal| SealWait::begin(seal, bytes, entered, &state, limit));
                let (labelling, cap) = (
                    self.ahead_holding(&state, parallel),
                    self.beside_due_cap(&state)
                        .unwrap_or(usize::MAX)
                        .min(self.ahead_cap(&state, parallel)),
                );
                let look = state.last_look;
                if yields && urgency == Urgency::Ahead && self.ahead_full(&state, parallel) {
                    info!(
                        bytes,
                        labelling_ahead = labelling,
                        cap,
                        parallel,
                        labelling_now = state.labelling_now,
                        "storage job ahead waits for a labelling slot: only cap leaves are \
                         labelled ahead at once, fewer while a renewal's leaf is labelled now, \
                         for the memory and cores that work takes; it starts in its order once \
                         one of them ends: an expected wait"
                    );
                } else if refusal.is_none() {
                    info!(
                        lane = job.as_ref().map(|job| job.lane.as_str()),
                        label = job.as_ref().map(|job| job.label),
                        epoch = job.as_ref().and_then(|job| job.epoch),
                        seal_epoch = seal.map(|seal| seal.epoch),
                        filter = seal.map(|seal| seal.shown.as_str()),
                        bytes,
                        limit,
                        reserved = state.reserved,
                        other_processes_bytes = state.others.bytes,
                        jobs = state.holders,
                        slots = self.slots,
                        available = look.map(|look| look.available),
                        idle_available = look.map(|look| look.idle_available),
                        window_low = look.map(|look| look.window_low),
                        share = look.map(|look| look.share),
                        pressure = (self.memory)().pressure,
                        ahead = state
                            .waiting
                            .iter()
                            .position(|waiting| waiting.ticket == ticket)
                            .unwrap_or(0),
                        due = urgency != Urgency::Ahead,
                        frame_check_waits = frame_check_waits(&state),
                        alone_from_frame,
                        global_frame = crate::storage_snapshot::global_frame(),
                        "storage job waits to start: `limit` is what binds: memory (the \
                         reservations held plus this job exceed the share), job_slots (every \
                         slot is held) or queue_order (it would fit, but a job ahead of it in \
                         order waits for memory and holds its place); work due now also waits \
                         while frame_check_waits (a finalized frame's check, here or in \
                         another process of the node, waits for the memory jobs hold); an \
                         expected wait that ends when a job ends, or, with `alone_from_frame`, \
                         when the memory pressure returns to normal: else it is tried alone from \
                         that GLOBAL frame, near its window's end (`global_frame`: the latest \
                         seen)"
                    );
                }
            }
            if let Some(refusal) = refusal {
                let now = Instant::now();
                let begins = near_wait.is_none();
                let wait = near_wait.get_or_insert(NearWait {
                    since: now,
                    reason: refusal.reason,
                    logged: refusal.reason,
                });
                wait.reason = refusal.reason;
                let quiet = now.saturating_duration_since(logged);
                let changed = wait.logged != refusal.reason && quiet >= self.near_reason_every;
                if begins || changed || quiet >= self.due_wait_repeat {
                    logged = now;
                    wait.logged = refusal.reason;
                    let since = wait.since;
                    self.log_near_refused(&state, job.as_ref(), bytes, refusal, since, started);
                }
            }
            // Read after the pass that refused it: what it waits under now.
            if let Some(wait) = &mut seal_wait {
                wait.limit = self.limit(&state, bytes);
            }
            state = self
                .changed
                .wait_timeout(
                    state,
                    if urgency.verification() {
                        RECHECK.min(Duration::from_millis(25))
                    } else {
                        RECHECK
                    },
                )
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            // Not under the lock: the caller's look may take its own.
            drop(state);
            let gone = expired();
            let now_near = near.is_some_and(|near| (near.reached)());
            state = self.state();
            if now_near != is_near {
                is_near = now_near;
                if let Some(waiting) = state.waiting.iter_mut().find(|w| w.ticket == ticket) {
                    waiting.near = now_near;
                }
                state.stale = true;
            }
            if urgency.verification() {
                // A different process may have yielded since the last look.
                state.stale = true;
            }
            // The verifier's wait ends on time, not only at its next
            // reservation.
            self.verifier_wait_lapsed(&mut state, Instant::now());
            // Another waiter's pass may have granted this one: the look that
            // did is no look it waited on.
            if let Some(wait) = &mut seal_wait {
                if !state.granted.contains(&ticket) {
                    wait.look(&state);
                }
            }
            if gone {
                self.leave(state, ticket, urgency, label, bytes, started, near_wait);
                return None;
            }
            // Refused near its window's end, what refuses it is logged
            // instead; near it with no pass yet to refuse it, this is.
            if urgency == Urgency::Due
                && !state.near_refused.contains_key(&ticket)
                && logged.elapsed() >= self.due_wait_repeat
            {
                logged = Instant::now();
                let look = state.last_look;
                let limit = self.limit(&state, bytes);
                info!(
                    lane = job.as_ref().map(|job| job.lane.as_str()),
                    label = job.as_ref().map(|job| job.label),
                    epoch = job.as_ref().and_then(|job| job.epoch),
                    seal_epoch = seal.map(|seal| seal.epoch),
                    filter = seal.map(|seal| seal.shown.as_str()),
                    bytes,
                    limit,
                    waited_seconds = started.elapsed().as_secs(),
                    reserved = state.reserved,
                    other_processes_bytes = state.others.bytes,
                    jobs = state.holders,
                    available = look.map(|look| look.available),
                    share = look.map(|look| look.share),
                    pressure = (self.memory)().pressure,
                    alone_from_frame,
                    global_frame = crate::storage_snapshot::global_frame(),
                    "storage job due now still waits to start: `limit` is what binds, and \
                     `alone_from_frame` when it is tried alone, as in its `storage job waits to \
                     start` line; its lane's later jobs wait behind it. Logged every 10 minutes \
                     it waits"
                );
            }
        }
        // Granted: the seal's wait ends.
        drop(seal_wait);
        let jobs = state.holders;
        let look = state.last_look;
        state
            .memory_use
            .granted(bytes, label, started.elapsed(), urgency.verification());
        if urgency.verification() {
            state
                .verifier_starved
                .admitted(urgency == Urgency::FrameVerification);
            log_verifier_wait(state.verifier_wait.admitted(Instant::now()));
        }
        drop(state);
        if waited && !urgency.verification() {
            info!(
                lane = job.as_ref().map(|job| job.lane.as_str()),
                label = job.as_ref().map(|job| job.label),
                epoch = job.as_ref().and_then(|job| job.epoch),
                seal_epoch = seal.map(|seal| seal.epoch),
                filter = seal.map(|seal| seal.shown.as_str()),
                bytes,
                jobs,
                due = urgency != Urgency::Ahead,
                near = is_near,
                near_refused_by = near_wait.map(|wait| wait.reason.name()),
                near_refused_seconds = near_wait.map(|wait| wait.since.elapsed().as_secs_f64()),
                seconds = started.elapsed().as_secs_f64(),
                pressure = (self.memory)().pressure,
                available = look.map(|look| look.available),
                share = look.map(|look| look.share),
                "storage job has its memory: `pressure` (macOS: normal 1, warning 2, critical \
                 4), `available` and `share` as last looked; `near` work due near its window's \
                 end may start alone within the host's room; `near_refused_seconds` how long \
                 it was refused there, last by `near_refused_by`"
            );
        }
        // The next in line may fit beside this one.
        self.changed.notify_all();
        Some(Reservation {
            admission: self,
            bytes,
            ticket,
            labelling: false,
            verification: urgency.verification(),
            label,
        })
    }

    /// Warn that work of `bytes` due now, near its window's end, was
    /// refused by `refusal`, `since` when and waiting since `started`.
    fn log_near_refused(
        &self,
        state: &State,
        job: Option<&JobName>,
        bytes: u64,
        refusal: NearRefusal,
        since: Instant,
        started: Instant,
    ) {
        let seal = job.and_then(|job| job.seal.as_ref());
        let look = state.last_look;
        warn!(
            lane = job.map(|job| job.lane.as_str()),
            label = job.map(|job| job.label),
            epoch = job.and_then(|job| job.epoch),
            seal_epoch = seal.map(|seal| seal.epoch),
            filter = seal.map(|seal| seal.shown.as_str()),
            reason = refusal.reason.name(),
            bytes,
            capacity = refusal.memory.capacity,
            pressure = refusal.memory.pressure,
            other_processes_bytes = state.others.bytes,
            alone_lock_elsewhere =
                state.alone_elsewhere || refusal.reason == NearReason::AloneLockHeld,
            reserved = state.reserved,
            jobs = state.holders,
            slots = self.slots,
            available = look.map(|look| look.available),
            share = look.map(|look| look.share),
            refused_seconds = since.elapsed().as_secs(),
            waited_seconds = started.elapsed().as_secs(),
            scope = "this node",
            action = refusal.reason.action(),
            "storage job due now is refused near its window's end: `reason` is what refused it, \
             `action` what ends that. If it lasts, the window passes: a seat renews without its \
             storage registration, a settlement's storage share is withheld. Logged every 10 \
             minutes it lasts and, at most once a minute, when `reason` changes; the job's next \
             line with `near_refused_seconds` says it started or gave up"
        );
    }

    /// The [`binding_limit`] of a reservation of `bytes` waiting now.
    fn limit(&self, state: &State, bytes: u64) -> &'static str {
        binding_limit(
            state.holders,
            self.slots,
            state.reserved.saturating_add(state.others.bytes),
            bytes,
            state.last_look.map(|look| look.share),
        )
    }

    /// Whether `ticket`'s reservation was granted, after a pass over the
    /// waiting ones ([`Admission::admit_waiting`]) when one changed since the
    /// last or [`RECHECK`] passed; taken up if so.
    fn take_grant(&self, state: &mut State, ticket: u64) -> bool {
        if state.stale || state.last_pass.is_none_or(|at| at.elapsed() >= RECHECK) {
            self.admit_waiting(state);
        }
        if !state.granted.remove(&ticket) {
            return false;
        }
        state.passed.remove(&ticket);
        true
    }

    /// Grant the waiting reservations that fit now, in their order
    /// ([`State::waiting`]), first fit: one that does not fit lets later ones
    /// that do pass it, except that
    /// - work ahead never passes work due now: granted, it would be asked to
    ///   give its memory back at once ([`Reservation::yield_requested`]);
    /// - work ahead that could be done when needed passes work ahead that
    ///   could not only while none is asked to give memory back to it, and
    ///   counts as no pass of it: it fills the memory the other cannot use,
    ///   and gives it back once the other would fit;
    /// - labelling ahead waits while as many leaves are labelled ahead as
    ///   may be ([`Self::ahead_cap`]), whatever the memory, and is not
    ///   counted as passed meanwhile;
    /// - nothing of its rank passes one passed [`PASS_LIMIT`] times by its
    ///   rank, or first passed [`PASS_WINDOW`] ago. It holds its place until
    ///   it fits beside the jobs holding memory, at the latest once they end
    ///   and it runs alone. Work ahead that does not fit with no job holding
    ///   memory holds no place: no job ending will make it fit;
    /// - other work due now waits while a check a finalized frame waits on
    ///   waits for memory, here or in the host's other processes
    ///   ([`frame_check_waits`]), so the jobs holding memory drain and the
    ///   check fits, or runs alone. It counts no pass of the check and holds
    ///   no place: one passed [`PASS_LIMIT`] times would keep a check behind
    ///   it waiting. Held back past [`PASS_LIMIT`] frames' checks granted
    ///   here or [`PASS_WINDOW`], work that fits once no job holds memory
    ///   takes its place: frames' checks, here and in the host's other
    ///   processes, wait until it starts or leaves its queue
    ///   ([`Self::frame_held_over`], [`due_overdue`]).
    ///
    /// Settlements that fit beside the jobs' share start first, in no
    /// one's place ([`Self::settle_beside`]).
    ///
    /// Then asks work ahead holding memory to give it back, as much as the
    /// first in line lack ([`Self::ask_yields`]).
    ///
    /// All of it in this process's turn to decide among the host's
    /// ([`Self::grant_turn`]), ending once its record is written; when
    /// another process has the turn the pass is put off, what changed stays
    /// [`State::stale`], and the next one looks after [`RECHECK`].
    fn admit_waiting(&self, state: &mut State) {
        state.last_pass = Some(Instant::now());
        let Some(_turn) = self.grant_turn(state) else {
            return;
        };
        state.stale = false;
        #[cfg(test)]
        {
            state.passes += 1;
            state.passed_below = state.next_ticket;
        }
        state.near_refused.clear();
        self.read_others(state);
        let mut granted = self.settle_beside(state);
        self.yield_to_elsewhere(state);
        self.ask_yields(state);
        let asked = state.yielding.values().any(|yielding| yielding.asked);
        let over = self.frame_held_over(state);
        let mut skipped: Vec<(u64, u8)> = Vec::new();
        // The rank of one holding its place: nothing of its rank passes it.
        let mut holding: Option<u8> = None;
        // Work ahead granted, and the bytes of work ahead that did not fit
        // with no job holding memory.
        let (mut ahead_granted, mut alone_short) = (false, None);
        let mut index = 0;
        while index < state.waiting.len() && state.holders < self.slots {
            let waiting = state.waiting[index];
            let rank = waiting.rank();
            let most_urgent_skipped = skipped.iter().map(|&(_, rank)| rank).min();
            if most_urgent_skipped.is_some_and(|skipped| skipped < rank && (skipped == 0 || asked))
            {
                break;
            }
            if holding == Some(rank) {
                self.near_refused(state, waiting, NearReason::QueueOrder);
                index += 1;
                continue;
            }
            if waiting.yields && self.ahead_full(state, waiting.parallel) {
                index += 1;
                continue;
            }
            if matches!(waiting.urgency, Urgency::Due | Urgency::Verification)
                && frame_check_waits(state)
                && !over.contains(&waiting.ticket)
            {
                let now = Instant::now();
                state.frame_held.entry(waiting.ticket).or_insert(FrameHeld {
                    first: now,
                    grants: 0,
                    logged: false,
                });
                self.near_refused(state, waiting, NearReason::FrameCheckWaits);
                index += 1;
                continue;
            }
            if waiting.urgency == Urgency::FrameVerification
                && (state.others.due_overdue
                    || over
                        .iter()
                        .any(|&ticket| state.waiting.iter().any(|w| w.ticket == ticket)))
            {
                index += 1;
                continue;
            }
            let alone = state.holders == 0;
            state.refused = None;
            if self.fits(state, waiting.bytes, waiting.urgency, waiting.near) {
                ahead_granted |= waiting.urgency == Urgency::Ahead;
                state.waiting.remove(index);
                state.reserved = state.reserved.saturating_add(waiting.bytes);
                if waiting.urgency.verification() {
                    state.verifier_bytes = state.verifier_bytes.saturating_add(waiting.bytes);
                }
                state.holders += 1;
                state.granted.insert(waiting.ticket);
                if waiting.settles {
                    state.settling.insert(waiting.ticket, waiting.bytes);
                }
                if waiting.urgency == Urgency::FrameVerification {
                    for held in state.frame_held.values_mut() {
                        held.grants = held.grants.saturating_add(1);
                    }
                }
                if let Some(lock) = state.alone_pending.take() {
                    state.alone = Some((waiting.ticket, lock));
                }
                if waiting.yields {
                    state.yielding.insert(
                        waiting.ticket,
                        Yielding {
                            rank,
                            bytes: waiting.bytes,
                            millionths: 0,
                            asked: false,
                            to: None,
                            parallel: waiting.parallel,
                            batch: BatchId::default(),
                        },
                    );
                }
                let now = Instant::now();
                for &(passed, _) in skipped.iter().filter(|&&(_, skipped)| skipped == rank) {
                    let entry = state.passed.entry(passed).or_insert(Passed {
                        times: 0,
                        first: now,
                        holding: false,
                    });
                    entry.times = entry.times.saturating_add(1);
                }
                granted = true;
                continue;
            }
            let reason = if !alone {
                NearReason::HeldHere
            } else if state.others.bytes > 0 {
                NearReason::HeldElsewhere
            } else {
                NearReason::AloneLockHeld
            };
            self.near_refused(state, waiting, reason);
            if alone && waiting.urgency == Urgency::Ahead {
                alone_short.get_or_insert(waiting.bytes);
            } else if self.holds_place(state, waiting.ticket, waiting.urgency, waiting.bytes) {
                holding = Some(rank);
            }
            skipped.push((waiting.ticket, rank));
            index += 1;
        }
        // A pass only adds to what is held: its end is its most.
        let reserved = state.reserved;
        state.memory_use.held(reserved);
        // Not looked at: every slot is held.
        state.refused = None;
        for unseen in index..state.waiting.len() {
            let waiting = state.waiting[unseen];
            self.near_refused(state, waiting, NearReason::HeldHere);
        }
        state.overdue = over
            .into_iter()
            .filter(|&ticket| state.waiting.iter().any(|w| w.ticket == ticket))
            .collect();
        self.note_held_back(state, ahead_granted, alone_short);
        if granted {
            self.ask_yields(state);
            self.changed.notify_all();
        }
        self.publish(state);
    }

    /// Note that this pass refused `waiting`, if near its window's end, for
    /// `reason` or what [`Self::fits`] noted ([`State::refused`]); larger
    /// than the host's capacity, for that whatever else holds: it stays
    /// refused once the rest ends.
    fn near_refused(&self, state: &mut State, waiting: Waiting, reason: NearReason) {
        let noted = state.refused.take();
        if !waiting.near {
            return;
        }
        let mut refusal = noted.unwrap_or_else(|| NearRefusal {
            reason,
            memory: (self.memory)(),
        });
        if refusal
            .memory
            .capacity
            .is_some_and(|capacity| waiting.bytes > capacity)
        {
            refusal.reason = NearReason::OverCapacity;
        }
        state.near_refused.insert(waiting.ticket, refusal);
    }

    /// The work due now held back while frames' checks waited for memory
    /// ([`frame_check_waits`]) that takes its place: held back past
    /// [`PASS_LIMIT`] of them granted in this process, or [`PASS_WINDOW`],
    /// so a stream of checks running alone one after another keeps it
    /// waiting no longer. Only work that fits once no job holds memory:
    /// the checks wait for it, and one that never would fit would keep
    /// every frame from executing. Nor work that goes behind other work due
    /// now ([`reserve_behind_due`]). Forgets what no longer waits; logged
    /// once per reservation, but a verification not at all: its wait is
    /// the proof verifier's.
    ///
    /// The bound counts from when it was first held back, not restarted
    /// while no check waits: checks running one after another leave such
    /// moments (one runs, the next not yet asked), and a restart there
    /// would hold it back afresh with every check. So work held back once
    /// and then waiting [`PASS_WINDOW`] for memory beside other jobs takes
    /// its place before the next check; only work that would fit alone.
    fn frame_held_over(&self, state: &mut State) -> Vec<u64> {
        let State {
            frame_held,
            waiting,
            ..
        } = &mut *state;
        frame_held.retain(|ticket, _| waiting.iter().any(|w| w.ticket == *ticket));
        let due: Vec<Waiting> = waiting
            .iter()
            .filter(|w| matches!(w.urgency, Urgency::Due | Urgency::Verification))
            .filter(|w| w.first_rank())
            .filter(|w| {
                frame_held.get(&w.ticket).is_some_and(|held| {
                    held.grants >= PASS_LIMIT || held.first.elapsed() >= self.pass_window
                })
            })
            .copied()
            .collect();
        if due.is_empty() {
            return Vec::new();
        }
        let share = self.share(state);
        let mut over = Vec::new();
        for w in due {
            let alone = w.urgency == Urgency::Due && !self.strict_due;
            if !alone && share.is_none_or(|share| w.bytes > share) {
                continue;
            }
            if let Some(held) = state.frame_held.get_mut(&w.ticket) {
                // A verification's wait is the proof verifier's, logged as
                // its checks' starvation ([`Self::verifier_starved`]).
                if !held.logged && !w.urgency.verification() {
                    held.logged = true;
                    info!(
                        bytes = w.bytes,
                        seconds = held.first.elapsed().as_secs_f64(),
                        frame_checks_granted = held.grants,
                        "storage job due now takes its place before frames' proof checks: they \
                         held it back while waiting for memory past the bound; frames' checks \
                         here and in the node's other processes on this host wait until it \
                         starts: an expected wait"
                    );
                }
            }
            over.push(w.ticket);
        }
        over
    }

    /// Note work ahead held back for memory ([`State::held_back`]) after a
    /// pass: it began to be when work ahead of `alone_short` bytes did not
    /// fit with no job holding memory, and ends once work ahead is granted
    /// or none waits. Logged as it begins and ends, and warned of once it
    /// lasted [`AHEAD_HELD_BACK_WARN`], at most once as long.
    fn note_held_back(&self, state: &mut State, ahead_granted: bool, alone_short: Option<u64>) {
        let ahead_waits = state
            .waiting
            .iter()
            .any(|waiting| waiting.urgency == Urgency::Ahead);
        if ahead_granted || !ahead_waits {
            let outcome = if ahead_granted {
                "work ahead has its memory"
            } else {
                "no work ahead waits: done, or given up at its epoch's snapshot frame"
            };
            self.end_held_back(state, outcome);
            return;
        }
        let look = state.last_look;
        let (available, share) = (look.map(|look| look.available), look.map(|look| look.share));
        match (state.held_back.is_some(), alone_short) {
            (true, Some(bytes)) => {
                if let Some(held_back) = state.held_back.as_mut() {
                    held_back.bytes = bytes;
                }
            }
            (true, None) => {}
            (false, None) => return,
            (false, Some(bytes)) => {
                info!(
                    bytes,
                    available,
                    share,
                    needs_available = needs_available(bytes),
                    waiting_ahead = state
                        .waiting
                        .iter()
                        .filter(|waiting| waiting.urgency == Urgency::Ahead)
                        .count(),
                    "storage jobs ahead held back for memory: no job holds memory, yet the work \
                     ahead needs more than the jobs' share of what this host has available; work \
                     due now still runs whatever its size. It starts once this host has \
                     needs_available bytes available, or is given up at its epoch's snapshot \
                     frame, from which the snapshot labels its leaves itself: an expected wait \
                     on a host short of memory"
                );
                state.held_back = Some(HeldBack {
                    since: Instant::now(),
                    bytes,
                    warned: None,
                });
            }
        }
        let Some(held_back) = state.held_back.as_mut() else {
            return;
        };
        let last = held_back.warned.unwrap_or(held_back.since);
        if last.elapsed() < self.held_back_warn {
            return;
        }
        held_back.warned = Some(Instant::now());
        warn!(
            bytes = held_back.bytes,
            available,
            share,
            needs_available = needs_available(held_back.bytes),
            seconds = held_back.since.elapsed().as_secs_f64(),
            "storage jobs ahead held back for memory for a whole epoch: this host has too little \
             memory available to label leaves ahead, so each snapshot labels its leaves itself \
             within its renewal's grace, and a seat whose leaf cannot be labelled in time renews \
             without a storage registration that epoch; free memory on this host (fewer data workers, other \
             processes) so that needs_available bytes are available"
        );
    }

    /// End work ahead held back for memory ([`Self::note_held_back`]),
    /// logged with `outcome`.
    fn end_held_back(&self, state: &mut State, outcome: &'static str) {
        let Some(held_back) = state.held_back.take() else {
            return;
        };
        info!(
            seconds = held_back.since.elapsed().as_secs_f64(),
            bytes = held_back.bytes,
            available = state.last_look.map(|look| look.available),
            outcome,
            "storage jobs ahead no longer held back for memory"
        );
    }

    /// Ask work ahead holding memory ([`State::yielding`]) less urgent than
    /// the first in line to give it back, as much as those of that rank
    /// lack: the least urgent first, of those the least advanced
    /// ([`Reservation::progress`]), until as many of them as can fit would.
    /// None when even all of it would not let the first fit (work due now
    /// holds the rest, or it needs more than the share and may not run
    /// beyond it: [`Self::alone_beyond_share`]): it would give its memory
    /// back for nothing.
    fn ask_yields(&self, state: &mut State) {
        let Some(head) = state.waiting.front().map(Waiting::rank) else {
            return;
        };
        let mut candidates: Vec<(u64, Yielding)> = state
            .yielding
            .iter()
            .filter(|(_, yielding)| yielding.rank > head)
            .map(|(&ticket, yielding)| (ticket, yielding.clone()))
            .collect();
        if candidates.is_empty() {
            return;
        }
        // Those asked already first: they are leaving.
        candidates.sort_by_key(|(ticket, yielding)| {
            (
                !yielding.asked,
                std::cmp::Reverse(yielding.rank),
                yielding.millionths,
                std::cmp::Reverse(*ticket),
            )
        });
        let wanted: Vec<(u64, bool, bool)> = state
            .waiting
            .iter()
            .take_while(|waiting| waiting.rank() == head)
            .map(|waiting| (waiting.bytes, waiting.yields, waiting.parallel))
            .collect();
        let share = self.share(state);
        // Any of them, not only the first: one that does not fit lets the
        // later ones pass.
        let beyond_share = state
            .waiting
            .iter()
            .take_while(|waiting| waiting.rank() == head)
            .any(|waiting| self.alone_beyond_share(waiting, share));
        let (holders, reserved, slots) = (state.holders, state.reserved, self.slots);
        let (labelling, cap) = (state.yielding.len(), self.ahead_cap(state, true));
        let capped = self.ahead_holding(state, false);
        let capped_cap = self.ahead_cap(state, false);
        let beside_due = self.beside_due_cap(state);
        // Whether the first `count` wanted fit once `freed` bytes of `jobs`
        // holders, `capped_jobs` of them counted against [`AHEAD_JOBS`],
        // are given back. Labelling ahead wanted beyond its cap also needs
        // places given back: each holder of its class that yields gives one.
        let fit = |jobs: usize, capped_jobs: usize, freed: u64, count: usize| {
            let labelling_wanted = wanted[..count]
                .iter()
                .filter(|&&(_, yields, _)| yields)
                .count();
            if labelling_wanted > 0 && labelling.saturating_sub(jobs) + labelling_wanted > cap {
                return false;
            }
            let running = |leaving| self.ahead_running(state, leaving);
            if labelling_wanted > 0
                && beside_due
                    .is_some_and(|cap| running(&candidates[..jobs]) + labelling_wanted > cap)
            {
                return false;
            }
            let capped_wanted = wanted[..count]
                .iter()
                .filter(|&&(_, yields, parallel)| yields && !parallel)
                .count();
            if capped_wanted > 0 && capped.saturating_sub(capped_jobs) + capped_wanted > capped_cap
            {
                return false;
            }
            let wanted = wanted[..count]
                .iter()
                .fold(0u128, |sum, &(b, _, _)| sum + u128::from(b));
            let holders = holders.saturating_sub(jobs);
            let reserved = u128::from(reserved.saturating_sub(freed));
            if holders == 0 {
                return (count == 1 && beyond_share)
                    || (count <= slots && share.is_some_and(|share| wanted <= u128::from(share)));
            }
            holders + count <= slots
                && share.is_some_and(|share| reserved + wanted <= u128::from(share))
        };
        let all = candidates.iter().map(|(_, yielding)| yielding.bytes).sum();
        let all_capped = candidates
            .iter()
            .filter(|(_, yielding)| !yielding.parallel)
            .count();
        let Some(count) = (1..=wanted.len())
            .rev()
            .find(|&count| fit(candidates.len(), all_capped, all, count))
        else {
            return;
        };
        let (mut jobs, mut capped_jobs, mut freed) = (0, 0, 0u64);
        let mut newly: Vec<u64> = Vec::new();
        for (ticket, yielding) in &candidates {
            if fit(jobs, capped_jobs, freed, count) {
                break;
            }
            jobs += 1;
            capped_jobs += usize::from(!yielding.parallel);
            freed = freed.saturating_add(yielding.bytes);
            if !yielding.asked {
                newly.push(*ticket);
            }
        }
        if newly.is_empty() {
            return;
        }
        let mut bytes = 0u64;
        let to = if head == 0 {
            YieldedTo::DueNow
        } else {
            YieldedTo::MoreUrgentAhead
        };
        for ticket in &newly {
            if let Some(yielding) = state.yielding.get_mut(ticket) {
                yielding.asked = true;
                yielding.to = Some(to);
                bytes = bytes.saturating_add(yielding.bytes);
            }
        }
        info!(
            asked = newly.len(),
            bytes,
            holding = candidates.len(),
            waiting = count,
            waiting_bytes = wanted[..count]
                .iter()
                .fold(0u64, |sum, &(b, _, _)| sum.saturating_add(b)),
            due = head == 0,
            reserved,
            share,
            "storage jobs ahead asked to give their memory back: more urgent work waits for \
             it; the least advanced go first, only as many as it lacks, and each asks for its \
             memory again at once in its place: an expected wait"
        );
    }

    /// Whether `waiting` may start beyond the jobs' `share`, or with none
    /// known, once no job here holds memory: what [`Self::fits`] grants
    /// alone. The host's room for a frame's check or work near its window's
    /// end is not looked at: memory given back makes room.
    fn alone_beyond_share(&self, waiting: &Waiting, share: Option<u64>) -> bool {
        match waiting.urgency {
            Urgency::Due => !self.strict_due || waiting.near,
            Urgency::FrameVerification => true,
            Urgency::Verification => false,
            Urgency::Ahead => !self.strict_due && share.is_none(),
        }
    }

    /// How many leaves labelled ahead may hold memory at once: in parallel
    /// ([`ahead_in_parallel`]) every slot, counting all work ahead; else
    /// [`ahead_jobs_for`], counting only work ahead not in parallel
    /// ([`Self::ahead_holding`]). Less the leaves the
    /// host's other processes label ahead ([`State::others`]), of either
    /// class: their records do not tell them apart.
    fn ahead_cap(&self, state: &State, parallel: bool) -> usize {
        let cap = if parallel {
            self.parallel_ahead_jobs
        } else {
            self.ahead_jobs.min(self.parallel_ahead_jobs)
        };
        cap.saturating_sub(others_ahead(state))
    }

    /// How many jobs of labelling ahead ([`AheadJob`]) may run beside a leaf
    /// labelled now ([`ahead_beside_due`]), less the other processes'
    /// leaves; `None` while none is ([`Reservation::labelling_now`]).
    fn beside_due_cap(&self, state: &State) -> Option<usize> {
        (state.labelling_now > 0).then(|| self.ahead_beside_due.saturating_sub(others_ahead(state)))
    }

    /// The jobs of labelling ahead holding memory once `leaving` gave theirs
    /// back: leaves labelled in one batch are one.
    fn ahead_running(&self, state: &State, leaving: &[(u64, Yielding)]) -> usize {
        let jobs: HashSet<AheadJob> = (state.yielding.iter())
            .filter(|(ticket, _)| leaving.iter().all(|(left, _)| left != *ticket))
            .map(|(&ticket, held)| held.job(ticket))
            .collect();
        jobs.len()
    }

    /// Work ahead holding memory that counts against [`Self::ahead_cap`]
    /// of work ahead in parallel or not: all of it, or what is not.
    fn ahead_holding(&self, state: &State, parallel: bool) -> usize {
        if parallel {
            state.yielding.len()
        } else {
            state
                .yielding
                .values()
                .filter(|yielding| !yielding.parallel)
                .count()
        }
    }

    /// Whether labelling ahead, in parallel or not, waits for a place: as
    /// much work ahead holds memory as may in all, or of its own class.
    fn ahead_full(&self, state: &State, parallel: bool) -> bool {
        state.yielding.len() >= self.ahead_cap(state, true)
            || self.ahead_holding(state, parallel) >= self.ahead_cap(state, parallel)
            || (self.beside_due_cap(state)).is_some_and(|cap| self.ahead_running(state, &[]) >= cap)
    }

    /// Whether the labelling ahead holding `ticket` pauses
    /// ([`Reservation::wait_while_paused`]): a leaf is labelled now and
    /// [`ahead_beside_due`] leaves labelled ahead go on before it, the
    /// more urgent first, then the more advanced
    /// ([`Reservation::progress`]). Leaves labelled in one batch are one job,
    /// as urgent as its most urgent leaf, so they pause together: each waits
    /// for the others at every layer. Never one asked to give its memory
    /// back: it is leaving.
    fn pauses(&self, state: &State, ticket: u64) -> bool {
        if state.labelling_now == 0 {
            return false;
        }
        let Some(own) = state.yielding.get(&ticket).filter(|own| !own.asked) else {
            return false;
        };
        let own = own.job(ticket);
        let mut jobs: HashMap<AheadJob, _> = HashMap::new();
        for (&ticket, held) in state.yielding.iter().filter(|(_, held)| !held.asked) {
            let place = (held.rank, std::cmp::Reverse(held.millionths), ticket);
            let first = jobs.entry(held.job(ticket)).or_insert(place);
            *first = place.min(*first);
        }
        let Some(own) = jobs.get(&own) else {
            return false;
        };
        jobs.values().filter(|place| *place < own).count() >= self.ahead_beside_due
    }

    /// Whether the waiting reservation `ticket`, which does not fit, holds
    /// its place: nothing later passes it ([`PASS_LIMIT`], [`PASS_WINDOW`]).
    /// Logged once, as it begins to.
    fn holds_place(&self, state: &mut State, ticket: u64, urgency: Urgency, bytes: u64) -> bool {
        let (reserved, jobs) = (state.reserved, state.holders);
        let Some(passed) = state.passed.get_mut(&ticket) else {
            return false;
        };
        let since = passed.first.elapsed();
        if passed.times < PASS_LIMIT && since < self.pass_window {
            return false;
        }
        if !passed.holding {
            passed.holding = true;
            // A verification's wait is the proof verifier's, logged as its
            // checks' starvation ([`Self::verifier_starved`]).
            if !urgency.verification() {
                info!(
                    bytes,
                    due = urgency != Urgency::Ahead,
                    passed = passed.times,
                    seconds = since.as_secs_f64(),
                    reserved,
                    jobs,
                    "storage job holds its place for memory: smaller jobs that fit passed it \
                     while it did not; none passes it now until it fits beside the jobs holding \
                     memory, at the latest once they end and it runs alone: an expected wait"
                );
            }
        }
        true
    }

    /// `ticket`'s reservation leaves the queue: its work's window passed
    /// while it waited ([`reserve_until`]). Granted meanwhile but not taken
    /// up, its memory is given back. `near_wait` is its refusal near its
    /// window's end, ended here.
    #[allow(
        clippy::too_many_arguments,
        reason = "one private helper of `reserve_classed`, given what it knows of the wait"
    )]
    fn leave(
        &self,
        mut state: MutexGuard<'_, State>,
        ticket: u64,
        urgency: Urgency,
        label: &'static str,
        bytes: u64,
        started: Instant,
        near_wait: Option<NearWait>,
    ) {
        if let Some(index) = state
            .waiting
            .iter()
            .position(|waiting| waiting.ticket == ticket)
        {
            state.waiting.remove(index);
        } else if state.granted.remove(&ticket) {
            state.reserved = state.reserved.saturating_sub(bytes);
            if urgency.verification() {
                state.verifier_bytes = state.verifier_bytes.saturating_sub(bytes);
            }
            state.holders = state.holders.saturating_sub(1);
            state.yielding.remove(&ticket);
            state.settling.remove(&ticket);
            if state
                .alone
                .as_ref()
                .is_some_and(|(holder, _)| *holder == ticket)
            {
                state.alone = None;
            }
        }
        state
            .memory_use
            .left(label, started.elapsed(), urgency.verification());
        state.passed.remove(&ticket);
        state.near_refused.remove(&ticket);
        state.stale = true;
        self.publish(&state);
        if !state
            .waiting
            .iter()
            .any(|waiting| waiting.urgency == Urgency::Ahead)
        {
            self.end_held_back(
                &mut state,
                "no work ahead waits: given up at its epoch's snapshot frame",
            );
        }
        let (waiting, jobs) = (state.waiting.len(), state.holders);
        if urgency.verification() {
            state.verifier_wait.gave_up();
            drop(state);
            self.changed.notify_all();
            return;
        }
        drop(state);
        info!(
            bytes,
            due = urgency != Urgency::Ahead,
            near_refused_by = near_wait.map(|wait| wait.reason.name()),
            near_refused_seconds = near_wait.map(|wait| wait.since.elapsed().as_secs_f64()),
            seconds = started.elapsed().as_secs_f64(),
            waiting,
            jobs,
            "storage job leaves the queue for memory: its work's window passed while it waited, \
             so it takes neither memory nor a place before other jobs (its own line says which \
             window); `near_refused_seconds` how long it was refused near the window's end, last \
             by `near_refused_by`"
        );
        self.changed.notify_all();
    }

    /// Reserve `bytes` for the work of `epoch`'s storage settlement (opening
    /// its held replicas, or proving it alone), whose window ends at GLOBAL
    /// frame `window_end`: beside every job and whether or not a slot is
    /// free, as soon as it fits, with every other settlement of the node
    /// holding memory, in the headroom left beside the jobs' share of the
    /// memory available now (a quarter, [`MEMORY_SHARE_PERCENT`]); otherwise
    /// as any work due now, alone if need be. Strict (macOS) admission has no
    /// such headroom: there as [`reserve_until_near`], `near` saying when
    /// its window's end is near. `None`, warned here (the
    /// event's one warning), once `expired` says its window closed while it
    /// waited: GLOBAL refuses it from then, and its lane runs one job at a
    /// time, so a wait with no end would hold every later epoch's
    /// settlement of its shard behind it. A settlement takes seconds, and
    /// GLOBAL withholds the storage share (before epoch 1342: kicks) of a
    /// member whose committed roots go unproven by the window's end: it must
    /// not wait behind seals relabelling for an hour.
    pub fn reserve_settlement_until(
        &'static self,
        bytes: u64,
        epoch: u64,
        window_end: u64,
        expired: &dyn Fn() -> bool,
        near: &dyn Fn() -> bool,
    ) -> Option<Reservation> {
        let started = Instant::now();
        // On macOS nothing starts beside the share: the ordinary urgent queue
        // can reclaim memory from labelling ahead without bypassing the
        // physical-memory budget; near its window's end it may start alone
        // within the host's room.
        let beside = !self.strict_due;
        let near = self.strict_due.then(|| Near {
            reached: near,
            from: Some(crate::storage_snapshot::settlement_near_from(epoch)),
        });
        let due = Urgency::Due;
        let reservation =
            self.reserve_classed(bytes, due, None, true, false, beside, expired, near);
        if reservation.is_none() {
            let job = job_name();
            warn!(
                epoch,
                window_end,
                bytes,
                waited_seconds = started.elapsed().as_secs(),
                lane = job.as_ref().map(|job| job.lane.as_str()),
                label = job.as_ref().map(|job| job.label),
                "storage settlement gave up waiting for memory: its window closed, so GLOBAL \
                 refuses it and withholds the member's storage share for the epoch's unproven \
                 roots unless an earlier send landed; its lane's next job runs now. The jobs' \
                 memory share stayed below the part: see this lane's `storage job waits to \
                 start` and `refused near its window's end` lines, and free memory (other applications, the database cache, the \
                 worker count)"
            );
        }
        reservation
    }

    /// [`Self::reserve_settlement_until`], never expiring.
    #[cfg(test)]
    pub fn reserve_settlement(&'static self, bytes: u64) -> Reservation {
        let reservation = self.reserve_settlement_until(bytes, 0, u64::MAX, &|| false, &|| false);
        reservation.expect("a settlement that never expires does not leave the queue")
    }

    /// Grant the waiting settlements ([`Waiting::settles`]) that fit in the
    /// headroom left beside the jobs' share of the memory available now
    /// ([`Self::reserve_settlement_until`]), whether or not a slot is free;
    /// whether any was. Every settlement holding memory counts against it,
    /// here and in the host's other processes, one that started within the
    /// share or alone above it too: each judged by itself, the five proofs
    /// of a member's 109 seats started at once and reserved more than the
    /// host had available. One that does not fit waits in its place as any
    /// job does, and is looked at again at each pass.
    fn settle_beside(&self, state: &mut State) -> bool {
        if !state.waiting.iter().any(|waiting| waiting.settles) {
            return false;
        }
        let Some(now) = (self.available)() else {
            return false;
        };
        let headroom = u128::from(now) * u128::from(100 - MEMORY_SHARE_PERCENT) / 100;
        let mut held = u128::from(settling_bytes(state)) + u128::from(state.others.settling);
        let mut granted = false;
        let mut index = 0;
        while let Some(&waiting) = state.waiting.get(index) {
            if !waiting.settles || held + u128::from(waiting.bytes) > headroom {
                index += 1;
                continue;
            }
            if state.holders == 0 {
                state.idle_available = Some(now);
            }
            held += u128::from(waiting.bytes);
            state.waiting.remove(index);
            state.reserved = state.reserved.saturating_add(waiting.bytes);
            state.holders += 1;
            state.granted.insert(waiting.ticket);
            state.settling.insert(waiting.ticket, waiting.bytes);
            granted = true;
        }
        granted
    }

    /// Whether `bytes` more for work of `urgency` fit beside the reservations
    /// held.
    ///
    /// Alone, work due now runs whatever its size, and what is available then
    /// is the most the jobs could have. Work ahead is optional: alone, it
    /// runs only within the share of what is available then, as beside
    /// others, or one at a time when the node cannot tell its memory; held
    /// back, it holds no memory, so work due now never waits for it, and it
    /// starts once the memory is available ([`RECHECK`]). Beside others, the
    /// jobs share [`MEMORY_SHARE_PERCENT`] of the less of two bounds, looked
    /// at again whenever a reservation asks or waits:
    /// - the most the jobs could have, raised whenever more is available
    ///   beside the ones held (the node gave memory back);
    /// - the lowest look within [`LOOK_WINDOW`] at what was available plus
    ///   the reservations held: less when the node has grown, and a
    ///   reservation granted a moment ago, which has allocated nothing yet,
    ///   is not counted both as available and as held.
    ///
    /// The share is never less than that of what is available now, which
    /// the reservations fit in even if none has allocated anything. So no
    /// single look decides for longer than the window (2026-10-29: the one
    /// taken when the last job alone was granted decided for as long as any
    /// job held memory, too high once the node had grown, too low once it
    /// had given memory back).
    ///
    /// The host's other processes' reservations count as held
    /// ([`install_host_ledger`]). Work due now beyond the share runs alone
    /// on the host: while no other process's jobs hold memory and it holds
    /// the host's alone lock, so one process at a time decides it; under
    /// strict (macOS) admission only `near` its window's end and within the
    /// host's room ([`Self::due_alone_near`]), and a verification never,
    /// except one a finalized frame waits on ([`Self::frame_alone`]). Work ahead
    /// starts nowhere while another process's work due now waits for
    /// memory or runs alone.
    fn fits(&self, state: &mut State, bytes: u64, urgency: Urgency, near: bool) -> bool {
        let now = Instant::now();
        let others = state.others.bytes;
        if urgency == Urgency::Ahead && (state.others.due_waiting || state.alone_elsewhere) {
            return false;
        }
        if state.holders == 0 {
            state.idle_available = (self.available)();
            state.looks.clear();
            if let Some(idle) = state.idle_available {
                state.looks.push_back((now, idle));
            }
            let within = state.idle_available.is_some()
                && self.share(state).is_none_or(|share| {
                    u128::from(others) + u128::from(bytes) <= u128::from(share)
                });
            return match urgency {
                // Alone on the host, beyond the share: one process at a time.
                Urgency::Due if within => true,
                Urgency::Due if self.strict_due => {
                    near && self.due_alone_near(state, bytes, others)
                }
                Urgency::Due => others == 0 && self.take_alone(state),
                Urgency::Verification => within,
                Urgency::FrameVerification if within => {
                    self.frame_fits_again(state, bytes, now);
                    true
                }
                Urgency::FrameVerification => self.frame_alone(state, bytes, others),
                // Unknown memory: one at a time on the host.
                Urgency::Ahead => {
                    within || (!self.strict_due && state.idle_available.is_none() && others == 0)
                }
            };
        }
        if state.holders >= self.slots {
            return false;
        }
        let Some(share) = self.share(state) else {
            state.refused = Some(NearRefusal {
                reason: NearReason::MemoryUnknown,
                memory: (self.memory)(),
            });
            return false;
        };
        u128::from(state.reserved) + u128::from(others) + u128::from(bytes) <= u128::from(share)
    }

    /// Note a proof check of `bytes` waiting now ([`Starved::note`]), its
    /// reservation's `first` look if so, logging the span as the proof
    /// verifier's wait ([`State::verifier_wait`]), and
    /// warn once checks have been starved past [`VERIFIER_STARVED_WARN`]
    /// (for a frame's check, its frame's starvation counts however far apart
    /// it is asked: [`Starved::frames_for`]), at most once per it within a
    /// starvation; a new one warns afresh.
    fn verifier_starved(&self, state: &mut State, bytes: u64, urgency: Urgency, first: bool) {
        let now = Instant::now();
        let gap = self.verifier_starved_gap;
        let forget = self.verifier_frame_forget;
        let frame = urgency == Urgency::FrameVerification;
        if state.verifier_starved.note(now, gap, forget, frame) {
            state.verifier_starved_line = LineEvery::default();
        }
        if let Some(span) = state.verifier_starved.span {
            // `first`'s look and a new span read what the reservation sees.
            let mut waits = std::mem::take(&mut state.verifier_wait);
            let lines = waits.waiting(span, first, || self.verifier_sample(state, bytes));
            state.verifier_wait = waits;
            log_verifier_wait(lines);
        }
        let starved = if frame {
            state.verifier_starved.frames_for(now, gap, forget)
        } else {
            state.verifier_starved.checks_for(now, gap)
        };
        if starved < self.verifier_starved_warn {
            return;
        }
        if state
            .verifier_starved_line
            .due(now, self.verifier_starved_warn)
            .is_none()
        {
            return;
        }
        let look = state.last_look;
        let memory = (self.memory)();
        warn!(
            starved_secs = starved.as_secs(),
            bytes,
            frame_waits = frame,
            checks_waiting = state
                .waiting
                .iter()
                .filter(|waiting| waiting.urgency.verification())
                .count(),
            limit = binding_limit(
                state.holders,
                self.slots,
                state.reserved.saturating_add(state.others.bytes),
                bytes,
                look.map(|look| look.share),
            ),
            reserved = state.reserved,
            other_processes_bytes = state.others.bytes,
            jobs = state.holders,
            available = look.map(|look| look.available),
            share = look.map(|look| look.share),
            pressure = memory.pressure,
            capacity = memory.capacity,
            scope = "this node's proof worker",
            action = "frames waiting on these checks do not execute meanwhile; a check a frame \
                      waits on now runs alone once nothing else holds memory; `limit` says what \
                      binds: memory (on macOS, a line naming the cause logs when the host has no \
                      headroom: quit other applications, or lower the database cache or the \
                      worker count) or job_slots; the frame's own line names its worker",
            "proof checks starved: none admitted in this process while one waits for memory or \
             a slot; logged once per 10 minutes while it lasts"
        );
    }

    /// End the proof verifier's logged wait once its starvation lapsed:
    /// no verification waits in the queue, and none waited within the gap
    /// ([`Starved::span`]) up to `now`. Any reservation's look calls this,
    /// so the end is logged without waiting for the next verification.
    fn verifier_wait_lapsed(&self, state: &mut State, now: Instant) {
        if state
            .waiting
            .iter()
            .any(|waiting| waiting.urgency.verification())
        {
            return;
        }
        let gap = self.verifier_starved_gap;
        if state
            .verifier_starved
            .span
            .is_some_and(|(_, seen)| now.saturating_duration_since(seen) <= gap)
        {
            return;
        }
        log_verifier_wait(state.verifier_wait.lapsed());
    }

    /// Whether a verification a finalized frame waits on, not fitting the
    /// share, runs alone on the host ([`Urgency::FrameVerification`]): as
    /// [`frame_alone_allowed`] says, with the host's alone lock taken.
    /// Within the host's room (pressure not critical, the check within its
    /// capacity) it runs at once; past it only once checks are starved, as
    /// nothing in the node ends that refusal, and then each next one at
    /// once until one fits again ([`Escape`]).
    /// Strict macOS admission refuses it otherwise at any pressure, and the
    /// frame waiting on it waits.
    fn frame_alone(&self, state: &mut State, bytes: u64, others: u64) -> bool {
        if others > 0 {
            return false;
        }
        let now = Instant::now();
        let memory = (self.memory)();
        let starved_for = state
            .verifier_starved
            .frame_for(now, self.verifier_frame_forget);
        let escaped = state.frame_alone_escaped.lasts();
        let alone = frame_alone_allowed(
            others,
            memory,
            bytes,
            starved_for,
            self.verifier_starved_warn,
            escaped,
        );
        if alone == FrameAlone::Refused || !self.take_alone(state) {
            return false;
        }
        if alone == FrameAlone::Fits {
            self.frame_fits_again(state, bytes, now);
        } else {
            let since = state.frame_alone_escaped.0.unwrap_or(now);
            state.frame_alone_escaped = Escape(Some(since));
        }
        if alone == FrameAlone::Starved && !escaped {
            warn!(
                bytes,
                starved_secs = starved_for.as_secs(),
                available = state.idle_available,
                pressure = memory.pressure,
                capacity = memory.capacity,
                scope = "this node's proof worker",
                action = "the host may compress or swap other memory while each runs; quit \
                          other applications, or lower the database cache or the worker count",
                "proof checks finalized frames wait on run alone past the host's room \
                 (critical memory pressure, or beyond its capacity: physical memory less wired \
                 memory, this process's footprint and a floor) after starving: nothing in the \
                 node ends that refusal; until one fits again, logged then"
            );
        }
        // One line per interval: on a host short of memory every frame's
        // checks may run alone.
        let since = match &mut state.frame_alone_logged {
            Some((at, since)) if now.duration_since(*at) < FRAME_ALONE_LOG_EVERY => {
                *since = since.saturating_add(1);
                return true;
            }
            logged => logged.replace((now, 0)).map_or(0, |(_, since)| since),
        };
        info!(
            bytes,
            available = state.idle_available,
            pressure = memory.pressure,
            capacity = memory.capacity,
            past_room = alone == FrameAlone::Starved,
            more_since_last_line = since,
            "proof check a finalized frame waits on runs alone on the host beyond the memory \
             share: nothing else holds memory; within the host's room (pressure not critical, \
             within capacity) unless `past_room`; the host may compress or swap other memory \
             until it ends, else the frame would never execute; logged at most once a minute"
        );
        true
    }

    /// Whether work due now, near its window's end and not fitting the share
    /// under strict (macOS) admission, starts alone on the host
    /// ([`reserve_until_near`]): as a frame's check does within the host's
    /// room ([`frame_alone_allowed`] says [`FrameAlone::Fits`]: no other
    /// process of the node holds memory, pressure not critical, the job
    /// within capacity), with the host's alone lock taken. Never past the
    /// room: unlike a frame's check, a seat given up renews without its
    /// registration, and the node goes on.
    fn due_alone_near(&self, state: &mut State, bytes: u64, others: u64) -> bool {
        let memory = (self.memory)();
        let alone =
            frame_alone_allowed(others, memory, bytes, Duration::ZERO, Duration::MAX, false);
        if alone != FrameAlone::Fits || !self.take_alone(state) {
            state.refused = Some(NearRefusal {
                reason: refused_alone(others, memory),
                memory,
            });
            return false;
        }
        info!(
            bytes,
            available = state.idle_available,
            pressure = memory.pressure,
            capacity = memory.capacity,
            action = "the host may compress or swap other memory while it runs; quit other \
                      applications, or lower the database cache or the worker count",
            "storage job due near its window's end (a seat's encode near its renewal's grace) \
             starts alone on the host beyond the memory share: nothing else of the node holds \
             memory, the kernel's pressure is not critical (normal 1, warning 2, critical 4) \
             and it fits the host's capacity; waiting for normal pressure would give the seat up"
        );
        true
    }

    /// A frame's check fits again at `now` (within the share or the host's
    /// room): the ones after it no longer run alone past the host's room
    /// ([`Escape`]), logged once with how long they did.
    fn frame_fits_again(&self, state: &mut State, bytes: u64, now: Instant) {
        if let Some(since) = std::mem::take(&mut state.frame_alone_escaped).0 {
            info!(
                bytes,
                past_room_secs = now.saturating_duration_since(since).as_secs(),
                "proof checks finalized frames wait on fit the host's room again: they no \
                 longer run alone past it; the next one that does not fit waits for the \
                 room or its starvation bound again"
            );
        }
    }

    /// Take the host's alone lock for work due now beyond the share
    /// ([`Self::fits`]), bound to its reservation once granted; true
    /// without a ledger, as this process alone decides then.
    fn take_alone(&self, state: &mut State) -> bool {
        let Some(ledger) = self.ledger.get() else {
            return true;
        };
        if state.alone.is_some() {
            return false;
        }
        match ledger.try_alone() {
            Ok(Some(lock)) => {
                state.alone_pending = Some(lock);
                true
            }
            Ok(None) => false,
            // A directory that cannot be used holds no one's lock or record:
            // this process decides alone, as without a ledger.
            Err(_) => true,
        }
    }

    /// The jobs' share beside reservations held ([`Self::fits`]), looked at
    /// now; `None` when the memory available cannot be told.
    fn share(&self, state: &mut State) -> Option<u64> {
        let now = Instant::now();
        let available = (self.available)()?;
        let idle = state
            .idle_available
            .map_or(available, |idle| idle.max(available));
        state.idle_available = Some(idle);
        // The reservations held are mostly allocated, so what is available
        // now plus them is what the jobs could have: the other processes'
        // too, which the window's lowest look holds to what they allocated.
        let bound = available
            .saturating_add(state.reserved)
            .saturating_add(state.others.bytes);
        while state
            .looks
            .front()
            .is_some_and(|&(at, _)| now.saturating_duration_since(at) > self.window)
        {
            state.looks.pop_front();
        }
        while state.looks.back().is_some_and(|&(_, low)| low >= bound) {
            state.looks.pop_back();
        }
        state.looks.push_back((now, bound));
        let window_low = state.looks.front().map_or(bound, |&(_, low)| low);
        let could = idle.min(window_low).max(available);
        let share = u128::from(could) * u128::from(MEMORY_SHARE_PERCENT) / 100;
        let share = u64::try_from(share).unwrap_or(u64::MAX);
        state.last_look = Some(Look {
            available,
            idle_available: idle,
            window_low,
            share,
            held: state.reserved.saturating_add(state.others.bytes),
        });
        state.looks_taken = state.looks_taken.wrapping_add(1);
        Some(share)
    }
}

#[cfg(test)]
mod tests {
    use super::frame_verifier_tests::carried;
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{mpsc, Arc};

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;
    const SOON: Duration = Duration::from_secs(10);
    const NOT_YET: Duration = Duration::from_millis(300);

    /// A settlement part failing on a replica its worker's store does not
    /// hold is logged at info: its seat's line warns once
    /// (`storage_snapshot::note_settlement_outcome`). Any other part
    /// failing so still warns.
    #[test]
    fn a_settlement_part_missing_a_replica_warns_through_its_seat_alone() {
        let jobs = Jobs::default();
        let shown = "736574746c656d656e74";
        let missing = || {
            Err(QuilError::ExecutionUnavailable(format!(
                "{} 00 for epoch 7 (never encoded)",
                crate::storage_snapshot::MISSING_REPLICA
            )))
        };
        let settled = super::frame_verifier_tests::logged(|| {
            for _ in 0..3 {
                let key = (b"settlement".to_vec(), SETTLEMENT_PART);
                jobs.job_ended(
                    key,
                    Some(7),
                    SETTLEMENT_PART,
                    true,
                    shown,
                    Instant::now(),
                    missing(),
                );
            }
        });
        assert!(
            !settled.contains("WARN"),
            "MISSING-JOB-WARNED: a settlement part's missing replica warned as a failed job:\n{settled}"
        );
        assert_eq!(
            settled.matches(missing_replica_next(true)).count(),
            3,
            "{settled}"
        );
        assert!(!settled.contains("next attempt"), "{settled}");
        let sealed = super::frame_verifier_tests::logged(|| {
            let label = "epoch proof part";
            let key = (b"seal".to_vec(), label);
            jobs.job_ended(key, Some(7), label, true, shown, Instant::now(), missing());
        });
        assert!(sealed.contains("WARN"), "{sealed}");
    }

    /// An announced settlement part is not held itself (its first
    /// attempt); its later attempts go alone and are: its line says so,
    /// never that the part was held.
    #[test]
    fn an_announced_settlement_part_missing_a_replica_says_its_next_attempt_is_held() {
        let jobs = Jobs::default();
        let key = (b"announced".to_vec(), SETTLEMENT_PART);
        let missing = Err(QuilError::ExecutionUnavailable(format!(
            "{} 00 for epoch 7 (never encoded)",
            crate::storage_snapshot::MISSING_REPLICA
        )));
        let text = super::frame_verifier_tests::logged(|| {
            jobs.job_ended(
                key,
                Some(7),
                SETTLEMENT_PART,
                false,
                "616e6e6f756e636564",
                Instant::now(),
                missing,
            );
        });
        assert!(!text.contains("WARN"), "{text}");
        assert_eq!(
            text.matches(missing_replica_next(false)).count(),
            1,
            "{text}"
        );
        assert!(
            !text.contains(&format!("; {}", missing_replica_next(true))),
            "ANNOUNCED-CLAIMS-HOLD: an announced part's line claims a hold:\n{text}"
        );
    }

    /// A job that waits three times, then is done, logs at info its wait's
    /// start and its end, once each, and warns of no failure (2026-11-19:
    /// each retry of a seat waiting on GLOBAL warned of a failed job).
    #[test]
    fn a_waiting_job_is_logged_as_a_wait_not_a_failure() {
        let jobs = Jobs::default();
        let (label, shown) = ("storage snapshot", "73656174");
        let key = || (b"seat".to_vec(), label);
        let text = super::frame_verifier_tests::logged(|| {
            for _ in 0..3 {
                let wait = QuilError::StorageWaiting("sector certification".into());
                jobs.job_ended(key(), None, label, true, shown, Instant::now(), Err(wait));
            }
            jobs.job_ended(key(), None, label, true, shown, Instant::now(), Ok(()));
        });
        assert!(
            !text.contains("WARN"),
            "WAIT-WARNED: a job's wait is logged as a failure:\n{text}"
        );
        assert_eq!(
            text.matches("storage job waits for what").count(),
            1,
            "a wait's start is logged once:\n{text}"
        );
        assert_eq!(
            text.matches("storage job waits no more").count(),
            1,
            "a wait's end is logged once:\n{text}"
        );
        assert!(
            text.contains("tries=3"),
            "its end counts its waits:\n{text}"
        );
    }

    /// A job that keeps waiting logs its first wait, then once per
    /// [`WAIT_REPEAT`] with its count, and once its end; another job's waits
    /// are its own (2026-11-19: each retry of a waiting seat, once a
    /// minute, logged a failure warn).
    #[test]
    fn a_wait_logs_its_start_a_bounded_repeat_and_its_end() {
        let mut waits = Waits::default();
        let seat = || (b"seat".to_vec(), "storage snapshot");
        let start = Instant::now();
        let at = |minutes: u64| start + Duration::from_secs(60 * minutes);
        assert_eq!(
            waits.waited(seat(), None, "certification", at(0)),
            Some(WaitLine::Start)
        );
        let repeats: Vec<_> = (1..=59)
            .filter_map(|m| waits.waited(seat(), None, "certification", at(m)))
            .collect();
        assert_eq!(
            repeats,
            [WaitLine::Still {
                tries: 31,
                seconds: 30 * 60
            }],
            "UNBOUNDED-REPEAT: a job waiting once a minute for 59 minutes logs one line \
             past its first"
        );
        let other = (b"other seat".to_vec(), "storage snapshot");
        assert_eq!(
            waits.waited(other.clone(), None, "certification", at(59)),
            Some(WaitLine::Start)
        );
        assert_eq!(
            waits.ended(&seat(), None, at(60)),
            Some(WaitLine::End {
                tries: 60,
                seconds: 60 * 60
            }),
            "NO-WAIT-END: the job's end follows its waits"
        );
        assert_eq!(waits.ended(&seat(), None, at(61)), None, "an end logs once");
        assert_eq!(
            waits.waited(seat(), None, "certification", at(62)),
            Some(WaitLine::Start)
        );
        assert!(waits.ended(&other, None, at(62)).is_some());
    }

    /// A wait is of its job's epoch: that epoch's renewal reads what its
    /// lane's job waits on last and drops it; a job of another epoch in the
    /// same lane starts a wait of its own; a job ending ends only its own
    /// epoch's wait, and one left for its renewal not even that; waits of
    /// epochs before the one under way are dropped, as they ended.
    #[test]
    fn a_wait_ends_with_its_epoch() {
        let mut waits = Waits::default();
        let now = Instant::now();
        let seat = |lane: &[u8]| (lane.to_vec(), "member");
        assert_eq!(
            waits.waited(seat(b"a"), Some(7), "certification", now),
            Some(WaitLine::Start)
        );
        assert_eq!(waits.waited(seat(b"a"), Some(7), "a slot", now), None);
        assert_eq!(
            waits.waited(seat(b"b"), Some(7), "certification", now),
            Some(WaitLine::Start)
        );
        assert_eq!(waits.take(b"a", 6), None, "another epoch's wait");
        assert_eq!(
            waits.take(b"a", 7).as_deref(),
            Some("a slot"),
            "the lane's last wait"
        );
        assert_eq!(waits.take(b"a", 7), None, "read once");
        assert_eq!(
            waits.waited(seat(b"b"), Some(8), "certification", now),
            Some(WaitLine::Start),
            "a later epoch's job starts a wait of its own"
        );
        assert_eq!(
            waits.waited(seat(b"c"), Some(7), "certification", now),
            Some(WaitLine::Start)
        );
        assert_eq!(waits.ended(&seat(b"d"), Some(9), now), None);
        assert_eq!(
            waits.ended(&seat(b"b"), Some(7), now),
            None,
            "not its epoch"
        );
        assert_eq!(
            waits.0.len(),
            2,
            "PROXY-END: another job's end ended a wait"
        );
        assert_eq!(
            waits.waited(seat(b"e"), Some(9), "certification", now),
            Some(WaitLine::Start)
        );
        waits.leave(&seat(b"e"), Some(9));
        assert_eq!(
            waits.ended(&seat(b"e"), Some(9), now),
            None,
            "left to its renewal"
        );
        assert_eq!(waits.take(b"e", 9).as_deref(), Some("certification"));
        waits.epoch_under_way(Some(8));
        assert_eq!(
            waits.0.keys().collect::<Vec<_>>(),
            [&seat(b"b")],
            "STALE-WAIT-KEPT: a wait of an epoch before the one under way was kept"
        );
        assert_eq!(
            waits.ended(&seat(b"b"), Some(8), now),
            Some(WaitLine::End {
                tries: 1,
                seconds: 0
            })
        );
    }

    /// A seat's wait lasts while GLOBAL is in an epoch before its own,
    /// whatever jobs of later epochs end in other lanes, waiting or not:
    /// its retries log no new start and its renewal reads it. Once GLOBAL
    /// is past its epoch it is gone (2026-11-19: a seat's snapshot is for
    /// the next epoch, labels ahead are for later ones; 32,797 of these
    /// ended in four hours on a node, each dropping every seat's wait).
    #[test]
    fn a_wait_outlives_later_epochs_jobs_in_other_lanes() {
        let jobs = Jobs::default();
        let epoch = 7;
        crate::storage_snapshot::note_global_frame(quil_types::consensus::epoch_start_frame(
            epoch - 1,
        ));
        let why = "sector certification";
        let wait = || Err(QuilError::StorageWaiting(why.into()));
        let end = |lane: &[u8], label: &'static str, epoch: u64, result: Result<()>| {
            let shown = hex::encode(lane);
            let key = (lane.to_vec(), label);
            jobs.job_ended(
                key,
                Some(epoch),
                label,
                true,
                &shown,
                Instant::now(),
                result,
            );
        };
        let text = super::frame_verifier_tests::logged(|| {
            end(b"seat", "member", epoch, wait());
            end(b"warmup", "storage labels", epoch + 2, Ok(()));
            end(b"warmup", "storage labels", epoch + 2, wait());
            end(b"seat", "member", epoch, wait());
        });
        let seat_lines = |what: &str| {
            text.lines()
                .filter(|line| line.contains(what) && line.contains("lane=73656174"))
                .count()
        };
        assert_eq!(
            (
                seat_lines("storage job waits for what"),
                seat_lines("waits no more")
            ),
            (1, 0),
            "PROXY-END: a later epoch's job in another lane ended the seat's wait:\n{text}"
        );
        assert_eq!(
            jobs.waits().take(b"seat", epoch).as_deref(),
            Some(why),
            "PROXY-END: the seat's renewal finds no wait"
        );
        end(b"seat", "member", epoch, wait());
        crate::storage_snapshot::note_global_frame(quil_types::consensus::epoch_start_frame(
            epoch + 1,
        ));
        assert_eq!(
            jobs.waits().take(b"seat", epoch),
            None,
            "STALE-WAIT-KEPT: a wait outlived GLOBAL passing its epoch"
        );
    }

    #[test]
    fn disk_scratch_follows_ram_per_worker_instead_of_total_mac_capacity() {
        for (gib, workers, constrained) in [
            (16, 6, true),
            (32, 12, true),
            (64, 24, true),
            (128, 48, true),
            (16, 2, false),
            (64, 6, false),
            (16, 4, true),
        ] {
            assert_eq!(
                memory_per_worker_is_constrained(gib * GIB, workers),
                constrained,
                "{gib} GiB with {workers} workers"
            );
        }
        assert!(!memory_per_worker_is_constrained(16 * GIB + 1, 4));
        assert!(memory_per_worker_is_constrained(4 * GIB, 0));
        assert!(!memory_per_worker_is_constrained(u64::MAX, 1));
        assert!(memory_per_worker_is_constrained(u64::MAX, usize::MAX));
    }

    #[test]
    fn configured_memory_workers_take_precedence_over_automatic_cpu_slots() {
        set_memory_worker_count(6);
        assert_eq!(memory_worker_count(), 6);
        set_memory_worker_count(0);
        assert_eq!(memory_worker_count(), job_slots());
        set_memory_worker_count(-1);
        assert_eq!(memory_worker_count(), job_slots());
    }

    #[test]
    fn six_workers_and_a_verifier_complete_within_a_small_hosts_budget() {
        // The verifier's size is its own, so its lines are told apart.
        let check = 3 * GIB - MIB;
        let _lines = VerifierLines::watch(check);
        // A 16 GiB host with 8 GiB available gives heavy jobs a 6 GiB share.
        let mut scheduler = Admission::new(7, Box::new(|| Some(8 * GIB)));
        scheduler.strict_due = true;
        let scheduler: &'static Admission = Box::leak(Box::new(scheduler));
        let completed = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for worker in 0..7 {
                let completed = &completed;
                scope.spawn(carried(move || {
                    let (urgency, bytes) = if worker == 6 {
                        (Urgency::Verification, check)
                    } else {
                        (Urgency::Due, 3 * GIB)
                    };
                    for _ in 0..3 {
                        let _held = scheduler.reserve_with(bytes, urgency);
                        assert!(scheduler.held_bytes() <= 6 * GIB);
                        std::thread::sleep(Duration::from_millis(2));
                        completed.fetch_add(1, Ordering::SeqCst);
                    }
                }));
            }
        });
        assert_eq!(completed.load(Ordering::SeqCst), 21);
        assert_eq!(scheduler.held_bytes(), 0);
    }

    #[test]
    fn strict_urgent_work_waits_without_the_oversized_escape() {
        let memory = Arc::new(AtomicU64::new(2 * GIB));
        let probe = memory.clone();
        let mut scheduler = Admission::new(6, Box::new(move || Some(probe.load(Ordering::SeqCst))));
        scheduler.strict_due = true;
        let scheduler = Box::leak(Box::new(scheduler));
        let work = hold(scheduler, 3 * GIB);
        assert!(still_waiting(&work));
        assert_eq!(scheduler.held_bytes(), 0);
        memory.store(8 * GIB, Ordering::SeqCst);
        scheduler.changed.notify_all();
        assert!(granted(&work));
        drop(work.release);
    }

    #[test]
    fn verifier_memory_wait_respects_its_short_deadline_and_can_retry() {
        let _lines = VerifierLines::watch(3 * GIB);
        let (scheduler, _) = admission(6, 8 * GIB);
        let storage = scheduler.reserve(6 * GIB);
        let start = Instant::now();
        let deadline = start + Duration::from_millis(40);
        assert!(scheduler
            .reserve_until(3 * GIB, Urgency::Verification, &|| Instant::now()
                >= deadline)
            .is_none());
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(waiting(scheduler), 0);
        drop(storage);
        let retry = scheduler.reserve_with(3 * GIB, Urgency::Verification);
        assert_eq!(scheduler.held_bytes(), 3 * GIB);
        assert_eq!(scheduler.state().verifier_bytes, 3 * GIB);
        drop(retry);
        assert_eq!(scheduler.held_bytes(), 0);
        assert_eq!(scheduler.state().verifier_bytes, 0);
    }

    #[test]
    fn a_verifier_with_no_wait_budget_can_take_free_memory_but_never_waits() {
        let _lines = VerifierLines::watch(3 * GIB);
        let (scheduler, _) = admission(6, 8 * GIB);
        let child = scheduler.reserve_until(3 * GIB, Urgency::Verification, &|| true);
        assert!(child.is_some(), "an immediate grant needs no wait budget");
        drop(child);
        let storage = scheduler.reserve(6 * GIB);
        assert!(scheduler
            .reserve_until(3 * GIB, Urgency::Verification, &|| true)
            .is_none());
        assert_eq!(waiting(scheduler), 0);
        drop(storage);
    }

    #[test]
    fn verifier_reservations_count_against_other_processes_storage() {
        let _lines = VerifierLines::watch(3 * GIB);
        let dir = tempfile::tempdir().unwrap();
        let make = |id| {
            let mut a = Admission::new(6, Box::new(|| Some(8 * GIB)));
            a.strict_due = true;
            assert!(a.use_ledger(HostLedger::open_as(dir.path(), id).unwrap()));
            Box::leak(Box::new(a)) as &'static Admission
        };
        let storage = make("storage");
        let verifier = make("verifier");
        let held = storage.reserve(5 * GIB);
        let deadline = Instant::now() + Duration::from_millis(50);
        assert!(verifier
            .reserve_until(3 * GIB, Urgency::Verification, &|| Instant::now()
                >= deadline)
            .is_none());
        assert_eq!(verifier.held_bytes(), 0);
        drop(held);
        let child = verifier.reserve_with(3 * GIB, Urgency::Verification);
        assert_eq!(storage.ledger.get().unwrap().others().bytes, 3 * GIB);
        drop(child);
        assert_eq!(storage.ledger.get().unwrap().others().bytes, 0);
    }

    #[test]
    fn a_verifier_can_reclaim_another_processs_ahead_memory_before_its_deadline() {
        let _lines = VerifierLines::watch(3 * GIB);
        let dir = tempfile::tempdir().unwrap();
        let make = |id| {
            let mut a = Admission::new(6, Box::new(|| Some(8 * GIB)));
            a.strict_due = true;
            assert!(a.use_ledger(HostLedger::open_as(dir.path(), id).unwrap()));
            Box::leak(Box::new(a)) as &'static Admission
        };
        let storage = make("storage");
        let verifier = make("verifier");
        let held = storage
            .reserve_ahead_in(5 * GIB, None, true, false, &|| false)
            .unwrap();
        let worker = std::thread::spawn(carried(move || {
            let stop = Instant::now() + Duration::from_secs(3);
            while !held.yield_requested() {
                if Instant::now() >= stop {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            true
        }));
        let deadline = Instant::now() + Duration::from_millis(1500);
        let child = verifier.reserve_until(3 * GIB, Urgency::Verification, &|| {
            Instant::now() >= deadline
        });
        assert!(
            worker.join().unwrap(),
            "ahead work must notice the verifier"
        );
        assert!(
            child.is_some(),
            "the verifier must observe the released memory"
        );
        drop(child);
    }

    #[test]
    fn strict_settlements_cannot_bypass_the_memory_budget() {
        let available = Arc::new(AtomicU64::new(2 * GIB));
        let probe = available.clone();
        let mut a = Admission::new(6, Box::new(move || Some(probe.load(Ordering::SeqCst))));
        a.strict_due = true;
        let a: &'static Admission = Box::leak(Box::new(a));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || tx.send(a.reserve_settlement(3 * GIB)).unwrap());
        assert!(rx.recv_timeout(NOT_YET).is_err());
        assert_eq!(a.held_bytes(), 0);
        available.store(8 * GIB, Ordering::SeqCst);
        a.changed.notify_all();
        drop(
            rx.recv_timeout(SOON)
                .expect("settlement resumes when memory fits"),
        );
    }

    /// An admission of `slots` jobs sharing what the returned bytes say is
    /// available, its memory alone: without the cap on labelling ahead
    /// ([`AHEAD_JOBS`]), which [`admission_capped`]'s tests hold.
    fn admission(slots: usize, available: u64) -> (&'static Admission, Arc<AtomicU64>) {
        admission_looking(slots, available, Duration::from_secs(1))
    }

    /// [`admission`] whose looks at the memory bound the share for `window`.
    fn admission_looking(
        slots: usize,
        available: u64,
        window: Duration,
    ) -> (&'static Admission, Arc<AtomicU64>) {
        let memory = Arc::new(AtomicU64::new(available));
        let probe = memory.clone();
        let mut admission = Admission::new(
            slots,
            Box::new(move || Some(probe.load(Ordering::SeqCst)).filter(|&bytes| bytes > 0)),
        );
        admission.window = window;
        admission.ahead_jobs = usize::MAX;
        (Box::leak(Box::new(admission)), memory)
    }

    /// An admission of `slots` jobs sharing a constant `available`, with the
    /// node's cap on labelling ahead ([`AHEAD_JOBS`]).
    fn admission_capped(slots: usize, available: u64) -> &'static Admission {
        Box::leak(Box::new(Admission::new(
            slots,
            Box::new(move || Some(available)),
        )))
    }

    /// A reservation held on a thread of its own: `granted` hears when it is,
    /// and dropping `release` gives it back.
    struct Held {
        granted: mpsc::Receiver<()>,
        release: mpsc::Sender<()>,
    }

    fn hold(admission: &'static Admission, bytes: u64) -> Held {
        hold_with(admission, bytes, Urgency::Due)
    }

    fn hold_with(admission: &'static Admission, bytes: u64, urgency: Urgency) -> Held {
        let (granted_tx, granted) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let _reservation = admission.reserve_with(bytes, urgency);
            granted_tx.send(()).unwrap();
            let _ = released.recv();
        });
        Held { granted, release }
    }

    fn granted(held: &Held) -> bool {
        held.granted.recv_timeout(SOON).is_ok()
    }

    fn still_waiting(held: &Held) -> bool {
        held.granted.recv_timeout(NOT_YET).is_err()
    }

    fn waiting(admission: &Admission) -> usize {
        admission.state().waiting.len()
    }

    fn until_waiting(admission: &Admission, count: usize) {
        let deadline = Instant::now() + SOON;
        while waiting(admission) < count {
            assert!(Instant::now() < deadline, "no reservation waits");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn until_no_jobs(admission: &Admission) {
        let deadline = Instant::now() + SOON;
        while admission.held_bytes() > 0 {
            assert!(Instant::now() < deadline, "a job still holds memory");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Two processes of a node on one host ([`install_host_ledger`]):
    /// admissions of `slots` jobs, each seeing a constant `available`, their
    /// records in one directory.
    fn host_pair(
        name: &str,
        slots: usize,
        available: u64,
    ) -> (&'static Admission, &'static Admission, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("quil-storage-host-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let [a, b] = ["a", "b"].map(|id| {
            let admission = admission_capped(slots, available);
            assert!(admission.use_ledger(HostLedger::open_as(&dir, id).unwrap()));
            admission
        });
        (a, b, dir)
    }

    /// Work due now in a second process waits while the first holds the
    /// jobs' share of the host's memory, though the memory available does
    /// not show it yet, and starts once the first gives it back.
    #[test]
    fn a_second_process_waits_for_the_share_the_first_holds() {
        let (a, b, dir) = host_pair("share", 4, 10 * GIB);
        let first = hold(a, 6 * GIB);
        assert!(granted(&first));
        let second = hold(b, 6 * GIB);
        assert!(
            still_waiting(&second),
            "two processes together hold more than the jobs' share of the host"
        );
        drop(first.release);
        assert!(granted(&second), "the second starts once the first ends");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Work due now beyond the share runs alone on the host: a second
    /// process's waits until the first one's ends.
    #[test]
    fn work_due_now_beyond_the_share_runs_alone_on_the_host() {
        let (a, b, dir) = host_pair("alone", 4, 10 * GIB);
        let first = hold(a, 9 * GIB);
        assert!(granted(&first), "alone, it runs whatever its size");
        let second = hold(b, 9 * GIB);
        assert!(
            still_waiting(&second),
            "one runs beyond the share at a time"
        );
        drop(first.release);
        assert!(granted(&second));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Labelling ahead in one process gives its memory back to work due now
    /// waiting in another, which then starts, and labelling ahead starts
    /// again once that has its memory.
    #[test]
    fn labelling_ahead_gives_memory_back_to_another_processs_work_due_now() {
        let (a, b, dir) = host_pair("yield", 4, 10 * GIB);
        let ahead_work = reserve_now(a, 6 * GIB, ahead(false, 1, 0));
        let due = hold(b, 6 * GIB);
        assert!(still_waiting(&due));
        let deadline = Instant::now() + SOON;
        while !ahead_work.yield_requested() {
            assert!(
                Instant::now() < deadline,
                "labelling ahead was not asked to give memory back"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(ahead_work);
        assert!(
            granted(&due),
            "work due now starts once the memory is given back"
        );
        let again = reserve_now(a, GIB, ahead(false, 1, 1));
        assert!(!again.yield_requested(), "no work due now waits any more");
        drop(due.release);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The master of a cluster proves the node's epoch proofs (400 MiB per
    /// sealed leaf) beside its standalone workers, which share a ledger: a
    /// master outside it ran its proof beside a worker's job, both over the
    /// share (2026-11-05, the first #1225 devnet: no master record).
    #[test]
    fn a_master_beside_standalone_workers_waits_for_the_share_they_hold() {
        set_available_for_test(Some(10 * GIB));
        set_job_slots_for_test(4);
        let labels = std::env::temp_dir()
            .join(format!("quil-storage-master-{}", std::process::id()))
            .join("storage-labels");
        let ledger = crate::storage_labels::host_ledger_dir(&labels);
        let _ = std::fs::remove_dir_all(&ledger);
        let worker = admission_capped(4, 10 * GIB);
        assert!(worker.use_ledger(HostLedger::open_as(&ledger, "worker").unwrap()));
        let first = hold(worker, 6 * GIB);
        assert!(granted(&first));
        install_master_ledger(&labels);
        let proof = hold(super::admission(), 6 * GIB);
        assert!(
            still_waiting(&proof),
            "the master's proof and a worker's job together hold more than the jobs' share"
        );
        drop(first.release);
        assert!(
            granted(&proof),
            "the master's proof starts once the worker's job ends"
        );
        let _ = std::fs::remove_dir_all(ledger.parent().unwrap());
    }

    /// Two processes asking in the same instant decide one after the other:
    /// reading the records before either wrote its own, both took the share
    /// (21 of 24 rounds, 2026-11-05).
    #[test]
    fn two_processes_asking_at_once_do_not_both_take_the_share() {
        const ROUNDS: usize = 24;
        let (a, b, dir) = host_pair("at-once", 4, 10 * GIB);
        let mut both = 0;
        for _ in 0..ROUNDS {
            let gate = Arc::new(std::sync::Barrier::new(2));
            let ask = |admission: &'static Admission, gate: Arc<std::sync::Barrier>| {
                let (granted_tx, granted) = mpsc::channel();
                let (release, released) = mpsc::channel::<()>();
                let thread = std::thread::spawn(move || {
                    gate.wait();
                    let _reservation = admission.reserve_with(6 * GIB, Urgency::Due);
                    granted_tx.send(()).unwrap();
                    let _ = released.recv();
                });
                (granted, release, thread)
            };
            let (first, first_release, first_thread) = ask(a, gate.clone());
            let (second, second_release, second_thread) = ask(b, gate);
            let first_granted = first.recv_timeout(NOT_YET / 2).is_ok();
            let second_granted = second.recv_timeout(NOT_YET / 2).is_ok();
            both += usize::from(first_granted && second_granted);
            drop((first_release, second_release));
            // The other one's next look, without its wait for it.
            while !(first_thread.is_finished() && second_thread.is_finished()) {
                for admission in [a, b] {
                    admission.admit_waiting(&mut admission.state());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            first_thread.join().unwrap();
            second_thread.join().unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            both, 0,
            "both processes took the share in {both} of {ROUNDS} rounds"
        );
    }

    /// While another process keeps the turn to decide, nothing is granted
    /// here; once it gives it up the next pass goes on.
    #[test]
    fn a_process_waits_while_another_keeps_the_turn_to_decide() {
        let (a, b, dir) = host_pair("turn", 4, 10 * GIB);
        let turn = b.ledger.get().unwrap().grant_turn(Duration::ZERO).unwrap();
        assert!(turn.is_some());
        let held = hold(a, GIB);
        assert!(still_waiting(&held), "granted while the turn was taken");
        drop(turn);
        a.admit_waiting(&mut a.state());
        assert!(
            granted(&held),
            "the next pass goes on once the turn is free"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The bound on another process's turn: past it this one decides without
    /// it, says so, and is back in turn once it is free.
    #[test]
    fn a_turn_kept_past_its_bound_stops_no_jobs() {
        let dir =
            std::env::temp_dir().join(format!("quil-storage-host-bound-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut admission = Admission::new(4, Box::new(|| Some(10 * GIB)));
        admission.grant_patience = Duration::from_millis(600);
        let admission: &'static Admission = Box::leak(Box::new(admission));
        assert!(admission.use_ledger(HostLedger::open_as(&dir, "a").unwrap()));
        let other = HostLedger::open_as(&dir, "stopped").unwrap();
        let turn = other.grant_turn(Duration::ZERO).unwrap();
        assert!(turn.is_some());
        let held = hold(admission, GIB);
        assert!(still_waiting(&held), "granted within the bound");
        let deadline = Instant::now() + SOON;
        while held.granted.recv_timeout(NOT_YET).is_err() {
            assert!(Instant::now() < deadline, "a kept turn stopped the jobs");
            admission.admit_waiting(&mut admission.state());
        }
        assert!(admission
            .state()
            .grant_busy
            .is_some_and(|(_, warned)| warned));
        drop(turn);
        admission.admit_waiting(&mut admission.state());
        assert!(
            admission.state().grant_busy.is_none(),
            "back in turn once it is free"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A directory that can no longer be used stops no jobs: they are
    /// admitted without the other processes, as when it could not be opened.
    #[test]
    fn jobs_go_on_when_the_ledger_directory_cannot_be_used() {
        let (a, _b, dir) = host_pair("gone", 4, 10 * GIB);
        std::fs::remove_dir_all(&dir).unwrap();
        // A file in its place: not a directory, for any user.
        std::fs::write(&dir, b"").unwrap();
        let held = hold(a, GIB);
        assert!(
            granted(&held),
            "the jobs wait on a directory they cannot use"
        );
        drop(held.release);
        until_no_jobs(a);
        let beyond = hold(a, 20 * GIB);
        assert!(
            granted(&beyond),
            "work due now beyond the share waits on a directory it cannot use"
        );
        drop(beyond.release);
        until_no_jobs(a);
        let ahead = hold_with(a, GIB, Urgency::Ahead);
        assert!(
            granted(&ahead),
            "work ahead waits on a directory it cannot use"
        );
        let _ = std::fs::remove_file(&dir);
    }

    /// A settlement takes its turn and counts the other processes' jobs as
    /// it counts its own: it waits beyond the headroom beside them, as
    /// beside this process's.
    #[test]
    fn a_settlement_counts_what_other_processes_hold() {
        let (a, b, dir) = host_pair("settle", 4, 10 * GIB);
        let holding = hold(b, 6 * GIB);
        assert!(granted(&holding));
        let (settled_tx, settled) = mpsc::channel();
        std::thread::spawn(move || {
            let _reservation = a.reserve_settlement(4 * GIB);
            settled_tx.send(()).unwrap();
        });
        assert!(
            settled.recv_timeout(NOT_YET).is_err(),
            "a settlement beyond the headroom ran beside another process's jobs"
        );
        drop(holding.release);
        assert!(
            settled.recv_timeout(SOON).is_ok(),
            "the settlement starts once the other process's job ends"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_bytes_held_are_those_of_the_reservations_granted() {
        let (admission, _) = admission(8, 40 * GIB);
        assert_eq!(admission.held_bytes(), 0);
        let first = hold(admission, 3 * GIB);
        assert!(granted(&first));
        let second = hold(admission, 2 * GIB);
        assert!(granted(&second));
        assert_eq!(admission.held_bytes(), 5 * GIB);
        drop(first.release);
        let deadline = Instant::now() + Duration::from_secs(5);
        while admission.held_bytes() != 2 * GIB {
            assert!(
                Instant::now() < deadline,
                "{} bytes still held",
                admission.held_bytes()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(second.release);
    }

    #[test]
    fn jobs_that_fit_run_together_and_the_next_when_one_finishes() {
        // 40 GiB available: the jobs share 30.
        let (admission, _) = admission(8, 40 * GIB);
        let first = hold(admission, 10 * GIB);
        assert!(granted(&first));
        let second = hold(admission, 10 * GIB);
        assert!(granted(&second));
        let third = hold(admission, 10 * GIB);
        assert!(granted(&third), "30 GiB of 30 fit");
        let fourth = hold(admission, 10 * GIB);
        assert!(still_waiting(&fourth), "40 GiB do not");
        drop(first.release);
        assert!(granted(&fourth), "it runs once one finishes");
    }

    /// A settlement's reservation does not wait for a free slot while seals
    /// hold them all, when it fits in the headroom; one that does not waits
    /// like any other.
    #[test]
    fn a_settlement_does_not_wait_behind_seals_holding_every_slot() {
        let (admission, _) = admission(2, 40 * GIB);
        let seals = [hold(admission, 10 * GIB), hold(admission, 10 * GIB)];
        assert!(seals.iter().all(granted));
        let (granted_tx, settled) = mpsc::channel();
        std::thread::spawn(move || {
            let _reservation = admission.reserve_settlement(GIB);
            granted_tx.send(()).unwrap();
        });
        assert!(
            settled.recv_timeout(SOON).is_ok(),
            "the settlement waited for a slot the seals hold"
        );
        let (granted_tx, large) = mpsc::channel();
        std::thread::spawn(move || {
            let _reservation = admission.reserve_settlement(20 * GIB);
            granted_tx.send(()).unwrap();
        });
        assert!(
            large.recv_timeout(NOT_YET).is_err(),
            "beyond the headroom it waits"
        );
        drop(seals);
        assert!(large.recv_timeout(SOON).is_ok());
    }

    /// A reservation for work due now (a renewal's snapshot) goes before
    /// those for work ahead (labelling a later epoch) asked for before it.
    #[test]
    fn work_due_now_is_granted_before_work_ahead_asked_earlier() {
        let (admission, _) = admission(8, 40 * GIB);
        let first = hold(admission, 20 * GIB);
        assert!(granted(&first));
        let ahead = hold_with(admission, 20 * GIB, Urgency::Ahead);
        until_waiting(admission, 1);
        let later_ahead = hold_with(admission, 15 * GIB, Urgency::Ahead);
        until_waiting(admission, 2);
        let due = hold(admission, 20 * GIB);
        until_waiting(admission, 3);
        assert_eq!(
            admission
                .state()
                .waiting
                .iter()
                .map(|waiting| waiting.urgency)
                .collect::<Vec<_>>(),
            vec![Urgency::Due, Urgency::Ahead, Urgency::Ahead],
            "the due reservation waits first in line"
        );
        drop(first.release);
        assert!(granted(&due), "the work due now runs first");
        assert!(still_waiting(&ahead), "the work ahead waits behind it");
        assert!(still_waiting(&later_ahead));
        drop(due.release);
        assert!(granted(&ahead));
        assert!(still_waiting(&later_ahead), "35 GiB do not fit in 30");
        drop(ahead.release);
        assert!(granted(&later_ahead), "work ahead keeps its own order");
    }

    /// Work ahead holding memory is asked to give it back once work due now
    /// waits for memory, and not before; work due now is never asked.
    #[test]
    fn work_ahead_is_asked_to_yield_while_work_due_now_waits() {
        let (admission, _) = admission(8, 8 * GIB);
        let ahead = admission.reserve_with(4 * GIB, Urgency::Ahead);
        assert!(!ahead.yield_requested(), "nothing waits");
        let small = hold(admission, GIB);
        assert!(granted(&small), "it fits beside the work ahead");
        assert!(
            !ahead.yield_requested(),
            "work due now that fits waits for nothing"
        );
        let due = hold(admission, 4 * GIB);
        until_waiting(admission, 1);
        assert!(ahead.yield_requested(), "work due now waits for memory");
        drop(ahead);
        assert!(
            granted(&due),
            "it runs once the work ahead gives its memory back"
        );
        let now = admission.reserve(GIB);
        assert!(!now.yield_requested(), "never work due now");
        drop(now);
        let next = admission.reserve_with(GIB, Urgency::Ahead);
        assert!(!next.yield_requested(), "nothing due waits any more");
        drop(small.release);
        drop(due.release);
    }

    fn ahead(deferrable: bool, seat: u64, leaf: u64) -> AheadOrder {
        AheadOrder {
            deferrable,
            seat_leaves: 1,
            seat,
            leaf,
        }
    }

    /// Reserve `bytes` for work ahead in `order` on this thread: it fits now.
    fn reserve_now(admission: &'static Admission, bytes: u64, order: AheadOrder) -> Reservation {
        admission
            .reserve_ordered(bytes, Urgency::Ahead, Some(order), true, &|| false)
            .expect("a reservation that never expires")
    }

    /// Work ahead in `order` holding `bytes` on a thread of its own, giving
    /// them back once asked to ([`Reservation::yield_requested`]): `yielded`
    /// hears when it does.
    struct Yielder {
        granted: mpsc::Receiver<()>,
        yielded: mpsc::Receiver<()>,
        release: mpsc::Sender<()>,
    }

    fn hold_yielding(admission: &'static Admission, bytes: u64, order: AheadOrder) -> Yielder {
        let (granted_tx, granted) = mpsc::channel();
        let (yielded_tx, yielded) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let reservation = admission
                .reserve_ordered(bytes, Urgency::Ahead, Some(order), true, &|| false)
                .unwrap();
            granted_tx.send(()).unwrap();
            loop {
                if reservation.yield_requested() {
                    drop(reservation);
                    let _ = yielded_tx.send(());
                    return;
                }
                match released.recv_timeout(Duration::from_millis(5)) {
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    _ => return,
                }
            }
        });
        Yielder {
            granted,
            yielded,
            release,
        }
    }

    /// Work due now waiting for memory asks only as much work ahead to give
    /// its memory back as it lacks, the least advanced first, and none while
    /// even all of it would not let the work fit (2026-11-01: every leaf
    /// labelled ahead gave its memory back whenever any work due now waited,
    /// 13 of them for epoch proof parts of a few GB).
    #[test]
    fn work_due_now_asks_only_the_least_advanced_work_ahead_it_needs_to_yield() {
        // 40 GiB available: the jobs share 30.
        let (admission, _) = admission(8, 40 * GIB);
        let [a, b, c] =
            [0, 1, 2].map(|leaf| reserve_now(admission, 10 * GIB, ahead(false, 1, leaf)));
        a.progress(5, 10);
        b.progress(1, 10);
        c.progress(9, 10);
        let due = hold(admission, 5 * GIB);
        until_waiting(admission, 1);
        let deadline = Instant::now() + SOON;
        while !b.yield_requested() {
            assert!(
                Instant::now() < deadline,
                "the least advanced is asked to yield"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !a.yield_requested() && !c.yield_requested(),
            "35 GiB less one of 10 fit in 30: only one is asked"
        );
        drop(b);
        assert!(
            granted(&due),
            "it runs once the one asked gives its memory back"
        );
        // 25 GiB held, 5 of them due now: 31 do not fit even once the work
        // ahead gives all of its memory back.
        let large = hold(admission, 26 * GIB);
        until_waiting(admission, 1);
        assert!(still_waiting(&large));
        assert!(
            !a.yield_requested() && !c.yield_requested(),
            "work ahead is not asked to yield for nothing"
        );
        drop(due.release);
        let deadline = Instant::now() + SOON;
        while !(a.yield_requested() && c.yield_requested()) {
            assert!(
                Instant::now() < deadline,
                "alone it fits once all of it yields"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        drop((a, c));
        assert!(granted(&large));
        drop(large.release);
    }

    /// A reservation of work asked for on a thread of its own, near its
    /// window's end while `near` says so; it leaves its queue when dropped.
    struct Asking {
        granted: mpsc::Receiver<Option<Reservation>>,
        near: Arc<AtomicBool>,
        gone: Arc<AtomicBool>,
    }

    impl Drop for Asking {
        fn drop(&mut self) {
            self.gone.store(true, Ordering::SeqCst);
        }
    }

    /// [`Asking`] for `bytes`, once a pass of `admission` left it waiting.
    fn asking(admission: &'static Admission, bytes: u64, urgency: Urgency) -> Asking {
        let ticket = admission.state().next_ticket;
        let (sender, granted) = mpsc::channel();
        let near = Arc::new(AtomicBool::new(false));
        let gone = Arc::new(AtomicBool::new(false));
        let (is_near, is_gone) = (near.clone(), gone.clone());
        std::thread::spawn(move || {
            let _ = sender.send(admission.reserve_until_near(
                bytes,
                urgency,
                &|| is_gone.load(Ordering::SeqCst),
                &|| is_near.load(Ordering::SeqCst),
            ));
        });
        until("setup: no pass found the work waiting", || {
            let state = admission.state();
            state.passed_below > ticket && state.waiting.iter().any(|w| w.ticket == ticket)
        });
        Asking {
            granted,
            near,
            gone,
        }
    }

    /// Waits until `done` holds; panics with `what` if it never does.
    fn until(what: &str, done: impl Fn() -> bool) {
        let hang = Instant::now() + Duration::from_secs(120);
        while !done() {
            assert!(Instant::now() < hang, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Whether the work asked for is granted before `until`'s bound.
    fn starts(asking: &Asking) -> bool {
        let granted = asking.granted.recv_timeout(Duration::from_secs(120));
        matches!(granted, Ok(Some(_)))
    }

    /// A strict (macOS) admission of 8 jobs at normal pressure, sharing what
    /// the returned bytes say is available (0: unknown).
    fn admission_strict(available: u64) -> (&'static Admission, Arc<AtomicU64>) {
        let memory = Arc::new(AtomicU64::new(available));
        let probe = memory.clone();
        let mut admission = Admission::new(
            8,
            Box::new(move || Some(probe.load(Ordering::SeqCst)).filter(|&bytes| bytes > 0)),
        );
        admission.strict_due = true;
        admission.memory = || HostMemory {
            pressure: Some(1),
            capacity: None,
        };
        (Box::leak(Box::new(admission)), memory)
    }

    /// A check no frame waits on never runs beyond the jobs' share, not even
    /// alone: work ahead keeps its memory while a larger one waits, and is
    /// asked for it by one the share holds.
    #[test]
    fn work_ahead_is_not_asked_to_yield_to_a_check_beyond_the_share() {
        // 8 GiB available: the jobs share 6.
        let (admission, _) = admission(8, 8 * GIB);
        let ahead = admission.reserve_with(5 * GIB, Urgency::Ahead);
        let beyond = asking(admission, 7 * GIB, Urgency::Verification);
        assert!(
            !ahead.yield_requested(),
            "TAG-CHECK-BEYOND: work ahead asked to yield to a check that would not fit"
        );
        drop(beyond);
        let within = asking(admission, 6 * GIB, Urgency::Verification);
        assert!(
            ahead.yield_requested(),
            "TAG-CHECK-WITHIN: work ahead not asked to yield to a check that would fit"
        );
        drop(ahead);
        assert!(starts(&within), "TAG-CHECK-WITHIN: it did not start");
    }

    /// A check a finalized frame waits on runs alone beyond the share: work
    /// ahead is asked for its memory whatever the check's size.
    #[test]
    fn work_ahead_yields_to_a_frames_check_beyond_the_share() {
        let (admission, _) = admission(8, 8 * GIB);
        let ahead = admission.reserve_with(5 * GIB, Urgency::Ahead);
        let frame = asking(admission, 7 * GIB, Urgency::FrameVerification);
        assert!(
            ahead.yield_requested(),
            "TAG-FRAME-BEYOND: work ahead not asked to yield to a frame's check"
        );
        drop(ahead);
        assert!(starts(&frame), "TAG-FRAME-BEYOND: it did not start");
    }

    /// Work due now that runs alone beyond the share is given the memory of
    /// work ahead also behind a check that would not fit.
    #[test]
    fn work_ahead_yields_to_work_due_now_behind_a_check_beyond_the_share() {
        let (admission, _) = admission(8, 8 * GIB);
        let ahead = admission.reserve_with(5 * GIB, Urgency::Ahead);
        let _check = asking(admission, 7 * GIB, Urgency::Verification);
        let due = asking(admission, 8 * GIB, Urgency::Due);
        assert!(
            ahead.yield_requested(),
            "TAG-DUE-BEHIND: work ahead not asked to yield to work due now behind a check"
        );
        drop(ahead);
        assert!(starts(&due), "TAG-DUE-BEHIND: it did not start");
    }

    /// Under strict admission work due now runs beyond the share only near
    /// its window's end: work ahead keeps its memory until then.
    #[test]
    fn work_ahead_yields_to_strict_work_due_now_beyond_the_share_once_near() {
        let (admission, _) = admission_strict(8 * GIB);
        let ahead = admission.reserve_with(5 * GIB, Urgency::Ahead);
        let due = asking(admission, 7 * GIB, Urgency::Due);
        assert!(
            !ahead.yield_requested(),
            "TAG-STRICT-EARLY: work ahead asked to yield to work due now that would not fit"
        );
        due.near.store(true, Ordering::SeqCst);
        admission.changed.notify_all();
        until("setup: the waiter never saw its window's end near", || {
            admission.state().waiting.iter().any(|w| w.near)
        });
        assert!(
            ahead.yield_requested(),
            "TAG-STRICT-NEAR: work ahead not asked to yield to work near its window's end"
        );
        drop(ahead);
        assert!(starts(&due), "TAG-STRICT-NEAR: it did not start");
    }

    /// While the memory available is unknown, work ahead runs alone, but
    /// never under strict admission: less urgent work ahead is asked for its
    /// memory only where that lets the more urgent start.
    #[test]
    fn work_ahead_of_unknown_memory_is_yielded_to_unless_strict() {
        for strict in [false, true] {
            let (admission, memory) = if strict {
                admission_strict(40 * GIB)
            } else {
                admission(8, 40 * GIB)
            };
            let deferrable = reserve_now(admission, 10 * GIB, ahead(true, 1, 0));
            memory.store(0, Ordering::SeqCst);
            let _urgent = asking(admission, 5 * GIB, Urgency::Ahead);
            assert_eq!(
                deferrable.yield_requested(),
                !strict,
                "TAG-UNKNOWN: whether deferrable work ahead is asked to yield, strict: {strict}"
            );
        }
    }

    /// Work ahead that gave its memory back asks for it again in its place
    /// in line, not behind work ahead asked for after it.
    #[test]
    fn work_ahead_that_yielded_keeps_its_place_in_line() {
        let (admission, _) = admission(8, 40 * GIB);
        let first = reserve_now(admission, 15 * GIB, ahead(false, 1, 0));
        let other = reserve_now(admission, 15 * GIB, ahead(false, 3, 0));
        other.progress(9, 10);
        let (later_tx, later) = mpsc::channel();
        std::thread::spawn(move || {
            let reservation = admission
                .reserve_ordered(
                    15 * GIB,
                    Urgency::Ahead,
                    Some(ahead(false, 4, 0)),
                    true,
                    &|| false,
                )
                .unwrap();
            later_tx.send(()).unwrap();
            drop(reservation);
        });
        until_waiting(admission, 1);
        let due = hold(admission, 5 * GIB);
        until_waiting(admission, 2);
        let deadline = Instant::now() + SOON;
        while !first.yield_requested() {
            assert!(
                Instant::now() < deadline,
                "the least advanced is asked to yield"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!other.yield_requested());
        drop(first);
        assert!(granted(&due));
        // It asks again for its memory at once, as labelling ahead does.
        let again = hold_yielding(admission, 15 * GIB, ahead(false, 1, 0));
        until_waiting(admission, 2);
        assert_eq!(
            admission
                .state()
                .waiting
                .front()
                .map(|waiting| waiting.place.2),
            Some(1),
            "it waits before work ahead asked for after it"
        );
        drop(other);
        assert!(again.granted.recv_timeout(SOON).is_ok(), "20 GiB fit in 30");
        assert!(
            later.recv_timeout(NOT_YET).is_err(),
            "35 GiB do not: the one asked for later waits"
        );
        drop(again.release);
        drop(due.release);
        assert!(later.recv_timeout(SOON).is_ok());
    }

    /// Work ahead waits in its order whenever asked: what could not be done
    /// when needed first, a seat's together, seats needing fewer first.
    #[test]
    fn work_ahead_waits_in_its_order() {
        let (admission, _) = admission(8, 40 * GIB);
        let first = reserve_now(admission, 20 * GIB, ahead(false, 1, 0));
        let orders = [
            ahead(true, 1, 0),
            AheadOrder {
                seat_leaves: 2,
                ..ahead(false, 2, 0)
            },
            ahead(false, 3, 1),
            ahead(false, 3, 0),
        ];
        let (tx, rx) = mpsc::channel();
        for (index, order) in orders.into_iter().enumerate() {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let reservation =
                    admission
                        .reserve_ordered(40 * GIB, Urgency::Ahead, Some(order), true, &|| false);
                let _ = tx.send(index);
                drop(reservation);
            });
            until_waiting(admission, index + 1);
        }
        let places: Vec<_> = admission
            .state()
            .waiting
            .iter()
            .map(|waiting| {
                (
                    waiting.place.0,
                    waiting.place.1,
                    waiting.place.2,
                    waiting.place.3,
                )
            })
            .collect();
        assert_eq!(
            places,
            vec![(1, 1, 3, 0), (1, 1, 3, 1), (1, 2, 2, 0), (2, 1, 1, 0)],
            "work that could not wait first, a seat's together, seats needing fewer first"
        );
        drop(rx);
        drop(first);
    }

    /// Work ahead that could be done when needed passes work ahead that
    /// could not when only it fits, and gives its memory back once that
    /// would fit.
    #[test]
    fn work_ahead_that_could_wait_fills_what_is_left_and_gives_it_back() {
        let (admission, _) = admission(8, 40 * GIB);
        let first = reserve_now(admission, 20 * GIB, ahead(false, 1, 0));
        let (large_tx, large) = mpsc::channel();
        std::thread::spawn(move || {
            let reservation = admission
                .reserve_ordered(
                    25 * GIB,
                    Urgency::Ahead,
                    Some(ahead(false, 2, 0)),
                    true,
                    &|| false,
                )
                .unwrap();
            large_tx.send(()).unwrap();
            std::thread::sleep(NOT_YET);
            drop(reservation);
        });
        until_waiting(admission, 1);
        let small = hold_yielding(admission, 8 * GIB, ahead(true, 3, 0));
        assert!(
            small.granted.recv_timeout(SOON).is_ok(),
            "28 GiB fit in 30, and yielding would not let the large one fit beside the first"
        );
        assert!(small.yielded.recv_timeout(NOT_YET).is_err());
        drop(first);
        assert!(
            small.yielded.recv_timeout(SOON).is_ok(),
            "33 GiB do not fit in 30: the small one gives its memory back"
        );
        assert!(large.recv_timeout(SOON).is_ok());
        drop(small.release);
    }

    /// Reserve `bytes` for work due now on this thread, labelling a leaf
    /// now ([`Reservation::labelling_now`]): it fits now.
    fn labelling_now(admission: &'static Admission, bytes: u64) -> Reservation {
        let mut due = admission.reserve(bytes);
        due.labelling_now();
        due
    }

    /// A reservation for work ahead in `order` that is never asked to give
    /// its memory back (reading a leaf), held on a thread of its own.
    fn hold_brief(admission: &'static Admission, bytes: u64, order: AheadOrder) -> Held {
        let (granted_tx, granted) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let _reservation = admission
                .reserve_ordered(bytes, Urgency::Ahead, Some(order), false, &|| false)
                .unwrap();
            granted_tx.send(()).unwrap();
            let _ = released.recv();
        });
        Held { granted, release }
    }

    /// The wait line names what binds: the slots, the memory, or the order.
    #[test]
    fn the_binding_limit_is_named() {
        assert_eq!(binding_limit(4, 4, 10, 1, Some(100)), "job_slots");
        assert_eq!(binding_limit(4, 4, 10, 1, None), "job_slots");
        assert_eq!(binding_limit(2, 4, 90, 11, Some(100)), "memory");
        assert_eq!(binding_limit(2, 4, 10, 1, None), "memory");
        assert_eq!(binding_limit(2, 4, 90, 10, Some(100)), "queue_order");
    }

    /// A job waiting because every slot is held, or because the memory is,
    /// logs which, with the slots and holders.
    #[test]
    fn a_waiting_job_logs_its_binding_limit() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        // Releases `held` once the reserving thread has logged its wait.
        let waits = |admission: &'static Admission, bytes: u64, held: Held| {
            let logs = logs.clone();
            let (started_tx, started) = mpsc::channel();
            let waiting = std::thread::spawn(move || {
                let _logging = logs.install();
                let reservation = admission.reserve(bytes);
                started_tx.send(()).unwrap();
                drop(reservation);
            });
            assert!(started.recv_timeout(NOT_YET).is_err(), "it waits");
            drop(held.release);
            started.recv_timeout(SOON).unwrap();
            waiting.join().unwrap();
        };
        // One slot, held.
        let admission = admission_capped(1, 1 << 50);
        let held = hold(admission, GIB);
        assert!(granted(&held));
        waits(admission, GIB, held);
        let lines = logs.lines_with("storage job waits to start");
        assert_eq!(lines.len(), 1, "{lines:?}");
        for field in ["limit=\"job_slots\"", "slots=1", "jobs=1"] {
            assert!(lines[0].contains(field), "{field}: {}", lines[0]);
        }
        // Slots to spare, memory not: a request over the share waits.
        let admission = admission_capped(8, 2 * GIB);
        let held = hold(admission, GIB);
        assert!(granted(&held));
        waits(admission, 4 * GIB, held);
        let lines = logs.lines_with("storage job waits to start");
        assert_eq!(lines.len(), 2, "{lines:?}");
        for field in ["limit=\"memory\"", "slots=8", "jobs=1"] {
            assert!(lines[1].contains(field), "{field}: {}", lines[1]);
        }
    }

    /// `count` verifications of `bytes`, each on a thread of its own logging
    /// to `logs`: the receiver hears each grant, and dropping a sender gives
    /// that verification's memory back.
    fn verifications(
        admission: &'static Admission,
        bytes: u64,
        count: usize,
        logs: &crate::outage::test_logs::CapturedLogs,
    ) -> (mpsc::Receiver<()>, Vec<mpsc::Sender<()>>) {
        let (granted_tx, granted) = mpsc::channel();
        let releases = (0..count)
            .map(|_| {
                let (logs, granted_tx) = (logs.clone(), granted_tx.clone());
                let (release, released) = mpsc::channel::<()>();
                std::thread::spawn(move || {
                    let _logging = logs.install();
                    let _reservation = admission.reserve_with(bytes, Urgency::Verification);
                    granted_tx.send(()).unwrap();
                    let _ = released.recv();
                });
                release
            })
            .collect();
        (granted, releases)
    }

    /// Verifications waiting for memory log their checks' starvation as the
    /// proof verifier's wait, never as a storage job's: one tracker
    /// ([`Starved::span`]) gives its edges. It starts with the first to
    /// wait, counts one that gives up at its deadline and ends with a grant;
    /// one still waiting then starts the next.
    #[test]
    fn a_verifier_wait_is_its_checks_starvation_not_a_storage_job() {
        let lines = VerifierLines::watch(3 * GIB);
        let logs = lines.logs();
        let (admission, _) = admission(6, 8 * GIB);
        let one_tracker = |context: &str| {
            let state = admission.state();
            assert_eq!(
                state.verifier_wait.since(),
                state.verifier_starved.span.map(|(since, _)| since),
                "two_trackers {context}"
            );
        };
        let first = hold(admission, 3 * GIB);
        let second = hold(admission, 3 * GIB);
        assert!(
            granted(&first) && granted(&second),
            "the jobs hold the share"
        );
        let deadline = Instant::now() + Duration::from_millis(40);
        assert!(admission
            .reserve_until(3 * GIB, Urgency::Verification, &|| Instant::now()
                >= deadline)
            .is_none());
        let started = || logs.lines_with("proof verifier waits for memory to start a verification");
        let ended = || logs.lines_with("proof verifier's wait for memory ended");
        assert_eq!(
            started().len(),
            1,
            "verifier_wait_logged_no_start: {:?}",
            started()
        );
        one_tracker("after one gave up");
        let (verified, releases) = verifications(admission, 3 * GIB, 2, logs);
        until_waiting(admission, 2);
        // Both verifications have looked once in the same span.
        let until = Instant::now() + SOON;
        while admission.state().verifier_wait.counts() != Some((3, 1)) {
            assert!(Instant::now() < until, "both verifications look");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(started().len(), 1, "one_span_logged_twice: {:?}", started());
        one_tracker("while two wait");
        lines.no_storage_job_line();
        // One fits once a job ends: the grant ends the starvation and its
        // wait; the other still waiting starts the next.
        drop(first.release);
        verified.recv_timeout(SOON).unwrap();
        let until = Instant::now() + SOON;
        while started().len() < 2 {
            assert!(Instant::now() < until, "the next wait starts");
            std::thread::sleep(Duration::from_millis(5));
        }
        let ends = ended();
        assert!(
            ends.len() == 1 && ends[0].contains("ended=\"granted\""),
            "grant_ended_no_wait: {ends:?}"
        );
        for field in ["waits=3", "gave_up=1"] {
            assert!(ends[0].contains(field), "{field}: {}", ends[0]);
        }
        one_tracker("after a grant");
        drop(second.release);
        verified.recv_timeout(SOON).unwrap();
        let ends = ended();
        assert!(
            ends.len() == 2 && ends[1].contains("ended=\"granted\""),
            "grant_ended_no_wait: {ends:?}"
        );
        one_tracker("after the last grant");
        assert_eq!(admission.state().verifier_wait.since(), None);
        lines.no_storage_job_line();
        drop(releases);
    }

    /// A verification passed too often holds its place as work due now
    /// does, but logs no storage job's line: its wait is the proof
    /// verifier's.
    #[test]
    fn a_verification_holding_its_place_logs_no_storage_job_line() {
        let lines = VerifierLines::watch(3 * GIB);
        let (admission, _) = admission(6, 8 * GIB);
        let mut state = admission.state();
        let urgencies = [
            (Urgency::Verification, 3 * GIB),
            (Urgency::FrameVerification, 3 * GIB),
            (Urgency::Due, 2 * GIB),
        ];
        for (ticket, (urgency, bytes)) in (1..).zip(urgencies) {
            let passed = Passed {
                times: PASS_LIMIT,
                first: Instant::now(),
                holding: false,
            };
            state.passed.insert(ticket, passed);
            assert!(
                admission.holds_place(&mut state, ticket, urgency, bytes),
                "{urgency:?} holds its place"
            );
        }
        drop(state);
        lines.no_storage_job_line();
        let due = lines.logs().lines_with("storage job");
        assert!(
            due.len() == 1 && due[0].contains("due=true"),
            "setup: work due now logs its line: {due:?}"
        );
    }

    /// A verification held back by frames' checks past the bound takes its
    /// place as work due now does, but logs no storage job's line: its wait
    /// is the proof verifier's.
    #[test]
    fn a_verification_held_over_by_frames_checks_logs_no_storage_job_line() {
        let lines = VerifierLines::watch(3 * GIB);
        let (admission, _) = admission(6, 8 * GIB);
        let mut state = admission.state();
        let held = [(Urgency::Verification, 3 * GIB), (Urgency::Due, 2 * GIB)];
        for (ticket, (urgency, bytes)) in (1..).zip(held) {
            state.waiting.push_back(Waiting {
                ticket,
                label: urgency.label(),
                asked: Instant::now(),
                urgency,
                bytes,
                place: (0, bytes, ticket, 0, 0),
                yields: false,
                parallel: false,
                settles: false,
                near: false,
            });
            let held = FrameHeld {
                first: Instant::now(),
                grants: PASS_LIMIT,
                logged: false,
            };
            state.frame_held.insert(ticket, held);
        }
        assert_eq!(
            admission.frame_held_over(&mut state),
            [1, 2],
            "setup: both take their place past the bound"
        );
        drop(state);
        lines.no_storage_job_line();
        let due = lines.logs().lines_with("storage job");
        assert!(
            due.len() == 1 && due[0].contains("bytes=2147483648"),
            "setup: work due now logs its line: {due:?}"
        );
    }

    /// A verifier's wait whose starvation lapsed ends at another
    /// reservation's look, idle, once no verification waits in the queue:
    /// the queue says whether one still asks, not the reservation looking.
    #[test]
    fn a_lapsed_verifier_wait_ends_at_a_look_once_none_waits() {
        let lines = VerifierLines::watch(3 * GIB);
        let logs = lines.logs();
        let ended = || logs.lines_with("proof verifier's wait for memory ended");
        let gap = Duration::from_millis(5);
        let mut admission = Admission::new(6, Box::new(|| Some(8 * GIB)));
        admission.ahead_jobs = usize::MAX;
        admission.verifier_starved_gap = gap;
        let admission: &'static Admission = Box::leak(Box::new(admission));
        let since = Instant::now();
        let asking = Waiting {
            ticket: u64::MAX,
            label: Urgency::Verification.label(),
            asked: since,
            urgency: Urgency::Verification,
            bytes: 3 * GIB,
            place: (0, 3 * GIB, u64::MAX, 0, 0),
            yields: false,
            parallel: false,
            settles: false,
            near: false,
        };
        {
            let mut state = admission.state();
            state.verifier_starved.span = Some((since, since));
            let _ = state.verifier_wait.waiting(
                (since, since),
                true,
                crate::verifier_memory_wait::Sample::default,
            );
            state.waiting.push_back(asking);
        }
        std::thread::sleep(gap * 4);
        admission.verifier_wait_lapsed(&mut admission.state(), Instant::now());
        assert!(
            ended().is_empty() && admission.state().verifier_wait.since() == Some(since),
            "ended_while_one_waits: {:?}",
            ended()
        );
        admission.state().waiting.clear();
        // Within the gap, to its edge, none ends: a caller's next retry
        // may come yet, in the same span.
        admission.verifier_wait_lapsed(&mut admission.state(), since + gap);
        assert!(ended().is_empty(), "ended_within_the_gap: {:?}", ended());
        drop(admission.reserve_with(GIB, Urgency::Due));
        let ends = ended();
        assert_eq!(ends.len(), 1, "lapse_not_logged_at_a_look: {ends:?}");
        assert!(
            ends[0].contains("ended=\"no verification asked for memory\""),
            "{}",
            ends[0]
        );
        admission.verifier_wait_lapsed(&mut admission.state(), Instant::now());
        assert_eq!(ended().len(), 1, "a lapse ends once");
    }

    /// Other work waiting for memory ends a lapsed verifier's wait at its
    /// own looks, while it waits: the end comes on time.
    #[test]
    fn a_lapsed_verifier_wait_ends_while_other_work_waits() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let ended = || logs.lines_with("proof verifier's wait for memory ended");
        let mut admission = Admission::new(6, Box::new(|| Some(8 * GIB)));
        admission.window = Duration::from_secs(1);
        admission.ahead_jobs = usize::MAX;
        admission.verifier_starved_gap = Duration::from_millis(50);
        let admission: &'static Admission = Box::leak(Box::new(admission));
        let first = hold(admission, 3 * GIB);
        let second = hold(admission, 3 * GIB);
        assert!(
            granted(&first) && granted(&second),
            "the jobs hold the share"
        );
        let (granted_tx, waiter_granted) = mpsc::channel();
        let waiter = {
            let logs = logs.clone();
            std::thread::spawn(move || {
                let _logging = logs.install();
                drop(admission.reserve_with(3 * GIB, Urgency::Due));
                granted_tx.send(()).unwrap();
            })
        };
        until_waiting(admission, 1);
        // The wait starts after the work asked: only its looks can end it.
        {
            let mut state = admission.state();
            let since = Instant::now();
            state.verifier_starved.span = Some((since, since));
            let _ = state.verifier_wait.waiting(
                (since, since),
                true,
                crate::verifier_memory_wait::Sample::default,
            );
        }
        let until = Instant::now() + SOON;
        while ended().is_empty() {
            assert!(
                Instant::now() < until && waiter_granted.try_recv().is_err(),
                "lapse_not_logged_while_work_waits"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(waiter_granted.try_recv().is_err(), "the work still waits");
        drop(first.release);
        waiter.join().unwrap();
        drop(second.release);
    }

    /// The seal `filter` waits for `bytes` behind a job holding `holding`,
    /// on a leaf thread ([`for_each_parallel`]) or its own, until the
    /// holder lets go: what the seal's line was noted.
    fn seal_waits_behind(
        admission: &'static Admission,
        logs: &crate::outage::test_logs::CapturedLogs,
        holding: u64,
        filter: [u8; 2],
        bytes: u64,
        leaf: bool,
    ) -> crate::seal_report::MemoryWait {
        let holder = hold(admission, holding);
        assert!(granted(&holder), "the job holds its memory");
        let waiter = {
            let logs = logs.clone();
            std::thread::spawn(move || {
                let _logging = logs.install();
                let _seal = name_seal(&filter, 9);
                if leaf {
                    for_each_parallel(&[()], |_| {
                        drop(admission.reserve(bytes));
                        Ok(())
                    })
                    .unwrap();
                } else {
                    drop(admission.reserve(bytes));
                }
            })
        };
        // Queued, it has begun its wait: both happen under one lock.
        until_waiting(admission, 1);
        drop(holder.release);
        waiter.join().unwrap();
        let wait = crate::seal_report::memory_wait(&filter, 9);
        assert_eq!(
            wait.map(|wait| (wait.waits, wait.open)),
            Some((1, 0)),
            "seal_wait_not_noted: leaf {leaf}"
        );
        wait.unwrap()
    }

    /// A seal's job waiting for memory, on its own thread or a leaf's
    /// ([`for_each_parallel`]), notes the wait for the seal's line
    /// ([`crate::seal_report::Reason::MemoryWait`]) and its end; its wait
    /// line names the seal. Held by its only slot, its admission takes no
    /// look while it waits: the look that granted the holder counts for
    /// neither share, and the whole wait is the slots'.
    #[test]
    fn a_seal_jobs_memory_wait_is_noted_for_its_line() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let (admission, _memory) = admission(1, 8 * GIB);
        for (filter, leaf) in [([0x51u8, 0x01], true), ([0x51, 0x03], false)] {
            let wait = seal_waits_behind(admission, &logs, GIB, filter, GIB, leaf);
            assert_eq!(
                (wait.within_share_looks, wait.over_share_looks),
                (0, 0),
                "stale_look_counted: {wait:?}"
            );
            assert!(
                wait.slots_bound && wait.slot_waited == wait.waited,
                "slot_wait_not_noted: {wait:?}"
            );
        }
        let lines = logs.lines_with("storage job waits to start");
        assert!(
            lines.iter().any(|line| {
                line.contains("seal_epoch=9")
                    && (line.contains("filter=\"5103\"") || line.contains("filter=5103"))
            }),
            "wait_line_names_no_seal: {lines:?}"
        );
        assert!(
            crate::seal_report::memory_wait(&[0x51, 0x04], 9).is_none(),
            "only a waiting seal is noted"
        );
        println!("seal-wait reached: {lines:?}");
    }

    /// A seal's request the host has available but the jobs' share does
    /// not, beside the job holding memory, counts its looks over the
    /// share, none within it.
    #[test]
    fn a_seal_wait_the_share_holds_counts_no_look_within_it() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        // 8 GiB available, a share of 6: 4 held plus 4 asked exceed it.
        let (admission, _memory) = admission(2, 8 * GIB);
        for (filter, leaf) in [([0x52u8, 0x01], true), ([0x52, 0x02], false)] {
            let wait = seal_waits_behind(admission, &logs, 4 * GIB, filter, 4 * GIB, leaf);
            assert!(
                wait.within_share_looks == 0 && wait.over_share_looks > 0,
                "share_block_counted_within: {wait:?}"
            );
            assert!(
                !wait.slots_bound && wait.slot_waited.is_zero(),
                "memory_wait_noted_as_slots: {wait:?}"
            );
        }
        println!("seal-share reached");
    }

    /// Two seals wait side by side for one job's memory. Its end lets the
    /// pass of whichever wakes first grant both, so the other wakes granted:
    /// the look that granted it is not one it waited on within the share.
    #[test]
    fn the_look_that_grants_a_waiting_seal_is_not_counted() {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        // A share of 6 GiB: 5 held plus 2 asked exceed it, 2 and 2 fit it.
        let (admission, _memory) = admission(3, 8 * GIB);
        let holder = hold(admission, 5 * GIB);
        assert!(granted(&holder), "the job holds its memory");
        let filters = [[0x53u8, 0x01], [0x53, 0x02]];
        let waiters = filters.map(|filter| {
            let logs = logs.clone();
            std::thread::spawn(move || {
                let _logging = logs.install();
                let _seal = name_seal(&filter, 9);
                drop(admission.reserve(2 * GIB));
            })
        });
        until_waiting(admission, 2);
        drop(holder.release);
        for waiter in waiters {
            waiter.join().unwrap();
        }
        for filter in filters {
            let wait = crate::seal_report::memory_wait(&filter, 9).unwrap();
            assert_eq!((wait.waits, wait.open), (1, 0), "{wait:?}");
            assert!(
                wait.within_share_looks == 0 && wait.over_share_looks > 0,
                "granting_look_counted: {wait:?}"
            );
        }
        println!("seal-grant reached");
    }

    /// Before persistent storage holds, a host of many slots and ample
    /// memory still labels [`AHEAD_JOBS`] leaves ahead at once, by default
    /// ([`Admission::new`]): the cap the legacy leaves were measured with.
    #[test]
    fn before_persistent_storage_two_leaves_are_labelled_ahead_on_any_host() {
        let admission = Box::leak(Box::new(Admission::new(9, Box::new(|| Some(128 * GIB)))));
        let first = reserve_now(admission, GIB, ahead(false, 1, 0));
        let _second = reserve_now(admission, GIB, ahead(false, 1, 1));
        let third = hold_yielding(admission, GIB, ahead(false, 1, 2));
        assert!(
            third.granted.recv_timeout(NOT_YET).is_err(),
            "a third leaf waits though seven slots and the memory are free"
        );
        assert_eq!(admission.state().holders, 2);
        drop(first);
        assert!(
            third.granted.recv_timeout(SOON).is_ok(),
            "it starts once one ends"
        );
        drop(third.release);
    }

    /// Where persistent storage holds, sectors labelled ahead run on every
    /// slot the memory admits, and one beyond them starts once one ends.
    #[test]
    fn persistent_sectors_are_labelled_ahead_on_every_slot() {
        let admission = Box::leak(Box::new(Admission::new(9, Box::new(|| Some(128 * GIB)))));
        let mut held: Vec<Held> = (0..9)
            .map(|leaf| hold_parallel(admission, GIB, ahead(false, 1, leaf)))
            .collect();
        for sector in &held {
            assert!(granted(sector), "each sector starts on its own slot");
        }
        assert_eq!(admission.state().holders, 9);
        let tenth = hold_parallel(admission, GIB, ahead(false, 1, 9));
        assert!(
            still_waiting(&tenth),
            "a tenth sector waits: every slot is held"
        );
        drop(held.pop());
        assert!(granted(&tenth), "the tenth sector starts once one ends");
        drop((held, tenth.release));
    }

    /// Sectors labelled ahead in parallel do not count against the legacy
    /// leaves' [`AHEAD_JOBS`], and those leaves stay capped beside them.
    #[test]
    fn legacy_leaves_keep_their_cap_beside_parallel_sectors() {
        let admission = Box::leak(Box::new(Admission::new(9, Box::new(|| Some(128 * GIB)))));
        let sectors: Vec<Held> = (0..3)
            .map(|leaf| hold_parallel(admission, GIB, ahead(false, 1, leaf)))
            .collect();
        for sector in &sectors {
            assert!(granted(sector), "each sector starts on its own slot");
        }
        let leaves = [
            hold_yielding(admission, GIB, ahead(false, 2, 0)),
            hold_yielding(admission, GIB, ahead(false, 2, 1)),
        ];
        for leaf in &leaves {
            assert!(
                leaf.granted.recv_timeout(SOON).is_ok(),
                "two legacy leaves start beside three sectors"
            );
        }
        let third = hold_yielding(admission, GIB, ahead(false, 2, 2));
        assert!(
            third.granted.recv_timeout(NOT_YET).is_err(),
            "a third legacy leaf waits beside the sectors"
        );
        let sector = hold_parallel(admission, GIB, ahead(false, 3, 0));
        assert!(
            granted(&sector),
            "a sector after it in order does not wait for it"
        );
    }

    /// Work ahead runs in parallel only for an epoch where persistent
    /// storage holds; a disabled or future activation keeps the legacy cap.
    #[test]
    fn work_ahead_runs_in_parallel_only_once_persistent_storage_holds() {
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(u64::MAX));
        assert!(!ahead_in_parallel(1500));
        assert!(!ahead_in_parallel(u64::MAX - 1));
        quil_types::consensus::set_persistent_storage_epoch_for_thread(Some(1500));
        assert!(!ahead_in_parallel(1499));
        assert!(ahead_in_parallel(1500));
        quil_types::consensus::set_persistent_storage_epoch_for_thread(None);
    }

    /// Work ahead in parallel in `order` holding `bytes` on a thread of its
    /// own ([`hold`]): `granted` hears when it is, and dropping `release`
    /// gives it back.
    fn hold_parallel(admission: &'static Admission, bytes: u64, order: AheadOrder) -> Held {
        let (granted_tx, granted) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let _reservation = admission
                .reserve_ahead_in(bytes, Some(order), true, true, &|| false)
                .expect("a reservation that never expires");
            granted_tx.send(()).unwrap();
            let _ = released.recv();
        });
        Held { granted, release }
    }

    /// At most [`AHEAD_JOBS`] leaves are labelled ahead at once whatever the
    /// memory and slots let, and one asking beyond them starts once one of
    /// them ends; reading a leaf ahead and work due now do not wait for them
    /// (2026-11-01: four leaves labelled ahead held 17.9 GB of a 32 GB
    /// node's 20.5 GB).
    #[test]
    fn at_most_two_leaves_are_labelled_ahead_at_once() {
        assert_eq!(AHEAD_JOBS, 2);
        let admission = admission_capped(8, 1 << 50);
        let first = reserve_now(admission, GIB, ahead(false, 1, 0));
        let second = reserve_now(admission, GIB, ahead(false, 1, 1));
        let third = hold_yielding(admission, GIB, ahead(false, 1, 2));
        assert!(
            third.granted.recv_timeout(NOT_YET).is_err(),
            "a third leaf waits though memory and slots are free"
        );
        let read = hold_brief(admission, GIB, ahead(false, 1, 3));
        assert!(
            granted(&read),
            "reading a leaf ahead does not wait for them"
        );
        let due = hold(admission, GIB);
        assert!(granted(&due), "work due now does not wait for them");
        drop(second);
        assert!(
            third.granted.recv_timeout(SOON).is_ok(),
            "it starts once one of them ends"
        );
        assert!(!first.yield_requested());
        drop((first, third.release, read.release, due.release));
    }

    /// The cap on labelling ahead follows the node: one leaf per four CPUs,
    /// and as many of the largest leaves as the jobs' share of its memory
    /// holds at what labelling one ahead reserves, beside one labelled now;
    /// never fewer than two.
    #[test]
    fn a_larger_node_labels_more_leaves_ahead_at_once() {
        const GB: u64 = 1_000_000_000;
        for (cpus, memory, jobs, beside) in [
            (4, 8 * GB, 2, 1),
            (8, 32 * GB, 2, 1),
            (16, 16 * GB, 2, 1),
            (16, 32 * GB, 2, 1),
            (16, 32 * GIB, 3, 1),
            (16, 1024 * GB, 4, 2),
            (2, 1024 * GB, 2, 1),
            (24, 62 * GIB, 6, 3),
            (32, 64 * GB, 7, 3),
            (64, 256 * GB, 16, 8),
            (256, 1024 * GB, 64, 32),
        ] {
            let got = ahead_jobs_for(cpus, memory);
            assert_eq!(got, jobs, "ahead misjudged: {cpus} CPUs, {memory} bytes");
            assert_eq!(ahead_beside_due(got), beside, "beside {got} leaves");
        }
    }

    /// A 16-thread node of 31 GiB, sharing about 25 GB, labels three of its
    /// largest leaves ahead at once: 5.4 GB each beside 8.0 GB for one
    /// labelled now. Sized by 16 GiB a leaf it labelled two, and gave up 8
    /// of its 10 seats of such leaves in an epoch (2026-11-06, epoch 1420).
    #[test]
    fn the_memory_term_counts_what_labelling_a_leaf_ahead_reserves() {
        // The node's MemTotal: 32,729,092 kB.
        let memory: u64 = 32_729_092 * 1024;
        let each = crate::storage_labels::label_ahead_bytes(AHEAD_JOB_NODES);
        let now = crate::storage_snapshot::encoding_bytes(AHEAD_JOB_NODES);
        assert_eq!(each, 5_428_614_204, "ahead misjudged: the reservation");
        assert_eq!(now, 8_020_283_296, "ahead misjudged: a leaf labelled now");
        assert!(
            u128::from(memory) * 75 / 100 >= u128::from(now) + 3 * u128::from(each),
            "ahead misjudged: three fit beside one labelled now"
        );
        assert_eq!(ahead_jobs_for(16, memory), 3, "ahead misjudged: the cap");
    }

    /// A node sized for four leaves labels four ahead and starts no fifth;
    /// beside a leaf labelled now the two most advanced go on and the others
    /// pause.
    #[test]
    fn a_larger_nodes_cap_bounds_its_labelling_ahead_and_pauses_half_beside_a_renewal() {
        let mut sized = Admission::new(16, Box::new(|| Some(1 << 50)));
        sized.ahead_jobs = 4;
        sized.ahead_beside_due = ahead_beside_due(4);
        let admission: &'static Admission = Box::leak(Box::new(sized));
        let leaves: Vec<Reservation> = (0..4u32)
            .map(|leaf| {
                let held = reserve_now(admission, GIB, ahead(false, 1, u64::from(leaf)));
                held.progress(u64::from(9 - leaf), 10);
                held
            })
            .collect();
        let fifth = hold_yielding(admission, GIB, ahead(false, 1, 4));
        assert!(
            fifth.granted.recv_timeout(NOT_YET).is_err(),
            "a fifth waits though memory and slots are free"
        );
        let due = labelling_now(admission, GIB);
        let paused: Vec<bool> = leaves.iter().map(|leaf| leaf.paused()).collect();
        assert_eq!(
            paused,
            [false, false, true, true],
            "the two most advanced go on beside a leaf labelled now"
        );
        drop(due);
        assert!(leaves.iter().all(|leaf| !leaf.paused()));
        drop(leaves);
        assert!(
            fifth.granted.recv_timeout(SOON).is_ok(),
            "it starts once they end"
        );
        drop(fifth.release);
    }

    /// Beside a leaf labelled now, a node sized for four leaves ahead starts
    /// labelling ahead while fewer than half of them hold memory
    /// ([`ahead_beside_due`]), not while one does.
    #[test]
    fn beside_a_leaf_labelled_now_a_larger_node_starts_half_its_cap() {
        let mut sized = Admission::new(16, Box::new(|| Some(1 << 50)));
        sized.ahead_jobs = 4;
        sized.ahead_beside_due = ahead_beside_due(4);
        let admission: &'static Admission = Box::leak(Box::new(sized));
        let due = labelling_now(admission, GIB);
        let first = reserve_now(admission, GIB, ahead(false, 1, 0));
        let second = hold_yielding(admission, GIB, ahead(false, 1, 1));
        assert!(
            second.granted.recv_timeout(SOON).is_ok(),
            "a second starts beside the leaf labelled now"
        );
        let third = hold_yielding(admission, GIB, ahead(false, 1, 2));
        assert!(
            third.granted.recv_timeout(NOT_YET).is_err(),
            "a third waits while it is labelled"
        );
        drop(due);
        assert!(
            third.granted.recv_timeout(SOON).is_ok(),
            "it starts once the leaf labelled now ends"
        );
        drop((first, second.release, third.release));
    }

    /// While a renewal's leaf is labelled now, labelling ahead goes on beside
    /// it for [`AHEAD_JOBS_BESIDE_DUE`] leaf only, the most urgent, then the
    /// most advanced; the others pause, holding their memory, and go on once
    /// it ends. Work due now that labels nothing pauses nothing (2026-11-01:
    /// beside three or four leaves labelled ahead, a renewal's leaf estimated
    /// at 37 minutes was still labelled at its grace, 3,137 s in).
    #[test]
    fn labelling_ahead_pauses_beside_a_leaf_labelled_now_and_goes_on_after() {
        assert_eq!(AHEAD_JOBS_BESIDE_DUE, 1);
        let admission = admission_capped(8, 1 << 50);
        let advanced = reserve_now(admission, GIB, ahead(false, 1, 0));
        advanced.progress(5, 10);
        let behind = reserve_now(admission, GIB, ahead(false, 1, 1));
        behind.progress(2, 10);
        let encode = admission.reserve(GIB);
        assert!(
            !advanced.paused() && !behind.paused(),
            "work due now that labels nothing pauses nothing"
        );
        drop(encode);
        let due = labelling_now(admission, GIB);
        assert!(!advanced.paused(), "the most advanced goes on beside it");
        assert!(behind.paused(), "the other pauses");
        let (resumed_tx, resumed) = mpsc::channel();
        let pausing = std::thread::spawn(move || {
            let paused = behind.wait_while_paused(&|| false);
            resumed_tx.send(paused).unwrap();
            behind
        });
        // Once it pauses, it stays paused while the leaf is labelled now:
        // held for NOT_YET from then, it paused for at least that long.
        let deadline = Instant::now() + SOON;
        while admission.state().pausing == 0 {
            assert!(
                Instant::now() < deadline,
                "it pauses while the leaf is labelled now"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            resumed.recv_timeout(NOT_YET).is_err(),
            "it stays paused while the leaf is labelled now"
        );
        assert_eq!(admission.state().pausing, 1);
        drop(due);
        let paused = resumed
            .recv_timeout(SOON)
            .expect("it goes on once the leaf labelled now ends");
        assert!(paused >= NOT_YET, "it paused for {paused:?}");
        let behind = pausing.join().unwrap();
        assert!(!behind.paused());
        assert_eq!(admission.state().pausing, 0);
        drop((advanced, behind));
        // The more urgent goes on before the more advanced.
        let could_wait = reserve_now(admission, GIB, ahead(true, 3, 0));
        could_wait.progress(9, 10);
        let could_not = reserve_now(admission, GIB, ahead(false, 4, 0));
        could_not.progress(1, 10);
        let due = labelling_now(admission, GIB);
        assert!(
            could_wait.paused() && !could_not.paused(),
            "work ahead that could not be done when needed goes on"
        );
        drop(due);
        assert!(!could_wait.paused());
    }

    /// An admission that lets `jobs` jobs of labelling ahead go on beside a
    /// leaf labelled now, and labels eight leaves ahead without one.
    fn admission_beside_due(jobs: usize) -> &'static Admission {
        let mut sized = Admission::new(16, Box::new(|| Some(1 << 50)));
        sized.ahead_jobs = 8;
        sized.ahead_beside_due = jobs;
        Box::leak(Box::new(sized))
    }

    /// `reservation`'s batch, as its labeller joins it.
    fn batch_of(admission: &'static Admission, reservation: &Reservation) -> BatchId {
        admission.state().yielding[&reservation.ticket]
            .batch
            .clone()
    }

    /// Leaves labelled in one batch count as one job beside a leaf labelled
    /// now, as urgent as the most urgent of them, and pause or go on whole;
    /// a leaf that leaves the batch, or one asked to give its memory back,
    /// holds up none of the others.
    #[test]
    fn storage_kernel_schedule_pauses_a_batch_whole() {
        let admission = admission_beside_due(1);
        let leaves: Vec<Reservation> = (0..4u32)
            .map(|leaf| {
                let held = reserve_now(admission, GIB, ahead(false, 1, u64::from(leaf)));
                held.progress(u64::from(9 - leaf), 10);
                held
            })
            .collect();
        let batches: Vec<BatchId> = (leaves.iter())
            .map(|leaf| batch_of(admission, leaf))
            .collect();
        let paused = || -> Vec<bool> { leaves.iter().map(Reservation::paused).collect() };
        let due = labelling_now(admission, GIB);
        assert_eq!(paused(), [false, true, true, true]);
        // The most advanced leaf's batch goes on, its last leaf with it.
        BatchId::join(&[&batches[0], &batches[3]]);
        BatchId::join(&[&batches[1], &batches[2]]);
        assert_eq!(
            paused(),
            [false, true, true, false],
            "WHOLE: a batch does not pause or go on as one job"
        );
        batches[3].leave();
        assert_eq!(
            paused(),
            [false, true, true, true],
            "LEFT: a leaf out of the batch is still counted in it"
        );
        // One asked to give its memory back is leaving: it neither pauses
        // nor gives its batch its place.
        BatchId::join(&[&batches[0], &batches[3]]);
        let ticket = leaves[0].ticket;
        admission.state().yielding.get_mut(&ticket).unwrap().asked = true;
        assert_eq!(
            paused(),
            [false, false, false, true],
            "ASKED: a leaf giving its memory back keeps its batch's place"
        );
        drop(due);
        assert_eq!(paused(), [false; 4]);
    }

    /// Beside a leaf labelled now, labelling ahead starts while fewer jobs
    /// than may go on hold memory, a batch being one of them.
    #[test]
    fn storage_kernel_schedule_starts_beside_a_batch_as_beside_one_job() {
        let admission = admission_beside_due(2);
        let leaves = [0, 1, 2].map(|leaf| reserve_now(admission, GIB, ahead(false, 1, leaf)));
        let batches = [0, 1, 2].map(|leaf| batch_of(admission, &leaves[leaf]));
        BatchId::join(&batches.each_ref());
        let due = labelling_now(admission, GIB);
        let second = hold_yielding(admission, GIB, ahead(false, 1, 3));
        assert!(
            second.granted.recv_timeout(SOON).is_ok(),
            "ONE-JOB: three leaves of one batch take more than one job's place"
        );
        let third = hold_yielding(admission, GIB, ahead(false, 1, 4));
        assert!(
            third.granted.recv_timeout(NOT_YET).is_err(),
            "a third job starts beside the leaf labelled now"
        );
        drop(due);
        assert!(third.granted.recv_timeout(SOON).is_ok());
        drop((leaves, second.release, third.release));
    }

    /// Leaves labelled ahead under reservations of their own are batched,
    /// those due now never: the kernel's schedule at every width, beside a
    /// leaf labelled now, with a leaf paused, given up and gone on.
    #[test]
    fn storage_kernel_schedule_batches_by_reservation() {
        use quil_crypto::storage_proof::{label_leaf, label_leaf_until_with};
        const NODES: u64 = 96;
        let params = quil_crypto::sdr::SdrParams::default();
        let key = |leaf: u64| [leaf as u8; 32];
        // One for each leaf of the widest batch, then the one due now.
        const DUE: u64 = 8;
        let generic: Vec<_> = (0..=DUE)
            .map(|leaf| label_leaf(NODES, &key(leaf), &params, &mut |_, _| {}))
            .collect();
        for width in 1..=8u64 {
            let admission = admission_beside_due(1);
            let leaves: Vec<Reservation> = (0..width)
                .map(|leaf| reserve_now(admission, GIB, ahead(false, 1, leaf)))
                .collect();
            let given_up = AtomicBool::new(false);
            std::thread::scope(|scope| {
                let ahead_labels: Vec<_> = (leaves.iter().zip(0u64..))
                    .map(|(held, leaf)| {
                        let (given_up, params, last) = (&given_up, &params, leaf + 1 == width);
                        scope.spawn(move || {
                            let stop = || {
                                held.wait_while_paused(&|| false);
                                last && width > 2 && given_up.load(Ordering::SeqCst)
                            };
                            label_leaf_until_with(
                                &held.labeller(),
                                NODES,
                                &key(leaf),
                                params,
                                &mut |_| given_up.store(true, Ordering::SeqCst),
                                &stop,
                            )
                        })
                    })
                    .collect();
                // Asked for while they run, it ends with them paused.
                let due = labelling_now(admission, GIB);
                let labeller = due.labeller();
                assert!(
                    format!("{labeller:?}").contains("batch: None"),
                    "DUE-ALONE: a label due now may be batched"
                );
                let labels = label_leaf_until_with(
                    &labeller,
                    NODES,
                    &key(DUE),
                    &params,
                    &mut |_| {},
                    &|| false,
                );
                assert!(labels.as_ref() == Some(&generic[DUE as usize]));
                drop(due);
                for (leaf, labels) in (0u64..).zip(ahead_labels) {
                    let labels = labels.join().unwrap();
                    if width > 2 && leaf + 1 == width && labels.is_none() {
                        continue;
                    }
                    assert!(
                        labels.as_ref() == Some(&generic[leaf as usize]),
                        "LANE: leaf {leaf} of {width} did not end with its own labels"
                    );
                }
            });
            let state = admission.state();
            assert!(
                (state.yielding.values()).all(|held| held.batch.get().is_none()),
                "BATCH-ENDED: a leaf stays in a batch that ended"
            );
        }
    }

    /// Labelling ahead that pauses beside a leaf labelled now still gives its
    /// memory back to work due now waiting for it, and stops pausing to.
    #[test]
    fn labelling_ahead_that_pauses_gives_its_memory_back_when_asked() {
        // 8 GiB available: the jobs share 6.
        let admission = admission_capped(8, 8 * GIB);
        let advanced = reserve_now(admission, 2 * GIB, ahead(false, 1, 0));
        advanced.progress(5, 10);
        let behind = reserve_now(admission, 2 * GIB, ahead(false, 1, 1));
        let due = labelling_now(admission, GIB);
        assert!(behind.paused());
        let (resumed_tx, resumed) = mpsc::channel();
        std::thread::spawn(move || {
            behind.wait_while_paused(&|| false);
            resumed_tx.send(behind.yield_requested()).unwrap();
        });
        assert!(resumed.recv_timeout(NOT_YET).is_err());
        let more = hold(admission, 2 * GIB);
        until_waiting(admission, 1);
        assert_eq!(
            resumed.recv_timeout(SOON),
            Ok(true),
            "asked to give its memory back to the 2 GiB waiting, it stops pausing"
        );
        assert!(granted(&more), "7 GiB less 2 fit in 6");
        drop((advanced, due, more.release));
    }

    /// While a leaf is labelled now, no more labelling ahead starts than may
    /// go on beside it ([`ahead_beside_due`]); once it ends,
    /// [`AHEAD_JOBS`] again.
    #[test]
    fn beside_a_leaf_labelled_now_no_more_labelling_ahead_starts_than_goes_on() {
        let admission = admission_capped(8, 1 << 50);
        let due = labelling_now(admission, GIB);
        let first = reserve_now(admission, GIB, ahead(false, 1, 0));
        assert!(!first.paused(), "one goes on beside it");
        let second = hold_yielding(admission, GIB, ahead(false, 1, 1));
        assert!(
            second.granted.recv_timeout(NOT_YET).is_err(),
            "a second waits rather than start to pause"
        );
        drop(due);
        assert!(
            second.granted.recv_timeout(SOON).is_ok(),
            "it starts once the leaf labelled now ends"
        );
        drop((first, second.release));
    }

    /// Labelling ahead that could be done when needed gives its place to
    /// labelling that could not as it gives its memory ([`AHEAD_JOBS`]):
    /// the least advanced, only as many as lack a place.
    #[test]
    fn labelling_ahead_that_could_wait_gives_its_place_to_labelling_that_could_not() {
        let admission = admission_capped(8, 1 << 50);
        let first = hold_yielding(admission, GIB, ahead(true, 1, 0));
        assert!(first.granted.recv_timeout(SOON).is_ok());
        let second = hold_yielding(admission, GIB, ahead(true, 1, 1));
        assert!(second.granted.recv_timeout(SOON).is_ok());
        let urgent = hold_with_order(admission, GIB, ahead(false, 2, 0));
        assert!(
            second.yielded.recv_timeout(SOON).is_ok(),
            "the one asked last gives its place"
        );
        assert!(
            granted(&urgent),
            "the leaf only labelling ahead registers starts"
        );
        assert!(
            first.yielded.recv_timeout(NOT_YET).is_err(),
            "only as many as lack a place"
        );
        drop((first.release, urgent.release));
    }

    /// Labelling ahead in `order` held on a thread of its own.
    fn hold_with_order(admission: &'static Admission, bytes: u64, order: AheadOrder) -> Held {
        let (granted_tx, granted) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let _reservation = admission
                .reserve_ordered(bytes, Urgency::Ahead, Some(order), true, &|| false)
                .unwrap();
            granted_tx.send(()).unwrap();
            let _ = released.recv();
        });
        Held { granted, release }
    }

    #[test]
    fn a_job_larger_than_the_share_runs_alone() {
        let (admission, _) = admission(8, 8 * GIB);
        let large = hold(admission, 20 * GIB);
        assert!(granted(&large), "alone, it runs");
        let small = hold(admission, GIB);
        assert!(still_waiting(&small), "nothing runs beside it");
        drop(large.release);
        assert!(granted(&small));
    }

    /// Reservations for work due now are granted smallest first, those of
    /// one size in the order asked (2026-10-28: a node's one free core
    /// labelled a large leaf past every other seat's renewal's grace).
    #[test]
    fn a_smaller_reservation_due_now_goes_before_a_larger_one_waiting() {
        let (admission, _) = admission(1, 40 * GIB);
        let first = hold(admission, GIB);
        assert!(granted(&first));
        let large = hold(admission, 4 * GIB);
        until_waiting(admission, 1);
        let small = hold(admission, GIB);
        until_waiting(admission, 2);
        let same = hold(admission, GIB);
        until_waiting(admission, 3);
        drop(first.release);
        assert!(
            granted(&small),
            "a 1 GiB reservation asked for after a 4 GiB one is granted first"
        );
        assert!(still_waiting(&large));
        drop(small.release);
        assert!(granted(&same), "then the one of its size asked after it");
        assert!(still_waiting(&large));
        drop(same.release);
        assert!(granted(&large));
    }

    /// Work ahead stays behind all work due now, however small, and keeps
    /// the order asked whatever its size.
    #[test]
    fn work_ahead_waits_behind_larger_work_due_now_in_the_order_asked() {
        let (admission, _) = admission(1, 40 * GIB);
        let first = hold(admission, GIB);
        assert!(granted(&first));
        let ahead_large = hold_with(admission, 4 * GIB, Urgency::Ahead);
        until_waiting(admission, 1);
        let ahead_small = hold_with(admission, GIB, Urgency::Ahead);
        until_waiting(admission, 2);
        let due = hold(admission, 8 * GIB);
        until_waiting(admission, 3);
        assert_eq!(
            admission
                .state()
                .waiting
                .iter()
                .map(|waiting| (waiting.urgency, waiting.bytes / GIB))
                .collect::<Vec<_>>(),
            vec![(Urgency::Due, 8), (Urgency::Ahead, 4), (Urgency::Ahead, 1)]
        );
        drop(first.release);
        assert!(granted(&due));
        drop(due.release);
        assert!(granted(&ahead_large));
        assert!(still_waiting(&ahead_small));
        drop(ahead_large.release);
        assert!(granted(&ahead_small));
    }

    #[test]
    fn a_node_that_cannot_tell_its_memory_runs_one_job_at_a_time() {
        let (admission, _) = admission(8, 0);
        let first = hold(admission, GIB);
        assert!(granted(&first));
        let second = hold(admission, GIB);
        assert!(still_waiting(&second));
        drop(first.release);
        assert!(granted(&second));
    }

    /// Work ahead is optional: with no job holding memory it runs only
    /// within the jobs' share of what is available, reading a leaf as
    /// labelling one; work due now still runs alone whatever its size, and
    /// the work ahead starts once the memory is there (2026-11-03: a leaf
    /// labelled ahead reserving 8.0 GB started on a 16 GB host with 0.54 GB
    /// available, and held the host's memory for hours).
    #[test]
    fn work_ahead_alone_runs_only_within_the_share_of_what_is_available() {
        // 2 GiB available: the jobs share 1.5.
        let (admission, memory) = admission(8, 2 * GIB);
        let labelling = hold_with_order(admission, 8 * GIB, ahead(false, 1, 0));
        assert!(
            still_waiting(&labelling),
            "over-admission: 8 GiB of labelling ahead granted with 2 GiB available and no job \
             holding memory"
        );
        let read = hold_brief(admission, 4 * GIB, ahead(false, 1, 1));
        assert!(
            still_waiting(&read),
            "over-admission: 4 GiB of reading a leaf ahead granted with 2 GiB available and no \
             job holding memory"
        );
        let due = hold(admission, 8 * GIB);
        assert!(granted(&due), "work due now runs alone whatever its size");
        assert!(still_waiting(&labelling), "nothing runs beside it");
        drop(due.release);
        assert!(
            still_waiting(&labelling),
            "alone, 8 GiB still do not fit in 1.5"
        );
        // The host frees memory: 12 GiB available, the jobs share 9.
        memory.store(12 * GIB, Ordering::SeqCst);
        assert!(granted(&labelling), "it starts once the memory is there");
        assert!(still_waiting(&read), "12 GiB do not fit in 9");
        drop(labelling.release);
        assert!(granted(&read), "it starts once the labelling ends");
        drop(read.release);
    }

    /// Work ahead that could be done when needed is not asked to give its
    /// memory back to more urgent work ahead that would not fit even alone:
    /// it would give it back for nothing.
    #[test]
    fn work_ahead_does_not_yield_to_work_ahead_too_large_for_what_is_available() {
        // 8 GiB available: the jobs share 6.
        let (admission, _) = admission(8, 8 * GIB);
        let filler = reserve_now(admission, GIB, ahead(true, 1, 0));
        let urgent = hold_with_order(admission, 7 * GIB, ahead(false, 2, 0));
        until_waiting(admission, 1);
        assert!(still_waiting(&urgent), "8 GiB do not fit in 6");
        assert!(
            !filler.yield_requested(),
            "asked to give its memory back to 7 GiB of work ahead that do not fit in 6 even \
             alone"
        );
        drop(filler);
        assert!(still_waiting(&urgent), "alone, 7 GiB still do not fit in 6");
    }

    /// Work ahead that does not fit with no job holding memory holds no
    /// place, however long ago it was first passed: no job ending would let
    /// it fit, and smaller work ahead that fits goes on.
    #[test]
    fn work_ahead_held_back_for_memory_holds_no_place() {
        let window = Duration::from_millis(100);
        // 8 GiB available: the jobs share 6.
        let admission = admission_passing(8, 8 * GIB, window);
        let large = hold_with_order(admission, 7 * GIB, ahead(false, 1, 0));
        until_waiting(admission, 1);
        let small = hold_with_order(admission, GIB, ahead(false, 1, 1));
        assert!(granted(&small), "it passes the large one");
        std::thread::sleep(window * 2);
        drop(small.release);
        let late = hold_with_order(admission, GIB, ahead(false, 1, 2));
        assert!(
            granted(&late),
            "the large one was first passed a window ago, but holds no place while no job \
             ending would let it fit"
        );
        assert!(still_waiting(&large), "8 GiB do not fit in 6");
        drop(late.release);
    }

    /// An admission of `slots` jobs sharing what the returned bytes say is
    /// available, warning of work ahead held back for memory after `period`
    /// ([`AHEAD_HELD_BACK_WARN`]).
    fn admission_warning(
        slots: usize,
        available: u64,
        period: Duration,
    ) -> (&'static Admission, Arc<AtomicU64>) {
        let memory = Arc::new(AtomicU64::new(available));
        let probe = memory.clone();
        let mut admission = Admission::new(
            slots,
            Box::new(move || Some(probe.load(Ordering::SeqCst)).filter(|&bytes| bytes > 0)),
        );
        admission.held_back_warn = period;
        (Box::leak(Box::new(admission)), memory)
    }

    /// When the warning of work ahead held back for memory was last given.
    fn held_back_warned(admission: &Admission) -> Option<Instant> {
        let mut state = admission.state();
        admission.admit_waiting(&mut state);
        state.held_back.expect("work ahead is held back").warned
    }

    /// Work ahead held back for memory is noted from the first look that
    /// finds it too large with no job holding memory, warned of once it
    /// lasted [`AHEAD_HELD_BACK_WARN`] (a storage epoch), at most once as
    /// long, and no longer held back once it has its memory.
    #[test]
    fn work_ahead_held_back_for_memory_is_warned_of_at_most_once_an_epoch() {
        let period = Duration::from_millis(300);
        let (admission, memory) = admission_warning(8, 2 * GIB, period);
        let labelling = hold_with_order(admission, 8 * GIB, ahead(false, 1, 0));
        until_waiting(admission, 1);
        assert_eq!(held_back_warned(admission), None, "not warned of at once");
        std::thread::sleep(period + period / 2);
        let first = held_back_warned(admission).expect("warned of once it lasted the period");
        assert_eq!(
            held_back_warned(admission),
            Some(first),
            "warned of at most once a period"
        );
        std::thread::sleep(period + period / 2);
        let second = held_back_warned(admission).expect("still held back");
        assert!(second > first, "warned of again a period later");
        memory.store(12 * GIB, Ordering::SeqCst);
        // Look now: the looks above count as the waiting one's own.
        admission.admit_waiting(&mut admission.state());
        assert!(granted(&labelling), "it starts once the memory is there");
        assert!(
            admission.state().held_back.is_none(),
            "no longer held back once it has its memory"
        );
        drop(labelling.release);
    }

    /// Work ahead held back for memory whose window passes leaves the
    /// queue, and with no other work ahead waiting nothing is held back.
    #[test]
    fn work_ahead_is_no_longer_held_back_once_none_waits() {
        let (admission, _) = admission(8, 2 * GIB);
        let expired = Arc::new(AtomicBool::new(false));
        let flag = expired.clone();
        let (left_tx, left) = mpsc::channel();
        std::thread::spawn(move || {
            let reservation = admission.reserve_ordered(
                8 * GIB,
                Urgency::Ahead,
                Some(ahead(false, 1, 0)),
                true,
                &|| flag.load(Ordering::SeqCst),
            );
            left_tx.send(reservation.is_none()).unwrap();
        });
        until_waiting(admission, 1);
        assert!(admission.state().held_back.is_some(), "it is held back");
        expired.store(true, Ordering::SeqCst);
        assert_eq!(left.recv_timeout(SOON), Ok(true), "it leaves the queue");
        assert!(
            admission.state().held_back.is_none(),
            "nothing is held back once no work ahead waits"
        );
    }

    /// An admission of `slots` jobs sharing a constant `available`, whose
    /// waiting reservations may be passed for `window` after first being.
    fn admission_passing(slots: usize, available: u64, window: Duration) -> &'static Admission {
        let admission = Box::leak(Box::new(Admission::new(
            slots,
            Box::new(move || Some(available)),
        )));
        admission.pass_window = window;
        admission.ahead_jobs = usize::MAX;
        admission
    }

    /// A reservation that fits passes a larger one before it that does not,
    /// rather than waiting behind it while memory is free (2026-10-29:
    /// leaves labelled ahead that fit waited an hour behind one of 8 GB
    /// while a single job held memory).
    #[test]
    fn a_smaller_job_ahead_passes_a_larger_one_that_does_not_fit() {
        let (admission, _) = admission(8, 40 * GIB);
        let first = hold(admission, 20 * GIB);
        assert!(granted(&first));
        let large = hold_with(admission, 20 * GIB, Urgency::Ahead);
        until_waiting(admission, 1);
        let small = hold_with(admission, 5 * GIB, Urgency::Ahead);
        assert!(
            granted(&small),
            "25 GiB fit in 30: it passes the 20 GiB one asked before it"
        );
        assert!(still_waiting(&large), "40 GiB do not fit in 30");
        drop(first.release);
        assert!(granted(&large), "it runs once it fits");
        drop(small.release);
        drop(large.release);
    }

    /// Work ahead that fits does not pass work due now that does not: it
    /// would be asked to give its memory back at once.
    #[test]
    fn work_ahead_that_fits_does_not_pass_work_due_now() {
        let (admission, _) = admission(8, 40 * GIB);
        let first = hold(admission, 20 * GIB);
        assert!(granted(&first));
        let due = hold(admission, 20 * GIB);
        until_waiting(admission, 1);
        let ahead = hold_with(admission, GIB, Urgency::Ahead);
        assert!(
            still_waiting(&ahead),
            "21 GiB fit in 30, but work due now waits"
        );
        drop(first.release);
        assert!(granted(&due));
        assert!(granted(&ahead), "then it runs beside it: 21 GiB fit");
        drop(due.release);
        drop(ahead.release);
    }

    /// A reservation passed [`PASS_LIMIT`] times holds its place: later ones
    /// that fit wait behind it until it runs, alone if it fits beside no job.
    #[test]
    fn a_job_passed_too_often_holds_its_place_and_runs_alone() {
        let (admission, _) = admission(PASS_LIMIT as usize + 4, 40 * GIB);
        let first = hold(admission, 20 * GIB);
        assert!(granted(&first));
        // Work ahead alone runs within the share (30 GiB): it takes all of it.
        let large = hold_with(admission, 30 * GIB, Urgency::Ahead);
        until_waiting(admission, 1);
        let passers: Vec<Held> = (0..PASS_LIMIT)
            .map(|_| {
                let small = hold_with(admission, GIB, Urgency::Ahead);
                assert!(granted(&small), "it fits and passes the large one");
                small
            })
            .collect();
        let late = hold_with(admission, GIB, Urgency::Ahead);
        assert!(
            still_waiting(&late),
            "29 GiB fit in 30, but nothing passes the large one any more"
        );
        drop(first.release);
        assert!(still_waiting(&large), "38 GiB do not fit in 30");
        assert!(still_waiting(&late), "nor does anything pass it");
        drop(passers);
        assert!(granted(&large), "it runs alone once no job holds memory");
        assert!(
            still_waiting(&late),
            "nothing runs beside a job that takes the whole share"
        );
        drop(large.release);
        assert!(granted(&late));
    }

    /// A reservation first passed [`PASS_WINDOW`] ago holds its place however
    /// few passed it, until it fits.
    #[test]
    fn a_job_passed_for_the_window_holds_its_place_until_it_fits() {
        let window = Duration::from_millis(300);
        let admission = admission_passing(8, 40 * GIB, window);
        let first = hold(admission, 20 * GIB);
        assert!(granted(&first));
        let large = hold_with(admission, 20 * GIB, Urgency::Ahead);
        until_waiting(admission, 1);
        let small = hold_with(admission, GIB, Urgency::Ahead);
        assert!(granted(&small), "it passes the large one");
        std::thread::sleep(window * 2);
        let late = hold_with(admission, GIB, Urgency::Ahead);
        assert!(
            still_waiting(&late),
            "22 GiB fit in 30, but the large one was first passed a window ago"
        );
        drop(first.release);
        assert!(granted(&large), "it runs once it fits: 21 GiB");
        assert!(granted(&late), "then the late one beside it: 22 GiB");
        drop(small.release);
        drop(large.release);
        drop(late.release);
    }

    /// A reservation whose work's window passes while it waits leaves the
    /// queue: it is not granted, and work behind it no longer waits for it.
    #[test]
    fn a_job_whose_window_passed_leaves_the_queue() {
        let (admission, _) = admission(8, 40 * GIB);
        let first = hold(admission, 20 * GIB);
        assert!(granted(&first));
        let expired = Arc::new(AtomicBool::new(false));
        let flag = expired.clone();
        let (left_tx, left) = mpsc::channel();
        std::thread::spawn(move || {
            let reservation =
                admission.reserve_until(20 * GIB, Urgency::Due, &|| flag.load(Ordering::SeqCst));
            left_tx.send(reservation.is_none()).unwrap();
        });
        until_waiting(admission, 1);
        let ahead = hold_with(admission, 5 * GIB, Urgency::Ahead);
        assert!(
            still_waiting(&ahead),
            "work ahead waits behind work due now"
        );
        expired.store(true, Ordering::SeqCst);
        assert_eq!(
            left.recv_timeout(SOON),
            Ok(true),
            "it leaves the queue without memory"
        );
        assert!(granted(&ahead), "25 GiB fit in 30 once it left");
        assert_eq!(waiting(admission), 0);
        drop(first.release);
        drop(ahead.release);
    }

    /// Regression for the 64 GiB Mac whose sysinfo estimate saturated to zero
    /// despite normal kernel pressure. Physical reclaimable pages admit two
    /// cold sectors here, not nine by lending other applications' memory.
    #[test]
    fn macos_normal_pressure_admits_only_reclaimable_cold_sectors() {
        let snapshot = macos_memory::Snapshot {
            total: 64 * GIB,
            wired: 7 * GIB,
            footprint: 3 * GIB,
            reclaimable: 17 * GIB,
            pressure: 1,
        };
        let admission = Box::leak(Box::new(Admission::new(
            9,
            Box::new(move || Some(snapshot.headroom())),
        )));
        let cold_bytes = quil_crypto::storage_proof::labelling_peak_bytes(
            1 << 24,
            &quil_crypto::sdr::SdrParams::default(),
        ) + (400 << 20);
        let held: Vec<_> = (0..2)
            .map(|leaf| {
                let held = hold_parallel(admission, cold_bytes, ahead(false, 1, leaf));
                assert!(
                    granted(&held),
                    "two cold sectors fit without evicting anonymous pages"
                );
                held
            })
            .collect();
        assert_eq!(admission.state().holders, 2);
        let extra = hold_parallel(admission, cold_bytes, ahead(false, 1, 9));
        assert!(
            still_waiting(&extra),
            "memory binds even with CPU slots free"
        );
        drop(held);
        assert!(granted(&extra));
    }

    #[test]
    fn macos_pressure_stops_admission_and_normal_pressure_resumes_it() {
        let pressure = Arc::new(std::sync::atomic::AtomicU32::new(1));
        let probe = pressure.clone();
        let mut admission = Admission::new(
            9,
            Box::new(move || {
                Some(
                    macos_memory::Snapshot {
                        total: 64 * GIB,
                        wired: 7 * GIB,
                        footprint: 3 * GIB,
                        reclaimable: 54 * GIB,
                        pressure: probe.load(Ordering::SeqCst),
                    }
                    .headroom(),
                )
            }),
        );
        admission.window = Duration::ZERO;
        let admission = Box::leak(Box::new(admission));
        // Pressure with no holders must be known zero, not unknown memory:
        // unknown memory deliberately admits one ahead job as a fallback.
        pressure.store(2, Ordering::SeqCst);
        let ahead = hold_with(admission, GIB, Urgency::Ahead);
        assert!(still_waiting(&ahead));
        let due = hold(admission, GIB);
        assert!(
            granted(&due),
            "urgent work retains its one-job escape hatch"
        );
        assert!(still_waiting(&ahead), "no extra work starts under pressure");
        pressure.store(1, Ordering::SeqCst);
        admission.changed.notify_all();
        assert!(granted(&ahead), "normal pressure resumes parallel work");
        drop(due);
        drop(ahead);
    }

    #[test]
    fn no_more_jobs_hold_memory_than_there_are_slots() {
        let (admission, _) = admission(2, 1 << 50);
        let first = hold(admission, GIB);
        let second = hold(admission, GIB);
        assert!(granted(&first) && granted(&second));
        let third = hold(admission, GIB);
        assert!(still_waiting(&third));
        drop(second.release);
        assert!(granted(&third));
    }

    #[test]
    fn the_share_shrinks_when_the_node_holds_more_memory() {
        let (admission, memory) = admission(8, 40 * GIB);
        let first = hold(admission, 10 * GIB);
        assert!(granted(&first));
        // The node grew by 20 GiB besides the job: 10 + 10 GiB do not fit in
        // (10 + 10) * 0.75.
        memory.store(10 * GIB, Ordering::SeqCst);
        let second = hold(admission, 10 * GIB);
        assert!(still_waiting(&second));
        memory.store(30 * GIB, Ordering::SeqCst);
        assert!(granted(&second), "it looks again without being told");
    }

    /// A reservation granted a moment ago has allocated nothing, so what is
    /// available still holds its memory: the next one is weighed against
    /// what the node had before it was granted, not against what was
    /// available when no job held memory, before the node grew.
    #[test]
    fn a_reservation_granted_a_moment_ago_is_not_counted_twice_once_the_node_grew() {
        let (admission, memory) = admission_looking(8, 40 * GIB, Duration::from_secs(600));
        let first = hold(admission, 10 * GIB);
        assert!(granted(&first), "alone, with 40 GiB available");
        // It allocated its 10 GiB and the node grew by 16: the jobs could
        // have 14 + 10 GiB, and share 18.
        memory.store(14 * GIB, Ordering::SeqCst);
        let second = hold(admission, 4 * GIB);
        assert!(granted(&second), "14 GiB fit in 18");
        // It has allocated nothing yet: 14 GiB are still available.
        let third = hold(admission, 5 * GIB);
        assert!(
            still_waiting(&third),
            "19 GiB do not fit in the 18 the jobs share, though 14 available plus 14 held \
             would come to 28 and with none held 40 were"
        );
        // The second allocated its memory and the first gave its back.
        memory.store(20 * GIB, Ordering::SeqCst);
        drop(first.release);
        assert!(granted(&third), "9 GiB fit in 18");
        drop(second.release);
        drop(third.release);
    }

    /// Memory the node gives back while jobs hold theirs is shared at once,
    /// not once every job has ended: what is available beside them is less
    /// than what would be with none held.
    #[test]
    fn memory_the_node_gives_back_is_shared_while_jobs_hold_theirs() {
        let (admission, memory) = admission_looking(8, 10 * GIB, Duration::from_secs(600));
        let first = hold(admission, 4 * GIB);
        assert!(
            granted(&first),
            "alone, while the node peaks at 10 GiB available"
        );
        memory.store(6 * GIB, Ordering::SeqCst);
        let second = hold(admission, 20 * GIB);
        assert!(still_waiting(&second), "24 GiB do not fit in 7.5");
        // The node gave 30 GiB back.
        memory.store(36 * GIB, Ordering::SeqCst);
        assert!(
            granted(&second),
            "24 GiB fit in 27 of the 36 available, though the first still holds its memory"
        );
        drop(first.release);
        drop(second.release);
    }

    /// What the node gave back stays the most the jobs could have once they
    /// have allocated it, until a job is granted alone again.
    #[test]
    fn memory_given_back_stays_shared_once_jobs_allocate_it() {
        let window = Duration::from_millis(200);
        let (admission, memory) = admission_looking(8, 10 * GIB, window);
        let first = hold(admission, 4 * GIB);
        assert!(granted(&first));
        memory.store(36 * GIB, Ordering::SeqCst);
        let second = hold(admission, 20 * GIB);
        assert!(granted(&second), "24 GiB fit in 27");
        // The second allocated its 20 GiB; the looks before are past.
        memory.store(16 * GIB, Ordering::SeqCst);
        std::thread::sleep(window * 2);
        let third = hold(admission, 2 * GIB);
        assert!(
            granted(&third),
            "26 GiB fit in 27 of the 36 seen beside the first, not in 12 of the 16 available"
        );
        drop(first.release);
        drop(second.release);
        drop(third.release);
    }

    /// A peak of the node's lowers the share for the window only: once the
    /// peak is past, the share comes back without every job ending.
    #[test]
    fn a_peak_of_the_node_lowers_the_share_for_the_window_only() {
        let window = Duration::from_millis(500);
        let (admission, memory) = admission_looking(8, 40 * GIB, window);
        let first = hold(admission, 10 * GIB);
        assert!(granted(&first));
        // The first allocated its memory, and the node peaks at 20 GiB more.
        memory.store(10 * GIB, Ordering::SeqCst);
        let second = hold(admission, 14 * GIB);
        assert!(still_waiting(&second), "24 GiB do not fit in 15");
        memory.store(30 * GIB, Ordering::SeqCst);
        assert!(
            granted(&second),
            "24 GiB fit in 30 once the peak's look is past, though 22.5 is all of the 30 \
             available alone"
        );
        drop(first.release);
        drop(second.release);
    }

    #[test]
    fn a_resized_reservation_counts_at_its_new_size() {
        let (admission, _) = admission(8, 40 * GIB);
        let (resized_tx, resized) = mpsc::channel();
        let (shrink, shrink_rx) = mpsc::channel::<()>();
        let (done, done_rx) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let mut reservation = admission.reserve(GIB);
            reservation.resize(25 * GIB);
            resized_tx.send(()).unwrap();
            shrink_rx.recv().unwrap();
            reservation.resize(GIB);
            let _ = done_rx.recv();
        });
        resized.recv_timeout(SOON).unwrap();
        let next = hold(admission, 10 * GIB);
        assert!(still_waiting(&next), "35 GiB do not fit in 30");
        shrink.send(()).unwrap();
        assert!(granted(&next));
        drop(done);
    }

    /// Work ahead asked to give its memory back names what to: work due
    /// now waiting for it here, more urgent work ahead, or another process's
    /// work due now; its stop then names it, and other errors stay as they
    /// are.
    #[test]
    fn work_ahead_names_what_it_gave_its_memory_back_to() {
        let (admission, _) = admission(8, 8 * GIB);
        let ahead = admission.reserve_with(4 * GIB, Urgency::Ahead);
        let stopped = || QuilError::StorageWorkStopped("labelling a sector".into());
        assert_eq!(ahead.yielded_to(), None, "not asked yet");
        assert!(
            matches!(ahead.named_stop(stopped()), QuilError::StorageWorkStopped(text)
                if text == "labelling a sector"),
            "a stop before any ask names nothing"
        );
        let small = hold(admission, GIB);
        assert!(granted(&small));
        let due = hold(admission, 4 * GIB);
        until_waiting(admission, 1);
        assert!(ahead.yield_requested());
        assert_eq!(ahead.yielded_to(), Some(YieldedTo::DueNow), "named-yield");
        let named = ahead.named_stop(stopped());
        assert!(
            matches!(&named, QuilError::StorageWorkStopped(text)
                if text.starts_with("labelling a sector; its memory went to work due now")),
            "named-yield: {named}"
        );
        assert!(
            matches!(
                ahead.named_stop(QuilError::ExecutionUnavailable("broken".into())),
                QuilError::ExecutionUnavailable(text) if text == "broken"
            ),
            "a failure is not a stop"
        );
        drop(ahead);
        assert!(granted(&due));
        drop(small.release);
        drop(due.release);
    }

    /// A job that stopped to give its memory back is an expected wait,
    /// logged at info naming what it gave it to; a job that failed is still
    /// a warning (2026-11-08: each yield of sector warmup to a renewal's
    /// snapshot was logged as a failed job).
    #[test]
    fn a_job_that_gave_its_memory_back_is_logged_as_a_wait_not_a_failure() {
        let logs = crate::storage_snapshot::tests::capture_logs();
        spawn(b"test lane: gave back", "test", || {
            Err(QuilError::StorageWorkStopped(
                "labelling a sector; its memory went to work due now".into(),
            ))
        });
        spawn(b"test lane: failed", "test", || {
            Err(QuilError::ExecutionUnavailable("a broken job".into()))
        });
        assert!(wait_lane_idle(b"test lane: gave back", SOON));
        assert!(wait_lane_idle(b"test lane: failed", SOON));
        let text = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let gave = text
            .lines()
            .find(|line| line.contains("its memory went to work due now"))
            .expect("the stop is logged");
        assert!(
            gave.contains("INFO") && gave.contains("stopped to give its memory back"),
            "yield-info: a stop to give memory back is an expected wait: {gave}"
        );
        let failed = text
            .lines()
            .find(|line| line.contains("a broken job"))
            .expect("the failure is logged");
        assert!(
            failed.contains("WARN") && failed.contains("storage snapshot job failed"),
            "a failure still warns: {failed}"
        );
    }

    #[test]
    fn a_lane_runs_its_jobs_in_order_beside_the_other_lanes() {
        let (order_tx, order) = mpsc::channel::<&'static str>();
        let (open, gate) = mpsc::channel::<()>();
        let first = order_tx.clone();
        spawn(b"test lane: ordered", "test", move || {
            gate.recv().unwrap();
            first.send("first").unwrap();
            Ok(())
        });
        let second = order_tx.clone();
        spawn(b"test lane: ordered", "test", move || {
            second.send("second").unwrap();
            Ok(())
        });
        let beside = order_tx;
        spawn(b"test lane: beside", "test", move || {
            beside.send("beside").unwrap();
            Ok(())
        });
        assert_eq!(
            order.recv_timeout(SOON),
            Ok("beside"),
            "another lane runs while this one's first job waits"
        );
        open.send(()).unwrap();
        assert_eq!(order.recv_timeout(SOON), Ok("first"));
        assert_eq!(order.recv_timeout(SOON), Ok("second"));
    }

    #[test]
    fn a_job_that_panics_leaves_its_lane_running() {
        let (ran_tx, ran) = mpsc::channel();
        spawn(b"test lane: panics", "test", || panic!("a job panics"));
        spawn(b"test lane: panics", "test", move || {
            ran_tx.send(()).unwrap();
            Ok(())
        });
        assert!(ran.recv_timeout(SOON).is_ok());
    }

    /// Lanes of their own, so a test's stop leaves the node's running.
    fn own_jobs() -> &'static Jobs {
        Box::leak(Box::new(Jobs::default()))
    }

    #[test]
    fn a_stop_waits_for_the_running_job_and_drops_the_queued_ones() {
        let jobs = own_jobs();
        let (started_tx, started) = mpsc::channel();
        let (open, gate) = mpsc::channel::<()>();
        jobs.spawn(b"test lane", "test", None, true, move || {
            started_tx.send(()).unwrap();
            gate.recv().unwrap();
            Ok(())
        });
        let (ran_tx, ran) = mpsc::channel::<()>();
        jobs.spawn(b"test lane", "test", None, true, move || {
            ran_tx.send(()).unwrap();
            Ok(())
        });
        started.recv_timeout(SOON).unwrap();
        // The running job ends once the stop has begun.
        std::thread::spawn(move || {
            while !jobs.stopping() {
                std::thread::sleep(Duration::from_millis(5));
            }
            open.send(()).unwrap();
        });
        assert!(jobs.shut_down(SOON).is_empty(), "every job stopped in time");
        assert_eq!(
            ran.try_recv(),
            Err(mpsc::TryRecvError::Disconnected),
            "the queued job was dropped without running"
        );
    }

    #[test]
    fn a_job_spawned_once_stopping_does_not_run() {
        let jobs = own_jobs();
        assert!(jobs.shut_down(SOON).is_empty());
        let (ran_tx, ran) = mpsc::channel::<()>();
        jobs.spawn(b"test lane", "test", None, true, move || {
            ran_tx.send(()).unwrap();
            Ok(())
        });
        assert_eq!(
            ran.recv_timeout(NOT_YET),
            Err(mpsc::RecvTimeoutError::Disconnected),
            "the job was dropped without running"
        );
        assert!(jobs.lanes().is_empty());
    }

    #[test]
    fn a_job_longer_than_the_grace_is_left_running() {
        let jobs = own_jobs();
        let (open, gate) = mpsc::channel::<()>();
        jobs.spawn(b"test lane", "long", None, true, move || {
            let _ = gate.recv();
            Ok(())
        });
        let grace = Duration::from_millis(200);
        let started = Instant::now();
        assert_eq!(jobs.shut_down(grace), vec!["long"]);
        let waited = started.elapsed();
        assert!(
            waited >= grace && waited < SOON,
            "the stop waits for the grace, then returns: {waited:?}"
        );
        drop(open);
        assert!(jobs.shut_down(SOON).is_empty(), "the job ends once let go");
    }

    /// CPUs the calling thread may run on, as `job_slots` counted them.
    #[cfg(target_os = "linux")]
    fn cpus() -> usize {
        std::thread::available_parallelism().map_or(0, |n| n.get())
    }

    /// Run `f` on a thread pinned to one core, as each data worker's is,
    /// once the process's CPU set is recorded, as the node does at startup.
    #[cfg(target_os = "linux")]
    fn on_a_pinned_thread<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
        quil_lattice_ct::confidential::relation::backend::worker_process::remember_process_cpus();
        let core = core_affinity::get_core_ids()
            .and_then(|cores| cores.last().copied())
            .expect("a core to pin to");
        std::thread::spawn(move || {
            assert!(core_affinity::set_for_current(core), "pin the test thread");
            assert_eq!(cpus(), 1, "the thread runs on one core");
            f()
        })
        .join()
        .unwrap()
    }

    /// Storage jobs are asked for from a data worker's thread, pinned to one
    /// core: they still get a slot per core the process may use, less one,
    /// not one in all (2026-10-29: every node ran one at a time).
    #[cfg(target_os = "linux")]
    #[test]
    fn job_slots_asked_from_a_pinned_thread_count_the_process_cpus() {
        let process = cpus();
        if process < 3 {
            eprintln!("skipped: this process may use {process} CPUs, so one slot is right");
            return;
        }
        let slots = on_a_pinned_thread(job_slots);
        assert_eq!(
            slots,
            process - 1,
            "a thread pinned to one core counted {slots} slot(s) for a process of {process} CPUs"
        );
    }

    /// A lane started from a pinned thread, and the threads a seat's leaves
    /// run on, run on every CPU the process may use, not that one core.
    #[cfg(target_os = "linux")]
    #[test]
    fn jobs_started_from_a_pinned_thread_run_on_the_process_cpus() {
        let process = cpus();
        if process < 2 {
            eprintln!("skipped: this process may use one CPU");
            return;
        }
        let (lane, leaves) = on_a_pinned_thread(|| {
            let (tx, rx) = mpsc::channel();
            own_jobs().spawn(b"test lane", "cpus", None, true, move || {
                tx.send(cpus()).unwrap();
                Ok(())
            });
            let lane = rx.recv_timeout(SOON).expect("the lane's job ran");
            let leaves = for_each_parallel(&[(); 4], |_| Ok(cpus())).unwrap();
            (lane, leaves)
        });
        assert_eq!(
            lane, process,
            "the lane's thread runs on {lane} of {process} CPUs"
        );
        assert!(
            leaves.iter().all(|&cpus| cpus == process),
            "the leaves' threads run on {leaves:?} of {process} CPUs"
        );
    }

    /// A seat's leaves run on named threads, so a crash on one (a stack
    /// overflow, say) names the work it ran.
    #[test]
    fn a_seats_leaves_run_on_named_threads() {
        let names = for_each_parallel(&[(); 4], |_| {
            Ok(std::thread::current().name().map(str::to_owned))
        })
        .unwrap();
        for name in &names {
            assert!(
                name.as_deref()
                    .is_some_and(|name| name.starts_with("stor-leaf-")),
                "the leaves ran on threads named {names:?}"
            );
        }
    }
}

#[cfg(test)]
mod profile_context_tests {
    use super::*;
    use quil_types::consensus::*;
    #[test]
    fn parallel_jobs_receive_profile_and_sector_floor() {
        let old_profile = storage_seal_profile_thread_override();
        let old_minimum = min_sector_nodes_thread_override();
        set_storage_seal_profile_for_thread(Some(StorageSealProfile::Three));
        set_min_sector_nodes_for_thread(Some(64));
        let values = for_each_parallel(&[0u8, 1], |_| {
            Ok((storage_seal_profile(1500), min_sector_nodes()))
        })
        .unwrap();
        set_storage_seal_profile_for_thread(old_profile);
        set_min_sector_nodes_for_thread(old_minimum);
        assert_eq!(values, vec![(StorageSealProfile::Three, 64); 2]);
    }
}
