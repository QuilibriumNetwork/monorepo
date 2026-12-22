//! Host slots for wide private executions.
//!
//! A long unfinalized chain, or one of large frames, executes under limits
//! scaled to its frames, and one such branch holds up to [`WIDE_CHARGE`] bytes
//! of memory. Every worker process of a host may need one at once, so the host
//! admits a number its memory takes: a wide execution, and the branch it
//! leaves behind for the votes on its child, holds one lock file of the node's
//! store directory. Without a slot within [`SLOT_WAIT`], or without that much
//! available memory, the execution keeps the limits of a single frame.
//!
//! `flock` has no queue. Waiters of one process take turns; a waiter shares
//! the lock of a waiting file, which tells the other processes' reapers that
//! one waits, and the kernel drops it with its process.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use quil_forest::execution_clock;
use quil_types::error::Result;
use tracing::{info, warn};

/// Memory one wide execution is charged: an estimate (the largest delta the
/// scaled limits allow times the measured peak per delta byte of a shield
/// frame), to be replaced by the measured peak of the costliest request type.
const WIDE_CHARGE: u64 = 3_865_470_566;
const WIDE_CHARGE_VAR: &str = "QUIL_PRIVATE_WIDE_CHARGE_BYTES";

/// How long an execution waits for a slot: twice a leader's time with a
/// certification's, so an unused branch is preemptible within it.
pub(crate) const SLOT_WAIT: Duration = Duration::from_secs(130);
const SLOT_POLL: Duration = Duration::from_millis(250);
const QUEUE_REPORT: Duration = Duration::from_secs(60);
/// A reaper finding another at work tries once more after this.
const REAPER_RETRY: Duration = Duration::from_millis(100);

const WAITING_FILE: &str = ".private-wide-waiting.lock";
const REAPER_FILE: &str = ".private-wide-reaper.lock";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

/// Whether the lock was taken; `false`: another holds it.
fn taken(outcome: std::result::Result<(), TryLockError>) -> io::Result<bool> {
    match outcome {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

/// A held host slot. Its lock ends with the file, however the holder ends.
#[derive(Debug)]
pub(crate) struct HostSlot {
    _file: File,
}

#[derive(Default)]
struct Queue {
    next: u64,
    waiting: VecDeque<u64>,
    reported: Option<Instant>,
}

/// The wide executions the node's processes over one store directory share.
pub struct WideSlots {
    dir: PathBuf,
    slots: usize,
    charge: u64,
    queue: Mutex<Queue>,
    turn: Condvar,
    /// Run while a probe holds the waiting file.
    #[cfg(test)]
    pub(crate) probing: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

static PROCESS: OnceLock<Arc<WideSlots>> = OnceLock::new();

/// Use the lock files of `dir`, the store directory all processes of this
/// node share, for this process's wide private executions.
pub fn use_wide_slots(dir: &Path) {
    let charge = std::env::var(WIDE_CHARGE_VAR)
        .ok()
        .and_then(|bytes| bytes.trim().parse().ok())
        .filter(|&bytes: &u64| bytes > 0)
        .unwrap_or(WIDE_CHARGE);
    let slots = slots_for(crate::storage_jobs::total_memory(), charge);
    if PROCESS
        .set(WideSlots::new(dir.to_path_buf(), slots, charge))
        .is_ok()
    {
        info!(
            slots,
            charge_bytes = charge,
            scope = "this host",
            "private execution of long unfinalized chains is sized to the host's memory"
        );
    }
}

/// A quarter of the node's memory, at least one execution.
fn slots_for(memory: Option<u64>, charge: u64) -> usize {
    ((memory.unwrap_or(0) / 4 / charge.max(1)) as usize).max(1)
}

/// What waiting for a slot came to.
pub(crate) struct Acquired {
    /// `None`: execute with the limits of a single frame.
    pub(crate) slot: Option<HostSlot>,
    pub(crate) waited: Duration,
}

/// A place in this process's queue.
struct Turn<'a> {
    slots: &'a WideSlots,
    ticket: u64,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        lock(&self.slots.queue)
            .waiting
            .retain(|ticket| *ticket != self.ticket);
        self.slots.turn.notify_all();
    }
}

impl WideSlots {
    pub(crate) fn new(dir: PathBuf, slots: usize, charge: u64) -> Arc<Self> {
        Arc::new(Self {
            dir,
            slots: slots.max(1),
            charge,
            queue: Mutex::default(),
            turn: Condvar::new(),
            #[cfg(test)]
            probing: Mutex::new(None),
        })
    }

    pub(crate) fn process() -> Option<Arc<Self>> {
        PROCESS.get().cloned()
    }

    fn try_slot(&self) -> io::Result<Option<HostSlot>> {
        for index in 0..self.slots {
            let path = self.dir.join(format!(".private-wide-prepare.{index}.lock"));
            let held = open(&path)
                .and_then(|file| Ok(taken(file.try_lock())?.then_some(HostSlot { _file: file })))
                .map_err(|error| named(&path, &error))?;
            if held.is_some() {
                return Ok(held);
            }
        }
        Ok(None)
    }

    /// Wait for a slot, first come first served within this process, up to
    /// [`SLOT_WAIT`]. `wanted` ends the wait with its error.
    pub(crate) fn acquire(&self, wanted: &dyn Fn() -> Result<()>) -> Result<Acquired> {
        let started = execution_clock();
        let turn = {
            let mut queue = lock(&self.queue);
            let ticket = queue.next;
            queue.next += 1;
            queue.waiting.push_back(ticket);
            Turn {
                slots: self,
                ticket,
            }
        };
        let mut waiting: Option<File> = None;
        let mut warned = false;
        loop {
            wanted()?;
            let first = lock(&self.queue).waiting.front() == Some(&turn.ticket);
            let waited = execution_clock().saturating_duration_since(started);
            if first {
                match self.try_slot() {
                    Ok(None) => {}
                    Ok(slot) => return Ok(Acquired { slot, waited }),
                    Err(error) => {
                        warn!(
                            %error,
                            errno = error.raw_os_error(),
                            scope = "this node's store directory",
                            action = "check that the node may create and lock files there",
                            "no host slot for a long unfinalized chain: executing with base limits"
                        );
                        return Ok(Acquired { slot: None, waited });
                    }
                }
            }
            if waited >= SLOT_WAIT {
                return Ok(Acquired { slot: None, waited });
            }
            if waiting.is_none() {
                match self.announce() {
                    Ok(held) => waiting = held,
                    Err(error) if !warned => {
                        warned = true;
                        warn!(
                            %error,
                            errno = error.raw_os_error(),
                            "other processes cannot see that this one waits for a host slot"
                        );
                    }
                    Err(_) => {}
                }
            }
            let mut queue = lock(&self.queue);
            let now = execution_clock();
            if queue
                .reported
                .is_none_or(|at| now.saturating_duration_since(at) >= QUEUE_REPORT)
            {
                queue.reported = Some(now);
                info!(
                    waiting = queue.waiting.len(),
                    slots = self.slots,
                    waited_ms = waited.as_millis() as u64,
                    "long unfinalized chains wait for a host slot"
                );
            }
            let _ = self
                .turn
                .wait_timeout(queue, SLOT_POLL)
                .unwrap_or_else(|p| p.into_inner());
        }
    }

    /// Show the other processes that this one waits; `None` while one probes.
    fn announce(&self) -> io::Result<Option<File>> {
        let path = self.dir.join(WAITING_FILE);
        open(&path)
            .and_then(|file| Ok(taken(file.try_lock_shared())?.then_some(file)))
            .map_err(|error| named(&path, &error))
    }

    /// Whether some process waits for a slot, as far as this one can tell.
    /// Not knowing keeps what is held: a waiter gives up on its own.
    pub(crate) fn waiter_known(&self) -> bool {
        self.probe().unwrap_or_else(|error| {
            warn!(
                %error,
                errno = error.raw_os_error(),
                "cannot tell whether a long unfinalized chain waits for a host slot"
            );
            false
        })
    }

    /// One reaper probes at a time: the probe locks the waiting file, which a
    /// second one would read as a waiter.
    fn probe(&self) -> io::Result<bool> {
        let reaper = self.dir.join(REAPER_FILE);
        let alone = || -> io::Result<Option<File>> {
            let file = open(&reaper)?;
            Ok(taken(file.try_lock())?.then_some(file))
        };
        let mut turn = alone().map_err(|error| named(&reaper, &error))?;
        if turn.is_none() {
            std::thread::sleep(REAPER_RETRY);
            turn = alone().map_err(|error| named(&reaper, &error))?;
        }
        if turn.is_none() {
            return Ok(false);
        }
        let path = self.dir.join(WAITING_FILE);
        let file = open(&path).map_err(|error| named(&path, &error))?;
        let free = taken(file.try_lock()).map_err(|error| named(&path, &error))?;
        #[cfg(test)]
        {
            let hook = lock(&self.probing).clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        Ok(!free)
    }

    /// Whether the memory one wide execution may take is available. If not,
    /// says so: the caller executes with base limits.
    pub(crate) fn memory_admits(&self) -> bool {
        let Some(available) = crate::storage_jobs::available_memory() else {
            return true;
        };
        if available >= self.charge {
            return true;
        }
        warn!(
            available_bytes = available,
            charge_bytes = self.charge,
            scope = "this host",
            action = "this host runs more workers than its memory takes wide chains for: reduce \
                      workers or add memory",
            "private parent ran with base limits: available memory is less than a wide chain's"
        );
        false
    }
}

/// `error` naming the file it is of, keeping its errno where there is one.
fn named(path: &Path, error: &io::Error) -> io::Error {
    warn!(path = %path.display(), %error, errno = error.raw_os_error(), "private execution lock file");
    error.raw_os_error().map_or_else(
        || io::Error::new(error.kind(), error.to_string()),
        io::Error::from_raw_os_error,
    )
}

#[cfg(test)]
#[path = "private_wide_tests.rs"]
mod tests;
