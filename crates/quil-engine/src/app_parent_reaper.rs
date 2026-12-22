//! Watches the views private executions hold: the running one of each executor
//! and the branch it keeps for the votes on a child.
//!
//! A shard may go quiet, so nothing here waits for its next proposal: one
//! thread per process looks at them every [`TICK`] while there are any.

use super::*;
use crate::private_wide::{WideSlots, SLOT_WAIT};
use quil_execution::verification_scope::VerificationScope;
use quil_forest::{execution_clock, ExecutionView};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, Weak};

const TICK: Duration = Duration::from_secs(5);
/// A kept branch with a host slot is not given up before its votes had a
/// certification's time after its last use, or, unused, before a waiter for
/// the slot would give up itself.
const USED_PROTECTION: Duration = Duration::from_secs(35);
const UNUSED_PROTECTION: Duration = SLOT_WAIT;
const EXECUTION_OVERRUN: Duration = Duration::from_secs(300);
const VIEW_OVERRUN: Duration = Duration::from_secs(1_800);
/// What a mainnet store supersedes, and so a held view keeps, per hour.
const PINNED_BYTES_PER_HOUR: u64 = 920_000_000;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// The view a private execution holds now.
pub(super) struct RunningView {
    pub(super) view: ExecutionView,
    pub(super) scope: Arc<VerificationScope>,
    pub(super) frame: u64,
    pub(super) frames: usize,
    pub(super) executed: AtomicUsize,
    pub(super) overran: AtomicBool,
    pub(super) long_held: AtomicBool,
}

pub(super) type Prepared = Arc<Mutex<Option<Arc<PrivateAppParent>>>>;
pub(super) type RunningNow = Arc<Mutex<Option<Arc<RunningView>>>>;

/// Ends the watch of a running view however its execution ends.
pub(super) struct WatchedView(pub(super) RunningNow);

impl Drop for WatchedView {
    fn drop(&mut self) {
        *lock(&self.0) = None;
    }
}

#[derive(Clone)]
struct Watched {
    prepared: Weak<Mutex<Option<Arc<PrivateAppParent>>>>,
    running: Weak<Mutex<Option<Arc<RunningView>>>>,
    slots: Option<Arc<WideSlots>>,
    core_id: u32,
    filter: Vec<u8>,
}

#[derive(Default)]
struct Registry {
    watched: Vec<Watched>,
    thread: bool,
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    watched: Vec::new(),
    thread: false,
});

/// Watch what an executor holds, once it holds something.
pub(super) fn watch(
    prepared: &Prepared,
    running: &RunningNow,
    slots: Option<Arc<WideSlots>>,
    core_id: u32,
    filter: &[u8],
) {
    let mut registry = lock(&REGISTRY);
    let prepared = Arc::downgrade(prepared);
    if !registry
        .watched
        .iter()
        .any(|watched| watched.prepared.ptr_eq(&prepared))
    {
        registry.watched.push(Watched {
            prepared,
            running: Arc::downgrade(running),
            slots,
            core_id,
            filter: filter.to_vec(),
        });
    }
    if !registry.thread {
        match std::thread::Builder::new()
            .name("private-reaper".into())
            .spawn(|| loop {
                std::thread::sleep(TICK);
                tick();
                let mut registry = lock(&REGISTRY);
                registry.watched.retain(Watched::holds);
                if registry.watched.is_empty() {
                    registry.thread = false;
                    return;
                }
            }) {
            Ok(_) => registry.thread = true,
            Err(error) => warn!(
                %error,
                "private execution views are not watched: they are released by the next capture"
            ),
        }
    }
}

/// Look at every watched view once.
pub(super) fn tick() {
    let watched = lock(&REGISTRY).watched.clone();
    for watched in watched {
        watched.look();
    }
}

impl Watched {
    fn holds(&self) -> bool {
        self.prepared
            .upgrade()
            .is_some_and(|prepared| lock(&prepared).is_some())
            || self
                .running
                .upgrade()
                .is_some_and(|running| lock(&running).is_some())
    }

    fn look(&self) {
        let running = self
            .running
            .upgrade()
            .and_then(|running| lock(&running).clone());
        if let Some(running) = running {
            self.look_at_running(&running);
        }
        if let Some(prepared) = self.prepared.upgrade() {
            self.look_at_prepared(&prepared);
        }
    }

    fn look_at_running(&self, running: &RunningView) {
        let age = running.view.age();
        let pinned = PINNED_BYTES_PER_HOUR / 3_600 * age.as_secs();
        if let Some(free) = running.view.short_of_space() {
            if running.view.release() {
                warn!(
                    core_id = self.core_id,
                    filter = %hex::encode(&self.filter),
                    frame = running.frame,
                    free_bytes = free,
                    age_secs = age.as_secs(),
                    scope = "this node's store volume",
                    action = "free space on the store's volume",
                    "stopped a private execution: the store volume is nearly full"
                );
            }
            return;
        }
        let executed = running.executed.load(Ordering::Relaxed);
        if age >= VIEW_OVERRUN && !running.long_held.swap(true, Ordering::Relaxed) {
            warn!(
                core_id = self.core_id,
                filter = %hex::encode(&self.filter),
                frame = running.frame,
                age_secs = age.as_secs(),
                executed,
                frames = running.frames,
                verified = running.scope.verified(),
                pinned_bytes_estimate = pinned,
                "a private execution holds its view of the store long: superseded data stays on \
                 disk until it ends"
            );
        } else if age >= EXECUTION_OVERRUN && !running.overran.swap(true, Ordering::Relaxed) {
            info!(
                core_id = self.core_id,
                filter = %hex::encode(&self.filter),
                frame = running.frame,
                age_secs = age.as_secs(),
                executed,
                frames = running.frames,
                verified = running.scope.verified(),
                "a private execution runs long"
            );
        }
    }

    fn look_at_prepared(&self, prepared: &Mutex<Option<Arc<PrivateAppParent>>>) {
        let mut entry = lock(prepared);
        let Some(parent) = entry.as_ref() else {
            return;
        };
        let reason = if parent.held_view.short_of_space().is_some() {
            "the store volume is nearly full"
        } else if parent._branch.overlay().ensure_readable().is_err() {
            "unused past its age limit"
        } else if preemptible(parent) {
            // Not under the lock: the probe may wait for another reaper.
            drop(entry);
            if !self
                .slots
                .as_ref()
                .is_some_and(|slots| slots.waiter_known())
            {
                return;
            }
            entry = lock(prepared);
            // A vote may have used it, or another parent replaced it.
            if !entry.as_ref().is_some_and(preemptible) {
                return;
            }
            "another shard waits for its host slot"
        } else {
            return;
        };
        let dropped = entry.take();
        drop(entry);
        if let Some(parent) = dropped {
            info!(
                core_id = self.core_id,
                filter = %hex::encode(&self.filter),
                frame = parent.frame_number,
                age_secs = parent.held_view.age().as_secs(),
                reason,
                "released a privately executed app parent"
            );
        }
    }
}

/// Whether `parent`, as its executor keeps it, may give its host slot up.
fn preemptible(parent: &Arc<PrivateAppParent>) -> bool {
    if Arc::strong_count(parent) != 1 || lock(&parent.host_slot).is_none() {
        return false;
    }
    let until = lock(&parent.last_used).map_or(parent.installed + UNUSED_PROTECTION, |used| {
        used + USED_PROTECTION
    });
    execution_clock() >= until
}

/// Whether the reaper's thread runs.
#[cfg(test)]
pub(super) fn running() -> bool {
    lock(&REGISTRY).thread
}
