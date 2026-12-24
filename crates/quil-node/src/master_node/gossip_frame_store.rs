//! Where the message loop hands an authenticated gossiped GLOBAL frame to be
//! stored and, once it is, counted as accepted.
//!
//! The store waits for the clock's writer lock and the write barrier, which a
//! canonical GLOBAL publication keeps until its commit is on the disk. An
//! archive publishes every frame that way, so it stores gossiped frames on a
//! thread of their own and its loop goes on. A regular node's loop follows
//! the stored frame, so it stores the frame itself.

use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use quil_p2p::GlobalFrameGate;
use quil_types::proto::global::GlobalFrame;
use quil_types::thread_probe::{self as probe, ThreadProbe};
use tracing::{error, warn};

/// Frames that wait at most. A new one comes about every ten seconds, and
/// copies of a waiting one are not queued.
const QUEUED_FRAMES: usize = 8;

/// Stores a frame; whether it is stored.
type Store = Box<dyn Fn(&GlobalFrame) -> bool + Send + Sync>;
/// The node's bookkeeping for a stored frame, by its number.
type Accepted = Box<dyn Fn(u64) + Send + Sync>;

pub(super) struct GossipFrameStore(Handling);

enum Handling {
    Here { store: Store, accepted: Accepted },
    Worker(Worker),
}

impl GossipFrameStore {
    /// An archive's: nothing of the loop follows a stored frame. A worker
    /// thread, marked on `watched`, stores the frames in the order they come;
    /// a waiting frame is marked queued on `gate`.
    pub(super) fn archive(
        gate: Arc<GlobalFrameGate>,
        watched: Option<Arc<ThreadProbe>>,
        store: impl Fn(&GlobalFrame) -> bool + Send + Sync + 'static,
        accepted: impl Fn(u64) + Send + Sync + 'static,
    ) -> Self {
        Self(Handling::Worker(Worker::spawn(
            gate, watched, store, accepted,
        )))
    }

    /// A regular node's: the loop goes on with the stored frame.
    pub(super) fn regular(
        store: impl Fn(&GlobalFrame) -> bool + Send + Sync + 'static,
        accepted: impl Fn(u64) + Send + Sync + 'static,
    ) -> Self {
        Self(Handling::Here {
            store: Box::new(store),
            accepted: Box::new(accepted),
        })
    }

    /// Take `frame` to be stored; returns it when it is stored and the caller
    /// goes on with it.
    pub(super) fn submit(&self, frame: GlobalFrame) -> Option<GlobalFrame> {
        match &self.0 {
            Handling::Here { store, accepted } => {
                if !store(&frame) {
                    return None;
                }
                accepted(number(&frame));
                Some(frame)
            }
            Handling::Worker(worker) => {
                worker.offer(frame);
                None
            }
        }
    }

    /// Log the frames dropped since the last call, if any. Called every
    /// `interval_secs`.
    pub(super) fn report_dropped(&self, interval_secs: u64) {
        if let Handling::Worker(worker) = &self.0 {
            worker.report_dropped(interval_secs);
        }
    }
}

fn number(frame: &GlobalFrame) -> u64 {
    frame.header.as_ref().map_or(0, |h| h.frame_number)
}

/// The loop's end of an archive's queue. Dropping it stops the worker.
struct Worker {
    shared: Arc<Shared>,
    dropped: AtomicU64,
}

struct Shared {
    gate: Arc<GlobalFrameGate>,
    state: Mutex<State>,
    /// A frame came, or the worker is to stop, or has ended.
    changed: Condvar,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

struct State {
    queue: VecDeque<GlobalFrame>,
    /// Since when the worker stores a frame.
    storing: Option<Instant>,
    closed: bool,
    running: bool,
}

/// The workers this process started, for [`stop_workers`].
static WORKERS: Mutex<Vec<Weak<Shared>>> = Mutex::new(Vec::new());

fn live_workers() -> Vec<Arc<Shared>> {
    WORKERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter_map(Weak::upgrade)
        .collect()
}

/// Ask the workers to stop before the process exits: each finishes the frame
/// it stores and drops the frames queued. Does not wait.
pub(crate) fn stop_workers() {
    for worker in live_workers() {
        worker.close();
    }
}

/// Wait up to `grace` for the workers to end after [`stop_workers`], joining
/// each: they hold the clock store. Returns how many still run.
pub(crate) fn wait_for_workers(grace: Duration) -> usize {
    let started = Instant::now();
    live_workers()
        .iter()
        .filter(|worker| !worker.wait_ended(grace.saturating_sub(started.elapsed())))
        .count()
}

impl Worker {
    fn spawn(
        gate: Arc<GlobalFrameGate>,
        watched: Option<Arc<ThreadProbe>>,
        store: impl Fn(&GlobalFrame) -> bool + Send + 'static,
        accepted: impl Fn(u64) + Send + 'static,
    ) -> Self {
        let shared = Arc::new(Shared {
            gate,
            state: Mutex::new(State {
                queue: VecDeque::new(),
                storing: None,
                closed: false,
                running: true,
            }),
            changed: Condvar::new(),
            thread: Mutex::new(None),
        });
        let worker = shared.clone();
        // The worker logs where its spawner does.
        let dispatch = tracing::dispatcher::get_default(|dispatch| dispatch.clone());
        let started = std::thread::Builder::new()
            .name("gossip-frames".into())
            .spawn(move || {
                let running = Running(worker);
                let _installed = watched.map(probe::install);
                tracing::dispatcher::with_default(&dispatch, || {
                    running.0.run(store, accepted);
                });
            });
        match started {
            Ok(thread) => {
                *shared.thread.lock().unwrap_or_else(PoisonError::into_inner) = Some(thread);
                let mut workers = WORKERS.lock().unwrap_or_else(PoisonError::into_inner);
                workers.retain(|worker| worker.strong_count() > 0);
                workers.push(Arc::downgrade(&shared));
            }
            Err(error) => {
                shared.lock().running = false;
                error!(
                    %error,
                    scope = "this archive",
                    action = "restart the node; if it repeats, check the host's thread and \
                              memory limits and report this line; until then the archive frame \
                              poller fetches the frames",
                    "gossiped GLOBAL frame store did not start: gossiped GLOBAL frames are dropped"
                );
            }
        }
        Self {
            shared,
            dropped: AtomicU64::new(0),
        }
    }

    /// Queue `frame` without waiting; dropped and counted when it does not
    /// fit or no worker runs.
    fn offer(&self, frame: GlobalFrame) {
        let mut state = self.shared.lock();
        if state.closed {
            // The node stops: nothing is stored any more.
            return;
        }
        if !state.running || state.queue.len() >= QUEUED_FRAMES {
            drop(state);
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Under the queue's lock: the worker cannot unmark it before.
        self.shared.gate.mark_queued(number(&frame));
        state.queue.push_back(frame);
        drop(state);
        self.shared.changed.notify_all();
    }

    fn report_dropped(&self, interval_secs: u64) {
        let frames = self.dropped.swap(0, Ordering::Relaxed);
        if frames == 0 {
            return;
        }
        let (queued, storing_s, worker_running) = {
            let state = self.shared.lock();
            (
                state.queue.len(),
                state.storing.map_or(0, |since| since.elapsed().as_secs()),
                state.running,
            )
        };
        warn!(
            frames,
            queued,
            storing_s,
            worker_running,
            interval_secs,
            scope = "this archive",
            action = "none if it passes: the archive frame poller fetches a dropped frame; if it \
                      repeats, compare 'slow execution publication' and 'store latency' lines: \
                      the store waits for the disk; if worker_running is false, restart the node \
                      and report this line",
            "archive dropped gossiped GLOBAL frames: its frame store was behind"
        );
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.shared.close();
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        let unstored = std::mem::take(&mut state.queue);
        drop(state);
        self.changed.notify_all();
        for frame in unstored {
            self.gate.unmark_queued(number(&frame));
        }
    }

    /// The next frame, or `None` once the worker is to stop.
    fn next(&self) -> Option<GlobalFrame> {
        let mut state = self
            .changed
            .wait_while(self.lock(), |state| !state.closed && state.queue.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return None;
        }
        state.storing = Some(Instant::now());
        state.queue.pop_front()
    }

    fn run(&self, store: impl Fn(&GlobalFrame) -> bool, accepted: impl Fn(u64)) {
        loop {
            probe::idle();
            let Some(frame) = self.next() else {
                return;
            };
            probe::beat();
            let number = number(&frame);
            let stored = catch_unwind(AssertUnwindSafe(|| {
                if store(&frame) {
                    accepted(number);
                }
            }));
            if stored.is_err() {
                error!(
                    frame = number,
                    scope = "this archive",
                    action = "report this line; the archive frame poller fetches the frame",
                    "store of a gossiped GLOBAL frame panicked; the worker continues"
                );
            }
            // After it was accepted, or its next copy is checked again.
            self.gate.unmark_queued(number);
            self.lock().storing = None;
        }
    }

    /// Whether the worker ended, and is joined, within `grace`.
    fn wait_ended(&self, grace: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), grace, |state| state.running)
            .unwrap_or_else(PoisonError::into_inner);
        if state.running {
            return false;
        }
        drop(state);
        let thread = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(thread) = thread {
            // It ended: this waits only for its return.
            let _ = thread.join();
        }
        true
    }
}

/// Marks the worker ended, however it ends.
struct Running(Arc<Shared>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.lock().running = false;
        self.0.changed.notify_all();
    }
}

#[cfg(test)]
#[path = "gossip_frame_store_tests.rs"]
mod tests;
