//! What keeps a captured execution view alive past its idle age.
//!
//! A pinned view keeps every version superseded after it on disk, so it
//! expires a fixed time after its last use. Two things count as use beyond
//! the capture itself. While its owner declares progress
//! ([`ExecutionView::progress`]), each read and staged write renews it, so a
//! long chain that keeps executing does not lose its view and a stalled one
//! does. A proof verification reads nothing while it runs, so its waiter
//! holds the view ([`ExecutionView::hold`]) to that verification's own
//! deadline. The first hold opens a window that is never extended: holds end
//! inside it, so verifications add at most one window to a view's life.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

/// Free space on the store's volume below which no verification may hold a
/// view: superseded versions accumulate while one is held. Below half of it
/// a held private view is dropped ([`ExecutionView::short_of_space`]).
pub const MIN_HELD_VIEW_FREE_BYTES: u64 = 8 << 30;

#[cfg(any(test, feature = "test-utils"))]
static CLOCK_SKEW_MS: AtomicU64 = AtomicU64::new(0);

#[cfg(any(test, feature = "test-utils"))]
static FREE_BYTES: AtomicU64 = AtomicU64::new(u64::MAX);

/// The clock view ages, holds and their owners' waits are measured on.
pub fn execution_clock() -> Instant {
    let now = Instant::now();
    #[cfg(any(test, feature = "test-utils"))]
    let now = now + Duration::from_millis(CLOCK_SKEW_MS.load(Ordering::Acquire));
    now
}

/// Move [`execution_clock`] on for the whole process.
#[cfg(any(test, feature = "test-utils"))]
pub fn advance_execution_clock(by: Duration) {
    CLOCK_SKEW_MS.fetch_add(by.as_millis() as u64, Ordering::AcqRel);
}

/// Report `free` as every store volume's free space; `None` reads it again.
#[cfg(any(test, feature = "test-utils"))]
pub fn set_execution_free_bytes(free: Option<u64>) {
    FREE_BYTES.store(free.unwrap_or(u64::MAX), Ordering::Release);
}

/// Why a verification may not hold the view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldDenied {
    /// It could end after the view's window.
    Window,
    /// The store's volume has less than [`MIN_HELD_VIEW_FREE_BYTES`] free.
    FreeSpace(u64),
}

#[derive(Default)]
struct Holds {
    /// Counted, as two verifications may share a deadline.
    deadlines: BTreeMap<Instant, usize>,
    window_end: Option<Instant>,
}

pub(crate) struct ViewLife {
    captured: Instant,
    /// Milliseconds from `captured` to the last renewal.
    renewed_ms: AtomicU64,
    progress: AtomicUsize,
    holds: Mutex<Holds>,
    store: PathBuf,
}

impl ViewLife {
    pub(crate) fn new(store: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            captured: execution_clock(),
            renewed_ms: AtomicU64::new(0),
            progress: AtomicUsize::new(0),
            holds: Mutex::default(),
            store,
        })
    }

    fn holds(&self) -> MutexGuard<'_, Holds> {
        self.holds.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn renew(&self) {
        let since = execution_clock().saturating_duration_since(self.captured);
        self.renewed_ms
            .fetch_max(since.as_millis() as u64, Ordering::AcqRel);
    }

    /// A read or a staged write. Counts only while the owner declares
    /// progress: a retained branch's readers do not extend it.
    pub(crate) fn used(&self) {
        if self.progress.load(Ordering::Acquire) > 0 {
            self.renew();
        }
    }

    pub(crate) fn expired(&self, max_age: Duration) -> bool {
        self.expired_at(execution_clock(), max_age)
    }

    fn expired_at(&self, now: Instant, max_age: Duration) -> bool {
        let renewed =
            self.captured + Duration::from_millis(self.renewed_ms.load(Ordering::Acquire));
        let held = self.holds().deadlines.keys().next_back().copied();
        let last = held.map_or(renewed, |deadline| deadline.max(renewed));
        now.saturating_duration_since(last) > max_age
    }

    fn free_bytes(&self) -> Option<u64> {
        #[cfg(any(test, feature = "test-utils"))]
        match FREE_BYTES.load(Ordering::Acquire) {
            u64::MAX => {}
            free => return Some(free),
        }
        crate::storage_health::fs_usage(&self.store).map(|usage| usage.free_bytes)
    }
}

/// The view a branch family reads, for the owner that decides its lifetime.
/// It does not keep the view: a closed family's handle does nothing.
#[derive(Clone)]
pub struct ExecutionView {
    pub(crate) life: Arc<ViewLife>,
    pub(crate) snapshot: Weak<dyn ReleaseView>,
}

/// The pinned snapshot, as far as its lifetime goes.
pub(crate) trait ReleaseView: Send + Sync {
    fn release_view(&self) -> bool;
    fn view_held(&self) -> bool;
}

impl ExecutionView {
    /// Reads and staged writes of the family renew the view until the guard
    /// ends.
    pub fn progress(&self) -> ViewProgress {
        self.life.progress.fetch_add(1, Ordering::AcqRel);
        self.life.renew();
        ViewProgress(self.life.clone())
    }

    /// Hold the view until `deadline`, or until the guard ends if sooner. The
    /// first hold granted opens the `window` every hold must end in.
    pub fn hold(&self, deadline: Instant, window: Duration) -> Result<ViewHold, HoldDenied> {
        if let Some(free) = self
            .life
            .free_bytes()
            .filter(|free| *free < MIN_HELD_VIEW_FREE_BYTES)
        {
            return Err(HoldDenied::FreeSpace(free));
        }
        let mut holds = self.life.holds();
        let end = holds
            .window_end
            .unwrap_or_else(|| execution_clock() + window);
        if deadline > end {
            return Err(HoldDenied::Window);
        }
        holds.window_end = Some(end);
        *holds.deadlines.entry(deadline).or_default() += 1;
        Ok(ViewHold {
            life: self.life.clone(),
            deadline,
        })
    }

    /// What is left of the window; all of it before the first hold.
    pub fn hold_window_left(&self, window: Duration) -> Duration {
        self.life.holds().window_end.map_or(window, |end| {
            end.saturating_duration_since(execution_clock())
        })
    }

    pub fn age(&self) -> Duration {
        execution_clock().saturating_duration_since(self.life.captured)
    }

    /// Whether the family still pins its snapshot.
    pub fn held(&self) -> bool {
        self.snapshot.upgrade().is_some_and(|view| view.view_held())
    }

    /// Whether the store's volume is too full to keep any private view.
    pub fn short_of_space(&self) -> Option<u64> {
        self.life
            .free_bytes()
            .filter(|free| *free < MIN_HELD_VIEW_FREE_BYTES / 2)
    }

    /// Release the snapshot now: every later read of the family fails, so it
    /// can never publish. Returns whether it was held.
    pub fn release(&self) -> bool {
        self.snapshot
            .upgrade()
            .is_some_and(|view| view.release_view())
    }
}

/// See [`ExecutionView::progress`].
pub struct ViewProgress(Arc<ViewLife>);

impl Drop for ViewProgress {
    fn drop(&mut self) {
        self.0.progress.fetch_sub(1, Ordering::AcqRel);
    }
}

/// See [`ExecutionView::hold`]. Ending it is use of the view: the waiter goes
/// on executing.
pub struct ViewHold {
    life: Arc<ViewLife>,
    deadline: Instant,
}

impl Drop for ViewHold {
    fn drop(&mut self) {
        self.life.renew();
        let mut holds = self.life.holds();
        if let Some(count) = holds.deadlines.get_mut(&self.deadline) {
            *count -= 1;
            if *count == 0 {
                holds.deadlines.remove(&self.deadline);
            }
        }
    }
}

#[cfg(test)]
#[path = "view_life_tests.rs"]
mod tests;
