//! Which locks this thread waited for, and for how long, while it collects
//! ([`collect`]): a canonical publication runs on one thread and reports
//! them beside its slow steps. A lock is always tried first, so one that was
//! free is no wait, however late the thread ran. Nothing is recorded, and no
//! holder is asked for, on a thread that does not collect.
use std::cell::RefCell;
use std::sync::{LockResult, Mutex, MutexGuard, RwLock, RwLockWriteGuard, TryLockError};
use std::time::{Duration, Instant};

/// The waits for one lock, taken together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockWait {
    pub lock: &'static str,
    /// Who held it when the first of them that could tell began.
    pub holder: Option<String>,
    pub waited: Duration,
}

thread_local! {
    /// By lock, so the names in the code bound it. `None` while the thread
    /// does not collect.
    static WAITS: RefCell<Option<Vec<LockWait>>> = const { RefCell::new(None) };
}

/// This thread's lock waits are recorded while this lives. One at a time:
/// a second on the thread would end the first one's record.
#[must_use]
pub struct Collecting(());

/// Record this thread's lock waits from now.
pub fn collect() -> Collecting {
    WAITS.set(Some(Vec::new()));
    Collecting(())
}

impl Collecting {
    /// The waits recorded on this thread since the last call.
    pub fn take(&self) -> Vec<LockWait> {
        WAITS.with_borrow_mut(|waits| waits.as_mut().map(std::mem::take).unwrap_or_default())
    }
}

impl Drop for Collecting {
    fn drop(&mut self) {
        WAITS.set(None);
    }
}

/// A wait under way: recorded when this drops, if the thread collects.
#[must_use]
pub struct Wait(Option<Started>);

struct Started {
    lock: &'static str,
    holder: Option<String>,
    at: Instant,
}

/// This thread now waits for `lock`, which it found held; `holder` names who
/// holds it, where that is known.
pub fn wait(lock: &'static str, holder: impl FnOnce() -> Option<String>) -> Wait {
    let collecting = WAITS.with_borrow(Option::is_some);
    Wait(collecting.then(|| Started {
        at: Instant::now(),
        lock,
        holder: holder(),
    }))
}

impl Drop for Wait {
    fn drop(&mut self) {
        let Some(Started { lock, holder, at }) = self.0.take() else {
            return;
        };
        let waited = at.elapsed();
        WAITS.with_borrow_mut(|waits| {
            let Some(waits) = waits else { return };
            match waits.iter_mut().find(|wait| wait.lock == lock) {
                Some(wait) => {
                    wait.waited += waited;
                    wait.holder = wait.holder.take().or(holder);
                }
                None => waits.push(LockWait {
                    lock,
                    holder,
                    waited,
                }),
            }
        });
    }
}

/// `mutex.lock()`, its wait recorded as one for `name`.
pub fn lock<'a, T>(name: &'static str, mutex: &'a Mutex<T>) -> LockResult<MutexGuard<'a, T>> {
    match mutex.try_lock() {
        Ok(guard) => Ok(guard),
        Err(TryLockError::Poisoned(poisoned)) => Err(poisoned),
        Err(TryLockError::WouldBlock) => {
            let _wait = wait(name, || None);
            mutex.lock()
        }
    }
}

/// `lock.write()`, its wait recorded as one for `name`.
pub fn write<'a, T>(
    name: &'static str,
    lock: &'a RwLock<T>,
) -> LockResult<RwLockWriteGuard<'a, T>> {
    match lock.try_write() {
        Ok(guard) => Ok(guard),
        Err(TryLockError::Poisoned(poisoned)) => Err(poisoned),
        Err(TryLockError::WouldBlock) => {
            let _wait = wait(name, || None);
            lock.write()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock_patience::Patience;

    const HOLD: Duration = Duration::from_millis(40);

    /// Runs `take` while another thread holds `mutex`. That thread lets go
    /// [`HOLD`] after `take` says it is about to wait, so the wait is never
    /// missed and never shorter.
    fn held_for(mutex: &Mutex<()>, take: impl FnOnce(&dyn Fn())) {
        let (held, holds) = std::sync::mpsc::channel();
        let (waits, waiting) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            // Owned here, so that a `take` that never waits frees the thread.
            let waits = waits;
            scope.spawn(move || {
                let _guard = mutex.lock().unwrap();
                held.send(()).unwrap();
                let _ = waiting.recv();
                std::thread::sleep(HOLD);
            });
            holds.recv().unwrap();
            take(&|| waits.send(()).unwrap());
        });
    }

    #[test]
    fn a_held_lock_is_recorded_with_its_holder_and_a_free_one_is_not() {
        let mutex = Mutex::new(());
        let collecting = collect();
        drop(lock("free", &mutex).unwrap());
        drop(Patience::new().lock("free", &mutex).unwrap());
        let free = collecting.take();
        assert!(free.is_empty(), "a free lock was recorded: {free:?}");
        let patience = Patience::for_duration(Duration::from_secs(120));
        held_for(&mutex, |about_to_wait| {
            let holder = || {
                about_to_wait();
                Some("a test".to_owned())
            };
            assert!(patience.lock_held_by("held", &mutex, holder).is_some());
        });
        let waits = collecting.take();
        assert!(
            waits.len() == 1
                && waits[0].lock == "held"
                && waits[0].holder.as_deref() == Some("a test")
                && waits[0].waited >= HOLD,
            "LOCK-WAIT: a lock held for {HOLD:?} was recorded as {waits:?}"
        );
        assert!(collecting.take().is_empty(), "a wait was handed out twice");
    }

    #[test]
    fn waits_for_one_lock_add_up_and_none_outlives_its_collector() {
        let collecting = collect();
        for holder in [None, Some("second"), Some("third")] {
            let _wait = wait("held", || holder.map(str::to_owned));
            std::thread::sleep(Duration::from_millis(2));
        }
        let waits = collecting.take();
        assert!(
            waits.len() == 1
                && waits[0].holder.as_deref() == Some("second")
                && waits[0].waited >= Duration::from_millis(6),
            "{waits:?}"
        );
        let unfinished = wait("held", || None);
        drop(collecting);
        drop(unfinished);
        let _ignored = wait("held", || panic!("asked for a holder nobody reads"));
        assert!(collect().take().is_empty());
    }
}
