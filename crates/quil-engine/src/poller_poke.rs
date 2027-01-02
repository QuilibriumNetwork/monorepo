//! Asks the archive frame poller for its next poll at once.
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::Notify;

/// A request that the frame poller poll another endpoint without waiting out
/// its backoff, made while GLOBAL proposals and votes wait for a certified
/// frame to publish here. It is a flag: however often it is set before the
/// poller takes it, one poll answers it. The poller spaces the polls it makes
/// for it.
#[derive(Default)]
pub struct PollerPoke {
    set: AtomicBool,
    changed: Notify,
}

impl PollerPoke {
    pub fn set(&self) {
        if !self.set.swap(true, Ordering::AcqRel) {
            self.changed.notify_one();
        }
    }

    pub fn is_set(&self) -> bool {
        self.set.load(Ordering::Acquire)
    }

    /// Clear the flag: whether it was set.
    pub fn take(&self) -> bool {
        self.set.swap(false, Ordering::AcqRel)
    }

    /// Return once the flag is set, and leave it set. For one waiter.
    pub async fn wait(&self) {
        while !self.is_set() {
            self.changed.notified().await;
        }
    }
}
