//! What the storage jobs' memory did in each GLOBAL epoch: one line as the
//! next epoch begins ([`super::epoch_ended`]). The lines of single jobs say
//! what a job that waits waits for; one granted at once logs none, so only
//! this line shows how much the jobs held together, and which held most.

use std::time::Duration;

/// The storage jobs' memory since the epoch under way began.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct MemoryUse {
    /// Storage jobs' reservations granted.
    jobs: u64,
    /// Proof verifications' reservations granted.
    verifications: u64,
    /// Storage jobs' reservations that left the queue, their window over.
    gave_up: u64,
    /// The most bytes the reservations held came to at once.
    peak: u64,
    /// The largest reservation granted or resized, and its job's label.
    largest: Option<(u64, &'static str)>,
    /// The longest wait for memory, and its job's label.
    longest_wait: Option<(Duration, &'static str)>,
}

/// What the reservations are as an epoch ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Now {
    /// Bytes held.
    pub reserved: u64,
    /// Reservations held.
    pub holders: usize,
    /// Reservations waiting.
    pub waiting: usize,
    /// The jobs' share of the memory when last looked at.
    pub share: Option<u64>,
}

impl MemoryUse {
    /// The reservations held came to `reserved` bytes.
    pub fn held(&mut self, reserved: u64) {
        self.peak = self.peak.max(reserved);
    }

    /// A reservation of `label` is of `bytes`.
    pub fn sized(&mut self, bytes: u64, label: &'static str) {
        if self.largest.is_none_or(|(largest, _)| bytes > largest) {
            self.largest = Some((bytes, label));
        }
    }

    /// A reservation of `label` has waited `wait`.
    pub fn waited(&mut self, wait: Duration, label: &'static str) {
        if self.longest_wait.is_none_or(|(longest, _)| wait > longest) {
            self.longest_wait = Some((wait, label));
        }
    }

    /// A reservation of `bytes` for `label` was granted after `wait`.
    pub fn granted(&mut self, bytes: u64, label: &'static str, wait: Duration, verifies: bool) {
        if verifies {
            self.verifications += 1;
        } else {
            self.jobs += 1;
        }
        self.sized(bytes, label);
        self.waited(wait, label);
    }

    /// A reservation of `label` left the queue after `wait`. A proof
    /// verification is asked again, so its leaving is not counted.
    pub fn left(&mut self, label: &'static str, wait: Duration, verifies: bool) {
        if !verifies {
            self.gave_up += 1;
        }
        self.waited(wait, label);
    }

    /// The epoch under way ended with the reservations as `now`: its use,
    /// the next one's beginning with what is still held. `None` when no
    /// reservation was held, granted, given up or waiting in it.
    pub fn end_epoch(&mut self, now: Now) -> Option<Self> {
        let next = Self {
            peak: now.reserved,
            ..Self::default()
        };
        let ended = std::mem::replace(self, next);
        (ended != Self::default() || now.waiting > 0).then_some(ended)
    }

    /// Log the use of `epoch`, which ended with the reservations as `now`.
    pub fn log(&self, epoch: u64, now: Now) {
        tracing::info!(
            epoch,
            jobs = self.jobs,
            verifications = self.verifications,
            gave_up = self.gave_up,
            peak_bytes = self.peak,
            share = now.share,
            largest_bytes = self.largest.map(|(bytes, _)| bytes),
            largest_label = self.largest.map(|(_, label)| label),
            longest_wait_seconds = self.longest_wait.map(|(wait, _)| wait.as_secs_f64()),
            longest_wait_label = self.longest_wait.map(|(_, label)| label),
            held_bytes = now.reserved,
            held_jobs = now.holders,
            waiting = now.waiting,
            "storage jobs' memory in the epoch that ended: `jobs` and `verifications` were \
             granted memory and `gave_up` left the queue without; `peak_bytes` is the most \
             they reserved at once (jobs kept from the epoch before count), `share` what they \
             may share as last looked; `held_*` and `waiting` are as it ended. A long wait \
             with `peak_bytes` near `share` is a host short of memory; reserved is what the \
             jobs asked for, not what they allocated"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::{name_seal, Admission, Urgency};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const GIB: u64 = 1 << 30;

    /// An admission of `slots` jobs with memory to spare.
    fn admission(slots: usize) -> &'static Admission {
        let available = Box::new(|| Some(100 * GIB));
        Box::leak(Box::new(Admission::new(slots, available)))
    }

    /// The one line `admission` logs as `epoch` ends.
    fn line(admission: &Admission, epoch: u64) -> String {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _logging = logs.install();
        admission.epoch_ended(epoch);
        let mut lines = logs.lines_with("storage jobs' memory in the epoch that ended");
        assert_eq!(lines.len(), 1, "one_line: {lines:?}");
        lines.remove(0)
    }

    fn has(line: &str, fields: &[&str]) {
        for field in fields {
            assert!(line.contains(field), "field_missing {field}: {line}");
        }
    }

    /// A job still waiting as an epoch ends counts there with its label,
    /// not only once it is granted; one that leaves the queue counts as
    /// given up in the epoch it left. What is still held begins the next
    /// epoch's peak.
    #[test]
    fn a_wait_across_epochs_counts_in_each() {
        let admission = admission(1);
        let held = admission.reserve(GIB);
        let over = Arc::new(AtomicBool::new(false));
        let waiter = std::thread::spawn({
            let over = over.clone();
            move || {
                let _seal = name_seal(&[1], 7);
                let expired = || over.load(Ordering::SeqCst);
                admission
                    .reserve_until(2 * GIB, Urgency::Due, &expired)
                    .is_none()
            }
        });
        let hang = Instant::now() + Duration::from_secs(60);
        // Until its wait is the longest: the held job's grant took a moment.
        let longest_waits = || {
            let state = admission.state();
            let granted = state.memory_use.longest_wait.map(|(wait, _)| wait);
            let mut waits = state.waiting.iter().map(|job| job.asked.elapsed());
            waits.any(|wait| Some(wait) > granted)
        };
        while !longest_waits() {
            assert!(Instant::now() < hang, "setup: the job does not wait");
            std::thread::yield_now();
        }
        has(
            &line(admission, 7),
            &[
                "epoch=7",
                " jobs=1",
                "gave_up=0",
                "longest_wait_label=\"seal\"",
                "waiting=1",
            ],
        );
        over.store(true, Ordering::SeqCst);
        assert!(waiter.join().unwrap(), "setup: the job was granted");
        has(
            &line(admission, 8),
            &[
                "epoch=8",
                " jobs=0",
                "gave_up=1",
                "peak_bytes=1073741824",
                "longest_wait_label=\"seal\"",
                "held_bytes=1073741824",
                "held_jobs=1",
                "waiting=0",
            ],
        );
        drop(held);
    }

    /// A reservation corrected to more once its work's size is known counts
    /// at that size.
    #[test]
    fn a_resized_reservation_counts_at_its_size() {
        let admission = admission(4);
        let small = admission.reserve(GIB);
        let mut resized = admission.reserve_with(GIB, Urgency::Ahead);
        resized.resize(5 * GIB);
        drop((small, resized));
        has(
            &line(admission, 9),
            &[
                " jobs=2",
                "peak_bytes=6442450944",
                "largest_bytes=5368709120",
                "largest_label=\"ahead\"",
                "held_bytes=0",
            ],
        );
    }

    /// Proof verifications count apart from the storage jobs.
    #[test]
    fn verifications_count_apart() {
        let admission = admission(4);
        drop(admission.reserve_with(GIB, Urgency::Verification));
        has(
            &line(admission, 9),
            &[
                " jobs=0",
                "verifications=1",
                "largest_label=\"verification\"",
            ],
        );
    }
}
