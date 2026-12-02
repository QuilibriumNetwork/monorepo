//! Where a thread's CRDT commits spent their time, part by part, so a frame
//! that commits can say which part of its commit was slow.
//!
//! A commit adds its parts to a sum kept per thread; the caller takes the
//! sum ([`take_commit_timing`]) before and after the commits it measures.

use std::cell::RefCell;
use std::time::Duration;

/// The parts of the commits one thread made since the sum was last taken.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommitTiming {
    /// Commits summed.
    pub commits: u32,
    /// Waiting for the commit lock.
    pub lock_wait: Duration,
    /// Opening the transaction and reading the frame's cached root commits.
    pub setup: Duration,
    /// The GLOBAL prover shard's phase trees, and the deltas they took.
    pub prover_shard: Duration,
    pub prover_deltas: usize,
    /// Every other shard's phase trees: how many shards, their deltas, and
    /// the slowest shard (the first 4 bytes of its address, hex).
    pub other_shards: Duration,
    pub other_shard_count: usize,
    pub other_deltas: usize,
    pub slowest_shard: Option<(String, Duration)>,
    /// The level-1 global buckets of the touched applications.
    pub buckets: Duration,
    /// Staged and frame records, the cursor and the size buckets.
    pub records: Duration,
    /// The transaction's write.
    pub write: Duration,
    /// After the write: kept rows, head publication and observers.
    pub after: Duration,
}

impl CommitTiming {
    /// The whole of the commits, lock wait included.
    pub fn total(&self) -> Duration {
        self.lock_wait
            + self.setup
            + self.prover_shard
            + self.other_shards
            + self.buckets
            + self.records
            + self.write
            + self.after
    }

    fn add(&mut self, other: CommitTiming) {
        self.commits += other.commits;
        self.lock_wait += other.lock_wait;
        self.setup += other.setup;
        self.prover_shard += other.prover_shard;
        self.prover_deltas += other.prover_deltas;
        self.other_shards += other.other_shards;
        self.other_shard_count += other.other_shard_count;
        self.other_deltas += other.other_deltas;
        if let Some((shard, took)) = other.slowest_shard {
            if self
                .slowest_shard
                .as_ref()
                .is_none_or(|(_, slowest)| took > *slowest)
            {
                self.slowest_shard = Some((shard, took));
            }
        }
        self.buckets += other.buckets;
        self.records += other.records;
        self.write += other.write;
        self.after += other.after;
    }

    /// Note one other shard's phase trees.
    pub(crate) fn other_shard(&mut self, address: &[u8], deltas: usize, took: Duration) {
        self.other_shards += took;
        self.other_shard_count += 1;
        self.other_deltas += deltas;
        if self
            .slowest_shard
            .as_ref()
            .is_none_or(|(_, slowest)| took > *slowest)
        {
            let prefix = address.get(..4).unwrap_or(address);
            self.slowest_shard = Some((hex::encode(prefix), took));
        }
    }
}

thread_local! {
    static THREAD_COMMITS: RefCell<CommitTiming> = RefCell::new(CommitTiming::default());
}

/// Add one finished commit's parts to this thread's sum.
pub(crate) fn record_commit(timing: CommitTiming) {
    THREAD_COMMITS.with(|sum| sum.borrow_mut().add(timing));
}

/// This thread's commits since the sum was last taken, and start it again.
pub fn take_commit_timing() -> CommitTiming {
    THREAD_COMMITS.with(|sum| std::mem::take(&mut *sum.borrow_mut()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thread_sums_its_commits_until_taken() {
        let ms = Duration::from_millis;
        let _ = take_commit_timing();
        let mut first = CommitTiming {
            commits: 1,
            write: ms(3),
            ..Default::default()
        };
        first.other_shard(&[1, 2, 3, 4, 5], 7, ms(2));
        first.other_shard(&[9, 9, 9, 9], 1, ms(5));
        record_commit(first);
        record_commit(CommitTiming {
            commits: 1,
            prover_shard: ms(10),
            prover_deltas: 4,
            write: ms(1),
            ..Default::default()
        });
        // Another thread's commits are its own.
        std::thread::spawn(|| {
            record_commit(CommitTiming {
                commits: 1,
                ..Default::default()
            })
        })
        .join()
        .unwrap();
        let sum = take_commit_timing();
        assert_eq!(sum.commits, 2);
        assert_eq!(sum.write, ms(4));
        assert_eq!((sum.other_shard_count, sum.other_deltas), (2, 8));
        assert_eq!(sum.slowest_shard, Some(("09090909".to_string(), ms(5))));
        assert_eq!(sum.total(), ms(21));
        assert_eq!(take_commit_timing(), CommitTiming::default());
    }
}
