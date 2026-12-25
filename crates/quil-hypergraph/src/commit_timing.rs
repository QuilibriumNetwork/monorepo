//! Where a thread's CRDT commits spent their time, part by part, so a frame
//! that commits can say which part of its commit was slow.
//!
//! A commit adds its parts to a sum kept per thread; the caller takes the
//! sum ([`take_commit_timing`]) before and after the commits it measures.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::time::Duration;

use quil_forest::TreeCommitTiming;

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
    /// What `prover_shard` is made of.
    pub prover_parts: ProverShardTiming,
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

    /// The prover shard's time that no part of [`ProverShardTiming`] names.
    pub fn prover_unnamed(&self) -> Duration {
        self.prover_shard.saturating_sub(self.prover_parts.named())
    }

    fn add(&mut self, other: CommitTiming) {
        self.commits += other.commits;
        self.lock_wait += other.lock_wait;
        self.setup += other.setup;
        self.prover_shard += other.prover_shard;
        self.prover_deltas += other.prover_deltas;
        self.prover_parts.add(other.prover_parts);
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

/// What one changed leaf of the GLOBAL prover shard is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProverLeaf {
    /// A vertex added or rewritten, by its record's type hash.
    Record([u8; 32]),
    /// A vertex without a type hash.
    Untyped,
    /// A vertex's removal.
    Removal,
    /// A hyperedge added or removed.
    Hyperedge,
}

/// The parts of the GLOBAL prover shard's phase trees.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProverShardTiming {
    /// Reading each phase's head version and current root.
    pub root_reads: Duration,
    pub tree: TreeCommitTiming,
    /// Saving each changed vertex's data at its tree's version.
    pub vertex_saves: Duration,
    /// The changed leaves, by what they are.
    pub leaves: BTreeMap<ProverLeaf, usize>,
}

impl ProverShardTiming {
    /// The time the parts name.
    pub fn named(&self) -> Duration {
        self.root_reads + self.tree.total() + self.vertex_saves
    }

    pub(crate) fn add(&mut self, other: ProverShardTiming) {
        self.root_reads += other.root_reads;
        self.tree.add(&other.tree);
        self.vertex_saves += other.vertex_saves;
        for (leaf, count) in other.leaves {
            *self.leaves.entry(leaf).or_default() += count;
        }
    }

    /// Count a phase's changed leaves: `changed` in all, whose vertex data
    /// is `blobs`.
    pub(crate) fn count_leaves<'a>(
        &mut self,
        phase: usize,
        changed: usize,
        blobs: impl Iterator<Item = &'a [u8]>,
    ) {
        let whole = match phase {
            0 => ProverLeaf::Untyped,
            1 => ProverLeaf::Removal,
            _ => ProverLeaf::Hyperedge,
        };
        let mut rest = changed;
        if phase == 0 {
            for blob in blobs {
                if let Some(hash) = quil_tries::go_tree_type_hash(blob) {
                    *self.leaves.entry(ProverLeaf::Record(*hash)).or_default() += 1;
                    rest = rest.saturating_sub(1);
                }
            }
        }
        if rest > 0 {
            *self.leaves.entry(whole).or_default() += rest;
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

    /// A vertex's data: a tree with `field`, and a type hash where given.
    fn blob(type_hash: Option<[u8; 32]>, field: u8) -> Vec<u8> {
        let mut tree = quil_tries::VectorCommitmentTree::new();
        let size = num_bigint::BigInt::from(1);
        tree.insert(&[0x04; 32], &[field; 8], &[], &size).unwrap();
        if let Some(hash) = type_hash {
            tree.insert(&[0xff; 32], &hash, &[], &size).unwrap();
        }
        quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap()
    }

    /// A commit that changes prover-shard leaves names what each changed
    /// leaf is and where the shard's time went; another shard's commit
    /// names nothing there.
    #[test]
    fn a_prover_shard_commit_names_its_leaves_and_parts() {
        use crate::{HypergraphCrdt, Location};
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let crdt = HypergraphCrdt::new(
            std::sync::Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            std::sync::Arc::new(crate::testing::StubProver),
        );
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        let at = |app: u8, n: u8| Location {
            app_address: [app; 32],
            data_address: [n; 32],
        };
        let (seat, reward) = ([1; 32], [2; 32]);
        for n in 0..40 {
            crdt.add_vertex(&at(0xff, n), &blob(Some(seat), 0)).unwrap();
        }
        crdt.commit(1).unwrap();
        for n in 0..3 {
            crdt.add_vertex(&at(0xff, n), &blob(Some(seat), 1)).unwrap();
        }
        for n in 50..52 {
            crdt.add_vertex(&at(0xff, n), &blob(Some(reward), 1))
                .unwrap();
        }
        crdt.add_vertex(&at(0xff, 60), &blob(None, 1)).unwrap();
        crdt.remove_vertex(&at(0xff, 30)).unwrap();
        crdt.add_hyperedge(&at(0xff, 70), &blob(None, 1)).unwrap();
        let _ = take_commit_timing();
        crdt.commit(2).unwrap();
        let timing = take_commit_timing();
        let parts = &timing.prover_parts;
        let expected = BTreeMap::from([
            (ProverLeaf::Record(seat), 3),
            (ProverLeaf::Record(reward), 2),
            (ProverLeaf::Untyped, 1),
            (ProverLeaf::Removal, 1),
            (ProverLeaf::Hyperedge, 1),
        ]);
        assert_eq!(parts.leaves, expected, "leaves_by_kind");
        assert_eq!(
            parts.leaves.values().sum::<usize>(),
            timing.prover_deltas,
            "every changed leaf is of one kind"
        );
        let tree = &parts.tree;
        assert!(
            tree.node_reads > 0 && tree.size_sum_reads > 0,
            "reads_counted: {tree:?}"
        );
        for (part, took) in [
            ("root_reads", parts.root_reads),
            ("insert", tree.insert),
            ("node_read", tree.node_read),
            ("size_sums", tree.size_sums),
            ("node_puts", tree.node_puts),
            ("vertex_saves", parts.vertex_saves),
        ] {
            assert!(took > Duration::ZERO, "part_timed: {part} took no time");
        }
        // The node reads are inside the insert.
        let named = parts.root_reads + tree.insert + tree.size_sums + tree.node_puts;
        let named = named + parts.vertex_saves;
        assert_eq!(
            named + timing.prover_unnamed(),
            timing.prover_shard,
            "parts_sum_to_the_total: {timing:?}"
        );

        crdt.add_vertex(&at(7, 1), &blob(Some(seat), 1)).unwrap();
        crdt.commit(3).unwrap();
        let other = take_commit_timing();
        assert_eq!(other.other_deltas, 1);
        assert_eq!(other.prover_parts, ProverShardTiming::default());
    }
}
