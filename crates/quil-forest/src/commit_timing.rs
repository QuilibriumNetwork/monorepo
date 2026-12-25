//! Where one tree commit spends its time
//! ([`Forest::commit_shard_phase_raw_timed`](crate::Forest::commit_shard_phase_raw_timed)).

use std::cell::Cell;
use std::time::{Duration, Instant};

use anyhow::Result;
use jmt::storage::{LeafNode, Node, NodeKey, TreeReader};
use jmt::{KeyHash, OwnedValue, Version};

/// The parts of one tree commit, in the order they run. A memory-backed
/// tree writes its nodes and sizes at once, all of it under `node_puts`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeCommitTiming {
    /// Inserting the leaves, the node reads it makes included.
    pub insert: Duration,
    /// The node reads made inside `insert`, and how many.
    pub node_read: Duration,
    pub node_reads: u64,
    /// Summing the leaf sizes under each written node: the stored sums read
    /// for it, those absent and walked for instead (whose own reads are not
    /// counted), and the leaf values sought in the store.
    pub size_sums: Duration,
    pub size_sum_reads: u64,
    pub size_sum_fallbacks: u64,
    pub value_seeks: u64,
    /// Encoding the nodes, values, stale keys and sums, and, once the caller
    /// adds it, staging them.
    pub node_puts: Duration,
}

impl TreeCommitTiming {
    /// The commit's whole time: `node_read` is inside `insert`.
    pub fn total(&self) -> Duration {
        self.insert + self.size_sums + self.node_puts
    }

    /// Add another commit's parts.
    pub fn add(&mut self, other: &TreeCommitTiming) {
        self.insert += other.insert;
        self.node_read += other.node_read;
        self.node_reads += other.node_reads;
        self.size_sums += other.size_sums;
        self.size_sum_reads += other.size_sum_reads;
        self.size_sum_fallbacks += other.size_sum_fallbacks;
        self.value_seeks += other.value_seeks;
        self.node_puts += other.node_puts;
    }
}

/// A tree store whose node reads are timed and counted.
pub(crate) struct TimedReader<'a, S> {
    store: &'a S,
    pub(crate) time: Cell<Duration>,
    pub(crate) reads: Cell<u64>,
}

impl<'a, S> TimedReader<'a, S> {
    pub(crate) fn new(store: &'a S) -> Self {
        Self {
            store,
            time: Cell::new(Duration::ZERO),
            reads: Cell::new(0),
        }
    }
}

impl<S: TreeReader> TreeReader for TimedReader<'_, S> {
    fn get_node_option(&self, node_key: &NodeKey) -> Result<Option<Node>> {
        let started = Instant::now();
        let node = self.store.get_node_option(node_key);
        self.time.set(self.time.get() + started.elapsed());
        self.reads.set(self.reads.get() + 1);
        node
    }

    fn get_value_option(
        &self,
        max_version: Version,
        key_hash: KeyHash,
    ) -> Result<Option<OwnedValue>> {
        self.store.get_value_option(max_version, key_hash)
    }

    fn get_rightmost_leaf(&self) -> Result<Option<(NodeKey, LeafNode)>> {
        self.store.get_rightmost_leaf()
    }
}
