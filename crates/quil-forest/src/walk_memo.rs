//! A remote tree's nodes, held between two walks of one sync.

use std::cell::RefCell;
use std::collections::HashMap;

use jmt::storage::{Child, LeafNode, Node, NodeKey, TreeReader};
use jmt::{KeyHash, OwnedValue, Version};

use crate::BatchTreeReader;

/// Bytes a GLOBAL sync's memo holds at most. A recurring sync walks some tens
/// of thousands of nodes, at most about 1 KiB each; a first sync of millions
/// of leaves passes the bound and reads the nodes past it again.
pub const WALK_MEMO_BYTES: usize = 64 * 1024 * 1024;

/// A reader over `source` that keeps the nodes it read, up to a byte budget,
/// so a second walk of the same tree need not ask a remote source again. A
/// node past the budget is not kept, and neither is an absent node or a
/// failed read: each goes to the source every time. Values pass through.
///
/// It lives for one sync: a node key names one node only as long as the
/// source's tree is not rebuilt.
pub struct WalkMemo<'a, S> {
    source: &'a S,
    budget: usize,
    held: RefCell<Held>,
}

#[derive(Default)]
struct Held {
    nodes: HashMap<NodeKey, Node>,
    bytes: usize,
}

/// What holding `node` under `key` costs. The table's share is counted at
/// three times the entry, for its free slots and its growth.
fn held_size(key: &NodeKey, node: &Node) -> usize {
    let children = match node {
        Node::Internal(_) => 16 * std::mem::size_of::<Option<Child>>(),
        Node::Leaf(_) | Node::Null => 0,
    };
    3 * std::mem::size_of::<(NodeKey, Node)>() + key.nibble_path().num_nibbles() + children
}

impl<'a, S: BatchTreeReader> WalkMemo<'a, S> {
    /// A `budget` of 0 keeps nothing.
    pub fn new(source: &'a S, budget: usize) -> Self {
        Self {
            source,
            budget,
            held: RefCell::default(),
        }
    }

    /// Bytes held now, never above the budget.
    pub fn held_bytes(&self) -> usize {
        self.held.borrow().bytes
    }

    fn keep(&self, key: &NodeKey, node: &Node) {
        let size = held_size(key, node);
        let mut held = self.held.borrow_mut();
        if held.bytes + size > self.budget {
            return;
        }
        if held.nodes.insert(key.clone(), node.clone()).is_none() {
            held.bytes += size;
        }
    }
}

impl<S: BatchTreeReader> TreeReader for WalkMemo<'_, S> {
    fn get_node_option(&self, key: &NodeKey) -> anyhow::Result<Option<Node>> {
        if let Some(node) = self.held.borrow().nodes.get(key) {
            return Ok(Some(node.clone()));
        }
        let node = self.source.get_node_option(key)?;
        if let Some(node) = &node {
            self.keep(key, node);
        }
        Ok(node)
    }

    fn get_value_option(
        &self,
        max_version: Version,
        key: KeyHash,
    ) -> anyhow::Result<Option<OwnedValue>> {
        self.source.get_value_option(max_version, key)
    }

    fn get_rightmost_leaf(&self) -> anyhow::Result<Option<(NodeKey, LeafNode)>> {
        self.source.get_rightmost_leaf()
    }
}

impl<S: BatchTreeReader> BatchTreeReader for WalkMemo<'_, S> {
    /// Asks the source, in one batch, only for the nodes not held.
    fn get_nodes(&self, keys: &[NodeKey]) -> anyhow::Result<Vec<Option<Node>>> {
        let mut nodes: Vec<Option<Node>> = {
            let held = self.held.borrow();
            keys.iter()
                .map(|key| held.nodes.get(key).cloned())
                .collect()
        };
        let missing: Vec<NodeKey> = keys
            .iter()
            .zip(&nodes)
            .filter(|(_, node)| node.is_none())
            .map(|(key, _)| key.clone())
            .collect();
        if missing.is_empty() {
            return Ok(nodes);
        }
        let answers = self.source.get_nodes(&missing)?;
        anyhow::ensure!(
            answers.len() == missing.len(),
            "sync: source answered a different number of nodes"
        );
        let unheld = nodes.iter_mut().filter(|node| node.is_none());
        for ((slot, key), answer) in unheld.zip(&missing).zip(answers) {
            if let Some(node) = &answer {
                self.keep(key, node);
            }
            *slot = answer;
        }
        Ok(nodes)
    }

    fn get_values(&self, reads: &[(Version, KeyHash)]) -> anyhow::Result<Vec<Option<OwnedValue>>> {
        self.source.get_values(reads)
    }

    fn leaves_under(
        &self,
        version: Version,
        bit_path: &[bool],
    ) -> anyhow::Result<Option<Vec<(KeyHash, OwnedValue)>>> {
        self.source.leaves_under(version, bit_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff_leaves_under_prefix;
    use jmt::mock::MockTreeStore;
    use jmt::storage::NibblePath;
    use jmt::JellyfishMerkleTree;
    use sha2::{Digest, Sha256};
    use std::cell::Cell;

    /// A source that counts the nodes asked of it and fails its first
    /// `failures` node reads.
    struct Remote {
        store: MockTreeStore,
        asked: Cell<usize>,
        failures: Cell<usize>,
    }

    impl Remote {
        fn asks(&self, nodes: usize) -> anyhow::Result<()> {
            self.asked.set(self.asked.get() + nodes);
            if self.failures.get() > 0 {
                self.failures.set(self.failures.get() - 1);
                anyhow::bail!("the archive is busy");
            }
            Ok(())
        }
    }

    impl TreeReader for Remote {
        fn get_node_option(&self, key: &NodeKey) -> anyhow::Result<Option<Node>> {
            self.asks(1)?;
            self.store.get_node_option(key)
        }
        fn get_value_option(
            &self,
            version: Version,
            key: KeyHash,
        ) -> anyhow::Result<Option<OwnedValue>> {
            self.store.get_value_option(version, key)
        }
        fn get_rightmost_leaf(&self) -> anyhow::Result<Option<(NodeKey, LeafNode)>> {
            self.store.get_rightmost_leaf()
        }
    }

    impl BatchTreeReader for Remote {
        fn get_nodes(&self, keys: &[NodeKey]) -> anyhow::Result<Vec<Option<Node>>> {
            self.asks(keys.len())?;
            self.store.get_nodes(keys)
        }
    }

    fn key(i: u64) -> KeyHash {
        KeyHash(Sha256::digest(i.to_be_bytes()).into())
    }

    fn commit(store: &MockTreeStore, version: Version, keys: std::ops::Range<u64>, value: u8) {
        let (_, batch) = JellyfishMerkleTree::<_, Sha256>::new(store)
            .put_value_set(keys.map(|i| (key(i), Some(vec![value; 40]))), version)
            .unwrap();
        store.write_tree_update_batch(batch).unwrap();
    }

    /// A remote and a local tree of 4,000 common leaves, 1,000 of them
    /// changed at the remote, with 50 more there and 50 only local.
    fn trees() -> (Remote, MockTreeStore) {
        let (store, local) = (MockTreeStore::new(true), MockTreeStore::new(true));
        for tree in [&store, &local] {
            commit(tree, 0, 0..4000, 1);
        }
        commit(&store, 1, 0..1000, 2);
        commit(&store, 2, 4000..4050, 3);
        commit(&local, 1, 5000..5050, 4);
        let remote = Remote {
            store,
            asked: Cell::default(),
            failures: Cell::default(),
        };
        (remote, local)
    }

    /// The leaves of the forward and of the reverse walk through `memo`, and
    /// the nodes the reverse walk asked of the remote.
    #[allow(clippy::type_complexity)] // two walks' leaves
    fn both_walks(
        memo: &WalkMemo<'_, Remote>,
        local: &MockTreeStore,
    ) -> ([Vec<(KeyHash, OwnedValue)>; 2], usize) {
        let (forward, _) = diff_leaves_under_prefix(memo, 2, local, 1, &[], None).unwrap();
        let before = memo.source.asked.get();
        let (reverse, _) = diff_leaves_under_prefix(local, 1, memo, 2, &[], None).unwrap();
        ([forward, reverse], memo.source.asked.get() - before)
    }

    #[test]
    fn a_walk_past_the_bound_reads_again_and_finds_the_same() {
        let (remote, local) = trees();
        let whole = WalkMemo::new(&remote, WALK_MEMO_BYTES);
        let (expected, again) = both_walks(&whole, &local);
        // The changed leaves and those of one side alone, with the unchanged
        // leaves that sit at another depth beside one of them.
        for leaves in &expected {
            assert!((1050..1500).contains(&leaves.len()), "{}", leaves.len());
        }
        assert_eq!(again, 0, "within the bound the reverse walk asks nothing");

        let none = WalkMemo::new(&remote, 0);
        let (walked, unheld) = both_walks(&none, &local);
        assert_eq!(walked, expected);
        assert_eq!(none.held_bytes(), 0, "bound_kept: a budget of 0 held nodes");

        let bound = whole.held_bytes() / 3;
        let part = WalkMemo::new(&remote, bound);
        let (walked, again) = both_walks(&part, &local);
        assert_eq!(walked, expected);
        assert!(
            part.held_bytes() <= bound,
            "bound_kept: {} bytes held over a bound of {bound}",
            part.held_bytes()
        );
        assert!(
            0 < again && again < unheld,
            "some nodes are held and the rest read again: {again} of {unheld}"
        );
    }

    #[test]
    fn a_failed_or_absent_read_is_asked_again() {
        let (remote, _) = trees();
        let root = NodeKey::new(2, NibblePath::new(vec![]));
        let absent = NodeKey::new(9, NibblePath::new(vec![]));
        let memo = WalkMemo::new(&remote, WALK_MEMO_BYTES);

        remote.failures.set(2);
        assert!(memo.get_nodes(std::slice::from_ref(&root)).is_err());
        assert!(memo.get_node_option(&root).is_err());
        let keys = [absent.clone(), root.clone()];
        let nodes = memo.get_nodes(&keys).unwrap();
        assert!(
            nodes[1].is_some(),
            "failure_forgotten: a failed read was remembered as an absent node"
        );
        assert!(nodes[0].is_none());

        // The root is held now; the absent node, which may yet appear, is not.
        let asked = remote.asked.get();
        assert_eq!(memo.get_nodes(&keys).unwrap(), nodes);
        assert_eq!(memo.get_node_option(&root).unwrap(), nodes[1]);
        assert!(memo.get_node_option(&absent).unwrap().is_none());
        assert_eq!(remote.asked.get() - asked, 2, "the absent node, twice");
    }
}
