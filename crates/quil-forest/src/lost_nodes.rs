//! Subtree sizes over tree nodes the store lost or cannot read.
//!
//! A leaf's value is stored apart from the tree's nodes, so it outlives them.
//! A lost node's leaves are read back from the values, and count only when
//! they rebuild the hash its parent (for a root, a record of the root) holds.
//! No peer is asked, and nothing is written: the store still lacks the node.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use anyhow::Result;
use jmt::storage::{NibblePath, Node, NodeKey, TreeReader};
use jmt::{KeyHash, OwnedValue, Version};

use crate::forest::{leaf_count_if_under, tree_generation, MissingPart, TreeGap, TreeStore};
use crate::store::{stored_leaf_size, SizeIndex, Sweep};
use crate::sync::{key_range_under, listed_subtree_root, PLACEHOLDER};

/// The most one rebuild reads. Past any of these its leaves count as not
/// verified, and the reason names the limit.
#[derive(Clone, Copy, Debug)]
pub struct RebuildLimits {
    /// Stored value rows, every retained version of a key counted. A row
    /// costs an execution overlay about two operations, so one rebuild takes
    /// at most two thirds of the 200 million an overlay has by default.
    pub rows: u64,
    pub leaves: usize,
    /// Bytes of the values held at once.
    pub bytes: usize,
}

impl Default for RebuildLimits {
    fn default() -> Self {
        Self {
            rows: 64_000_000,
            leaves: 8_000_000,
            bytes: 1 << 30,
        }
    }
}

/// Lost nodes remembered; the oldest go first.
const MAX_ENTRIES: usize = 16_384;
/// Subtree sums remembered over all of them, at 32 bytes each.
const MAX_SUMS: usize = 1 << 20;
/// Levels, in bits, one table of sums covers below its top.
const TABLE_BITS: usize = 12;

/// The root of the version read, where the store does not hold it.
#[derive(Clone, Debug)]
pub enum LostRoot {
    /// The tree is an empty one: nothing is lost.
    Empty,
    /// The root's hash, from this node's record of that version.
    Recorded([u8; 32]),
    /// The store has no record of that version.
    Unrecorded,
    /// The record cannot be read now.
    Unread(String),
}

/// One lost or unreadable node a size read met.
#[derive(Clone, Debug)]
pub struct LostNode {
    pub gap: TreeGap,
    /// The read error; `None` when the store has no such node.
    pub unreadable: Option<String>,
    /// Its leaves and the cost of the rebuild that proved them, or why they
    /// are not proven. An unproven missing node counts as nothing.
    pub found: Result<Proven, String>,
}

/// Leaves with their values, in key order.
type Leaves = Vec<(KeyHash, OwnedValue)>;

/// What the rebuild that proved a node's leaves read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proven {
    pub leaves: u64,
    pub rows: u64,
    pub elapsed_ms: u64,
}

/// A size, and what the store lacked of the subtree it sums.
#[derive(Clone, Debug, Default)]
pub struct RecoveredSize {
    pub size: u128,
    pub lost: Vec<LostNode>,
    /// The first leaf whose own value is lost while its node is held: it
    /// counts at the value's older size, or as nothing.
    pub value_gap: Option<TreeGap>,
}

/// A node's place in the store. Its tree's generation is part of it: a node
/// of the same version after a reset is another one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Place {
    tree: Vec<u8>,
    generation: u64,
    node: NodeKey,
}

/// A lost node with the hash recorded of it, and the bits below it at which
/// the remembered sums start.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct LostKey {
    place: Place,
    hash: Option<[u8; 32]>,
    below: Vec<bool>,
}

struct Remembered {
    found: Result<Proven, String>,
    sums: Sums,
}

/// The size under each non-empty subtree up to [`TABLE_BITS`] below a top:
/// `(1 << depth | the bits below the top, size)`, sorted.
#[derive(Default)]
struct Sums(Vec<(u32, u128)>);

impl Sums {
    /// Over `leaves`, all under the same first `top` bits.
    fn of(leaves: &[(KeyHash, OwnedValue)], top: usize) -> Self {
        let depth = TABLE_BITS.min(256 - top.min(256));
        let mut level = vec![0u128; 1 << depth];
        for (key, value) in leaves {
            let slot = (top..top + depth).fold(0, |slot, i| slot * 2 + usize::from(bit(key, i)));
            level[slot] = level[slot].saturating_add(crate::vertex_leaf_size(value));
        }
        let mut sums = Vec::new();
        loop {
            let first = level.len();
            let held = level.iter().enumerate().filter(|(_, size)| **size != 0);
            sums.extend(held.map(|(slot, size)| ((first + slot) as u32, *size)));
            if first == 1 {
                break;
            }
            level = level
                .chunks_exact(2)
                .map(|pair| pair[0].saturating_add(pair[1]))
                .collect();
        }
        sums.sort_unstable_by_key(|(slot, _)| *slot);
        sums.shrink_to_fit();
        Self(sums)
    }

    fn under(&self, bits: &[bool]) -> u128 {
        let slot = bits
            .iter()
            .fold(1, |slot: u32, bit| slot * 2 + u32::from(*bit));
        self.0
            .binary_search_by_key(&slot, |(slot, _)| *slot)
            .map_or(0, |at| self.0[at].1)
    }
}

/// Bit `i` of `key`, most significant first.
fn bit(key: &KeyHash, i: usize) -> bool {
    key.0[i / 8] & (0x80 >> (i % 8)) != 0
}

#[derive(Default)]
struct Entries {
    by_key: HashMap<LostKey, Arc<Remembered>>,
    order: VecDeque<LostKey>,
    /// The remembered nodes whose row fails to read.
    unreadable: HashSet<Place>,
    /// How many entries each tree has.
    trees: HashMap<Vec<u8>, usize>,
    sums: usize,
}

impl Entries {
    fn insert(&mut self, key: LostKey, entry: Arc<Remembered>) {
        self.sums += entry.sums.0.len();
        if let Some(old) = self.by_key.insert(key.clone(), entry) {
            self.sums -= old.sums.0.len();
        } else {
            *self.trees.entry(key.place.tree.clone()).or_default() += 1;
            self.order.push_back(key);
        }
        while self.order.len() > MAX_ENTRIES || (self.sums > MAX_SUMS && self.order.len() > 1) {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(old) = self.by_key.remove(&oldest) {
                self.sums -= old.sums.0.len();
            }
            self.unreadable.remove(&oldest.place);
            if let Some(count) = self.trees.get_mut(&oldest.place.tree) {
                *count -= 1;
                if *count == 0 {
                    self.trees.remove(&oldest.place.tree);
                }
            }
        }
    }
}

/// The lost nodes met so far and what their leaves proved, in memory only. A
/// proof reads every value under the node, so each is made once; a failed
/// one is kept too, until a restart. A state and its execution branches
/// share one: what one frame paid for answers the next.
#[derive(Default)]
pub struct LostNodes {
    entries: Mutex<Entries>,
    rebuilds: AtomicU64,
    limits: RebuildLimits,
}

impl LostNodes {
    pub fn with_limits(limits: RebuildLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// How many times leaves were read to prove a lost node.
    pub fn rebuilds(&self) -> u64 {
        self.rebuilds.load(Ordering::Relaxed)
    }

    fn entries(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a node of `tree` is known to be lost.
    pub(crate) fn knows(&self, tree: &[u8]) -> bool {
        self.entries().trees.contains_key(tree)
    }
}

/// What the parent of a node, or the record of a root, says of it.
#[derive(Clone, Copy)]
struct Expected {
    hash: [u8; 32],
    leaves: Option<u64>,
}

/// One size read over a tree that lacks a node.
pub(crate) struct Recovery<'a> {
    store: &'a TreeStore,
    tree: Vec<u8>,
    memory: &'a LostNodes,
    bits: &'a [bool],
    met: RecoveredSize,
}

impl<'a> Recovery<'a> {
    /// The size under `bits` at `version`. `root` tells of the root when the
    /// store does not hold it, given whether its read failed. Only a leaf
    /// value that cannot be read is an error, except in an execution
    /// overlay: any failed read there already discards its branch, so it is
    /// returned at once and the frame runs again on the database itself.
    pub(crate) fn size(
        store: &'a TreeStore,
        tree: Vec<u8>,
        memory: &'a LostNodes,
        version: Version,
        bits: &'a [bool],
        root: &dyn Fn(bool) -> LostRoot,
    ) -> Result<RecoveredSize> {
        let mut read = Self {
            store,
            tree,
            memory,
            bits,
            met: RecoveredSize::default(),
        };
        let key = NodeKey::new(version, NibblePath::new(vec![]));
        let (size, _) = match read.node(&key)? {
            Ok(Some(node)) => read.held(&key, node)?,
            lost => {
                let unreadable = lost.err();
                let known = match root(unreadable.is_some()) {
                    LostRoot::Empty => return Ok(read.met),
                    LostRoot::Recorded(hash) => Ok(Some(Expected { hash, leaves: None })),
                    LostRoot::Unrecorded => Ok(None),
                    LostRoot::Unread(error) => Err(error),
                };
                (read.lost(&key, known, unreadable)?, false)
            }
        };
        // A size the store could not read whole has always counted as
        // nothing, where a missing node only left out its own part.
        let unread = |node: &LostNode| node.unreadable.is_some() && node.found.is_err();
        read.met.size = if read.met.lost.iter().any(unread) {
            0
        } else {
            size
        };
        Ok(read.met)
    }

    /// The node at `key`: `Ok(None)` when the store has none, `Err` when its
    /// row cannot be read. A row that failed before is not read again: in an
    /// overlay that alone would discard the branch.
    fn node(&self, key: &NodeKey) -> Result<Result<Option<Node>, String>> {
        if self.memory.entries().unreadable.contains(&self.place(key)) {
            return Ok(Err("an earlier read of it failed".into()));
        }
        match self.store.get_node_option(key) {
            Err(error) if self.store.in_overlay() => Err(error),
            read => Ok(read.map_err(|error| format!("{error:#}"))),
        }
    }

    /// The part of the node at `key` that is under the asked bits, and
    /// whether the store held all of it.
    fn child(&mut self, key: &NodeKey, expected: Expected) -> Result<(u128, bool)> {
        if self.whole(key) {
            match self.store.get_size_sum(key) {
                Ok(Some(size)) => return Ok((size, true)),
                Err(error) if self.store.in_overlay() => return Err(error),
                // A memo that cannot be read is only a sum to make again.
                Ok(None) | Err(_) => {}
            }
        }
        match self.node(key)? {
            Ok(Some(node)) => self.held(key, node),
            lost => Ok((self.lost(key, Ok(Some(expected)), lost.err())?, false)),
        }
    }

    fn held(&mut self, key: &NodeKey, node: Node) -> Result<(u128, bool)> {
        let (size, complete) = match node {
            Node::Null => (0, true),
            Node::Leaf(leaf) if leaf_count_if_under(&leaf, self.bits) == 0 => return Ok((0, true)),
            Node::Leaf(leaf) => {
                let (size, own) = stored_leaf_size(self.store, key.version(), &leaf)?;
                if !own && self.met.value_gap.is_none() {
                    self.met.value_gap = Some(TreeGap::at(MissingPart::Value, key));
                }
                (size, own)
            }
            Node::Internal(node) => {
                let wanted = self.bits.get(path_len(key)..).unwrap_or_default();
                let (mut size, mut complete) = (0u128, true);
                for (nibble, child) in node.children_sorted() {
                    let bits = nibble_bits(nibble.as_usize());
                    if wanted.iter().zip(bits).any(|(want, bit)| *want != bit) {
                        continue;
                    }
                    let expected = Expected {
                        hash: child.hash,
                        leaves: Some(child.leaf_count() as u64),
                    };
                    let key = key.gen_child_node_key(child.version, nibble);
                    let (part, held) = self.child(&key, expected)?;
                    size = size.saturating_add(part);
                    complete &= held;
                }
                (size, complete)
            }
        };
        if complete && self.whole(key) {
            let kept = self.store.put_size_sum(key, size);
            if self.store.in_overlay() {
                kept?;
            }
        }
        Ok((size, complete))
    }

    /// Whether all of the node at `key` is under the asked bits, by its place.
    fn whole(&self, key: &NodeKey) -> bool {
        path_len(key) >= self.bits.len()
    }

    fn place(&self, node: &NodeKey) -> Place {
        Place {
            tree: self.tree.clone(),
            generation: tree_generation(),
            node: node.clone(),
        }
    }

    /// The size of the part of a lost node that is under the asked bits, by
    /// its leaves when they are proven, else nothing. `known` is what is
    /// recorded of the node, or why that could not be read.
    fn lost(
        &mut self,
        node: &NodeKey,
        known: Result<Option<Expected>, String>,
        unreadable: Option<String>,
    ) -> Result<u128> {
        let (size, found) = match known {
            Ok(expected) => self.proven(node, expected, unreadable.is_some())?,
            Err(error) => (0, Err(format!("the root's record cannot be read: {error}"))),
        };
        let missing = if path_len(node) == 0 {
            MissingPart::Root
        } else {
            MissingPart::Node
        };
        self.met.lost.push(LostNode {
            gap: TreeGap::at(missing, node),
            unreadable,
            found,
        });
        Ok(size)
    }

    fn proven(
        &self,
        node: &NodeKey,
        expected: Option<Expected>,
        unreadable: bool,
    ) -> Result<(u128, Result<Proven, String>)> {
        let place = self.place(node);
        let key = |below: &[bool]| LostKey {
            place: place.clone(),
            hash: expected.map(|expected| expected.hash),
            below: below.to_vec(),
        };
        // The table that holds the asked bits starts at `below`.
        let asked = self.bits.get(path_len(node)..).unwrap_or_default();
        let (below, asked) =
            asked.split_at(asked.len().saturating_sub(1) / TABLE_BITS * TABLE_BITS);
        {
            let mut entries = self.memory.entries();
            for start in [&[][..], below] {
                let Some(entry) = entries.by_key.get(&key(start)).cloned() else {
                    continue;
                };
                if unreadable {
                    entries.unreadable.insert(place.clone());
                }
                if entry.found.is_err() {
                    return Ok((0, entry.found.clone()));
                }
                if start == below {
                    return Ok((entry.sums.under(asked), entry.found.clone()));
                }
            }
        }
        let mut path = path_bits(node);
        let (found, leaves) = self.rebuild(node, expected, &path)?;
        let mut sums = Sums::of(&leaves, path.len());
        let mut entries = self.memory.entries();
        if unreadable {
            entries.unreadable.insert(place.clone());
        }
        if !below.is_empty() && found.is_ok() {
            entries.insert(
                key(&[]),
                Arc::new(Remembered {
                    found: found.clone(),
                    sums,
                }),
            );
            path.extend_from_slice(below);
            let (first, last) = key_range_under(&path);
            let from = leaves.partition_point(|(key, _)| key.0 < first);
            let to = leaves.partition_point(|(key, _)| key.0 <= last);
            sums = Sums::of(&leaves[from..to], path.len());
        }
        let size = sums.under(asked);
        let start = if found.is_ok() { below } else { &[] };
        entries.insert(
            key(start),
            Arc::new(Remembered {
                found: found.clone(),
                sums,
            }),
        );
        Ok((size, found))
    }

    /// Read the leaves under `node` as of its version and check them against
    /// what is recorded of it. None are returned unless they match.
    fn rebuild(
        &self,
        node: &NodeKey,
        expected: Option<Expected>,
        path: &[bool],
    ) -> Result<(Result<Proven, String>, Leaves)> {
        let Some(expected) = expected else {
            let why = "this node has no record of the root of that version";
            return Ok((Err(why.into()), Vec::new()));
        };
        self.memory.rebuilds.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        let limits = &self.memory.limits;
        let (first, last) = key_range_under(path);
        let Sweep { leaves, more, rows } =
            self.store
                .sweep_leaves(node.version(), &first, &last, None, limits)?;
        let count = leaves.len() as u64;
        let why = if more {
            Some(format!(
                "its leaves pass the limit of one rebuild ({} stored rows, {} leaves, {} bytes) \
                 after {rows} rows and {count} leaves",
                limits.rows, limits.leaves, limits.bytes,
            ))
        } else {
            match listed_subtree_root(&leaves, path) {
                Err(error) => Some(format!("{error:#}")),
                Ok(_) if count == 0 && expected.hash == PLACEHOLDER => None,
                Ok(root) if root != expected.hash => {
                    Some(format!("its {count} leaves give another hash"))
                }
                Ok(_) => expected
                    .leaves
                    .filter(|recorded| *recorded != count)
                    .map(|recorded| format!("its parent counts {recorded} leaves, not {count}")),
            }
        };
        Ok(match why {
            Some(why) => (Err(why), Vec::new()),
            None => {
                let elapsed_ms = started.elapsed().as_millis() as u64;
                let proven = Proven {
                    leaves: count,
                    rows,
                    elapsed_ms,
                };
                (Ok(proven), leaves)
            }
        })
    }
}

/// How many bits of a key `node`'s path fixes.
fn path_len(node: &NodeKey) -> usize {
    node.nibble_path().num_nibbles() * 4
}

fn nibble_bits(nibble: usize) -> [bool; 4] {
    [8, 4, 2, 1].map(|bit| nibble & bit != 0)
}

fn path_bits(node: &NodeKey) -> Vec<bool> {
    node.nibble_path()
        .nibbles()
        .flat_map(|nibble| nibble_bits(nibble.as_usize()))
        .collect()
}

#[cfg(test)]
#[path = "lost_nodes_tests.rs"]
mod tests;
