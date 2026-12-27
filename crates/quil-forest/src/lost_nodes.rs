//! Subtree sizes over tree nodes the store lost or cannot read.
//!
//! A leaf's value is stored apart from the tree's nodes, so it outlives them.
//! A lost node's leaves are read back from the values, and count only when
//! they rebuild the hash its parent (for a root, a record of the root) holds.
//! No peer is asked, and nothing is written: the store still lacks the node.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use anyhow::Result;
use jmt::storage::{NibblePath, Node, NodeKey, TreeReader};
use jmt::{KeyHash, Version};

use crate::forest::{leaf_count_if_under, tree_generation, MissingPart, TreeGap, TreeStore};
use crate::store::{stored_leaf_size, SizeIndex, Sweep};
use crate::sync::{key_range_under, listed_subtree_root, PLACEHOLDER};

/// The most one rebuild reads: past any of these its leaves count as not
/// verified, and the reason names the limit. And how soon it is made again
/// for a stored size after a leaf failed to read.
#[derive(Clone, Copy, Debug)]
pub struct RebuildLimits {
    /// Stored value rows, every retained version of a key counted. A row
    /// costs an execution overlay about two operations, so one rebuild takes
    /// at most two thirds of the 200 million an overlay has by default.
    pub rows: u64,
    pub leaves: usize,
    /// Bytes of the values held at once.
    pub bytes: usize,
    /// The wait after the first failure. Each further one doubles it, up to
    /// [`LONGEST_WAIT`].
    pub unread_wait: Duration,
}

impl Default for RebuildLimits {
    fn default() -> Self {
        Self {
            rows: 64_000_000,
            leaves: 8_000_000,
            bytes: 1 << 30,
            unread_wait: Duration::from_secs(10),
        }
    }
}

/// The longest wait between two rebuilds whose leaves failed to read.
const LONGEST_WAIT: Duration = Duration::from_secs(320);

/// Lost nodes remembered; the oldest go first.
const MAX_ENTRIES: usize = 16_384;
/// Subtree sums remembered over all of them, at 32 bytes each.
const MAX_SUMS: usize = 1 << 20;
/// Levels, in bits, one table of sums covers below its top.
const TABLE_BITS: usize = 12;
/// Roots whose record is remembered.
const MAX_ROOTS: usize = 1_024;
/// The longest a record that could not be read is not looked for again while
/// no further frame is asked for: finding one reads every record of its tree.
const RECORD_WAIT: Duration = Duration::from_secs(10);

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

/// What a size read goes by where the store lacks a node.
#[derive(Clone, Copy)]
pub struct LostParts<'a> {
    pub memory: &'a LostNodes,
    /// The last frame whose sizes are known, if any: a record that could not
    /// be read is looked for again once it moves on.
    pub frame: Option<u64>,
    /// Tells of the root when the store does not hold it, given whether its
    /// read failed.
    pub root: &'a dyn Fn(bool) -> LostRoot,
    /// The sizes are stored and paid by, so where nothing proves a missing
    /// node they must be those of a plain read ([`crate::Forest::app_subtree_size`]):
    /// the size of a subtree whose own node is missing is nothing, also when a
    /// sum of it is memoized, and leaves that cannot be read are not read again
    /// for a while: the caller must not store the size without them. Otherwise such a sum counts, and such leaves
    /// are an error, which can stop the node: it is never a remembered one,
    /// the leaves are read again each time, and so is a root's record.
    pub stored: bool,
}

/// One lost or unreadable node a size read met.
#[derive(Clone, Debug)]
pub struct LostNode {
    pub gap: TreeGap,
    /// The read error; `None` when the store has no such node.
    pub unreadable: Option<String>,
    /// Its leaves and the cost of the rebuild that proved them, or why they
    /// are not proven. An unproven missing node counts as nothing.
    pub found: Result<Proven, Unproven>,
}

/// Why a lost node's leaves are not counted.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unproven {
    /// The leaves were all read, and are not the ones the node was over.
    #[error("{0}")]
    Mismatch(String),
    /// The leaves were not all read, so nothing is known of them.
    #[error("{0}")]
    Limit(String),
    /// A leaf cannot be read now.
    #[error("its leaves cannot be read: {0}")]
    LeavesUnread(String),
    /// Nothing tells which hash the leaves of a lost root should give.
    #[error("this node has no record of the root of that version")]
    NoRecord,
    /// What tells it cannot be read now.
    #[error("the root's record cannot be read: {0}")]
    RecordUnread(String),
}

/// Leaves with their sizes, in key order.
type Leaves = Vec<(KeyHash, u128)>;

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
    /// The leaves it sums; `None` where the store held the whole subtree, as
    /// the tree's own count is right then.
    pub leaves: Option<u64>,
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
    found: Result<Proven, Unproven>,
    sums: Sums,
    /// When the leaves of an [`Unproven::LeavesUnread`] failed to read, and
    /// how long they are not read again for a stored size.
    unread: Option<(Instant, Duration)>,
}

impl Remembered {
    /// Whether it answers a read of sizes that are `stored` or not
    /// ([`LostParts::stored`]).
    fn holds(&self, stored: bool) -> bool {
        self.unread
            .is_none_or(|(read, wait)| stored && read.elapsed() < wait)
    }
}

/// The wait after leaves failed to read once more, given the last one.
fn next_wait(first: Duration, last: Option<Duration>) -> Duration {
    last.map_or(first, |last| {
        last.saturating_mul(2).min(LONGEST_WAIT.max(first))
    })
}

/// The leaves under each non-empty subtree up to [`TABLE_BITS`] below a top:
/// `(1 << depth | the bits below the top, their number, their size)`, sorted.
#[derive(Default)]
struct Sums(Vec<(u32, u32, u128)>);

impl Sums {
    /// Over `leaves`, all under the same first `top` bits.
    fn of(leaves: &[(KeyHash, u128)], top: usize) -> Self {
        let depth = TABLE_BITS.min(256 - top.min(256));
        let mut level = vec![(0u32, 0u128); 1 << depth];
        for (key, size) in leaves {
            let slot = (top..top + depth).fold(0, |slot, i| slot * 2 + usize::from(bit(key, i)));
            level[slot].0 = level[slot].0.saturating_add(1);
            level[slot].1 = level[slot].1.saturating_add(*size);
        }
        let mut sums = Vec::new();
        loop {
            let first = level.len();
            let held = level.iter().enumerate().filter(|(_, sum)| sum.0 != 0);
            sums.extend(held.map(|(slot, sum)| ((first + slot) as u32, sum.0, sum.1)));
            if first == 1 {
                break;
            }
            level = level
                .chunks_exact(2)
                .map(|pair| {
                    (
                        pair[0].0.saturating_add(pair[1].0),
                        pair[0].1.saturating_add(pair[1].1),
                    )
                })
                .collect();
        }
        sums.sort_unstable_by_key(|(slot, ..)| *slot);
        sums.shrink_to_fit();
        Self(sums)
    }

    /// The number and the size of the leaves under `bits`.
    fn under(&self, bits: &[bool]) -> (u64, u128) {
        let slot = bits
            .iter()
            .fold(1, |slot: u32, bit| slot * 2 + u32::from(*bit));
        self.0
            .binary_search_by_key(&slot, |(slot, ..)| *slot)
            .map_or((0, 0), |at| (self.0[at].1.into(), self.0[at].2))
    }
}

/// Bit `i` of `key`, most significant first.
fn bit(key: &KeyHash, i: usize) -> bool {
    key.0[i / 8] & (0x80 >> (i % 8)) != 0
}

/// A remembered node.
#[derive(Clone, Copy, Default)]
struct Met {
    /// Its row failed to read.
    unread: bool,
    /// Something was concluded without its leaves.
    unproven: bool,
}

/// What a record said of a lost root, and in which frame and when.
type RootRead = (LostRoot, Option<u64>, Instant);

#[derive(Default)]
struct Entries {
    by_key: HashMap<LostKey, Arc<Remembered>>,
    order: VecDeque<LostKey>,
    places: HashMap<Place, Met>,
    roots: HashMap<Place, RootRead>,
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
            if !self.order.iter().any(|key| key.place == oldest.place) {
                self.places.remove(&oldest.place);
            }
            self.remove(&oldest);
        }
    }

    /// Remove one entry that is out of `order`.
    fn remove(&mut self, key: &LostKey) {
        if let Some(old) = self.by_key.remove(key) {
            self.sums -= old.sums.0.len();
        }
        if let Some(count) = self.trees.get_mut(&key.place.tree) {
            *count -= 1;
            if *count == 0 {
                self.trees.remove(&key.place.tree);
            }
        }
    }

    /// The node at `place` was answered for without its row.
    fn meet(&mut self, place: &Place, unread: bool, unproven: bool) {
        let met = self.places.entry(place.clone()).or_default();
        met.unread = unread;
        met.unproven |= unproven;
    }

    /// The node at `place` reads: what was concluded without its leaves is
    /// void. What its leaves proved stays true, and answers if it goes again.
    fn found_again(&mut self, place: &Place) {
        if let Some((LostRoot::Unrecorded | LostRoot::Unread(_), ..)) = self.roots.get(place) {
            self.roots.remove(place);
        }
        let mut proven = false;
        let order = std::mem::take(&mut self.order);
        for key in order {
            if key.place == *place {
                if self
                    .by_key
                    .get(&key)
                    .is_some_and(|entry| entry.found.is_err())
                {
                    self.remove(&key);
                    continue;
                }
                proven = true;
            }
            self.order.push_back(key);
        }
        if proven {
            self.places.entry(place.clone()).or_default().unproven = false;
        } else {
            self.places.remove(place);
        }
    }
}

/// The lost nodes met so far and what their leaves proved, in memory only. A
/// proof reads every value under the node, so each is made once; a failed one
/// is kept too, until the node itself reads again, or, when a leaf or the
/// record of a root failed to read, for a while and for stored sizes only. A state and its execution
/// branches share one: what one frame paid for answers the next.
pub struct LostNodes {
    entries: Mutex<Entries>,
    rebuilds: AtomicU64,
    limits: RebuildLimits,
    record_wait: Duration,
}

impl Default for LostNodes {
    fn default() -> Self {
        Self {
            entries: Mutex::default(),
            rebuilds: AtomicU64::new(0),
            limits: RebuildLimits::default(),
            record_wait: RECORD_WAIT,
        }
    }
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

    /// What the records say of the lost root at `place`. `look` reads all
    /// that its tree has, so its answer is kept. A failure answers `stored`
    /// sizes only ([`LostParts::stored`]), for the rest of its `frame` and at
    /// most [`RECORD_WAIT`], as a frame that waits for the answer does not
    /// end; and it is not kept at all from an execution overlay, where the
    /// read may have failed by the overlay's own limits.
    fn root(
        &self,
        place: Place,
        stored: bool,
        in_overlay: bool,
        frame: Option<u64>,
        look: impl FnOnce() -> LostRoot,
    ) -> LostRoot {
        if let Some((root, asked, read)) = self.entries().roots.get(&place) {
            let same_frame = frame.is_some() && *asked == frame;
            if !matches!(root, LostRoot::Unread(_))
                || (stored && same_frame && read.elapsed() < self.record_wait)
            {
                return root.clone();
            }
        }
        let root = look();
        let kept = match root {
            LostRoot::Empty => false,
            LostRoot::Unread(_) => !in_overlay && frame.is_some(),
            LostRoot::Recorded(_) | LostRoot::Unrecorded => true,
        };
        if kept {
            let mut entries = self.entries();
            if entries.roots.len() >= MAX_ROOTS {
                entries.roots.clear();
            }
            entries
                .roots
                .insert(place, (root.clone(), frame, Instant::now()));
        }
        root
    }
}

/// What the parent of a node, or the record of a root, says of it.
#[derive(Clone, Copy)]
struct Expected {
    hash: [u8; 32],
    leaves: Option<u64>,
}

/// The leaves of a subtree a read counted, and whether the store held all of
/// it.
#[derive(Clone, Copy)]
struct Part {
    leaves: u64,
    size: u128,
    held: bool,
}

/// The lost node proven last, with its leaves.
struct Rebuilt {
    node: NodeKey,
    proven: Proven,
    leaves: Leaves,
}

/// Size reads over one version of a tree that lacks a node.
pub(crate) struct Recovery<'a> {
    store: &'a TreeStore,
    tree: Vec<u8>,
    parts: &'a LostParts<'a>,
    version: Version,
    bits: &'a [bool],
    met: RecoveredSize,
    /// What the records say of its root, once asked.
    root: Option<LostRoot>,
    /// Kept, so that subtrees read in the order of their bits take one rebuild
    /// for each lost node, however many tables of sums they are in.
    rebuilt: Option<Rebuilt>,
}

impl<'a> Recovery<'a> {
    pub(crate) fn new(
        store: &'a TreeStore,
        tree: Vec<u8>,
        parts: &'a LostParts<'a>,
        version: Version,
    ) -> Self {
        Self {
            store,
            tree,
            parts,
            version,
            bits: &[],
            met: RecoveredSize::default(),
            root: None,
            rebuilt: None,
        }
    }

    /// The size under `bits`. Only a leaf value that cannot be read is an
    /// error ([`LostParts::stored`] tells when not), except in an execution
    /// overlay: any failed read there already discards its branch, so it is
    /// returned at once and the frame runs again on the database itself.
    pub(crate) fn size(&mut self, bits: &'a [bool]) -> Result<RecoveredSize> {
        self.bits = bits;
        self.met = RecoveredSize::default();
        let key = NodeKey::new(self.version, NibblePath::new(vec![]));
        let part = match self.node(&key)? {
            Ok(Some(node)) => self.held(&key, node)?,
            lost => {
                let unreadable = lost.err();
                let known = match self.lost_root(&key, unreadable.is_some()) {
                    LostRoot::Empty => {
                        return Ok(RecoveredSize {
                            leaves: Some(0),
                            ..RecoveredSize::default()
                        })
                    }
                    LostRoot::Recorded(hash) => Ok(Some(Expected { hash, leaves: None })),
                    LostRoot::Unrecorded => Ok(None),
                    LostRoot::Unread(error) => Err(error),
                };
                self.lost(&key, known, unreadable)?
            }
        };
        // A size the store could not read whole has always counted as
        // nothing, where a missing node only left out its own part.
        let unread = |node: &LostNode| node.unreadable.is_some() && node.found.is_err();
        let mut met = std::mem::take(&mut self.met);
        if !met.lost.iter().any(unread) {
            met.size = part.size;
        }
        met.leaves = Some(part.leaves);
        Ok(met)
    }

    fn lost_root(&mut self, key: &NodeKey, unreadable: bool) -> LostRoot {
        if let Some(root) = &self.root {
            return root.clone();
        }
        let root = self.parts.memory.root(
            self.place(key),
            self.parts.stored,
            self.store.in_overlay(),
            self.parts.frame,
            || (self.parts.root)(unreadable),
        );
        self.root = Some(root.clone());
        root
    }

    /// The node at `key`: `Ok(None)` when the store has none, `Err` when its
    /// row cannot be read. A row that failed before is first tried apart: in
    /// an overlay one failed read would discard the branch.
    fn node(&self, key: &NodeKey) -> Result<Result<Option<Node>, String>> {
        let place = self.place(key);
        let met = self.parts.memory.entries().places.get(&place).copied();
        if met.is_some_and(|met| met.unread) {
            if let Err(error) = self.store.probe_node(key) {
                return Ok(Err(format!("{error:#}")));
            }
        }
        match self.store.get_node_option(key) {
            Err(error) if self.store.in_overlay() => Err(error),
            Ok(Some(node)) => {
                if met.is_some_and(|met| met.unproven) {
                    self.parts.memory.entries().found_again(&place);
                }
                Ok(Ok(Some(node)))
            }
            read => Ok(read.map_err(|error| format!("{error:#}"))),
        }
    }

    /// The part of the node at `key` that is under the asked bits.
    fn child(&mut self, key: &NodeKey, expected: Expected) -> Result<Part> {
        let boundary = path_len(key) == self.bits.len();
        if self.whole(key) && !(self.parts.stored && boundary) {
            if let Some(size) = self.memoized(key)? {
                return Ok(Part {
                    leaves: expected.leaves.unwrap_or_default(),
                    size,
                    held: true,
                });
            }
        }
        match self.node(key)? {
            Ok(Some(node)) => self.held(key, node),
            lost => self.lost(key, Ok(Some(expected)), lost.err()),
        }
    }

    fn memoized(&self, key: &NodeKey) -> Result<Option<u128>> {
        match self.store.get_size_sum(key) {
            Err(error) if self.store.in_overlay() => Err(error),
            // A memo that cannot be read is only a sum to make again.
            sum => Ok(sum.unwrap_or_default()),
        }
    }

    fn held(&mut self, key: &NodeKey, node: Node) -> Result<Part> {
        let empty = Part {
            leaves: 0,
            size: 0,
            held: true,
        };
        if self.parts.stored {
            // A plain read takes the sum of the node it ends at.
            let ends = match &node {
                Node::Null => None,
                Node::Leaf(leaf) => Some(1).filter(|_| leaf_count_if_under(leaf, self.bits) == 1),
                Node::Internal(node) => {
                    Some(node.leaf_count() as u64).filter(|_| path_len(key) == self.bits.len())
                }
            };
            if let Some(leaves) = ends {
                if let Some(size) = self.memoized(key)? {
                    return Ok(Part {
                        leaves,
                        size,
                        held: true,
                    });
                }
            }
        }
        let part = match node {
            Node::Null => empty,
            Node::Leaf(leaf) if leaf_count_if_under(&leaf, self.bits) == 0 => return Ok(empty),
            Node::Leaf(leaf) => {
                let (size, own) = stored_leaf_size(self.store, key.version(), &leaf)?;
                if !own && self.met.value_gap.is_none() {
                    self.met.value_gap = Some(TreeGap::at(MissingPart::Value, key));
                }
                Part {
                    leaves: 1,
                    size,
                    held: own,
                }
            }
            Node::Internal(node) => {
                let wanted = self.bits.get(path_len(key)..).unwrap_or_default();
                let mut sum = empty;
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
                    let part = self.child(&key, expected)?;
                    sum.leaves += part.leaves;
                    sum.size = sum.size.saturating_add(part.size);
                    sum.held &= part.held;
                }
                sum
            }
        };
        if part.held && self.whole(key) {
            let kept = self.store.put_size_sum(key, part.size);
            if self.store.in_overlay() {
                kept?;
            }
        }
        Ok(part)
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

    /// The leaves of the part of a lost node that is under the asked bits, by
    /// its leaves when they are proven, else nothing. `known` is what is
    /// recorded of the node, or why that could not be read.
    fn lost(
        &mut self,
        node: &NodeKey,
        known: Result<Option<Expected>, String>,
        unreadable: Option<String>,
    ) -> Result<Part> {
        let ((leaves, size), found) = match known {
            Ok(expected) => self.proven(node, expected, unreadable.is_some())?,
            Err(error) => ((0, 0), Err(Unproven::RecordUnread(error))),
        };
        if let (false, Err(why @ Unproven::LeavesUnread(_))) = (self.parts.stored, &found) {
            return Err(why.clone().into());
        }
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
        Ok(Part {
            leaves,
            size,
            held: false,
        })
    }

    /// The number and the size of the leaves of a lost `node` under the asked
    /// bits, and what proves them.
    fn proven(
        &mut self,
        node: &NodeKey,
        expected: Option<Expected>,
        unreadable: bool,
    ) -> Result<((u64, u128), Result<Proven, Unproven>)> {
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
        let mut last_wait = None;
        {
            let mut entries = self.parts.memory.entries();
            for start in [&[][..], below] {
                let Some(entry) = entries.by_key.get(&key(start)).cloned() else {
                    continue;
                };
                if !entry.holds(self.parts.stored) {
                    last_wait = entry.unread.map(|(_, wait)| wait);
                    break;
                }
                entries.meet(&place, unreadable, entry.found.is_err());
                if entry.found.is_err() {
                    return Ok(((0, 0), entry.found.clone()));
                }
                if start == below {
                    return Ok((entry.sums.under(asked), entry.found.clone()));
                }
            }
        }
        let path = path_bits(node);
        if !matches!(&self.rebuilt, Some(last) if last.node == *node) {
            self.rebuilt = None;
            match self.rebuild(node, expected, &path)? {
                Ok((proven, leaves)) => {
                    self.rebuilt = Some(Rebuilt {
                        node: node.clone(),
                        proven,
                        leaves,
                    });
                }
                Err(why) => {
                    let first = self.parts.memory.limits.unread_wait;
                    let unread = matches!(why, Unproven::LeavesUnread(_))
                        .then(|| (Instant::now(), next_wait(first, last_wait)));
                    let mut entries = self.parts.memory.entries();
                    entries.insert(
                        key(&[]),
                        Arc::new(Remembered {
                            found: Err(why.clone()),
                            sums: Sums::default(),
                            unread,
                        }),
                    );
                    entries.meet(&place, unreadable, true);
                    return Ok(((0, 0), Err(why)));
                }
            }
        }
        let Some(Rebuilt { proven, leaves, .. }) = &self.rebuilt else {
            anyhow::bail!("a proven node without its leaves");
        };
        let table = |start: &[bool]| {
            let path = [&path[..], start].concat();
            let (first, last) = key_range_under(&path);
            let from = leaves.partition_point(|(key, _)| key.0 < first);
            let to = leaves.partition_point(|(key, _)| key.0 <= last);
            Arc::new(Remembered {
                found: Ok(*proven),
                sums: Sums::of(&leaves[from..to], path.len()),
                unread: None,
            })
        };
        let asked_table = table(below);
        let under = asked_table.sums.under(asked);
        let own_key = key(&[]);
        let own_known = below.is_empty()
            || (self.parts.memory.entries().by_key.get(&own_key))
                .is_some_and(|entry| entry.found.is_ok());
        let own_table = (!own_known).then(|| table(&[]));
        let mut entries = self.parts.memory.entries();
        if let Some(own_table) = own_table {
            entries.insert(own_key, own_table);
        }
        entries.insert(key(below), asked_table);
        entries.meet(&place, unreadable, false);
        Ok((under, Ok(*proven)))
    }

    /// Read the leaves under `node` as of its version and check them against
    /// what is recorded of it.
    fn rebuild(
        &self,
        node: &NodeKey,
        expected: Option<Expected>,
        path: &[bool],
    ) -> Result<Result<(Proven, Leaves), Unproven>> {
        let Some(expected) = expected else {
            return Ok(Err(Unproven::NoRecord));
        };
        self.parts.memory.rebuilds.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        let limits = &self.parts.memory.limits;
        let (first, last) = key_range_under(path);
        let swept = self
            .store
            .sweep_leaves(node.version(), &first, &last, None, limits);
        let Sweep { leaves, more, rows } = match swept {
            Err(error) if !self.store.in_overlay() => {
                return Ok(Err(Unproven::LeavesUnread(format!("{error:#}"))))
            }
            swept => swept?,
        };
        let count = leaves.len() as u64;
        let why = if more {
            Some(Unproven::Limit(format!(
                "its leaves pass the limit of one rebuild ({} stored rows, {} leaves, {} bytes) \
                 after {rows} rows and {count} leaves",
                limits.rows, limits.leaves, limits.bytes,
            )))
        } else {
            let other = match listed_subtree_root(&leaves, path) {
                Err(error) => Some(format!("{error:#}")),
                Ok(_) if count == 0 && expected.hash == PLACEHOLDER => None,
                Ok(root) if root != expected.hash => {
                    Some(format!("its {count} leaves give another hash"))
                }
                Ok(_) => expected
                    .leaves
                    .filter(|recorded| *recorded != count)
                    .map(|recorded| format!("its parent counts {recorded} leaves, not {count}")),
            };
            other.map(Unproven::Mismatch)
        };
        if let Some(why) = why {
            return Ok(Err(why));
        }
        let sized = leaves
            .into_iter()
            .map(|(key, value)| (key, crate::vertex_leaf_size(&value)))
            .collect();
        let proven = Proven {
            leaves: count,
            rows,
            elapsed_ms: started.elapsed().as_millis() as u64,
        };
        Ok(Ok((proven, sized)))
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
