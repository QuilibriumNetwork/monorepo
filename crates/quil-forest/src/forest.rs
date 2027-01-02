//! The forest driver: the 3-tier commit orchestration over the shared
//! RocksDB, plus the CRDT phase model for Level 3.
//!
//! Level 3 keeps four *phase* trees per shard (the CRDT's OR-set
//! adds/removes for vertices and hyperedges). Their four roots are exactly
//! the header `state_roots`, and they roll up — [`rollup_phase_roots`] — into
//! the single 32-byte commitment a shard contributes to its app's Level-2
//! [`ShardEntry`](crate::ShardEntry). Level 2 rolls into Level 1 the same way
//! (an app's L2 root is its [`AppEntry`](crate::AppEntry) leaf).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::Result;
use jmt::storage::{
    LeafNode, NibblePath, Node, NodeBatch, NodeKey, TreeReader, TreeUpdateBatch, TreeWriter,
};
use jmt::{KeyHash, OwnedValue, Sha256Jmt, ValueHash, Version};
use sha2::{Digest, Sha256};

use crate::commit_timing::{TimedReader, TreeCommitTiming};
use crate::lost_nodes::{LostParts, RebuildLimits, RecoveredSize, Recovery};
use crate::overlay::KvStore;
use crate::store::{stored_leaf_size, SizeIndex, Sweep};
use crate::{commit_pruning, ForestStore, MemTreeStore, RocksTreeStore, TreeId};

#[cfg(any(test, feature = "test-utils"))]
#[path = "forest_damage.rs"]
mod damage;

/// A per-tree store the forest opens on demand, over either RocksDB or an
/// in-memory backing. A concrete enum (not a trait object) so JMT's generic
/// `TreeReader`/`TreeWriter` bounds accept it directly.
pub enum TreeStore {
    Rocks(RocksTreeStore),
    Mem(Arc<MemTreeStore>),
}

/// Bumped whenever a tree is wiped or its head dropped. A rebuilt tree
/// reuses versions, so the same node key can then name different content;
/// caches of served nodes key their entries by this.
static TREE_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The current tree generation (see [`TREE_GENERATION`]).
pub fn tree_generation() -> u64 {
    TREE_GENERATION.load(std::sync::atomic::Ordering::Acquire)
}

impl TreeStore {
    /// Wipe this tree back to empty (all nodes/values/stale/preimages) with its
    /// head marker `head_key`, in one write. Used by the shard-scoped
    /// prover-tree reset; the next commit rebuilds from version 0.
    pub fn clear(&self, head_key: &[u8]) -> Result<()> {
        TREE_GENERATION.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        match self {
            TreeStore::Rocks(s) => s.clear(head_key),
            TreeStore::Mem(s) => {
                s.clear();
                Ok(())
            }
        }
    }

    /// See [`RocksTreeStore::leaves_between`].
    pub fn leaves_between(
        &self,
        version: Version,
        first: &[u8; 32],
        last: &[u8; 32],
        after: Option<&[u8; 32]>,
        max_leaves: usize,
        max_bytes: usize,
    ) -> Result<(Vec<(KeyHash, OwnedValue)>, bool)> {
        match self {
            TreeStore::Rocks(s) => {
                s.leaves_between(version, first, last, after, max_leaves, max_bytes)
            }
            TreeStore::Mem(s) => {
                s.leaves_between(version, first, last, after, max_leaves, max_bytes)
            }
        }
    }

    /// See [`RocksTreeStore::sweep_leaves`].
    pub(crate) fn sweep_leaves(
        &self,
        version: Version,
        first: &[u8; 32],
        last: &[u8; 32],
        after: Option<&[u8; 32]>,
        limits: &RebuildLimits,
    ) -> Result<Sweep> {
        match self {
            TreeStore::Rocks(s) => s.sweep_leaves(version, first, last, after, limits),
            TreeStore::Mem(s) => s.sweep_leaves(version, first, last, after, limits),
        }
    }

    /// Whether this store is an execution overlay.
    pub(crate) fn in_overlay(&self) -> bool {
        match self {
            TreeStore::Rocks(s) => s.in_overlay(),
            TreeStore::Mem(_) => false,
        }
    }

    /// See [`RocksTreeStore::probe_node`].
    pub(crate) fn probe_node(&self, node_key: &NodeKey) -> Result<()> {
        match self {
            TreeStore::Rocks(s) => s.probe_node(node_key),
            TreeStore::Mem(_) => Ok(()),
        }
    }
}

impl crate::BatchTreeReader for TreeStore {}

impl TreeReader for TreeStore {
    fn get_node_option(&self, node_key: &NodeKey) -> Result<Option<Node>> {
        match self {
            TreeStore::Rocks(s) => s.get_node_option(node_key),
            TreeStore::Mem(s) => s.get_node_option(node_key),
        }
    }
    fn get_value_option(
        &self,
        max_version: Version,
        key_hash: KeyHash,
    ) -> Result<Option<OwnedValue>> {
        match self {
            TreeStore::Rocks(s) => s.get_value_option(max_version, key_hash),
            TreeStore::Mem(s) => s.get_value_option(max_version, key_hash),
        }
    }
    fn get_rightmost_leaf(&self) -> Result<Option<(NodeKey, LeafNode)>> {
        match self {
            TreeStore::Rocks(s) => s.get_rightmost_leaf(),
            TreeStore::Mem(s) => s.get_rightmost_leaf(),
        }
    }
}

/// Read a proposed tree update without publishing it to either storage backend.
struct UpdatedTree<'a> {
    base: &'a TreeStore,
    batch: &'a NodeBatch,
}

/// A sync update that has not changed either backend. Persist `puts()` with
/// its readable blobs, then publish the memory backend after that commit.
pub struct StagedForestSync {
    root: [u8; 32],
    puts: Vec<(Vec<u8>, Vec<u8>)>,
    memory: Option<(Arc<MemTreeStore>, TreeUpdateBatch)>,
}

impl StagedForestSync {
    pub fn root(&self) -> [u8; 32] {
        self.root
    }
    pub fn puts(&self) -> &[(Vec<u8>, Vec<u8>)] {
        &self.puts
    }
    pub fn publish_memory(self) -> Result<()> {
        if let Some((store, batch)) = self.memory {
            store.apply_update(&batch)?;
        }
        Ok(())
    }
}

/// A staged sync's reconstructed subtree root differs from the root its
/// source authenticated. Both roots travel with the error, so the caller
/// can log them with the context only it holds.
#[derive(Debug, thiserror::Error)]
#[error("reconstructed subtree differs from the authenticated source")]
pub struct SubtreeRootMismatch {
    pub expected: [u8; 32],
    pub staged: [u8; 32],
}

impl SubtreeRootMismatch {
    /// `Err(Self)` when the reconstructed root differs from the expected.
    /// Which form an empty range's root takes depends on the siblings held
    /// here, not on the source.
    fn check(expected: [u8; 32], staged: [u8; 32]) -> Result<()> {
        if crate::subtree_proof::same_root(&expected, &staged) {
            return Ok(());
        }
        Err(Self { expected, staged }.into())
    }
}

impl crate::BatchTreeReader for UpdatedTree<'_> {}

impl TreeReader for UpdatedTree<'_> {
    fn get_node_option(&self, key: &NodeKey) -> Result<Option<Node>> {
        match self.batch.nodes().get(key) {
            Some(node) => Ok(Some(node.clone())),
            None => self.base.get_node_option(key),
        }
    }
    fn get_value_option(&self, _: Version, _: KeyHash) -> Result<Option<OwnedValue>> {
        anyhow::bail!("tree commitment preview does not read values")
    }
    fn get_rightmost_leaf(&self) -> Result<Option<(NodeKey, LeafNode)>> {
        anyhow::bail!("tree commitment preview does not enumerate leaves")
    }
}

impl TreeWriter for TreeStore {
    fn write_node_batch(&self, batch: &NodeBatch) -> Result<()> {
        match self {
            TreeStore::Rocks(s) => s.write_node_batch(batch),
            TreeStore::Mem(s) => s.write_node_batch(batch),
        }
    }
}

impl SizeIndex for TreeStore {
    fn get_size_sum(&self, node_key: &NodeKey) -> Result<Option<u128>> {
        match self {
            TreeStore::Rocks(s) => s.get_size_sum(node_key),
            TreeStore::Mem(s) => s.get_size_sum(node_key),
        }
    }
    fn put_size_sum(&self, node_key: &NodeKey, size: u128) -> Result<()> {
        match self {
            TreeStore::Rocks(s) => s.put_size_sum(node_key, size),
            TreeStore::Mem(s) => s.put_size_sum(node_key, size),
        }
    }
}

impl ForestStore for TreeStore {
    fn apply_update(&self, batch: &TreeUpdateBatch) -> Result<()> {
        match self {
            TreeStore::Rocks(s) => s.apply_update(batch),
            TreeStore::Mem(s) => s.apply_update(batch),
        }
    }
    fn prune(&self, min_readable_version: Version) -> Result<usize> {
        match self {
            TreeStore::Rocks(s) => s.prune(min_readable_version),
            TreeStore::Mem(s) => s.prune(min_readable_version),
        }
    }
}

/// The forest's storage backend.
#[derive(Clone)]
enum Backend {
    Rocks {
        db: KvStore,
        namespace: Vec<u8>,
    },
    /// In-memory: one [`MemTreeStore`] per tree-id prefix (tests/benches).
    Mem(Arc<Mutex<HashMap<Vec<u8>, Arc<MemTreeStore>>>>),
}

/// A CRDT phase. The four phases are independent Level-3 JMT trees per shard;
/// the discriminant is the on-disk tree-id tag (see
/// [`TreeId::shard_phase`](crate::TreeId::shard_phase)) and the index into a
/// shard's four roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Phase {
    VertexAdds = 0,
    VertexRemoves = 1,
    HyperedgeAdds = 2,
    HyperedgeRemoves = 3,
}

/// The four phases in canonical order — the order of a shard's `state_roots`
/// and the order [`rollup_phase_roots`] folds them.
pub const PHASES: [Phase; 4] = [
    Phase::VertexAdds,
    Phase::VertexRemoves,
    Phase::HyperedgeAdds,
    Phase::HyperedgeRemoves,
];

/// The byte that sets a tree's persisted head apart from the trees' keys.
pub(crate) const HEAD_MARK: u8 = 0xFE;
/// Marks the shard id under which a global tree's head is kept.
const GLOBAL_HEAD: &[u8] = b"__l1_global_head__";

/// A state of one forest's database, from which the heads written later can
/// be listed ([`Forest::heads_written_since`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadPoint {
    database: u64,
    namespace: Vec<u8>,
    sequence: u64,
}

/// Tree heads that were written or deleted.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WrittenHeads {
    /// Per shard id and index into [`PHASES`].
    pub phases: Vec<(Vec<u8>, usize)>,
    /// Per global tree index.
    pub globals: Vec<u8>,
}

impl WrittenHeads {
    /// From head keys, whose tree id follows the first `skip` bytes. `None`
    /// when one names no tree.
    fn parse(keys: &[Vec<u8>], skip: usize) -> Option<Self> {
        let mut heads = Self::default();
        for key in keys {
            // Level, id length, phase, shard id.
            let (&phase, shard) = key.get(skip + 2..)?.split_first()?;
            match shard.strip_prefix(GLOBAL_HEAD) {
                Some(&[index]) => heads.globals.push(index),
                _ => heads.phases.push((shard.to_vec(), usize::from(phase))),
            }
        }
        Some(heads)
    }
}

/// Domain separator for the shard rollup so a shard commitment can never
/// collide with a raw JMT root or another protocol's hash.
const SHARD_ROLLUP_DOMAIN: &[u8] = b"quil-forest:shard-rollup:v1";

/// Fold a shard's four phase roots into its single 32-byte commitment:
/// `SHA-256(domain || vertex_adds || vertex_removes || hyperedge_adds ||
/// hyperedge_removes)`. Deterministic and order-fixed by [`PHASES`].
pub fn rollup_phase_roots(phase_roots: &[[u8; 32]; 4]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SHARD_ROLLUP_DOMAIN);
    for r in phase_roots {
        h.update(r);
    }
    h.finalize().into()
}

/// MSB-first `bits` (1..=4 of them) → a nibble value 0..15. Used by
/// [`Forest::app_subtree_root`] to turn a shard's canonical bit-path into the
/// nibble to descend / the sub-nibble range to select.
fn bits_to_nibble(bits: &[bool]) -> u8 {
    let mut v = 0u8;
    for &b in bits {
        v = (v << 1) | (b as u8);
    }
    v
}

/// A single-leaf subtree's commitment for [`Forest::app_subtree_root`]: the
/// leaf hash iff the leaf's (raw-key) address carries `bit_path` as a leading
/// bit-prefix, else the all-zero placeholder (the leaf lives in a sibling
/// subtree). Mirrors `addr_has_bit_prefix` over the leaf's key bytes.
fn leaf_if_under(leaf: &LeafNode, bit_path: &[bool]) -> [u8; 32] {
    let key = leaf.key_hash().0;
    let under = bit_path.iter().enumerate().all(|(i, &want)| {
        let byte = i / 8;
        let bit = 7 - (i % 8);
        key.get(byte).map(|b| (b >> bit) & 1 == 1).unwrap_or(false) == want
    });
    if under {
        leaf.hash::<Sha256>()
    } else {
        [0u8; 32]
    }
}

/// Count counterpart of [`leaf_if_under`]: `1` iff the single leaf's address
/// carries `bit_path`, else `0`.
pub(crate) fn leaf_count_if_under(leaf: &LeafNode, bit_path: &[bool]) -> u64 {
    let key = leaf.key_hash().0;
    let under = bit_path.iter().enumerate().all(|(i, &want)| {
        let byte = i / 8;
        let bit = 7 - (i % 8);
        key.get(byte).map(|b| (b >> bit) & 1 == 1).unwrap_or(false) == want
    });
    under as u64
}

/// Leaf count of the subtree at `bit_path` within a shard/phase JMT at `version`,
/// read over ANY [`TreeReader`] — the local store OR a peer's tree via a
/// `RemoteTreeReader`. The generic engine behind [`Forest::app_subtree_leaf_count`]:
/// pass a remote reader to count an archive's subtree (the TRUE forest data
/// distribution) without a local copy. Descends nibble-by-nibble to the subtree
/// node and returns its native JMT leaf count (or a sub-nibble range for a
/// non-nibble-aligned bit_path). `0` for an empty/absent subtree.
pub fn subtree_leaf_count<R: TreeReader>(
    reader: &R,
    version: u64,
    bit_path: &[bool],
) -> Result<u64> {
    let mut cur_key = NodeKey::new(version, NibblePath::new(vec![]));
    let mut cur_node = match reader.get_node_option(&cur_key)? {
        Some(n) => n,
        None => return Ok(0),
    };
    if bit_path.is_empty() {
        return Ok(match cur_node {
            Node::Internal(int) => int.leaf_count() as u64,
            Node::Leaf(_) => 1,
            Node::Null => 0,
        });
    }
    let full = bit_path.len() / 4;
    let rem = bit_path.len() % 4;
    for i in 0..full {
        let nib_val = bits_to_nibble(&bit_path[i * 4..i * 4 + 4]);
        let int = match cur_node {
            Node::Leaf(leaf) => return Ok(leaf_count_if_under(&leaf, bit_path)),
            Node::Null => return Ok(0),
            Node::Internal(int) => int,
        };
        let child = int
            .children_sorted()
            .find(|(nibble, _)| nibble.as_usize() as u8 == nib_val)
            .map(|(nibble, c)| (nibble, c.version));
        let (nibble, cver) = match child {
            Some(x) => x,
            None => return Ok(0),
        };
        cur_key = cur_key.gen_child_node_key(cver, nibble);
        cur_node = match reader.get_node_option(&cur_key)? {
            Some(n) => n,
            None => return Ok(0),
        };
    }
    Ok(match cur_node {
        Node::Null => 0,
        Node::Leaf(leaf) => leaf_count_if_under(&leaf, bit_path),
        Node::Internal(int) => {
            if rem == 0 {
                int.leaf_count() as u64
            } else {
                let top = bits_to_nibble(&bit_path[full * 4..]);
                let width = 16u8 >> rem;
                let start = top << (4 - rem);
                int.subtree_leaf_count(start, width) as u64
            }
        }
    })
}

/// Summed leaf `size` under `node_key`, memoized into the [`SizeIndex`] side
/// column. Leaf → its own size (`vertex_leaf_size`); internal → Σ children
/// (recursing). A cold miss is O(subtree) and populates every node it visits;
/// once memoized it is O(1). Because the memo key is the version-stamped
/// [`NodeKey`] and JMT is copy-on-write, only freshly-rewritten nodes miss
/// after warm-up, so a post-insert read costs O(depth) — the rewritten path
/// plus already-cached siblings. A node or value the store does not hold
/// counts as nothing, a leaf's lost value as its key's older one if there is
/// one, and no sum over it is memoized.
pub fn node_size_sum<S: TreeReader + SizeIndex>(store: &S, node_key: &NodeKey) -> Result<u128> {
    Ok(node_size_sum_held(store, node_key)?.0)
}

/// What a tree names and the store does not hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingPart {
    /// The root of the version read.
    Root,
    /// A node its parent names.
    Node,
    /// The value of a leaf the tree holds. An older one may remain.
    Value,
}

/// The first part a size read missed: the read counted it as nothing, or a
/// value at its older size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeGap {
    pub missing: MissingPart,
    /// The version its node key names.
    pub version: u64,
    /// The way to it from the root, one hex digit a nibble.
    pub path: String,
}

impl TreeGap {
    pub(crate) fn at(missing: MissingPart, key: &NodeKey) -> Self {
        Self {
            missing,
            version: key.version(),
            path: key
                .nibble_path()
                .nibbles()
                .map(|nibble| format!("{nibble:x}"))
                .collect(),
        }
    }
}

/// [`node_size_sum`], and the first node or value under `node_key` the store
/// does not hold. A sum memoized earlier is trusted; only a complete one is
/// memoized.
pub(crate) fn node_size_sum_held<S: TreeReader + SizeIndex>(
    store: &S,
    node_key: &NodeKey,
) -> Result<(u128, Option<TreeGap>)> {
    if let Some(s) = store.get_size_sum(node_key)? {
        return Ok((s, None));
    }
    let Some(node) = store.get_node_option(node_key)? else {
        return Ok((0, Some(TreeGap::at(MissingPart::Node, node_key))));
    };
    let (s, gap) = match node {
        Node::Null => (0, None),
        Node::Leaf(leaf) => {
            let (size, own) = stored_leaf_size(store, node_key.version(), &leaf)?;
            let gap = (!own).then(|| TreeGap::at(MissingPart::Value, node_key));
            (size, gap)
        }
        Node::Internal(int) => {
            let (mut acc, mut first) = (0u128, None);
            for (nibble, child) in int.children_sorted() {
                let ck = node_key.gen_child_node_key(child.version, nibble);
                let (s, gap) = node_size_sum_held(store, &ck)?;
                acc = acc.saturating_add(s);
                first = first.or(gap);
            }
            (acc, first)
        }
    };
    if gap.is_none() {
        store.put_size_sum(node_key, s)?;
    }
    Ok((s, gap))
}

/// Summed leaf `size` under the subtree at `bit_path` in `version` — the
/// verkle-style per-shard size aggregate the reward/join basis needs, O(depth)
/// once warm. Size counterpart of [`subtree_leaf_count`]; mirrors its nibble
/// navigation, including the partial-nibble (non-4-bit-aligned) shard boundary.
/// Requires a writable [`SizeIndex`] store (it memoizes as it descends), so it
/// runs over the LOCAL forest store — not a `RemoteTreeReader`.
pub fn subtree_size<S: TreeReader + SizeIndex>(
    store: &S,
    version: u64,
    bit_path: &[bool],
) -> Result<u128> {
    Ok(subtree_size_with_gap(store, version, bit_path)?.0)
}

/// [`subtree_size`], and the first part of the subtree the store does not
/// hold, which that size counts as nothing or at an older size.
fn subtree_size_with_gap<S: TreeReader + SizeIndex>(
    store: &S,
    version: u64,
    bit_path: &[bool],
) -> Result<(u128, Option<TreeGap>)> {
    let mut cur_key = NodeKey::new(version, NibblePath::new(vec![]));
    let mut cur_node = match store.get_node_option(&cur_key)? {
        Some(n) => n,
        None => return Ok((0, Some(TreeGap::at(MissingPart::Root, &cur_key)))),
    };
    if bit_path.is_empty() {
        return node_size_sum_held(store, &cur_key);
    }
    let full = bit_path.len() / 4;
    let rem = bit_path.len() % 4;
    for i in 0..full {
        let nib_val = bits_to_nibble(&bit_path[i * 4..i * 4 + 4]);
        let int = match cur_node {
            Node::Leaf(leaf) => {
                return if leaf_count_if_under(&leaf, bit_path) == 1 {
                    node_size_sum_held(store, &cur_key)
                } else {
                    Ok((0, None))
                };
            }
            Node::Null => return Ok((0, None)),
            Node::Internal(int) => int,
        };
        let child = int
            .children_sorted()
            .find(|(nibble, _)| nibble.as_usize() as u8 == nib_val)
            .map(|(nibble, c)| (nibble, c.version));
        let (nibble, cver) = match child {
            Some(x) => x,
            None => return Ok((0, None)),
        };
        cur_key = cur_key.gen_child_node_key(cver, nibble);
        cur_node = match store.get_node_option(&cur_key)? {
            Some(n) => n,
            None => return Ok((0, Some(TreeGap::at(MissingPart::Node, &cur_key)))),
        };
    }
    Ok(match cur_node {
        Node::Null => (0, None),
        Node::Leaf(leaf) => {
            if leaf_count_if_under(&leaf, bit_path) == 1 {
                node_size_sum_held(store, &cur_key)?
            } else {
                (0, None)
            }
        }
        Node::Internal(int) => {
            if rem == 0 {
                node_size_sum_held(store, &cur_key)?
            } else {
                let top = bits_to_nibble(&bit_path[full * 4..]);
                let width = 16u8 >> rem;
                let start = top << (4 - rem);
                let (mut acc, mut first) = (0u128, None);
                for (nibble, child) in int.children_sorted() {
                    let n = nibble.as_usize() as u8;
                    if n >= start && n < start + width {
                        let ck = cur_key.gen_child_node_key(child.version, nibble);
                        let (size, gap) = node_size_sum_held(store, &ck)?;
                        acc = acc.saturating_add(size);
                        first = first.or(gap);
                    }
                }
                (acc, first)
            }
        }
    })
}

/// [`node_size_sum`], where a node or value the store does not hold is an
/// error instead of nothing. A sum memoized earlier is trusted; only a
/// complete one is memoized.
fn node_size_sum_checked<S: TreeReader + SizeIndex>(store: &S, node_key: &NodeKey) -> Result<u128> {
    if let Some(sum) = store.get_size_sum(node_key)? {
        return Ok(sum);
    }
    let sum = match referenced_node(store, node_key)? {
        Node::Null => 0,
        Node::Leaf(leaf) => {
            let (size, own) = stored_leaf_size(store, node_key.version(), &leaf)?;
            anyhow::ensure!(
                own,
                "no value for the leaf at version {}",
                node_key.version()
            );
            size
        }
        Node::Internal(int) => {
            let mut sum = 0u128;
            for (nibble, child) in int.children_sorted() {
                let child = node_key.gen_child_node_key(child.version, nibble);
                sum = sum.saturating_add(node_size_sum_checked(store, &child)?);
            }
            sum
        }
    };
    store.put_size_sum(node_key, sum)?;
    Ok(sum)
}

/// A node its parent names, so one the store must hold.
fn referenced_node<R: TreeReader>(reader: &R, key: &NodeKey) -> Result<Node> {
    reader.get_node_option(key)?.ok_or_else(|| {
        anyhow::anyhow!(
            "the tree names a node the store does not hold: version {}, depth {}",
            key.version(),
            key.nibble_path().num_nibbles()
        )
    })
}

/// The deepest node on the way to `bit_path`: the one at its last whole
/// nibble, or the leaf the way ends at. A node the tree names and the store
/// does not hold is an error. `None` when the store holds no root at
/// `version`; a path with no branch ends at [`Node::Null`].
fn descend_checked<R: TreeReader>(
    reader: &R,
    version: u64,
    bit_path: &[bool],
) -> Result<Option<(NodeKey, Node)>> {
    let mut key = NodeKey::new(version, NibblePath::new(vec![]));
    let Some(mut node) = reader.get_node_option(&key)? else {
        return Ok(None);
    };
    for bits in bit_path.chunks_exact(4) {
        let Node::Internal(int) = &node else {
            break;
        };
        let wanted = bits_to_nibble(bits);
        let Some((nibble, child)) = int
            .children_sorted()
            .find(|(nibble, _)| nibble.as_usize() as u8 == wanted)
        else {
            return Ok(Some((key, Node::Null)));
        };
        key = key.gen_child_node_key(child.version, nibble);
        node = referenced_node(reader, &key)?;
    }
    Ok(Some((key, node)))
}

/// [`subtree_leaf_count`], where a node the tree names and the store does not
/// hold is an error, not an empty subtree. `None` when the store holds no
/// root at `version`.
pub fn subtree_leaf_count_checked<R: TreeReader>(
    reader: &R,
    version: u64,
    bit_path: &[bool],
) -> Result<Option<u64>> {
    let Some((_, node)) = descend_checked(reader, version, bit_path)? else {
        return Ok(None);
    };
    Ok(Some(match node {
        Node::Null => 0,
        Node::Leaf(leaf) => leaf_count_if_under(&leaf, bit_path),
        Node::Internal(int) => {
            let partial = bit_path.chunks_exact(4).remainder();
            if partial.is_empty() {
                int.leaf_count() as u64
            } else {
                let start = bits_to_nibble(partial) << (4 - partial.len());
                int.subtree_leaf_count(start, 16u8 >> partial.len()) as u64
            }
        }
    }))
}

/// Whether the blob of a leaf is held, by the leaf's key, the version it is
/// read at and its value there.
pub type BlobHeld<'a> = &'a dyn Fn(&[u8; 32], u64, &[u8]) -> Result<bool>;

/// The walk of [`Forest::app_subtree_pruned`].
struct PrunedWalk<'a> {
    store: &'a TreeStore,
    version: u64,
    head: u64,
    bit_path: &'a [bool],
    blob_held: BlobHeld<'a>,
}

impl PrunedWalk<'_> {
    /// Whether a part at or under `key` is pruned. `at_head` is the node the
    /// head names at the same path.
    fn node(&self, key: &NodeKey, at_head: Option<&NodeKey>) -> Result<bool> {
        if at_head == Some(key) {
            return Ok(false);
        }
        let node = match self.store.get_node_option(key)? {
            None => return Ok(true),
            Some(Node::Null) => return Ok(false),
            Some(Node::Leaf(leaf)) => return self.leaf(&leaf),
            Some(Node::Internal(node)) => node,
        };
        let head_node = match at_head {
            Some(key) => Some((key, referenced_node(self.store, key)?)),
            None => None,
        };
        for (nibble, child) in node.children_sorted() {
            let child = key.gen_child_node_key(child.version, nibble);
            let mut bits = child.nibble_path().bits().zip(self.bit_path);
            if !bits.all(|(bit, wanted)| bit == *wanted) {
                continue;
            }
            let at_head = match &head_node {
                Some((key, Node::Internal(node))) => node
                    .children_sorted()
                    .find(|(at, _)| at.as_usize() == nibble.as_usize())
                    .map(|(at, child)| key.gen_child_node_key(child.version, at)),
                _ => None,
            };
            if self.node(&child, at_head.as_ref())? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether the value or blob of `leaf` is pruned: missing, unless the head
    /// has the same leaf and misses it too.
    fn leaf(&self, leaf: &LeafNode) -> Result<bool> {
        if leaf_count_if_under(leaf, self.bit_path) == 0 || self.data_held(leaf, self.version)? {
            return Ok(false);
        }
        let key = leaf.key_hash().0;
        let bits: Vec<bool> = (0..256)
            .map(|i| key[i / 8] >> (7 - i % 8) & 1 == 1)
            .collect();
        Ok(match descend_checked(self.store, self.head, &bits)? {
            Some((_, Node::Leaf(now)))
                if now.key_hash() == leaf.key_hash() && now.value_hash() == leaf.value_hash() =>
            {
                self.data_held(&now, self.head)?
            }
            _ => true,
        })
    }

    fn data_held(&self, leaf: &LeafNode, version: u64) -> Result<bool> {
        let Some(value) = self.store.get_value_option(version, leaf.key_hash())? else {
            return Ok(false);
        };
        Ok(ValueHash::with::<Sha256>(&value) == leaf.value_hash()
            && (self.blob_held)(&leaf.key_hash().0, version, &value)?)
    }
}

/// The leaf count and summed leaf size under `bit_path` in one descent:
/// [`subtree_leaf_count`] and [`subtree_size`], where a node or value the
/// tree names and the store does not hold is an error, not an empty subtree.
/// `None` when the store holds no root at `version`; a path with no branch
/// is honestly `(0, 0)`.
fn subtree_layout_checked<S: TreeReader + SizeIndex>(
    store: &S,
    version: u64,
    bit_path: &[bool],
) -> Result<Option<(u64, u128)>> {
    let Some((key, node)) = descend_checked(store, version, bit_path)? else {
        return Ok(None);
    };
    Ok(Some(match node {
        Node::Null => (0, 0),
        Node::Leaf(leaf) if leaf_count_if_under(&leaf, bit_path) == 0 => (0, 0),
        Node::Leaf(_) => (1, node_size_sum_checked(store, &key)?),
        Node::Internal(int) => {
            let partial = bit_path.chunks_exact(4).remainder();
            if partial.is_empty() {
                (int.leaf_count() as u64, node_size_sum_checked(store, &key)?)
            } else {
                let width = 16u8 >> partial.len();
                let start = bits_to_nibble(partial) << (4 - partial.len());
                let mut size = 0u128;
                for (nibble, child) in int.children_sorted() {
                    if (start..start + width).contains(&(nibble.as_usize() as u8)) {
                        let child = key.gen_child_node_key(child.version, nibble);
                        size = size.saturating_add(node_size_sum_checked(store, &child)?);
                    }
                }
                (int.subtree_leaf_count(start, width) as u64, size)
            }
        }
    }))
}

/// A shard's committed state after one frame: the four phase roots (the
/// header `state_roots`) and their rollup (the app-level commitment).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardRoots {
    pub phase_roots: [[u8; 32]; 4],
    pub commitment: [u8; 32],
}

/// An app's committed state after aggregating its shards ([`Forest::commit_app_shards`]):
/// the app roots plus the branch metadata (the verkle-style per-branch aggregates).
/// `num_leaves` is JMT's native cumulative subtree leaf count; `total_size` is the
/// accumulated VertexAdds value byte-count (JMT does not track size).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppCommit {
    pub roots: ShardRoots,
    pub num_leaves: u64,
    pub total_size: u128,
}

/// Where [`Forest::first_split_bifurcation`] would split a shard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SplitBifurcation {
    /// The two data-bearing children.
    Children(Vec<Vec<bool>>),
    /// The descent reached this empty side, which outputs can still reach:
    /// passing it would register it as a shard with no committee.
    Withheld(Vec<bool>),
    /// Fewer than two leaves, or no branch within the bit budget.
    Unsplittable,
}

/// The forest over one shared RocksDB. Cheap to clone (an `Arc` handle);
/// every method opens the relevant per-tree store on demand, so a party can
/// touch exactly the trees its role needs. An optional `namespace` prefixes
/// every key so the forest can live in the node's main DB alongside its
/// clock/shard/registry data (see [`RocksTreeStore::with_namespace`]).
#[derive(Clone)]
pub struct Forest {
    backend: Backend,
}

/// A tree commit's root, and the raw `(key, value)` puts that persist it.
pub type StagedCommit = ([u8; 32], Vec<(Vec<u8>, Vec<u8>)>);

impl Forest {
    /// A standalone forest DB (no namespace) — e.g. the converter's fresh
    /// destination DB.
    pub fn new(db: crate::CoordinatedDb) -> Self {
        Forest {
            backend: Backend::Rocks {
                db: KvStore::Rocks(db),
                namespace: Vec::new(),
            },
        }
    }

    /// A forest embedded in a shared DB under `namespace` (a reserved prefix
    /// the surrounding schema never emits).
    pub fn with_namespace(db: crate::CoordinatedDb, namespace: impl Into<Vec<u8>>) -> Self {
        Forest {
            backend: Backend::Rocks {
                db: KvStore::Rocks(db),
                namespace: namespace.into(),
            },
        }
    }

    /// Use an already captured execution branch. Forest nodes, head versions,
    /// preimages, size memos and pruning all stay inside this overlay. Other
    /// stores in the same tentative execution must share this exact overlay.
    /// This does not by itself fork a CRDT or an execution engine.
    pub fn on_overlay(
        overlay: Arc<crate::ExecutionOverlay>,
        namespace: impl Into<Vec<u8>>,
    ) -> Self {
        Forest {
            backend: Backend::Rocks {
                db: KvStore::Overlay(overlay),
                namespace: namespace.into(),
            },
        }
    }

    /// Identify the record store this forest can atomically commit alongside.
    /// This does not expose the primary database from an overlay.
    pub fn backing_store_identity(&self) -> Option<quil_types::store::BackingStoreIdentity> {
        use quil_types::store::BackingStoreIdentity;
        match &self.backend {
            Backend::Rocks {
                db: KvStore::Rocks(db),
                ..
            } => Some(db.backing_store_identity()),
            Backend::Rocks {
                db: KvStore::Overlay(overlay),
                ..
            } => Some(BackingStoreIdentity::of(overlay)),
            Backend::Mem(_) => None,
        }
    }

    /// Capture this backend's current generation, retaining its namespace.
    /// The caller must exclude CRDT writes/metadata changes during capture.
    pub fn fork_execution_overlay(
        &self,
        limits: crate::OverlayLimits,
    ) -> Result<(Self, Arc<crate::ExecutionOverlay>)> {
        let Backend::Rocks { db, namespace } = &self.backend else {
            anyhow::bail!("execution capture requires a versioned database backend");
        };
        anyhow::ensure!(
            namespace.len() <= limits.max_record_bytes,
            "forest namespace byte limit"
        );
        let overlay = Arc::new(match db {
            KvStore::Rocks(db) => crate::ExecutionOverlay::capture(db.clone(), limits)?,
            KvStore::Overlay(parent) => parent.fork(limits)?,
        });
        Ok((
            Self::on_overlay(overlay.clone(), namespace.clone()),
            overlay,
        ))
    }

    /// An in-memory forest — for unit tests / benches that construct a
    /// forest-backed CRDT without a RocksDB. Each tree gets its own
    /// [`MemTreeStore`], keyed by tree-id prefix so they never collide.
    pub fn in_memory() -> Self {
        Forest {
            backend: Backend::Mem(Arc::new(Mutex::new(HashMap::new()))),
        }
    }

    /// The RocksDB handle, if this forest is RocksDB-backed (`None` for
    /// [`in_memory`](Self::in_memory) and [`on_overlay`](Self::on_overlay)).
    /// An overlay never exposes its base DB as a writable forest handle.
    pub fn db(&self) -> Option<&crate::CoordinatedDb> {
        match &self.backend {
            Backend::Rocks { db, .. } => db.db(),
            Backend::Mem(_) => None,
        }
    }

    /// The backend separates committed tree versions from pending CRDT writes
    /// and can participate in a consistent checkpoint. An execution overlay
    /// qualifies without exposing its base DB as writable storage.
    pub fn supports_checkpoint_reads(&self) -> bool {
        matches!(self.backend, Backend::Rocks { .. })
    }

    pub(crate) fn store(&self, tree: &TreeId) -> TreeStore {
        match &self.backend {
            Backend::Rocks { db, namespace } => {
                TreeStore::Rocks(RocksTreeStore::with_backend(db.clone(), namespace, tree))
            }
            Backend::Mem(stores) => {
                let prefix = tree.prefix();
                let mut g = stores.lock().unwrap();
                let s = g
                    .entry(prefix)
                    .or_insert_with(|| Arc::new(MemTreeStore::default()))
                    .clone();
                TreeStore::Mem(s)
            }
        }
    }

    // ---- Level 3: per-shard phase trees ----------------------------------

    /// Commit one shard/phase tree at `version`, returning its 32-byte root.
    /// Overwritten nodes are indexed for pruning.
    /// Wipe ALL FOUR phase trees of a shard back to empty — the forest half of
    /// the shard-scoped prover-tree reset. After this the shard's trees hold
    /// nothing; the caller rebuilds them by committing the desired leaves at
    /// version 0 (the head-version marker is wiped too, so `resolve_phase_version`
    /// reports "never committed" and the next commit starts fresh). Does NOT
    /// touch any other shard or the underlying vertex-blob keyspace (the caller
    /// clears that separately). Idempotent.
    pub fn reset_shard_phase_trees(&self, shard_id: &[u8]) -> Result<()> {
        for phase in PHASES {
            self.reset_shard_phase_tree(shard_id, phase)?;
        }
        Ok(())
    }

    /// [`Self::reset_shard_phase_trees`] for one phase: a shard rewound to a
    /// state that predates this phase's first commit.
    pub fn reset_shard_phase_tree(&self, shard_id: &[u8], phase: Phase) -> Result<()> {
        // The persisted head-version marker goes in the same write as the
        // tree. A marker that outlives its nodes names a version with no root,
        // which the checked root read treats as unreadable state rather than
        // an empty tree (boot prover-tree reset failed with "persisted phase
        // head has no root").
        let head_key = match &self.backend {
            Backend::Rocks { namespace, .. } => Self::head_version_key(namespace, shard_id, phase),
            Backend::Mem(_) => Vec::new(),
        };
        self.store(&TreeId::shard_phase(shard_id, phase))
            .clear(&head_key)
    }

    /// Physical absence, including the head marker; a headless migrated tree
    /// with version-zero nodes is not an empty phase.
    pub fn shard_phase_is_physically_empty(&self, shard_id: &[u8], phase: Phase) -> Result<bool> {
        if self.read_head_version(shard_id, phase)?.is_some() {
            return Ok(false);
        }
        match self.store(&TreeId::shard_phase(shard_id, phase)) {
            TreeStore::Rocks(store) => Ok(!store.has_any_key()?),
            TreeStore::Mem(_) => Ok(false),
        }
    }

    /// Whether the tree of a phase without a head shows no key but the size
    /// rows of a read that its reset overtook, although a
    /// damaged block next to it may fail its checksum. An error if the block
    /// cannot be told apart into keys.
    pub fn headless_phase_shows_no_key(&self, shard_id: &[u8], phase: Phase) -> Result<bool> {
        match self.store(&TreeId::shard_phase(shard_id, phase)) {
            TreeStore::Rocks(store) => Ok(!store.shows_any_key()?),
            TreeStore::Mem(_) => Ok(false),
        }
    }

    /// A head marker a reset left behind: it names a version with no root,
    /// and the tree holds no key at all. Resets before
    /// [`Self::reset_shard_phase_tree`] dropped the marker cleared the tree
    /// but kept it, because the marker lives outside the tree's prefix (the
    /// mainnet build's reset of the GLOBAL prover tree, and its prover-tree
    /// sync). Such a tree is empty; the checked root read, which cannot tell
    /// it from lost state, refuses it. Returns the orphaned version.
    pub fn orphaned_phase_head(&self, shard_id: &[u8], phase: Phase) -> Result<Option<u64>> {
        let Some(head) = self.read_head_version(shard_id, phase)? else {
            return Ok(None);
        };
        if self.shard_phase_root(shard_id, phase, head)?.is_some() {
            return Ok(None);
        }
        match self.store(&TreeId::shard_phase(shard_id, phase)) {
            TreeStore::Rocks(store) => Ok((!store.has_any_key()?).then_some(head)),
            TreeStore::Mem(_) => Ok(None),
        }
    }

    /// Drop an [orphaned head marker](Self::orphaned_phase_head), leaving the
    /// tree as the reset now leaves it: never committed, read as empty, and
    /// rebuilt from version 0 by its next commit. Returns the dropped version.
    pub fn drop_orphaned_phase_head(&self, shard_id: &[u8], phase: Phase) -> Result<Option<u64>> {
        let Some(head) = self.orphaned_phase_head(shard_id, phase)? else {
            return Ok(None);
        };
        TREE_GENERATION.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if let Backend::Rocks { db, namespace } = &self.backend {
            db.delete(Self::head_version_key(namespace, shard_id, phase))?;
        }
        Ok(Some(head))
    }

    pub fn commit_shard_phase(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        leaves: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
    ) -> Result<[u8; 32]> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let leaves: Vec<(Vec<u8>, Vec<u8>)> = leaves.into_iter().collect();
        let raw_keys: Vec<Vec<u8>> = leaves.iter().map(|(k, _)| k.clone()).collect();
        let root = commit_pruning(&store, version, leaves)?.0;
        // Record raw-key preimages (see the staged variant) so the migration's
        // trees are sync-recoverable too.
        if let TreeStore::Rocks(s) = &store {
            for k in &raw_keys {
                s.put_preimage(k)?;
            }
        }
        Ok(root)
    }

    /// Record a raw l3 key's preimage in a shard/phase tree directly — the CLIENT
    /// side of sync uses this so a synced node can later re-SERVE preimages to
    /// nodes syncing from it (the diff apply only carries KeyHashes, not raw
    /// keys). No-op for a mem forest.
    pub fn write_preimage(&self, shard_id: &[u8], phase: Phase, raw_key: &[u8]) -> Result<()> {
        if let TreeStore::Rocks(s) = self.store(&TreeId::shard_phase(shard_id, phase)) {
            s.put_preimage(raw_key)?;
        }
        Ok(())
    }

    /// Read the raw l3 leaf key (`vertex_id ‖ field_key`) a shard/phase tree's
    /// `key_hash` was committed from — the SERVER side of blob sync. `None` if
    /// not recorded (e.g. a mem forest, or pre-preimage data).
    pub fn get_preimage(
        &self,
        shard_id: &[u8],
        phase: Phase,
        key_hash: [u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        match self.store(&TreeId::shard_phase(shard_id, phase)) {
            TreeStore::Rocks(s) => s.get_preimage(&KeyHash(key_hash)),
            TreeStore::Mem(_) => Ok(None),
        }
    }

    /// Commit one shard/phase tree, **staging** the writes into `wb` instead
    /// of writing them immediately, and return its 32-byte root. The caller
    /// flushes `wb` — use this when the forest write must land atomically with
    /// other writes in the same batch (the hypergraph CRDT stages its phase
    /// commits alongside its durable materialization cursor so the two can
    /// never diverge across a crash). Stale-node records are staged too, so
    /// pruning still works.
    pub fn stage_shard_phase(
        &self,
        wb: &mut rocksdb::WriteBatch,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        leaves: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
    ) -> Result<[u8; 32]> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let (root, batch) = crate::commit_update(&store, version, leaves)?;
        match &store {
            TreeStore::Rocks(s) => s.stage_update(wb, &batch)?,
            // No external batch for an in-memory forest — apply directly.
            TreeStore::Mem(_) => store.apply_update(&batch)?,
        }
        Ok(root.0)
    }

    /// Commit one shard/phase tree and return its 32-byte root **plus** the
    /// raw `(key, value)` puts to persist it, WITHOUT writing anything. The
    /// caller stages the puts into its own key-value transaction (e.g. the
    /// hypergraph CRDT's `Transaction::set`) so the forest write commits
    /// atomically with the caller's other writes. All forest writes are puts,
    /// so no delete handling is needed.
    pub fn commit_shard_phase_staged(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        leaves: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
    ) -> Result<([u8; 32], Vec<(Vec<u8>, Vec<u8>)>)> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let leaves: Vec<(Vec<u8>, Vec<u8>)> = leaves.into_iter().collect();
        let raw_keys: Vec<Vec<u8>> = leaves.iter().map(|(k, _)| k.clone()).collect();
        let (root, batch) = crate::commit_update(&store, version, leaves)?;
        match &store {
            TreeStore::Rocks(s) => {
                let mut puts = s.update_puts(&batch)?;
                // Record each leaf's raw-key preimage so the sync can map a
                // diff's changed KeyHash back to its (vertex, field).
                for k in &raw_keys {
                    puts.push(s.preimage_put(k));
                }
                Ok((root.0, puts))
            }
            // Mem forest: no external key-value txn to stage into — apply
            // directly and return no puts (nothing for the caller to stage).
            TreeStore::Mem(_) => {
                store.apply_update(&batch)?;
                Ok((root.0, Vec::new()))
            }
        }
    }

    /// Commit all four phase trees of a shard at `version` and roll their
    /// roots into the shard commitment. `phase_leaves` is indexed by
    /// [`Phase`] discriminant (0..4). Returns the four roots (= header
    /// `state_roots`) and their rollup.
    pub fn commit_shard(
        &self,
        shard_id: &[u8],
        version: u64,
        phase_leaves: [Vec<(Vec<u8>, Vec<u8>)>; 4],
    ) -> Result<ShardRoots> {
        let mut phase_roots = [[0u8; 32]; 4];
        // `into_iter` on a `[T; 4]` yields owned elements in order.
        for (leaves, phase) in phase_leaves.into_iter().zip(PHASES) {
            phase_roots[phase as usize] =
                self.commit_shard_phase(shard_id, phase, version, leaves)?;
        }
        Ok(ShardRoots {
            commitment: rollup_phase_roots(&phase_roots),
            phase_roots,
        })
    }

    /// Like [`commit_shard`] but positions every phase's leaves by RAW address
    /// ([`commit_shard_phase_raw`]) — the per-vertex-subtree model, where each
    /// leaf is keyed by its 32-byte vertex data address so the shard stays a
    /// prefix-navigable subtree. Matches the running node's `commit_inner`
    /// (which commits each phase via `commit_shard_phase_raw_staged`).
    pub fn commit_shard_raw(
        &self,
        shard_id: &[u8],
        version: u64,
        phase_leaves: [Vec<(Vec<u8>, Vec<u8>)>; 4],
    ) -> Result<ShardRoots> {
        let mut phase_roots = [[0u8; 32]; 4];
        for (leaves, phase) in phase_leaves.into_iter().zip(PHASES) {
            phase_roots[phase as usize] =
                self.commit_shard_phase_raw(shard_id, phase, version, leaves)?;
        }
        Ok(ShardRoots {
            commitment: rollup_phase_roots(&phase_roots),
            phase_roots,
        })
    }

    // ---- Address-path forest (D-4): raw-key shards + app aggregation ------

    /// The shard-tree id for `(app_address, prefix)` in the address-path model:
    /// `app_address ‖ prefix (each 64-way level as a big-endian u32)`. The
    /// `prefix` is the `ShardInfo.prefix` — empty for an unsplit single-shard app,
    /// `[i]` for a QUIL 64-way shard, deeper as the app splits. A shard's leaves
    /// live in this tree positioned by their RAW address (see
    /// [`commit_shard_phase_raw`]).
    pub fn addr_path_shard_id(app_address: &[u8], prefix: &[u32]) -> Vec<u8> {
        let mut id = Vec::with_capacity(app_address.len() + 4 * prefix.len());
        id.extend_from_slice(app_address);
        for &lvl in prefix {
            id.extend_from_slice(&lvl.to_be_bytes());
        }
        id
    }

    /// Commit one shard/phase tree with RAW-KEY (address-path) positioning —
    /// leaves cluster by address, so the shard is the address-prefix subtree of
    /// the app. (vs [`commit_shard_phase`], which positions by `SHA-256(key)`.)
    pub fn commit_shard_phase_raw(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        leaves: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
    ) -> Result<[u8; 32]> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let (root, batch) = crate::commit_update_raw(&store, version, leaves)?;
        store.apply_update(&batch)?;
        Ok(root.0)
    }

    /// Like [`commit_shard_phase_raw`] but returns the raw `(key, value)` puts to
    /// persist the tree WITHOUT writing them — the caller stages them into its own
    /// key-value transaction (the CRDT stages forest writes alongside its durable
    /// cursor so they land atomically). All forest writes are puts.
    pub fn commit_shard_phase_raw_staged(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        leaves: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
    ) -> Result<([u8; 32], Vec<(Vec<u8>, Vec<u8>)>)> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let (root, batch) = crate::commit_update_raw(&store, version, leaves)?;
        match &store {
            TreeStore::Rocks(s) => Ok((root.0, s.update_puts(&batch)?)),
            TreeStore::Mem(_) => {
                store.apply_update(&batch)?;
                Ok((root.0, Vec::new()))
            }
        }
    }

    /// [`commit_shard_phase_raw_staged`](Self::commit_shard_phase_raw_staged),
    /// adding its parts to `timing`.
    pub fn commit_shard_phase_raw_timed(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        leaves: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
        timing: &mut TreeCommitTiming,
    ) -> Result<StagedCommit> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let reader = TimedReader::new(&store);
        let inserting = Instant::now();
        let (root, batch) = crate::commit_update_raw(&reader, version, leaves)?;
        timing.insert += inserting.elapsed();
        timing.node_read += reader.time.get();
        timing.node_reads += reader.reads.get();
        match &store {
            TreeStore::Rocks(s) => Ok((root.0, s.update_puts_timed(&batch, timing)?)),
            TreeStore::Mem(_) => {
                let applying = Instant::now();
                store.apply_update(&batch)?;
                timing.node_puts += applying.elapsed();
                Ok((root.0, Vec::new()))
            }
        }
    }

    /// Apply a sync diff — `(key_hash, value)` leaves received from a peer (see
    /// [`crate::diff_leaves`]) — into a shard/phase tree at `version`, returning
    /// the new root + the staged puts (empty for a mem forest). The caller MUST
    /// verify the returned root equals the pinned target (and, for a split app,
    /// that it aggregates to the trusted app root via
    /// [`crate::app_root_from_shard_path`]) before trusting the state.
    pub fn apply_synced_shard_phase(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        leaves: impl IntoIterator<Item = (crate::KeyHash, Vec<u8>)>,
    ) -> Result<([u8; 32], Vec<(Vec<u8>, Vec<u8>)>)> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let (root, batch) = crate::commit_update_keyhash(&store, version, leaves)?;
        match &store {
            TreeStore::Rocks(s) => Ok((root.0, s.update_puts(&batch)?)),
            TreeStore::Mem(_) => {
                store.apply_update(&batch)?;
                Ok((root.0, Vec::new()))
            }
        }
    }

    /// Verify the complete sorted sync plan without staging database writes.
    /// Auxiliary memory is bounded by the key depth, independently of the
    /// plan's leaf count. Installation still uses bounded staged transactions.
    pub fn preview_synced_phase(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        leaves: &[([u8; 32], Option<Vec<u8>>)],
        bits: &[bool],
        expected: [u8; 32],
    ) -> Result<()> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let root = crate::sync::preview_subtree_root(&store, version, leaves, bits)?;
        SubtreeRootMismatch::check(expected, root)
    }

    /// Prepare a whole-tree or subtree sync update without publishing it.
    /// `expected` is required on the last chunk; earlier chunks contain only
    /// authenticated changes and are resumable intermediate state. `None`
    /// removes a local leaf absent from the authenticated source. The caller
    /// must preview the complete reconstruction before publishing any chunk.
    pub fn stage_synced_phase(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        leaves: impl IntoIterator<Item = (crate::KeyHash, Option<Vec<u8>>)>,
        bits: &[bool],
        expected: Option<[u8; 32]>,
    ) -> Result<StagedForestSync> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let (_, batch) = Sha256Jmt::new(&store).put_value_set(leaves, version)?;
        let preview = UpdatedTree {
            base: &store,
            batch: &batch.node_batch,
        };
        let root = crate::sync::subtree_root(&preview, version, bits)?;
        if let Some(expected) = expected {
            SubtreeRootMismatch::check(expected, root)?;
        }
        let (puts, memory) = match store {
            TreeStore::Rocks(store) => (store.update_puts(&batch)?, None),
            TreeStore::Mem(store) => (Vec::new(), Some((store, batch))),
        };
        Ok(StagedForestSync { root, puts, memory })
    }

    /// Apply only if the reconstructed subtree matches the authenticated source.
    /// In particular, a target with extra local leaves must not publish a failed
    /// merge before the caller discovers that its root differs from the header.
    pub fn apply_synced_subtree_phase(
        &self,
        app: &[u8],
        phase: Phase,
        version: u64,
        leaves: impl IntoIterator<Item = (crate::KeyHash, Vec<u8>)>,
        bits: &[bool],
        expected: [u8; 32],
    ) -> Result<([u8; 32], Vec<(Vec<u8>, Vec<u8>)>)> {
        let store = self.store(&TreeId::shard_phase(app, phase));
        let (_, batch) = crate::commit_update_keyhash(&store, version, leaves)?;
        let preview = UpdatedTree {
            base: &store,
            batch: &batch.node_batch,
        };
        let root = crate::sync::subtree_root(&preview, version, bits)?;
        SubtreeRootMismatch::check(expected, root)?;
        match &store {
            TreeStore::Rocks(s) => Ok((root, s.update_puts(&batch)?)),
            TreeStore::Mem(_) => {
                store.apply_update(&batch)?;
                Ok((root, Vec::new()))
            }
        }
    }

    /// A [`TreeReader`] view of one shard/phase tree — the target side of a sync
    /// diff (the peer/source is a remote reader). Lets [`crate::diff_leaves`] walk
    /// this forest's tree without exposing the store internals.
    pub fn shard_phase_reader(&self, shard_id: &[u8], phase: Phase) -> TreeStore {
        self.store(&TreeId::shard_phase(shard_id, phase))
    }

    /// SERVER side of forest sync: serve one JMT node of a shard/phase tree.
    /// `node_key` is `borsh(NodeKey)` (as the diff client requests it); returns
    /// `borsh(Node)`, or `None` if the node is absent. Pure proxy over the store —
    /// authentication is the client's (the diff walk is rooted at the trusted
    /// header root), so the server holds no secrets here.
    pub fn serve_node(
        &self,
        shard_id: &[u8],
        phase: Phase,
        node_key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let key: NodeKey =
            borsh::from_slice(node_key).map_err(|e| anyhow::anyhow!("decode NodeKey: {e}"))?;
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        match store.get_node_option(&key)? {
            Some(node) => Ok(Some(
                borsh::to_vec(&node).map_err(|e| anyhow::anyhow!("encode Node: {e}"))?,
            )),
            None => Ok(None),
        }
    }

    /// SERVER side of forest sync: the leaves of a shard/phase tree with keys in
    /// `[first, last]` after `after`, each at its newest value at or below
    /// `version`, in key order (see [`RocksTreeStore::leaves_between`]). A
    /// bootstrap lists its whole subtree this way instead of walking it.
    #[allow(clippy::too_many_arguments)]
    pub fn serve_leaves(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        first: &[u8; 32],
        last: &[u8; 32],
        after: Option<&[u8; 32]>,
        max_leaves: usize,
        max_bytes: usize,
    ) -> Result<(Vec<(KeyHash, OwnedValue)>, bool)> {
        self.store(&TreeId::shard_phase(shard_id, phase))
            .leaves_between(version, first, last, after, max_leaves, max_bytes)
    }

    /// SERVER side of forest sync: serve a leaf value of a shard/phase tree by its
    /// 32-byte `KeyHash` at `version` (newest ≤ `version`), or `None` if absent.
    pub fn serve_value(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        key_hash: [u8; 32],
    ) -> Result<Option<OwnedValue>> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        store.get_value_option(version, KeyHash(key_hash))
    }

    /// The part of a shard/phase tree at `version` whose loss hides the value
    /// of `key_hash`: the root, a node named on the way to it, or the leaf's
    /// own value. `None` when the tree holds the value or no such leaf.
    pub fn leaf_value_gap(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        key_hash: [u8; 32],
    ) -> Result<Option<TreeGap>> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let mut key = NodeKey::new(version, NibblePath::new(vec![]));
        let Some(mut node) = store.get_node_option(&key)? else {
            return Ok(Some(TreeGap::at(MissingPart::Root, &key)));
        };
        for nibble in key_hash.iter().flat_map(|byte| [byte >> 4, byte & 0xf]) {
            let Node::Internal(int) = &node else {
                break;
            };
            let Some((nibble, child)) = int
                .children_sorted()
                .find(|(at, _)| at.as_usize() as u8 == nibble)
            else {
                return Ok(None);
            };
            key = key.gen_child_node_key(child.version, nibble);
            node = match store.get_node_option(&key)? {
                Some(node) => node,
                None => return Ok(Some(TreeGap::at(MissingPart::Node, &key))),
            };
        }
        let Node::Leaf(leaf) = node else {
            return Ok(None);
        };
        if leaf.key_hash().0 != key_hash || stored_leaf_size(&store, key.version(), &leaf)?.1 {
            return Ok(None);
        }
        Ok(Some(TreeGap::at(MissingPart::Value, &key)))
    }

    /// Staged form of [`commit_app_shards`]: returns the [`AppCommit`] plus all
    /// the raw `(key, value)` puts across the app's shard trees, for the caller to
    /// stage into its own atomic transaction. Aggregation is identical.
    pub fn commit_app_shards_staged(
        &self,
        app_address: &[u8],
        version: u64,
        bits_per_level: u32,
        shards: std::collections::BTreeMap<Vec<u32>, [Vec<(Vec<u8>, Vec<u8>)>; 4]>,
    ) -> Result<(AppCommit, Vec<(Vec<u8>, Vec<u8>)>)> {
        let mut phase_shards: [Vec<(Vec<bool>, [u8; 32])>; 4] = Default::default();
        let mut num_leaves: u64 = 0;
        let mut total_size: u128 = 0;
        let mut puts: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (prefix, phase_leaves) in shards {
            let shard_id = Self::addr_path_shard_id(app_address, &prefix);
            let bits = crate::prefix_to_bits(&prefix, bits_per_level);
            total_size += phase_leaves[Phase::VertexAdds as usize]
                .iter()
                .map(|(_, v)| crate::vertex_leaf_size(v))
                .sum::<u128>();
            for (leaves, phase) in phase_leaves.into_iter().zip(PHASES) {
                let (root, p) =
                    self.commit_shard_phase_raw_staged(&shard_id, phase, version, leaves)?;
                puts.extend(p);
                phase_shards[phase as usize].push((bits.clone(), root));
            }
            num_leaves += self.shard_phase_leaf_count(&shard_id, Phase::VertexAdds, version)?;
        }
        let mut phase_roots = [[0u8; 32]; 4];
        for (p, shards_p) in phase_shards.iter().enumerate() {
            phase_roots[p] = crate::app_root_from_shard_paths(shards_p);
        }
        Ok((
            AppCommit {
                roots: ShardRoots {
                    commitment: rollup_phase_roots(&phase_roots),
                    phase_roots,
                },
                num_leaves,
                total_size,
            },
            puts,
        ))
    }

    /// The number of leaves in a shard/phase tree at `version` — read NATIVELY
    /// from JMT (`get_leaf_count`), which aggregates the subtree leaf count at
    /// every internal node (the "count of leaves under this branch" the verkle
    /// carried). This is the cumulative total, not a per-commit delta.
    pub fn shard_phase_leaf_count(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
    ) -> Result<u64> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let tree = Sha256Jmt::new(&store);
        Ok(tree.get_leaf_count(version)? as u64)
    }

    /// Commit an app's shards (address-path model, DYNAMIC depth) and roll them
    /// into the app commitment. `shards` maps each shard's `prefix` (the
    /// `ShardInfo.prefix`: empty = unsplit single-shard app; `[i]` = QUIL 64-way
    /// shard; deeper as split) → its four phase-leaf sets. `bits_per_level` is 6
    /// (64-way). Each shard's phase tree is raw-key committed; per phase the
    /// shards' roots aggregate via [`crate::app_root_from_shard_paths`] (a sparse
    /// binary Merkle at each shard's prefix bit-path — handles mixed depths) into
    /// an app-phase root; the four roll up to the app commitment.
    ///
    /// The [`AppCommit`] carries the branch metadata your verkle held per node:
    /// `num_leaves` comes for free from JMT's native subtree count
    /// (`get_leaf_count`), summed over the app's shards; `total_size` (which JMT
    /// does NOT track) is accumulated from the VertexAdds leaf-value byte lengths.
    pub fn commit_app_shards(
        &self,
        app_address: &[u8],
        version: u64,
        bits_per_level: u32,
        shards: std::collections::BTreeMap<Vec<u32>, [Vec<(Vec<u8>, Vec<u8>)>; 4]>,
    ) -> Result<AppCommit> {
        let mut phase_shards: [Vec<(Vec<bool>, [u8; 32])>; 4] = Default::default();
        let mut num_leaves: u64 = 0;
        let mut total_size: u128 = 0;
        for (prefix, phase_leaves) in shards {
            let shard_id = Self::addr_path_shard_id(app_address, &prefix);
            let bits = crate::prefix_to_bits(&prefix, bits_per_level);
            // VertexAdds (phase 0) is the state; accumulate its value bytes for
            // `total_size` before the leaves are consumed by the commit.
            total_size += phase_leaves[Phase::VertexAdds as usize]
                .iter()
                .map(|(_, v)| crate::vertex_leaf_size(v))
                .sum::<u128>();
            for (leaves, phase) in phase_leaves.into_iter().zip(PHASES) {
                let root = self.commit_shard_phase_raw(&shard_id, phase, version, leaves)?;
                phase_shards[phase as usize].push((bits.clone(), root));
            }
            // num_leaves: JMT's native cumulative count of the shard's VertexAdds.
            num_leaves += self.shard_phase_leaf_count(&shard_id, Phase::VertexAdds, version)?;
        }
        let mut phase_roots = [[0u8; 32]; 4];
        for (p, shards_p) in phase_shards.iter().enumerate() {
            phase_roots[p] = crate::app_root_from_shard_paths(shards_p);
        }
        Ok(AppCommit {
            roots: ShardRoots {
                commitment: rollup_phase_roots(&phase_roots),
                phase_roots,
            },
            num_leaves,
            total_size,
        })
    }

    /// Read the current committed root of a shard/phase tree at `version`
    /// WITHOUT committing — the read side of sync. A syncing node computes its
    /// local root this way to compare against the header's `expected_root`
    /// before deciding whether it needs to pull leaves. `None` if the tree has
    /// no state at or below `version`.
    pub fn shard_phase_root(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
    ) -> Result<Option<[u8; 32]>> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let tree = Sha256Jmt::new(&store);
        Ok(tree.get_root_hash_option(version)?.map(|r| r.0))
    }

    /// UNIFIED-APP-TREE per-shard commitment: the subtree root, at `version`, of
    /// the app's ONE L3 phase tree (keyed by `app_address`, all shards' leaves
    /// positioned by raw address) at a shard's `bit_path` — the shard's canonical
    /// bit-prefix from [`crate::prefix_to_bits`] / [`crate::canonical_shard_bit_paths`].
    ///
    /// This REPLACES the separate-per-shard-tree + [`crate::app_root_from_shard_paths`]
    /// rollup: a shard is the in-place subtree at its prefix, so its commitment is
    /// a READ, and the app root (`bit_path == []`) is the JMT root over ALL shards
    /// natively — no `hash_pair` aggregation.
    ///
    /// Handles the real cases: nibble-aligned prefix (the subtree root is the node
    /// hash at that path); non-nibble-aligned (the 64-way / top-6-bit boundary — a
    /// width-`16>>rem` sub-range of the containing internal node via
    /// [`jmt::node_type::InternalNode::subtree_hash`]); a single-leaf subtree
    /// (compression — the leaf IS the subtree iff its address carries the prefix);
    /// and an empty subtree (→ all-zero placeholder, matching
    /// `app_root_from_shard_paths`' absent-sibling convention).
    ///
    /// `version` MUST be the app tree's exact committed version for the phase (as
    /// the CRDT resolves via `resolve_phase_version`), matching [`crate::sync`].
    /// A version without a tree reads as the empty placeholder; one whose root
    /// the store lost ([`Self::phase_root_lost`]) is a [`crate::NotHeld`] error.
    pub fn app_subtree_root(
        &self,
        app_address: &[u8],
        phase: Phase,
        version: u64,
        bit_path: &[bool],
    ) -> Result<[u8; 32]> {
        Ok(self
            .app_subtree_root_changed(app_address, phase, version, bit_path)?
            .0)
    }

    /// Whether `version` is the head of a phase whose records are there but not
    /// its root node. That is damage: a commit writes the head with its root,
    /// and a prune keeps both. Not lost are a tree without a head marker (never
    /// committed, or migrated at version 0), a version below the head, which a
    /// prune may have removed, and a head a reset left behind
    /// ([`Self::orphaned_phase_head`]).
    pub fn phase_root_lost(&self, shard_id: &[u8], phase: Phase, version: u64) -> Result<bool> {
        let TreeStore::Rocks(store) = self.store(&TreeId::shard_phase(shard_id, phase)) else {
            return Ok(false);
        };
        let at_head =
            || Ok::<_, anyhow::Error>(self.read_head_version(shard_id, phase)? == Some(version));
        // The head again, last: a reset removes it with the records.
        Ok(at_head()?
            && self.shard_phase_root(shard_id, phase, version)?.is_none()
            && store.has_any_key()?
            && at_head()?)
    }

    /// [`Self::app_subtree_root`] and the version, at or below `version`, at
    /// which that subtree last changed: the version of the deepest node the
    /// descent read, or for a sub-nibble range the newest of its children. Any
    /// write under `bit_path` rewrites that node or child, so the subtree is the
    /// same at every version from there through `version`.
    pub fn app_subtree_root_changed(
        &self,
        app_address: &[u8],
        phase: Phase,
        version: u64,
        bit_path: &[bool],
    ) -> Result<([u8; 32], u64)> {
        let store = self.store(&TreeId::shard_phase(app_address, phase));
        // Empty tree → placeholder; empty path → whole app-phase root.
        let root_hash = match Sha256Jmt::new(&store).get_root_hash_option(version)? {
            Some(r) => r.0,
            None if self.phase_root_lost(app_address, phase, version)? => {
                return Err(crate::NotHeld("the root node of the head version is missing").into())
            }
            None => return Ok(([0u8; 32], 0)),
        };
        if bit_path.is_empty() {
            return Ok((root_hash, version));
        }
        let full = bit_path.len() / 4; // whole nibbles to descend
        let rem = bit_path.len() % 4; // trailing sub-nibble bits (1..=3)

        let mut cur_key = NodeKey::new(version, NibblePath::new(vec![]));
        let mut cur_node = match store.get_node_option(&cur_key)? {
            Some(n) => n,
            None => return Err(crate::NotHeld("committed subtree root node is missing").into()),
        };

        // Descend `full` whole nibbles.
        for i in 0..full {
            let nib_val = bits_to_nibble(&bit_path[i * 4..i * 4 + 4]);
            let int = match cur_node {
                // The subtree collapsed to a single leaf ABOVE our target depth:
                // it's the shard's subtree iff the leaf address carries `bit_path`.
                Node::Leaf(leaf) => return Ok((leaf_if_under(&leaf, bit_path), cur_key.version())),
                Node::Null => return Ok(([0u8; 32], cur_key.version())),
                Node::Internal(int) => int,
            };
            // Find the child at `nib_val` (its Nibble + version) without
            // constructing a Nibble; drop the borrow before re-reading.
            let child = int
                .children_sorted()
                .find(|(nibble, _)| nibble.as_usize() as u8 == nib_val)
                .map(|(nibble, c)| (nibble, c.version));
            let (nibble, cver) = match child {
                Some(x) => x,
                None => return Ok(([0u8; 32], cur_key.version())), // empty subtree under this prefix
            };
            cur_key = cur_key.gen_child_node_key(cver, nibble);
            cur_node = match store.get_node_option(&cur_key)? {
                Some(n) => n,
                None => {
                    return Err(crate::NotHeld("committed subtree child node is missing").into())
                }
            };
        }

        // At the whole-nibble prefix node. Nibble-aligned ⇒ the node hash IS the
        // subtree root; sub-nibble ⇒ a width-(16>>rem) sub-range of it.
        let changed = cur_key.version();
        Ok(match cur_node {
            Node::Null => ([0u8; 32], changed),
            Node::Leaf(leaf) => (leaf_if_under(&leaf, bit_path), changed),
            Node::Internal(int) => {
                if rem == 0 {
                    (int.hash::<Sha256>(), changed)
                } else {
                    let top = bits_to_nibble(&bit_path[full * 4..]); // MSB-first, `rem` bits
                    let width = 16u8 >> rem;
                    let start = top << (4 - rem);
                    // The node also holds sibling shards' ranges, rewritten with
                    // each of their writes; the range's own children say when
                    // it changed. (A child removed from the range leaves no
                    // version behind: a search can step over the state before
                    // that removal, never return a wrong version.)
                    let range = start as usize..(start + width) as usize;
                    let changed = int
                        .children_sorted()
                        .filter(|(nibble, _)| range.contains(&nibble.as_usize()))
                        .map(|(_, child)| child.version)
                        .max()
                        .unwrap_or(changed);
                    (int.subtree_hash::<Sha256>(start, width), changed)
                }
            }
        })
    }

    /// The newest version, at or below `head`, at which the subtree at
    /// `bit_path` had `root`, looking back over at most `max_changes` of that
    /// subtree's own changes. Commits elsewhere in the app do not count, so a
    /// shard idle for days is as cheap to search as one that changed a minute
    /// ago. `None` when not found within them, or when an older version is no
    /// longer retained, or only in part: a prune that stopped can leave a
    /// version's root without a node under it. An unreadable node, or one
    /// missing of `head` itself, is an error. An empty `root` also
    /// matches a version no longer retained, which reads as empty.
    pub fn app_subtree_version_of(
        &self,
        app_address: &[u8],
        phase: Phase,
        head: u64,
        bit_path: &[bool],
        root: [u8; 32],
        max_changes: usize,
    ) -> Result<Option<u64>> {
        let mut version = head;
        for _ in 0..max_changes {
            let read = self.app_subtree_root_changed(app_address, phase, version, bit_path);
            let (found, changed) = match read {
                Err(error) if version < head && error.is::<crate::NotHeld>() => return Ok(None),
                read => read?,
            };
            if found == root {
                return Ok(Some(version));
            }
            let Some(older) = changed.checked_sub(1) else {
                return Ok(None);
            };
            version = older;
        }
        Ok(None)
    }

    /// Whether a prune removed a part of the subtree at `bit_path` in
    /// `version`: a node on the way to it or in it, or a leaf's value or blob
    /// ([`BlobHeld`]). A held root does not tell, as a prune can stop at any
    /// record, nor does a size, as it trusts the memo of a node whose child is
    /// gone.
    ///
    /// Only what the tree at `head` no longer names is read, as a prune
    /// removes nothing else, so this costs the changes since `version`. A
    /// missing part the head names is damage: it is not reported here, and a
    /// read of it fails. One on the way to a changed part is an error.
    pub fn app_subtree_pruned(
        &self,
        app_address: &[u8],
        phase: Phase,
        version: u64,
        head: u64,
        bit_path: &[bool],
        blob_held: BlobHeld<'_>,
    ) -> Result<bool> {
        let store = self.store(&TreeId::shard_phase(app_address, phase));
        let root = |version| NodeKey::new(version, NibblePath::new(vec![]));
        let walk = PrunedWalk {
            store: &store,
            version,
            head,
            bit_path,
            blob_held,
        };
        walk.node(&root(version), Some(&root(head)))
    }

    /// The number of leaves under `bit_path` in the app's phase tree — the COUNT
    /// counterpart of [`Self::app_subtree_root`], via jmt's per-`Child`
    /// `leaf_count` metadata ([`jmt::node_type::InternalNode::subtree_leaf_count`]).
    /// `bit_path == []` is the whole-tree leaf count. Used by the split decision
    /// to test whether a candidate child is data-bearing.
    pub fn app_subtree_leaf_count(
        &self,
        app_address: &[u8],
        phase: Phase,
        version: u64,
        bit_path: &[bool],
    ) -> Result<u64> {
        let store = self.store(&TreeId::shard_phase(app_address, phase));
        subtree_leaf_count(&store, version, bit_path)
    }

    /// [`Self::app_subtree_leaf_count`], where a node the tree names and the
    /// store does not hold is an error, not an empty subtree. `None` when the
    /// tree has no root at `version`.
    pub fn app_subtree_leaf_count_checked(
        &self,
        app_address: &[u8],
        phase: Phase,
        version: u64,
        bit_path: &[bool],
    ) -> Result<Option<u64>> {
        let store = self.store(&TreeId::shard_phase(app_address, phase));
        subtree_leaf_count_checked(&store, version, bit_path)
    }

    /// Summed leaf `size` under `bit_path` in the app's phase tree — the SIZE
    /// counterpart of [`Self::app_subtree_leaf_count`], via the memoized
    /// [`crate::subtree_size`] Merkle-sum side index. `bit_path == []` is the
    /// whole-tree size. O(depth) once the side index is warm; a cold subtree is
    /// computed and memoized on first read. This is the per-shard reward/join
    /// size basis with no full-tree rescan — the fast replacement for the CRDT's
    /// `rebucket_app` leaf iteration.
    pub fn app_subtree_size(
        &self,
        app_address: &[u8],
        phase: Phase,
        version: u64,
        bit_path: &[bool],
    ) -> Result<u128> {
        let store = self.store(&TreeId::shard_phase(app_address, phase));
        subtree_size(&store, version, bit_path)
    }

    /// [`Self::app_subtree_size`], and the first node or value under
    /// `bit_path` the store does not hold, which that size counts as nothing or
    /// at an older size.
    /// Costs what the size alone does.
    pub fn app_subtree_size_with_gap(
        &self,
        app_address: &[u8],
        phase: Phase,
        version: u64,
        bit_path: &[bool],
    ) -> Result<(u128, Option<TreeGap>)> {
        let store = self.store(&TreeId::shard_phase(app_address, phase));
        subtree_size_with_gap(&store, version, bit_path)
    }

    /// [`Self::app_subtree_size`], where the part under a lost or unreadable
    /// node is summed from the stored leaf values, if those give the hash
    /// recorded of the node ([`crate::LostNodes`]). A subtree the store holds whole
    /// is read as [`Self::app_subtree_size`] reads it.
    ///
    /// Only leaf values that cannot be read are an error, and for sizes that
    /// are stored ([`LostParts::stored`]) those of a missing node are not; in
    /// an execution overlay any failed read is, as it discards the branch.
    pub fn app_subtree_size_recovered(
        &self,
        app_address: &[u8],
        phase: Phase,
        version: u64,
        bit_path: &[bool],
        parts: &LostParts,
    ) -> Result<RecoveredSize> {
        let mut read =
            self.app_subtree_sizes_recovered(app_address, phase, version, &[bit_path], parts)?;
        read.pop()
            .ok_or_else(|| anyhow::anyhow!("no size for the path asked"))
    }

    /// [`Self::app_subtree_size_recovered`] under each of `bit_paths`, where
    /// the leaves of a lost node are read once for all of them.
    pub fn app_subtree_sizes_recovered(
        &self,
        app_address: &[u8],
        phase: Phase,
        version: u64,
        bit_paths: &[&[bool]],
        parts: &LostParts,
    ) -> Result<Vec<RecoveredSize>> {
        let id = TreeId::shard_phase(app_address, phase);
        let (store, tree) = (self.store(&id), id.prefix());
        let mut recovery = Recovery::new(&store, tree.clone(), parts, version);
        // In the order of their bits, all under one node come together.
        let mut order: Vec<usize> = (0..bit_paths.len()).collect();
        order.sort_by_key(|i| bit_paths[*i]);
        let mut sizes = vec![RecoveredSize::default(); bit_paths.len()];
        for i in order {
            let bits = bit_paths[i];
            if !parts.memory.knows(&tree) {
                match subtree_size_with_gap(&store, version, bits) {
                    Ok((size, None)) => {
                        sizes[i].size = size;
                        continue;
                    }
                    Err(error) if store.in_overlay() => return Err(error),
                    Ok((_, Some(_))) | Err(_) => {}
                }
            }
            sizes[i] = recovery.size(bits)?;
        }
        Ok(sizes)
    }

    /// Count this forest's database as damaged until a restart: it lost data
    /// that nothing else in it can stand in for.
    pub fn note_lost_data(&self) {
        let role = match &self.backend {
            Backend::Rocks { db, .. } => db.store_role(),
            Backend::Mem(_) => None,
        };
        if let Some(role) = role {
            crate::storage_health::note_lost_data(role);
        }
    }

    /// [`Self::app_subtree_leaf_count`] and [`Self::app_subtree_size`] in one
    /// read that never takes a missing node or value for an empty subtree
    /// ([`subtree_layout_checked`]). `None` when the tree has no root at
    /// `version`.
    pub fn app_subtree_layout_checked(
        &self,
        app_address: &[u8],
        phase: Phase,
        version: u64,
        bit_path: &[bool],
    ) -> Result<Option<(u64, u128)>> {
        let store = self.store(&TreeId::shard_phase(app_address, phase));
        subtree_layout_checked(&store, version, bit_path)
    }

    /// One-time backfill: force-populate the memoized [`crate::SizeIndex`] for
    /// the ENTIRE phase tree at `version`, walking every reachable node once and
    /// memoizing its size sum. Equivalent to `app_subtree_size(.., &[])` but
    /// named for its side effect. This seeds the baseline the write-time
    /// maintenance ([`crate::batch_size_sums`]) then keeps warm: after seeding,
    /// every freshly-written node finds its children's sums already present, so
    /// per-shard size stays O(depth) instead of degrading to an O(all-leaves)
    /// cold re-walk at the next `rebucket_app`. O(all-leaves) ONCE per DB;
    /// returns the whole-tree size. Runs on a quiescent boot DB, never the
    /// consensus hot path.
    /// `on_flush(newly_seeded_nodes)` fires once per batch flush + at the end, so the
    /// caller can log a progress heartbeat over the (minutes-to-hours) backfill.
    /// Delete an app phase tree's size index (nodes/values untouched), forcing a
    /// full cold re-seed on the next [`Self::seed_size_index`]. No-op on the
    /// in-memory backend. For rebuilding a legacy tree's index (or tests).
    pub fn clear_size_index(&self, app_address: &[u8], phase: Phase) -> Result<()> {
        match self.store(&TreeId::shard_phase(app_address, phase)) {
            TreeStore::Rocks(s) => s.clear_size_index(),
            TreeStore::Mem(_) => Ok(()),
        }
    }

    pub fn seed_size_index(
        &self,
        app_address: &[u8],
        phase: Phase,
        version: u64,
        on_flush: &(dyn Fn(u64) + Sync),
    ) -> Result<u128> {
        let store = self.store(&TreeId::shard_phase(app_address, phase));
        match &store {
            // RocksDB: the batched, WAL-amortized, nibble-parallel seed. Boot hot loop.
            TreeStore::Rocks(s) => s.seed_size_index_batched(version, on_flush),
            // In-memory (tests/bench): the generic memoizing walk is fine (no heartbeat).
            TreeStore::Mem(_) => subtree_size(&store, version, &[]),
        }
    }

    /// Find the MEANINGFUL split point for a shard: descend its subtree bit-by-bit
    /// from `shard_bits` to the SHALLOWEST bit where the data divides into TWO
    /// non-empty halves, and return the two child bit-paths (`shard_bits ++ …0`,
    /// `shard_bits ++ …1`). This is the descend-to-bifurcation + empty-split
    /// guard in one: the split cuts where the data
    /// actually branches (not the immediate bit, which may leave a child empty),
    /// and is [`SplitBifurcation::Unsplittable`] when the shard has fewer than 2
    /// leaves, or data so clustered no bifurcation appears within
    /// `max_extra_bits`.
    ///
    /// Each side the descent passes becomes an empty spine shard of the split,
    /// with no committee. `reachable` says whether outputs can still land under
    /// a side: the descent passes such a side never, and the split is
    /// [`SplitBifurcation::Withheld`] until data reaches it, since an output
    /// committed into an unstaffed spine is never delivered. The shard keeps
    /// covering that side meanwhile, and its committee delivers there.
    ///
    /// Both returned children are guaranteed non-empty, so a split at these
    /// prefixes never produces an empty child. `max_extra_bits` bounds the descent
    /// (a shard prefix + this many bits); keep it modest (the split cost is O(bits)).
    ///
    /// A node the store lost is an error, never an empty side.
    pub fn first_split_bifurcation(
        &self,
        app_address: &[u8],
        phase: Phase,
        version: u64,
        shard_bits: &[bool],
        max_extra_bits: usize,
        reachable: &dyn Fn(&[bool]) -> bool,
    ) -> Result<SplitBifurcation> {
        let leaves = |bits: &[bool]| -> Result<u64> {
            Ok(self
                .app_subtree_leaf_count_checked(app_address, phase, version, bits)?
                .unwrap_or(0))
        };
        // Empty-split guard: a shard with <2 leaves can't split meaningfully.
        if leaves(shard_bits)? < 2 {
            return Ok(SplitBifurcation::Unsplittable);
        }
        let mut prefix = shard_bits.to_vec();
        for _ in 0..max_extra_bits {
            let mut p0 = prefix.clone();
            p0.push(false);
            let mut p1 = prefix.clone();
            p1.push(true);
            let c0 = leaves(&p0)?;
            let c1 = leaves(&p1)?;
            let (kept, empty) = match (c0 > 0, c1 > 0) {
                (true, true) => return Ok(SplitBifurcation::Children(vec![p0, p1])),
                (true, false) => (p0, p1), // all data on the 0 side — descend
                (false, true) => (p1, p0), // all data on the 1 side — descend
                (false, false) => return Ok(SplitBifurcation::Unsplittable), // count>=2 above
            };
            if reachable(&empty) {
                return Ok(SplitBifurcation::Withheld(empty));
            }
            prefix = kept;
        }
        // No bifurcation within the bit budget — data too clustered to split.
        Ok(SplitBifurcation::Unsplittable)
    }

    /// Authenticated read of one leaf in a shard/phase tree at `version`:
    /// returns the value (if present) alongside a proof that verifies against
    /// that phase's root.
    pub fn shard_phase_get_with_proof(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        key: &[u8],
    ) -> Result<(Option<Vec<u8>>, jmt::proof::SparseMerkleProof<Sha256>)> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let tree = Sha256Jmt::new(&store);
        Ok(tree.get_with_proof(KeyHash::with::<Sha256>(key), version)?)
    }

    /// Authenticated read of one leaf in a RAW-KEY (address-path) shard/phase
    /// tree — the proof verifies against the shard's raw-key root via the raw
    /// [`crate::shard_path_key_hash`]. Pairs with [`commit_shard_phase_raw`] /
    /// [`commit_app_shards`] and the app-membership combiner.
    pub fn shard_phase_get_with_proof_raw(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
        key: &[u8],
    ) -> Result<(Option<Vec<u8>>, jmt::proof::SparseMerkleProof<Sha256>)> {
        let store = self.store(&TreeId::shard_phase(shard_id, phase));
        let tree = Sha256Jmt::new(&store);
        Ok(tree.get_with_proof(crate::shard_path_key_hash(key), version)?)
    }

    // ---- Per-tree head version (for version-exact reads) ------------------

    /// The persisted-head-version key for a shard/phase tree: `namespace ‖
    /// 0xFE ‖ shard_phase_prefix`. The `0xFE` marker sits where a tree-id's
    /// level byte (1/2/3) would, so it can never collide with a JMT node/value
    /// key of any forest tree.
    fn head_version_key(namespace: &[u8], shard_id: &[u8], phase: Phase) -> Vec<u8> {
        let tp = TreeId::shard_phase(shard_id, phase).prefix();
        let mut k = Vec::with_capacity(namespace.len() + 1 + tp.len());
        k.extend_from_slice(namespace);
        k.push(HEAD_MARK);
        k.extend_from_slice(&tp);
        k
    }

    /// The `(key, value)` a caller should stage (into its own atomic write
    /// batch, alongside the commit's node puts) to persist a shard/phase
    /// tree's head version. `None` for an in-memory forest — there is no DB to
    /// persist into, and the caller's ephemeral map covers that case.
    ///
    /// JMT reads are version-exact (they do not walk back to the latest
    /// version ≤ v), and each phase commits at its own version, so a reader
    /// that only knows a global counter cannot address a specific tree's head.
    /// Persisting the head version lets [`read_head_version`](Self::read_head_version)
    /// answer that after a restart, when any in-process version map is empty.
    pub fn head_version_put(
        &self,
        shard_id: &[u8],
        phase: Phase,
        version: u64,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        match &self.backend {
            Backend::Rocks { namespace, .. } => Some((
                Self::head_version_key(namespace, shard_id, phase),
                version.to_be_bytes().to_vec(),
            )),
            Backend::Mem(_) => None,
        }
    }

    /// Persist a shard/phase tree's head version DIRECTLY (not via a staged
    /// txn) — for the migration converter, which commits trees outside the CRDT.
    /// Without it, migrated state has no head marker and reads as empty once the
    /// live forest version advances past the migration version. No-op for mem.
    pub fn write_head_version(&self, shard_id: &[u8], phase: Phase, version: u64) -> Result<()> {
        if let (Some((k, v)), Backend::Rocks { db, .. }) = (
            self.head_version_put(shard_id, phase, version),
            &self.backend,
        ) {
            db.put(&k, &v)?;
        }
        Ok(())
    }

    /// Read a shard/phase tree's persisted head version. `None` for an
    /// in-memory forest, or if the tree has never been committed.
    pub fn read_head_version(&self, shard_id: &[u8], phase: Phase) -> Result<Option<u64>> {
        match &self.backend {
            Backend::Rocks { db, namespace } => {
                let key = Self::head_version_key(namespace, shard_id, phase);
                match db.get(&key)? {
                    Some(v) if v.len() == 8 => {
                        Ok(Some(u64::from_be_bytes(v[..8].try_into().unwrap())))
                    }
                    Some(_) => Err(anyhow::anyhow!(
                        "invalid persisted forest head-version length"
                    )),
                    None => Ok(None),
                }
            }
            Backend::Mem(_) => Ok(None),
        }
    }

    /// The id of every shard a phase tree was committed for, from the trees'
    /// head markers: one key read per shard and phase, no tree node. It also
    /// lists the synthetic ids of the Level-1 global buckets, which are
    /// shorter than an application's 32-byte address.
    pub fn committed_shard_ids(&self) -> Result<std::collections::BTreeSet<Vec<u8>>> {
        const SHARD_LEVEL: u8 = 3;
        // After the level byte: the id's length, its phase, the shard id.
        let shard_id = |tree: &[u8]| tree.get(2..).map(<[u8]>::to_vec);
        let mut ids = std::collections::BTreeSet::new();
        match &self.backend {
            Backend::Rocks { db, namespace } => {
                let mut lower = namespace.clone();
                lower.extend_from_slice(&[0xFE, SHARD_LEVEL]);
                let mut upper = namespace.clone();
                upper.extend_from_slice(&[0xFE, SHARD_LEVEL + 1]);
                let mut heads = db.iterator(&lower, &upper, rocksdb::ReadOptions::default())?;
                heads.seek(&lower)?;
                while heads.valid() {
                    ids.extend(heads.key().and_then(|key| shard_id(&key[lower.len()..])));
                    heads.next()?;
                }
            }
            Backend::Mem(stores) => {
                let stores = stores.lock().unwrap();
                ids.extend(
                    stores
                        .keys()
                        .filter_map(|prefix| shard_id(prefix.strip_prefix(&[SHARD_LEVEL])?)),
                );
            }
        }
        Ok(ids)
    }

    // ---- Level 1: global bucket head-version tracking --------------------

    /// Synthetic shard id under which a Level-1 global bucket tree's head
    /// version is persisted. The global buckets have no shard/phase of their
    /// own, but reusing the shard/phase head-version keyspace lets both the
    /// migration and the live commit path address them uniformly. The fixed
    /// marker prefix keeps it disjoint from any real 32-byte shard address.
    fn global_head_shard_id(index: u8) -> Vec<u8> {
        let mut s = GLOBAL_HEAD.to_vec();
        s.push(index);
        s
    }

    /// Staged `(key, value)` to persist global bucket `index`'s head version
    /// (fold into the commit txn). `None` for a mem forest. Live-path analogue
    /// of [`head_version_put`](Self::head_version_put).
    pub fn global_head_version_put(&self, index: u8, version: u64) -> Option<(Vec<u8>, Vec<u8>)> {
        self.head_version_put(
            &Self::global_head_shard_id(index),
            Phase::VertexAdds,
            version,
        )
    }

    /// Persist global bucket `index`'s head version DIRECTLY — for the
    /// migration converter (mirrors [`write_head_version`](Self::write_head_version)).
    pub fn write_global_head_version(&self, index: u8, version: u64) -> Result<()> {
        self.write_head_version(
            &Self::global_head_shard_id(index),
            Phase::VertexAdds,
            version,
        )
    }

    /// Read global bucket `index`'s persisted head version. `None` if the
    /// bucket has never been committed (or a mem forest).
    pub fn read_global_head_version(&self, index: u8) -> Result<Option<u64>> {
        self.read_head_version(&Self::global_head_shard_id(index), Phase::VertexAdds)
    }

    // ---- Which heads were written ----------------------------------------

    /// A point from which [`Self::heads_written_since`] lists this forest's
    /// heads. `None` without a live database: a branch lists its own.
    pub fn head_point(&self) -> Result<Option<HeadPoint>> {
        let Backend::Rocks { db, namespace } = &self.backend else {
            return Ok(None);
        };
        let Some(db) = db.db() else {
            return Ok(None);
        };
        Ok(Some(HeadPoint {
            database: db.instance(),
            namespace: namespace.clone(),
            sequence: db.tree_heads_point(namespace)?,
        }))
    }

    /// The heads written after `point`, by any handle of the database; for a
    /// forest on a branch, all that the branch and its ancestors wrote.
    /// `None` when they cannot all be listed, or a range of this forest's
    /// keys was deleted: any head may then have moved or lost its root.
    pub fn heads_written_since(&self, point: Option<&HeadPoint>) -> Result<Option<WrittenHeads>> {
        let Backend::Rocks { db, namespace } = &self.backend else {
            return Ok(None);
        };
        let keys = match db {
            KvStore::Overlay(branch) => branch.tree_heads_written(namespace),
            KvStore::Rocks(db) => {
                match point.filter(|p| p.database == db.instance() && p.namespace == *namespace) {
                    Some(point) => db.tree_heads_since(namespace, point.sequence)?,
                    None => None,
                }
            }
        };
        Ok(keys.and_then(|keys| WrittenHeads::parse(&keys, namespace.len() + 1)))
    }

    // ---- Level 2: per-app shard-commitment tree --------------------------

    /// Commit the app's Level-2 shard-commitment tree at `version`. Each
    /// entry is `(shard_id, ShardEntry)`; the leaf key is the shard id, the
    /// value its [`ShardEntry`](crate::ShardEntry) encoding. Returns the app
    /// root (the app's Level-1 [`AppEntry`](crate::AppEntry) commitment).
    pub fn commit_app(
        &self,
        app_address: &[u8],
        version: u64,
        entries: impl IntoIterator<Item = (Vec<u8>, crate::ShardEntry)>,
    ) -> Result<[u8; 32]> {
        let store = self.store(&TreeId::app(app_address));
        let leaves = entries
            .into_iter()
            .map(|(shard_id, e)| (shard_id, e.to_bytes()));
        Ok(commit_pruning(&store, version, leaves)?.0)
    }

    // ---- Level 1: the 256 global trees -----------------------------------

    /// Commit one of the 256 Level-1 global trees at `version`. Each entry is
    /// `(app_address, AppEntry)`; the leaf key is the app address. Returns the
    /// global tree root. The tree index is the app address's first byte — see
    /// [`global_tree_index`](crate::global_tree_index).
    pub fn commit_global(
        &self,
        index: u8,
        version: u64,
        entries: impl IntoIterator<Item = (Vec<u8>, crate::AppEntry)>,
    ) -> Result<[u8; 32]> {
        let store = self.store(&TreeId::global(index));
        let leaves = entries.into_iter().map(|(addr, e)| (addr, e.to_bytes()));
        Ok(commit_pruning(&store, version, leaves)?.0)
    }

    /// Staged variant of [`commit_global`] for the live commit path: commits
    /// the Level-1 global bucket `index` (leaves = `app_address → AppEntry`,
    /// hashed keys, matching `commit_global`/the migration) at `version` and
    /// returns the root plus the raw KV puts to fold into the caller's commit
    /// transaction (so the L1 update is atomic with the L2/L3 shard commits).
    /// Mirrors [`commit_shard_phase_raw_staged`](Self::commit_shard_phase_raw_staged).
    /// `put_value_set` builds on the tree's prior version, so passing only the
    /// apps TOUCHED this frame upserts them while untouched apps in the bucket
    /// persist.
    pub fn commit_global_staged(
        &self,
        index: u8,
        version: u64,
        entries: impl IntoIterator<Item = (Vec<u8>, crate::AppEntry)>,
    ) -> Result<([u8; 32], Vec<(Vec<u8>, Vec<u8>)>)> {
        let store = self.store(&TreeId::global(index));
        let leaves = entries.into_iter().map(|(addr, e)| (addr, e.to_bytes()));
        let (root, batch) = crate::commit_update(&store, version, leaves)?;
        match &store {
            TreeStore::Rocks(s) => Ok((root.0, s.update_puts(&batch)?)),
            TreeStore::Mem(_) => {
                store.apply_update(&batch)?;
                Ok((root.0, Vec::new()))
            }
        }
    }

    /// The current 32-byte root of the Level-1 global bucket `index` at
    /// `version` (the version it was last committed at — track it via a head
    /// marker, as the shard-phase trees do). `None` when the bucket has never
    /// been committed (no app has that first address byte).
    pub fn global_root(&self, index: u8, version: u64) -> Result<Option<[u8; 32]>> {
        let store = self.store(&TreeId::global(index));
        let tree = Sha256Jmt::new(&store);
        Ok(tree.get_root_hash_option(version)?.map(|r| r.0))
    }

    // ---- Pruning ---------------------------------------------------------

    /// Prune superseded nodes of one tree at or below `min_readable_version`,
    /// returning the node count reclaimed.
    pub fn prune_tree(&self, tree: &TreeId, min_readable_version: u64) -> Result<usize> {
        self.store(tree).prune(min_readable_version)
    }

    /// Prune superseded nodes of one `(shard, phase)` tree at or below
    /// `min_readable_version`, returning the node count reclaimed.
    pub fn prune_shard_phase(
        &self,
        shard_id: &[u8],
        phase: Phase,
        min_readable_version: u64,
    ) -> Result<usize> {
        self.store(&TreeId::shard_phase(shard_id, phase))
            .prune(min_readable_version)
    }

    /// Where the first batch of [`Self::prune_shard_phase_batch`] can start,
    /// found without a lock (see [`crate::RocksTreeStore::first_stale_record`]).
    /// `None` for an in-memory forest, whose batch is the whole tree.
    pub fn shard_phase_first_stale(
        &self,
        shard_id: &[u8],
        phase: Phase,
    ) -> Result<Option<Vec<u8>>> {
        match self.store(&TreeId::shard_phase(shard_id, phase)) {
            TreeStore::Rocks(store) => store.first_stale_record().map(Some),
            TreeStore::Mem(_) => Ok(None),
        }
    }

    /// One bounded batch of [`Self::prune_shard_phase`]: at most
    /// `max_records` stale records from `from` on (see
    /// [`crate::RocksTreeStore::prune_batch`]). Returns the nodes reclaimed
    /// and where the next batch starts, if any; the batch also ends once
    /// `stop` says so, checked after each record. An in-memory forest prunes
    /// the whole tree at once.
    pub fn prune_shard_phase_batch(
        &self,
        shard_id: &[u8],
        phase: Phase,
        min_readable_version: u64,
        from: Option<&[u8]>,
        max_records: usize,
        stop: &dyn Fn() -> bool,
    ) -> Result<(usize, Option<Vec<u8>>)> {
        match self.store(&TreeId::shard_phase(shard_id, phase)) {
            TreeStore::Rocks(store) => {
                store.prune_batch_until(min_readable_version, from, max_records, stop)
            }
            TreeStore::Mem(store) => Ok((store.prune(min_readable_version)?, None)),
        }
    }

    /// The key hashes of one shard/phase tree holding leaf values below its
    /// retention watermark, each with the oldest version it holds, found
    /// without deleting or locking (see
    /// [`crate::RocksTreeStore::value_prune_candidates`]), and the records
    /// read. An in-memory forest keeps its values, so has none.
    pub fn shard_phase_value_candidates(
        &self,
        shard_id: &[u8],
        phase: Phase,
        min_readable_version: u64,
        budget: &mut usize,
    ) -> Result<(Vec<crate::SupersededKey>, usize)> {
        match self.store(&TreeId::shard_phase(shard_id, phase)) {
            TreeStore::Rocks(store) => store.value_prune_candidates(min_readable_version, budget),
            TreeStore::Mem(_) => Ok((Vec::new(), 0)),
        }
    }

    /// Delete the superseded leaf values of `keys` in one shard/phase
    /// tree below its retention watermark (see
    /// [`crate::RocksTreeStore::prune_values_of`]): the number deleted and
    /// the number of `keys` judged before `stop` said so.
    pub fn prune_shard_phase_values_of(
        &self,
        shard_id: &[u8],
        phase: Phase,
        min_readable_version: u64,
        keys: &[crate::SupersededKey],
        budget: &mut usize,
        stop: &dyn Fn() -> bool,
    ) -> Result<(usize, usize)> {
        match self.store(&TreeId::shard_phase(shard_id, phase)) {
            TreeStore::Rocks(store) => {
                store.prune_values_of(min_readable_version, keys, budget, stop)
            }
            TreeStore::Mem(_) => Ok((0, keys.len())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_referenced_subtree_node_is_not_an_empty_shard() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::CoordinatedDb::new(rocksdb::DB::open_default(dir.path()).unwrap());
        let namespace = b"checkpoint-test/";
        let forest = Forest::with_namespace(db.clone(), namespace);
        let app = [7; 32];
        let phase = Phase::VertexAdds;
        let mut left = vec![0; 32];
        left[31] = 1;
        let mut right = left.clone();
        right[0] = 0x80;
        forest
            .commit_shard_phase_raw(&app, phase, 0, vec![(left, vec![1]), (right, vec![2])])
            .unwrap();
        assert_ne!(
            forest
                .app_subtree_root(&app, phase, 0, &[false; 4])
                .unwrap(),
            [0; 32]
        );
        let root_key = NodeKey::new(0, NibblePath::new(vec![]));
        let Node::Internal(root) = forest
            .shard_phase_reader(&app, phase)
            .get_node_option(&root_key)
            .unwrap()
            .unwrap()
        else {
            panic!("expected branch");
        };
        let (nibble, child) = root.children_sorted().next().unwrap();
        let key = root_key.gen_child_node_key(child.version, nibble);
        let mut encoded = namespace.to_vec();
        encoded.extend_from_slice(&TreeId::shard_phase(&app, phase).prefix());
        encoded.push(b'n');
        encoded.extend_from_slice(&borsh::to_vec(&key).unwrap());
        assert!(db.get(&encoded).unwrap().is_some());
        db.delete(encoded).unwrap();
        assert!(forest
            .app_subtree_root(&app, phase, 0, &[false; 4])
            .is_err());
        // A path with no referenced child is still an honestly empty subtree.
        assert_eq!(
            forest
                .app_subtree_root(&app, phase, 0, &[false, true, false, false])
                .unwrap(),
            [0; 32]
        );
    }

    /// A timed commit writes what the staged one does, and counts the reads
    /// and time of its parts.
    #[test]
    fn a_timed_commit_writes_the_same_and_counts_its_reads() {
        let (app, phase) = ([7; 32], Phase::VertexAdds);
        let key = |first: u8, last: u8| {
            let mut key = vec![0; 32];
            (key[0], key[31]) = (first, last);
            key
        };
        let open = |dir: &tempfile::TempDir| {
            let db = crate::CoordinatedDb::new(rocksdb::DB::open_default(dir.path()).unwrap());
            let forest = Forest::with_namespace(db.clone(), b"timed-commit-test/");
            let leaves = vec![(key(0, 1), vec![1]), (key(0x80, 1), vec![2])];
            forest
                .commit_shard_phase_raw(&app, phase, 0, leaves)
                .unwrap();
            (db, forest)
        };
        // Splits the first leaf's place, moving that leaf without its value.
        let change = || vec![(key(0, 2), vec![3])];
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (_, staged) = open(&dirs[0]);
        let expected = staged
            .commit_shard_phase_raw_staged(&app, phase, 1, change())
            .unwrap();
        let (db, timed) = open(&dirs[1]);
        let mut parts = TreeCommitTiming::default();
        let written = timed
            .commit_shard_phase_raw_timed(&app, phase, 1, change(), &mut parts)
            .unwrap();
        assert_eq!(written, expected, "timed_commit_same");
        assert!(
            parts.node_reads > 0 && parts.node_read > std::time::Duration::ZERO,
            "node_reads_counted: {parts:?}"
        );
        assert!(
            parts.node_read <= parts.insert,
            "the reads are inside the insert: {parts:?}"
        );
        assert_eq!(
            (
                parts.value_seeks,
                parts.size_sum_reads,
                parts.size_sum_fallbacks
            ),
            (1, 1, 0),
            "size_reads_counted: the moved leaf's value and the untouched leaf's sum"
        );
        assert_eq!(
            parts.total(),
            parts.insert + parts.size_sums + parts.node_puts
        );
        assert!(parts.size_sums > std::time::Duration::ZERO);
        assert!(parts.node_puts > std::time::Duration::ZERO);

        // A tree without its stored sums walks for them.
        let mut sizes = b"timed-commit-test/".to_vec();
        sizes.extend_from_slice(&TreeId::shard_phase(&app, phase).prefix());
        sizes.push(b'z');
        let rows: Vec<_> = db
            .prefix_iterator(&sizes)
            .map(|row| row.unwrap().0)
            .take_while(|key| key.starts_with(&sizes))
            .collect();
        assert!(!rows.is_empty(), "premise: the first commit stored sums");
        for row in rows {
            db.delete(row).unwrap();
        }
        let mut parts = TreeCommitTiming::default();
        let written = timed
            .commit_shard_phase_raw_timed(&app, phase, 1, change(), &mut parts)
            .unwrap();
        assert_eq!(written, expected, "the walked sums are the stored ones");
        assert_eq!(parts.size_sum_fallbacks, 1, "fallbacks_counted: {parts:?}");
    }

    /// The checked layout reads what the count and the size read of a whole
    /// tree, at any path, and is an error, never a smaller subtree, once a
    /// node or value under the path is lost. No root is no layout.
    #[test]
    fn a_checked_layout_is_the_count_and_size_or_an_error() {
        let namespace = b"checked-layout-test/";
        let (app, phase) = ([7; 32], Phase::VertexAdds);
        let leaves: Vec<(Vec<u8>, Vec<u8>)> = (0u8..64)
            .map(|i| {
                let mut key = vec![i; 32];
                key[0] = i.wrapping_mul(37);
                key[1] = i.wrapping_mul(91);
                (key, vec![i; 1 + i as usize])
            })
            .collect();
        let build = || {
            let dir = tempfile::tempdir().unwrap();
            let db = crate::CoordinatedDb::new(rocksdb::DB::open_default(dir.path()).unwrap());
            let forest = Forest::with_namespace(db.clone(), namespace);
            forest
                .commit_shard_phase_raw(&app, phase, 0, leaves.clone())
                .unwrap();
            (dir, db, forest)
        };
        let bits = |first: u8, depth: usize| -> Vec<bool> {
            (0..depth).map(|at| first >> (7 - at) & 1 == 1).collect()
        };
        let (_dir, _db, forest) = build();
        for first in 0..=255u8 {
            for depth in 0..=8 {
                let bits = bits(first, depth);
                let count = forest
                    .app_subtree_leaf_count(&app, phase, 0, &bits)
                    .unwrap();
                let size = forest.app_subtree_size(&app, phase, 0, &bits).unwrap();
                assert_eq!(
                    forest
                        .app_subtree_layout_checked(&app, phase, 0, &bits)
                        .unwrap(),
                    Some((count, size)),
                    "path {bits:?}"
                );
            }
        }
        assert_eq!(
            forest
                .app_subtree_layout_checked(&app, phase, 9, &[])
                .unwrap(),
            None,
            "no root"
        );

        // Lose each child of the root, then each leaf's value.
        let root_key = NodeKey::new(0, NibblePath::new(vec![]));
        let Node::Internal(root) = forest
            .shard_phase_reader(&app, phase)
            .get_node_option(&root_key)
            .unwrap()
            .unwrap()
        else {
            panic!("expected branch");
        };
        let mut tree = namespace.to_vec();
        tree.extend_from_slice(&TreeId::shard_phase(&app, phase).prefix());
        for (nibble, child) in root.children_sorted() {
            let (_dir, db, forest) = build();
            let mut lost = tree.clone();
            lost.push(b'n');
            let key = root_key.gen_child_node_key(child.version, nibble);
            lost.extend_from_slice(&borsh::to_vec(&key).unwrap());
            assert!(db.get(&lost).unwrap().is_some());
            db.delete(lost).unwrap();
            let bits = bits((nibble.as_usize() as u8) << 4, 4);
            assert!(
                forest
                    .app_subtree_layout_checked(&app, phase, 0, &bits)
                    .is_err(),
                "LOST-NODE: a subtree the store lost was read"
            );
        }
    }

    /// The leaves of [`SizedTree`]: two under each of two branches.
    const SIZED_LEAVES: [(u8, u64); 4] = [(0x00, 1), (0x01, 20), (0x10, 300), (0x11, 4000)];

    /// A tree of [`SIZED_LEAVES`] at version 0, for tests that lose a part of
    /// it.
    struct SizedTree {
        _dir: tempfile::TempDir,
        db: crate::CoordinatedDb,
        forest: Forest,
    }

    impl SizedTree {
        const NAMESPACE: &'static [u8] = b"sized-tree-test/";
        const APP: [u8; 32] = [7; 32];
        const PHASE: Phase = Phase::VertexAdds;

        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let db = open_db(dir.path());
            let forest = Forest::with_namespace(db.clone(), Self::NAMESPACE);
            let tree = Self {
                _dir: dir,
                db,
                forest,
            };
            tree.commit(0, SIZED_LEAVES.map(|(first, size)| (first, Some(size))));
            tree
        }

        fn key(first: u8) -> Vec<u8> {
            let mut key = vec![0; 32];
            key[0] = first;
            key
        }

        fn store(&self) -> TreeStore {
            self.forest
                .store(&TreeId::shard_phase(&Self::APP, Self::PHASE))
        }

        /// Give each leaf its size, or remove it.
        fn commit(&self, version: u64, leaves: impl IntoIterator<Item = (u8, Option<u64>)>) {
            let leaves = leaves
                .into_iter()
                .map(|(first, size)| (Self::key(first), size.map(sized_value)));
            change_leaves(&self.store(), version, leaves);
        }

        /// The node at `path` in `version`.
        fn node(&self, version: u64, path: &[usize]) -> NodeKey {
            let mut key = NodeKey::new(version, NibblePath::new(vec![]));
            for step in path {
                let Some(Node::Internal(node)) = self.store().get_node_option(&key).unwrap() else {
                    panic!("expected branch");
                };
                let (nibble, child) = node
                    .children_sorted()
                    .find(|(nibble, _)| nibble.as_usize() == *step)
                    .unwrap();
                key = key.gen_child_node_key(child.version, nibble);
            }
            key
        }

        fn memo(&self, node: &NodeKey) -> Option<u128> {
            self.store().get_size_sum(node).unwrap()
        }

        /// Delete a row of the tree and return it.
        fn lose(&self, tag: u8, key: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let mut row = Self::NAMESPACE.to_vec();
            row.extend_from_slice(&TreeId::shard_phase(&Self::APP, Self::PHASE).prefix());
            row.push(tag);
            row.extend_from_slice(key);
            let value = self.db.get(&row).unwrap().expect("a row to lose");
            self.db.delete(&row).unwrap();
            (row, value)
        }

        /// Lose the memo of `node`.
        fn forget(&self, node: &NodeKey) {
            self.lose(b'z', &borsh::to_vec(node).unwrap());
        }

        /// Lose the first leaf, written at `version`: its value, or its node.
        fn lose_leaf(&self, version: u64, value: bool) -> (Vec<u8>, Vec<u8>) {
            if value {
                let key = [Self::key(0), version.to_be_bytes().to_vec()].concat();
                self.lose(b'v', &key)
            } else {
                let leaf = self.node(version, &[0, 0]);
                self.lose(b'n', &borsh::to_vec(&leaf).unwrap())
            }
        }

        fn size(&self, version: u64) -> u128 {
            self.forest
                .app_subtree_size(&Self::APP, Self::PHASE, version, &[])
                .unwrap()
        }

        fn checked(&self, version: u64) -> Result<Option<(u64, u128)>> {
            self.forest
                .app_subtree_layout_checked(&Self::APP, Self::PHASE, version, &[])
        }
    }

    /// A head whose root node is gone is damage. A tree without a head keeps
    /// its answers: a migrated one at version 0 its root, and a version that
    /// is not there, like a pruned one below the head, zeros.
    #[test]
    fn a_lost_root_under_a_head_is_an_error() {
        let tree = SizedTree::new();
        let (app, phase) = (SizedTree::APP, SizedTree::PHASE);
        let read =
            |version, bits: &[bool]| tree.forest.app_subtree_root(&app, phase, version, bits);
        let whole = read(0, &[]).unwrap();
        assert_ne!(
            whole, [0; 32],
            "HEADLESS-FAILS: a migrated tree has its root"
        );
        assert_eq!(read(3, &[]).unwrap(), [0; 32], "no such version");

        let root = borsh::to_vec(&tree.node(0, &[])).unwrap();
        let (key, value) = tree.lose(b'n', &root);
        assert_eq!(
            read(0, &[]).ok(),
            Some([0; 32]),
            "HEADLESS-FAILS: no head names a version whose root could be lost"
        );

        tree.forest.write_head_version(&app, phase, 0).unwrap();
        for bits in [&[][..], &[false; 4], &[true]] {
            let lost = read(0, bits);
            assert!(
                lost.as_ref()
                    .is_err_and(|error| error.is::<crate::NotHeld>()),
                "LOST-ROOT-ZEROS: {lost:?}"
            );
        }
        tree.db.put(&key, &value).unwrap();
        assert_eq!(read(0, &[]).unwrap(), whole);

        tree.commit(1, [(0x00, Some(9))]);
        tree.forest.write_head_version(&app, phase, 1).unwrap();
        tree.lose(b'n', &root);
        assert_eq!(
            read(0, &[]).ok(),
            Some([0; 32]),
            "PRUNED-FAILS: a version below the head is not held, not damaged"
        );
    }

    /// A phase that a reset emptied reads as empty, also where the reset left
    /// the head behind.
    #[test]
    fn a_reset_phase_is_empty_with_and_without_its_head() {
        let tree = SizedTree::new();
        let (app, phase) = (SizedTree::APP, SizedTree::PHASE);
        tree.forest.write_head_version(&app, phase, 0).unwrap();
        tree.forest.reset_shard_phase_tree(&app, phase).unwrap();
        let read = || tree.forest.app_subtree_root(&app, phase, 0, &[]);
        assert_eq!(read().unwrap(), [0; 32]);
        tree.forest.write_head_version(&app, phase, 0).unwrap();
        assert_eq!(
            read().ok(),
            Some([0; 32]),
            "ORPHAN-IS-LOST: a head a reset left names an empty tree"
        );
    }

    /// A leaf value that carries `size`.
    fn sized_value(size: u64) -> Vec<u8> {
        [vec![0; 32], size.to_be_bytes().to_vec()].concat()
    }

    /// Commit `leaves` at their raw keys, `None` to remove one.
    fn change_leaves(
        store: &TreeStore,
        version: u64,
        leaves: impl IntoIterator<Item = (Vec<u8>, Option<Vec<u8>>)>,
    ) {
        let leaves = leaves
            .into_iter()
            .map(|(key, value)| (crate::shard_path_key_hash(&key), value));
        let (_, batch) = Sha256Jmt::new(store)
            .put_value_set(leaves, version)
            .unwrap();
        store.apply_update(&batch).unwrap();
    }

    /// A search for a past root over a missing node: of an older version, that
    /// version is not retained; of the head, the search fails.
    #[test]
    fn a_search_over_a_missing_node_fails_only_at_the_head() {
        let tree = SizedTree::new();
        let bits = [false; 4];
        let app = SizedTree::APP;
        let phase = SizedTree::PHASE;
        let past = tree.forest.app_subtree_root(&app, phase, 0, &bits).unwrap();
        tree.commit(1, [(0x00, Some(9))]);
        let search = || {
            tree.forest
                .app_subtree_version_of(&app, phase, 1, &bits, past, 720)
        };
        assert_eq!(search().unwrap(), Some(0));

        let older = borsh::to_vec(&tree.node(0, &[0])).unwrap();
        let lost = tree.lose(b'n', &older);
        assert_eq!(search().ok(), Some(None), "PART-HELD-FAILS");
        tree.db.put(&lost.0, &lost.1).unwrap();

        let newest = borsh::to_vec(&tree.node(1, &[0])).unwrap();
        tree.lose(b'n', &newest);
        assert!(search().is_err(), "HEAD-LOSS-READ-AS-PRUNED");
    }

    /// A subtree read reads its version's root node twice. A prune that
    /// removes the version between the two leaves one not held, not a tree
    /// that is damaged.
    #[test]
    fn a_version_pruned_while_its_root_is_read_is_not_held() {
        const READS: usize = 200_000;
        let tree = SizedTree::new();
        let bits = [false; 4];
        let app = SizedTree::APP;
        let phase = SizedTree::PHASE;
        let past = tree.forest.app_subtree_root(&app, phase, 0, &bits).unwrap();
        tree.commit(1, [(0x00, Some(9))]);
        let rows = || -> Vec<_> {
            tree.db
                .iterator(rocksdb::IteratorMode::Start)
                .map(|row| row.unwrap())
                .collect()
        };
        let prune = || {
            tree.forest
                .prune_shard_phase_batch(&app, phase, 1, None, 64, &|| false)
                .unwrap()
        };
        let mut lost = rows();
        assert!(prune().0 > 0, "premise: version 0 is pruned");
        let kept = rows();
        lost.retain(|row| !kept.contains(row));

        let done = std::sync::atomic::AtomicBool::new(false);
        let (mut held, mut gone) = (0, 0);
        let untyped = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    for (key, value) in &lost {
                        tree.db.put(key, value).unwrap();
                    }
                    prune();
                }
            });
            let untyped = (0..READS).find_map(|read| {
                match tree.forest.app_subtree_root_changed(&app, phase, 0, &bits) {
                    Ok((root, _)) if root == past => held += 1,
                    Ok(_) => gone += 1,
                    Err(error) if error.is::<crate::NotHeld>() => {}
                    Err(error) => return Some(format!("read {read}: {error}")),
                }
                None
            });
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            untyped
        });
        assert_eq!(untyped, None, "PRUNED-ROOT-UNTYPED");
        assert!(held > 0 && gone > 0, "premise: {held} held, {gone} gone");
    }

    /// The same of the head's own root node, lost between its two reads: no
    /// prune removes it, so the search fails and does not call it pruned.
    #[test]
    fn a_head_that_loses_its_root_while_it_is_read_is_damage() {
        const READS: usize = 200_000;
        let tree = SizedTree::new();
        let bits = [false; 4];
        let app = SizedTree::APP;
        let phase = SizedTree::PHASE;
        let past = tree.forest.app_subtree_root(&app, phase, 0, &bits).unwrap();
        tree.commit(1, [(0x00, Some(9))]);
        let root = borsh::to_vec(&tree.node(1, &[])).unwrap();
        let (key, value) = tree.lose(b'n', &root);

        let done = std::sync::atomic::AtomicBool::new(false);
        let damage = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    tree.db.put(&key, &value).unwrap();
                    tree.db.delete(&key).unwrap();
                }
            });
            let damage = (0..READS).find_map(|_| {
                tree.forest
                    .app_subtree_version_of(&app, phase, 1, &bits, past, 720)
                    .err()
            });
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            damage
        });
        let damage = damage.expect("HEAD-ROOT-LOSS-READ-AS-PRUNED");
        assert!(damage.to_string().contains("root node is missing"));
    }

    /// A part only an older version names is pruned once it is gone, though
    /// the version's root and sizes are held. One the head names too is
    /// damage, and so is a value whose leaf the head only moved.
    #[test]
    fn a_part_is_pruned_only_if_the_head_does_not_name_it() {
        type Lose = fn(&SizedTree);
        type Case<'a> = (&'a str, Lose, (u8, Option<u64>), &'a [bool], bool);
        let app = SizedTree::APP;
        let phase = SizedTree::PHASE;
        fn lose_node(tree: &SizedTree, version: u64, path: &[usize]) {
            let key = borsh::to_vec(&tree.node(version, path)).unwrap();
            tree.lose(b'n', &key);
        }
        let lose_value: Lose = |tree| drop(tree.lose_leaf(0, true));
        let (changed, removed) = ((0x00, Some(9)), (0x01, None));
        let whole: &[bool] = &[];
        let elsewhere: &[bool] = &[false, false, false, true];
        // What is lost, the head's change, where the part is looked for, and
        // whether it is pruned.
        let cases: [Case; 8] = [
            ("nothing", |_| {}, changed, whole, false),
            ("a branch", |t| lose_node(t, 0, &[0]), changed, whole, true),
            ("a leaf", |t| lose_node(t, 0, &[0, 0]), changed, whole, true),
            ("a value", lose_value, changed, whole, true),
            (
                "a leaf elsewhere",
                |t| lose_node(t, 0, &[0, 0]),
                changed,
                elsewhere,
                false,
            ),
            (
                "the head's leaf",
                |t| lose_node(t, 0, &[0, 1]),
                changed,
                whole,
                false,
            ),
            (
                "the head's branch",
                |t| lose_node(t, 0, &[1]),
                changed,
                whole,
                false,
            ),
            ("a moved leaf's value", lose_value, removed, whole, false),
        ];
        for (what, lose, change, bits, pruned) in cases {
            let tree = SizedTree::new();
            tree.commit(1, [change]);
            lose(&tree);
            let found = tree
                .forest
                .app_subtree_pruned(&app, phase, 0, 1, bits, &|_, _, _| Ok(true));
            let side = if pruned {
                "PRUNED-PART-HELD"
            } else {
                "DAMAGE-PRUNED"
            };
            assert_eq!(found.unwrap(), pruned, "{side}: {what}");
        }

        // Of the blobs only a changed leaf's older one is read.
        let tree = SizedTree::new();
        tree.commit(1, [changed]);
        let pruned = |held: BlobHeld| {
            tree.forest
                .app_subtree_pruned(&app, phase, 0, 1, whole, held)
        };
        let old_lost = pruned(&|key, version, _| Ok((key[0], version) != (0, 0)));
        assert!(old_lost.unwrap(), "PRUNED-PART-HELD: a blob");
        let others_lost = pruned(&|key, _, _| Ok(key[0] == 0));
        assert!(!others_lost.unwrap(), "DAMAGE-PRUNED: blobs");

        // A node of the head's own is missing on the way to the change.
        lose_node(&tree, 1, &[0]);
        let damage = pruned(&|_, _, _| Ok(true));
        assert!(damage.is_err(), "DAMAGE-PRUNED: {damage:?}");
    }

    /// A size read over a lost node or value is as small as ever, but it is
    /// not kept: the checked reader still finds the loss, and the size is
    /// right once the store holds the part again.
    #[test]
    fn a_size_read_over_a_lost_part_is_not_memoized() {
        for value in [false, true] {
            let tree = SizedTree::new();
            let nodes = [&[][..], &[0], &[0, 0]].map(|path| tree.node(0, path));
            let lost = tree.lose_leaf(0, value);
            for node in &nodes {
                tree.forget(node);
            }
            for _ in 0..2 {
                assert_eq!(tree.size(0), 4320);
            }
            let checked = tree.checked(0);
            assert!(
                checked.is_err(),
                "LOST-MEMO: a partial size was trusted: {checked:?}"
            );
            for node in &nodes {
                assert_eq!(tree.memo(node), None, "LOST-MEMO: {node:?}");
            }
            tree.db.put(&lost.0, &lost.1).unwrap();
            assert_eq!(tree.size(0), 4321);
            assert_eq!(tree.memo(&nodes[0]), Some(4321));
            assert_eq!(tree.checked(0).unwrap(), Some((4, 4321)));
        }
    }

    /// A commit memoizes no parent whose sum met a lost node or value, nor a
    /// leaf it moves without its value. The rest of its nodes get their
    /// memos, and the size is right once the store holds the part again.
    #[test]
    fn a_commit_over_a_lost_part_memoizes_no_partial_sum() {
        // What is lost, the sibling's new size, and the whole tree's then. A
        // removed sibling moves the leaf up to its parent's place.
        for (value, sibling, whole) in [
            (false, Some(50), 4351),
            (true, Some(50), 4351),
            (true, None, 4301),
        ] {
            let tree = SizedTree::new();
            let leaf = tree.node(0, &[0, 0]);
            let lost = tree.lose_leaf(0, value);
            tree.forget(&leaf);
            tree.commit(1, [(0x01, sibling)]);
            let checked = tree.checked(1);
            assert!(
                checked.is_err(),
                "LOST-PARENT: a partial size was trusted: {checked:?}"
            );
            for path in [&[][..], &[0]] {
                let node = tree.node(1, path);
                assert_eq!(tree.memo(&node), None, "LOST-PARENT: {node:?}");
            }
            if sibling.is_some() {
                assert_eq!(tree.memo(&tree.node(1, &[0, 1])), Some(50));
            }
            assert_eq!(tree.memo(&tree.node(1, &[1])), Some(4300));
            assert_eq!(tree.size(1), whole - 1);
            tree.db.put(&lost.0, &lost.1).unwrap();
            assert_eq!(tree.size(1), whole);
            assert_eq!(tree.checked(1).unwrap().unwrap().1, whole);
        }
    }

    /// The bulk seed returns the size of what it finds, and memoizes no sum
    /// that met a lost node or value, one lost after its key was removed and
    /// added again included.
    #[test]
    fn a_seed_over_a_lost_part_memoizes_no_partial_sum() {
        for (value, head) in [(false, 0), (true, 0), (true, 2)] {
            let tree = SizedTree::new();
            if head == 2 {
                tree.commit(1, [(0x00, None)]);
                tree.commit(2, [(0x00, Some(1))]);
            }
            let nodes = [&[][..], &[0], &[0, 0]].map(|path| tree.node(head, path));
            let lost = tree.lose_leaf(head, value);
            tree.forest
                .clear_size_index(&SizedTree::APP, SizedTree::PHASE)
                .unwrap();
            let seeded = tree
                .forest
                .seed_size_index(&SizedTree::APP, SizedTree::PHASE, head, &|_| {})
                .unwrap();
            assert_eq!(seeded, 4320);
            let checked = tree.checked(head);
            assert!(
                checked.is_err(),
                "LOST-SEED: a partial size was trusted: {checked:?}"
            );
            for node in &nodes {
                assert_eq!(tree.memo(node), None, "LOST-SEED: {node:?}");
            }
            assert_eq!(tree.memo(&tree.node(head, &[1])), Some(4300));
            tree.db.put(&lost.0, &lost.1).unwrap();
            assert_eq!(tree.size(head), 4321);
            assert_eq!(tree.checked(head).unwrap(), Some((4, 4321)));
        }
    }

    /// An older value of a leaf's key is not the leaf's own: once the newest
    /// is lost, no read, commit or seed takes a sum over the older one for
    /// whole, and the size is right once the store holds the newest again.
    #[test]
    fn a_leafs_older_value_does_not_pass_for_its_own() {
        for seeded in [false, true] {
            let tree = SizedTree::new();
            tree.commit(1, [(0x00, Some(100))]);
            let lost = tree.lose_leaf(1, true);
            // The leaf moves up, so this commit reads its value back.
            tree.commit(2, [(0x01, None)]);
            if seeded {
                tree.forest
                    .clear_size_index(&SizedTree::APP, SizedTree::PHASE)
                    .unwrap();
                let size = tree
                    .forest
                    .seed_size_index(&SizedTree::APP, SizedTree::PHASE, 2, &|_| {})
                    .unwrap();
                assert_eq!(size, 4301);
            }
            assert_eq!(tree.size(2), 4301, "the unchecked size is as ever");
            let checked = tree.checked(2);
            assert!(
                checked.is_err(),
                "OLDER-VALUE: a partial size was trusted: {checked:?}"
            );
            for path in [&[][..], &[0]] {
                let node = tree.node(2, path);
                assert_eq!(tree.memo(&node), None, "OLDER-VALUE: {node:?}");
            }
            tree.db.put(&lost.0, &lost.1).unwrap();
            assert_eq!(tree.size(2), 4400);
            assert_eq!(tree.checked(2).unwrap(), Some((3, 4400)));
        }
    }

    /// What of the first leaf cannot be read.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum FailedRead {
        Memo,
        Node,
        Value,
    }

    /// The store of a [`SizedTree`], with a read of its first leaf that fails
    /// while `failed` names it.
    struct FailingReads {
        store: TreeStore,
        leaf: NodeKey,
        failed: std::cell::Cell<Option<FailedRead>>,
    }

    impl FailingReads {
        fn read(&self, part: FailedRead, first_leaf: bool) -> Result<()> {
            anyhow::ensure!(
                !first_leaf || self.failed.get() != Some(part),
                "the disk failed"
            );
            Ok(())
        }
    }

    impl TreeReader for FailingReads {
        fn get_node_option(&self, node_key: &NodeKey) -> Result<Option<Node>> {
            self.read(FailedRead::Node, *node_key == self.leaf)?;
            self.store.get_node_option(node_key)
        }

        fn get_value_option(
            &self,
            max_version: Version,
            key_hash: KeyHash,
        ) -> Result<Option<OwnedValue>> {
            let first = crate::shard_path_key_hash(&SizedTree::key(0));
            self.read(FailedRead::Value, key_hash == first)?;
            self.store.get_value_option(max_version, key_hash)
        }

        fn get_rightmost_leaf(&self) -> Result<Option<(NodeKey, LeafNode)>> {
            self.store.get_rightmost_leaf()
        }
    }

    impl SizeIndex for FailingReads {
        fn get_size_sum(&self, node_key: &NodeKey) -> Result<Option<u128>> {
            self.read(FailedRead::Memo, *node_key == self.leaf)?;
            self.store.get_size_sum(node_key)
        }

        fn put_size_sum(&self, node_key: &NodeKey, size: u128) -> Result<()> {
            self.store.put_size_sum(node_key, size)
        }
    }

    /// The size a commit at version 1 memoizes for the root, where the first
    /// leaf's sibling gets `size` or is removed.
    fn committed_size(reads: &FailingReads, size: Option<u64>) -> Result<u128> {
        let sibling = crate::shard_path_key_hash(&SizedTree::key(1));
        let (_, update) =
            Sha256Jmt::new(&reads.store).put_value_set([(sibling, size.map(sized_value))], 1)?;
        let timing = &mut TreeCommitTiming::default();
        let sums = crate::store::batch_size_sums(reads, &update.node_batch, timing)?;
        let root = NodeKey::new(1, NibblePath::new(vec![]));
        let root = sums.into_iter().find(|(node, _)| *node == root);
        Ok(root.expect("a complete sum").1)
    }

    /// A store read that fails is not a part the store lost: each size reader
    /// gives the error to its caller and memoizes no sum over the part, and
    /// gives the right size once the read succeeds.
    #[test]
    fn a_failed_read_is_an_error_and_memoizes_nothing() {
        use FailedRead::{Memo, Node as NodeRow, Value};
        type Reader = fn(&FailingReads) -> Result<u128>;
        const HALF: [bool; 3] = [false; 3];
        const FIRST: [bool; 8] = [false; 8];
        let readers: [(&str, Reader, &[FailedRead], u128); 8] = [
            (
                "size",
                |reads| subtree_size(reads, 0, &[]),
                &[Memo, NodeRow, Value],
                4321,
            ),
            (
                "size of a part",
                |reads| subtree_size(reads, 0, &HALF),
                &[Memo, NodeRow, Value],
                4321,
            ),
            (
                "size and gap",
                |reads| Ok(subtree_size_with_gap(reads, 0, &FIRST)?.0),
                &[Memo, NodeRow, Value],
                1,
            ),
            (
                "layout",
                |reads| Ok(subtree_layout_checked(reads, 0, &[])?.expect("a root").1),
                &[Memo, NodeRow, Value],
                4321,
            ),
            (
                "layout of a part",
                |reads| Ok(subtree_layout_checked(reads, 0, &HALF)?.expect("a root").1),
                &[Memo, NodeRow, Value],
                4321,
            ),
            (
                "leaf count",
                |reads| {
                    Ok(subtree_leaf_count_checked(reads, 0, &FIRST)?
                        .expect("a root")
                        .into())
                },
                &[NodeRow],
                1,
            ),
            (
                "commit beside it",
                |reads| committed_size(reads, Some(50)),
                &[Memo, NodeRow, Value],
                4351,
            ),
            (
                "commit that moves it",
                |reads| committed_size(reads, None),
                &[Value],
                4301,
            ),
        ];
        for (name, read, parts, size) in readers {
            for part in parts {
                let tree = SizedTree::new();
                let nodes = [&[][..], &[0], &[0, 0]].map(|path| tree.node(0, path));
                for node in &nodes {
                    tree.forget(node);
                }
                let reads = FailingReads {
                    store: tree.store(),
                    leaf: nodes[2].clone(),
                    failed: std::cell::Cell::new(Some(*part)),
                };
                for _ in 0..2 {
                    let failed = read(&reads);
                    assert!(
                        failed.is_err(),
                        "READ-ERROR: {name}, {part:?}: a failed read gave {failed:?}"
                    );
                    for node in &nodes {
                        assert_eq!(
                            tree.memo(node),
                            None,
                            "READ-ERROR: {name}, {part:?}: {node:?}"
                        );
                    }
                }
                reads.failed.set(None);
                assert_eq!(read(&reads).unwrap(), size, "{name}, {part:?}");
                assert_eq!(tree.size(0), 4321, "{name}, {part:?}");
                assert_eq!(tree.checked(0).unwrap(), Some((4, 4321)));
            }
        }
    }

    /// The same through the forest's own store: a node row that cannot be
    /// decoded fails the reads, the bulk seed and a commit beside it, and
    /// none leaves a memo or a part of the commit.
    #[test]
    fn an_unreadable_node_row_fails_reads_seed_and_commit() {
        let tree = SizedTree::new();
        let nodes = [&[][..], &[0], &[0, 0]].map(|path| tree.node(0, path));
        for node in &nodes {
            tree.forget(node);
        }
        let row = tree.lose_leaf(0, false);
        tree.db.put(&row.0, b"bad").unwrap();
        let (app, phase) = (&SizedTree::APP, SizedTree::PHASE);
        let seed = || tree.forest.seed_size_index(app, phase, 0, &|_| {});
        let commit = || {
            let store = tree.store();
            let sibling = crate::shard_path_key_hash(&SizedTree::key(1));
            let (_, update) =
                Sha256Jmt::new(&store).put_value_set([(sibling, Some(sized_value(50)))], 1)?;
            store.apply_update(&update)
        };
        assert!(tree.forest.app_subtree_size(app, phase, 0, &[]).is_err());
        assert!(tree
            .forest
            .app_subtree_size_with_gap(app, phase, 0, &[])
            .is_err());
        assert!(tree
            .forest
            .app_subtree_leaf_count_checked(app, phase, 0, &[false; 8])
            .is_err());
        assert!(tree.checked(0).is_err());
        assert!(seed().is_err());
        assert!(commit().is_err());
        for node in &nodes {
            assert_eq!(tree.memo(node), None, "{node:?}");
        }
        assert_eq!(tree.checked(1).unwrap(), None, "no part of the commit");

        tree.db.put(&row.0, &row.1).unwrap();
        assert_eq!(seed().unwrap(), 4321);
        assert_eq!(tree.memo(&nodes[0]), Some(4321));
        commit().unwrap();
        assert_eq!(tree.checked(1).unwrap(), Some((4, 4351)));
    }

    /// Where nothing is lost, commits and the bulk seed memoize every node a
    /// readable version holds, at the sum of the leaves under it, through
    /// added, resized and removed leaves and a prune. The seed knows only the
    /// newest value of a key, so it leaves out the nodes over an older one.
    #[test]
    fn every_node_of_a_whole_tree_is_memoized() {
        /// Sum `node` from its leaves alone and note each node's sum.
        fn sum(
            store: &TreeStore,
            node: NodeKey,
            leaf_size: &mut dyn FnMut(&NodeKey, KeyHash) -> Option<u128>,
            sums: &mut HashMap<NodeKey, Option<u128>>,
        ) -> Option<u128> {
            let total = match store.get_node_option(&node).unwrap().expect("a whole tree") {
                Node::Null => return Some(0),
                Node::Leaf(leaf) => leaf_size(&node, leaf.key_hash()),
                Node::Internal(int) => int
                    .children_sorted()
                    .map(|(nibble, child)| {
                        let child = node.gen_child_node_key(child.version, nibble);
                        sum(store, child, leaf_size, sums)
                    })
                    // Visit every child, also after one without a size.
                    .collect::<Vec<_>>()
                    .into_iter()
                    .sum(),
            };
            sums.insert(node, total);
            total
        }
        const HEAD: u64 = 7;
        let phase = Phase::VertexAdds;
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 11) % below
        };
        let dir = tempfile::tempdir().unwrap();
        let forests = [Forest::in_memory(), Forest::new(open_db(dir.path()))];
        // Leaves of old versions whose key was resized or removed since.
        let mut outdated = 0;
        for tree in 0..60u8 {
            let app = [tree; 32];
            let stores = forests
                .each_ref()
                .map(|forest| forest.store(&TreeId::shard_phase(&app, phase)));
            let mut live: Vec<Vec<u8>> = Vec::new();
            for version in 0..=HEAD {
                let mut changes: HashMap<Vec<u8>, Option<Vec<u8>>> = HashMap::new();
                for _ in 0..1 + random(12) {
                    let value = match random(4) {
                        0 => vec![1; 5],
                        _ => sized_value(random(1 << 40)),
                    };
                    if live.is_empty() || random(3) == 0 {
                        // Few first bytes, so that branches fall deep too.
                        let mut key = vec![0; 32];
                        key[0] = random(4) as u8 * 0x11;
                        key[1] = random(256) as u8;
                        if !live.contains(&key) {
                            live.push(key.clone());
                        }
                        changes.insert(key, Some(value));
                    } else {
                        let at = random(live.len() as u64) as usize;
                        if live.len() > 1 && random(2) == 0 {
                            let key = live.swap_remove(at);
                            // One added in this commit is not in the tree yet.
                            if changes.remove(&key).is_none() {
                                changes.insert(key, None);
                            } else {
                                live.push(key.clone());
                                changes.insert(key, Some(value));
                            }
                        } else {
                            changes.insert(live[at].clone(), Some(value));
                        }
                    }
                }
                for store in &stores {
                    change_leaves(store, version, changes.clone());
                }
            }
            let oldest = if tree % 2 == 0 { 0 } else { HEAD / 2 };
            for (forest, store) in forests.iter().zip(&stores) {
                if oldest > 0 {
                    forest.prune_shard_phase(&app, phase, oldest).unwrap();
                }
                let check =
                    |step: &str, leaf_size: &mut dyn FnMut(&NodeKey, KeyHash) -> Option<u128>| {
                        let mut sums = HashMap::new();
                        for version in oldest..=HEAD {
                            let root = NodeKey::new(version, NibblePath::new(vec![]));
                            sum(store, root, leaf_size, &mut sums);
                        }
                        for (node, sum) in sums {
                            assert_eq!(
                                store.get_size_sum(&node).unwrap(),
                                sum,
                                "WHOLE-DIFFERS: {step}, tree {tree}, {node:?}"
                            );
                        }
                    };
                let value =
                    |version: u64, key: KeyHash| store.get_value_option(version, key).unwrap();
                check("commit", &mut |node, key| {
                    let own = value(node.version(), key).expect("a whole tree");
                    Some(crate::vertex_leaf_size(&own))
                });
                if forest.db().is_none() {
                    continue;
                }
                forest.clear_size_index(&app, phase).unwrap();
                forest.seed_size_index(&app, phase, HEAD, &|_| {}).unwrap();
                check("seed", &mut |node, key| {
                    let own = value(node.version(), key).expect("a whole tree");
                    if value(HEAD, key).as_ref() != Some(&own) {
                        outdated += 1;
                        return None;
                    }
                    Some(crate::vertex_leaf_size(&own))
                });
            }
        }
        assert!(outdated > 100, "{outdated}");
    }

    /// No split point is chosen over a node the store lost: the side it
    /// roots is not an empty one to pass, nor to wait for data in.
    #[test]
    fn a_split_point_over_a_lost_node_is_an_error() {
        let namespace = b"lost-split-side-test/";
        let (app, phase) = ([7; 32], Phase::VertexAdds);
        let key = |first: u8| {
            let mut key = vec![0; 32];
            key[0] = first;
            key
        };
        // Both sides of bit 3 hold data, and each divides again below it.
        let split = SplitBifurcation::Children(vec![bit_path("0000"), bit_path("0001")]);
        for lost in [0, 1] {
            let dir = tempfile::tempdir().unwrap();
            let db = crate::CoordinatedDb::new(rocksdb::DB::open_default(dir.path()).unwrap());
            let forest = Forest::with_namespace(db.clone(), namespace);
            let leaves = [0x00, 0x08, 0x10, 0x18].map(|first| (key(first), vec![first]));
            forest
                .commit_shard_phase_raw(&app, phase, 0, leaves)
                .unwrap();
            let point = |reachable: bool| {
                forest.first_split_bifurcation(&app, phase, 0, &[], 16, &|side: &[bool]| {
                    reachable && side.len() == 4
                })
            };
            assert_eq!(point(false).unwrap(), split);
            assert_eq!(point(true).unwrap(), split);
            let root_key = NodeKey::new(0, NibblePath::new(vec![]));
            let Node::Internal(root) = forest
                .shard_phase_reader(&app, phase)
                .get_node_option(&root_key)
                .unwrap()
                .unwrap()
            else {
                panic!("expected branch");
            };
            let (nibble, child) = root.children_sorted().nth(lost).unwrap();
            let node = root_key.gen_child_node_key(child.version, nibble);
            let mut encoded = namespace.to_vec();
            encoded.extend_from_slice(&TreeId::shard_phase(&app, phase).prefix());
            encoded.push(b'n');
            encoded.extend_from_slice(&borsh::to_vec(&node).unwrap());
            assert!(db.get(&encoded).unwrap().is_some());
            db.delete(encoded).unwrap();
            for reachable in [false, true] {
                let point = point(reachable);
                assert!(
                    point.is_err(),
                    "LOST-SIDE: a split point was read over lost child {lost}: {point:?}"
                );
            }
        }
    }

    /// Over a whole tree the checked count is the count, and a split point is
    /// the one the counts give, on random shards of trees of every shape.
    #[test]
    fn checked_counts_and_split_points_equal_the_old_ones_on_whole_trees() {
        const BUDGET: usize = 24;
        let (app, phase) = ([7; 32], Phase::VertexAdds);
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 11) % below
        };
        let bit = |key: &[u8], i: usize| key[i / 8] >> (7 - i % 8) & 1 == 1;
        // Children, withheld and unsplittable points, all to be met.
        let mut met = [0usize; 3];
        for tree in 0..150 {
            let forest = Forest::in_memory();
            // Keys that share prefixes of random lengths, so that branches
            // fall at every depth.
            let mut keys: Vec<Vec<u8>> = Vec::new();
            for _ in 0..2 + random(40) {
                let mut key: Vec<u8> = (0..32).map(|_| random(256) as u8).collect();
                if !keys.is_empty() {
                    let near = keys[random(keys.len() as u64) as usize].clone();
                    let shared = random(5) as usize;
                    key[..shared].copy_from_slice(&near[..shared]);
                    let mask = 0xffu8 << random(8);
                    key[shared] = near[shared] & mask | key[shared] & !mask;
                }
                keys.push(key);
            }
            keys.sort();
            keys.dedup();
            // Two commits, so that nodes stand at different versions.
            let (first, second) = keys.split_at(keys.len() / 2);
            for (version, keys) in [first, second].into_iter().enumerate() {
                let leaves = keys.iter().map(|key| (key.clone(), key.clone()));
                forest
                    .commit_shard_phase_raw(&app, phase, version as u64, leaves)
                    .unwrap();
            }
            for _ in 0..40 {
                let depth = random(34) as usize;
                let shard: Vec<bool> = if random(4) == 0 {
                    (0..depth).map(|_| random(2) == 1).collect()
                } else {
                    let near = &keys[random(keys.len() as u64) as usize];
                    (0..depth).map(|i| bit(near, i)).collect()
                };
                let count =
                    |bits: &[bool]| forest.app_subtree_leaf_count(&app, phase, 1, bits).unwrap();
                assert_eq!(
                    forest
                        .app_subtree_leaf_count_checked(&app, phase, 1, &shard)
                        .unwrap(),
                    Some(count(&shard)),
                    "COUNT-DIFFERS: tree {tree}, shard {shard:?}"
                );
                let salt = random(4) as usize;
                let reach = |side: &[bool]| salt == 0 && side.len().is_multiple_of(3);
                let mut expected = SplitBifurcation::Unsplittable;
                let mut prefix = shard.clone();
                for _ in 0..BUDGET {
                    if count(&shard) < 2 {
                        break;
                    }
                    let sides = [false, true].map(|bit| [&prefix[..], &[bit]].concat());
                    let empty = match [count(&sides[0]) > 0, count(&sides[1]) > 0] {
                        [true, true] => {
                            expected = SplitBifurcation::Children(sides.to_vec());
                            break;
                        }
                        [true, false] => 1,
                        [false, true] => 0,
                        [false, false] => break,
                    };
                    if reach(&sides[empty]) {
                        expected = SplitBifurcation::Withheld(sides[empty].clone());
                        break;
                    }
                    prefix = sides[1 - empty].clone();
                }
                met[match expected {
                    SplitBifurcation::Children(_) => 0,
                    SplitBifurcation::Withheld(_) => 1,
                    SplitBifurcation::Unsplittable => 2,
                }] += 1;
                assert_eq!(
                    forest
                        .first_split_bifurcation(&app, phase, 1, &shard, BUDGET, &reach)
                        .unwrap(),
                    expected,
                    "SPLIT-DIFFERS: tree {tree}, shard {shard:?}"
                );
            }
        }
        assert!(met.iter().all(|met| *met >= 100), "{met:?}");
    }

    /// A proof whose sibling the store lost (the width-1 sibling of the
    /// proven key's nibble, an internal node, or a lone leaf in a sibling
    /// range) fails, naming the lost node, instead of panicking the
    /// caller's thread.
    #[test]
    fn a_proof_reading_a_lost_sibling_is_an_error() {
        let namespace = b"lost-sibling-test/";
        let (app, phase) = ([7; 32], Phase::VertexAdds);
        let key = |first: u8| {
            let mut key = vec![0; 32];
            key[0] = first;
            key[31] = first;
            key
        };
        // Root children: nibble 0 an internal node, 1 the proven key's, 3 a
        // lone leaf.
        for lost in [0, 2] {
            let dir = tempfile::tempdir().unwrap();
            let db = crate::CoordinatedDb::new(rocksdb::DB::open_default(dir.path()).unwrap());
            let forest = Forest::with_namespace(db.clone(), namespace);
            let leaves: Vec<_> = [0x01, 0x02, 0x11, 0x12, 0x31]
                .into_iter()
                .map(|first| (key(first), vec![first]))
                .collect();
            forest
                .commit_shard_phase_raw(&app, phase, 0, leaves)
                .unwrap();
            assert!(forest
                .shard_phase_get_with_proof_raw(&app, phase, 0, &key(0x11))
                .is_ok());
            let root_key = NodeKey::new(0, NibblePath::new(vec![]));
            let Node::Internal(root) = forest
                .shard_phase_reader(&app, phase)
                .get_node_option(&root_key)
                .unwrap()
                .unwrap()
            else {
                panic!("expected branch");
            };
            let (nibble, child) = root.children_sorted().nth(lost).unwrap();
            let lost = root_key.gen_child_node_key(child.version, nibble);
            let mut encoded = namespace.to_vec();
            encoded.extend_from_slice(&TreeId::shard_phase(&app, phase).prefix());
            encoded.push(b'n');
            encoded.extend_from_slice(&borsh::to_vec(&lost).unwrap());
            assert!(db.get(&encoded).unwrap().is_some());
            db.delete(encoded).unwrap();
            let error = forest
                .shard_phase_get_with_proof_raw(&app, phase, 0, &key(0x11))
                .unwrap_err();
            assert!(
                error.to_string().contains(&format!("{lost:?}")),
                "{error:#}"
            );
        }
    }

    /// Unified tree: `app_subtree_root` reads per-shard commitments as
    /// in-place subtrees of the ONE app tree — nibble-aligned, non-nibble-aligned
    /// (6-bit), and empty — and the empty path is the JMT root over ALL shards.
    /// Descend-to-bifurcation + empty-split guard: the split cuts where the
    /// data actually branches (both children non-empty), skips uniform prefix
    /// bits, and refuses to split an un-splittable shard.
    #[test]
    fn first_split_bifurcation_finds_the_real_branch() {
        let forest = Forest::in_memory();
        let app = b"quil-app-address-0123456789abcd!".to_vec();
        let phase = Phase::VertexAdds;
        let key = |b0: u8, b1: u8, tag: u8| -> Vec<u8> {
            let mut k = vec![0u8; 32];
            k[0] = b0;
            k[1] = b1;
            k[31] = tag;
            k
        };

        // All leaves share the top 3 bits (0x00 / 0x10 → 0b000...), so the data
        // does NOT divide at bit 0/1/2 — only DEEPER. A naive immediate split
        // would leave a child empty; the bifurcation finder must descend.
        //   0x00.. (0b0000_0000)  and  0x10.. (0b0001_0000)  → first differ at bit 3.
        let leaves = vec![
            (key(0x00, 0x00, 1), vec![0xCC, 1]),
            (key(0x00, 0x11, 2), vec![0xCC, 2]),
            (key(0x10, 0x00, 3), vec![0xDD, 3]),
            (key(0x10, 0x22, 4), vec![0xDD, 4]),
        ];
        forest
            .commit_shard_phase_raw(&app, phase, 0, leaves)
            .unwrap();

        // Whole app (shard_bits = []): the branch is at bit 3 (top 3 bits uniform).
        // No region counts as reachable here: this checks the descent alone.
        let SplitBifurcation::Children(children) = forest
            .first_split_bifurcation(&app, phase, 0, &[], 16, &|_| false)
            .unwrap()
        else {
            panic!("app has 4 leaves that branch → a bifurcation exists");
        };
        assert_eq!(children.len(), 2, "binary bifurcation");
        // Both children are non-empty (the empty-split guarantee).
        for c in &children {
            assert!(
                forest.app_subtree_leaf_count(&app, phase, 0, c).unwrap() >= 1,
                "each child of the bifurcation is data-bearing: {c:?}"
            );
        }
        // The branch is at bit 3: children are [0,0,0,0] and [0,0,0,1] (bits 0-2
        // uniform-false, diverging at bit 3), each holding 2 leaves.
        assert_eq!(children[0], vec![false, false, false, false]);
        assert_eq!(children[1], vec![false, false, false, true]);
        assert_eq!(
            forest
                .app_subtree_leaf_count(&app, phase, 0, &children[0])
                .unwrap(),
            2
        );
        assert_eq!(
            forest
                .app_subtree_leaf_count(&app, phase, 0, &children[1])
                .unwrap(),
            2
        );

        // Empty-split guard: a shard with a single leaf is unsplittable → None.
        let single = Forest::in_memory();
        single
            .commit_shard_phase_raw(&app, phase, 0, vec![(key(0x00, 0x00, 1), vec![0xAB])])
            .unwrap();
        assert_eq!(
            single.app_subtree_leaf_count(&app, phase, 0, &[]).unwrap(),
            1
        );
        assert_eq!(
            single
                .first_split_bifurcation(&app, phase, 0, &[], 16, &|_| false)
                .unwrap(),
            SplitBifurcation::Unsplittable,
            "empty-split guard: a single-leaf shard does not split"
        );
        // An empty shard is likewise unsplittable.
        assert_eq!(
            single
                .first_split_bifurcation(&app, phase, 0, &[true], 16, &|_| false)
                .unwrap(),
            SplitBifurcation::Unsplittable,
            "empty-split guard: an empty shard does not split"
        );
    }

    /// Coin addresses begin with the bits of a key's first byte here; outputs
    /// reach only regions below the Poseidon bound (`0x3064…`).
    fn forest_with_first_bytes(app: &[u8], first_bytes: &[u8]) -> Forest {
        let forest = Forest::in_memory();
        let leaves = first_bytes.iter().enumerate().map(|(i, b0)| {
            let mut key = vec![0u8; 32];
            key[0] = *b0;
            key[31] = i as u8;
            (key, vec![0xCC, i as u8])
        });
        forest
            .commit_shard_phase_raw(app, Phase::VertexAdds, 0, leaves)
            .unwrap();
        forest
    }

    fn bit_path(s: &str) -> Vec<bool> {
        s.chars().map(|c| c == '1').collect()
    }

    /// RC devnet M11: shard 001 held data only under 00100 and 00101, so the
    /// split descended past 0011 and registered it as a spine with no
    /// committee; a claim output addressed 0x3042… was committed there and
    /// never delivered. The split must wait until 0011 holds data.
    #[test]
    fn a_split_never_passes_an_empty_side_outputs_reach() {
        let app = b"quil-app-address-0123456789abcd!".to_vec();
        let reach = &crate::bit_path_reaches_outputs;
        let sparse = forest_with_first_bytes(&app, &[0x20, 0x22, 0x28, 0x2a]);
        assert_eq!(
            sparse
                .first_split_bifurcation(&app, Phase::VertexAdds, 0, &bit_path("001"), 16, reach)
                .unwrap(),
            SplitBifurcation::Withheld(bit_path("0011")),
            "0011 is empty but below the bound: the split is withheld"
        );
        // RC devnet M9: 001 with data only under 001000/001001 left both 00101
        // and 0011 as spines. The first empty reachable side withholds it.
        let m9 = forest_with_first_bytes(&app, &[0x20, 0x21, 0x24, 0x25]);
        assert_eq!(
            m9.first_split_bifurcation(&app, Phase::VertexAdds, 0, &bit_path("001"), 16, reach)
                .unwrap(),
            SplitBifurcation::Withheld(bit_path("0011")),
        );
        // Recovery: once a vertex lands in 0011, the same shard splits there.
        let filled = forest_with_first_bytes(&app, &[0x20, 0x22, 0x28, 0x2a, 0x30]);
        assert_eq!(
            filled
                .first_split_bifurcation(&app, Phase::VertexAdds, 0, &bit_path("001"), 16, reach)
                .unwrap(),
            SplitBifurcation::Children(vec![bit_path("0010"), bit_path("0011")]),
        );
    }

    /// Sides wholly above the bound never receive an output, so the descent
    /// still passes them: the root of Poseidon-addressed data splits at 000 /
    /// 001 with spines 1 and 01, exactly as before.
    #[test]
    fn a_split_still_passes_sides_no_output_reaches() {
        let app = b"quil-app-address-0123456789abcd!".to_vec();
        let reach = &crate::bit_path_reaches_outputs;
        let forest = forest_with_first_bytes(&app, &[0x00, 0x10, 0x20, 0x2f]);
        assert_eq!(
            forest
                .first_split_bifurcation(&app, Phase::VertexAdds, 0, &[], 16, reach)
                .unwrap(),
            SplitBifurcation::Children(vec![bit_path("000"), bit_path("001")]),
        );
        // At the bound's edge (mainnet's 00110): 0x30 0x00.. and 0x30 0x41..
        // differ at bit 9; every side passed on the way (001101, 0011001,
        // 00110001, 001100001) lies above 0x3064….
        let edge = Forest::in_memory();
        let leaves = [(0x00u8, 1u8), (0x41, 2)].map(|(b1, tag)| {
            let mut key = vec![0u8; 32];
            key[0] = 0x30;
            key[1] = b1;
            key[31] = tag;
            (key, vec![tag])
        });
        edge.commit_shard_phase_raw(&app, Phase::VertexAdds, 0, leaves)
            .unwrap();
        assert_eq!(
            edge.first_split_bifurcation(&app, Phase::VertexAdds, 0, &bit_path("00110"), 16, reach)
                .unwrap(),
            SplitBifurcation::Children(vec![bit_path("0011000000"), bit_path("0011000001")]),
        );
    }

    #[test]
    fn app_subtree_root_reads_unified_shard_commitments() {
        use jmt::storage::{NibblePath, Node, NodeKey, TreeReader};
        use sha2::Sha256;

        let forest = Forest::in_memory();
        let app = b"quil-app-address-0123456789abcd!".to_vec(); // 32B
        let phase = Phase::VertexAdds;

        // The 6-bit spike's layout, but committed THROUGH the Forest into ONE app tree:
        // 8 leaves under 1st-nibble 0 (byte0 0x00..0x07) + one under nibble 8
        // (0x80) so the app-tree root is a real internal node.
        let key = |b0: u8| -> Vec<u8> {
            let mut k = vec![0u8; 32];
            k[0] = b0;
            k[31] = b0;
            k
        };
        let mut leaves: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for b in 0u8..8 {
            leaves.push((key(b), vec![0xCC, b]));
        }
        leaves.push((key(0x80), vec![0xDD, 0]));
        let app_root = forest
            .commit_shard_phase_raw(&app, phase, 0, leaves)
            .unwrap();

        // (1) Empty path ⇒ the whole app-phase root (JMT root over ALL shards).
        assert_eq!(
            forest.app_subtree_root(&app, phase, 0, &[]).unwrap(),
            app_root
        );

        // (2) The two 6-bit shards X=000000, Y=000001 read as distinct, non-empty
        //     subtree roots via the non-nibble-aligned descent.
        let bits_x = crate::prefix_to_bits(&[0u32], 6);
        let bits_y = crate::prefix_to_bits(&[1u32], 6);
        let sx = forest.app_subtree_root(&app, phase, 0, &bits_x).unwrap();
        let sy = forest.app_subtree_root(&app, phase, 0, &bits_y).unwrap();
        assert_ne!(sx, sy);
        assert_ne!(sx, [0u8; 32]);
        assert_ne!(sy, [0u8; 32]);

        // (2b) Cross-check against the manual 6-bit-spike descent: they MUST equal
        //      the width-4 sub-ranges of the 2nd-nibble internal node.
        let store = forest.shard_phase_reader(&app, phase);
        let root_key = NodeKey::new(0, NibblePath::new(vec![]));
        let root_int = match store.get_node_option(&root_key).unwrap().unwrap() {
            Node::Internal(n) => n,
            o => panic!("root not internal: {o:?}"),
        };
        let (nib0, ver0) = root_int
            .children_sorted()
            .map(|(n, c)| (n, c.version))
            .next()
            .unwrap();
        let n2 = match store
            .get_node_option(&root_key.gen_child_node_key(ver0, nib0))
            .unwrap()
            .unwrap()
        {
            Node::Internal(n) => n,
            o => panic!("2nd-nibble not internal: {o:?}"),
        };
        assert_eq!(
            sx,
            n2.subtree_hash::<Sha256>(0, 4),
            "shard X == subtree [0,4)"
        );
        assert_eq!(
            sy,
            n2.subtree_hash::<Sha256>(4, 4),
            "shard Y == subtree [4,8)"
        );

        // (3) Nibble-aligned 4-bit prefix (1st-nibble 0) == the 2nd-nibble node
        //     hash — the child the root commits to.
        let n0 = forest
            .app_subtree_root(&app, phase, 0, &[false; 4])
            .unwrap();
        assert_eq!(n0, n2.hash::<Sha256>(), "nibble-aligned shard == node hash");

        // (4) Empty shard (6-bit prefix 111111 = 63, no data) → placeholder.
        let bits_empty = crate::prefix_to_bits(&[63u32], 6);
        assert_eq!(
            forest
                .app_subtree_root(&app, phase, 0, &bits_empty)
                .unwrap(),
            [0u8; 32],
            "empty shard → all-zero placeholder"
        );
    }

    /// A shard idle under hundreds of a sibling's commits still resolves its
    /// state before its last change: the search counts the shard's own
    /// changes, also when the sibling shares its sub-nibble node.
    #[test]
    fn an_idle_subtree_resolves_its_old_state_past_a_siblings_commits() {
        let forest = Forest::in_memory();
        let app = b"quil-app-address-0123456789abcd!".to_vec();
        let phase = Phase::VertexAdds;
        let key = |b0: u8| -> Vec<u8> {
            let mut k = vec![0u8; 32];
            k[0] = b0;
            k[31] = b0;
            k
        };
        let mut leaves: Vec<(Vec<u8>, Vec<u8>)> =
            (0u8..8).map(|b| (key(b), vec![0xCC, b])).collect();
        leaves.push((key(0x80), vec![0xDD, 0]));
        forest
            .commit_shard_phase_raw(&app, phase, 0, leaves)
            .unwrap();
        // X = 000000 (byte0 0x00..0x03), Y = 000001 (0x04..0x07): one node.
        let bits_x = crate::prefix_to_bits(&[0u32], 6);
        let bits_y = crate::prefix_to_bits(&[1u32], 6);
        let before = forest.app_subtree_root(&app, phase, 0, &bits_x).unwrap();
        forest
            .commit_shard_phase_raw(&app, phase, 1, vec![(key(1), vec![0xEE])])
            .unwrap();
        let after = forest.app_subtree_root(&app, phase, 1, &bits_x).unwrap();
        assert_ne!(before, after);
        let head = 1_000u64;
        for version in 2..=head {
            forest
                .commit_shard_phase_raw(
                    &app,
                    phase,
                    version,
                    vec![(key(5), version.to_be_bytes().to_vec())],
                )
                .unwrap();
        }
        assert_eq!(
            forest
                .app_subtree_root_changed(&app, phase, head, &bits_x)
                .unwrap(),
            (after, 1)
        );
        assert_eq!(
            forest
                .app_subtree_root_changed(&app, phase, head, &bits_y)
                .unwrap()
                .1,
            head
        );
        assert_eq!(
            forest
                .app_subtree_version_of(&app, phase, head, &bits_x, after, 1)
                .unwrap(),
            Some(head)
        );
        assert_eq!(
            forest
                .app_subtree_version_of(&app, phase, head, &bits_x, before, 2)
                .unwrap(),
            Some(0)
        );
        assert_eq!(
            forest
                .app_subtree_version_of(&app, phase, head, &bits_x, before, 1)
                .unwrap(),
            None
        );
        assert_eq!(
            forest
                .app_subtree_version_of(&app, phase, head, &bits_x, [7; 32], 720)
                .unwrap(),
            None
        );
        // The nibble-aligned parent holds both shards: it changes with Y.
        assert_eq!(
            forest
                .app_subtree_root_changed(&app, phase, head, &[false; 4])
                .unwrap()
                .1,
            head
        );
    }

    /// CRUX of shard-prover subtree-range sync: a PARTIAL app tree holding only
    /// ONE shard's leaves yields the SAME `app_subtree_root(P)` as the FULL app
    /// tree — because the node at P depends only on the leaves under P, which a
    /// shard prover holds in full. This is what lets a prover store just its
    /// subtree yet compute a shard commitment that composes to the global app
    /// root (authenticated by the descent co-path). Covers both the nibble-
    /// aligned and the non-nibble-aligned (6-bit) cases.
    #[test]
    fn partial_app_tree_reproduces_full_subtree_root() {
        use crate::prefix_to_bits;

        let app = b"quil-app-address-0123456789abcd!".to_vec();
        let phase = Phase::VertexAdds;
        let key = |b0: u8, tag: u8| -> Vec<u8> {
            let mut k = vec![0u8; 32];
            k[0] = b0;
            k[31] = tag;
            k
        };

        // FULL tree: shard X (top-6-bits 0 → byte0 0x00..0x03) has 3 leaves;
        // OTHER shards have data too (byte0 0x40, 0x80, 0xFC).
        let full = Forest::in_memory();
        let mut full_leaves: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (b0, tag) in [(0x00u8, 1u8), (0x01, 2), (0x03, 3)] {
            full_leaves.push((key(b0, tag), vec![0xCC, b0]));
        }
        for b0 in [0x40u8, 0x80, 0xFC] {
            full_leaves.push((key(b0, b0), vec![0xDD, b0]));
        }
        full.commit_shard_phase_raw(&app, phase, 0, full_leaves)
            .unwrap();

        // PARTIAL tree: ONLY shard X's 3 leaves.
        let partial = Forest::in_memory();
        let x_leaves: Vec<(Vec<u8>, Vec<u8>)> = [(0x00u8, 1u8), (0x01, 2), (0x03, 3)]
            .iter()
            .map(|(b0, tag)| (key(*b0, *tag), vec![0xCC, *b0]))
            .collect();
        partial
            .commit_shard_phase_raw(&app, phase, 0, x_leaves)
            .unwrap();

        // Shard X's 6-bit and nibble-aligned commitments must match across the
        // full and partial trees.
        let bits_6 = prefix_to_bits(&[0u32], 6); // top-6-bits 000000
        let bits_nib = vec![false; 4]; // 1st nibble 0 (nibble-aligned)
        for bits in [bits_6, bits_nib] {
            let full_root = full.app_subtree_root(&app, phase, 0, &bits).unwrap();
            let partial_root = partial.app_subtree_root(&app, phase, 0, &bits).unwrap();
            assert_eq!(
                full_root, partial_root,
                "partial tree must reproduce the full subtree root for bits {bits:?}"
            );
            assert_ne!(full_root, [0u8; 32], "shard X is populated");
        }
    }

    #[test]
    fn address_path_app_shards_commit_and_leaf_proves_against_app_root() {
        use jmt::RootHash;
        use std::collections::BTreeMap;

        let forest = Forest::in_memory();
        let app = b"quil-app-address-0123456789abcd!".to_vec(); // 32B app address
        let bpl = 6u32; // 64-way levels (QUIL)

        // Two vertices, in QUIL shards prefix [0] and [63] (addr top-6-bits).
        let addr_a = [0x00u8; 32]; // top-6 = 0
        let addr_b = [0xFCu8; 32]; // 0xFC top-6 = 63
        assert_eq!(crate::shard_index(&addr_a, bpl), 0);
        assert_eq!(crate::shard_index(&addr_b, bpl), 63);

        // Per-vertex shard leaf = `commitment(32) ‖ size(u64 BE)` (40B); the
        // aggregated `total_size` reads the `size` field via `vertex_leaf_size`,
        // NOT the leaf-value byte length (which is a constant 40).
        let pv = |commit_byte: u8, size: u64| -> Vec<u8> {
            let mut v = vec![commit_byte; 32];
            v.extend_from_slice(&size.to_be_bytes());
            v
        };
        let val_a = pv(0xAA, 6);
        let val_b = pv(0xBB, 6);
        let empty = || -> [Vec<(Vec<u8>, Vec<u8>)>; 4] { Default::default() };
        let build = |a: &[u8; 32], v: &[u8]| {
            let mut s = empty();
            s[Phase::VertexAdds as usize] = vec![(a.to_vec(), v.to_vec())];
            s
        };
        let shards = || -> BTreeMap<Vec<u32>, [Vec<(Vec<u8>, Vec<u8>)>; 4]> {
            [
                (vec![0u32], build(&addr_a, &val_a)),
                (vec![63u32], build(&addr_b, &val_b)),
            ]
            .into_iter()
            .collect()
        };

        let app_commit = forest.commit_app_shards(&app, 0, bpl, shards()).unwrap();
        let roots = &app_commit.roots;
        // Branch metadata: 2 leaves (native JMT count), size = 6+6 (the `size`
        // fields of the two per-vertex leaves, via `vertex_leaf_size`).
        assert_eq!(
            app_commit.num_leaves, 2,
            "num_leaves from JMT get_leaf_count"
        );
        assert_eq!(app_commit.total_size, 6 + 6);
        // Deterministic re-commit into a fresh forest gives the same app root.
        let app2 = Forest::in_memory()
            .commit_app_shards(&app, 0, bpl, shards())
            .unwrap();
        assert_eq!(
            roots.commitment, app2.roots.commitment,
            "app commitment is deterministic"
        );

        // Read shard roots for the VertexAdds phase (shards keyed by prefix).
        let sid0 = Forest::addr_path_shard_id(&app, &[0]);
        let sid63 = Forest::addr_path_shard_id(&app, &[63]);
        let r0 = forest
            .shard_phase_root(&sid0, Phase::VertexAdds, 0)
            .unwrap()
            .unwrap();
        let r63 = forest
            .shard_phase_root(&sid63, Phase::VertexAdds, 0)
            .unwrap()
            .unwrap();

        // (1) coin-A is in shard [0]'s raw-key JMT (leaf → shard root).
        let (val, proof) = forest
            .shard_phase_get_with_proof_raw(&sid0, Phase::VertexAdds, 0, &addr_a)
            .unwrap();
        assert_eq!(val.as_deref(), Some(&val_a[..]));
        proof
            .verify_existence(RootHash(r0), crate::shard_path_key_hash(&addr_a), &val_a)
            .expect("leaf proves against its shard root");

        // (2) the two shard roots aggregate (at their prefix bit-paths) to the
        // app VertexAdds phase root — the same variable-depth aggregation the
        // commit used.
        let aggregated = crate::app_root_from_shard_paths(&[
            (crate::prefix_to_bits(&[0], bpl), r0),
            (crate::prefix_to_bits(&[63], bpl), r63),
        ]);
        assert_eq!(
            aggregated,
            roots.phase_roots[Phase::VertexAdds as usize],
            "shard roots aggregate to the app phase root"
        );
        // A wrong shard root must not reconstruct the app phase root (binding).
        let tampered = crate::app_root_from_shard_paths(&[
            (crate::prefix_to_bits(&[0], bpl), [0xEE; 32]),
            (crate::prefix_to_bits(&[63], bpl), r63),
        ]);
        assert_ne!(tampered, roots.phase_roots[Phase::VertexAdds as usize]);
    }
    use crate::{AppEntry, ShardEntry};

    fn open_db(path: &std::path::Path) -> crate::CoordinatedDb {
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        crate::CoordinatedDb::new(rocksdb::DB::open(&opts, path).unwrap())
    }

    fn leaves(n: u32, tag: u8) -> Vec<(Vec<u8>, Vec<u8>)> {
        (0..n)
            .map(|i| (i.to_be_bytes().to_vec(), vec![tag ^ i as u8; 40]))
            .collect()
    }

    /// The batched boot seed (`seed_size_index` on RocksDB → `seed_size_index_batched`)
    /// must produce EXACTLY the generic memoizing walk's totals, populate the memo so
    /// subsequent `app_subtree_size` reads are correct, and be idempotent (resume-safe).
    #[test]
    fn seed_size_index_batched_matches_generic_and_is_idempotent() {
        let d_gen = tempfile::tempdir().unwrap();
        let d_bat = tempfile::tempdir().unwrap();
        let gen = Forest::new(open_db(d_gen.path()));
        let bat = Forest::new(open_db(d_bat.path()));
        let app = b"seed-batch-test".to_vec();
        let apply_puts = |f: &Forest, puts: Vec<(Vec<u8>, Vec<u8>)>| {
            let db = f.db().unwrap().clone();
            for (k, v) in puts {
                db.put(&k, &v).unwrap();
            }
        };
        // 800 distinct-key leaves with varied sizes ⇒ a genuinely branching JMT.
        let ls: Vec<(Vec<u8>, Vec<u8>)> = (0..800u32)
            .map(|i| {
                let mut vk = [0u8; 64];
                vk[..4].copy_from_slice(&i.to_be_bytes());
                (
                    crate::l3_leaf_key(&vk, &[0x04]),
                    vec![(i % 251) as u8; 1 + (i % 50) as usize],
                )
            })
            .collect();
        for f in [&gen, &bat] {
            let (_r, puts) = f
                .commit_shard_phase_staged(&app, Phase::VertexAdds, 0, ls.clone())
                .unwrap();
            apply_puts(f, puts);
            // The commit warms the index at write time; strip it so both forests
            // start COLD — the legacy-archive scenario the boot backfill exists for.
            f.clear_size_index(&app, Phase::VertexAdds).unwrap();
        }
        // Reference: the generic memoizing walk (individual puts), cold.
        let g = gen
            .app_subtree_size(&app, Phase::VertexAdds, 0, &[])
            .unwrap();
        // The batched boot seed — capture the progress heartbeat's reported count.
        let reported = std::sync::atomic::AtomicU64::new(0);
        let b = bat
            .seed_size_index(&app, Phase::VertexAdds, 0, &|n| {
                reported.fetch_max(n, std::sync::atomic::Ordering::Relaxed);
            })
            .unwrap();
        assert_eq!(b, g, "batched seed total == generic walk total");
        assert!(
            reported.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "cold parallel seed reported a nonzero seeded-node count"
        );
        assert!(b > 0, "non-empty tree seeds a non-zero size");
        // The memo is populated: a whole-tree read now returns the seeded total,
        // and a sub-path read is consistent with the generic forest's.
        assert_eq!(
            bat.app_subtree_size(&app, Phase::VertexAdds, 0, &[])
                .unwrap(),
            b
        );
        let sub = &[false, true];
        assert_eq!(
            bat.app_subtree_size(&app, Phase::VertexAdds, 0, sub)
                .unwrap(),
            gen.app_subtree_size(&app, Phase::VertexAdds, 0, sub)
                .unwrap(),
            "sub-path size matches after batched seed"
        );
        // Idempotent (crash-resume): a second seed returns the same total via memo hits.
        assert_eq!(
            bat.seed_size_index(&app, Phase::VertexAdds, 0, &|_| {})
                .unwrap(),
            b
        );
    }

    /// The option-B sync loop end to end at the forest level: a behind target
    /// diffs a source tree (transferring only changed leaves), recovers the
    /// changed vertices via preimages, and applying the diff reaches the source
    /// root. This is the whole commitment + change-detection path in miniature.
    #[test]
    fn sync_diff_preimage_apply_reaches_source_root() {
        let sdir = tempfile::tempdir().unwrap();
        let tdir = tempfile::tempdir().unwrap();
        let source = Forest::new(open_db(sdir.path()));
        let target = Forest::new(open_db(tdir.path()));
        let shard = b"shard-A".to_vec();

        let mk = |v: u8, f: u8| crate::l3_leaf_key(&[v; 64], &[f]);
        let apply_puts = |f: &Forest, puts: Vec<(Vec<u8>, Vec<u8>)>| {
            let db = f.db().unwrap().clone();
            for (k, v) in puts {
                db.put(&k, &v).unwrap();
            }
        };

        // Base state (v0): three vertices, committed to BOTH forests.
        let base: Vec<(Vec<u8>, Vec<u8>)> = (0..3u8).map(|i| (mk(i, 0x04), vec![i; 8])).collect();
        for f in [&source, &target] {
            let (_r, puts) = f
                .commit_shard_phase_staged(&shard, Phase::VertexAdds, 0, base.clone())
                .unwrap();
            apply_puts(f, puts);
        }

        // Source advances (v1): a new vertex 9 + an updated vertex 1.
        let delta: Vec<(Vec<u8>, Vec<u8>)> =
            vec![(mk(9, 0x04), vec![9; 8]), (mk(1, 0x04), vec![0xFF; 8])];
        let (src_root, puts) = source
            .commit_shard_phase_staged(&shard, Phase::VertexAdds, 1, delta)
            .unwrap();
        apply_puts(&source, puts);

        // Diff transfers ONLY the two changed leaves.
        let changed = crate::diff_leaves(
            &source.shard_phase_reader(&shard, Phase::VertexAdds),
            1,
            &target.shard_phase_reader(&shard, Phase::VertexAdds),
            0,
        )
        .unwrap();
        assert_eq!(changed.len(), 2, "only the changed leaves diff");

        // Preimages recover the changed vertices (9 and 1).
        let mut ids = std::collections::HashSet::new();
        for (kh, _) in &changed {
            let raw = source
                .get_preimage(&shard, Phase::VertexAdds, kh.0)
                .unwrap()
                .expect("preimage recorded");
            ids.insert(raw[..64].to_vec());
        }
        assert!(ids.contains(&vec![9u8; 64]));
        assert!(ids.contains(&vec![1u8; 64]));

        // Applying the diff brings the target to the source root. JMT requires
        // a CONTIGUOUS version (base at version-1), so the target's next version
        // is its current (0) + 1.
        let (tgt_root, _) = target
            .apply_synced_shard_phase(&shard, Phase::VertexAdds, 1, changed)
            .unwrap();
        assert_eq!(tgt_root, src_root, "synced target reaches the source root");
    }

    /// Resetting a shard's phase trees also drops their persisted head
    /// markers, so the reset reads as a never-committed tree (no head) instead
    /// of a head version whose root is gone.
    #[test]
    fn reset_shard_phase_trees_clears_head_markers() {
        let dir = tempfile::tempdir().unwrap();
        let forest = Forest::new(open_db(dir.path()));
        let shard = [0xffu8; 32];
        let leaves = vec![(crate::l3_leaf_key(&[0x11u8; 64], &[0x04u8]), b"v1".to_vec())];
        forest
            .commit_shard_phase(&shard, Phase::VertexAdds, 3, leaves)
            .unwrap();
        forest
            .write_head_version(&shard, Phase::VertexAdds, 3)
            .unwrap();
        assert_eq!(
            forest.read_head_version(&shard, Phase::VertexAdds).unwrap(),
            Some(3)
        );
        assert!(forest
            .shard_phase_root(&shard, Phase::VertexAdds, 3)
            .unwrap()
            .is_some());

        forest.reset_shard_phase_trees(&shard).unwrap();
        for phase in PHASES {
            assert_eq!(forest.read_head_version(&shard, phase).unwrap(), None);
        }
        assert!(forest
            .shard_phase_root(&shard, Phase::VertexAdds, 3)
            .unwrap()
            .is_none());
    }

    /// A reset removes a phase tree and its head marker in one write: when the
    /// store refuses a part of it, all of the tree stays.
    #[test]
    fn a_reset_removes_a_tree_and_its_marker_in_one_write() {
        let dir = tempfile::tempdir().unwrap();
        let db = open_db(dir.path());
        let shard = [0x44u8; 32];
        let phase = Phase::HyperedgeAdds;
        let stored = Forest::new(db.clone());
        let root = stored
            .commit_shard_phase(&shard, phase, 3, leaves(4, 7))
            .unwrap();
        stored.write_head_version(&shard, phase, 3).unwrap();
        // Room for the deletion of the tree's keys, not for the marker's.
        let limits = crate::OverlayLimits {
            max_delta_bytes: 1 << 20,
            max_delta_entries: 1,
            max_record_bytes: 1 << 20,
            max_read_bytes: 1 << 20,
            max_read_operations: 10_000,
            max_cursors: 8,
        };
        let overlay = Arc::new(crate::ExecutionOverlay::capture(db, limits).unwrap());
        let branch = Forest::on_overlay(overlay, Vec::new());
        assert_eq!(
            branch.shard_phase_root(&shard, phase, 3).unwrap(),
            Some(root),
            "reset_setup: the branch reads the tree"
        );
        assert!(
            branch.reset_shard_phase_tree(&shard, phase).is_err(),
            "reset_setup: a part is refused"
        );
        assert_eq!(
            (
                branch.read_head_version(&shard, phase).unwrap(),
                branch.shard_phase_root(&shard, phase, 3).unwrap(),
            ),
            (Some(3), Some(root)),
            "MARKER-LEFT-WITHOUT-ITS-TREE"
        );

        stored.reset_shard_phase_tree(&shard, phase).unwrap();
        assert_eq!(
            (
                stored.read_head_version(&shard, phase).unwrap(),
                stored.shard_phase_root(&shard, phase, 3).unwrap(),
            ),
            (None, None),
            "RESET-LEFT-A-PART"
        );
    }

    /// An older reset could clear a phase tree but keep its head marker,
    /// leaving a GLOBAL prover tree with a head marker for an empty phase. The
    /// checked root read refuses it ("persisted phase head has no root").
    /// Only a marker with no root AND no
    /// key left in the tree is orphaned; dropping it leaves a never-committed
    /// tree that the next commit rebuilds.
    #[test]
    fn a_marker_an_old_reset_left_on_an_empty_tree_is_orphaned_and_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let forest = Forest::new(open_db(dir.path()));
        let shard = [0xffu8; 32];
        let leaves = || vec![(crate::l3_leaf_key(&[0x11u8; 64], &[0x04u8]), b"v1".to_vec())];
        forest
            .commit_shard_phase(&shard, Phase::VertexRemoves, 3, leaves())
            .unwrap();
        forest
            .write_head_version(&shard, Phase::VertexRemoves, 3)
            .unwrap();
        assert_eq!(
            forest
                .orphaned_phase_head(&shard, Phase::VertexRemoves)
                .unwrap(),
            None,
            "a live tree"
        );

        // The old reset: clear the tree's keys, keep the marker.
        forest
            .reset_shard_phase_tree(&shard, Phase::VertexRemoves)
            .unwrap();
        forest
            .write_head_version(&shard, Phase::VertexRemoves, 3)
            .unwrap();
        assert_eq!(
            forest
                .read_head_version(&shard, Phase::VertexRemoves)
                .unwrap(),
            Some(3)
        );
        assert_eq!(
            forest
                .orphaned_phase_head(&shard, Phase::VertexRemoves)
                .unwrap(),
            Some(3)
        );
        assert_eq!(
            forest
                .orphaned_phase_head(&shard, Phase::VertexAdds)
                .unwrap(),
            None,
            "no marker"
        );

        assert_eq!(
            forest
                .drop_orphaned_phase_head(&shard, Phase::VertexRemoves)
                .unwrap(),
            Some(3)
        );
        assert_eq!(
            forest
                .read_head_version(&shard, Phase::VertexRemoves)
                .unwrap(),
            None
        );
        assert_eq!(
            forest
                .drop_orphaned_phase_head(&shard, Phase::VertexRemoves)
                .unwrap(),
            None,
            "idempotent"
        );
        let root = forest
            .commit_shard_phase(&shard, Phase::VertexRemoves, 0, leaves())
            .unwrap();
        assert_eq!(
            forest
                .shard_phase_root(&shard, Phase::VertexRemoves, 0)
                .unwrap(),
            Some(root)
        );

        // A marker whose root was pruned while other versions' keys remain is
        // lost state, not an empty tree: never dropped.
        forest
            .commit_shard_phase(&shard, Phase::HyperedgeAdds, 1, leaves())
            .unwrap();
        forest
            .write_head_version(&shard, Phase::HyperedgeAdds, 2)
            .unwrap();
        assert_eq!(
            forest
                .orphaned_phase_head(&shard, Phase::HyperedgeAdds)
                .unwrap(),
            None
        );
        assert_eq!(
            forest
                .drop_orphaned_phase_head(&shard, Phase::HyperedgeAdds)
                .unwrap(),
            None
        );
    }

    #[test]
    fn preimages_recover_raw_keys_after_commit() {
        let dir = tempfile::tempdir().unwrap();
        let forest = Forest::new(open_db(dir.path()));
        let shard = b"shard-A".to_vec();

        // Two flat leaves keyed by raw l3 keys (vertex_id ‖ field_key style).
        let k1 = crate::l3_leaf_key(&[0x11u8; 64], &[0x04u8]);
        let k2 = crate::l3_leaf_key(&[0x22u8; 64], &[0xFFu8; 32]);
        let leaves = vec![(k1.clone(), b"v1".to_vec()), (k2.clone(), b"v2".to_vec())];

        // Staged commit returns the preimage puts; apply them to the DB.
        let (_root, puts) = forest
            .commit_shard_phase_staged(&shard, Phase::VertexAdds, 0, leaves)
            .unwrap();
        let db = forest.db().unwrap().clone();
        for (k, v) in puts {
            db.put(&k, &v).unwrap();
        }

        // The sync server recovers each raw key from its committed KeyHash.
        use sha2::Sha256;
        for k in [&k1, &k2] {
            let kh = KeyHash::with::<Sha256>(k).0;
            assert_eq!(
                forest
                    .get_preimage(&shard, Phase::VertexAdds, kh)
                    .unwrap()
                    .as_deref(),
                Some(&k[..]),
                "preimage recovers the raw l3 key"
            );
        }
        // A KeyHash never committed has no preimage.
        assert!(forest
            .get_preimage(&shard, Phase::VertexAdds, [0xEE; 32])
            .unwrap()
            .is_none());

        // Client-side re-record (write_preimage) round-trips too — this is what a
        // synced node does so it can re-serve preimages downstream.
        let synced_key = crate::l3_leaf_key(&[0x55u8; 64], &[0x0c]);
        forest
            .write_preimage(&shard, Phase::VertexAdds, &synced_key)
            .unwrap();
        let kh = KeyHash::with::<Sha256>(&synced_key).0;
        assert_eq!(
            forest
                .get_preimage(&shard, Phase::VertexAdds, kh)
                .unwrap()
                .as_deref(),
            Some(&synced_key[..]),
            "write_preimage is recoverable by get_preimage"
        );
    }

    #[test]
    fn rollup_is_deterministic_and_order_sensitive() {
        let a = [[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]];
        let b = [[2u8; 32], [1u8; 32], [3u8; 32], [4u8; 32]];
        assert_eq!(rollup_phase_roots(&a), rollup_phase_roots(&a));
        assert_ne!(
            rollup_phase_roots(&a),
            rollup_phase_roots(&b),
            "order matters"
        );
    }

    #[test]
    fn three_tier_commit_via_driver() {
        let dir = tempfile::tempdir().unwrap();
        let forest = Forest::new(open_db(dir.path()));

        let app_address = vec![0x2a, 0x01, 0x02, 0x03];
        let shard = vec![0xaa, 0x00];

        // Level 3: four phase trees → shard commitment.
        let sr = forest
            .commit_shard(
                &shard,
                0,
                [
                    leaves(30, 0x10),
                    leaves(5, 0x20),
                    leaves(12, 0x30),
                    leaves(2, 0x40),
                ],
            )
            .unwrap();
        assert_eq!(sr.commitment, rollup_phase_roots(&sr.phase_roots));
        // The four phase roots are distinct (different leaf sets).
        assert_ne!(sr.phase_roots[0], sr.phase_roots[1]);

        // Level 2: the shard's commitment becomes an L2 leaf.
        let app_root = forest
            .commit_app(
                &app_address,
                0,
                vec![(
                    shard.clone(),
                    ShardEntry {
                        shard_commitment: sr.commitment,
                        num_leaves: 49,
                        total_size: 1960,
                    },
                )],
            )
            .unwrap();

        // Level 1: the app root becomes a global-tree leaf.
        let g = crate::global_tree_index(&app_address);
        assert_eq!(g, 0x2a);
        let global_root = forest
            .commit_global(
                g,
                0,
                vec![(
                    app_address.clone(),
                    AppEntry {
                        app_root,
                        num_leaves: 49,
                        total_size: 1960,
                        metadata: b"QUIL".to_vec(),
                    },
                )],
            )
            .unwrap();
        assert_ne!(global_root, app_root);
        assert_ne!(app_root, sr.commitment);

        // Authenticated read against a phase root verifies.
        let (val, proof) = forest
            .shard_phase_get_with_proof(&shard, Phase::VertexAdds, 0, &3u32.to_be_bytes())
            .unwrap();
        assert!(val.is_some());
        proof
            .verify_existence(
                jmt::RootHash(sr.phase_roots[0]),
                KeyHash::with::<Sha256>(3u32.to_be_bytes()),
                val.as_ref().unwrap(),
            )
            .expect("phase inclusion proof verifies against its state root");
    }

    #[test]
    fn execution_overlay_isolates_roots_memos_preimages_heads_pruning_and_reset() {
        use crate::{ExecutionOverlay, OverlayLimits, OverlayMutation};
        let dir = tempfile::tempdir().unwrap();
        let db = open_db(dir.path());
        let canonical = Forest::with_namespace(db.clone(), vec![0xf7]);
        let other = Forest::with_namespace(db.clone(), vec![0xf8]);
        let shard = b"tentative";
        let phase = Phase::VertexAdds;
        let base_root = canonical
            .commit_shard_phase(shard, phase, 0, leaves(24, 7))
            .unwrap();
        canonical.write_head_version(shard, phase, 0).unwrap();
        let other_root = other
            .commit_shard_phase(shard, phase, 0, leaves(8, 3))
            .unwrap();
        canonical.clear_size_index(shard, phase).unwrap();
        let rows = || {
            db.iterator(rocksdb::IteratorMode::Start)
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap()
        };
        let original_rows = rows();
        let overlay = Arc::new(
            ExecutionOverlay::capture(
                db.clone(),
                OverlayLimits {
                    max_delta_bytes: 4 << 20,
                    max_delta_entries: 100_000,
                    max_record_bytes: 1 << 20,
                    max_read_bytes: 64 << 20,
                    max_read_operations: 1_000_000,
                    max_cursors: 8,
                },
            )
            .unwrap(),
        );
        let branch = Forest::on_overlay(overlay.clone(), vec![0xf7]);
        assert!(branch.db().is_none());
        // Whole-tree bootstrap cannot allocate its large maps in a branch.
        assert!(branch.seed_size_index(shard, phase, 0, &|_| {}).is_err());
        assert!(branch.app_subtree_size(shard, phase, 0, &[]).unwrap() > 0);
        assert!(
            overlay.stats().delta_entries > 0,
            "lazy memos stay in the overlay"
        );
        assert_eq!(rows(), original_rows);

        let changed_key = 3u32.to_be_bytes().to_vec();
        let changed_value = vec![0x55; 40];
        let (root, puts) = branch
            .commit_shard_phase_staged(
                shard,
                phase,
                1,
                vec![(changed_key.clone(), changed_value.clone())],
            )
            .unwrap();
        assert_eq!(branch.shard_phase_root(shard, phase, 1).unwrap(), None);
        let mut batch: Vec<_> = puts
            .into_iter()
            .map(|(k, v)| OverlayMutation::Put(k, v))
            .collect();
        let (head_key, head_value) = branch.head_version_put(shard, phase, 1).unwrap();
        batch.push(OverlayMutation::Put(head_key, head_value));
        batch.push(OverlayMutation::Put(
            b"execution/cursor".to_vec(),
            1u64.to_be_bytes().to_vec(),
        ));
        overlay.apply(&batch).unwrap();
        assert_eq!(branch.read_head_version(shard, phase).unwrap(), Some(1));
        assert_eq!(
            overlay.get(b"execution/cursor").unwrap(),
            Some(1u64.to_be_bytes().to_vec())
        );
        let (value, proof) = branch
            .shard_phase_get_with_proof(shard, phase, 1, &changed_key)
            .unwrap();
        assert_eq!(value, Some(changed_value.clone()));
        proof
            .verify_existence(
                jmt::RootHash(root),
                KeyHash::with::<Sha256>(&changed_key),
                &changed_value,
            )
            .unwrap();
        assert_eq!(
            branch
                .get_preimage(shard, phase, KeyHash::with::<Sha256>(&changed_key).0)
                .unwrap(),
            Some(changed_key.clone())
        );
        let store = branch.store(&TreeId::shard_phase(shard, phase));
        let (deleted_root, deletion) = Sha256Jmt::new(&store)
            .put_value_set(vec![(KeyHash::with::<Sha256>(&changed_key), None)], 2)
            .unwrap();
        store.apply_update(&deletion).unwrap();
        branch.write_head_version(shard, phase, 2).unwrap();
        let (value, proof) = branch
            .shard_phase_get_with_proof(shard, phase, 2, &changed_key)
            .unwrap();
        assert!(value.is_none());
        proof
            .verify_nonexistence(deleted_root, KeyHash::with::<Sha256>(&changed_key))
            .unwrap();
        assert!(branch.prune_shard_phase(shard, phase, 2).unwrap() > 0);
        assert_eq!(
            rows(),
            original_rows,
            "all forest writes, including prune, remain tentative"
        );
        assert_eq!(
            canonical.shard_phase_root(shard, phase, 0).unwrap(),
            Some(base_root)
        );
        assert_eq!(canonical.read_head_version(shard, phase).unwrap(), Some(0));

        // Canonical writes after capture are invisible even at an untouched key.
        canonical
            .commit_shard_phase(shard, phase, 1, leaves(2, 0x99))
            .unwrap();
        canonical.write_head_version(shard, phase, 1).unwrap();
        assert_eq!(branch.read_head_version(shard, phase).unwrap(), Some(2));
        branch.reset_shard_phase_trees(shard).unwrap();
        assert_eq!(branch.read_head_version(shard, phase).unwrap(), None);
        assert_eq!(branch.shard_phase_root(shard, phase, 0).unwrap(), None);
        assert_eq!(
            branch
                .get_preimage(shard, phase, KeyHash::with::<Sha256>(&changed_key).0)
                .unwrap(),
            None
        );
        let scoped = Forest::on_overlay(overlay.clone(), vec![0xf8]);
        assert_eq!(
            scoped.shard_phase_root(shard, phase, 0).unwrap(),
            Some(other_root)
        );
        assert_eq!(canonical.read_head_version(shard, phase).unwrap(), Some(1));
        // Reset followed by version zero is a fresh tree in this branch only.
        let rebuilt = branch
            .commit_shard_phase(shard, phase, 0, leaves(2, 1))
            .unwrap();
        assert_eq!(
            branch.shard_phase_root(shard, phase, 0).unwrap(),
            Some(rebuilt)
        );
        let mut external_batch = rocksdb::WriteBatch::default();
        assert!(branch
            .stage_shard_phase(&mut external_batch, shard, phase, 1, leaves(1, 2))
            .is_err());
        assert!(
            external_batch.is_empty(),
            "overlay cannot leak writes through a canonical batch"
        );
        overlay.close();
        assert!(branch.read_head_version(shard, phase).is_err());
        assert!(db.get(b"execution/cursor").unwrap().is_none());
    }

    #[test]
    fn execution_overlay_rejects_oversized_forest_and_cursor_batch_atomically() {
        use crate::{ExecutionOverlay, OverlayLimits, OverlayMutation};
        let dir = tempfile::tempdir().unwrap();
        let db = open_db(dir.path());
        let overlay = Arc::new(
            ExecutionOverlay::capture(
                db.clone(),
                OverlayLimits {
                    max_delta_bytes: 1 << 20,
                    max_delta_entries: 2,
                    max_record_bytes: 1 << 20,
                    max_read_bytes: 1 << 20,
                    max_read_operations: 10_000,
                    max_cursors: 4,
                },
            )
            .unwrap(),
        );
        let branch = Forest::on_overlay(overlay.clone(), vec![0xf7]);
        let (_, puts) = branch
            .commit_shard_phase_staged(b"S", Phase::VertexAdds, 0, leaves(8, 2))
            .unwrap();
        let mut batch = vec![OverlayMutation::Put(b"cursor".to_vec(), b"1".to_vec())];
        batch.extend(puts.into_iter().map(|(k, v)| OverlayMutation::Put(k, v)));
        assert!(overlay.apply(&batch).is_err());
        assert_eq!(overlay.get(b"cursor").unwrap(), None);
        assert_eq!(
            branch.shard_phase_root(b"S", Phase::VertexAdds, 0).unwrap(),
            None
        );
        assert_eq!(overlay.stats().delta_entries, 0);
        assert!(db.iterator(rocksdb::IteratorMode::Start).next().is_none());
    }

    #[test]
    fn namespaced_forest_coexists_with_colliding_foreign_keys() {
        let dir = tempfile::tempdir().unwrap();
        let db = open_db(dir.path());
        // Foreign data whose key starts with the bare app-tree level byte
        // (0x02) — exactly what would collide with an un-namespaced forest.
        db.put([0x02u8, 0xAB, 0xCD], b"foreign").unwrap();

        let forest = Forest::with_namespace(db.clone(), vec![0xF7u8]);
        let shard = b"S".to_vec();
        let sr = forest
            .commit_shard(&shard, 0, [leaves(10, 1), vec![], vec![], vec![]])
            .unwrap();

        // The foreign key is untouched by forest writes.
        assert_eq!(
            db.get([0x02u8, 0xAB, 0xCD]).unwrap().as_deref(),
            Some(&b"foreign"[..])
        );
        // A namespaced read still resolves + the commitment is well-formed.
        let (val, _) = forest
            .shard_phase_get_with_proof(&shard, Phase::VertexAdds, 0, &3u32.to_be_bytes())
            .unwrap();
        assert!(val.is_some());
        assert_eq!(sr.commitment, rollup_phase_roots(&sr.phase_roots));

        // A second forest under a DIFFERENT namespace, same shard id, is a
        // disjoint keyspace — its write doesn't clobber the first.
        let forest2 = Forest::with_namespace(db.clone(), vec![0xF8u8]);
        forest2
            .commit_shard(&shard, 0, [leaves(5, 2), vec![], vec![], vec![]])
            .unwrap();
        let (val_after, _) = forest
            .shard_phase_get_with_proof(&shard, Phase::VertexAdds, 0, &7u32.to_be_bytes())
            .unwrap();
        assert_eq!(val_after, Some(vec![1u8 ^ 7u8; 40]), "first forest intact");
    }

    #[test]
    fn shard_phase_root_reads_committed_root_without_committing() {
        let dir = tempfile::tempdir().unwrap();
        let forest = Forest::new(open_db(dir.path()));
        let shard = b"S".to_vec();
        // No state yet → None.
        assert_eq!(
            forest
                .shard_phase_root(&shard, Phase::VertexAdds, 0)
                .unwrap(),
            None
        );
        // Commit, then the read-side root matches the commit's returned root.
        let committed = forest
            .commit_shard_phase(&shard, Phase::VertexAdds, 0, leaves(15, 0x9))
            .unwrap();
        assert_eq!(
            forest
                .shard_phase_root(&shard, Phase::VertexAdds, 0)
                .unwrap(),
            Some(committed),
            "read side sees the committed root"
        );
    }

    #[test]
    fn stage_shard_phase_is_atomic_and_matches_direct_commit() {
        let dir = tempfile::tempdir().unwrap();
        let forest = Forest::new(open_db(dir.path()));
        let shard = b"S".to_vec();
        let ls = leaves(20, 0x55);

        // Staged into an external batch: nothing is durable until flushed.
        let mut wb = rocksdb::WriteBatch::default();
        let staged_root = forest
            .stage_shard_phase(&mut wb, &shard, Phase::VertexAdds, 0, ls.clone())
            .unwrap();
        // Before flush, the tree is unreadable (no root committed).
        let store = RocksTreeStore::new(
            forest.db().unwrap().clone(),
            &TreeId::shard_phase(&shard, Phase::VertexAdds),
        );
        assert!(
            Sha256Jmt::new(&store)
                .get(KeyHash::with::<Sha256>(3u32.to_be_bytes()), 0)
                .unwrap()
                .is_none(),
            "staged writes are not visible until the batch is flushed"
        );
        // Flush → durable, and the leaf reads back.
        forest.db().unwrap().write(wb).unwrap();
        assert_eq!(
            Sha256Jmt::new(&store)
                .get(KeyHash::with::<Sha256>(3u32.to_be_bytes()), 0)
                .unwrap(),
            Some(vec![0x55u8 ^ 3u8; 40])
        );

        // The staged root equals a direct commit of the same leaves.
        let dir2 = tempfile::tempdir().unwrap();
        let forest2 = Forest::new(open_db(dir2.path()));
        let direct_root = forest2
            .commit_shard_phase(&shard, Phase::VertexAdds, 0, ls)
            .unwrap();
        assert_eq!(staged_root, direct_root, "staging must not change the root");
    }

    #[test]
    fn head_version_persists_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let forest = Forest::new(open_db(dir.path()));
        let shard = b"S".to_vec();
        // Commit vertex-adds at version 7, then persist its head version.
        forest
            .commit_shard_phase(&shard, Phase::VertexAdds, 7, leaves(5, 1))
            .unwrap();
        let (k, v) = forest
            .head_version_put(&shard, Phase::VertexAdds, 7)
            .unwrap();
        forest.db().unwrap().put(&k, &v).unwrap();

        assert_eq!(
            forest.read_head_version(&shard, Phase::VertexAdds).unwrap(),
            Some(7)
        );
        // Distinct phase / shard have no head version recorded.
        assert_eq!(
            forest
                .read_head_version(&shard, Phase::VertexRemoves)
                .unwrap(),
            None
        );
        assert_eq!(
            forest
                .read_head_version(b"other", Phase::VertexAdds)
                .unwrap(),
            None
        );

        // The head-version key never collides with a JMT node/value key: the
        // committed leaf still reads back after the head-version put.
        let store = RocksTreeStore::new(
            forest.db().unwrap().clone(),
            &TreeId::shard_phase(&shard, Phase::VertexAdds),
        );
        assert!(Sha256Jmt::new(&store)
            .get(KeyHash::with::<Sha256>(3u32.to_be_bytes()), 7)
            .unwrap()
            .is_some());
    }

    #[test]
    fn head_version_mem_forest_is_none() {
        let forest = Forest::in_memory();
        assert!(forest
            .head_version_put(b"S", Phase::VertexAdds, 3)
            .is_none());
        assert_eq!(
            forest.read_head_version(b"S", Phase::VertexAdds).unwrap(),
            None
        );
    }

    #[test]
    fn prune_reclaims_superseded_nodes_below_watermark() {
        let dir = tempfile::tempdir().unwrap();
        let forest = Forest::new(open_db(dir.path()));
        let shard = b"S".to_vec();

        // Version 0, then overwrite the same keys at versions 1 and 2.
        for v in 0..=2u64 {
            forest
                .commit_shard_phase(&shard, Phase::VertexAdds, v, leaves(20, v as u8))
                .unwrap();
        }

        // Pruning below version 2 must reclaim nodes superseded at v1/v2, and
        // reads at the retained head must still resolve.
        let tree = TreeId::shard_phase(&shard, Phase::VertexAdds);
        let reclaimed = forest.prune_tree(&tree, 2).unwrap();
        assert!(reclaimed > 0, "expected superseded nodes to be reclaimed");

        let store = RocksTreeStore::new(forest.db().unwrap().clone(), &tree);
        let jmt_tree = Sha256Jmt::new(&store);
        let got = jmt_tree
            .get(KeyHash::with::<Sha256>(3u32.to_be_bytes()), 2)
            .unwrap();
        assert_eq!(got, Some(vec![2u8 ^ 3u8; 40]), "head read survives pruning");

        // A second prune at the same watermark reclaims nothing new.
        assert_eq!(forest.prune_tree(&tree, 2).unwrap(), 0);
    }

    /// A prune deletes a backlog in batches of bounded size, so the first
    /// pass over a store that was never pruned does not hold all of it in
    /// memory at once; the result equals an unbatched prune.
    #[test]
    fn prune_deletes_its_backlog_in_bounded_batches() {
        let dir = tempfile::tempdir().unwrap();
        let forest = Forest::new(open_db(dir.path()));
        let shard = b"S".to_vec();
        for v in 0..=3u64 {
            forest
                .commit_shard_phase(&shard, Phase::VertexAdds, v, leaves(20, v as u8))
                .unwrap();
        }
        let tree = TreeId::shard_phase(&shard, Phase::VertexAdds);
        let store = RocksTreeStore::new(forest.db().unwrap().clone(), &tree);
        let mut batches = Vec::new();
        let reclaimed = store
            .prune_in_batches(3, 4, |records| batches.push(records))
            .unwrap();
        assert!(
            reclaimed > 8,
            "the backlog must span several batches, got {reclaimed}"
        );
        assert!(
            batches.iter().all(|&records| records <= 4),
            "batches {batches:?} exceed 4 records"
        );
        assert_eq!(batches.iter().sum::<usize>(), reclaimed);
        let got = Sha256Jmt::new(&store)
            .get(KeyHash::with::<Sha256>(3u32.to_be_bytes()), 3)
            .unwrap();
        assert_eq!(got, Some(vec![3u8 ^ 3u8; 40]), "head read survives pruning");
        assert_eq!(
            forest.prune_tree(&tree, 3).unwrap(),
            0,
            "nothing below the watermark is left"
        );
    }

    #[test]
    fn prune_keeps_nodes_still_readable_above_watermark() {
        let dir = tempfile::tempdir().unwrap();
        let forest = Forest::new(open_db(dir.path()));
        let shard = b"S".to_vec();
        for v in 0..=3u64 {
            forest
                .commit_shard_phase(&shard, Phase::VertexAdds, v, leaves(10, v as u8))
                .unwrap();
        }
        let tree = TreeId::shard_phase(&shard, Phase::VertexAdds);
        // Watermark at version 1: nodes stale since 2 or 3 must survive.
        forest.prune_tree(&tree, 1).unwrap();
        let store = RocksTreeStore::new(forest.db().unwrap().clone(), &tree);
        let jmt_tree = Sha256Jmt::new(&store);
        // A read pinned at version 1 still resolves (its nodes were retained).
        let got = jmt_tree
            .get(KeyHash::with::<Sha256>(3u32.to_be_bytes()), 1)
            .unwrap();
        assert_eq!(got, Some(vec![1u8 ^ 3u8; 40]));
    }

    /// A bootstrap's leaf listing reads each key's newest value at or below
    /// the requested version, skips removed keys and keys outside the range,
    /// and pages without losing or repeating a leaf.
    #[test]
    fn leaf_listing_reads_one_version_in_key_order_across_pages() {
        let dir = tempfile::tempdir().unwrap();
        let forest = Forest::new(open_db(dir.path()));
        let shard = b"L".to_vec();
        let tree = TreeId::shard_phase(&shard, Phase::VertexAdds);
        let store = RocksTreeStore::new(forest.db().unwrap().clone(), &tree);
        let key = |i: u8| {
            let mut k = [0u8; 32];
            k[0] = i;
            k[31] = i;
            KeyHash(k)
        };
        let write = |version: u64, writes: Vec<(KeyHash, Option<Vec<u8>>)>| {
            let (_, batch) = Sha256Jmt::new(&store)
                .put_value_set(writes, version)
                .unwrap();
            store.apply_update(&batch).unwrap();
        };
        write(0, (0..40u8).map(|i| (key(i), Some(vec![i; 40]))).collect());
        // Version 1 rewrites the even keys, removes key 7 and adds key 200.
        let mut changes: Vec<_> = (0..40u8)
            .step_by(2)
            .map(|i| (key(i), Some(vec![i ^ 0xff; 40])))
            .collect();
        changes.push((key(7), None));
        changes.push((key(200), Some(vec![9; 40])));
        write(1, changes);
        // Version 2 (above every read below) rewrites key 3.
        write(2, vec![(key(3), Some(vec![3; 8]))]);

        let all = |version: u64, first: &[u8; 32], last: &[u8; 32], page: usize| {
            let mut out = Vec::new();
            let mut after = None;
            loop {
                let (leaves, more) = forest
                    .serve_leaves(
                        &shard,
                        Phase::VertexAdds,
                        version,
                        first,
                        last,
                        after.as_ref(),
                        page,
                        usize::MAX,
                    )
                    .unwrap();
                assert!(leaves.len() <= page);
                after = leaves
                    .last()
                    .map(|(k, _): &(KeyHash, OwnedValue)| k.0)
                    .or(after);
                out.extend(leaves);
                if !more {
                    return out;
                }
            }
        };
        let everything = ([0u8; 32], [0xffu8; 32]);
        let at0 = all(0, &everything.0, &everything.1, 7);
        assert_eq!(
            at0,
            (0..40u8).map(|i| (key(i), vec![i; 40])).collect::<Vec<_>>()
        );
        let at1 = all(1, &everything.0, &everything.1, 3);
        let mut expected: Vec<_> = (0..40u8)
            .filter(|i| *i != 7)
            .map(|i| {
                (
                    key(i),
                    if i % 2 == 0 {
                        vec![i ^ 0xff; 40]
                    } else {
                        vec![i; 40]
                    },
                )
            })
            .collect();
        expected.push((key(200), vec![9; 40]));
        assert_eq!(
            at1, expected,
            "newest value at or below the version; removed keys omitted"
        );
        // Every leaf read at version 1 is the tree's own value there.
        for (k, v) in &at1 {
            assert_eq!(store.get_value_option(1, *k).unwrap().as_ref(), Some(v));
        }
        // A key range bounds the listing at both ends.
        let (first, last) = (key(10).0, key(12).0);
        assert_eq!(
            all(1, &first, &last, 100)
                .iter()
                .map(|(k, _)| k.0[0])
                .collect::<Vec<_>>(),
            vec![10, 11, 12]
        );
        // A byte budget stops a page early, but never before its first leaf.
        let (leaves, more) = forest
            .serve_leaves(
                &shard,
                Phase::VertexAdds,
                1,
                &everything.0,
                &everything.1,
                None,
                100,
                100,
            )
            .unwrap();
        assert_eq!((leaves.len(), more), (2, true));
        let (leaves, _) = forest
            .serve_leaves(
                &shard,
                Phase::VertexAdds,
                1,
                &everything.0,
                &everything.1,
                None,
                100,
                1,
            )
            .unwrap();
        assert_eq!(leaves.len(), 1);
    }
}
