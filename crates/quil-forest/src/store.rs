//! Tree stores for the forest: an in-memory store (bench/tests) and a
//! RocksDB store scoped to one tree by a [`TreeId`] prefix, plus the
//! [`ForestStore`] extension that persists JMT's stale-node index so a
//! later [`ForestStore::prune`] can reclaim overwritten nodes.
//!
//! JMT's `put_value_set` returns a `TreeUpdateBatch` whose
//! `stale_node_index_batch` records, for every node the write superseded,
//! the version at which it became unreachable. Persisting those records is
//! the whole basis for pruning: to drop all history readable only below
//! version `V`, delete every node whose `stale_since_version <= V` (and the
//! record itself). Discarding that index would let the store grow but never
//! shrink, so this module persists it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::RwLock;
use std::time::Instant;

use anyhow::Result;
use jmt::storage::{
    LeafNode, NibblePath, Node, NodeBatch, NodeKey, StaleNodeIndex, TreeReader, TreeUpdateBatch,
    TreeWriter,
};
use jmt::{KeyHash, OwnedValue, ValueHash, Version};

use crate::commit_timing::TreeCommitTiming;
use crate::lost_nodes::RebuildLimits;
use crate::overlay::{KvIterator, KvStore};
use crate::TreeId;

/// A store that can persist a full JMT [`TreeUpdateBatch`] (nodes, values,
/// and the stale-node index) and later prune superseded nodes. This is the
/// capability the forest needs beyond raw [`TreeReader`]/[`TreeWriter`]:
/// bounded on-disk growth for a mutable, versioned tree.
pub trait ForestStore: TreeReader + TreeWriter {
    /// Persist a commit's node/value batch **and** its stale-node index.
    /// Nodes and values go in via the normal writer path; the stale records
    /// are indexed by `stale_since_version` so [`prune`](Self::prune) can
    /// range-scan them.
    fn apply_update(&self, batch: &TreeUpdateBatch) -> Result<()>;

    /// Reclaim every node marked stale at or before `min_readable_version`
    /// — i.e. every node no read at a version `>= min_readable_version` can
    /// reach — together with its stale record. Returns the node count
    /// reclaimed. Nodes stale only at higher versions are retained so reads
    /// pinned below the watermark still resolve.
    fn prune(&self, min_readable_version: Version) -> Result<usize>;
}

// ===========================================================================
// In-memory store
// ===========================================================================

/// A minimal in-memory [`TreeReader`]/[`TreeWriter`], mirroring JMT's own
/// mock store but without the `mocks` feature. Used by the CPU bench so the
/// hash-vs-KZG comparison excludes disk I/O, and by unit tests.
#[derive(Default)]
pub struct MemTreeStore {
    nodes: RwLock<HashMap<NodeKey, Node>>,
    values: RwLock<HashMap<KeyHash, Vec<(Version, Option<OwnedValue>)>>>,
    /// Stale records keyed by `(stale_since_version, node_key)` for pruning.
    stale: RwLock<BTreeMap<(Version, NodeKey), ()>>,
    /// Per-node memoized subtree size sums (the in-memory analogue of the
    /// RocksDB [`TAG_SIZE`] side column).
    sizes: RwLock<HashMap<NodeKey, u128>>,
}

impl SizeIndex for MemTreeStore {
    fn get_size_sum(&self, node_key: &NodeKey) -> Result<Option<u128>> {
        Ok(self.sizes.read().unwrap().get(node_key).copied())
    }

    fn put_size_sum(&self, node_key: &NodeKey, size: u128) -> Result<()> {
        self.sizes.write().unwrap().insert(node_key.clone(), size);
        Ok(())
    }
}

impl MemTreeStore {
    /// Wipe the whole tree back to empty (the in-memory analogue of
    /// [`RocksTreeStore::clear`]). Used by the shard-scoped prover-tree reset.
    pub fn clear(&self) {
        self.nodes.write().unwrap().clear();
        self.values.write().unwrap().clear();
        self.stale.write().unwrap().clear();
        self.sizes.write().unwrap().clear();
    }

    /// [`RocksTreeStore::leaves_between`] over the in-memory store.
    pub fn leaves_between(
        &self,
        version: Version,
        first: &[u8; 32],
        last: &[u8; 32],
        after: Option<&[u8; 32]>,
        max_leaves: usize,
        max_bytes: usize,
    ) -> Result<(Vec<(KeyHash, OwnedValue)>, bool)> {
        let limits = RebuildLimits {
            rows: u64::MAX,
            leaves: max_leaves,
            bytes: max_bytes,
            ..RebuildLimits::default()
        };
        let sweep = self.sweep_leaves(version, first, last, after, &limits)?;
        Ok((sweep.leaves, sweep.more))
    }

    /// [`RocksTreeStore::sweep_leaves`] over the in-memory store.
    pub(crate) fn sweep_leaves(
        &self,
        version: Version,
        first: &[u8; 32],
        last: &[u8; 32],
        after: Option<&[u8; 32]>,
        limits: &RebuildLimits,
    ) -> Result<Sweep> {
        let (max_leaves, max_bytes) = (limits.leaves, limits.bytes);
        let values = self.values.read().unwrap();
        let in_range = |key: &KeyHash| {
            key.0 >= *first && key.0 <= *last && after.is_none_or(|after| key.0 > *after)
        };
        let rows: usize = values
            .iter()
            .filter(|(key, _)| in_range(key))
            .map(|(_, history)| history.len())
            .sum();
        let rows = rows as u64;
        if rows > limits.rows {
            return Ok(Sweep {
                leaves: Vec::new(),
                more: true,
                rows: limits.rows,
            });
        }
        let mut live: Vec<(KeyHash, OwnedValue)> = values
            .iter()
            .filter(|(key, _)| in_range(key))
            .filter_map(|(key, history)| {
                let value = history
                    .iter()
                    .rev()
                    .find(|(v, _)| *v <= version)?
                    .1
                    .clone()?;
                Some((*key, value))
            })
            .collect();
        live.sort_by(|a, b| a.0 .0.cmp(&b.0 .0));
        let mut bytes = 0usize;
        let mut leaves = Vec::new();
        let total = live.len();
        for (key, value) in live {
            if !leaves.is_empty() && (leaves.len() >= max_leaves || bytes + value.len() > max_bytes)
            {
                return Ok(Sweep {
                    leaves,
                    more: true,
                    rows,
                });
            }
            bytes += value.len();
            leaves.push((key, value));
        }
        debug_assert_eq!(leaves.len(), total);
        Ok(Sweep {
            leaves,
            more: false,
            rows,
        })
    }
}

impl crate::BatchTreeReader for MemTreeStore {}

impl TreeReader for MemTreeStore {
    fn get_node_option(&self, node_key: &NodeKey) -> Result<Option<Node>> {
        Ok(self.nodes.read().unwrap().get(node_key).cloned())
    }

    fn get_value_option(
        &self,
        max_version: Version,
        key_hash: KeyHash,
    ) -> Result<Option<OwnedValue>> {
        Ok(self.values.read().unwrap().get(&key_hash).and_then(|hist| {
            hist.iter()
                .rev()
                .find(|(v, _)| *v <= max_version)
                .and_then(|(_, val)| val.clone())
        }))
    }

    fn get_rightmost_leaf(&self) -> Result<Option<(NodeKey, LeafNode)>> {
        // Only used during tree restore, which the forest does not use.
        Ok(None)
    }
}

impl TreeWriter for MemTreeStore {
    fn write_node_batch(&self, batch: &NodeBatch) -> Result<()> {
        let mut nodes = self.nodes.write().unwrap();
        for (k, n) in batch.nodes() {
            nodes.insert(k.clone(), n.clone());
        }
        drop(nodes);
        let mut values = self.values.write().unwrap();
        for ((version, key_hash), val) in batch.values() {
            let hist = values.entry(*key_hash).or_default();
            match hist.last_mut() {
                Some((lv, lval)) if *lv == *version => *lval = val.clone(),
                _ => hist.push((*version, val.clone())),
            }
        }
        drop(values);
        // Maintain the size index in lockstep (nodes + values are now visible
        // to the child/value lookups inside `batch_size_sums`).
        let sums = batch_size_sums(self, batch, &mut TreeCommitTiming::default())?;
        let mut sizes = self.sizes.write().unwrap();
        for (nk, s) in sums {
            sizes.insert(nk, s);
        }
        Ok(())
    }
}

impl ForestStore for MemTreeStore {
    fn apply_update(&self, batch: &TreeUpdateBatch) -> Result<()> {
        self.write_node_batch(&batch.node_batch)?;
        let mut stale = self.stale.write().unwrap();
        for idx in &batch.stale_node_index_batch {
            stale.insert((idx.stale_since_version, idx.node_key.clone()), ());
        }
        Ok(())
    }

    fn prune(&self, min_readable_version: Version) -> Result<usize> {
        // Collect the keys to drop first to avoid holding both locks. The map
        // is version-ordered, so we can stop at the first record above the
        // watermark.
        let doomed: Vec<(Version, NodeKey)> = {
            let stale = self.stale.read().unwrap();
            stale
                .keys()
                .take_while(|(v, _)| *v <= min_readable_version)
                .cloned()
                .collect()
        };
        let mut nodes = self.nodes.write().unwrap();
        let mut stale = self.stale.write().unwrap();
        let mut reclaimed = 0usize;
        for (v, nk) in doomed {
            if nodes.remove(&nk).is_some() {
                reclaimed += 1;
            }
            stale.remove(&(v, nk));
        }
        Ok(reclaimed)
    }
}

// ===========================================================================
// RocksDB store — one shared DB, per-tree-id namespacing.
// ===========================================================================

const TAG_NODE: u8 = b'n';
const TAG_VALUE: u8 = b'v';
/// Stale-node index tag: `prefix ++ 's' ++ stale_since_version_be(8) ++
/// borsh(node_key)`. The version prefix makes "prune everything stale at or
/// before V" a single ordered range scan.
const TAG_STALE: u8 = b's';
/// Preimage tag: `prefix ++ 'p' ++ key_hash(32) -> raw l3 leaf key`. JMT keys
/// leaves by `SHA-256(l3_leaf_key)`, discarding the raw key; the sync needs it
/// to map a diff's changed leaves back to their `(vertex_id, field_key)` so it
/// can fetch the changed vertices' blobs. Written at commit time (which has the
/// raw keys); read by the sync server.
const TAG_PREIMAGE: u8 = b'p';
/// Merkle-sum size-index tag: `prefix ++ 'z' ++ borsh(node_key) -> u128 BE`.
/// A per-node memo of the summed leaf `size` (each vertex leaf's `[32..40]`
/// u64, via [`crate::vertex_leaf_size`]) under that node. JMT maintains a
/// per-node `leaf_count` natively but NOT size; this recovers the verkle-style
/// per-branch size aggregate the QUIL shard/reward basis needs, WITHOUT
/// changing any node hash — it is off-consensus, local telemetry only. Keyed
/// by the version-stamped [`NodeKey`], so an unchanged subtree's memo stays
/// valid across later commits (JMT is copy-on-write): a read after an insert
/// recomputes only the freshly-rewritten root-to-leaf path, reusing every
/// cached sibling, so per-shard size is O(depth) once warm instead of the
/// O(all-leaves) rescan `rebucket_app` does today.
const TAG_SIZE: u8 = b'z';

/// Nodes per `WriteBatch` flush during the one-time size-index backfill
/// ([`RocksTreeStore::seed_size_index_batched`]). Large enough to amortize the
/// per-batch WAL write across many nodes, small enough to bound peak memory.
const SEED_BATCH: usize = 65_536;

/// Stale records a prune deletes per write batch. A prune used to collect
/// every record below its watermark and delete them in one batch, so the
/// first pass over a store that had never been pruned held its whole
/// backlog in memory at once.
const PRUNE_BATCH: usize = 16_384;

/// A leaf key hash holding superseded values, with the oldest version it holds.
pub type SupersededKey = ([u8; 32], Version);

/// A store that can memoize per-node subtree size sums (the [`TAG_SIZE`]
/// side column). Split from [`TreeReader`] so the generic
/// [`crate::subtree_size`] / [`crate::node_size_sum`] walkers work over both
/// the RocksDB store and the in-memory test store.
pub trait SizeIndex {
    /// The memoized summed leaf size under `node_key`, or `None` if not yet
    /// computed.
    fn get_size_sum(&self, node_key: &NodeKey) -> Result<Option<u128>>;
    /// Memoize `size` as the summed leaf size under `node_key`.
    fn put_size_sum(&self, node_key: &NodeKey, size: u128) -> Result<()>;
}

/// The live leaves one read of the value rows listed.
pub(crate) struct Sweep {
    pub leaves: Vec<(KeyHash, OwnedValue)>,
    /// A limit stopped the read: more leaves may follow the last one.
    pub more: bool,
    /// Stored rows read, every version of a key counted.
    pub rows: u64,
}

/// The size in a value read back from the store, and the value's hash.
struct StoredSize {
    size: u128,
    hash: ValueHash,
}

impl StoredSize {
    fn of(value: &[u8]) -> Self {
        Self {
            size: crate::vertex_leaf_size(value),
            hash: ValueHash::with::<sha2::Sha256>(value),
        }
    }

    /// The size to count for `leaf`, and whether it is the leaf's own. The
    /// newest value of a key is an older leaf's once the store lost the one
    /// this leaf was written with, so only the hash the leaf holds tells.
    fn for_leaf(stored: Option<&Self>, leaf: &LeafNode) -> (u128, bool) {
        stored.map_or((0, false), |s| (s.size, s.hash == leaf.value_hash()))
    }
}

/// [`StoredSize::for_leaf`] of the newest value up to `version`.
pub(crate) fn stored_leaf_size<S: TreeReader>(
    store: &S,
    version: Version,
    leaf: &LeafNode,
) -> Result<(u128, bool)> {
    let value = store.get_value_option(version, leaf.key_hash())?;
    let stored = value.as_deref().map(StoredSize::of);
    Ok(StoredSize::for_leaf(stored.as_ref(), leaf))
}

/// Compute the `size_sum` for every node in a commit's [`NodeBatch`],
/// bottom-up, so the [`TAG_SIZE`] side index can be persisted in the SAME
/// atomic write as the nodes it summarizes. This is what keeps the Merkle-sum
/// size index permanently warm at head: each freshly-written node gets its sum
/// computed from its children's sums right now — the children are either in
/// this batch (a child's nibble path is its parent's plus one nibble, so
/// deepest-first ordering computes them before their parent) or already carry a
/// persisted sum from an earlier commit. Without this, the index was populated
/// only lazily on read; after an epoch of churn essentially every node at head
/// was a fresh (unmemoized) `NodeKey`, so the next `rebucket_app` degenerated
/// into a cold O(all-leaves) re-walk with random I/O — the epoch-boundary halt.
///
/// A node whose sum met a node or value the store does not hold gets no row.
///
/// The `node_size_sum` fallback (a cold child not yet in the index) only fires
/// before the one-time [`crate::Forest::seed_size_index`] backfill has run over
/// a pre-existing tree; it self-heals by memoizing what it visits. Once the
/// tree is seeded, every child is a hit and this is O(nodes written per frame).
/// The store reads it makes are counted in `timing`.
pub(crate) fn batch_size_sums<S: TreeReader + SizeIndex>(
    store: &S,
    batch: &NodeBatch,
    timing: &mut TreeCommitTiming,
) -> Result<Vec<(NodeKey, u128)>> {
    // Deepest nibble path first: a child's path is its parent's + one nibble,
    // so processing longest paths first guarantees each internal node's
    // in-batch children are already computed when we reach it.
    let mut ordered: Vec<(&NodeKey, &Node)> = batch.nodes().iter().collect();
    ordered.sort_by(|a, b| {
        b.0.nibble_path()
            .num_nibbles()
            .cmp(&a.0.nibble_path().num_nibbles())
    });
    // Each node's sum, and whether it is complete.
    let mut computed: HashMap<NodeKey, (u128, bool)> = HashMap::with_capacity(ordered.len());
    let mut out: Vec<(NodeKey, u128)> = Vec::with_capacity(ordered.len());
    for (nk, node) in ordered {
        let (s, complete) = match node {
            Node::Null => (0, true),
            // The leaf's value is normally written in THIS commit; if the
            // node moved version without its value changing (a sibling
            // insert re-keys the leaf), read the still-current value.
            Node::Leaf(leaf) => match batch.values().get(&(nk.version(), leaf.key_hash())) {
                Some(Some(v)) => (crate::vertex_leaf_size(v), true),
                Some(None) => (0, false), // tombstone written this commit
                None => {
                    timing.value_seeks += 1;
                    stored_leaf_size(store, nk.version(), leaf)?
                }
            },
            Node::Internal(int) => {
                let (mut acc, mut complete) = (0u128, true);
                for (nibble, child) in int.children_sorted() {
                    let ck = nk.gen_child_node_key(child.version, nibble);
                    let (cs, held) = match computed.get(&ck) {
                        Some(v) => *v,
                        None => {
                            timing.size_sum_reads += 1;
                            match store.get_size_sum(&ck)? {
                                Some(v) => (v, true),
                                None => {
                                    timing.size_sum_fallbacks += 1;
                                    let (sum, gap) = crate::forest::node_size_sum_held(store, &ck)?;
                                    (sum, gap.is_none())
                                }
                            }
                        }
                    };
                    acc = acc.saturating_add(cs);
                    complete &= held;
                }
                (acc, complete)
            }
        };
        computed.insert(nk.clone(), (s, complete));
        if complete {
            out.push((nk.clone(), s));
        }
    }
    Ok(out)
}

/// A [`TreeReader`]/[`TreeWriter`]/[`ForestStore`] over a shared RocksDB,
/// scoped to one tree by a [`TreeId`] prefix. Node keys:
/// `prefix ++ 'n' ++ borsh(NodeKey)`. Value keys:
/// `prefix ++ 'v' ++ key_hash[32] ++ version_be[8]`, so the newest value
/// `<= max_version` is a single reverse seek. This is the adapter that lets
/// thousands of independent forest trees live in one DB.
pub struct RocksTreeStore {
    db: KvStore,
    prefix: Vec<u8>,
}

impl RocksTreeStore {
    /// Standalone forest DB: keys are `TreeId::prefix ++ …`, starting at the
    /// tree-level byte (`0x01/0x02/0x03`). Use [`with_namespace`] when the
    /// forest shares a DB with other data whose keys could collide with those
    /// level bytes.
    pub fn new(db: crate::CoordinatedDb, tree: &TreeId) -> Self {
        Self::with_namespace(db, &[], tree)
    }

    /// Forest embedded in a shared DB: every key is prefixed by `namespace`
    /// (a reserved byte-string the surrounding schema never emits), so the
    /// whole forest occupies one disjoint sub-range and cannot collide with
    /// the node's clock / shard / registry keys. All node/value/stale keys
    /// inherit it via `self.prefix`.
    pub fn with_namespace(db: crate::CoordinatedDb, namespace: &[u8], tree: &TreeId) -> Self {
        Self::with_backend(KvStore::Rocks(db), namespace, tree)
    }

    pub(crate) fn with_backend(db: KvStore, namespace: &[u8], tree: &TreeId) -> Self {
        let mut prefix = Vec::with_capacity(namespace.len() + 2 + tree.id.len());
        prefix.extend_from_slice(namespace);
        prefix.extend_from_slice(&tree.prefix());
        RocksTreeStore { db, prefix }
    }

    fn node_key_bytes(&self, node_key: &NodeKey) -> Vec<u8> {
        let mut k = self.prefix.clone();
        k.push(TAG_NODE);
        k.extend_from_slice(&borsh::to_vec(node_key).expect("NodeKey borsh"));
        k
    }

    fn value_prefix(&self, key_hash: &KeyHash) -> Vec<u8> {
        let mut k = self.prefix.clone();
        k.push(TAG_VALUE);
        k.extend_from_slice(&key_hash.0);
        k
    }

    fn size_key_bytes(&self, node_key: &NodeKey) -> Vec<u8> {
        let mut k = self.prefix.clone();
        k.push(TAG_SIZE);
        k.extend_from_slice(&borsh::to_vec(node_key).expect("NodeKey borsh"));
        k
    }

    /// A read-only iterator tuned for a one-shot sequential sweep of a tag range:
    /// checksums off (this rebuilds a LOCAL side index — a corrupt block would fail
    /// borsh decode anyway, and XXH3 was ~3% of the boot CPU), block cache untouched
    /// (a full-tree sweep must not evict the live working set), and a wide readahead
    /// so the kernel streams whole SST files instead of faulting a block at a time.
    fn seq_iter(&self, tag: u8) -> Result<(KvIterator<'_>, Vec<u8>)> {
        let mut lo = self.prefix.clone();
        lo.push(tag);
        let mut hi = self.prefix.clone();
        hi.push(tag + 1); // next tag byte — exclusive upper bound
        let mut ro = rocksdb::ReadOptions::default();
        ro.set_verify_checksums(false);
        ro.fill_cache(false);
        ro.set_readahead_size(8 << 20);
        let mut it = self.db.iterator(&lo, &hi, ro)?;
        it.seek(&lo)?;
        Ok((it, hi))
    }

    /// Every live leaf with a key in `[first, last]` after `after`, each at its
    /// newest value at or below `version`, in key order: at most `max_leaves`,
    /// stopping before `max_bytes` of values (never before the first). The
    /// flag is whether more may follow the last leaf returned.
    ///
    /// One sequential sweep of the value column, which sorts by key and then
    /// version, where a node walk reads keys scattered across versions.
    pub fn leaves_between(
        &self,
        version: Version,
        first: &[u8; 32],
        last: &[u8; 32],
        after: Option<&[u8; 32]>,
        max_leaves: usize,
        max_bytes: usize,
    ) -> Result<(Vec<(KeyHash, OwnedValue)>, bool)> {
        let limits = RebuildLimits {
            rows: u64::MAX,
            leaves: max_leaves,
            bytes: max_bytes,
            ..RebuildLimits::default()
        };
        let sweep = self.sweep_leaves(version, first, last, after, &limits)?;
        Ok((sweep.leaves, sweep.more))
    }

    /// [`Self::leaves_between`] that also stops before it has read more than
    /// `limits.rows` stored rows, older versions of a key included.
    pub(crate) fn sweep_leaves(
        &self,
        version: Version,
        first: &[u8; 32],
        last: &[u8; 32],
        after: Option<&[u8; 32]>,
        limits: &RebuildLimits,
    ) -> Result<Sweep> {
        let (max_leaves, max_bytes) = (limits.leaves, limits.bytes);
        let mut rows = 0u64;
        let at = |key: &[u8; 32], past_versions: bool| {
            let mut k = self.prefix.clone();
            k.push(TAG_VALUE);
            k.extend_from_slice(key);
            if past_versions {
                k.extend_from_slice(&[0xff; 9]);
            }
            k
        };
        let (lo, hi) = (at(first, false), at(last, true));
        let start = match after {
            Some(after) => at(after, true).max(lo.clone()),
            None => lo.clone(),
        };
        let mut ro = rocksdb::ReadOptions::default();
        ro.fill_cache(false);
        ro.set_readahead_size(4 << 20);
        let mut it = self.db.iterator(&lo, &hi, ro)?;
        it.seek(&start)?;
        let khs = self.prefix.len() + 1;
        let mut leaves: Vec<(KeyHash, OwnedValue)> = Vec::new();
        let mut bytes = 0usize;
        // The key being read and its newest value at or below `version`.
        let mut current: Option<([u8; 32], Option<OwnedValue>)> = None;
        loop {
            let entry = match it.key() {
                Some(k) if it.valid() && k < hi.as_slice() => Some(k),
                _ => None,
            };
            let next_key = entry.and_then(|k| {
                (k.len() == khs + 40).then(|| <[u8; 32]>::try_from(&k[khs..khs + 32]).unwrap())
            });
            if current.as_ref().is_some_and(|(key, _)| {
                entry.is_none() || next_key.is_some_and(|next| next != *key)
            }) {
                if let Some((key, Some(value))) = current.take() {
                    if !leaves.is_empty()
                        && (leaves.len() >= max_leaves || bytes + value.len() > max_bytes)
                    {
                        return Ok(Sweep {
                            leaves,
                            more: true,
                            rows,
                        });
                    }
                    bytes += value.len();
                    leaves.push((KeyHash(key), value));
                }
            }
            let Some(k) = entry else { break };
            if rows == limits.rows {
                return Ok(Sweep {
                    leaves,
                    more: true,
                    rows,
                });
            }
            rows += 1;
            if let Some(key) = next_key {
                let written = u64::from_be_bytes(k[khs + 32..khs + 40].try_into().unwrap());
                let slot = current.get_or_insert((key, None));
                if written <= version {
                    slot.1 = match it.value() {
                        Some([0x01, value @ ..]) => Some(value.to_vec()),
                        _ => None,
                    };
                }
            }
            it.next()?;
        }
        Ok(Sweep {
            leaves,
            more: false,
            rows,
        })
    }

    /// Whether this store is an execution overlay, where a failed read
    /// discards the branch.
    pub(crate) fn in_overlay(&self) -> bool {
        matches!(self.db, KvStore::Overlay(_))
    }

    /// Whether the row of a node that failed to read reads now, absent or
    /// not. In an execution overlay the row is read beside it, so a failure
    /// does not count against the branch.
    pub(crate) fn probe_node(&self, node_key: &NodeKey) -> Result<()> {
        let key = self.node_key_bytes(node_key);
        let row = match &self.db {
            KvStore::Rocks(_) => self.db.get(key)?,
            KvStore::Overlay(overlay) => overlay.probe(&key)?,
        };
        if let Some(row) = row {
            borsh::from_slice::<Node>(&row)?;
        }
        Ok(())
    }

    /// One-time backfill of the `TAG_SIZE` Merkle-sum index over the whole tree at
    /// `version` — the FAST path for the boot seed.
    ///
    /// The obvious implementation, a top-down recursive walk, is pathological here:
    /// node keys sort by `(version, num_nibbles, path)`, so a node and its children
    /// sit in DISJOINT regions of the keyspace (they differ in `num_nibbles`). A
    /// depth-first walk therefore bounces between regions on every step, and since
    /// each ~KB SST block holds hundreds of nodes it gets evicted and re-decompressed
    /// O(depth) times — on NVMe the disk is idle and the CPU melts in LZ4 (the
    /// multi-day archive boot: ~300 nodes/s, 27% in `LZ4_decompress`). Parallelism
    /// only multiplies the block-cache thrash and allocator/memcg contention.
    ///
    /// Instead: two SEQUENTIAL scans (each block decompressed exactly once), then a
    /// bottom-up compute entirely in memory —
    ///   1. sweep the value column → `key_hash → live leaf size and value hash`
    ///      (latest write `<= version`; tombstone ⇒ none);
    ///   2. sweep the node column: LEAF sizes resolve immediately from (1) and are
    ///      written inline; INTERNAL nodes are stashed with their child keys;
    ///   3. sort the stashed internals by `num_nibbles` DESCENDING — a child always
    ///      has one more nibble than its parent, so deepest-first guarantees every
    ///      child's size is known before its parent (the same topological order
    ///      [`batch_size_sums`] uses) — and sum each from its children.
    ///      All writes go through `WriteBatch`es flushed every [`SEED_BATCH`] nodes. Peak
    ///      memory is a size and a hash per leaf plus the internal adjacency (internals
    ///      are ~1/15th of nodes), i.e. several GB for a ~100M-node tree — fine for an
    ///      archive host, and the trade that turns days of random I/O into minutes of
    ///      sequential streaming.
    ///
    /// Resumable at the whole-tree granularity via the root memo (mid-seed crashes
    /// re-run from scratch, but the run is now minutes). A sum that met a node or
    /// value the store does not hold is not memoized, nor one over an older
    /// version's leaf whose key has a newer value. Returns the tree's total
    /// size; caller flushes + sets its `seeded` marker AFTER this returns.
    /// `on_flush(cumulative_nodes_written)` fires per batch flush for a live heartbeat.
    pub fn seed_size_index_batched(
        &self,
        version: u64,
        on_flush: &(dyn Fn(u64) + Sync),
    ) -> Result<u128> {
        let root_key = NodeKey::new(version, NibblePath::new(vec![]));
        // Whole-tree resume: root memo present ⇒ already seeded.
        if let Some(s) = self.get_size_sum(&root_key)? {
            on_flush(0);
            return Ok(s);
        }
        // The bulk bootstrap intentionally collects a whole tree in memory.
        // It belongs on the canonical startup path, never inside a bounded
        // tentative frame. Ordinary lazy size lookups remain overlay-backed.
        anyhow::ensure!(
            self.db.db().is_some(),
            "bulk size-index seeding unavailable in execution overlay"
        );

        // ---- Pass 1: value column → live leaf size by key_hash. -------------
        // Keys: prefix ++ 'v' ++ key_hash(32) ++ version_be(8); values sort ascending
        // by version within a key_hash, so the last entry `<= version` wins.
        let khs = self.prefix.len() + 1;
        let mut leaf_size: HashMap<[u8; 32], StoredSize> = HashMap::new();
        {
            let (mut it, hi) = self.seq_iter(TAG_VALUE)?;
            while it.valid() {
                let k = match it.key() {
                    Some(k) if k < hi.as_slice() => k,
                    _ => break,
                };
                if k.len() >= khs + 40 {
                    let mut vb = [0u8; 8];
                    vb.copy_from_slice(&k[khs + 32..khs + 40]);
                    if u64::from_be_bytes(vb) <= version {
                        let mut kh = [0u8; 32];
                        kh.copy_from_slice(&k[khs..khs + 32]);
                        // Payload: 0x01 ++ value, or 0x00/empty tombstone.
                        match it.value() {
                            Some(v) if v.first() == Some(&0x01) => {
                                leaf_size.insert(kh, StoredSize::of(&v[1..]));
                            }
                            _ => {
                                leaf_size.remove(&kh);
                            }
                        }
                    }
                }
                it.next()?;
            }
        }

        // ---- Pass 2: node column → write leaf sizes, stash internals. -------
        let mut node_size: HashMap<NodeKey, u128> = HashMap::new();
        // Nodes whose sum met a node or value the store does not hold.
        let mut partial: HashSet<NodeKey> = HashSet::new();
        let mut internals: Vec<(NodeKey, Vec<NodeKey>)> = Vec::new();
        let mut wb = self.db.batch();
        let mut pending = 0u64;
        let mut written = 0u64;
        {
            let (mut it, hi) = self.seq_iter(TAG_NODE)?;
            while it.valid() {
                let (k, v) = match (it.key(), it.value()) {
                    (Some(k), Some(v)) if k < hi.as_slice() => (k, v),
                    _ => break,
                };
                let nk: NodeKey = borsh::from_slice(&k[khs..])?;
                match borsh::from_slice::<Node>(v)? {
                    Node::Null => {}
                    Node::Leaf(leaf) => {
                        let stored = leaf_size.get(&leaf.key_hash().0);
                        let (s, own) = StoredSize::for_leaf(stored, &leaf);
                        node_size.insert(nk.clone(), s);
                        if own {
                            wb.put(self.size_key_bytes(&nk), s.to_be_bytes());
                            pending += 1;
                        } else {
                            partial.insert(nk);
                        }
                    }
                    Node::Internal(int) => {
                        let kids = int
                            .children_sorted()
                            .map(|(nibble, child)| nk.gen_child_node_key(child.version, nibble))
                            .collect();
                        internals.push((nk, kids));
                    }
                }
                if pending >= SEED_BATCH as u64 {
                    self.db.write(std::mem::replace(&mut wb, self.db.batch()))?;
                    written += pending;
                    pending = 0;
                    on_flush(written);
                }
                it.next()?;
            }
        }
        drop(leaf_size); // no longer needed once leaves are summed

        // ---- Pass 3: sum internals bottom-up (deepest nibble path first). ---
        internals.sort_unstable_by(|a, b| {
            b.0.nibble_path()
                .num_nibbles()
                .cmp(&a.0.nibble_path().num_nibbles())
        });
        let mut root_size = 0u128;
        for (nk, kids) in &internals {
            let (mut acc, mut complete) = (0u128, true);
            for ck in kids {
                let size = node_size.get(ck);
                acc = acc.saturating_add(size.copied().unwrap_or(0));
                complete &= size.is_some() && !partial.contains(ck);
            }
            node_size.insert(nk.clone(), acc);
            if complete {
                wb.put(self.size_key_bytes(nk), acc.to_be_bytes());
                pending += 1;
            } else {
                partial.insert(nk.clone());
            }
            if nk.nibble_path().num_nibbles() == 0 {
                root_size = acc; // the root (empty path) — its sum is the tree total
            }
            if pending >= SEED_BATCH as u64 {
                self.db.write(std::mem::replace(&mut wb, self.db.batch()))?;
                written += pending;
                pending = 0;
                on_flush(written);
            }
        }
        // A single-leaf tree has no internal root: take the root memo directly.
        if internals
            .iter()
            .all(|(nk, _)| nk.nibble_path().num_nibbles() != 0)
        {
            root_size = node_size.get(&root_key).copied().unwrap_or(0);
        }

        self.db.write(wb)?;
        written += pending;
        // Force memtable→SST so the index is durable BEFORE the caller sets the
        // `seeded` marker (else a crash could leave the marker over an index still
        // only in an unflushed memtable).
        self.db.flush()?;
        on_flush(written);
        Ok(root_size)
    }

    /// The preimage key for a leaf's `KeyHash` (see [`TAG_PREIMAGE`]).
    pub fn preimage_key(&self, key_hash: &KeyHash) -> Vec<u8> {
        let mut k = self.prefix.clone();
        k.push(TAG_PREIMAGE);
        k.extend_from_slice(&key_hash.0);
        k
    }

    /// The `(key, value)` put recording that `raw_key` hashes to its `KeyHash` —
    /// staged alongside the tree's node/value puts so a later sync can recover
    /// the raw l3 key from a diff's `KeyHash`.
    pub fn preimage_put(&self, raw_key: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let kh = KeyHash::with::<sha2::Sha256>(raw_key);
        (self.preimage_key(&kh), raw_key.to_vec())
    }

    /// Read the raw l3 leaf key a `KeyHash` was committed from, if recorded.
    pub fn get_preimage(&self, key_hash: &KeyHash) -> Result<Option<Vec<u8>>> {
        Ok(self.db.get(self.preimage_key(key_hash))?)
    }

    /// Write a leaf's raw-key preimage directly (for the migration converter,
    /// which commits outside a staged batch).
    pub fn put_preimage(&self, raw_key: &[u8]) -> Result<()> {
        let (k, v) = self.preimage_put(raw_key);
        self.db.put(k, v)?;
        Ok(())
    }

    /// Whether this tree holds any key at all (node, value, stale index or
    /// preimage).
    pub fn has_any_key(&self) -> Result<bool> {
        match self.prefix_upper_bound() {
            Some(upper) => self.any_key_below(&upper, rocksdb::ReadOptions::default()),
            None => Ok(false),
        }
    }

    /// Whether this tree holds a key besides its size rows, which sort last: a
    /// size read that a reset overtakes writes one into the emptied tree.
    /// Where a block fails its checksum, its keys as they stand tell: the
    /// block may be a neighbour's.
    pub(crate) fn shows_any_key(&self) -> Result<bool> {
        let mut upper = self.prefix.clone();
        upper.push(TAG_SIZE);
        let checked = self.any_key_below(&upper, rocksdb::ReadOptions::default());
        checked.or_else(|_| {
            let mut unverified = rocksdb::ReadOptions::default();
            unverified.set_verify_checksums(false);
            // No checked read may meet that block in the cache.
            unverified.fill_cache(false);
            self.any_key_below(&upper, unverified)
        })
    }

    fn any_key_below(&self, upper: &[u8], options: rocksdb::ReadOptions) -> Result<bool> {
        let mut it = self.db.iterator(&self.prefix, upper, options)?;
        it.seek(&self.prefix)?;
        Ok(it.valid())
    }

    /// Exclusive upper bound covering all `prefix`-prefixed keys: increment
    /// the last byte < 0xFF, dropping trailing 0xFF bytes. `prefix` starts
    /// with the non-0xFF tree-level byte, so an upper bound always exists.
    fn prefix_upper_bound(&self) -> Option<Vec<u8>> {
        let mut u = self.prefix.clone();
        while matches!(u.last(), Some(&0xff)) {
            u.pop();
        }
        let last = u.last_mut()?;
        *last += 1;
        Some(u)
    }

    /// Delete EVERY key of this tree — nodes, values, stale index and
    /// preimages, all under `self.prefix` — and its head marker `head_key`,
    /// which lives outside it, so the tree is empty (next commit rebuilds from
    /// version 0). One write: a stop leaves the whole tree or none of it, never
    /// a marker without a root. NOT for pruning (which keeps the live version)
    /// — this discards the whole tree.
    pub fn clear(&self, head_key: &[u8]) -> Result<()> {
        let mut wb = self.db.batch();
        // An empty prefix scopes nothing to clear.
        if let Some(upper) = self.prefix_upper_bound() {
            wb.delete_range(&self.prefix, &upper);
        }
        wb.delete(head_key);
        self.db.write(wb)
    }

    /// Delete this tree's entire `TAG_SIZE` Merkle-sum side index (leaving the
    /// nodes/values intact), forcing the next [`seed_size_index_batched`] to do a
    /// full cold re-seed. Used to (re)build the index for a legacy tree written
    /// before the index existed, and by tests to exercise the cold seed path.
    pub fn clear_size_index(&self) -> Result<()> {
        let mut lower = self.prefix.clone();
        lower.push(TAG_SIZE);
        let mut upper = self.prefix.clone();
        upper.push(TAG_SIZE + 1); // TAG_SIZE ('z') + 1 — exclusive upper bound
        let mut wb = self.db.batch();
        wb.delete_range(&lower, &upper);
        self.db.write(wb)?;
        Ok(())
    }

    fn stale_key_bytes(&self, idx: &StaleNodeIndex) -> Vec<u8> {
        let nk = borsh::to_vec(&idx.node_key).expect("NodeKey borsh");
        let mut k = Vec::with_capacity(self.prefix.len() + 1 + 8 + nk.len());
        k.extend_from_slice(&self.prefix);
        k.push(TAG_STALE);
        k.extend_from_slice(&idx.stale_since_version.to_be_bytes());
        k.extend_from_slice(&nk);
        k
    }

    /// Lower/upper bounds of this tree's stale-index keyspace.
    fn stale_scan_bounds(&self) -> (Vec<u8>, Vec<u8>) {
        let mut lo = self.prefix.clone();
        lo.push(TAG_STALE);
        let mut hi = lo.clone();
        // `TAG_STALE` (=='s') + 1: the next tag byte, an exclusive upper bound.
        *hi.last_mut().unwrap() = TAG_STALE + 1;
        (lo, hi)
    }

    /// [`ForestStore::prune`], deleting at most `batch_records` stale
    /// records per write batch and telling `flushed` each batch's size.
    /// A record's node, size memo and stale entry go in the same batch, so
    /// an interrupted prune leaves only whole records for the next pass.
    pub fn prune_in_batches(
        &self,
        min_readable_version: Version,
        batch_records: usize,
        mut flushed: impl FnMut(usize),
    ) -> Result<usize> {
        let mut from: Option<Vec<u8>> = None;
        let mut pruned = 0usize;
        loop {
            let (deleted, next) =
                self.prune_batch(min_readable_version, from.as_deref(), batch_records)?;
            if deleted > 0 {
                flushed(deleted);
            }
            pruned += deleted;
            match next {
                Some(next) => from = Some(next),
                None => return Ok(pruned),
            }
        }
    }

    /// One write batch of [`Self::prune_in_batches`]: at most `batch_records`
    /// stale records from `from` on (the start of the stale records when
    /// `None`). Returns the records deleted and where the next batch starts,
    /// `None` once no record at or below the watermark remains. Records below
    /// a watermark only ever come from commits at or below it, so a cursor
    /// stays valid across commits at later versions.
    pub fn prune_batch(
        &self,
        min_readable_version: Version,
        from: Option<&[u8]>,
        batch_records: usize,
    ) -> Result<(usize, Option<Vec<u8>>)> {
        self.prune_batch_until(min_readable_version, from, batch_records, &|| false)
    }

    /// Where this tree's stale records start now: the first one's key, or the
    /// end of their range without one. Deleted records wait for a compaction,
    /// and a seek from the start of the range steps over all of them; a caller
    /// that holds a lock for [`Self::prune_batch_until`] finds the start here
    /// before it takes the lock. Leaves the block cache alone.
    pub fn first_stale_record(&self) -> Result<Vec<u8>> {
        let (lo, hi) = self.stale_scan_bounds();
        let mut options = rocksdb::ReadOptions::default();
        options.fill_cache(false);
        let mut it = self.db.iterator(&lo, &hi, options)?;
        it.seek(&lo)?;
        let first = it.valid().then(|| it.key().map(<[u8]>::to_vec)).flatten();
        Ok(first.unwrap_or(hi))
    }

    /// [`Self::prune_batch`], also ending the batch early once `stop` says so,
    /// checked after each record collected (at least one record goes): a
    /// caller holding a lock others wait for bounds its hold by one record.
    pub fn prune_batch_until(
        &self,
        min_readable_version: Version,
        from: Option<&[u8]>,
        batch_records: usize,
        stop: &dyn Fn() -> bool,
    ) -> Result<(usize, Option<Vec<u8>>)> {
        let batch_records = batch_records.max(1);
        let (lo, hi) = self.stale_scan_bounds();
        let vstart = self.prefix.len() + 1; // after prefix + TAG_STALE
        let from = from.map_or_else(|| lo.clone(), <[u8]>::to_vec);
        // Collect one batch of stale records with stale_since_version
        // <= min, and release the iterator before writing.
        let mut doomed: Vec<Vec<u8>> = Vec::with_capacity(batch_records);
        let mut more = false;
        {
            let mut it = self
                .db
                .iterator(&lo, &hi, rocksdb::ReadOptions::default())?;
            it.seek(&from)?;
            while it.valid() {
                let k = match it.key() {
                    Some(k) if k < hi.as_slice() => k,
                    _ => break,
                };
                // Parse the 8-byte stale_since_version prefix.
                if k.len() < vstart + 8 {
                    it.next()?;
                    continue;
                }
                let mut vb = [0u8; 8];
                vb.copy_from_slice(&k[vstart..vstart + 8]);
                if Version::from_be_bytes(vb) > min_readable_version {
                    // Records are version-ordered; nothing beyond is prunable.
                    break;
                }
                if doomed.len() == batch_records || (!doomed.is_empty() && stop()) {
                    more = true;
                    break;
                }
                doomed.push(k.to_vec());
                it.next()?;
            }
        }
        if doomed.is_empty() {
            return Ok((0, None));
        }
        let mut wb = self.db.batch();
        for stale_k in &doomed {
            // Reconstruct the node key: prefix ++ 'n' ++ borsh(node_key).
            // The borsh(node_key) bytes are exactly the tail after the
            // 8-byte version. The parallel size-index memo (TAG_SIZE) for
            // the same NodeKey goes in lockstep so the side column can't
            // outgrow the node column.
            let nk_borsh = &stale_k[vstart + 8..];
            let mut node_k = self.prefix.clone();
            node_k.push(TAG_NODE);
            node_k.extend_from_slice(nk_borsh);
            let mut size_k = self.prefix.clone();
            size_k.push(TAG_SIZE);
            size_k.extend_from_slice(nk_borsh);
            wb.delete(&node_k);
            wb.delete(&size_k);
            wb.delete(stale_k);
        }
        self.db.write(wb)?;
        let deleted = doomed.len();
        if !more {
            return Ok((deleted, None));
        }
        // Resume after the last record deleted, not over its tombstones.
        let mut next = doomed.pop().unwrap_or_default();
        next.push(0);
        Ok((deleted, Some(next)))
    }
}

impl SizeIndex for RocksTreeStore {
    fn get_size_sum(&self, node_key: &NodeKey) -> Result<Option<u128>> {
        match self.db.get(self.size_key_bytes(node_key))? {
            Some(b) if b.len() == 16 => {
                Ok(Some(u128::from_be_bytes(b.as_slice().try_into().unwrap())))
            }
            _ => Ok(None),
        }
    }

    fn put_size_sum(&self, node_key: &NodeKey, size: u128) -> Result<()> {
        self.db
            .put(self.size_key_bytes(node_key), size.to_be_bytes())?;
        Ok(())
    }
}

impl crate::BatchTreeReader for RocksTreeStore {}

impl TreeReader for RocksTreeStore {
    fn get_node_option(&self, node_key: &NodeKey) -> Result<Option<Node>> {
        match self.db.get(self.node_key_bytes(node_key))? {
            Some(bytes) => Ok(Some(borsh::from_slice::<Node>(&bytes)?)),
            None => Ok(None),
        }
    }

    fn get_value_option(
        &self,
        max_version: Version,
        key_hash: KeyHash,
    ) -> Result<Option<OwnedValue>> {
        let vp = self.value_prefix(&key_hash);
        let mut seek = vp.clone();
        seek.extend_from_slice(&max_version.to_be_bytes());
        let mut upper = vp.clone();
        // Include every u64 version, even u64::MAX, in this hash bucket.
        upper.extend_from_slice(&[0xff; 8]);
        upper.push(0);
        let mut it = self
            .db
            .iterator(&vp, &upper, rocksdb::ReadOptions::default())?;
        it.seek_for_prev(&seek)?;
        if !it.valid() {
            return Ok(None);
        }
        let k = match it.key() {
            Some(k) => k,
            None => return Ok(None),
        };
        // Must still be the same key_hash bucket (prefix match).
        if !k.starts_with(&vp) {
            return Ok(None);
        }
        match it.value() {
            // payload: 0x00 = tombstone (deleted), 0x01 ++ value.
            Some([0x00]) | Some([]) => Ok(None),
            Some(v) if v[0] == 0x01 => Ok(Some(v[1..].to_vec())),
            _ => Ok(None),
        }
    }

    fn get_rightmost_leaf(&self) -> Result<Option<(NodeKey, LeafNode)>> {
        Ok(None)
    }
}

impl TreeWriter for RocksTreeStore {
    fn write_node_batch(&self, batch: &NodeBatch) -> Result<()> {
        let mut wb = self.db.batch();
        for (node_key, node) in batch.nodes() {
            wb.put(self.node_key_bytes(node_key), borsh::to_vec(node)?);
        }
        for ((version, key_hash), val) in batch.values() {
            let mut k = self.value_prefix(key_hash);
            k.extend_from_slice(&version.to_be_bytes());
            let payload = match val {
                Some(v) => {
                    let mut p = Vec::with_capacity(1 + v.len());
                    p.push(0x01);
                    p.extend_from_slice(v);
                    p
                }
                None => vec![0x00],
            };
            wb.put(k, payload);
        }
        // Maintain the Merkle-sum size index in lockstep with the nodes.
        for (nk, s) in batch_size_sums(self, batch, &mut TreeCommitTiming::default())? {
            wb.put(self.size_key_bytes(&nk), s.to_be_bytes());
        }
        self.db.write(wb)?;
        Ok(())
    }
}

impl RocksTreeStore {
    /// Build the raw `(key, value)` puts for a commit (nodes, values, and the
    /// stale-node index). **Every** forest commit write is a put — deletes only
    /// happen during [`prune`](ForestStore::prune) — so a caller can stage
    /// these into ANY key-value transaction, e.g. the hypergraph CRDT's
    /// `Transaction::set`, without this crate depending on that transaction
    /// type. This is how forest writes join the CRDT's atomic batch (the one
    /// that also carries the durable materialization cursor).
    pub fn update_puts(&self, batch: &TreeUpdateBatch) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.update_puts_timed(batch, &mut TreeCommitTiming::default())
    }

    /// [`update_puts`](Self::update_puts), adding the size sums' and the
    /// encoding's time to `timing`.
    pub(crate) fn update_puts_timed(
        &self,
        batch: &TreeUpdateBatch,
        timing: &mut TreeCommitTiming,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let started = Instant::now();
        let mut out = Vec::new();
        for (node_key, node) in batch.node_batch.nodes() {
            out.push((self.node_key_bytes(node_key), borsh::to_vec(node)?));
        }
        for ((version, key_hash), val) in batch.node_batch.values() {
            let mut k = self.value_prefix(key_hash);
            k.extend_from_slice(&version.to_be_bytes());
            let payload = match val {
                Some(v) => {
                    let mut p = Vec::with_capacity(1 + v.len());
                    p.push(0x01);
                    p.extend_from_slice(v);
                    p
                }
                None => vec![0x00],
            };
            out.push((k, payload));
        }
        for idx in &batch.stale_node_index_batch {
            // Value is empty — the key carries everything the pruner needs.
            out.push((self.stale_key_bytes(idx), Vec::new()));
        }
        // Stage the Merkle-sum size index alongside the nodes/values so the
        // side column is written in the SAME atomic batch as the commit it
        // summarizes (the CRDT's cursor-carrying write). Keeps head warm.
        let summing = Instant::now();
        let sums = batch_size_sums(self, &batch.node_batch, timing)?;
        let summed = summing.elapsed();
        for (nk, s) in sums {
            out.push((self.size_key_bytes(&nk), s.to_be_bytes().to_vec()));
        }
        timing.size_sums += summed;
        timing.node_puts += started.elapsed().saturating_sub(summed);
        Ok(out)
    }

    /// Stage a commit's nodes/values/stale-index into `wb` instead of writing
    /// immediately, so forest writes land atomically with the caller's own
    /// batch. Convenience over [`update_puts`](Self::update_puts) for callers
    /// that already hold a `rocksdb::WriteBatch`.
    pub fn stage_update(
        &self,
        wb: &mut rocksdb::WriteBatch,
        batch: &TreeUpdateBatch,
    ) -> Result<()> {
        anyhow::ensure!(
            self.db.db().is_some(),
            "execution overlay cannot stage a writable RocksDB batch; use update_puts"
        );
        for (k, v) in self.update_puts(batch)? {
            wb.put(k, v);
        }
        Ok(())
    }
}

impl RocksTreeStore {
    /// The key hashes holding leaf values no read at a version
    /// `>= min_readable_version` can return: per key hash, every version below
    /// the greatest one at or below the watermark. A read at version `v` takes
    /// the greatest version `<= v`, so for any `v >= min_readable_version`
    /// that is the kept floor or a newer one. Keys whose versions all lie
    /// above the watermark have none. One sweep that leaves the block cache
    /// alone and deletes nothing, so it needs no lock; it stops once about
    /// `budget` such values are found (decremented), and only a completely
    /// read key is judged. Returns the key hashes in key order, each with the
    /// oldest version it holds, and the value records read;
    /// [`Self::prune_values_of`] deletes.
    pub fn value_prune_candidates(
        &self,
        min_readable_version: Version,
        budget: &mut usize,
    ) -> Result<(Vec<SupersededKey>, usize)> {
        let khs = self.prefix.len() + 1;
        // A failed scan's candidates are lost, so it spends nothing.
        let mut left = *budget;
        let mut candidates: Vec<SupersededKey> = Vec::new();
        let mut read = 0usize;
        let judge = |group: Option<[u8; 32]>,
                     versions: &mut Vec<Version>,
                     candidates: &mut Vec<SupersededKey>,
                     budget: &mut usize| {
            let floor = versions
                .iter()
                .copied()
                .filter(|v| *v <= min_readable_version)
                .max();
            let doomed = floor.map_or(0, |floor| versions.iter().filter(|v| **v < floor).count());
            if let (Some(group), Some(oldest), true) = (group, versions.first(), doomed > 0) {
                candidates.push((group, *oldest));
                *budget = budget.saturating_sub(doomed);
            }
            versions.clear();
        };
        let (mut it, hi) = self.seq_iter(TAG_VALUE)?;
        let mut group: Option<[u8; 32]> = None;
        let mut versions: Vec<Version> = Vec::new();
        while it.valid() && left > 0 {
            let k = match it.key() {
                Some(k) if k < hi.as_slice() => k,
                _ => break,
            };
            read += 1;
            if k.len() == khs + 40 {
                let key_hash: [u8; 32] = k[khs..khs + 32].try_into().unwrap();
                if group != Some(key_hash) {
                    judge(group, &mut versions, &mut candidates, &mut left);
                    group = Some(key_hash);
                }
                versions.push(Version::from_be_bytes(k[khs + 32..].try_into().unwrap()));
            }
            it.next()?;
        }
        // Only a complete group may be judged: a pass stopped by its budget
        // leaves the partial one for the next.
        if !it.valid() || it.key().is_none_or(|k| k >= hi.as_slice()) {
            judge(group, &mut versions, &mut candidates, &mut left);
        }
        *budget = left;
        Ok((candidates, read))
    }

    /// Delete the values of `keys` that no read at a version
    /// `>= min_readable_version` can return (see
    /// [`Self::value_prune_candidates`]), as the store holds them now, at most
    /// `budget` (decremented). Only sound at the same watermark
    /// [`ForestStore::prune`] uses, which the caller derives from the tree's
    /// retention history under the lock that orders its commits. Once `stop`
    /// says so, checked after each key (at least one is judged), the rest are
    /// left for a later call. Each key is read from the oldest version the scan
    /// found to the one that stays, never over the versions deleted before or
    /// into the next key's. Returns the number deleted and the number of `keys`
    /// judged.
    pub fn prune_values_of(
        &self,
        min_readable_version: Version,
        keys: &[SupersededKey],
        budget: &mut usize,
        stop: &dyn Fn() -> bool,
    ) -> Result<(usize, usize)> {
        let mut doomed: Vec<Vec<u8>> = Vec::new();
        let mut judged = 0usize;
        // One iterator over the span of the keys, sought to each in turn.
        let (Some(first), Some(last)) = (keys.iter().min(), keys.iter().max()) else {
            return Ok((0, 0));
        };
        let lower = self.value_prefix(&KeyHash(first.0));
        let mut upper = self.value_prefix(&KeyHash(last.0));
        upper.extend_from_slice(&[0xff; 8]);
        upper.push(0);
        let mut it = self
            .db
            .iterator(&lower, &upper, rocksdb::ReadOptions::default())?;
        for (key_hash, oldest) in keys {
            if *budget == 0 || (judged > 0 && stop()) {
                break;
            }
            judged += 1;
            let vp = self.value_prefix(&KeyHash(*key_hash));
            let at = |version: Version| [vp.as_slice(), &version.to_be_bytes()].concat();
            // The newest version at or below the watermark stays.
            it.seek_for_prev(&at(min_readable_version))?;
            let floor = match it.key() {
                Some(k) if it.valid() && k.starts_with(&vp) => k.to_vec(),
                _ => continue,
            };
            it.seek(&at(*oldest))?;
            while it.valid() && *budget > 0 {
                let k = match it.key() {
                    Some(k) if k < floor.as_slice() => k,
                    _ => break,
                };
                if k.len() == vp.len() + 8 {
                    doomed.push(k.to_vec());
                    *budget -= 1;
                }
                it.next()?;
            }
        }
        drop(it);
        if doomed.is_empty() {
            return Ok((0, judged));
        }
        let mut wb = self.db.batch();
        for key in &doomed {
            wb.delete(key);
        }
        self.db.write(wb)?;
        Ok((doomed.len(), judged))
    }
}

impl RocksTreeStore {
    fn tag_bounds(&self, tag: u8) -> (Vec<u8>, Vec<u8>) {
        let mut lo = self.prefix.clone();
        lo.push(tag);
        let mut hi = self.prefix.clone();
        hi.push(tag + 1);
        (lo, hi)
    }

    /// Delete nodes whose path `doomed` selects, with their size memos, and
    /// mark those `retired` selects stale at `stale_since` for the pruner,
    /// examining at most `scan_budget` node records from `after` on. Returns
    /// the deletions, the nodes marked and where the next call resumes
    /// (`None`: finished).
    pub(crate) fn delete_nodes_where(
        &self,
        doomed: &dyn Fn(&NibblePath) -> bool,
        retired: &dyn Fn(&NibblePath) -> bool,
        stale_since: Version,
        after: Option<Vec<u8>>,
        scan_budget: usize,
    ) -> Result<(usize, usize, Option<Vec<u8>>)> {
        let (lo, hi) = self.tag_bounds(TAG_NODE);
        let start = after.unwrap_or_else(|| lo.clone());
        anyhow::ensure!(
            start >= lo && start <= hi,
            "node sweep cursor outside this tree"
        );
        let mut wb = self.db.batch();
        let (mut deleted, mut marked, mut scanned) = (0usize, 0usize, 0usize);
        let mut next = None;
        {
            let mut it = self
                .db
                .iterator(&start, &hi, rocksdb::ReadOptions::default())?;
            it.seek(&start)?;
            while it.valid() {
                let Some(k) = it.key() else { break };
                if scanned == scan_budget.max(1) {
                    next = Some(k.to_vec());
                    break;
                }
                scanned += 1;
                let tail = &k[lo.len()..];
                if let Ok(node_key) = borsh::from_slice::<NodeKey>(tail) {
                    if doomed(node_key.nibble_path()) {
                        wb.delete(k);
                        let mut size = self.prefix.clone();
                        size.push(TAG_SIZE);
                        size.extend_from_slice(tail);
                        wb.delete(size);
                        deleted += 1;
                    } else if retired(node_key.nibble_path()) {
                        wb.put(
                            self.stale_key_bytes(&StaleNodeIndex {
                                stale_since_version: stale_since,
                                node_key,
                            }),
                            Vec::new(),
                        );
                        marked += 1;
                    }
                }
                it.next()?;
            }
        }
        self.db.write(wb)?;
        Ok((deleted, marked, next))
    }

    /// Delete stale-index records of nodes whose path `doomed` selects.
    pub(crate) fn delete_stale_where(&self, doomed: &dyn Fn(&NibblePath) -> bool) -> Result<usize> {
        let (lo, hi) = self.stale_scan_bounds();
        let mut wb = self.db.batch();
        let mut deleted = 0;
        {
            let mut it = self
                .db
                .iterator(&lo, &hi, rocksdb::ReadOptions::default())?;
            it.seek(&lo)?;
            while it.valid() {
                let Some(k) = it.key() else { break };
                if k.len() > lo.len() + 8 {
                    if let Ok(node_key) = borsh::from_slice::<NodeKey>(&k[lo.len() + 8..]) {
                        if doomed(node_key.nibble_path()) {
                            wb.delete(k);
                            deleted += 1;
                        }
                    }
                }
                it.next()?;
            }
        }
        self.db.write(wb)?;
        Ok(deleted)
    }

    /// Compact this tree's key range through the bottommost level, so deleted
    /// records free their space even where no newer write overlaps them.
    pub(crate) fn compact(&self) -> Result<()> {
        let (Some(db), Some(upper)) = (self.db.db(), self.prefix_upper_bound()) else {
            return Ok(());
        };
        let mut options = rocksdb::CompactOptions::default();
        options.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::ForceOptimized);
        db.compact_range_opt(Some(&self.prefix), Some(&upper), &options)?;
        Ok(())
    }

    /// Range-delete leaf values and preimages whose key hash lies in one of
    /// `ranges` (`[low, high)`, `None` for an open end).
    pub(crate) fn delete_keyed_ranges(
        &self,
        ranges: &[(Option<[u8; 32]>, Option<[u8; 32]>)],
    ) -> Result<()> {
        let mut wb = self.db.batch();
        for tag in [TAG_VALUE, TAG_PREIMAGE] {
            let (lo, hi) = self.tag_bounds(tag);
            for (low, high) in ranges {
                let bound = |key: &Option<[u8; 32]>, open: &Vec<u8>| {
                    key.map_or_else(
                        || open.clone(),
                        |key| {
                            let mut k = lo.clone();
                            k.extend_from_slice(&key);
                            k
                        },
                    )
                };
                wb.delete_range(bound(low, &lo), bound(high, &hi));
            }
        }
        self.db.write(wb)?;
        Ok(())
    }
}

impl ForestStore for RocksTreeStore {
    fn apply_update(&self, batch: &TreeUpdateBatch) -> Result<()> {
        // Nodes, values, and stale records all land in one atomic write.
        let mut wb = self.db.batch();
        for (key, value) in self.update_puts(batch)? {
            wb.put(key, value);
        }
        self.db.write(wb)?;
        Ok(())
    }

    fn prune(&self, min_readable_version: Version) -> Result<usize> {
        self.prune_in_batches(min_readable_version, PRUNE_BATCH, |_| {})
    }
}
