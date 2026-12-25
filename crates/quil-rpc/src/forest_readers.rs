//! Who reads this node's forest, and what the busiest reader asks for.
//!
//! GetVertexBlobs, GetForestNodes and GetForestLeaves count here once their
//! answer is built: only the keys answered count, and no lock is held while
//! the forest is read. [`ForestReaders::take`] gives one interval's
//! [`BusiestReader`], in which nobody is named.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::sync::OnceLock;

use parking_lot::Mutex;
use quil_types::proto::global::{ForestReadResult, VertexBlobKey};

/// Readers told apart in one interval. Those past it, and callers whose
/// connection proved no peer, only add to the bytes of all.
pub const MAX_READERS: usize = 512;

/// Distinct trees, and distinct versions, counted for one reader.
pub const MAX_DISTINCT: usize = 256;

/// Readers whose repeated blob keys are counted: those that took the most
/// bytes in the interval before, and the first to ask while a place is free.
const SKETCHES: usize = 4;

/// Bits of one [`Sketch`], 1 MiB. With two per reader, 8 MiB in all.
const SKETCH_BITS: usize = 1 << 23;

/// Bits set per key.
const SKETCH_HASHES: u32 = 4;

/// Keys one [`Sketch`] holds; a key past them is looked up, not kept.
const SKETCH_KEYS: usize = 1_000_000;

/// The blob keys one reader asked for in one interval, as a Bloom filter.
///
/// It never misses a key it holds. It takes a new key for one it holds with
/// a chance of `(1 - e^(-4n / 2^23))^4` at `n` keys: 0.0005% at 100,000, 0.2%
/// at 500,000 and 2.1% at [`SKETCH_KEYS`], where it stops growing. A key is
/// looked up in two sketches, so of a reader's new keys at most 4.2% count as
/// repeats, while repeats of keys past the million are missed.
struct Sketch {
    /// Empty until the first key.
    words: Vec<u64>,
    keys: usize,
}

impl Sketch {
    const fn new() -> Self {
        Self {
            words: Vec::new(),
            keys: 0,
        }
    }

    fn bits(key: u64) -> impl Iterator<Item = usize> {
        let (first, step) = (key as u32, (key >> 32) as u32 | 1);
        (0..SKETCH_HASHES)
            .map(move |i| first.wrapping_add(step.wrapping_mul(i)) as usize % SKETCH_BITS)
    }

    fn holds(&self, key: u64) -> bool {
        !self.words.is_empty()
            && Self::bits(key).all(|bit| self.words[bit / 64] & (1 << (bit % 64)) != 0)
    }

    fn add(&mut self, key: u64) {
        if self.keys == SKETCH_KEYS {
            return;
        }
        if self.words.is_empty() {
            self.words = vec![0; SKETCH_BITS / 64];
        }
        self.keys += 1;
        for bit in Self::bits(key) {
            self.words[bit / 64] |= 1 << (bit % 64);
        }
    }
}

/// The blob keys a reader asked for in this interval and the one before.
struct Asked {
    now: Sketch,
    before: Sketch,
}

impl Asked {
    /// Whether `key` was asked for before, which it now was.
    fn again(&mut self, key: u64) -> bool {
        if self.now.holds(key) {
            return true;
        }
        self.now.add(key);
        self.before.holds(key)
    }
}

/// What one reader took in one interval.
#[derive(Default)]
struct Reader {
    bytes: u64,
    global_bytes: u64,
    blob_keys: u64,
    blob_bytes: u64,
    /// `None` until a blob key of its was looked up in a [`Sketch`].
    repeated_blob_keys: Option<u64>,
    node_keys: u64,
    leaves: u64,
    listings_from_start: u64,
    /// The application and the tree of each listing or node read.
    trees: HashSet<(u64, u64)>,
    /// The application of each blob read, which does not say its tree.
    blob_apps: HashSet<u64>,
    versions: HashSet<u64>,
}

/// Adds to a set kept within [`MAX_DISTINCT`].
fn note<T: Eq + std::hash::Hash>(set: &mut HashSet<T>, item: T) {
    if set.len() < MAX_DISTINCT {
        set.insert(item);
    }
}

impl Reader {
    fn add_bytes(&mut self, tree: Tree, bytes: u64) {
        self.bytes += bytes;
        if tree.global {
            self.global_bytes += bytes;
        }
    }

    fn shards(&self) -> u64 {
        let read_whole = |app: &&u64| self.trees.iter().any(|(of, _)| of == *app);
        let blobs_alone = self.blob_apps.iter().filter(|app| !read_whole(app));
        (self.trees.len() + blobs_alone.count()) as u64
    }
}

/// The tree a request names, as hashes.
#[derive(Clone, Copy)]
pub(crate) struct Tree {
    app: u64,
    tree: u64,
    global: bool,
}

/// The blob keys of a request, as hashes.
pub(crate) struct AskedBlobs {
    tree: Tree,
    /// Each key with its version.
    keys: Vec<(u64, u64)>,
}

#[derive(Default)]
struct State {
    readers: HashMap<Vec<u8>, Reader>,
    /// Bytes of callers not told apart.
    other_bytes: u64,
    more_readers: bool,
    asked: HashMap<Vec<u8>, Asked>,
    busiest_before: Option<Vec<u8>>,
}

impl State {
    /// The entry of `peer`, or `None`, its bytes counted with the others'.
    fn reader(&mut self, peer: Option<&[u8]>, bytes: u64) -> Option<&mut Reader> {
        let known = peer.filter(|peer| {
            let known = self.readers.len() < MAX_READERS || self.readers.contains_key(*peer);
            self.more_readers |= !known;
            known
        });
        let Some(peer) = known else {
            self.other_bytes += bytes;
            return None;
        };
        if !self.readers.contains_key(peer) {
            self.readers.insert(peer.to_vec(), Reader::default());
        }
        self.readers.get_mut(peer)
    }
}

/// What the reader that took the most bytes in an interval asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BusiestReader {
    /// Readers told apart, at most [`MAX_READERS`].
    pub readers: u64,
    /// More readers came than are told apart.
    pub more_readers: bool,
    /// Its share of the bytes served to all.
    pub percent_of_bytes: u64,
    /// `None` when no interval before had one.
    pub same_as_before: Option<bool>,
    pub blob_keys: u64,
    pub blob_bytes: u64,
    /// Blob keys it had asked for, at the same version, in this interval or
    /// the one before: an estimate ([`Sketch`]). `None` when no sketch was
    /// kept for it.
    pub repeated_blob_keys: Option<u64>,
    pub node_keys: u64,
    pub leaves: u64,
    /// Listings that began at a tree's first leaf.
    pub listings_from_start: u64,
    /// At most about [`MAX_DISTINCT`].
    pub shards: u64,
    /// The GLOBAL prover tree's share of its bytes.
    pub global_percent: u64,
    /// Distinct tree versions its blobs and leaves were read at, at most
    /// [`MAX_DISTINCT`].
    pub versions: u64,
}

/// The readers of one node's forest since the last [`take`](Self::take).
#[derive(Default)]
pub struct ForestReaders {
    state: Mutex<State>,
    /// Keyed at random, so no caller picks keys that collide.
    hasher: RandomState,
}

impl ForestReaders {
    /// This process's.
    pub fn process() -> &'static Self {
        static READERS: OnceLock<ForestReaders> = OnceLock::new();
        READERS.get_or_init(Self::default)
    }

    /// The tree of a forest `shard_id`, or of a blob read's `app` address.
    pub(crate) fn tree(&self, shard_id: &[u8]) -> Tree {
        let app = &shard_id[..shard_id.len().min(32)];
        Tree {
            app: self.hasher.hash_one(app),
            tree: self.hasher.hash_one(shard_id),
            global: shard_id == crate::global_service::PROVER_TREE,
        }
    }

    /// Hashes the keys of a blob request, before it is read.
    pub(crate) fn asked_blobs(
        &self,
        shard_key: &[u8],
        phase: u32,
        keys: &[VertexBlobKey],
    ) -> AskedBlobs {
        // A blob's shard key is a 3-byte index and the application address.
        let tree = self.tree(shard_key.get(3..).unwrap_or_default());
        let hash = |key: &VertexBlobKey| {
            self.hasher
                .hash_one((tree.app, phase, key.version, key.id.as_slice()))
        };
        AskedBlobs {
            tree,
            keys: keys.iter().map(|key| (hash(key), key.version)).collect(),
        }
    }

    /// `blobs` answers the first of the `asked` keys, one each.
    pub(crate) fn served_blobs(
        &self,
        peer: Option<&[u8]>,
        asked: &AskedBlobs,
        blobs: &[ForestReadResult],
    ) {
        let bytes = blobs.iter().map(|blob| blob.data.len() as u64).sum();
        let tree = asked.tree;
        let keys = &asked.keys[..blobs.len().min(asked.keys.len())];
        let state = &mut *self.state.lock();
        if state.reader(peer, bytes).is_none() {
            return;
        }
        let repeated = peer.and_then(|peer| {
            if !state.asked.contains_key(peer) && state.asked.len() < SKETCHES {
                let sketches = Asked {
                    now: Sketch::new(),
                    before: Sketch::new(),
                };
                state.asked.insert(peer.to_vec(), sketches);
            }
            let asked = state.asked.get_mut(peer)?;
            Some(keys.iter().filter(|(key, _)| asked.again(*key)).count() as u64)
        });
        let Some(reader) = state.reader(peer, bytes) else {
            return;
        };
        reader.add_bytes(tree, bytes);
        reader.blob_keys += keys.len() as u64;
        reader.blob_bytes += bytes;
        if let Some(repeated) = repeated {
            *reader.repeated_blob_keys.get_or_insert(0) += repeated;
        }
        note(&mut reader.blob_apps, tree.app);
        let mut last = None;
        for (_, version) in keys {
            // One request's keys nearly always share their version.
            if last.replace(*version) != Some(*version) {
                let version = self.hasher.hash_one((tree.app, version));
                note(&mut reader.versions, version);
            }
        }
    }

    pub(crate) fn served_nodes(&self, peer: Option<&[u8]>, tree: Tree, nodes: &[ForestReadResult]) {
        let bytes = nodes.iter().map(|node| node.data.len() as u64).sum();
        let mut state = self.state.lock();
        let Some(reader) = state.reader(peer, bytes) else {
            return;
        };
        reader.add_bytes(tree, bytes);
        reader.node_keys += nodes.len() as u64;
        note(&mut reader.trees, (tree.app, tree.tree));
    }

    /// `leaves` and their `bytes`, listed from `tree` at `version`;
    /// `from_start` when the listing began at the tree's first leaf.
    pub(crate) fn served_leaves(
        &self,
        peer: Option<&[u8]>,
        tree: Tree,
        version: u64,
        from_start: bool,
        leaves: usize,
        bytes: u64,
    ) {
        let version = self.hasher.hash_one((tree.app, version));
        let mut state = self.state.lock();
        let Some(reader) = state.reader(peer, bytes) else {
            return;
        };
        reader.add_bytes(tree, bytes);
        reader.leaves += leaves as u64;
        reader.listings_from_start += u64::from(from_start);
        note(&mut reader.trees, (tree.app, tree.tree));
        note(&mut reader.versions, version);
    }

    /// The busiest reader since the last call, which starts the next
    /// interval; `None` when no reader told apart was served.
    pub fn take(&self) -> Option<BusiestReader> {
        let mut state = self.state.lock();
        let mut readers: Vec<_> = std::mem::take(&mut state.readers).into_iter().collect();
        readers.sort_unstable_by_key(|(_, reader)| std::cmp::Reverse(reader.bytes));
        let other_bytes = std::mem::take(&mut state.other_bytes);
        let more_readers = std::mem::take(&mut state.more_readers);

        // The busiest keep a place, and an idle interval frees every place.
        let mut before = std::mem::take(&mut state.asked);
        for (peer, _) in readers.iter().take(SKETCHES) {
            let now = before.remove(peer).map_or(Sketch::new(), |asked| asked.now);
            let asked = Asked {
                now: Sketch::new(),
                before: now,
            };
            state.asked.insert(peer.clone(), asked);
        }

        let all = other_bytes + readers.iter().map(|(_, reader)| reader.bytes).sum::<u64>();
        let told_apart = readers.len() as u64;
        let (peer, busiest) = readers.into_iter().next()?;
        let same_as_before = state.busiest_before.as_ref().map(|before| *before == peer);
        state.busiest_before = Some(peer);
        drop(state);
        let percent = |part: u64, of: u64| (part * 100).checked_div(of).unwrap_or(0);
        Some(BusiestReader {
            readers: told_apart,
            more_readers,
            percent_of_bytes: percent(busiest.bytes, all),
            same_as_before,
            blob_keys: busiest.blob_keys,
            blob_bytes: busiest.blob_bytes,
            repeated_blob_keys: busiest.repeated_blob_keys,
            node_keys: busiest.node_keys,
            leaves: busiest.leaves,
            listings_from_start: busiest.listings_from_start,
            shards: busiest.shards(),
            global_percent: percent(busiest.global_bytes, busiest.bytes),
            versions: busiest.versions.len() as u64,
        })
    }
}

#[cfg(test)]
mod tests;
