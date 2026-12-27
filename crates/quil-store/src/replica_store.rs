//! Persistent store for per-member SDR storage replicas (proof-of-storage).
//!
//! An honest prover must KEEP its leaf replicas to answer the per-frame storage
//! challenges — regenerating a ≤1 GB replica is sequential-memory-latency-bound
//! (tens of seconds), far slower than the frame interval. Replicas are keyed
//! `(epoch, leaf_id)` with the epoch FIRST, so dropping a stale epoch after the
//! per-epoch re-encode is a single `delete_range`.
//!
//! `leaf_id` is `leaf_id_bytes(shard_filter, prefix)` — the same id the
//! registration, the storage openings, and the registry cache key on.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use quil_crypto::storage_proof::{MerkleCap, NODE_BYTES};
use quil_types::error::{QuilError, Result};
use quil_types::store::{BlobFileBytes, DiskSpace, KvDb};

use crate::encoding::STORAGE_REPLICA;

/// Key: `[STORAGE_REPLICA][epoch:u64 BE][leaf_id]`.
fn replica_key(epoch: u64, leaf_id: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + 8 + leaf_id.len());
    k.push(STORAGE_REPLICA);
    k.extend_from_slice(&epoch.to_be_bytes());
    k.extend_from_slice(leaf_id);
    k
}

/// The lower/upper bound of the keyspace for a whole epoch (`[lo, hi)`).
fn epoch_bounds(epoch: u64) -> (Vec<u8>, Vec<u8>) {
    let mut lo = Vec::with_capacity(9);
    lo.push(STORAGE_REPLICA);
    lo.extend_from_slice(&epoch.to_be_bytes());
    let mut hi = Vec::with_capacity(9);
    hi.push(STORAGE_REPLICA);
    hi.extend_from_slice(&(epoch + 1).to_be_bytes());
    (lo, hi)
}

/// Records beside the replicas, keyed `[STORAGE_REPLICA][0xFF][kind][epoch BE][id]`:
/// a replica key's epoch never has `0xFF` as its top byte, so neither keyspace
/// reaches into the other.
const META: u8 = 0xFF;
/// A member's leaf partition of one shard at an epoch's snapshot, by filter.
const PARTITION: u8 = 0x01;
/// A member's snapshot sources of one shard for an epoch, by filter: what it
/// read its registration's data from, to read it again for the seal.
const SNAPSHOT_SOURCES: u8 = 0x03;
/// The node count of each leaf of a member's partition, by filter: what its
/// replicas take in memory, known before they are read.
const LEAF_NODES: u8 = 0x04;
/// A hash-proof epoch's leaf without its nodes, by leaf id
/// ([`ReplicaStore::put_hash`]): node count, chunk size, Merkle cap and
/// registration root.
const HASH_LEAF: u8 = 0x05;
/// A hash-proof epoch's leaf nodes in chunks of [`CHUNK_NODES`], by
/// length-prefixed leaf id and chunk index, so opening a node reads one chunk
/// instead of the whole replica.
const HASH_NODES: u8 = 0x06;
/// Optional snapshot-data cap for sparse seal preparation.
const DATA_CAP: u8 = 0x07;
/// The keys of the replica chunks ([`HASH_NODES`]), `[start, end)`: a
/// worker's store keeps them in a column family of their own
/// ([`crate::rocksdb_store`]).
pub(crate) const CHUNK_KEYS: (&[u8], &[u8]) = (
    &[STORAGE_REPLICA, META, HASH_NODES],
    &[STORAGE_REPLICA, META, HASH_NODES + 1],
);
/// Latest immutable snapshot fingerprint and its epoch, by logical leaf.
const SNAPSHOT_REUSE: u8 = 0x08;
/// What a member's snapshot encoded a hash-proof epoch's leaf from, by leaf
/// id ([`ReplicaStore::put_hash_source`]): written once the leaf and what is
/// stored beside it are whole, and removed before it is written again,
/// aliased or deleted.
const HASH_LEAF_SOURCE: u8 = 0x09;
/// A hash-proof epoch's leaf whose chunks lie in runs over several epochs
/// ([`HASH_LEAF_RUNS`]), by leaf id, in place of its [`HASH_LEAF`] record:
/// builds before runs read no such record, so to them the leaf is not
/// stored and is encoded again.
const LEAF_RUNS: u8 = 0x0A;
/// The chunk index, under an epoch's [`HASH_NODES`] keys of a leaf, of an
/// empty value showing that a [`LEAF_RUNS`] record of a later epoch reads
/// that epoch's chunks of the leaf. Past every chunk, but within the range
/// builds before runs keep for an alias, so their eviction drops it
/// exactly when it drops the chunks.
const RUNS_WITNESS: u32 = u32::MAX - 1;

/// Nodes per stored chunk: one subtree below the cap, all a member reads of a
/// replica to open one node of it (`MerkleCap::subtree`).
pub const CHUNK_NODES: u64 = 1 << quil_crypto::storage_proof::CAP_HEIGHT;
/// Chunks written per batch: bounds what writing a replica copies at once.
/// The most a batch holds: fewer on a disk slower than [`WalPace`] allows.
const CHUNKS_PER_BATCH: usize = 512;
/// The fewest chunks a batch is cut to ([`WalPace::batch_chunks`]), 1 MiB:
/// below it a sync's own cost outweighs its bytes. A disk slower than this
/// a [`REPLICA_SYNC_TARGET`] (20 MB/s) is paced by time instead.
const MIN_CHUNKS_PER_BATCH: usize = 32;
/// How long a batch of replica nodes may take the disk to sync
/// ([`WalPace`]): the store's synced commits sync its write-ahead log, and
/// every write made before them with it, and a frame's votes wait on about
/// 8 of them in turn within its 10 s. 50 ms keeps a replica's share to
/// half of the 100 ms a store fsync is warned at.
const REPLICA_SYNC_TARGET: Duration = Duration::from_millis(50);
/// Batch syncs a disk's speed is taken from: their median ignores up to
/// three slow ones, as behind a compaction.
const PACE_WINDOW: usize = 8;
/// Chunks read per range scan when a whole replica is loaded.
const CHUNKS_PER_SCAN: u64 = 256;
/// A table file at least this large under replica keys holds a whole
/// replica as one data block ([`reclaim`]): table
/// files are cut at 64 MB, but no value is split across blocks or files.
const WHOLE_REPLICA_FILE_BYTES: u64 = 128 << 20;
/// Longest a compaction of evicted replicas runs before it warns
/// ([`compact_evicted`]): an epoch evicts once per store, and its compaction
/// reads about one epoch of a store's replicas.
const EVICTED_COMPACTION_BUDGET: std::time::Duration = std::time::Duration::from_secs(600);
/// An eviction compacts its range once the bytes it can free reach this
/// share of the chunks the range keeps ([`evicted_compaction`]), 1/4: a
/// compaction writes every kept chunk again, so it writes about 4 bytes
/// per byte it frees (compacting at every epoch: about 1/s, for a share s
/// of the chunks changed per epoch, 25 at 4%), and the dead chunks it
/// leaves take at most a quarter of the kept ones' space, plus one
/// epoch's.
const EVICTED_GARBAGE_SHARE: u64 = 4;
/// Free space on a store's filesystem of `total_bytes` below which an
/// eviction compacts once the bytes it can free reach
/// 1/[`EVICTED_LOW_DISK_SHARE`] of its kept chunks ([`evicted_compaction`]):
/// the floor storage labels leave free
/// (`quil_forest::storage_health::disk_floor`). Labels keep a node between
/// it and the band above it by design, labelling ahead into the space a
/// compaction frees, and release themselves below it; only there, where
/// they no longer keep up, do deferred dead chunks take the room the
/// stores need.
fn compact_below_free(total_bytes: u64) -> u64 {
    quil_forest::storage_health::disk_floor(total_bytes)
}
/// An eviction compacts its range while free space is below
/// [`compact_below_free`] once the bytes it can free reach this share of
/// the chunks the range keeps ([`evicted_compaction`]), 1/16: at most 16
/// bytes written per byte freed, and never for an estimate's noise.
const EVICTED_LOW_DISK_SHARE: u64 = 16;
/// Most epochs a store's evicted range goes uncompacted in this process
/// ([`evicted_compaction`]): the exit for what its estimate cannot see,
/// such as space a snapshot held at the last compaction, and a bound on
/// the range deletions lookups there step over.
const EVICTED_COMPACTION_EPOCHS: u64 = 8;
/// Bytes of a whole chunk of nodes.
pub(crate) const CHUNK_BYTES: u64 = CHUNK_NODES * NODE_BYTES as u64;
/// What the cached leaf records ([`ReplicaStore::get_hash_leaf`]) may hold:
/// a 1 GiB replica's cap is about 2 MiB.
const LEAF_CACHE_BYTES: usize = 128 << 20;

fn meta_key(kind: u8, epoch: u64, id: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(11 + id.len());
    k.extend_from_slice(&[STORAGE_REPLICA, META, kind]);
    k.extend_from_slice(&epoch.to_be_bytes());
    k.extend_from_slice(id);
    k
}

/// Leads a hash-proof epoch's leaf as builds before the chunked layout stored
/// it, whole, under its replica key; read only to convert it.
const LEGACY_HASH_REPLICA_TAG: u8 = 0xA5;
/// Leads a [`HASH_LEAF`] record whose chunks are all its own epoch's.
const HASH_LEAF_VERSION: u8 = 1;
/// Leads a [`HASH_LEAF`] record whose chunks are all one earlier epoch's
/// ([`ReplicaStore::alias_hash`]).
const HASH_LEAF_ALIAS: u8 = 2;
/// Leads a [`LEAF_RUNS`] record: a leaf whose chunks lie in runs, each its
/// own epoch's or an earlier one's ([`ReplicaStore::put_hash`]).
const HASH_LEAF_RUNS: u8 = 3;

/// A stored hash-proof epoch's leaf as [`ReplicaStore::stored_from`] found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredFrom {
    /// None, or one stored without its source: cut short before it was
    /// recorded, or stored another way.
    Unrecorded,
    /// One stored from another source.
    Other,
    /// One from this source whose nodes do not hash up to its registered
    /// replica commitment: why.
    Damaged(String),
    /// One from this source, every node checked: its node count.
    Whole(u64),
    /// Not checked through: `stop` said so.
    Stopped,
}

/// A hash-proof epoch's stored leaf, nodes and all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashReplica {
    pub replica: LoadedReplica,
    pub cap: Vec<u8>,
    pub registration_root: Vec<u8>,
}

/// A whole replica read from the store, counted while held
/// ([`replica_load_bytes`]): what per-frame work must never hold.
#[derive(PartialEq, Eq)]
pub struct LoadedReplica(Vec<u8>);

static LOADED_BYTES: AtomicU64 = AtomicU64::new(0);
static LOADED_PEAK: AtomicU64 = AtomicU64::new(0);

fn note_loaded(bytes: u64) {
    let held = LOADED_BYTES.fetch_add(bytes, Ordering::Relaxed) + bytes;
    LOADED_PEAK.fetch_max(held, Ordering::Relaxed);
}

impl LoadedReplica {
    pub fn new(nodes: Vec<u8>) -> Self {
        note_loaded(nodes.len() as u64);
        Self(nodes)
    }
}

impl From<Vec<u8>> for LoadedReplica {
    fn from(nodes: Vec<u8>) -> Self {
        Self::new(nodes)
    }
}

impl Clone for LoadedReplica {
    fn clone(&self) -> Self {
        Self::new(self.0.clone())
    }
}

impl Drop for LoadedReplica {
    fn drop(&mut self) {
        LOADED_BYTES.fetch_sub(self.0.len() as u64, Ordering::Relaxed);
    }
}

impl std::ops::Deref for LoadedReplica {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for LoadedReplica {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LoadedReplica({} bytes)", self.0.len())
    }
}

#[cfg(feature = "test-utils")]
static CONVERSION_PROBE: std::sync::OnceLock<fn(u64)> = std::sync::OnceLock::new();

/// Call `probe` with the bytes of each replica an earlier build stored
/// whole while this process holds it whole to convert it: what a test
/// checks that conversion's memory against. The first probe set stays.
#[cfg(feature = "test-utils")]
pub fn on_whole_conversion(probe: fn(u64)) {
    let _ = CONVERSION_PROBE.set(probe);
}

/// Replica bytes this process put into its stores: whole replicas
/// ([`ReplicaStore::put`]) and the chunks of hash-proof leaves it wrote
/// ([`ReplicaStore::put_hash`]), before the stores' own write-ahead log,
/// flushes and compactions write them again.
static WRITTEN_BYTES: AtomicU64 = AtomicU64::new(0);

/// Replica bytes this process put into its stores since it started
/// ([`WRITTEN_BYTES`]).
pub fn replica_bytes_written() -> u64 {
    WRITTEN_BYTES.load(Ordering::Relaxed)
}

/// Whole replicas this process holds now, read from its stores (one being
/// converted to the chunked layout included), and the most it held at once
/// since the previous call: `(held, peak)` bytes.
pub fn replica_load_bytes() -> (u64, u64) {
    let held = LOADED_BYTES.load(Ordering::Relaxed);
    let peak = LOADED_PEAK.swap(held, Ordering::Relaxed);
    (held, peak.max(held))
}

/// A hash-proof epoch's stored leaf without its nodes: what opening some of
/// them takes besides the nodes ([`ReplicaStore::read_nodes`]).
#[derive(Debug, PartialEq, Eq)]
pub struct HashLeaf {
    /// Nodes in the replica.
    pub n: u64,
    pub cap: MerkleCap,
    pub registration_root: Vec<u8>,
    chunk_nodes: u64,
    /// Where the chunks lie when not all under the record's own epoch:
    /// runs `(first chunk, epoch)` from chunk 0 on, each up to the next,
    /// under the record's own epoch or an earlier one whose immutable
    /// chunks it reads. A run names the epoch that wrote its chunks, never
    /// another reference to them.
    sources: Vec<(u32, u64)>,
}

impl HashLeaf {
    fn encode(n: u64, cap: &[u8], registration_root: &[u8]) -> Vec<u8> {
        let mut value = Vec::with_capacity(21 + cap.len() + registration_root.len());
        value.push(HASH_LEAF_VERSION);
        value.extend_from_slice(&n.to_be_bytes());
        value.extend_from_slice(&(CHUNK_NODES as u32).to_be_bytes());
        value.extend_from_slice(&(cap.len() as u32).to_be_bytes());
        value.extend_from_slice(cap);
        value.extend_from_slice(&(registration_root.len() as u32).to_be_bytes());
        value.extend_from_slice(registration_root);
        value
    }

    /// The record of a leaf stored under `epoch` whose chunks lie where
    /// `runs` (`(first chunk, epoch)` from chunk 0 on) put them, `body`
    /// what [`Self::encode`] writes after its version. Runs of one epoch
    /// are merged, so a leaf whose chunks are all its own epoch's, or all
    /// one earlier epoch's, is recorded as builds before runs recorded it.
    fn encode_runs(epoch: u64, runs: &[(u32, u64)], body: &[u8]) -> Vec<u8> {
        let mut merged: Vec<(u32, u64)> = Vec::with_capacity(runs.len());
        for &(first, source) in runs {
            if merged.last().is_none_or(|&(_, last)| last != source) {
                merged.push((first, source));
            }
        }
        let mut value = Vec::with_capacity(5 + merged.len() * 12 + body.len());
        match merged[..] {
            [] => value.push(HASH_LEAF_VERSION),
            [(0, source)] if source == epoch => value.push(HASH_LEAF_VERSION),
            [(0, source)] => {
                value.push(HASH_LEAF_ALIAS);
                value.extend_from_slice(&source.to_be_bytes());
            }
            _ => {
                value.push(HASH_LEAF_RUNS);
                value.extend_from_slice(&(merged.len() as u32).to_be_bytes());
                for (first, source) in merged {
                    value.extend_from_slice(&first.to_be_bytes());
                    value.extend_from_slice(&source.to_be_bytes());
                }
            }
        }
        value.extend_from_slice(body);
        value
    }

    /// A stored record without its version and runs: what
    /// [`Self::encode`] writes after its version.
    fn body(value: &[u8]) -> Option<&[u8]> {
        match *value.first()? {
            HASH_LEAF_VERSION => value.get(1..),
            HASH_LEAF_ALIAS => value.get(9..),
            HASH_LEAF_RUNS => {
                let runs = u32::from_be_bytes(value.get(1..5)?.try_into().ok()?) as usize;
                value.get(runs.checked_mul(12)?.checked_add(5)?..)
            }
            _ => None,
        }
    }

    fn decode(value: &[u8]) -> Result<Self> {
        let layout = Self::layout(value)?;
        let cap = MerkleCap::from_bytes(layout.cap).ok_or_else(|| {
            QuilError::InvalidArgument("a stored replica's cap does not decode".into())
        })?;
        Ok(Self {
            n: layout.n,
            cap,
            registration_root: layout.registration_root.to_vec(),
            chunk_nodes: layout.chunk_nodes,
            sources: layout.sources,
        })
    }

    /// A stored record's fields, its cap not decoded: what finding the
    /// chunks it reads takes, without checking a cap.
    fn layout(value: &[u8]) -> Result<LeafLayout<'_>> {
        let corrupt = || QuilError::Store("a stored replica's leaf record does not decode".into());
        let (&version, rest) = value.split_first().ok_or_else(corrupt)?;
        let sources: Vec<(u32, u64)> = match version {
            HASH_LEAF_VERSION => Vec::new(),
            HASH_LEAF_ALIAS => {
                let epoch = rest.get(..8).ok_or_else(corrupt)?;
                vec![(0, u64::from_be_bytes(epoch.try_into().expect("8 bytes")))]
            }
            HASH_LEAF_RUNS => {
                let count = rest.get(..4).ok_or_else(corrupt)?;
                let count = u32::from_be_bytes(count.try_into().expect("4 bytes")) as usize;
                let runs = count
                    .checked_mul(12)
                    .and_then(|len| rest.get(4..len.checked_add(4)?))
                    .ok_or_else(corrupt)?;
                runs.chunks_exact(12)
                    .map(|run| {
                        let first = u32::from_be_bytes(run[..4].try_into().expect("4 bytes"));
                        (
                            first,
                            u64::from_be_bytes(run[4..].try_into().expect("8 bytes")),
                        )
                    })
                    .collect()
            }
            _ => return Err(corrupt()),
        };
        let rest = HashLeaf::body(value).ok_or_else(corrupt)?;
        if rest.len() < 12 {
            return Err(corrupt());
        }
        let n = u64::from_be_bytes(rest[..8].try_into().expect("8 bytes"));
        let chunk_nodes = u32::from_be_bytes(rest[8..12].try_into().expect("4 bytes")) as u64;
        let (cap, rest) = take(&rest[12..]).ok_or_else(corrupt)?;
        let (registration_root, rest) = take(rest).ok_or_else(corrupt)?;
        if chunk_nodes == 0 || !rest.is_empty() {
            return Err(corrupt());
        }
        // Runs from chunk 0 on, each past the last and within the leaf.
        let chunks = n.div_ceil(chunk_nodes);
        if version == HASH_LEAF_RUNS
            && (sources.first().map(|&(first, _)| first) != Some(0)
                || sources.windows(2).any(|pair| pair[0].0 >= pair[1].0)
                || sources
                    .last()
                    .is_some_and(|&(first, _)| u64::from(first) >= chunks))
        {
            return Err(corrupt());
        }
        Ok(LeafLayout {
            n,
            chunk_nodes,
            cap,
            registration_root,
            sources,
        })
    }

    /// Bytes this record holds in memory.
    fn bytes(&self) -> usize {
        let cap: usize = self.cap.levels.iter().map(Vec::len).sum();
        cap * NODE_BYTES + self.registration_root.len() + self.sources.len() * 12
    }

    /// Where the chunks of this record, stored under `epoch`, lie: runs
    /// `(first chunk, epoch whose keys hold it)` from chunk 0 on.
    fn runs(&self, epoch: u64) -> Vec<(u32, u64)> {
        if self.sources.is_empty() {
            vec![(0, epoch)]
        } else {
            self.sources.clone()
        }
    }

    /// The epoch whose keys hold chunk `chunk` of this record, stored
    /// under `epoch`, and the first chunk after it that lies elsewhere
    /// (`u64::MAX` when none does).
    fn chunk_source(&self, epoch: u64, chunk: u64) -> (u64, u64) {
        let at = self
            .sources
            .partition_point(|&(first, _)| u64::from(first) <= chunk);
        let source = at.checked_sub(1).map_or(epoch, |run| self.sources[run].1);
        let end = self
            .sources
            .get(at)
            .map_or(u64::MAX, |&(first, _)| u64::from(first));
        (source, end)
    }
}

/// Compact the replica keys `[lo, hi)`, one range at a time in this process,
/// when a table file there holds a whole replica (`what` the deleted replicas
/// were). A replica stored whole is one data block of up to 1 GB: until a
/// compaction drops it, every lookup of a key the block's index range covers
/// (consensus records sort beside replica keys) reads all of it, and leveled
/// compaction may leave a bottommost file holding one for days. A compaction
/// reads the block once: about a replica in memory, for seconds.
fn reclaim(db: &Arc<dyn KvDb>, lo: &[u8], hi: &[u8], what: &'static str) {
    let _one = RECLAIMING.lock().unwrap_or_else(PoisonError::into_inner);
    let started = std::time::Instant::now();
    match db.compact_reclaiming(&lo, &hi, WHOLE_REPLICA_FILE_BYTES) {
        Ok(false) => {}
        Ok(true) => tracing::info!(
            replicas = what,
            ms = started.elapsed().as_millis() as u64,
            "storage replicas stored whole compacted away: lookups beside them no longer read \
             them"
        ),
        Err(error) => tracing::warn!(replicas = what, %error, scope = "this node",
            action = "check this node's disk and store health; the next conversion or eviction \
                      compacts again",
            "compacting storage replicas stored whole failed: lookups beside them keep reading \
             them"),
    }
}

/// One compaction of replica keys at a time in this process ([`reclaim`],
/// [`compact_evicted`]): each reads all it covers, up to an epoch of a
/// store's replicas.
static RECLAIMING: Mutex<()> = Mutex::new(());

/// What compacting an eviction's range can free ([`evicted_compaction`]):
/// one measure, by where it lies, less what the store's last compaction
/// left ([`LastCompaction`]). An old store's chunks lie in both kinds of
/// file until a compaction moves them into blob files; there each part
/// counts the kept chunks against itself, so both read low.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Reclaimable {
    /// Bytes of the range's table files past the chunks it keeps.
    tables: u64,
    /// Bytes of the blob files no live chunk takes and no compaction has
    /// counted as garbage: dead chunks whose keys a compaction drops,
    /// deleting the blob files holding nothing else and counting the rest
    /// as garbage.
    blob_dead: u64,
    /// Bytes of blob garbage: dead values in blob files still holding live
    /// ones, which only blob garbage collection frees.
    blob_garbage: u64,
}

impl Reclaimable {
    /// For a range of `range` bytes in table files whose chunks live leaves
    /// read take `kept`, `above` the live chunks past it, a store keeping
    /// `blobs`, after `last`.
    fn new(
        range: u64,
        kept: u64,
        above: u64,
        blobs: Option<BlobFileBytes>,
        last: Option<LastCompaction>,
    ) -> Self {
        let tables = range
            .saturating_sub(kept)
            .saturating_sub(last.map_or(0, |last| last.residual));
        let (blob_dead, blob_garbage) = blobs.map_or((0, 0), |blobs| {
            let dead = blobs
                .live
                .saturating_sub(blobs.garbage)
                .saturating_sub(kept.saturating_add(above))
                .saturating_sub(last.map_or(0, |last| last.blob_residual));
            let garbage = blobs
                .garbage
                .saturating_sub(last.map_or(0, |last| last.blob_garbage_residual));
            (dead, garbage)
        });
        Self {
            tables,
            blob_dead,
            blob_garbage,
        }
    }

    /// All of it: what compacting the range frees once blob garbage
    /// collection has rewritten the live chunks its keys read.
    fn total(self) -> u64 {
        self.by_keys().saturating_add(self.blob_garbage)
    }

    /// What a compaction of the range's keys alone frees, or counts as
    /// blob garbage.
    fn by_keys(self) -> u64 {
        self.tables.saturating_add(self.blob_dead)
    }
}

/// Whether an eviction compacts its range now ([`compact_evicted`]).
#[derive(Debug, PartialEq, Eq)]
struct EvictedCompaction {
    /// Why it compacts, or `None` to leave the range as it is.
    reason: Option<&'static str>,
    /// What a compaction would free, at most.
    reclaimable: Reclaimable,
    /// The fewest such bytes it compacts for.
    compact_at: u64,
    /// The epoch below which it compacts whatever it can free.
    by_epoch: u64,
    /// Free bytes on the store's filesystem, where it reads them.
    free: Option<u64>,
    /// The free bytes below which it compacts for
    /// [`EvictedCompaction::low_disk_at`] ([`compact_below_free`]), where
    /// the filesystem reads.
    compact_below: Option<u64>,
    /// The fewest bytes it can free it compacts for below `compact_below`.
    low_disk_at: u64,
    /// In a store keeping blob files, for a compaction run for space (the
    /// garbage share, low disk): the bytes still reclaimable once the
    /// keys are compacted at or past which it collects the blob files too
    /// ([`KvDb::compact_collecting_blobs`]).
    collect_at: Option<u64>,
}

/// [`EvictedCompaction`] for a range of `range` bytes in table files, of
/// which the chunks live leaves read take `kept`, below `keep_from`, after
/// `last`, on a filesystem with `space`, with `above` the bytes of the
/// chunks from `keep_from` on and `blobs` the store's blob files, if it
/// keeps any. One measure ([`Reclaimable`]) feeds every rule. It compacts
/// once the bytes it can free reach 1/[`EVICTED_GARBAGE_SHARE`] of `kept`;
/// 1/[`EVICTED_LOW_DISK_SHARE`] while free space is below
/// [`compact_below_free`]; or [`EVICTED_COMPACTION_EPOCHS`] epochs after
/// `last` (after this eviction, without one): space comes back within that
/// many epochs, sooner as dead chunks pile up, and sooner still once labels
/// can no longer make room.
/// For the first two it collects the blob files if what is left after the
/// keys still reaches the share: blob garbage collection otherwise rewrites
/// only the oldest quarter of them ([`crate::rocksdb_store`]), so the dead
/// chunks of the others took space without bound, and the space a
/// compaction kept was the kept chunks' and a quarter, plus one epoch's.
fn evicted_compaction(
    range: u64,
    kept: u64,
    last: Option<LastCompaction>,
    keep_from: u64,
    space: Option<DiskSpace>,
    above: u64,
    blobs: Option<BlobFileBytes>,
) -> EvictedCompaction {
    let since = last.map_or(keep_from, |last| last.below);
    let reclaimable = Reclaimable::new(range, kept, above, blobs, last);
    let compact_at = (kept / EVICTED_GARBAGE_SHARE).max(1);
    let by_epoch = since.saturating_add(EVICTED_COMPACTION_EPOCHS);
    let compact_below = space.map(|space| compact_below_free(space.total_bytes));
    let free = space.map(|space| space.free_bytes);
    let low_disk_at = (kept / EVICTED_LOW_DISK_SHARE).max(1);
    let low_disk = free.zip(compact_below).is_some_and(|(free, at)| free < at);
    let (reason, collect_at) = if reclaimable.total() >= compact_at {
        (Some("garbage"), Some(compact_at))
    } else if low_disk && reclaimable.total() >= low_disk_at {
        (Some("low disk"), Some(low_disk_at))
    } else if keep_from >= by_epoch {
        (Some("epochs"), None)
    } else {
        (None, None)
    };
    EvictedCompaction {
        reason,
        reclaimable,
        compact_at,
        by_epoch,
        free,
        compact_below,
        low_disk_at,
        collect_at: collect_at.filter(|_| blobs.is_some()),
    }
}

/// What the table files overlapping a range `[lo, hi)` hold within it,
/// about: `range` the bytes of those files, counted whole, `span` of the
/// files overlapping `[lo, end)`, `past` of those overlapping `[hi, end)`,
/// and `above` the live bytes there. A file holding keys on both sides of
/// `hi`, as each new epoch's do (its chunks, and the [`RUNS_WITNESS`] keys
/// it writes under earlier epochs), counts without what lies past `hi`:
/// what is live there less what the files wholly past `hi` hold.
fn bytes_within(range: u64, span: u64, past: u64, above: u64) -> u64 {
    let both = (range + past).saturating_sub(span);
    let past_only = span.saturating_sub(range);
    range.saturating_sub(above.saturating_sub(past_only).min(both))
}

/// Bytes of the chunks below `keep_from` that `runs` read, each counted
/// once (runs of several records may overlap), a leaf's last chunk as a
/// whole one: what an eviction below `keep_from` keeps.
fn kept_chunk_bytes(runs: &std::collections::BTreeSet<ChunkRun>, keep_from: u64) -> u64 {
    let mut bytes = 0;
    // The leaf whose runs are being summed, and the chunk they reach.
    let mut reached: Option<(u64, &[u8], u64)> = None;
    for (epoch, id, first, end) in runs.iter().filter(|run| run.0 < keep_from) {
        // A runs witness holds no chunk.
        let end = (*end).min(u64::from(RUNS_WITNESS));
        let from = match reached {
            Some((e, i, until)) if e == *epoch && i == id.as_slice() => (*first).max(until),
            _ => *first,
        };
        if end > from {
            bytes += (end - from) * CHUNK_BYTES;
            reached = Some((*epoch, id.as_slice(), end));
        }
    }
    bytes
}

/// Record `last` as the store's [`LastCompaction`].
fn note_evicted_compaction(db: &Arc<dyn KvDb>, last: LastCompaction) {
    let mut compactions = evicted_compactions();
    compactions.retain(|_, (open, _)| open.strong_count() > 0);
    let id = Arc::as_ptr(db) as *const () as usize;
    compactions.insert(id, (Arc::downgrade(db), last));
}

/// Compact the evicted chunks `[lo, hi)` of the replicas below `keep_from`
/// in `store`, when [`evicted_compaction`] says to, `kept` the bytes of the
/// chunks there that live leaves read, `above` those of the live chunks
/// from `keep_from` on and `blobs` the store's blob files, all read at the
/// eviction: chunks of the next epoch written to blob files since then
/// count as neither dead nor kept. Else it logs why not. It logs its start
/// and end, and a warning once it runs past
/// [`EVICTED_COMPACTION_BUDGET`]. The lines give the bytes of the table
/// files overlapping the range (`range_mb`, about: [`bytes_within`])
/// and of the whole store, its blob files included (which the next
/// epoch's encoding may be filling meanwhile): a range still as large
/// after its compaction is held by a snapshot or iterator older than the
/// eviction. In a store keeping blob files they give what it can free
/// ([`Reclaimable`]): the dead chunks no compaction has counted yet
/// (`blob_dead_mb`) and the blob garbage (`blob_garbage_mb`: dead chunks a
/// compaction found in blob files still holding live ones), and whether
/// it collected the blob files too (`collected`).
#[allow(clippy::too_many_arguments)] // each is a measure the eviction took
fn compact_evicted(
    db: &Arc<dyn KvDb>,
    lo: &[u8],
    hi: &[u8],
    keep_from: u64,
    kept: u64,
    above: u64,
    blobs: Result<Option<BlobFileBytes>>,
    store: &str,
) {
    let _one = RECLAIMING.lock().unwrap_or_else(PoisonError::into_inner);
    let failed = |error: &QuilError, ms: u64| {
        tracing::warn!(store, below_epoch = keep_from, ms, %error, scope = "this node",
            action = "check this node's disk and store health; the next epoch's eviction \
                      compacts again",
            "compacting evicted storage replicas failed: their disk space stays taken until \
             RocksDB compacts there")
    };
    // The keys of the range's kind past it: the newest epochs' chunks.
    let end = meta_key(HASH_NODES + 1, 0, &[]);
    // The range's table file bytes and the store's with its blob files.
    let measure = || -> Result<(u64, u64)> {
        Ok((
            bytes_within(
                db.live_file_bytes(Some((lo, hi)))?,
                db.live_file_bytes(Some((lo, &end)))?,
                db.live_file_bytes(Some((hi, &end)))?,
                above,
            ),
            db.store_file_bytes()?,
        ))
    };
    let (blobs, (in_range, before)) = match blobs.and_then(|blobs| Ok((blobs, measure()?))) {
        Ok(bytes) => bytes,
        Err(error) => return failed(&error, 0),
    };
    let id = Arc::as_ptr(db) as *const () as usize;
    let last = evicted_compactions()
        .get(&id)
        .filter(|(open, _)| open.strong_count() > 0)
        .map(|&(_, last)| last);
    let decided = evicted_compaction(
        in_range,
        kept,
        last,
        keep_from,
        db.disk_space(),
        above,
        blobs,
    );
    let reclaimable = decided.reclaimable;
    if in_range == 0 && reclaimable.total() == 0 {
        return;
    }
    let blob_mb = |blobs: Option<BlobFileBytes>| blobs.map(|blobs| blobs.live >> 20);
    let garbage_mb = |blobs: Option<BlobFileBytes>| blobs.map(|blobs| blobs.garbage >> 20);
    let mb = |bytes: Option<u64>| bytes.map(|bytes| bytes >> 20);
    let blob_dead_mb = blobs.map(|_| reclaimable.blob_dead >> 20);
    let Some(reason) = decided.reason else {
        // Free space is named only where the store's filesystem reads.
        let low_disk = if decided.compact_below.is_some() {
            ", or low_disk_at_mb while free_mb is below compact_below_free_mb"
        } else {
            ""
        };
        if last.is_none() {
            note_evicted_compaction(
                db,
                LastCompaction {
                    below: keep_from,
                    residual: 0,
                    blob_residual: 0,
                    blob_garbage_residual: 0,
                },
            );
        }
        tracing::info!(
            store,
            below_epoch = keep_from,
            range_mb = in_range >> 20,
            kept_mb = kept >> 20,
            garbage_mb = reclaimable.total() >> 20,
            compact_at_mb = decided.compact_at >> 20,
            compact_by_epoch = decided.by_epoch,
            free_mb = mb(decided.free),
            compact_below_free_mb = mb(decided.compact_below),
            low_disk_at_mb = decided.low_disk_at >> 20,
            blob_mb = blob_mb(blobs),
            blob_garbage_mb = garbage_mb(blobs),
            blob_dead_mb,
            reason = "little to free",
            "evicted storage replicas left uncompacted: a compaction would write their kept \
             chunks again for little space; it runs once garbage_mb reaches compact_at_mb\
             {low_disk}, or at the eviction below compact_by_epoch"
        );
        return;
    };
    tracing::info!(
        store,
        below_epoch = keep_from,
        range_mb = in_range >> 20,
        kept_mb = kept >> 20,
        garbage_mb = reclaimable.total() >> 20,
        store_mb = before >> 20,
        blob_mb = blob_mb(blobs),
        blob_garbage_mb = garbage_mb(blobs),
        blob_dead_mb,
        free_mb = mb(decided.free),
        compact_below_free_mb = mb(decided.compact_below),
        budget_s = EVICTED_COMPACTION_BUDGET.as_secs(),
        reason,
        "compacting evicted storage replicas: their disk space returns when it ends"
    );
    // The blob files' bytes the live chunks of the eviction leave: of those
    // read now, at most what it read then.
    let held = |now: Option<BlobFileBytes>| {
        now.zip(blobs).map(|(now, then)| BlobFileBytes {
            live: now.live.min(then.live),
            garbage: now.garbage.min(then.live),
        })
    };
    let started = std::time::Instant::now();
    // Only a warning: a compaction cannot be cut short.
    let overrun = || {
        tracing::warn!(
            store,
            below_epoch = keep_from,
            budget_s = EVICTED_COMPACTION_BUDGET.as_secs(),
            scope = "this node",
            action = "check this node's disk load; it keeps running and logs its end",
            "compacting evicted storage replicas is running past its budget: their disk space \
             returns when it ends"
        );
    };
    let compact = || {
        db.compact_reclaiming(lo, hi, 0).and_then(|_| {
            // What the keys' compaction left, by the measure that
            // decided it (the last compaction's residuals out).
            let left =
                Reclaimable::new(measure()?.0, kept, above, held(db.blob_file_bytes()?), last);
            match decided.collect_at {
                Some(at) if left.total() >= at => db.compact_collecting_blobs(lo, hi),
                _ => Ok(false),
            }
        })
    };
    let compacted = crate::overrun::watched(
        "replica-reclaim-watch",
        EVICTED_COMPACTION_BUDGET,
        overrun,
        compact,
    );
    let ms = started.elapsed().as_millis() as u64;
    let measured = compacted.and_then(|collected| {
        let (in_range, store) = measure()?;
        Ok((collected, in_range, store, db.blob_file_bytes()?))
    });
    let (collected, in_range_after, after, blobs_after) = match measured {
        Ok(bytes) => bytes,
        Err(error) => return failed(&error, ms),
    };
    let residual = in_range_after.saturating_sub(kept);
    let blob_residual = held(blobs_after).map_or(0, |held| {
        held.live
            .saturating_sub(held.garbage)
            .saturating_sub(kept.saturating_add(above))
    });
    let garbage_after = blobs_after.map_or(0, |blobs| blobs.garbage);
    let blob_garbage_residual = if collected {
        garbage_after
    } else {
        last.map_or(0, |last| last.blob_garbage_residual.min(garbage_after))
    };
    note_evicted_compaction(
        db,
        LastCompaction {
            below: keep_from,
            residual,
            blob_residual,
            blob_garbage_residual,
        },
    );
    tracing::info!(
        store,
        below_epoch = keep_from,
        range_mb_before = in_range >> 20,
        range_mb_after = in_range_after >> 20,
        residual_mb = residual >> 20,
        blob_residual_mb = blobs.map(|_| blob_residual >> 20),
        blob_garbage_residual_mb = blobs.map(|_| blob_garbage_residual >> 20),
        store_mb_before = before >> 20,
        store_mb_after = after >> 20,
        blob_mb_before = blob_mb(blobs),
        blob_mb_after = blob_mb(blobs_after),
        blob_garbage_mb_before = garbage_mb(blobs),
        blob_garbage_mb_after = garbage_mb(blobs_after),
        collected,
        ms,
        "compacted evicted storage replicas"
    );
}

/// Threads of this module's still running ([`wait_for_background_work`]).
static BACKGROUND: (Mutex<usize>, std::sync::Condvar) = (Mutex::new(0), std::sync::Condvar::new());

/// One thread of this module's, counted from before it is spawned until it
/// ends, so a wait started meanwhile sees it. A process ending through
/// `exit` waits for it too.
struct Background {
    _exit: quil_forest::ExitHold,
}

impl Background {
    fn start() -> Self {
        let exit = quil_forest::ExitHold::start();
        *BACKGROUND.0.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        Self { _exit: exit }
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        let mut running = BACKGROUND.0.lock().unwrap_or_else(PoisonError::into_inner);
        *running -= 1;
        BACKGROUND.1.notify_all();
    }
}

/// Wait up to `timeout` for the conversions and compactions this module runs
/// on threads of their own; how many still run. A process must not exit
/// under one: RocksDB's static teardown would abort it ("pthread lock:
/// Invalid argument").
pub fn wait_for_background_work(timeout: std::time::Duration) -> usize {
    let deadline = std::time::Instant::now() + timeout;
    let mut running = BACKGROUND.0.lock().unwrap_or_else(PoisonError::into_inner);
    while *running > 0 {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        running = BACKGROUND
            .1
            .wait_timeout(running, left)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
    *running
}

/// A length-prefixed field (`u32` BE length) and what follows it.
fn take(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    let field = bytes.get(4..4 + len)?;
    Some((field, &bytes[4 + len..]))
}

/// A stored [`HASH_LEAF`] record's fields ([`HashLeaf::layout`]), its cap
/// not decoded.
struct LeafLayout<'a> {
    n: u64,
    chunk_nodes: u64,
    cap: &'a [u8],
    registration_root: &'a [u8],
    /// As [`HashLeaf`]'s.
    sources: Vec<(u32, u64)>,
}

impl LeafLayout<'_> {
    /// Chunks the leaf's nodes take.
    fn chunks(&self) -> u64 {
        self.n.div_ceil(self.chunk_nodes)
    }
}

/// A leaf as builds before the chunked layout stored it, borrowed from the
/// stored value.
struct LegacyHashReplica<'a> {
    replica: &'a [u8],
    cap: &'a [u8],
    registration_root: &'a [u8],
}

impl<'a> LegacyHashReplica<'a> {
    fn decode(value: &'a [u8]) -> Option<Self> {
        let (&tag, rest) = value.split_first()?;
        if tag != LEGACY_HASH_REPLICA_TAG {
            return None;
        }
        let (cap, rest) = take(rest)?;
        let (registration_root, replica) = take(rest)?;
        Some(Self {
            replica,
            cap,
            registration_root,
        })
    }
}

fn leaf_key(epoch: u64, leaf_id: &[u8]) -> Vec<u8> {
    meta_key(HASH_LEAF, epoch, leaf_id)
}

fn runs_key(epoch: u64, leaf_id: &[u8]) -> Vec<u8> {
    meta_key(LEAF_RUNS, epoch, leaf_id)
}

/// The earlier epochs, below `epoch`, whose chunks a record read.
fn earlier_sources(sources: &[(u32, u64)], epoch: u64) -> std::collections::BTreeSet<u64> {
    sources
        .iter()
        .map(|&(_, source)| source)
        .filter(|&source| source < epoch)
        .collect()
}

/// Runs records found reading chunks an earlier build evicted, by epoch
/// and leaf id, warned of once each.
type StaleRuns = std::collections::HashSet<(u64, Vec<u8>)>;

fn stale_runs() -> std::sync::MutexGuard<'static, StaleRuns> {
    static STALE: OnceLock<Mutex<StaleRuns>> = OnceLock::new();
    STALE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Key of chunk `chunk` of a leaf's nodes: the leaf id is length-prefixed so
/// no leaf's chunks fall among another's.
fn chunk_key(epoch: u64, leaf_id: &[u8], chunk: u32) -> Vec<u8> {
    let mut id = Vec::with_capacity(8 + leaf_id.len());
    id.extend_from_slice(&(leaf_id.len() as u32).to_be_bytes());
    id.extend_from_slice(leaf_id);
    id.extend_from_slice(&chunk.to_be_bytes());
    meta_key(HASH_NODES, epoch, &id)
}

/// Serializes writes of hash leaves and conversions of legacy ones in this
/// process, so no write interleaves another's chunks and at most one legacy
/// replica is read whole at a time.
fn hash_writes() -> &'static Mutex<()> {
    static WRITES: Mutex<()> = Mutex::new(());
    &WRITES
}

/// How a replica's nodes go into the store, which the consensus commits
/// share: each batch is synced on its own before the next is written, so
/// a synced commit of the store's waits behind at most one batch, not
/// behind every node written since the last (an epoch's replicas are
/// 1-1.7 GB a seat, written at once). Each sync is timed and the next
/// batch cut to what the disk synced in [`REPLICA_SYNC_TARGET`] at the
/// median of the latest; a sync past it is followed by as long a wait,
/// leaving the disk to the store's commits. A fast disk keeps
/// [`CHUNKS_PER_BATCH`] and never waits.
struct WalPace {
    /// Seconds a byte of the latest [`PACE_WINDOW`] syncs, the oldest
    /// replaced first.
    recent: [f64; PACE_WINDOW],
    /// Syncs timed in all.
    timed: usize,
}

impl WalPace {
    const fn new() -> Self {
        Self {
            recent: [0.0; PACE_WINDOW],
            timed: 0,
        }
    }

    /// Chunks of the next batch: what the disk synced in
    /// [`REPLICA_SYNC_TARGET`] at the median of the latest syncs, from
    /// [`MIN_CHUNKS_PER_BATCH`] to [`CHUNKS_PER_BATCH`], the most until a
    /// sync is timed.
    fn batch_chunks(&self) -> usize {
        let timed = self.timed.min(PACE_WINDOW);
        let mut recent = self.recent;
        let recent = &mut recent[..timed];
        recent.sort_unstable_by(f64::total_cmp);
        let Some(&per_byte) = recent.get(timed / 2) else {
            return CHUNKS_PER_BATCH;
        };
        let chunk_bytes = (CHUNK_NODES as usize * NODE_BYTES) as f64;
        let chunks = REPLICA_SYNC_TARGET.as_secs_f64() / per_byte / chunk_bytes;
        if chunks >= CHUNKS_PER_BATCH as f64 {
            return CHUNKS_PER_BATCH;
        }
        (chunks as usize).clamp(MIN_CHUNKS_PER_BATCH, CHUNKS_PER_BATCH)
    }

    /// Time a sync of a batch of `bytes` that `took` (a batch of at least
    /// [`MIN_CHUNKS_PER_BATCH`]: a replica's smaller end costs more than
    /// its bytes): returns how long to wait before the next batch, what it
    /// took past [`REPLICA_SYNC_TARGET`].
    fn synced(&mut self, bytes: u64, took: Duration) -> Duration {
        let batch = (MIN_CHUNKS_PER_BATCH * CHUNK_NODES as usize * NODE_BYTES) as u64;
        if bytes >= batch {
            self.recent[self.timed % PACE_WINDOW] = took.as_secs_f64() / bytes as f64;
            self.timed += 1;
        }
        took.saturating_sub(REPLICA_SYNC_TARGET)
    }
}

/// This process's [`WalPace`]: replica writes take turns ([`hash_writes`]).
fn wal_pace() -> std::sync::MutexGuard<'static, WalPace> {
    static PACE: Mutex<WalPace> = Mutex::new(WalPace::new());
    PACE.lock().unwrap_or_else(PoisonError::into_inner)
}

type LeafCacheKey = (usize, u64, Vec<u8>);

/// Chunks of a leaf stored under an epoch that another epoch's record
/// reads: `(epoch, leaf id, first chunk, end)`.
type ChunkRun = (u64, Vec<u8>, u64, u64);

/// Leaf records read recently, by store, epoch and leaf id: every frame a
/// seat proposes opens the same leaves, whose caps it would otherwise read
/// and check again. Each holds its store weakly: no other store can take the
/// address it is keyed by, and one closed is never answered for.
#[derive(Default)]
struct LeafCache {
    entries: HashMap<LeafCacheKey, (std::sync::Weak<dyn KvDb>, Arc<HashLeaf>)>,
    bytes: usize,
}

fn leaf_cache() -> std::sync::MutexGuard<'static, LeafCache> {
    static CACHE: OnceLock<Mutex<LeafCache>> = OnceLock::new();
    CACHE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

impl LeafCache {
    fn get(&mut self, key: &LeafCacheKey) -> Option<Arc<HashLeaf>> {
        let (store, leaf) = self.entries.get(key)?;
        if store.strong_count() > 0 {
            return Some(leaf.clone());
        }
        self.remove(key);
        None
    }

    fn insert(&mut self, key: LeafCacheKey, store: &Arc<dyn KvDb>, leaf: Arc<HashLeaf>) {
        let bytes = leaf.bytes();
        if bytes > LEAF_CACHE_BYTES {
            return;
        }
        self.remove(&key);
        self.forget_closed();
        // The oldest epochs go first: frames open the newest.
        while self.bytes + bytes > LEAF_CACHE_BYTES {
            let Some(oldest) = self.entries.keys().min_by_key(|key| key.1).cloned() else {
                break;
            };
            self.remove(&oldest);
        }
        self.entries.insert(key, (Arc::downgrade(store), leaf));
        self.bytes += bytes;
    }

    fn remove(&mut self, key: &LeafCacheKey) {
        if let Some((_, old)) = self.entries.remove(key) {
            self.bytes -= old.bytes();
        }
    }

    /// Drop the records of stores no longer open.
    fn forget_closed(&mut self) {
        let keys: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, (store, _))| store.strong_count() == 0)
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            self.remove(&key);
        }
    }

    /// Drop every store's records of the leaves `stale` names.
    fn forget(&mut self, stale: &dyn Fn(u64, &[u8]) -> bool) {
        let keys: Vec<_> = self
            .entries
            .keys()
            .filter(|key| stale(key.1, &key.2))
            .cloned()
            .collect();
        for key in keys {
            self.remove(&key);
        }
    }
}

fn forget_leaves(stale: impl Fn(u64, &[u8]) -> bool) {
    leaf_cache().forget(&stale);
    legacy_lookups().retain(|key, _| !stale(key.1, &key.2));
}

/// A proposal-path lookup of a leaf not stored chunked
/// ([`ReplicaStore::try_get_hash_leaf`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LegacyLookup {
    /// Queued or running on its own thread.
    Pending,
    /// No leaf stored, chunked or whole: until one is written.
    Absent,
}

type LegacyLookups = HashMap<LeafCacheKey, (std::sync::Weak<dyn KvDb>, LegacyLookup)>;

fn legacy_lookups() -> std::sync::MutexGuard<'static, LegacyLookups> {
    static LOOKUPS: OnceLock<Mutex<LegacyLookups>> = OnceLock::new();
    LOOKUPS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Records of one kind by the key each has past its kind and epoch.
type Records = Vec<(Vec<u8>, Vec<u8>)>;

/// A lookup of records beside a whole replica
/// ([`ReplicaStore::kept_records`]).
enum RecordLookup {
    /// Queued or running on its own thread; what was stored meanwhile.
    Pending(Records),
    /// What it found, kept current by [`ReplicaStore::keep_record`].
    Read(Records),
}

/// By kind, store, epoch and what is looked up; each holds its store
/// weakly, as [`LeafCache`] does.
type RecordLookups = HashMap<(u8, LeafCacheKey), (std::sync::Weak<dyn KvDb>, RecordLookup)>;

fn record_lookups() -> std::sync::MutexGuard<'static, RecordLookups> {
    static LOOKUPS: OnceLock<Mutex<RecordLookups>> = OnceLock::new();
    LOOKUPS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The stores whose eviction waits or runs in the background
/// ([`ReplicaStore::try_evict_below_epoch_once`]), held weakly as
/// [`LeafCache`] holds its stores.
fn evictions_under_way() -> std::sync::MutexGuard<'static, HashMap<usize, std::sync::Weak<dyn KvDb>>>
{
    static UNDER_WAY: OnceLock<Mutex<HashMap<usize, std::sync::Weak<dyn KvDb>>>> = OnceLock::new();
    UNDER_WAY
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

type EvictedBelow = HashMap<usize, (std::sync::Weak<dyn KvDb>, u64)>;

/// The epoch each open store was last evicted below in this process
/// ([`ReplicaStore::evict_below_epoch_once`]), by store. Each holds its
/// store weakly, as [`LeafCache`] does.
fn evicted_below() -> std::sync::MutexGuard<'static, EvictedBelow> {
    static EVICTED: OnceLock<Mutex<EvictedBelow>> = OnceLock::new();
    EVICTED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

type Generations = HashMap<usize, (std::sync::Weak<dyn KvDb>, u64)>;

/// The changes to each open store's leaf records, partitions and
/// evictions in this process ([`ReplicaStore::generation`]), by store, held
/// weakly as [`LeafCache`] holds its stores.
fn generations() -> std::sync::MutexGuard<'static, Generations> {
    static GENERATIONS: OnceLock<Mutex<Generations>> = OnceLock::new();
    GENERATIONS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// What a store holds of one epoch ([`ReplicaStore::held_epochs`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeldEpoch {
    pub epoch: u64,
    /// Shards whose leaf partition it stores for the epoch.
    pub shards: u64,
    /// Leaves those partitions list.
    pub leaves: u64,
    /// Whether it stores any leaf record of the epoch.
    pub leaf_records: bool,
}

impl std::fmt::Display for HeldEpoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({} shards, {} leaves{})",
            self.epoch,
            self.shards,
            self.leaves,
            if self.leaf_records {
                ""
            } else {
                ", no leaf record"
            }
        )
    }
}

/// The epochs a store holds ([`ReplicaStore::held_epochs`]): the oldest
/// shown, and how many more up to which.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldEpochs {
    pub shown: Vec<HeldEpoch>,
    /// Epochs held past those shown.
    pub more: usize,
    /// The newest epoch held, shown or not.
    pub newest: Option<u64>,
}

impl std::fmt::Display for HeldEpochs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.shown.is_empty() {
            return f.write_str("none");
        }
        for (i, held) in self.shown.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{held}")?;
        }
        match self.newest.filter(|_| self.more > 0) {
            Some(newest) => write!(f, ", +{} more up to epoch {newest}", self.more),
            None => Ok(()),
        }
    }
}

/// A store's identity in this process, held weakly: it names the store
/// while any handle of it is open, never a later store at its address.
#[derive(Clone, Debug)]
pub struct StoreIdentity {
    id: usize,
    open: std::sync::Weak<dyn KvDb>,
}

impl StoreIdentity {
    /// The key it is kept by, unique among open stores.
    pub fn key(&self) -> usize {
        self.id
    }

    /// A handle of the store, while another is open: for work that waits,
    /// which takes one only for as long as it reads.
    pub fn store(&self) -> Option<ReplicaStore> {
        self.open.upgrade().map(ReplicaStore::new)
    }

    /// Whether a handle of the store is still open.
    pub fn is_open(&self) -> bool {
        self.open.strong_count() > 0
    }

    /// Whether this names `store`.
    pub fn is(&self, store: &ReplicaStore) -> bool {
        self.id == store.identity() && self.is_open()
    }
}

/// A leaf's records at one epoch ([`ReplicaStore::leaf_records`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeafRecords {
    /// A [`HASH_LEAF`] record: whole, or an alias.
    pub whole: bool,
    /// A [`LEAF_RUNS`] record.
    pub runs: bool,
}

/// The last compaction of a store's evicted range in this process
/// ([`compact_evicted`]), or, before one, its first eviction left
/// uncompacted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LastCompaction {
    /// The epoch it was below.
    below: u64,
    /// Bytes its range held past the chunks it kept once compacted: what
    /// [`bytes_within`] counts of files bordering the range, and what a
    /// snapshot held.
    /// Later estimates leave them out.
    residual: u64,
    /// Bytes the store's blob files held once it compacted past the live
    /// chunks and the garbage: each record's header and key, values other
    /// than chunks as large, chunks the next epoch wrote meanwhile. Later
    /// estimates leave them out.
    blob_residual: u64,
    /// Bytes of blob garbage its last collection of the blob files
    /// ([`KvDb::compact_collecting_blobs`]) left, or less where automatic
    /// collection freed some since: later estimates leave them out, so
    /// garbage no collection frees starts no compaction at every eviction.
    /// A compaction of keys alone keeps it, so garbage those leave counts
    /// until collected.
    blob_garbage_residual: u64,
}

type EvictedCompactions = HashMap<usize, (std::sync::Weak<dyn KvDb>, LastCompaction)>;

/// [`LastCompaction`] of each open store, by store, held weakly as
/// [`LeafCache`] holds its stores.
fn evicted_compactions() -> std::sync::MutexGuard<'static, EvictedCompactions> {
    static COMPACTIONS: OnceLock<Mutex<EvictedCompactions>> = OnceLock::new();
    COMPACTIONS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Bytes the cached leaf records hold in this process.
pub fn leaf_cache_bytes() -> usize {
    leaf_cache().bytes
}

/// The leaf prefixes a [`PARTITION`] record holds, or `None` for one cut
/// short.
fn decode_partition(value: &[u8]) -> Option<Vec<Vec<u32>>> {
    let mut words = value
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
    let count = words.next().unwrap_or(0);
    let mut prefixes = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let len = words.next()?;
        let prefix: Vec<u32> = words.by_ref().take(len as usize).collect();
        if prefix.len() != len as usize {
            return None;
        }
        prefixes.push(prefix);
    }
    Some(prefixes)
}

/// A `KvDb`-backed replica store. Cheap to clone (shares the `Arc<dyn KvDb>`).
#[derive(Clone)]
pub struct ReplicaStore {
    db: Arc<dyn KvDb>,
}

impl ReplicaStore {
    pub fn new(db: Arc<dyn KvDb>) -> Self {
        Self { db }
    }

    /// Persist `replica` for `(epoch, leaf_id)`, replacing any prior value.
    /// A leaf record is converted from it when first read, so it changes
    /// what the store holds ([`Self::generation`]).
    pub fn put(&self, epoch: u64, leaf_id: &[u8], replica: &[u8]) -> Result<()> {
        self.db.set(&replica_key(epoch, leaf_id), replica)?;
        WRITTEN_BYTES.fetch_add(replica.len() as u64, Ordering::Relaxed);
        self.leaf_stored(epoch, leaf_id);
        Ok(())
    }

    /// Fetch the replica for `(epoch, leaf_id)`, or `None`.
    pub fn get(&self, epoch: u64, leaf_id: &[u8]) -> Result<Option<Vec<u8>>> {
        self.db.get(&replica_key(epoch, leaf_id))
    }

    /// Persist a hash-proof epoch's leaf: the replica with the Merkle cap that,
    /// with it, opens any node (`quil_crypto::storage_proof::MerkleCap`), and
    /// the registration root it was registered with. The nodes go in chunks
    /// of [`CHUNK_NODES`], written before the leaf record that makes them
    /// readable, so an interrupted write leaves no leaf. A chunk whose bytes
    /// the leaf's latest earlier epoch ([`Self::note_snapshot`]) stored
    /// alike is not written again: the record reads it where it lies.
    pub fn put_hash(
        &self,
        epoch: u64,
        leaf_id: &[u8],
        replica: &[u8],
        cap: &[u8],
        registration_root: &[u8],
    ) -> Result<()> {
        let _writing = hash_writes().lock().unwrap_or_else(PoisonError::into_inner);
        self.check_replaceable(epoch, leaf_id)?;
        // Per chunk, the earlier epoch holding its bytes, if one does.
        let base = self.chunk_base(epoch, leaf_id, (replica.len() / NODE_BYTES) as u64)?;
        self.write_hash(epoch, leaf_id, replica, cap, registration_root, base)
    }

    /// An error where another epoch's leaf record reads chunks of `leaf_id`
    /// stored under `epoch`.
    fn check_replaceable(&self, epoch: u64, leaf_id: &[u8]) -> Result<()> {
        if self.is_referenced(epoch, leaf_id)? {
            return Err(QuilError::Store(
                "cannot replace a referenced immutable replica".into(),
            ));
        }
        Ok(())
    }

    /// Record the `source` the leaf stored at `(epoch, leaf_id)` was encoded
    /// from, by [`Self::put_hash`] or [`Self::alias_hash`], for
    /// [`Self::stored_from`]: last, once the leaf and what is stored beside
    /// it are whole. Writing the leaf again, aliasing it or deleting it drops
    /// the record. A leaf in chunk runs ([`LEAF_RUNS`]) counts as stored.
    pub fn put_hash_source(&self, epoch: u64, leaf_id: &[u8], source: &[u8]) -> Result<()> {
        let _writing = hash_writes().lock().unwrap_or_else(PoisonError::into_inner);
        if self.leaf_value(epoch, leaf_id)?.is_none() {
            return Err(QuilError::Store(
                "no stored leaf to record the source of".into(),
            ));
        }
        self.db
            .set(&meta_key(HASH_LEAF_SOURCE, epoch, leaf_id), source)
    }

    /// Whether `(epoch, leaf_id)` holds a leaf [`Self::put_hash_source`]
    /// recorded as stored from `source`, each of its nodes read back and
    /// hashed up to its cap, and the cap to the replica commitment its
    /// registration root carries. Holds one scan window of nodes at a time,
    /// and looks at `stop` before each.
    pub fn stored_from(
        &self,
        epoch: u64,
        leaf_id: &[u8],
        source: &[u8],
        stop: &dyn Fn() -> bool,
    ) -> Result<StoredFrom> {
        use quil_crypto::storage_proof::{parse_registration_root, Tree, CAP_HEIGHT};
        match self.db.get(&meta_key(HASH_LEAF_SOURCE, epoch, leaf_id))? {
            None => return Ok(StoredFrom::Unrecorded),
            Some(stored) if stored != source => return Ok(StoredFrom::Other),
            Some(_) => {}
        }
        let damaged = |why: String| Ok(StoredFrom::Damaged(why));
        let leaf = match self.get_hash_leaf(epoch, leaf_id) {
            Ok(Some(leaf)) => leaf,
            Ok(None) => return Ok(StoredFrom::Unrecorded),
            Err(error) => return damaged(error.to_string()),
        };
        let comm_r = parse_registration_root(&leaf.registration_root).map(|root| root.comm_r);
        if comm_r != Some(leaf.cap.commitment(Tree::Replica))
            || leaf.cap.n != leaf.n
            || leaf.cap.height > CAP_HEIGHT
        {
            return damaged("its cap is not the registered replica's".into());
        }
        // The cap's subtrees: a tree shallower than the cap's height is one,
        // under its root, whatever the chunks hold.
        let per = 1u64 << leaf.cap.height;
        let mut start = 0;
        while start < leaf.n {
            if stop() {
                return Ok(StoredFrom::Stopped);
            }
            let end = (start + per * CHUNKS_PER_SCAN).min(leaf.n);
            let nodes = match self.read_nodes(epoch, leaf_id, &leaf, start..end) {
                Ok(nodes) => nodes,
                Err(error) => return damaged(error.to_string()),
            };
            for (at, chunk) in (start..)
                .step_by(per as usize)
                .zip(nodes.chunks(per as usize * NODE_BYTES))
            {
                if leaf.cap.subtree_path(chunk, at).is_none() {
                    return damaged(format!("nodes from {at} do not hash up to its cap"));
                }
            }
            start = end;
        }
        Ok(StoredFrom::Whole(leaf.n))
    }

    /// [`Self::put_hash`] with [`hash_writes`] held, of a leaf
    /// [`Self::check_replaceable`] allows, keeping the chunks it shares with
    /// `base` ([`Self::chunk_base`]). Looks no record up.
    fn write_hash(
        &self,
        epoch: u64,
        leaf_id: &[u8],
        replica: &[u8],
        cap: &[u8],
        registration_root: &[u8],
        base: Option<(u64, HashLeaf)>,
    ) -> Result<()> {
        if replica.len() % NODE_BYTES != 0 {
            return Err(QuilError::InvalidArgument(
                "a replica is a whole number of nodes".into(),
            ));
        }
        let chunk_bytes = CHUNK_NODES as usize * NODE_BYTES;
        let kept = match &base {
            Some((from, leaf)) => self.unchanged_chunks(*from, leaf_id, leaf, replica, cap),
            None => vec![None; replica.len().div_ceil(chunk_bytes)],
        };
        forget_leaves(|e, id| e == epoch && id == leaf_id);
        self.db.delete(&meta_key(DATA_CAP, epoch, leaf_id))?;
        self.db
            .delete(&meta_key(HASH_LEAF_SOURCE, epoch, leaf_id))?;
        self.db.delete(&leaf_key(epoch, leaf_id))?;
        self.db.delete(&runs_key(epoch, leaf_id))?;
        self.db.delete_range(
            &chunk_key(epoch, leaf_id, 0),
            &chunk_key(epoch, leaf_id, u32::MAX),
        )?;
        let changed: Vec<usize> = kept
            .iter()
            .enumerate()
            .filter_map(|(chunk, source)| source.is_none().then_some(chunk))
            .collect();
        let mut rest = &changed[..];
        let (mut batches, mut syncing, mut waited) = (0u64, Duration::ZERO, Duration::ZERO);
        let mut written = 0u64;
        while !rest.is_empty() {
            let chunks = wal_pace().batch_chunks();
            let (batch, after) = rest.split_at(rest.len().min(chunks));
            let txn = self.db.new_batch(false)?;
            let mut bytes = 0u64;
            for &chunk in batch {
                let at = chunk * chunk_bytes;
                let nodes = &replica[at..replica.len().min(at + chunk_bytes)];
                txn.set(&chunk_key(epoch, leaf_id, chunk as u32), nodes)?;
                bytes += nodes.len() as u64;
            }
            txn.commit()?;
            WRITTEN_BYTES.fetch_add(bytes, Ordering::Relaxed);
            // Synced on its own, so the store's next synced commit does not
            // take it; past the target, the disk is left to them a while.
            let started = Instant::now();
            self.db.sync_wal()?;
            let took = started.elapsed();
            let wait = wal_pace().synced(bytes, took);
            std::thread::sleep(wait);
            (batches, syncing, waited) = (batches + 1, syncing + took, waited + wait);
            written += bytes;
            rest = after;
        }
        if let Some((from, _)) = &base {
            tracing::info!(epoch, leaf = %hex::encode(leaf_id), from_epoch = *from,
                chunks = kept.len(), chunks_written = changed.len(), bytes_written = written,
                bytes_kept = replica.len() as u64 - written,
                "storage replica written in its changed chunks only: the others are read \
                 where `from_epoch` wrote them");
        }
        if !waited.is_zero() {
            tracing::info!(epoch, leaf = %hex::encode(leaf_id), bytes = written, batches,
                sync_seconds = syncing.as_secs_f64(), wait_seconds = waited.as_secs_f64(),
                target_ms = REPLICA_SYNC_TARGET.as_millis() as u64, scope = "this node",
                "storage replica written to the store in synced batches slower than \
                 `target_ms` each, waiting as long after each, so the store's synced commits \
                 do not wait behind it; check this node's disk write speed if this recurs");
        }
        let runs: Vec<(u32, u64)> = kept
            .iter()
            .enumerate()
            .map(|(chunk, source)| (chunk as u32, source.unwrap_or(epoch)))
            .collect();
        let n = (replica.len() / NODE_BYTES) as u64;
        let body = HashLeaf::encode(n, cap, registration_root);
        let record = HashLeaf::encode_runs(epoch, &runs, &body[1..]);
        let txn = self.db.new_batch(false)?;
        self.put_record(&*txn, epoch, leaf_id, &record, &runs)?;
        let committed = txn.commit();
        self.leaf_stored(epoch, leaf_id);
        committed
    }

    /// Put `record`, a leaf's at `epoch` whose chunks lie where `runs`
    /// put them, under its key in `txn`: a [`HASH_LEAF`] record unless
    /// it is in runs ([`LEAF_RUNS`]), then with a [`RUNS_WITNESS`] beside
    /// the chunks of each earlier epoch it reads.
    fn put_record(
        &self,
        txn: &dyn quil_types::store::Transaction,
        epoch: u64,
        leaf_id: &[u8],
        record: &[u8],
        runs: &[(u32, u64)],
    ) -> Result<()> {
        if record.first() != Some(&HASH_LEAF_RUNS) {
            txn.delete(&runs_key(epoch, leaf_id))?;
            return txn.set(&leaf_key(epoch, leaf_id), record);
        }
        for source in earlier_sources(runs, epoch) {
            txn.set(&chunk_key(source, leaf_id, RUNS_WITNESS), &[])?;
        }
        txn.delete(&leaf_key(epoch, leaf_id))?;
        txn.set(&runs_key(epoch, leaf_id), record)
    }

    /// A leaf's stored record at `epoch`: its [`HASH_LEAF`] record, else
    /// its [`LEAF_RUNS`] record while every earlier epoch's chunks that one
    /// reads are kept. A build before runs evicts those it does not know
    /// are read, and the [`RUNS_WITNESS`] with them: the leaf is then not
    /// stored, and encoded again, rather than stored with chunks missing.
    fn leaf_value(&self, epoch: u64, leaf_id: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(value) = self.db.get(&leaf_key(epoch, leaf_id))? {
            return Ok(Some(value));
        }
        let Some(value) = self.db.get(&runs_key(epoch, leaf_id))? else {
            return Ok(None);
        };
        for source in earlier_sources(&HashLeaf::layout(&value)?.sources, epoch) {
            if self
                .db
                .get(&chunk_key(source, leaf_id, RUNS_WITNESS))?
                .is_none()
            {
                if stale_runs().insert((epoch, leaf_id.to_vec())) {
                    tracing::warn!(epoch, leaf = %hex::encode(leaf_id), source_epoch = source,
                        scope = "this node",
                        action = "none: the leaf's next snapshot encodes it again; expected \
                                  once after running an earlier build",
                        "storage replica stored in chunk runs reads chunks of `source_epoch` \
                         that an earlier build of this node evicted: the leaf counts as not \
                         stored until it is encoded again");
                }
                return Ok(None);
            }
        }
        Ok(Some(value))
    }

    /// The record of this leaf at the latest earlier epoch
    /// ([`Self::note_snapshot`]) and that epoch, when it holds `n` nodes in
    /// chunks of [`CHUNK_NODES`]: the chunks a write at `epoch` may keep.
    fn chunk_base(&self, epoch: u64, leaf_id: &[u8], n: u64) -> Result<Option<(u64, HashLeaf)>> {
        let Some(noted) = self.db.get(&meta_key(SNAPSHOT_REUSE, 0, leaf_id))? else {
            return Ok(None);
        };
        let from = match noted.get(32..) {
            Some(from) if from.len() == 8 => u64::from_be_bytes(from.try_into().expect("8 bytes")),
            _ => return Ok(None),
        };
        if from >= epoch {
            return Ok(None);
        }
        let Some(value) = self.leaf_value(from, leaf_id)? else {
            return Ok(None);
        };
        Ok(HashLeaf::decode(&value)
            .ok()
            .filter(|leaf| leaf.n == n && leaf.chunk_nodes == CHUNK_NODES)
            .map(|leaf| (from, leaf)))
    }

    /// Per chunk of `replica`, the epoch whose keys hold the same bytes for
    /// `base`, this leaf's record at `from`, or `None` where they differ:
    /// the chunks a write need not repeat. The bytes are compared, so a
    /// chunk read back other than written is written again; the caps'
    /// roots of the chunks, where both have one per chunk, spare reading
    /// those that changed. A base that cannot be read keeps nothing.
    fn unchanged_chunks(
        &self,
        from: u64,
        leaf_id: &[u8],
        base: &HashLeaf,
        replica: &[u8],
        cap: &[u8],
    ) -> Vec<Option<u64>> {
        use quil_crypto::storage_proof::CAP_HEIGHT;
        let chunk_bytes = CHUNK_NODES as usize * NODE_BYTES;
        let chunks = replica.len().div_ceil(chunk_bytes);
        let mut kept = vec![None; chunks];
        let new = MerkleCap::from_bytes(cap);
        let roots = new
            .as_ref()
            .filter(|new| new.n == base.n && new.height == CAP_HEIGHT)
            .filter(|_| base.cap.height == CAP_HEIGHT)
            .map(|new| (&new.levels[0], &base.cap.levels[0]));
        let maybe_same =
            |chunk: usize| roots.is_none_or(|(new, old)| new.get(chunk) == old.get(chunk));
        let mut chunk = 0;
        while chunk < chunks {
            if !maybe_same(chunk) {
                chunk += 1;
                continue;
            }
            let mut end = chunk + 1;
            while end < chunks && end - chunk < CHUNKS_PER_SCAN as usize && maybe_same(end) {
                end += 1;
            }
            let nodes = chunk as u64 * CHUNK_NODES..base.n.min(end as u64 * CHUNK_NODES);
            let old = match self.read_nodes(from, leaf_id, base, nodes) {
                Ok(old) => old,
                Err(error) => {
                    tracing::warn!(epoch = from, leaf = %hex::encode(leaf_id), %error,
                        scope = "this node", action = "check this node's disk and store health",
                        "storage replica of an earlier epoch could not be read to find the \
                         chunks a new one shares with it: the new one is written whole");
                    return vec![None; chunks];
                }
            };
            let new = replica[chunk * chunk_bytes..].chunks(chunk_bytes);
            for (at, (old, new)) in old.chunks(chunk_bytes).zip(new).enumerate() {
                if old == new {
                    kept[chunk + at] = Some(base.chunk_source(from, (chunk + at) as u64).0);
                }
            }
            chunk = end;
        }
        kept
    }

    /// Reuse the same immutable nodes in a later epoch. The source's data cap
    /// and complete registration are retained; no chunk is copied. Eviction
    /// pins exactly the chunk runs still referenced by a live epoch.
    pub fn alias_hash(&self, epoch: u64, leaf_id: &[u8], from: u64) -> Result<bool> {
        if from >= epoch {
            return Ok(false);
        }
        let _writing = hash_writes().lock().unwrap_or_else(PoisonError::into_inner);
        let Some(value) = self.leaf_value(from, leaf_id)? else {
            return Ok(false);
        };
        let leaf = HashLeaf::decode(&value)?;
        let Some(cap) = self.db.get(&meta_key(DATA_CAP, from, leaf_id))? else {
            return Ok(false);
        };
        let data = MerkleCap::from_bytes(&cap)
            .ok_or_else(|| QuilError::Store("invalid source data cap".into()))?;
        let registered =
            quil_crypto::storage_proof::parse_registration_root(&leaf.registration_root)
                .ok_or_else(|| QuilError::Store("invalid source registration".into()))?;
        if data.n != leaf.n
            || data.commitment(quil_crypto::storage_proof::Tree::Data) != registered.comm_d
        {
            return Err(QuilError::Store(
                "source data cap differs from registration".into(),
            ));
        }
        let runs = leaf.runs(from);
        if runs.iter().any(|&(_, source)| source > from) {
            return Err(QuilError::Store("forward snapshot reference".into()));
        }
        let body = HashLeaf::body(&value)
            .ok_or_else(|| QuilError::Store("invalid source leaf record".into()))?;
        let alias = HashLeaf::encode_runs(epoch, &runs, body);
        let txn = self.db.new_batch(false)?;
        self.put_record(&*txn, epoch, leaf_id, &alias, &runs)?;
        txn.set(&meta_key(DATA_CAP, epoch, leaf_id), &cap)?;
        txn.delete(&meta_key(HASH_LEAF_SOURCE, epoch, leaf_id))?;
        txn.commit()?;
        self.leaf_stored(epoch, leaf_id);
        Ok(true)
    }

    /// Whether a leaf record of another epoch reads chunks of `leaf_id`
    /// stored under `epoch`.
    fn is_referenced(&self, epoch: u64, leaf_id: &[u8]) -> Result<bool> {
        Ok(self
            .referenced_chunks(0)?
            .iter()
            .any(|(source, id, ..)| *source == epoch && id == leaf_id))
    }

    /// The chunk runs stored under an earlier epoch that the leaf records
    /// of epochs `from` on read.
    fn referenced_chunks(&self, from: u64) -> Result<std::collections::BTreeSet<ChunkRun>> {
        let mut out = std::collections::BTreeSet::new();
        for kind in [HASH_LEAF, LEAF_RUNS] {
            self.referenced_by(kind, from, &mut out)?;
        }
        Ok(out)
    }

    /// [`Self::referenced_chunks`] by the records of `kind`, into `out`;
    /// a runs record's [`RUNS_WITNESS`] keys among them.
    fn referenced_by(
        &self,
        kind: u8,
        from: u64,
        out: &mut std::collections::BTreeSet<ChunkRun>,
    ) -> Result<()> {
        let mut iter = self
            .db
            .new_iter(&meta_key(kind, from, &[]), &meta_key(kind + 1, 0, &[]))?;
        let mut ok = iter.first();
        while ok {
            let key = iter.key();
            if key.len() < 11 {
                return Err(QuilError::Store("invalid leaf key".into()));
            }
            let epoch = u64::from_be_bytes(key[3..11].try_into().unwrap());
            // Legacy metadata may contain an evictable incomplete cache; it
            // cannot pin chunks. Only alias and run records carry references.
            if !matches!(
                iter.value().first(),
                Some(&(HASH_LEAF_ALIAS | HASH_LEAF_RUNS))
            ) {
                ok = iter.next();
                continue;
            }
            let leaf = HashLeaf::layout(iter.value())?;
            for (at, &(first, source)) in leaf.sources.iter().enumerate() {
                if source > epoch {
                    return Err(QuilError::Store("invalid replica reference".into()));
                }
                if source < epoch {
                    let end = leaf
                        .sources
                        .get(at + 1)
                        .map_or(leaf.chunks(), |&(next, _)| u64::from(next));
                    out.insert((source, key[11..].to_vec(), u64::from(first), end));
                }
            }
            if kind == LEAF_RUNS {
                for source in earlier_sources(&leaf.sources, epoch) {
                    let witness = u64::from(RUNS_WITNESS);
                    out.insert((source, key[11..].to_vec(), witness, witness + 1));
                }
            }
            ok = iter.next();
        }
        iter.close()
    }

    pub fn snapshot_match(&self, leaf_id: &[u8], fingerprint: &[u8; 32]) -> Result<Option<u64>> {
        Ok(self
            .db
            .get(&meta_key(SNAPSHOT_REUSE, 0, leaf_id))?
            .filter(|bytes| bytes.len() == 40 && bytes[..32] == fingerprint[..])
            .map(|bytes| u64::from_be_bytes(bytes[32..].try_into().unwrap())))
    }

    pub fn note_snapshot(&self, epoch: u64, leaf_id: &[u8], fingerprint: &[u8; 32]) -> Result<()> {
        let mut bytes = fingerprint.to_vec();
        bytes.extend_from_slice(&epoch.to_be_bytes());
        self.db.set(&meta_key(SNAPSHOT_REUSE, 0, leaf_id), &bytes)
    }

    /// Cache metadata only after the replica was committed; always bind it
    /// back to that registration when reading it.
    pub fn put_data_cap(&self, epoch: u64, leaf_id: &[u8], cap: &MerkleCap) -> Result<()> {
        use quil_crypto::storage_proof::{parse_registration_root, Tree};
        let _writing = hash_writes().lock().unwrap_or_else(PoisonError::into_inner);
        let leaf = self
            .leaf_value(epoch, leaf_id)?
            .and_then(|bytes| HashLeaf::decode(&bytes).ok())
            .ok_or_else(|| QuilError::Store("no chunked replica for data cap".into()))?;
        let registered = parse_registration_root(&leaf.registration_root)
            .ok_or_else(|| QuilError::Store("invalid replica registration".into()))?;
        if cap.n != leaf.n || cap.commitment(Tree::Data) != registered.comm_d {
            return Err(QuilError::Store(
                "data cap differs from replica registration".into(),
            ));
        }
        self.db
            .set(&meta_key(DATA_CAP, epoch, leaf_id), &cap.to_bytes())
    }

    pub fn get_data_cap(&self, epoch: u64, leaf_id: &[u8]) -> Result<Option<MerkleCap>> {
        let Some(bytes) = self.db.get(&meta_key(DATA_CAP, epoch, leaf_id))? else {
            return Ok(None);
        };
        Ok(MerkleCap::from_bytes(&bytes))
    }

    /// A hash-proof epoch's leaf as [`Self::put_hash`] stored it, nodes and
    /// all, or `None`. Holds the whole replica: only for work admitted for
    /// that memory (seals, settlements); a frame reads what it opens
    /// ([`Self::get_hash_leaf`], [`Self::read_nodes`]).
    pub fn get_hash(&self, epoch: u64, leaf_id: &[u8]) -> Result<Option<HashReplica>> {
        let Some(leaf) = self.get_hash_leaf(epoch, leaf_id)? else {
            return Ok(None);
        };
        let replica = self.read_nodes(epoch, leaf_id, &leaf, 0..leaf.n)?;
        Ok(Some(HashReplica {
            replica: LoadedReplica::new(replica),
            cap: leaf.cap.to_bytes(),
            registration_root: leaf.registration_root.clone(),
        }))
    }

    /// A hash-proof epoch's leaf without its nodes, or `None`. A leaf an
    /// earlier build stored whole is converted to the chunked layout first,
    /// after any other write or conversion in this process.
    pub fn get_hash_leaf(&self, epoch: u64, leaf_id: &[u8]) -> Result<Option<Arc<HashLeaf>>> {
        let key = (self.identity(), epoch, leaf_id.to_vec());
        if let Some(leaf) = leaf_cache().get(&key) {
            return Ok(Some(leaf));
        }
        let mut value = self.leaf_value(epoch, leaf_id)?;
        if value.is_none() {
            let _writing = hash_writes().lock().unwrap_or_else(PoisonError::into_inner);
            if self.convert_legacy(epoch, leaf_id)? {
                value = self.leaf_value(epoch, leaf_id)?;
            }
        }
        value.map(|value| self.keep_leaf(key, &value)).transpose()
    }

    /// Whether [`Self::get_hash_leaf`] may read a whole replica to look
    /// `leaf_id` up at `epoch`: the leaf has no chunked record, and the key
    /// an earlier build stored it whole under may be held
    /// ([`KvDb::may_hold_key`]). That key is not looked up: on disk such a
    /// replica is a single block, which a lookup of its key, or of one
    /// beside it, reads whole. Looking for the chunked record can still read
    /// one: where the leaf has none and no key separates the record's from a
    /// whole replica in a file spanning it
    /// ([`Self::records_beside_whole`]). A leaf not stored at all counts only
    /// where a file's key range spans that key.
    pub fn may_be_stored_whole(&self, epoch: u64, leaf_id: &[u8]) -> Result<bool> {
        if self.leaf_value(epoch, leaf_id)?.is_some() {
            return Ok(false);
        }
        self.db.may_hold_key(&replica_key(epoch, leaf_id))
    }

    /// Whether looking up a record not stored here (a leaf's, a partition, a
    /// shard's node counts) may read a whole replica of another leaf: a file
    /// large enough to hold one spans the records' keys, and may hold none
    /// of them to end the replica's block before them. Told from the files'
    /// sizes and key ranges alone. The memory of a full leaf bounds such a
    /// lookup.
    pub fn records_beside_whole(&self) -> Result<bool> {
        self.db.holds_file_spanning(
            &[STORAGE_REPLICA, META],
            &[STORAGE_REPLICA + 1],
            WHOLE_REPLICA_FILE_BYTES,
        )
    }

    /// [`Self::get_hash_leaf`] for a caller that may not wait nor hold a
    /// whole replica: a leaf whose lookup may read one (it is not stored
    /// chunked, or [`Self::records_beside_whole`]) is looked up, and
    /// converted when an earlier build stored it whole, on a thread of its
    /// own, and is [`QuilError::ExecutionUnavailable`] until that is done.
    /// That thread first takes the memory from `reserve` and holds it
    /// meanwhile, but does not keep the store open while it waits for it;
    /// `None` leaves the leaf as it is, and the next call asks again.
    pub fn try_get_hash_leaf<M>(
        &self,
        epoch: u64,
        leaf_id: &[u8],
        reserve: impl FnOnce() -> Option<M> + Send + 'static,
    ) -> Result<Option<Arc<HashLeaf>>> {
        let key = (self.identity(), epoch, leaf_id.to_vec());
        if let Some(leaf) = leaf_cache().get(&key) {
            return Ok(Some(leaf));
        }
        if !self.records_beside_whole()? {
            if let Some(value) = self.leaf_value(epoch, leaf_id)? {
                return self.keep_leaf(key, &value).map(Some);
            }
        }
        self.look_up_in_background(key, reserve).map(|()| None)
    }

    /// This store, for the leaf cache: handles share the `Arc`.
    fn identity(&self) -> usize {
        Arc::as_ptr(&self.db) as *const () as usize
    }

    /// Put a [`LEAF_RUNS`] record key of `leaf_id` at `epoch` with no
    /// readable record or chunks: what [`Self::leaf_records`] reads of a
    /// leaf in runs whose earlier chunks an earlier build evicted.
    #[cfg(feature = "test-utils")]
    pub fn put_unreadable_runs_record(&self, epoch: u64, leaf_id: &[u8]) -> Result<()> {
        self.db.set(&runs_key(epoch, leaf_id), &[HASH_LEAF_RUNS])?;
        self.changed();
        Ok(())
    }

    /// This store's identity, shared by its handles.
    pub fn store_identity(&self) -> StoreIdentity {
        StoreIdentity {
            id: self.identity(),
            open: Arc::downgrade(&self.db),
        }
    }

    /// Note a change to this store's leaf records, partitions or
    /// evictions ([`Self::generation`]).
    fn changed(&self) {
        let mut generations = generations();
        generations.retain(|_, (open, _)| open.strong_count() > 0);
        generations
            .entry(self.identity())
            .or_insert_with(|| (Arc::downgrade(&self.db), 0))
            .1 += 1;
    }

    /// Note that `leaf_id` was stored at `epoch`, once it can be read: a
    /// lookup that missed it either sees the change noted first and keeps no
    /// absence ([`Self::look_up_in_background`]), or its absence is
    /// forgotten here.
    fn leaf_stored(&self, epoch: u64, leaf_id: &[u8]) {
        self.changed();
        forget_leaves(|e, id| e == epoch && id == leaf_id);
    }

    /// The changes to this store's leaf records, partitions and evictions
    /// in this process: a lookup that found no leaf finds none again until
    /// it moves. Every handle of the store shares it.
    pub fn generation(&self) -> u64 {
        match generations().get(&self.identity()) {
            Some((open, generation)) if open.strong_count() > 0 => *generation,
            _ => 0,
        }
    }

    /// The epoch this store was last evicted below in this process
    /// ([`Self::evict_below_epoch_once`]), if it was.
    pub fn evicted_floor(&self) -> Option<u64> {
        match evicted_below().get(&self.identity()) {
            Some((open, below)) if open.strong_count() > 0 => Some(*below),
            _ => None,
        }
    }

    /// The records this store holds of `leaf_id` at `epoch`, read by key
    /// alone: whether its chunks are all kept is [`Self::get_hash`]'s.
    pub fn leaf_records(&self, epoch: u64, leaf_id: &[u8]) -> Result<LeafRecords> {
        let held = |key: Vec<u8>| -> Result<bool> {
            let mut end = key.clone();
            end.push(0);
            Ok(self.db.first_key_in(&key, &end)?.is_some())
        };
        Ok(LeafRecords {
            whole: held(leaf_key(epoch, leaf_id))?,
            runs: held(runs_key(epoch, leaf_id))?,
        })
    }

    /// The epochs this store holds, oldest first, at most `most` of them
    /// shown: each with the shards whose partitions it stores and whether
    /// it stores any leaf record; and how many more, up to which. Reads the
    /// partitions and one key per epoch of each leaf record kind (the
    /// first `4 * most` epochs of each), never a leaf's value.
    pub fn held_epochs(&self, most: usize) -> Result<HeldEpochs> {
        let mut held = std::collections::BTreeMap::<u64, HeldEpoch>::new();
        let mut iter = self.db.new_iter(
            &meta_key(PARTITION, 0, &[]),
            &meta_key(PARTITION + 1, 0, &[]),
        )?;
        let mut ok = iter.first();
        while ok {
            if let Some(epoch) = iter.key().get(3..11) {
                let epoch = u64::from_be_bytes(epoch.try_into().expect("8 bytes"));
                let leaves = iter
                    .value()
                    .get(..4)
                    .map_or(0, |n| u32::from_be_bytes(n.try_into().expect("4 bytes")));
                let entry = held.entry(epoch).or_insert(HeldEpoch {
                    epoch,
                    ..Default::default()
                });
                entry.shards += 1;
                entry.leaves += u64::from(leaves);
            }
            ok = iter.next();
        }
        iter.close()?;
        for kind in [HASH_LEAF, LEAF_RUNS] {
            let upper = meta_key(kind + 1, 0, &[]);
            let mut from = 0u64;
            for _ in 0..most.max(1) * 4 {
                let Some(key) = self.db.first_key_in(&meta_key(kind, from, &[]), &upper)? else {
                    break;
                };
                let Some(epoch) = key.get(3..11) else {
                    break;
                };
                let epoch = u64::from_be_bytes(epoch.try_into().expect("8 bytes"));
                held.entry(epoch)
                    .or_insert(HeldEpoch {
                        epoch,
                        ..Default::default()
                    })
                    .leaf_records = true;
                let Some(next) = epoch.checked_add(1) else {
                    break;
                };
                from = next;
            }
        }
        let newest = held.keys().next_back().copied();
        let more = held.len().saturating_sub(most);
        Ok(HeldEpochs {
            shown: held.into_values().take(most).collect(),
            more,
            newest,
        })
    }

    /// The leaf record `value` of `key`, kept in the leaf cache.
    fn keep_leaf(&self, key: LeafCacheKey, value: &[u8]) -> Result<Arc<HashLeaf>> {
        let leaf = Arc::new(HashLeaf::decode(value)?);
        leaf_cache().insert(key, &self.db, leaf.clone());
        Ok(leaf)
    }

    /// Look the leaf of `key` up on its own thread
    /// ([`Self::try_get_hash_leaf`]): unavailable while that is queued or
    /// running, `Ok` once no leaf was found.
    fn look_up_in_background<M>(
        &self,
        key: LeafCacheKey,
        reserve: impl FnOnce() -> Option<M> + Send + 'static,
    ) -> Result<()> {
        let busy = || {
            QuilError::ExecutionUnavailable(
                "this leaf's stored replica is being looked up, and converted to the chunked \
                 layout if stored whole, in the background once its memory is free; a later \
                 try reads it"
                    .into(),
            )
        };
        let mut lookups = legacy_lookups();
        match lookups.get(&key) {
            Some((store, state)) if store.strong_count() > 0 => {
                return match state {
                    LegacyLookup::Absent => Ok(()),
                    LegacyLookup::Pending => Err(busy()),
                };
            }
            Some(_) => {
                lookups.remove(&key);
            }
            None => {}
        }
        lookups.insert(
            key.clone(),
            (Arc::downgrade(&self.db), LegacyLookup::Pending),
        );
        drop(lookups);
        let open = self.store_identity();
        let job = key.clone();
        let running = Background::start();
        let spawned = std::thread::Builder::new()
            .name("replica-convert".into())
            .spawn(move || {
                let _running = running;
                let key = job;
                let (_, epoch, leaf_id) = &key;
                let generation = open.store().map(|store| store.generation());
                let outcome = Self::look_up_whole(&open, *epoch, leaf_id, reserve);
                let store = open.store();
                let mut lookups = legacy_lookups();
                match outcome {
                    // A leaf written meanwhile is looked up again.
                    Ok(false) if store.as_ref().map(Self::generation) == generation => {
                        lookups.insert(key.clone(), (open.open.clone(), LegacyLookup::Absent));
                    }
                    Ok(_) => {
                        lookups.remove(&key);
                    }
                    Err(error) => {
                        lookups.remove(&key);
                        tracing::warn!(epoch = *epoch, leaf = %hex::encode(leaf_id), %error,
                            scope = "this node",
                            action = "check this node's disk and store health; the next frame \
                                      that opens the leaf tries again",
                            "storage replica conversion to the chunked layout failed: frames \
                             opening this leaf commit no root until it succeeds");
                    }
                }
                drop(lookups);
                // The store may close here: before the thread is counted out.
                drop(store);
            });
        if spawned.is_err() {
            legacy_lookups().remove(&key);
        }
        Err(busy())
    }

    /// Look `leaf_id` up at `epoch` in the store `open` names, converting it
    /// when stored whole, within the memory `reserve` gives where that may
    /// read a whole replica: `false` when no leaf is stored, `true` when it
    /// is, or may be and the memory was refused or the store closed. Holds
    /// the store only while it reads, not while `reserve` waits.
    fn look_up_whole<M>(
        open: &StoreIdentity,
        epoch: u64,
        leaf_id: &[u8],
        reserve: impl FnOnce() -> Option<M>,
    ) -> Result<bool> {
        let Some(store) = open.store() else {
            return Ok(true);
        };
        if !store.records_beside_whole()? {
            if store.leaf_value(epoch, leaf_id)?.is_some() {
                return Ok(true);
            }
            if !store.db.may_hold_key(&replica_key(epoch, leaf_id))? {
                return Ok(false);
            }
        }
        drop(store);
        let Some(_memory) = reserve() else {
            return Ok(true);
        };
        let Some(store) = open.store() else {
            return Ok(true);
        };
        Ok(store.get_hash_leaf(epoch, leaf_id)?.is_some())
    }

    /// Convert the leaf an earlier build stored whole under its replica key,
    /// if there is one, to the chunked layout, reading it in place; whether
    /// the leaf is stored chunked now. The caller holds [`hash_writes`].
    fn convert_legacy(&self, epoch: u64, leaf_id: &[u8]) -> Result<bool> {
        // Converted while the caller waited.
        if self.db.get(&leaf_key(epoch, leaf_id))?.is_some() {
            return Ok(true);
        }
        let legacy = replica_key(epoch, leaf_id);
        if !self.db.may_hold_key(&legacy)? {
            return Ok(false);
        }
        // Before the value is held: a lookup may read a whole replica
        // itself ([`Self::records_beside_whole`]). Written whole: no build
        // that stored replicas whole kept chunks of an earlier epoch.
        self.check_replaceable(epoch, leaf_id)?;
        let started = std::time::Instant::now();
        let mut converted: Result<Option<u64>> = Ok(None);
        self.db.get_with(&legacy, &mut |value| {
            let Some(stored) = LegacyHashReplica::decode(value) else {
                return;
            };
            let bytes = value.len() as u64;
            note_loaded(bytes);
            #[cfg(feature = "test-utils")]
            if let Some(probe) = CONVERSION_PROBE.get() {
                probe(bytes);
            }
            converted = self
                .write_hash(
                    epoch,
                    leaf_id,
                    stored.replica,
                    stored.cap,
                    stored.registration_root,
                    None,
                )
                .map(|()| Some(bytes));
            LOADED_BYTES.fetch_sub(bytes, Ordering::Relaxed);
        })?;
        let Some(bytes) = converted? else {
            return Ok(false);
        };
        self.db.delete(&legacy)?;
        let mut end = legacy.clone();
        end.push(0);
        // Before the next conversion: what a backlog of them may take on disk
        // stays one replica beyond the store.
        reclaim(&self.db, &legacy, &end, "converted");
        tracing::info!(
            epoch,
            leaf = %hex::encode(leaf_id),
            mb = bytes >> 20,
            ms = started.elapsed().as_millis() as u64,
            "storage replica converted to the chunked layout: its frames now read only the \
             nodes they open"
        );
        Ok(true)
    }

    /// [`reclaim`] off the calling thread, when there is anything to compact.
    fn reclaim_in_background(&self, lo: Vec<u8>, hi: Vec<u8>, what: &'static str) {
        match self.db.holds_file_of(&lo, &hi, WHOLE_REPLICA_FILE_BYTES) {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                tracing::warn!(replicas = what, %error, "storage replica compaction not started");
                return;
            }
        }
        let db = self.db.clone();
        let running = Background::start();
        let spawned = std::thread::Builder::new()
            .name("replica-reclaim".into())
            .spawn(move || {
                let _running = running;
                reclaim(&db, &lo, &hi, what);
                // The store may close here: before the thread is counted out.
                drop(db);
            });
        if let Err(error) = spawned {
            tracing::warn!(replicas = what, %error, "storage replica compaction not started");
        }
    }

    /// Nodes `nodes` of a stored leaf (`leaf`, from [`Self::get_hash_leaf`]),
    /// serialized, read from only the chunks holding them.
    pub fn read_nodes(
        &self,
        epoch: u64,
        leaf_id: &[u8],
        leaf: &HashLeaf,
        nodes: std::ops::Range<u64>,
    ) -> Result<Vec<u8>> {
        if leaf.sources.iter().any(|&(_, source)| source > epoch) {
            return Err(QuilError::Store("forward replica alias".into()));
        }
        let missing = || {
            QuilError::Store(format!(
                "nodes {}..{} of a stored replica of {} nodes are missing",
                nodes.start, nodes.end, leaf.n
            ))
        };
        if nodes.start > nodes.end || nodes.end > leaf.n {
            return Err(missing());
        }
        let mut out = Vec::with_capacity((nodes.end - nodes.start) as usize * NODE_BYTES);
        if nodes.is_empty() {
            return Ok(out);
        }
        let per = leaf.chunk_nodes;
        let (first, last) = (nodes.start / per, (nodes.end - 1) / per);
        let mut take_chunk = |chunk: u64, bytes: &[u8]| -> Result<()> {
            let at = chunk * per;
            let expected = (leaf.n - at).min(per) as usize * NODE_BYTES;
            if bytes.len() != expected {
                return Err(missing());
            }
            let lo = (nodes.start.max(at) - at) as usize * NODE_BYTES;
            let hi = (nodes.end.min(at + per) - at) as usize * NODE_BYTES;
            out.extend_from_slice(&bytes[lo..hi]);
            Ok(())
        };
        if first == last {
            let (source, _) = leaf.chunk_source(epoch, first);
            let bytes = self
                .db
                .get(&chunk_key(source, leaf_id, first as u32))?
                .ok_or_else(missing)?;
            take_chunk(first, &bytes)?;
            return Ok(out);
        }
        // A range scan holds all it covers, so scan in windows, each within
        // one run of chunks.
        let mut chunk = first;
        while chunk <= last {
            let (source, run_end) = leaf.chunk_source(epoch, chunk);
            let end = (chunk + CHUNKS_PER_SCAN).min(last + 1).min(run_end);
            let mut iter = self.db.new_iter(
                &chunk_key(source, leaf_id, chunk as u32),
                &chunk_key(source, leaf_id, end as u32),
            )?;
            let mut ok = iter.first();
            while ok {
                if chunk >= end || iter.key() != chunk_key(source, leaf_id, chunk as u32) {
                    return Err(missing());
                }
                take_chunk(chunk, iter.value())?;
                chunk += 1;
                ok = iter.next();
            }
            iter.close()?;
            if chunk != end {
                return Err(missing());
            }
        }
        Ok(out)
    }

    /// Record the leaf prefixes of shard `filter` as snapshotted for `epoch`'s
    /// registrations; their replicas are stored under the same epoch.
    pub fn put_partition(&self, epoch: u64, filter: &[u8], prefixes: &[Vec<u32>]) -> Result<()> {
        let mut value = Vec::new();
        value.extend_from_slice(&(prefixes.len() as u32).to_be_bytes());
        for prefix in prefixes {
            value.extend_from_slice(&(prefix.len() as u32).to_be_bytes());
            for nibble in prefix {
                value.extend_from_slice(&nibble.to_be_bytes());
            }
        }
        self.db.set(&meta_key(PARTITION, epoch, filter), &value)?;
        self.changed();
        self.keep_record(PARTITION, epoch, filter, (Vec::new(), value));
        Ok(())
    }

    /// [`Self::get_partition`] for a caller that may not wait nor hold a
    /// whole replica: where the lookup may read one
    /// ([`Self::records_beside_whole`]) it is made once, on a thread of its
    /// own, and its answer kept; [`QuilError::ExecutionUnavailable`] until
    /// then. That thread first takes the memory from `reserve`, keeping its
    /// place in the queue for it between calls, and holds it meanwhile;
    /// `None` leaves the partition unread, and the next call asks again. It
    /// does not keep the store open while it waits.
    pub fn try_get_partition<M>(
        &self,
        epoch: u64,
        filter: &[u8],
        reserve: impl FnOnce() -> Option<M> + Send + 'static,
    ) -> Result<Option<Vec<Vec<u32>>>> {
        if !self.records_beside_whole()? {
            return self.get_partition(epoch, filter);
        }
        let found = self.kept_records(PARTITION, epoch, filter, reserve)?;
        Ok(found.first().and_then(|(_, value)| decode_partition(value)))
    }

    /// The shards [`Self::put_snapshot_sources`] recorded sources of for
    /// `epoch`, those whose registrations for it were encoded here, with
    /// their sources; unavailable as [`Self::try_get_partition`] while a
    /// lookup beside a whole replica waits or runs.
    pub fn try_get_snapshot_sources<M>(
        &self,
        epoch: u64,
        reserve: impl FnOnce() -> Option<M> + Send + 'static,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        if !self.records_beside_whole()? {
            return self.snapshot_sources(epoch);
        }
        self.kept_records(SNAPSHOT_SOURCES, epoch, &[], reserve)
    }

    /// The kept answer of a lookup beside a whole replica: a shard's
    /// [`PARTITION`] record (`id` its filter), or every
    /// [`SNAPSHOT_SOURCES`] record of `epoch` (`id` empty).
    fn kept_records<M>(
        &self,
        kind: u8,
        epoch: u64,
        id: &[u8],
        reserve: impl FnOnce() -> Option<M> + Send + 'static,
    ) -> Result<Records> {
        let busy = || {
            QuilError::ExecutionUnavailable(
                if kind == PARTITION {
                    "the shard's leaf partition is being looked up in the background once its \
                     memory is free: a replica an earlier build stored whole lies beside it"
                } else {
                    "the epoch's snapshot sources are being looked up in the background once \
                     their memory is free: a replica an earlier build stored whole lies beside them"
                }
                .into(),
            )
        };
        let key = (kind, (self.identity(), epoch, id.to_vec()));
        let mut lookups = record_lookups();
        lookups.retain(|_, (open, _)| open.strong_count() > 0);
        match lookups.get(&key) {
            Some((_, RecordLookup::Read(found))) => return Ok(found.clone()),
            Some((_, RecordLookup::Pending(_))) => return Err(busy()),
            None => {}
        }
        let open = Arc::downgrade(&self.db);
        lookups.insert(
            key.clone(),
            (open.clone(), RecordLookup::Pending(Vec::new())),
        );
        drop(lookups);
        let job = key.clone();
        let running = Background::start();
        let spawned = std::thread::Builder::new()
            .name("replica-records".into())
            .spawn(move || {
                let _running = running;
                let (kind, (_, epoch, id)) = &job;
                let memory = reserve();
                // The store may close with this handle: before the thread is
                // counted out.
                let lookup = |db: Arc<dyn KvDb>| -> Result<Records> {
                    let store = Self::new(db);
                    if *kind != PARTITION {
                        return store.snapshot_sources(*epoch);
                    }
                    let value = store.db.get(&meta_key(PARTITION, *epoch, id))?;
                    Ok(value.map(|value| (Vec::new(), value)).into_iter().collect())
                };
                let found = memory.as_ref().and_then(|_| open.upgrade()).map(lookup);
                let mut lookups = record_lookups();
                // One stored or evicted meanwhile is not overwritten.
                let Some((_, RecordLookup::Pending(stored))) = lookups.get_mut(&job) else {
                    return;
                };
                match found {
                    Some(Ok(mut found)) => {
                        let stored = std::mem::take(stored);
                        found.retain(|(id, _)| !stored.iter().any(|(newer, _)| newer == id));
                        found.extend(stored);
                        lookups.insert(job, (open, RecordLookup::Read(found)));
                    }
                    Some(Err(error)) if *kind == PARTITION => {
                        tracing::warn!(epoch = *epoch, filter = %hex::encode(id), %error,
                            scope = "this node",
                            action = "check this node's disk and store health; the seat's next \
                                      renewal try asks again",
                            "storage leaf partition lookup failed: its seat renews without a \
                             storage registration unless it succeeds by the renewal's grace frame");
                        lookups.remove(&job);
                    }
                    Some(Err(error)) => {
                        tracing::warn!(epoch = *epoch, %error, scope = "this node",
                            action = "check this node's disk and store health; the next frame \
                                      asks again",
                            "storage snapshot sources lookup failed: seats registered on the \
                             shards a split or merge creates are sealed only once it succeeds");
                        lookups.remove(&job);
                    }
                    None => {
                        lookups.remove(&job);
                    }
                }
            });
        if spawned.is_err() {
            record_lookups().remove(&key);
        }
        Err(busy())
    }

    /// Add `record`, just stored, to the kept or pending answer of `id`'s
    /// lookup ([`Self::kept_records`]), if there is one.
    fn keep_record(&self, kind: u8, epoch: u64, id: &[u8], record: (Vec<u8>, Vec<u8>)) {
        let key = (kind, (self.identity(), epoch, id.to_vec()));
        let mut lookups = record_lookups();
        let Some((_, lookup)) = lookups.get_mut(&key) else {
            return;
        };
        let (RecordLookup::Pending(records) | RecordLookup::Read(records)) = lookup;
        records.retain(|(stored, _)| *stored != record.0);
        records.push(record);
        // A partition is one record: nothing else is to be found.
        if kind == PARTITION {
            *lookup = RecordLookup::Read(std::mem::take(records));
        }
    }

    /// The leaf prefixes [`Self::put_partition`] recorded, or `None`.
    pub fn get_partition(&self, epoch: u64, filter: &[u8]) -> Result<Option<Vec<Vec<u32>>>> {
        Ok(self
            .db
            .get(&meta_key(PARTITION, epoch, filter))?
            .and_then(|value| decode_partition(&value)))
    }

    /// Record the snapshot sources (encoded) shard `filter`'s leaves for
    /// `epoch` were read from.
    pub fn put_snapshot_sources(&self, epoch: u64, filter: &[u8], sources: &[u8]) -> Result<()> {
        self.db
            .set(&meta_key(SNAPSHOT_SOURCES, epoch, filter), sources)?;
        let record = (filter.to_vec(), sources.to_vec());
        self.keep_record(SNAPSHOT_SOURCES, epoch, &[], record);
        Ok(())
    }

    /// What [`Self::put_snapshot_sources`] recorded, or `None`.
    pub fn get_snapshot_sources(&self, epoch: u64, filter: &[u8]) -> Result<Option<Vec<u8>>> {
        self.db.get(&meta_key(SNAPSHOT_SOURCES, epoch, filter))
    }

    /// Every [`Self::put_snapshot_sources`] record of `epoch`, by filter.
    fn snapshot_sources(&self, epoch: u64) -> Result<Records> {
        let lower = meta_key(SNAPSHOT_SOURCES, epoch, &[]);
        let upper = meta_key(SNAPSHOT_SOURCES, epoch.saturating_add(1), &[]);
        let mut iter = self.db.new_iter(&lower, &upper)?;
        let mut found = Vec::new();
        let mut ok = iter.first();
        while ok {
            if let Some(filter) = iter.key().get(lower.len()..) {
                found.push((filter.to_vec(), iter.value().to_vec()));
            }
            ok = iter.next();
        }
        iter.close()?;
        Ok(found)
    }

    /// Record the node count of each leaf of shard `filter`'s partition for
    /// `epoch`, in the partition's order.
    pub fn put_leaf_nodes(&self, epoch: u64, filter: &[u8], nodes: &[u64]) -> Result<()> {
        let value: Vec<u8> = nodes.iter().flat_map(|n| n.to_be_bytes()).collect();
        self.db.set(&meta_key(LEAF_NODES, epoch, filter), &value)
    }

    /// What [`Self::put_leaf_nodes`] recorded, or `None` (also for a partition
    /// stored before the counts were).
    pub fn get_leaf_nodes(&self, epoch: u64, filter: &[u8]) -> Result<Option<Vec<u64>>> {
        Ok(self
            .db
            .get(&meta_key(LEAF_NODES, epoch, filter))?
            .filter(|value| value.len() % 8 == 0)
            .map(|value| {
                value
                    .chunks_exact(8)
                    .map(|n| u64::from_be_bytes(n.try_into().expect("8 bytes")))
                    .collect()
            }))
    }

    /// Remove one replica, whole or chunked.
    pub fn delete(&self, epoch: u64, leaf_id: &[u8]) -> Result<()> {
        let _writing = hash_writes().lock().unwrap_or_else(PoisonError::into_inner);
        forget_leaves(|e, id| e == epoch && id == leaf_id);
        self.db.delete(&meta_key(DATA_CAP, epoch, leaf_id))?;
        self.db
            .delete(&meta_key(HASH_LEAF_SOURCE, epoch, leaf_id))?;
        self.db.delete(&leaf_key(epoch, leaf_id))?;
        self.db.delete(&runs_key(epoch, leaf_id))?;
        if !self.is_referenced(epoch, leaf_id)? {
            self.db.delete_range(
                &chunk_key(epoch, leaf_id, 0),
                &chunk_key(epoch, leaf_id, u32::MAX),
            )?;
        }
        let deleted = self.db.delete(&replica_key(epoch, leaf_id));
        self.changed();
        deleted
    }

    /// Drop every replica for an epoch strictly below `keep_from` — called
    /// after re-encoding for a new epoch so stale replicas don't accumulate.
    pub fn evict_below_epoch(&self, keep_from: u64) -> Result<()> {
        let _writing = hash_writes().lock().unwrap_or_else(PoisonError::into_inner);
        self.evict(keep_from, "unnamed")
    }

    /// [`Self::evict_below_epoch`], unless this store was already evicted
    /// below `keep_from` or a later epoch in this process; whether it
    /// evicted. A boundary then writes its range deletions, and compacts
    /// them, once per store, however often confirmations ask (a
    /// reconfirmation asks every few frames until it publishes). `store`
    /// names it in the compaction's lines. A failed eviction is not
    /// recorded: the next call tries again.
    pub fn evict_below_epoch_once(&self, keep_from: u64, store: &str) -> Result<bool> {
        if keep_from == 0 {
            return Ok(false);
        }
        if self.is_evicted_below(keep_from) {
            return Ok(false);
        }
        let _writing = hash_writes().lock().unwrap_or_else(PoisonError::into_inner);
        // By another caller while this one waited.
        if self.is_evicted_below(keep_from) {
            return Ok(false);
        }
        self.evict(keep_from, store)?;
        let mut evicted = evicted_below();
        evicted.retain(|_, (open, _)| open.strong_count() > 0);
        evicted.insert(self.identity(), (Arc::downgrade(&self.db), keep_from));
        Ok(true)
    }

    fn is_evicted_below(&self, keep_from: u64) -> bool {
        self.evicted_floor().is_some_and(|below| below >= keep_from)
    }

    /// [`Self::evict_below_epoch_once`] for a caller that may not wait nor
    /// hold a whole replica: finding the chunks later epochs still read
    /// looks records up, so where that may read one
    /// ([`Self::records_beside_whole`]) the eviction runs on a thread of its
    /// own, within the memory from `reserve`, and is
    /// [`QuilError::ExecutionUnavailable`] until it ended. `None` leaves the
    /// store as it is, and the next call asks again. The thread does not
    /// keep the store open while it waits.
    pub fn try_evict_below_epoch_once<M>(
        &self,
        keep_from: u64,
        store: &str,
        reserve: impl FnOnce() -> Option<M> + Send + 'static,
    ) -> Result<bool> {
        if keep_from == 0 || self.is_evicted_below(keep_from) {
            return Ok(false);
        }
        let busy = || {
            QuilError::ExecutionUnavailable(
                "this store's evictions run in the background once their memory is free: a \
                 replica an earlier build stored whole lies beside its records"
                    .into(),
            )
        };
        let id = self.identity();
        let mut under_way = evictions_under_way();
        under_way.retain(|_, open| open.strong_count() > 0);
        if under_way.contains_key(&id) {
            return Err(busy());
        }
        if !self.records_beside_whole()? {
            drop(under_way);
            return self.evict_below_epoch_once(keep_from, store);
        }
        let open = Arc::downgrade(&self.db);
        under_way.insert(id, open.clone());
        drop(under_way);
        let name = store.to_owned();
        let running = Background::start();
        let spawned = std::thread::Builder::new()
            .name("replica-evict".into())
            .spawn(move || {
                let _running = running;
                let memory = reserve();
                let evicted = memory
                    .as_ref()
                    .and_then(|_| open.upgrade())
                    .map(|db| Self::new(db).evict_below_epoch_once(keep_from, &name));
                evictions_under_way().remove(&id);
                match evicted {
                    Some(Ok(true)) => tracing::info!(store = %name, keep_from_epoch = keep_from,
                        "evicted storage replicas no frame can challenge, in the background: a \
                         replica an earlier build stored whole lay beside the store's records"),
                    Some(Err(error)) => tracing::warn!(store = %name, keep_from_epoch = keep_from,
                        %error, scope = "this node",
                        action = "check this node's disk and store health; the next confirmation \
                                  or encoding tries again",
                        "storage replica eviction failed: the epochs below `keep_from_epoch` keep \
                         their disk space until it succeeds"),
                    Some(Ok(false)) | None => {}
                }
            });
        if spawned.is_err() {
            evictions_under_way().remove(&id);
        }
        Err(busy())
    }

    /// Evict below `keep_from`; the caller holds [`hash_writes`].
    fn evict(&self, keep_from: u64, store: &str) -> Result<()> {
        let pinned = self.referenced_chunks(keep_from)?;
        let kept = kept_chunk_bytes(&pinned, keep_from);
        let mut lo = Vec::with_capacity(9);
        lo.push(STORAGE_REPLICA);
        lo.extend_from_slice(&0u64.to_be_bytes());
        let mut hi = Vec::with_capacity(9);
        hi.push(STORAGE_REPLICA);
        hi.extend_from_slice(&keep_from.to_be_bytes());
        // delete_range is [lo, hi): epochs 0..keep_from.
        self.db.delete_range(&lo, &hi)?;
        self.reclaim_in_background(lo, hi, "evicted");
        forget_leaves(|epoch, _| epoch < keep_from);
        record_lookups().retain(|(_, (_, epoch, _)), _| *epoch >= keep_from);
        for kind in [
            PARTITION,
            SNAPSHOT_SOURCES,
            LEAF_NODES,
            HASH_LEAF,
            DATA_CAP,
            LEAF_RUNS,
            HASH_LEAF_SOURCE,
        ] {
            self.db
                .delete_range(&meta_key(kind, 0, &[]), &meta_key(kind, keep_from, &[]))?;
        }
        let mut at = meta_key(HASH_NODES, 0, &[]);
        let until = meta_key(HASH_NODES, keep_from, &[]);
        // Only the chunks a live epoch reads: an earlier epoch's chunks a
        // later one wrote again go.
        let index = |chunk: u64| u32::try_from(chunk).unwrap_or(u32::MAX);
        let mut protected: Vec<_> = pinned
            .into_iter()
            .filter(|(epoch, ..)| *epoch < keep_from)
            .map(|(epoch, id, first, end)| {
                (
                    chunk_key(epoch, &id, index(first)),
                    chunk_key(epoch, &id, index(end)),
                )
            })
            .collect();
        protected.sort();
        // A gap between the kept runs is deleted only while it holds a
        // chunk, and from that chunk on: an earlier eviction deleted the
        // rest, and deleting it again at every epoch laid range deletions
        // over the whole kept range, which automatic compaction then
        // rewrote to drop. Each gap is probed for its first key alone: an
        // iterator over the whole range read every kept chunk.
        let delete_gap = |from: &[u8], to: &[u8]| -> Result<()> {
            if from >= to {
                return Ok(());
            }
            if let Some(first) = self.db.first_key_in(from, to)? {
                self.db.delete_range(&first, to)?;
            }
            Ok(())
        };
        for (lo, hi) in protected {
            if at < lo {
                delete_gap(&at, &lo)?;
            }
            at = at.max(hi);
        }
        delete_gap(&at, &until)?;
        let above = self.own_chunk_bytes(keep_from)?;
        // Read with the writes held: what the next epoch writes after
        // counts as neither dead nor kept.
        let blobs = self.db.blob_file_bytes();
        self.compact_evicted_in_background(keep_from, kept, above, blobs, store);
        self.changed();
        Ok(())
    }

    /// Bytes of the chunks the leaf records of epochs `from` on hold under
    /// their own epoch: what the chunk keys from `from` on take, live.
    fn own_chunk_bytes(&self, from: u64) -> Result<u64> {
        let mut bytes = 0;
        for kind in [HASH_LEAF, LEAF_RUNS] {
            let mut iter = self
                .db
                .new_iter(&meta_key(kind, from, &[]), &meta_key(kind + 1, 0, &[]))?;
            let mut ok = iter.first();
            while ok {
                let key = iter.key();
                // Legacy records hold no chunks; aliases and runs read
                // earlier epochs' too.
                if let (Some(epoch), Ok(leaf)) = (
                    key.get(3..11)
                        .map(|epoch| u64::from_be_bytes(epoch.try_into().expect("8 bytes"))),
                    HashLeaf::layout(iter.value()),
                ) {
                    let chunks = leaf.chunks();
                    let own = if leaf.sources.is_empty() {
                        chunks
                    } else {
                        let ends = leaf
                            .sources
                            .iter()
                            .skip(1)
                            .map(|&(next, _)| u64::from(next));
                        leaf.sources
                            .iter()
                            .zip(ends.chain(std::iter::once(chunks)))
                            .filter(|((_, source), _)| *source == epoch)
                            .map(|(&(first, _), end)| end.saturating_sub(u64::from(first)))
                            .sum()
                    };
                    bytes += own * leaf.chunk_nodes * NODE_BYTES as u64;
                }
                ok = iter.next();
            }
            iter.close()?;
        }
        Ok(bytes)
    }

    /// Compact the evicted epochs' chunks ([`HASH_NODES`] keys below
    /// `keep_from`, nearly all a replica takes) off the calling thread. A
    /// range deletion only hides them: until a compaction through the
    /// bottommost level reaches them they keep their space, an epoch of a
    /// store's replicas, for as long as automatic compaction leaves those
    /// files alone (days on a regular node). Yet the range also holds the
    /// chunks live leaves still read (`kept` bytes), most of it once
    /// leaves are written in changed chunks, and a compaction writes them
    /// all again: so only once there is enough to free
    /// ([`evicted_compaction`]).
    fn compact_evicted_in_background(
        &self,
        keep_from: u64,
        kept: u64,
        above: u64,
        blobs: Result<Option<BlobFileBytes>>,
        store: &str,
    ) {
        let lo = meta_key(HASH_NODES, 0, &[]);
        let hi = meta_key(HASH_NODES, keep_from, &[]);
        match self
            .db
            .live_file_bytes(Some((lo.as_slice(), hi.as_slice())))
        {
            Ok(0) => return,
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(store, below_epoch = keep_from, %error,
                    "compaction of evicted storage replicas not started");
                return;
            }
        }
        let db = self.db.clone();
        let name = store.to_owned();
        let running = Background::start();
        let spawned = std::thread::Builder::new()
            .name("replica-reclaim".into())
            .spawn(move || {
                let _running = running;
                compact_evicted(&db, &lo, &hi, keep_from, kept, above, blobs, &name);
                // The store may close here: before the thread is counted out.
                drop(db);
            });
        if let Err(error) = spawned {
            tracing::warn!(store, below_epoch = keep_from, %error,
                "compaction of evicted storage replicas not started");
        }
    }

    /// Iterate `(leaf_id, replica)` for every leaf stored under `epoch`. Used by
    /// the per-frame producer to answer challenges for the active epoch.
    pub fn for_each_in_epoch(&self, epoch: u64, mut f: impl FnMut(Vec<u8>, Vec<u8>)) -> Result<()> {
        let (lo, hi) = epoch_bounds(epoch);
        let mut iter = self.db.new_iter(&lo, &hi)?;
        let prefix_len = 1 + 8; // STORAGE_REPLICA + epoch
        let mut ok = iter.first();
        while ok {
            let k = iter.key().to_vec();
            let v = iter.value().to_vec();
            if k.len() >= prefix_len {
                f(k[prefix_len..].to_vec(), v);
            }
            ok = iter.next();
        }
        iter.close()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> ReplicaStore {
        let rocks = crate::RocksDb::open_in_memory().unwrap();
        ReplicaStore::new(Arc::new(rocks))
    }

    /// [`ReplicaStore::put_hash`], then the `source` it was encoded from.
    fn put_hash_from(
        s: &ReplicaStore,
        epoch: u64,
        leaf_id: &[u8],
        replica: &[u8],
        cap: &[u8],
        root: &[u8],
        source: &[u8],
    ) {
        s.put_hash(epoch, leaf_id, replica, cap, root).unwrap();
        s.put_hash_source(epoch, leaf_id, source).unwrap();
    }

    /// A store lists the epochs it holds, oldest first and at most as many
    /// as asked: each with its partitions' shards and leaves and whether a
    /// leaf record is stored; its leaf records read by key; and every
    /// write of a leaf record, legacy replica, partition, deletion or
    /// eviction moves its generation.
    #[test]
    fn a_store_lists_the_epochs_it_holds_and_counts_its_changes() {
        let s = store();
        assert_eq!(s.held_epochs(8).unwrap(), HeldEpochs::default());
        assert_eq!(s.held_epochs(8).unwrap().to_string(), "none");
        let (nodes, cap) = hash_leaf(CHUNK_NODES as usize + 3, 7);
        let mut generation = s.generation();
        let mut moved = |s: &ReplicaStore, what: &str| {
            let now = s.generation();
            assert!(now > generation, "GENERATION-STILL: {what} did not move it");
            generation = now;
        };
        s.put_partition(4, b"shard a", &[vec![0], vec![1]]).unwrap();
        moved(&s, "a partition");
        s.put_partition(4, b"shard b", &[vec![2]]).unwrap();
        s.put_partition(6, b"shard a", &[vec![0]]).unwrap();
        s.put_hash(4, b"leaf", &nodes, &cap, &[]).unwrap();
        moved(&s, "a leaf record");
        s.put_hash(5, b"leaf", &nodes, &cap, &[]).unwrap();
        moved(&s, "a second epoch's leaf record");
        // A legacy replica, converted to a leaf record when read, supplies
        // a leaf a settlement reads.
        s.put(9, b"legacy", b"replica").unwrap();
        moved(&s, "a legacy replica");
        let held = |epoch, shards, leaves, leaf_records| HeldEpoch {
            epoch,
            shards,
            leaves,
            leaf_records,
        };
        assert_eq!(
            s.held_epochs(8).unwrap().shown,
            vec![
                held(4, 2, 3, true),
                held(5, 0, 0, true),
                held(6, 1, 1, false)
            ],
            "HELD-EPOCHS"
        );
        assert_eq!(s.held_epochs(8).unwrap().more, 0);
        assert_eq!(
            s.held_epochs(2).unwrap().to_string(),
            "4 (2 shards, 3 leaves), 5 (0 shards, 0 leaves), +1 more up to epoch 6",
            "HELD-MORE-UNCOUNTED: bounded, and the rest counted"
        );
        assert_eq!(
            s.held_epochs(8).unwrap().shown[2].to_string(),
            "6 (1 shards, 1 leaves, no leaf record)"
        );
        assert!(s.leaf_records(4, b"leaf").unwrap() != LeafRecords::default());
        assert_eq!(s.leaf_records(6, b"leaf").unwrap(), LeafRecords::default());
        s.delete(5, b"leaf").unwrap();
        moved(&s, "a deletion");
        assert_eq!(s.evicted_floor(), None);
        assert!(s.evict_below_epoch_once(5, "test").unwrap());
        moved(&s, "an eviction");
        assert_eq!(s.evicted_floor(), Some(5));
        assert_eq!(
            s.held_epochs(8).unwrap().shown,
            vec![held(6, 1, 1, false)],
            "HELD-AFTER-EVICTION"
        );
    }

    /// An alias supplies a leaf a settlement reads: it moves its store's
    /// generation.
    #[test]
    fn an_alias_moves_its_stores_generation() {
        let s = store();
        let (nodes, cap) = hash_leaf(CHUNK_NODES as usize + 3, 19);
        let data_cap = MerkleCap::from_bytes(&cap).unwrap();
        let root = quil_crypto::storage_proof::registration_root(
            &data_cap.commitment(quil_crypto::storage_proof::Tree::Data),
            &[0; 32],
            &data_cap.commitment(quil_crypto::storage_proof::Tree::Replica),
        );
        s.put_hash(3, b"leaf", &nodes, &cap, &root).unwrap();
        s.put_data_cap(3, b"leaf", &data_cap).unwrap();
        let before = s.generation();
        assert!(s.alias_hash(4, b"leaf", 3).unwrap());
        assert!(
            s.generation() > before,
            "ALIAS-STILL: an alias did not move the generation"
        );
    }

    #[test]
    fn aliases_survive_base_eviction_restart_and_flattened_chains() {
        let s = store();
        let (nodes, cap) = hash_leaf(3 * CHUNK_NODES as usize + 7, 19);
        let data_cap = MerkleCap::from_bytes(&cap).unwrap();
        let root = quil_crypto::storage_proof::registration_root(
            &data_cap.commitment(quil_crypto::storage_proof::Tree::Data),
            &[0; 32],
            &data_cap.commitment(quil_crypto::storage_proof::Tree::Replica),
        );
        s.put_hash(3, b"leaf", &nodes, &cap, &root).unwrap();
        s.put_data_cap(3, b"leaf", &data_cap).unwrap();
        assert!(s.alias_hash(4, b"leaf", 3).unwrap());
        assert!(s.alias_hash(5, b"leaf", 4).unwrap());
        assert!(!s.alias_hash(5, b"leaf", 5).unwrap());
        assert!(!s.alias_hash(5, b"absent", 3).unwrap());
        assert!(s.db.get(&chunk_key(5, b"leaf", 0)).unwrap().is_none());
        assert!(
            s.put_hash(3, b"leaf", &nodes, &cap, &[0; 96]).is_err(),
            "live alias protects base from overwrite"
        );
        s.evict_below_epoch(5).unwrap();
        assert!(s.get_hash_leaf(3, b"leaf").unwrap().is_none());
        let reopened = ReplicaStore::new(s.db.clone());
        assert_eq!(
            reopened.get_hash(5, b"leaf").unwrap().unwrap().replica[..],
            nodes[..]
        );
        assert_eq!(reopened.get_data_cap(5, b"leaf").unwrap(), Some(data_cap));
        assert!(reopened.alias_hash(6, b"leaf", 5).unwrap());
        reopened.delete(5, b"leaf").unwrap();
        assert_eq!(
            reopened.get_hash(6, b"leaf").unwrap().unwrap().replica[..],
            nodes[..]
        );
        reopened.evict_below_epoch(7).unwrap();
        assert!(
            reopened
                .db
                .get(&chunk_key(3, b"leaf", 0))
                .unwrap()
                .is_none(),
            "last reference gone reclaims base"
        );
    }

    #[test]
    fn deleting_base_metadata_keeps_live_alias_chunks() {
        let s = store();
        let (nodes, cap) = hash_leaf(33, 6);
        let data_cap = MerkleCap::from_bytes(&cap).unwrap();
        let root = quil_crypto::storage_proof::registration_root(
            &data_cap.commitment(quil_crypto::storage_proof::Tree::Data),
            &[0; 32],
            &data_cap.commitment(quil_crypto::storage_proof::Tree::Replica),
        );
        s.put_hash(3, b"leaf", &nodes, &cap, &root).unwrap();
        s.put_data_cap(3, b"leaf", &MerkleCap::from_bytes(&cap).unwrap())
            .unwrap();
        s.note_snapshot(3, b"leaf", &[8; 32]).unwrap();
        assert_eq!(s.snapshot_match(b"leaf", &[8; 32]).unwrap(), Some(3));
        assert_eq!(s.snapshot_match(b"leaf", &[9; 32]).unwrap(), None);
        assert!(s.alias_hash(4, b"leaf", 3).unwrap());
        s.delete(3, b"leaf").unwrap();
        assert_eq!(
            s.get_hash(4, b"leaf").unwrap().unwrap().replica[..],
            nodes[..]
        );
    }

    #[test]
    fn put_get_delete_round_trip() {
        let s = store();
        let leaf = b"leaf-a";
        assert_eq!(s.get(3, leaf).unwrap(), None);
        s.put(3, leaf, b"replica-bytes").unwrap();
        assert_eq!(
            s.get(3, leaf).unwrap().as_deref(),
            Some(&b"replica-bytes"[..])
        );
        s.delete(3, leaf).unwrap();
        assert_eq!(s.get(3, leaf).unwrap(), None);
    }

    /// Canonical serialized nodes (every element below 2^30) and their cap.
    fn hash_leaf(n: usize, seed: u32) -> (Vec<u8>, Vec<u8>) {
        let nodes: Vec<u8> = (0..n * 8)
            .map(|i| ((i as u32).wrapping_mul(0x9E37_79B9) ^ seed.wrapping_mul(0x85EB_CA6B)) >> 2)
            .flat_map(u32::to_le_bytes)
            .collect();
        let cap = quil_crypto::storage_proof::MerkleTree::from_nodes(&nodes)
            .unwrap()
            .cap(quil_crypto::storage_proof::CAP_HEIGHT)
            .to_bytes();
        (nodes, cap)
    }

    /// The value builds before the chunked layout stored a hash leaf as.
    fn legacy_value(replica: &[u8], cap: &[u8], registration_root: &[u8]) -> Vec<u8> {
        let mut value = vec![LEGACY_HASH_REPLICA_TAG];
        value.extend_from_slice(&(cap.len() as u32).to_be_bytes());
        value.extend_from_slice(cap);
        value.extend_from_slice(&(registration_root.len() as u32).to_be_bytes());
        value.extend_from_slice(registration_root);
        value.extend_from_slice(replica);
        value
    }

    /// A store that says its records lie beside a replica stored whole, and
    /// counts the lookups made while a value is shown
    /// ([`KvDb::get_with`]). It can hold one range read at its end
    /// ([`Self::hold_next_scan`]), and one batch before it is begun.
    struct BesideWhole {
        inner: crate::RocksDb,
        showing: std::sync::atomic::AtomicBool,
        beside_shown: AtomicU64,
        next_scan: Mutex<Option<ScanHold>>,
        next_batch: Mutex<Option<ScanHold>>,
    }

    /// Tells that a range read has read all it will, or that another step
    /// is reached, then holds it until told to go on or the other end is
    /// gone.
    struct ScanHold {
        read: std::sync::mpsc::Sender<()>,
        go_on: std::sync::mpsc::Receiver<()>,
    }

    impl ScanHold {
        /// A hold, what tells that it is reached, and what ends it.
        fn new() -> (
            Self,
            std::sync::mpsc::Receiver<()>,
            std::sync::mpsc::Sender<()>,
        ) {
            let (read, reached) = std::sync::mpsc::channel();
            let (release, go_on) = std::sync::mpsc::channel();
            (Self { read, go_on }, reached, release)
        }

        fn wait(self) {
            let _ = self.read.send(());
            let _ = self.go_on.recv();
        }
    }

    /// A lookup's memory that holds the lookup as it frees it: it has read
    /// the store and not answered yet.
    struct HeldMemory(Option<ScanHold>);

    impl Drop for HeldMemory {
        fn drop(&mut self) {
            if let Some(hold) = self.0.take() {
                hold.wait();
            }
        }
    }

    /// A range read held as it closes.
    struct HeldScan {
        inner: Box<dyn quil_types::store::Iterator>,
        hold: Option<ScanHold>,
    }

    impl quil_types::store::Iterator for HeldScan {
        fn key(&self) -> &[u8] {
            self.inner.key()
        }
        fn value(&self) -> &[u8] {
            self.inner.value()
        }
        fn first(&mut self) -> bool {
            self.inner.first()
        }
        fn next(&mut self) -> bool {
            self.inner.next()
        }
        fn prev(&mut self) -> bool {
            self.inner.prev()
        }
        fn valid(&self) -> bool {
            self.inner.valid()
        }
        fn close(&mut self) -> Result<()> {
            self.inner.close()?;
            if let Some(hold) = self.hold.take() {
                hold.wait();
            }
            Ok(())
        }
        fn seek_lt(&mut self, target: &[u8]) -> bool {
            self.inner.seek_lt(target)
        }
        fn seek_ge(&mut self, target: &[u8]) -> bool {
            self.inner.seek_ge(target)
        }
        fn last(&mut self) -> bool {
            self.inner.last()
        }
    }

    impl BesideWhole {
        fn open() -> (Arc<Self>, ReplicaStore) {
            let db = Arc::new(Self {
                inner: crate::RocksDb::open_in_memory().unwrap(),
                showing: Default::default(),
                beside_shown: AtomicU64::new(0),
                next_scan: Mutex::new(None),
                next_batch: Mutex::new(None),
            });
            (db.clone(), ReplicaStore::new(db))
        }

        /// Hold the next range read at its end: what tells that it is
        /// there, and what lets it go on.
        fn hold_next_scan(&self) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
            let (hold, at_end, release) = ScanHold::new();
            *self.next_scan.lock().unwrap() = Some(hold);
            (at_end, release)
        }

        fn looked_up(&self) {
            if self.showing.load(Ordering::SeqCst) {
                self.beside_shown.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    impl KvDb for BesideWhole {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            self.looked_up();
            self.inner.get(key)
        }
        fn get_with(&self, key: &[u8], read: &mut dyn FnMut(&[u8])) -> Result<bool> {
            self.inner.get_with(key, &mut |value| {
                self.showing.store(true, Ordering::SeqCst);
                read(value);
                self.showing.store(false, Ordering::SeqCst);
            })
        }
        fn set(&self, key: &[u8], value: &[u8]) -> Result<()> {
            self.inner.set(key, value)
        }
        fn delete(&self, key: &[u8]) -> Result<()> {
            self.inner.delete(key)
        }
        fn new_batch(&self, indexed: bool) -> Result<Box<dyn quil_types::store::Transaction>> {
            let hold = self.next_batch.lock().unwrap().take();
            if let Some(hold) = hold {
                hold.wait();
            }
            self.inner.new_batch(indexed)
        }
        fn new_iter(
            &self,
            lower: &[u8],
            upper: &[u8],
        ) -> Result<Box<dyn quil_types::store::Iterator>> {
            self.looked_up();
            let inner = self.inner.new_iter(lower, upper)?;
            let hold = self.next_scan.lock().unwrap().take();
            Ok(Box::new(HeldScan { inner, hold }))
        }
        fn holds_file_spanning(&self, _: &[u8], _: &[u8], _: u64) -> Result<bool> {
            Ok(true)
        }
        fn may_hold_key(&self, key: &[u8]) -> Result<bool> {
            self.inner.may_hold_key(key)
        }
        fn compact(&self, start: &[u8], end: &[u8], parallelize: bool) -> Result<()> {
            self.inner.compact(start, end, parallelize)
        }
        fn compact_all(&self) -> Result<()> {
            self.inner.compact_all()
        }
        fn close(&self) -> Result<()> {
            self.inner.close()
        }
        fn delete_range(&self, start: &[u8], end: &[u8]) -> Result<()> {
            self.inner.delete_range(start, end)
        }
    }

    /// Converting a leaf stored whole looks no record up while it holds the
    /// replica: beside another one stored whole, a lookup may read that too.
    #[test]
    fn a_conversion_looks_no_record_up_while_it_holds_the_replica() {
        let (db, s) = BesideWhole::open();
        let (replica, cap) = hash_leaf(300, 1);
        let value = legacy_value(&replica, &cap, &[7u8; 96]);
        s.db.set(&replica_key(5, b"leaf"), &value).unwrap();
        assert!(s.get_hash_leaf(5, b"leaf").unwrap().is_some());
        assert_eq!(s.db.get(&replica_key(5, b"leaf")).unwrap(), None);
        assert_eq!(
            s.get_hash(5, b"leaf").unwrap().unwrap().replica[..],
            replica[..]
        );
        let beside = db.beside_shown.load(Ordering::SeqCst);
        assert_eq!(
            beside, 0,
            "CONVERT-HOLDING: lookups made while a conversion holds the replica"
        );
    }

    /// Runs `lookup` until it is not waited for in the background.
    fn until_looked_up<T>(mut lookup: impl FnMut() -> Result<T>) -> T {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        loop {
            match lookup() {
                Ok(found) => return found,
                Err(QuilError::ExecutionUnavailable(_)) => {}
                Err(error) => panic!("{error}"),
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the background lookup does not end"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// A lookup that found no leaf, answering while the leaf is written,
    /// leaves no absence behind: the leaf is found once it is written.
    #[test]
    fn a_leaf_written_while_its_lookup_answers_is_found() {
        let limit = std::time::Duration::from_secs(120);
        let (db, s) = BesideWhole::open();
        let (hold, read, answer) = ScanHold::new();
        let looked = s.try_get_hash_leaf(4, b"leaf", move || Some(HeldMemory(Some(hold))));
        assert!(
            matches!(looked, Err(QuilError::ExecutionUnavailable(_))),
            "{looked:?}"
        );
        read.recv_timeout(limit)
            .expect("the lookup reads the store");
        let (hold, writing, write) = ScanHold::new();
        *db.next_batch.lock().unwrap() = Some(hold);
        let writer = {
            let s = s.clone();
            let (replica, cap) = hash_leaf(9, 1);
            std::thread::spawn(move || s.put_hash(4, b"leaf", &replica, &cap, &[7u8; 96]))
        };
        writing.recv_timeout(limit).expect("the write begins");
        answer.send(()).unwrap();
        assert_eq!(wait_for_background_work(limit), 0);
        write.send(()).unwrap();
        writer.join().unwrap().unwrap();
        let found = until_looked_up(|| s.try_get_hash_leaf(4, b"leaf", || Some(())));
        assert!(
            found.is_some(),
            "LEAF-STALE: a stored leaf is answered absent, as a lookup during its write found it"
        );
    }

    /// Beside a replica stored whole, snapshot sources are looked up in the
    /// background once, without the caller waiting for the memory; those
    /// stored before its read, between the read and its answer, and after
    /// are in the answer, and a lookup given no memory is made again.
    #[test]
    fn snapshot_sources_stored_while_they_are_looked_up_are_found() {
        let (db, s) = BesideWhole::open();
        s.put_snapshot_sources(5, b"a", b"old").unwrap();
        s.put_snapshot_sources(5, b"b", b"kept").unwrap();
        s.put_snapshot_sources(5, b"e", b"read").unwrap();
        assert!(s.try_get_snapshot_sources(5, || None::<()>).is_err());
        assert_eq!(
            wait_for_background_work(std::time::Duration::from_secs(120)),
            0
        );
        let (at_end, release) = db.hold_next_scan();
        let (free, memory) = std::sync::mpsc::channel::<()>();
        let waiting = s.try_get_snapshot_sources(5, move || memory.recv().ok());
        assert!(
            matches!(waiting, Err(QuilError::ExecutionUnavailable(_))),
            "SOURCES-WAIT: {waiting:?}"
        );
        s.put_snapshot_sources(5, b"a", b"new").unwrap();
        s.put_snapshot_sources(5, b"c", b"late").unwrap();
        free.send(()).unwrap();
        // The read is over and its answer not in place: the answer has the
        // records stored now only if they are kept for it.
        at_end
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("the lookup reads the records");
        s.put_snapshot_sources(5, b"e", b"replaced").unwrap();
        s.put_snapshot_sources(5, b"f", b"added").unwrap();
        let unanswered = s.try_get_snapshot_sources(5, || None::<()>);
        assert!(unanswered.is_err(), "SOURCES-UNANSWERED: {unanswered:?}");
        release.send(()).unwrap();
        let found = || {
            let again = || -> Option<()> { panic!("SOURCES-ONCE: looked up again") };
            let mut found = until_looked_up(|| s.try_get_snapshot_sources(5, again));
            found.sort();
            found
        };
        let record = |id: &[u8], value: &[u8]| (id.to_vec(), value.to_vec());
        let mut expected = vec![
            record(b"a", b"new"),
            record(b"b", b"kept"),
            record(b"c", b"late"),
            record(b"e", b"replaced"),
            record(b"f", b"added"),
        ];
        assert_eq!(found(), expected, "SOURCES-KEPT");
        s.put_snapshot_sources(5, b"g", b"after").unwrap();
        expected.push(record(b"g", b"after"));
        assert_eq!(found(), expected, "SOURCES-CURRENT");
        s.evict_below_epoch(6).unwrap();
        let evicted = until_looked_up(|| s.try_get_snapshot_sources(5, || Some(())));
        assert!(evicted.is_empty(), "SOURCES-EVICTED: {evicted:?}");
    }

    /// Beside a replica stored whole, an eviction waits for its memory in
    /// the background, holding neither its caller nor the store's writes;
    /// one given none evicts nothing and is asked again.
    #[test]
    fn an_eviction_beside_a_whole_replica_waits_for_memory_in_the_background() {
        let (_db, s) = BesideWhole::open();
        let (replica, cap) = hash_leaf(40, 1);
        s.put_hash(4, b"leaf", &replica, &cap, &[7u8; 96]).unwrap();
        assert!(s
            .try_evict_below_epoch_once(5, "test", || None::<()>)
            .is_err());
        assert_eq!(
            wait_for_background_work(std::time::Duration::from_secs(120)),
            0
        );
        assert_eq!(s.evicted_floor(), None, "EVICT-REFUSED");
        let (free, memory) = std::sync::mpsc::channel::<()>();
        let waiting = s.try_evict_below_epoch_once(5, "test", move || memory.recv().ok());
        assert!(
            matches!(waiting, Err(QuilError::ExecutionUnavailable(_))),
            "EVICT-WAITS: {waiting:?}"
        );
        s.put_hash(5, b"leaf", &replica, &cap, &[7u8; 96]).unwrap();
        assert!(s.get_hash_leaf(4, b"leaf").unwrap().is_some());
        free.send(()).unwrap();
        let again = || -> Option<()> { panic!("EVICT-ONCE: evicted again") };
        assert!(!until_looked_up(
            || s.try_evict_below_epoch_once(5, "test", again)
        ));
        assert_eq!(s.evicted_floor(), Some(5));
        assert_eq!(s.get_hash_leaf(4, b"leaf").unwrap(), None);
        assert_eq!(
            s.get_hash(5, b"leaf").unwrap().unwrap().replica[..],
            replica[..],
            "the chunks a later epoch reads stay"
        );
    }

    #[test]
    fn a_hash_replica_round_trips_in_chunks_and_a_plain_one_is_not_read_as_one() {
        let s = store();
        // Three chunks, the last one short.
        let n = 2 * CHUNK_NODES as usize + 300;
        let (replica, cap) = hash_leaf(n, 1);
        s.put_hash(5, b"leaf", &replica, &cap, &[7u8; 96]).unwrap();
        let stored = s.get_hash(5, b"leaf").unwrap().unwrap();
        assert_eq!(&stored.replica[..], &replica[..]);
        assert_eq!(stored.cap, cap);
        assert_eq!(stored.registration_root, vec![7u8; 96]);
        let leaf = s.get_hash_leaf(5, b"leaf").unwrap().unwrap();
        assert_eq!((leaf.n, leaf.cap.to_bytes()), (n as u64, cap.clone()));
        let c = CHUNK_NODES;
        for nodes in [
            0..1,
            5..9,
            c - 1..c + 1,
            c..2 * c,
            3..n as u64,
            0..n as u64,
            9..9,
        ] {
            let bytes =
                &replica[nodes.start as usize * NODE_BYTES..nodes.end as usize * NODE_BYTES];
            assert_eq!(
                s.read_nodes(5, b"leaf", &leaf, nodes.clone()).unwrap(),
                bytes,
                "{nodes:?}"
            );
        }
        assert!(s.read_nodes(5, b"leaf", &leaf, 0..n as u64 + 1).is_err());
        // Another leaf whose id extends this one's keeps its own chunks.
        let (other, other_cap) = hash_leaf(40, 2);
        s.put_hash(5, b"leaf\0\0\0\0", &other, &other_cap, &[8u8; 96])
            .unwrap();
        assert_eq!(
            &s.get_hash(5, b"leaf").unwrap().unwrap().replica[..],
            &replica[..]
        );
        assert_eq!(
            &s.get_hash(5, b"leaf\0\0\0\0").unwrap().unwrap().replica[..],
            &other[..]
        );
        s.put(6, b"leaf", b"plain").unwrap();
        assert_eq!(s.get_hash(6, b"leaf").unwrap(), None);
        assert!(s
            .put_hash(7, b"leaf", b"not whole nodes", &cap, &[7u8; 96])
            .is_err());
        s.evict_below_epoch(6).unwrap();
        assert_eq!(s.get_hash(5, b"leaf").unwrap(), None);
        assert_eq!(s.get_hash_leaf(5, b"leaf").unwrap(), None);
        assert!(
            leaf_cache().entries.keys().all(|key| key.0 != s.identity()),
            "evicted records leave the cache"
        );
    }

    /// A leaf stored from a source is whole only for that source, at its
    /// epoch, with every node hashing up to its cap and the cap to its
    /// registered replica commitment: a leaf stored without its source (cut
    /// short before it was recorded), a node changed, a chunk missing or a
    /// registration of another replica is not, and writing the leaf again or
    /// deleting it drops its source.
    #[test]
    fn a_leaf_is_stored_from_its_source_only_whole_and_intact() {
        use quil_crypto::storage_proof::{registration_root, MerkleCap, Tree};
        let s = store();
        let go = || false;
        let n = 2 * CHUNK_NODES as usize + 300;
        let (replica, cap) = hash_leaf(n, 3);
        let comm_r = MerkleCap::from_bytes(&cap)
            .unwrap()
            .commitment(Tree::Replica);
        let root = registration_root(&[0; 32], &[0; 32], &comm_r);
        let from = |epoch, source: &[u8]| s.stored_from(epoch, b"leaf", source, &go).unwrap();
        assert_eq!(from(5, b"src"), StoredFrom::Unrecorded);
        s.put_hash(5, b"leaf", &replica, &cap, &root).unwrap();
        assert_eq!(from(5, b"src"), StoredFrom::Unrecorded, "no source");
        put_hash_from(&s, 5, b"leaf", &replica, &cap, &root, b"src");
        assert_eq!(from(5, b"src"), StoredFrom::Whole(n as u64));
        assert_eq!(from(5, b"other"), StoredFrom::Other);
        assert_eq!(from(6, b"src"), StoredFrom::Unrecorded, "another epoch");
        assert_eq!(
            s.stored_from(5, b"leaf", b"src", &|| true).unwrap(),
            StoredFrom::Stopped
        );

        // A node of the last, short chunk changed, then the chunk missing.
        let last = chunk_key(5, b"leaf", 2);
        let whole = s.db.get(&last).unwrap().unwrap();
        let mut changed = whole.clone();
        changed[..NODE_BYTES].copy_from_slice(&replica[..NODE_BYTES]);
        assert_ne!(changed, whole);
        s.db.set(&last, &changed).unwrap();
        assert!(matches!(from(5, b"src"), StoredFrom::Damaged(_)));
        s.db.set(&last, &whole).unwrap();
        assert_eq!(from(5, b"src"), StoredFrom::Whole(n as u64));
        s.db.delete(&last).unwrap();
        assert!(matches!(from(5, b"src"), StoredFrom::Damaged(_)));

        // Its cap, with the registration of another replica.
        let other = registration_root(&[0; 32], &[0; 32], &[0; 32]);
        put_hash_from(&s, 5, b"leaf", &replica, &cap, &other, b"src");
        assert!(matches!(from(5, b"src"), StoredFrom::Damaged(_)));

        put_hash_from(&s, 5, b"leaf", &replica, &cap, &root, b"src");
        s.put_hash(5, b"leaf", &replica, &cap, &root).unwrap();
        assert_eq!(from(5, b"src"), StoredFrom::Unrecorded, "written again");
        put_hash_from(&s, 5, b"leaf", &replica, &cap, &root, b"src");
        s.delete(5, b"leaf").unwrap();
        assert_eq!(from(5, b"src"), StoredFrom::Unrecorded, "deleted");
        put_hash_from(&s, 5, b"leaf", &replica, &cap, &root, b"src");
        s.evict_below_epoch(6).unwrap();
        assert_eq!(
            s.db.get(&meta_key(HASH_LEAF_SOURCE, 5, b"leaf")).unwrap(),
            None,
            "evicted"
        );
    }

    /// An alias drops the source recorded for the leaf it replaces; one
    /// recorded for the alias reads its base's nodes, whole while they are
    /// intact. No source is recorded for a leaf not stored.
    #[test]
    fn an_alias_is_stored_from_the_source_recorded_for_it() {
        use quil_crypto::storage_proof::{registration_root, Tree};
        let s = store();
        let go = || false;
        let n = 2 * CHUNK_NODES as usize + 5;
        let (nodes, cap) = hash_leaf(n, 23);
        let data_cap = MerkleCap::from_bytes(&cap).unwrap();
        let root = registration_root(
            &data_cap.commitment(Tree::Data),
            &[0; 32],
            &data_cap.commitment(Tree::Replica),
        );
        assert!(s.put_hash_source(4, b"leaf", b"src").is_err(), "no leaf");
        put_hash_from(&s, 3, b"leaf", &nodes, &cap, &root, b"src");
        s.put_data_cap(3, b"leaf", &data_cap).unwrap();
        put_hash_from(&s, 4, b"leaf", &nodes, &cap, &root, b"src");
        assert!(s.alias_hash(4, b"leaf", 3).unwrap());
        let from = || s.stored_from(4, b"leaf", b"src", &go).unwrap();
        assert_eq!(from(), StoredFrom::Unrecorded, "aliased");
        s.put_hash_source(4, b"leaf", b"src").unwrap();
        assert_eq!(from(), StoredFrom::Whole(n as u64));
        let first = chunk_key(3, b"leaf", 0);
        let whole = s.db.get(&first).unwrap().unwrap();
        let mut changed = whole.clone();
        changed.copy_within(NODE_BYTES..2 * NODE_BYTES, 0);
        assert_ne!(changed, whole);
        s.db.set(&first, &changed).unwrap();
        assert!(
            matches!(from(), StoredFrom::Damaged(_)),
            "a node of its base changed"
        );
    }

    /// A leaf written in its changed chunks only, in runs that read an
    /// earlier epoch's chunks, records its source and is whole while the
    /// chunks it reads are intact: its snapshot's source record must not
    /// fail for want of a whole-leaf record (`put_hash_source` looked only
    /// for one, so every leaf a later epoch kept chunks of failed its seat's
    /// encode).
    #[test]
    fn a_leaf_in_chunk_runs_is_stored_from_its_source() {
        let s = store();
        let go = || false;
        let c = CHUNK_NODES as usize;
        let n = 4 * c + 7;
        let (e3, cap3) = hash_leaf(n, 31);
        put_hash_from(&s, 3, b"leaf", &e3, &cap3, &registered(&cap3), b"src3");
        s.note_snapshot(3, b"leaf", &[3; 32]).unwrap();
        let (e4, cap4) = changed(&e3, &[2 * c + 1]);
        s.put_hash(4, b"leaf", &e4, &cap4, &registered(&cap4))
            .unwrap();
        assert!(
            s.db.get(&leaf_key(4, b"leaf")).unwrap().is_none()
                && s.db.get(&runs_key(4, b"leaf")).unwrap().is_some(),
            "epoch 4's leaf is stored in runs"
        );
        s.put_hash_source(4, b"leaf", b"src4")
            .expect("RUNS-SOURCE: a leaf in chunk runs records its source");
        let from = || s.stored_from(4, b"leaf", b"src4", &go).unwrap();
        assert_eq!(from(), StoredFrom::Whole(n as u64));
        // Chunk 0, which epoch 4 reads where epoch 3 wrote it, changed.
        let first = chunk_key(3, b"leaf", 0);
        let whole = s.db.get(&first).unwrap().unwrap();
        let mut damaged = whole.clone();
        damaged.copy_within(NODE_BYTES..2 * NODE_BYTES, 0);
        s.db.set(&first, &damaged).unwrap();
        assert!(
            matches!(from(), StoredFrom::Damaged(_)),
            "a node of a chunk it reads from epoch 3 changed"
        );
        s.db.set(&first, &whole).unwrap();
        assert_eq!(from(), StoredFrom::Whole(n as u64));
    }

    /// A leaf in chunk runs whose earlier epoch's chunks an earlier build
    /// evicted, its witness with them, reads as a runs record alone: no
    /// leaf is stored, and the reason a settlement names says so.
    #[test]
    fn a_leaf_in_runs_missing_its_earlier_chunks_reads_as_a_runs_record_alone() {
        let s = store();
        let c = CHUNK_NODES as usize;
        let (e3, cap3) = hash_leaf(4 * c + 7, 31);
        s.put_hash(3, b"leaf", &e3, &cap3, &registered(&cap3))
            .unwrap();
        s.note_snapshot(3, b"leaf", &[3; 32]).unwrap();
        let (e4, cap4) = changed(&e3, &[2 * c + 1]);
        s.put_hash(4, b"leaf", &e4, &cap4, &registered(&cap4))
            .unwrap();
        assert!(
            s.db.get(&leaf_key(4, b"leaf")).unwrap().is_none(),
            "stored in runs"
        );
        s.db.delete(&chunk_key(3, b"leaf", RUNS_WITNESS)).unwrap();
        assert!(s.get_hash(4, b"leaf").unwrap().is_none(), "no leaf stored");
        assert_eq!(
            s.leaf_records(4, b"leaf").unwrap(),
            LeafRecords {
                whole: false,
                runs: true
            },
            "RUNS-ALONE"
        );
    }

    /// A leaf of any size is whole while intact and damaged with a node
    /// changed, those shallower than the cap's height too, whose tree is one
    /// subtree of it (2026-11-05: every leaf of up to 512 nodes read as
    /// damaged, for a chunk size only deeper trees' subtrees have). A cap
    /// higher than the store writes is refused: its subtrees would be read
    /// whole.
    #[test]
    fn a_leaf_of_any_size_is_whole_intact_and_damaged_with_a_node_changed() {
        use quil_crypto::storage_proof::{
            registration_root, MerkleCap, MerkleTree, Tree, CAP_HEIGHT,
        };
        let c = CHUNK_NODES as usize;
        let go = || false;
        for n in [
            2,
            3,
            40,
            c / 2 - 1,
            c / 2,
            c / 2 + 1,
            c - 1,
            c,
            c + 1,
            2 * c + 1,
        ] {
            let s = store();
            let (mut replica, cap) = hash_leaf(n, n as u32);
            let comm_r = MerkleCap::from_bytes(&cap)
                .unwrap()
                .commitment(Tree::Replica);
            let root = registration_root(&[0; 32], &[0; 32], &comm_r);
            put_hash_from(&s, 5, b"leaf", &replica, &cap, &root, b"src");
            assert_eq!(
                s.stored_from(5, b"leaf", b"src", &go).unwrap(),
                StoredFrom::Whole(n as u64),
                "{n} nodes intact"
            );
            replica.copy_within(0..NODE_BYTES, (n - 1) * NODE_BYTES);
            put_hash_from(&s, 5, b"leaf", &replica, &cap, &root, b"src");
            assert!(
                matches!(
                    s.stored_from(5, b"leaf", b"src", &go).unwrap(),
                    StoredFrom::Damaged(_)
                ),
                "{n} nodes, the last changed"
            );
        }
        let s = store();
        let (replica, _) = hash_leaf(4 * c, 7);
        let tree = MerkleTree::from_nodes(&replica).unwrap();
        let root = registration_root(&[0; 32], &[0; 32], &tree.commitment(Tree::Replica));
        let high = tree.cap(CAP_HEIGHT + 1).to_bytes();
        put_hash_from(&s, 5, b"leaf", &replica, &high, &root, b"src");
        assert!(matches!(
            s.stored_from(5, b"leaf", b"src", &go).unwrap(),
            StoredFrom::Damaged(_)
        ));
    }

    #[test]
    fn a_leaf_stored_whole_converts_once_and_reads_the_same() {
        let s = store();
        let n = CHUNK_NODES as usize + 17;
        let (replica, cap) = hash_leaf(n, 3);
        let value = legacy_value(&replica, &cap, &[9u8; 96]);
        s.db.set(&replica_key(4, b"old"), &value).unwrap();
        // A frame neither reads it whole nor waits: it is converted off the
        // proposal path, here once the write lock is free.
        let held = hash_writes().lock().unwrap();
        assert!(matches!(
            s.try_get_hash_leaf(4, b"old", || Some(())),
            Err(QuilError::ExecutionUnavailable(_))
        ));
        assert!(matches!(
            s.try_get_hash_leaf(4, b"old", || Some(())),
            Err(QuilError::ExecutionUnavailable(_))
        ));
        drop(held);
        // A confirm waits for it.
        let leaf = s.get_hash_leaf(4, b"old").unwrap().unwrap();
        assert_eq!(
            s.try_get_hash_leaf(4, b"old", || Some(())).unwrap(),
            Some(leaf.clone())
        );
        assert_eq!((leaf.n, leaf.cap.to_bytes()), (n as u64, cap.clone()));
        assert_eq!(leaf.registration_root, vec![9u8; 96]);
        assert_eq!(s.get(4, b"old").unwrap(), None, "the whole value is gone");
        let stored = s.get_hash(4, b"old").unwrap().unwrap();
        assert_eq!(&stored.replica[..], &replica[..]);
        assert_eq!(
            s.read_nodes(4, b"old", &leaf, 1000..1030).unwrap(),
            &replica[1000 * NODE_BYTES..1030 * NODE_BYTES]
        );
        // A plain replica is not converted, and a leaf never stored is
        // found absent, then answered at once.
        s.put(4, b"plain", b"replica").unwrap();
        assert_eq!(s.get_hash_leaf(4, b"plain").unwrap(), None);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while s.try_get_hash_leaf(4, b"never", || Some(())).is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "the lookup never settled"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(s.try_get_hash_leaf(4, b"never", || Some(())).unwrap(), None);
        // Writing it ends the absence.
        let (late, late_cap) = hash_leaf(9, 6);
        s.put_hash(4, b"never", &late, &late_cap, &[3u8; 96])
            .unwrap();
        assert_eq!(
            s.try_get_hash_leaf(4, b"never", || Some(()))
                .unwrap()
                .unwrap()
                .n,
            9
        );
        assert_eq!(
            wait_for_background_work(std::time::Duration::from_secs(60)),
            0
        );
        assert_eq!(
            s.get(4, b"plain").unwrap().as_deref(),
            Some(&b"replica"[..])
        );
        let (held, peak) = replica_load_bytes();
        assert!(
            held >= replica.len() as u64,
            "the loaded replica is counted"
        );
        assert!(peak >= value.len() as u64, "and the whole value converted");
        drop(stored);
    }

    /// A leaf may be stored whole while it has no chunked record and the
    /// memtable holds its whole key or a table file spans it; a leaf stored
    /// nowhere does not count in a store without table files, so nothing is
    /// reserved to convert it.
    #[test]
    fn a_leaf_may_be_stored_whole_until_it_is_chunked() {
        let db = Arc::new(crate::RocksDb::open_in_memory().unwrap());
        let s = ReplicaStore::new(db.clone());
        let (replica, cap) = hash_leaf(9, 3);
        let whole = |leaf_id: &[u8]| s.may_be_stored_whole(4, leaf_id).unwrap();
        assert!(!whole(b"old"), "WHOLE-ABSENT: a leaf stored nowhere counts");
        let value = legacy_value(&replica, &cap, &[9u8; 96]);
        s.db.set(&replica_key(4, b"old"), &value).unwrap();
        assert!(whole(b"old"), "in the memtable");
        assert!(!whole(b"never"), "a leaf stored nowhere, beside it");
        db.inner().flush().unwrap();
        assert!(whole(b"old"), "in a table file");
        s.put_hash(4, b"new", &replica, &cap, &[9u8; 96]).unwrap();
        assert!(!whole(b"new"), "stored chunked");
        assert!(s.get_hash_leaf(4, b"old").unwrap().is_some());
        assert!(!whole(b"old"), "converted");
    }

    /// Checking a leaf stored nowhere does not read the whole replica that
    /// the next table file starts with: a seek of the leaf's key opens that
    /// file, though it does not span the key. Nor does the leaf count as
    /// stored whole for it, which would reserve a whole replica's memory.
    #[test]
    fn checking_an_absent_leaf_reads_no_whole_replica_after_it() {
        use rocksdb::perf::{PerfContext, PerfMetric, PerfStatsLevel};
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::RocksDb::open(dir.path()).unwrap());
        // What opening wrote, in a file of its own.
        db.inner().flush().unwrap();
        // More files than a store asks without looking at their key ranges.
        for i in 0..4u8 {
            db.inner().put([0x0C, 0x07, i], [i; 64]).unwrap();
            db.inner().flush().unwrap();
        }
        let s = ReplicaStore::new(db.clone());
        // Random, as a replica is: a table file holds it uncompressed.
        let mut x = 0x2545_F491u32;
        let replica: Vec<u8> = (0..2 << 20)
            .flat_map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x.to_le_bytes()
            })
            .collect();
        s.db.set(&replica_key(4, b"old"), &replica).unwrap();
        db.inner().flush().unwrap();
        let absent = replica_key(4, b"absent");
        let end = [&absent[..], &[0]].concat();
        assert!(
            !s.db.holds_file_of(&absent, &end, 0).unwrap(),
            "the control: a table file spans the leaf's key"
        );
        // Bytes of the blocks this thread reads from table files.
        let block_bytes = |read: &dyn Fn()| {
            quil_forest::store_io::with_perf_level(PerfStatsLevel::EnableCount, || {
                let mut context = PerfContext::default();
                context.reset();
                read();
                context.metric(PerfMetric::BlockReadByte)
            })
        };
        let read = block_bytes(&|| {
            s.may_be_stored_whole(4, b"absent").unwrap();
        });
        assert!(
            read < replica.len() as u64 / 2,
            "WHOLE-NEXT: checking a leaf stored nowhere read {read} bytes of blocks"
        );
        assert!(
            !s.may_be_stored_whole(4, b"absent").unwrap(),
            "WHOLE-BESIDE: a leaf stored nowhere counts for the whole replica after it"
        );
        let sought = block_bytes(&|| {
            assert_eq!(s.db.first_key_in(&absent, &end).unwrap(), None);
        });
        assert!(
            sought >= replica.len() as u64,
            "the control: a seek of the leaf's key read {sought} bytes of blocks"
        );
    }

    /// Bytes this process has read from files so far (`rchar`: page-cache hits
    /// included). The block cache cannot show a read of a block larger than one
    /// of its shards: such a block is read and dropped.
    fn bytes_read() -> u64 {
        std::fs::read_to_string("/proc/self/io")
            .ok()
            .and_then(|io| {
                io.lines()
                    .find_map(|line| line.strip_prefix("rchar: ")?.trim().parse().ok())
            })
            .expect("/proc/self/io")
    }

    /// File bytes a lookup of a key no store holds, sorting just before the
    /// replica keys, reads.
    fn read_beside(db: &crate::RocksDb) -> u64 {
        let before = bytes_read();
        assert!(db.inner().get([0x0C, 0x09, 1, 2, 3]).unwrap().is_none());
        bytes_read() - before
    }

    /// A converted leaf's whole value is compacted away, so lookups beside it
    /// stop reading it; until then they read all of it.
    #[test]
    fn a_converted_leaf_stops_being_read_by_lookups_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::RocksDb::open(dir.path()).unwrap());
        let s = ReplicaStore::new(db.clone());
        for i in 0..64u8 {
            db.inner().put([0x0C, 0x07, i], [i; 64]).unwrap();
        }
        // A whole value past the size a table file is cut at.
        let n = 5 * WHOLE_REPLICA_FILE_BYTES as usize / 4 / NODE_BYTES;
        // Random, as a replica is: a table file holds it uncompressed.
        let mut x = 0x2545_F491u32;
        let replica: Vec<u8> = (0..n * NODE_BYTES / 4)
            .flat_map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x.to_le_bytes()
            })
            .collect();
        let cap = vec![1u8; 64];
        s.db.set(
            &replica_key(9, b"old"),
            &legacy_value(&replica, &cap, &[2u8; 96]),
        )
        .unwrap();
        assert!(!s.records_beside_whole().unwrap(), "no table file holds it");
        db.inner().flush().unwrap();
        assert!(
            s.records_beside_whole().unwrap(),
            "BESIDE-WHOLE: its file, spanning the records' keys, is not noticed"
        );
        let whole = read_beside(&db);
        assert!(
            whole >= replica.len() as u64,
            "the control: a lookup beside a whole replica read {whole} bytes"
        );
        // The cap is no tree's, so the leaf record does not decode; the
        // conversion still runs and its compaction still starts.
        assert!(s.get_hash_leaf(9, b"old").is_err());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        loop {
            let read = read_beside(&db);
            if read < 1 << 20 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "a lookup beside the converted replica still read {read} bytes"
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        assert_eq!(s.get(9, b"old").unwrap(), None);
        assert!(!s.records_beside_whole().unwrap(), "compacted away");
    }

    /// Bytes of `db`'s live table files.
    fn table_bytes(db: &crate::RocksDb) -> u64 {
        let files = db.inner().live_files().unwrap();
        files.iter().map(|file| file.size as u64).sum()
    }

    /// Evicted epochs' chunks leave the table files: a range deletion only
    /// hid them, and nothing compacted the chunk range, so on a regular
    /// node they kept their space for days (about 10 GiB on one).
    #[test]
    fn eviction_compacts_the_evicted_chunks_away() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::RocksDb::open(dir.path()).unwrap());
        let s = ReplicaStore::new(db.clone());
        // Random, as a replica is: stored uncompressed.
        let mut x = 0x2545_F491u32;
        let mut replica = |nodes: usize| -> Vec<u8> {
            (0..nodes * NODE_BYTES / 4)
                .flat_map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x.to_le_bytes()
                })
                .collect()
        };
        let nodes = 128 * CHUNK_NODES as usize;
        let replica_bytes = (nodes * NODE_BYTES) as u64;
        for epoch in [3, 4, 6] {
            let value = replica(nodes);
            s.put_hash(epoch, b"leaf", &value, &[1u8; 64], &[2u8; 96])
                .unwrap();
        }
        db.inner().flush().unwrap();
        let before = table_bytes(&db);
        assert!(
            before >= 3 * replica_bytes,
            "the control: three replicas take {before} bytes"
        );
        s.evict_below_epoch(5).unwrap();
        assert_eq!(
            wait_for_background_work(std::time::Duration::from_secs(120)),
            0
        );
        let after = table_bytes(&db);
        assert!(
            after < before - 2 * replica_bytes + replica_bytes / 8,
            "the two evicted replicas still take space: {before} bytes before, {after} after"
        );
        assert!(
            s.db.get(&chunk_key(6, b"leaf", 0)).unwrap().is_some(),
            "the kept epoch's chunks stay"
        );
        assert!(s.db.get(&chunk_key(4, b"leaf", 0)).unwrap().is_none());
    }

    /// Random nodes, as a replica's are: `chunks` whole chunks of them,
    /// each word below the field's modulus.
    fn random_chunks(chunks: usize, seed: u32) -> Vec<u8> {
        let mut x = seed | 1;
        (0..chunks * CHUNK_BYTES as usize / 4)
            .flat_map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 2).to_le_bytes()
            })
            .collect()
    }

    /// The Merkle cap of `nodes`, as a stored replica's.
    fn cap_of(nodes: &[u8]) -> Vec<u8> {
        quil_crypto::storage_proof::MerkleTree::from_nodes(nodes)
            .unwrap()
            .cap(quil_crypto::storage_proof::CAP_HEIGHT)
            .to_bytes()
    }

    /// RocksDB's integer property `name` of `db`, summed over its column
    /// families.
    fn property(db: &crate::RocksDb, name: &str) -> u64 {
        db.inner().family_properties(name).into_iter().sum()
    }

    /// Bytes of `db`'s live blob files.
    fn blob_bytes(db: &crate::RocksDb) -> u64 {
        property(db, "rocksdb.live-blob-file-size")
    }

    /// Whether the leaf stored at `epoch` reads back as `nodes`.
    fn reads_back(s: &ReplicaStore, epoch: u64, nodes: &[u8]) -> bool {
        let Some(leaf) = s.get_hash_leaf(epoch, b"leaf").unwrap() else {
            return false;
        };
        s.read_nodes(epoch, b"leaf", &leaf, 0..leaf.n)
            .ok()
            .as_deref()
            == Some(nodes)
    }

    /// A worker's store keeps a new replica's chunks in blob files: their
    /// flush writes them once, and compactions through the levels move only
    /// their keys. In table files they were written again at each level,
    /// 64 GB a day on a regular node. The flush counts the blob files it
    /// wrote, so the node's epoch lines show what its workers wrote.
    #[test]
    fn a_worker_store_keeps_new_chunks_in_blob_files() {
        let dir = tempfile::tempdir().unwrap();
        let before = crate::write_stats::StoreClass::Workers.written();
        let db = Arc::new(
            crate::RocksDb::open_counted(dir.path(), crate::write_stats::StoreClass::Workers)
                .unwrap(),
        );
        let s = ReplicaStore::new(db.clone());
        let nodes = random_chunks(64, 7);
        let bytes = nodes.len() as u64;
        put_epoch(&s, &db, 3, &nodes, &cap_of(&nodes));
        let (blobs, tables) = (blob_bytes(&db), table_bytes(&db));
        eprintln!("REACH new-chunk blob_bytes={blobs} table_bytes={tables} chunk_bytes={bytes}");
        assert!(
            blobs >= bytes && tables < bytes / 16,
            "CHUNKS-INLINE: {bytes} bytes of chunks flushed, {blobs} in blob files, \
             {tables} in table files"
        );
        let wrote = crate::write_stats::StoreClass::Workers
            .written()
            .since(before);
        assert!(
            wrote.flush >= blobs,
            "BLOB-UNCOUNTED: the flush counted {wrote:?} for {blobs} bytes of blob files"
        );
        assert!(reads_back(&s, 3, &nodes), "NEW-CHUNK-UNREAD");
    }

    /// A worker's store keeps its write-ahead log within the memtables of
    /// one family while it writes chunks, and its default family a record
    /// now and then: a log file is deleted once every family has flushed
    /// what it holds, so the default family, seldom flushed, kept them all
    /// up to RocksDB's limit of four times both families' memtables (2 GiB
    /// at a node's 64 MiB, 32 MiB here). At memtables of 1 MiB, a budget of
    /// 4 MiB, the store writes 24 MiB of chunks; the log files are counted
    /// after each write once its flushes are done.
    #[test]
    fn a_worker_store_keeps_its_log_within_one_familys_memtables() {
        let dir = tempfile::tempdir().unwrap();
        let buffer = 1 << 20;
        let budget = 4 * buffer as u64;
        let db = crate::RocksDb::open_chunks_apart_with(dir.path(), buffer).unwrap();
        let nodes = random_chunks(1, 5);
        let chunks = (24 << 20) / CHUNK_BYTES as u32;
        let (mut peak, mut records) = (0, 0);
        for chunk in 0..chunks {
            if chunk % 64 == 0 {
                db.set(&leaf_key(3, &chunk.to_be_bytes()), b"record")
                    .unwrap();
                records += 1;
            }
            db.set(&chunk_key(3, b"leaf", chunk), &nodes).unwrap();
            wait_for_flushes(&db);
            peak = peak.max(log_bytes(dir.path()));
        }
        let wrote = u64::from(chunks) * CHUNK_BYTES;
        eprintln!(
            "REACH log peak_bytes={peak} budget={budget} chunk_bytes={wrote} records={records}"
        );
        assert!(
            peak <= budget + 2 * buffer as u64,
            "LOG-UNCAPPED: the log files took {peak} bytes for {wrote} bytes of chunks, \
             over the budget of {budget}"
        );
        assert_eq!(
            db.get(&chunk_key(3, b"leaf", chunks - 1)).unwrap(),
            Some(nodes),
            "LAST-CHUNK-UNREAD"
        );
    }

    /// Wait until `db` has no flush running or pending, and with it the
    /// deletion of the log files the flushes freed; fails once none ends
    /// for 30 s.
    fn wait_for_flushes(db: &crate::RocksDb) {
        let busy = || {
            property(db, "rocksdb.num-running-flushes")
                + property(db, "rocksdb.mem-table-flush-pending")
                + property(db, "rocksdb.num-immutable-mem-table")
        };
        let (mut last, mut since) = (busy(), Instant::now());
        while last > 0 {
            std::thread::sleep(Duration::from_millis(1));
            let now = busy();
            if now != last {
                (last, since) = (now, Instant::now());
            }
            assert!(
                since.elapsed() < Duration::from_secs(30),
                "FLUSH-STUCK: {last} flushes and memtables waiting for 30 s"
            );
        }
    }

    /// Bytes of the write-ahead log files in the store at `path`.
    fn log_bytes(path: &std::path::Path) -> u64 {
        std::fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "log"))
            .map(|entry| entry.metadata().map_or(0, |meta| meta.len()))
            .sum()
    }

    /// An eviction in a worker's store frees the blob space of its dead
    /// chunks: its compaction deletes a blob file holding only dead chunks,
    /// and counts those of one still holding live ones as its garbage,
    /// left for blob garbage collection. Neither it nor the next eviction
    /// compacts again for that garbage: 10 dead chunks beside 54 kept are
    /// under a quarter of them, 20 (counted again as dead chunks) over it.
    #[test]
    fn an_eviction_frees_blob_space_and_counts_the_garbage_left() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting_over(Arc::new(
            crate::RocksDb::open_counted(dir.path(), crate::write_stats::StoreClass::Workers)
                .unwrap(),
        ));
        let chunk = CHUNK_BYTES as usize;
        // A leaf no later epoch stores: its chunks all die, in a blob file
        // of their own.
        let gone = random_chunks(64, 3);
        s.put_hash(3, b"gone", &gone, &cap_of(&gone), &[3u8; 96])
            .unwrap();
        db.inner().flush().unwrap();
        // A leaf whose next epoch changes 10 of its 64 chunks: those 10
        // die, the other 54 stay read from epoch 4.
        let old = random_chunks(64, 4);
        put_epoch(&s, &db, 4, &old, &cap_of(&old));
        let mut new = old.clone();
        new[..10 * chunk].copy_from_slice(&random_chunks(10, 6));
        put_epoch(&s, &db, 6, &new, &cap_of(&new));
        let before = blob_bytes(&db);
        eprintln!("REACH evicting blob_bytes={before}");
        assert!(
            before >= (64 + 64 + 10) * CHUNK_BYTES,
            "CHUNKS-INLINE: {before} bytes in blob files before the eviction"
        );
        let compactions = evict_counted(&s, 5, &counts);
        let after = blob_bytes(&db);
        let garbage = property(&db, "rocksdb.live-blob-file-garbage-size");
        eprintln!(
            "evicted compactions={compactions} blob_before={before} blob_after={after} \
             garbage={garbage}"
        );
        assert!(
            after + 64 * CHUNK_BYTES <= before,
            "BLOB-NOT-FREED: the dead leaf's {} bytes of chunks still in blob files: {before} \
             bytes before the eviction, {after} after",
            64 * CHUNK_BYTES
        );
        assert_eq!(
            compactions, 1,
            "GARBAGE-RECOMPACTED: the eviction below 5 collected the blob files for 10 dead \
             chunks beside 54 kept"
        );
        assert!(
            garbage >= 10 * CHUNK_BYTES,
            "GARBAGE-UNCOUNTED: 10 dead chunks beside live ones, {garbage} bytes of blob garbage"
        );
        // Nothing more dies below epoch 6: epoch 6 reads the rest of 4's.
        let again = evict_counted(&s, 6, &counts);
        eprintln!("evicted again compactions={again}");
        assert_eq!(
            again, compactions,
            "GARBAGE-RECOMPACTED: the eviction below 6 compacted for the blob garbage the one \
             below 5 counted"
        );
        assert!(reads_back(&s, 6, &new), "KEPT-UNREAD");
    }

    /// An eviction whose dead chunks reach a quarter of the kept chunks'
    /// bytes, nearly all of them beside live ones in blob files, collects
    /// those blob files: blob garbage collection otherwise rewrote only the
    /// oldest quarter of them, and the dead chunks in the others kept their
    /// space. The rewrite counts as the store's compaction writes.
    #[test]
    fn an_eviction_collects_blob_garbage_past_a_quarter_of_the_kept() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting_over(Arc::new(
            crate::RocksDb::open_counted(dir.path(), crate::write_stats::StoreClass::Workers)
                .unwrap(),
        ));
        let chunk = CHUNK_BYTES as usize;
        // Epoch 4 changes 20 of epoch 3's 64 chunks, epoch 5 16 of those
        // again: below 5 die 20 chunks of 3's blob file and 16 of 4's, each
        // beside chunks epoch 5 reads (44 and 4).
        let e3 = random_chunks(64, 11);
        put_epoch(&s, &db, 3, &e3, &cap_of(&e3));
        let mut e4 = e3.clone();
        e4[..20 * chunk].copy_from_slice(&random_chunks(20, 12));
        put_epoch(&s, &db, 4, &e4, &cap_of(&e4));
        let mut e5 = e4.clone();
        e5[..16 * chunk].copy_from_slice(&random_chunks(16, 13));
        put_epoch(&s, &db, 5, &e5, &cap_of(&e5));
        let before = crate::write_stats::StoreClass::Workers.written();
        let compactions = evict_counted(&s, 5, &counts);
        let wrote = crate::write_stats::StoreClass::Workers
            .written()
            .since(before);
        let garbage = property(&db, "rocksdb.live-blob-file-garbage-size");
        let blobs = blob_bytes(&db);
        eprintln!(
            "REACH collect compactions={compactions} garbage={garbage} blob_bytes={blobs} \
             wrote={wrote:?}"
        );
        assert!(
            compactions == 2 && garbage < CHUNK_BYTES,
            "GARBAGE-LEFT: 36 dead chunks beside 48 kept in blob files; {compactions} \
             compactions left {garbage} bytes of blob garbage, {blobs} bytes of blob files"
        );
        assert!(
            wrote.compaction >= 48 * CHUNK_BYTES,
            "GC-UNCOUNTED: collecting the blob files rewrote 48 kept chunks, the compactions \
             counted {wrote:?}"
        );
        assert!(reads_back(&s, 5, &e5), "KEPT-UNREAD");
    }

    /// A leaf of 100 chunks whose changes sweep across it, each epoch
    /// changing again the chunks the last one changed and 4 more, each
    /// evicted as the next is stored: the worker's blob files never hold
    /// more than the live chunks' bytes and a quarter, and an epoch's.
    /// Each epoch's blob file dies whole at the next eviction, so the store
    /// keeps two or three blob files: too few for automatic garbage
    /// collection, which takes only the oldest of every four, so only the
    /// eviction's collection frees the dead chunks of the first. It
    /// reports what the compactions wrote per byte of chunks evicted.
    #[test]
    fn blob_files_stay_within_a_quarter_of_the_live_chunks_through_churn() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting_over(Arc::new(
            crate::RocksDb::open_counted(dir.path(), crate::write_stats::StoreClass::Workers)
                .unwrap(),
        ));
        let chunk = CHUNK_BYTES as usize;
        let (live, churn) = (100u64, 4u64);
        let mut nodes = random_chunks(live as usize, 21);
        put_epoch(&s, &db, 1, &nodes, &cap_of(&nodes));
        let bound = live * CHUNK_BYTES * 5 / 4 + churn * CHUNK_BYTES;
        let before = crate::write_stats::StoreClass::Workers.written();
        let (mut most, mut evicted) = (0, 0);
        for epoch in 2..17u64 {
            let changed = (epoch - 1) * churn;
            let at = changed as usize * chunk;
            nodes[..at].copy_from_slice(&random_chunks(changed as usize, (epoch as u32) << 8));
            put_epoch(&s, &db, epoch, &nodes, &cap_of(&nodes));
            evict_counted(&s, epoch, &counts);
            evicted += changed * CHUNK_BYTES;
            let blobs = blob_bytes(&db);
            most = most.max(blobs);
            assert!(
                blobs <= bound,
                "GARBAGE-LEFT: at epoch {epoch} {blobs} bytes of blob files for {} bytes of \
                 live chunks, at most {bound}; garbage {}, {} blob files",
                live * CHUNK_BYTES,
                property(&db, "rocksdb.live-blob-file-garbage-size"),
                property(&db, "rocksdb.num-blob-files")
            );
        }
        let wrote = crate::write_stats::StoreClass::Workers
            .written()
            .since(before);
        let (compactions, collected) = (
            counts.evicted.load(Ordering::SeqCst),
            counts.collected.load(Ordering::SeqCst),
        );
        eprintln!(
            "REACH blob-space most={most} bound={bound} compactions={compactions} \
             collected={collected} evicted={evicted} compaction_written={} \
             written_per_evicted={:.2}",
            wrote.compaction,
            wrote.compaction as f64 / evicted as f64
        );
        assert!(
            collected > 0,
            "GARBAGE-LEFT: no eviction collected the blob files; {compactions} compactions"
        );
        assert!(reads_back(&s, 16, &nodes), "KEPT-UNREAD");
    }

    /// Large values a worker's store keeps beside its chunks (vertices of
    /// up to megabytes) stay out of the chunks' blob files, so an eviction
    /// counts none of them as dead chunks: values of a quarter of the kept
    /// chunks, with no chunk dead since the last eviction, start no
    /// compaction. In blob files shared with the chunks, they read as dead
    /// chunks, and an eviction compacted and collected the blob files at
    /// once, rewriting every kept chunk to free nothing.
    #[test]
    fn values_beside_the_chunks_start_no_collection_of_the_blob_files() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting_over(Arc::new(
            crate::RocksDb::open_counted(dir.path(), crate::write_stats::StoreClass::Workers)
                .unwrap(),
        ));
        let chunk = CHUNK_BYTES as usize;
        let mut nodes = random_chunks(64, 31);
        put_epoch(&s, &db, 1, &nodes, &cap_of(&nodes));
        // 4 of 64 chunks die: too few to compact for.
        nodes[..4 * chunk].copy_from_slice(&random_chunks(4, 32));
        put_epoch(&s, &db, 2, &nodes, &cap_of(&nodes));
        evict_counted(&s, 2, &counts);
        put_epoch(&s, &db, 3, &nodes, &cap_of(&nodes));
        let (evicted, collected) = (
            counts.evicted.load(Ordering::SeqCst),
            counts.collected.load(Ordering::SeqCst),
        );
        let blobs = blob_bytes(&db);
        // Values beside the chunks, each as large as a chunk: 20 of them,
        // over a quarter of the 64 kept.
        for value in 0..20u8 {
            db.set(
                &[0x0C, 0x09, value],
                &random_chunks(1, 40 + u32::from(value)),
            )
            .unwrap();
        }
        db.inner().flush().unwrap();
        evict_counted(&s, 3, &counts);
        let (evicted_after, collected_after) = (
            counts.evicted.load(Ordering::SeqCst),
            counts.collected.load(Ordering::SeqCst),
        );
        let blobs_after = blob_bytes(&db);
        eprintln!(
            "REACH values-beside compactions={evicted}->{evicted_after} \
             collected={collected}->{collected_after} blob_bytes={blobs}->{blobs_after}"
        );
        assert!(
            collected_after == collected && evicted_after == evicted,
            "VALUES-COLLECTED: values beside the chunks started {} compactions, {} collecting \
             the blob files",
            evicted_after - evicted,
            collected_after - collected
        );
        assert!(
            blobs_after < blobs + CHUNK_BYTES,
            "VALUES-IN-BLOBS: the chunks' blob files grew from {blobs} to {blobs_after} bytes"
        );
        assert!(reads_back(&s, 3, &nodes), "KEPT-UNREAD");
    }

    /// The eviction's KPI: compactions write at most a bounded number of
    /// bytes per byte of chunks evicted. A leaf stored far ahead shares the
    /// first epoch's blob file, most of its keys in table files of their
    /// own (as past the evicted range's table files on a node, emulated
    /// with small table files), so a collection of the evicted range leaves
    /// garbage in that blob file: no compaction of the range reads those
    /// keys, and the garbage stays under a quarter of the file, short of
    /// RocksDB's forced collection. Counted again at each eviction, that
    /// garbage started a collection at every one, rewriting every kept
    /// chunk to free nothing; the last collection's residual garbage leaves
    /// it out, so only new dead chunks start one.
    #[test]
    fn compactions_write_a_bounded_share_per_byte_evicted_beside_garbage_none_frees() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting_over(Arc::new(
            crate::RocksDb::open_counted(dir.path(), crate::write_stats::StoreClass::Workers)
                .unwrap(),
        ));
        let inner = db.inner();
        let family = inner.cf_handle(quil_forest::REPLICA_CHUNKS_FAMILY).unwrap();
        inner
            .set_options_cf(family, &[("target_file_size_base", "512")])
            .unwrap();
        let chunk = CHUNK_BYTES as usize;
        let far = random_chunks(1024, 50);
        s.put_hash(1000, b"leaf", &far, &cap_of(&far), &[0xEEu8; 96])
            .unwrap();
        let mut nodes = random_chunks(64, 51);
        put_epoch(&s, &db, 1, &nodes, &cap_of(&nodes));
        // The keys out of the flush's one table file, into small ones (a
        // rewrite: a move keeps the file whole); the values stay in their
        // one blob file, too few to collect.
        let mut compact = rocksdb::CompactOptions::default();
        compact.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::Force);
        inner
            .compact_range_cf_opt::<&[u8], &[u8]>(family, None, None, &compact)
            .unwrap();
        let before = crate::write_stats::StoreClass::Workers.written();
        let mut evicted = 0;
        for epoch in 2..15u64 {
            // 24 chunks change at first, enough to collect for, then 8 of
            // them each epoch, too few.
            let churn = if epoch == 2 { 24 } else { 8 };
            nodes[..churn * chunk].copy_from_slice(&random_chunks(churn, (epoch as u32) << 8));
            put_epoch(&s, &db, epoch, &nodes, &cap_of(&nodes));
            evict_counted(&s, epoch, &counts);
            evicted += churn as u64 * CHUNK_BYTES;
        }
        let wrote = crate::write_stats::StoreClass::Workers
            .written()
            .since(before);
        let per_evicted = wrote.compaction as f64 / evicted as f64;
        let (compactions, collected) = (
            counts.evicted.load(Ordering::SeqCst),
            counts.collected.load(Ordering::SeqCst),
        );
        eprintln!(
            "REACH write-share compactions={compactions} collected={collected} \
             evicted={evicted} compaction_written={} written_per_evicted={per_evicted:.2} \
             blob_bytes={} garbage={} blob_files={}",
            wrote.compaction,
            blob_bytes(&db),
            property(&db, "rocksdb.live-blob-file-garbage-size"),
            property(&db, "rocksdb.num-blob-files")
        );
        assert!(
            per_evicted <= WRITTEN_PER_EVICTED,
            "WRITES-PER-EVICTED: compactions wrote {per_evicted:.2} bytes per byte evicted, at \
             most {WRITTEN_PER_EVICTED}; {compactions} compactions, {collected} collecting"
        );
        assert!(
            reads_back(&s, 14, &nodes) && reads_back(&s, 1000, &far),
            "KEPT-UNREAD"
        );
    }

    /// The bound of
    /// [`compactions_write_a_bounded_share_per_byte_evicted_beside_garbage_none_frees`]:
    /// twice the 1.48 it measured, against 18.49 with that garbage counted
    /// again at each eviction.
    const WRITTEN_PER_EVICTED: f64 = 3.0;

    /// The replica chunks' keys left in `dir`'s default column family.
    fn chunks_left_in_default(dir: &std::path::Path) -> usize {
        let families = rocksdb::DB::list_cf(&rocksdb::Options::default(), dir).unwrap();
        let db =
            rocksdb::DB::open_cf_for_read_only(&rocksdb::Options::default(), dir, families, false)
                .unwrap();
        let (start, end) = CHUNK_KEYS;
        let from = rocksdb::IteratorMode::From(start, rocksdb::Direction::Forward);
        db.iterator(from)
            .map(|item| item.unwrap().0)
            .take_while(|key| &key[..] < end)
            .count()
    }

    /// A worker's store written before its chunks had a column family of
    /// their own (in table files, as every build before blob files wrote
    /// them) opens with them moved into theirs, in blob files, and reads
    /// them back; the default family keeps none of them, its moved keys
    /// compacted away. A move cut short resumes at the next open, each
    /// chunk in one family: one chunk moved by hand before. A build without
    /// the family does not open the store: RocksDB refuses one whose
    /// families it does not all open.
    #[test]
    fn an_old_worker_store_moves_its_chunks_into_their_family() {
        let dir = tempfile::tempdir().unwrap();
        let chunk = CHUNK_BYTES as usize;
        let old = random_chunks(64, 4);
        let mut new = old.clone();
        new[..16 * chunk].copy_from_slice(&random_chunks(16, 6));
        let bytes = (64 + 16) * CHUNK_BYTES;
        // Written as the build before wrote it: chunks in table files.
        {
            let db = Arc::new(crate::RocksDb::open(dir.path()).unwrap());
            let s = ReplicaStore::new(db.clone());
            put_epoch(&s, &db, 4, &old, &cap_of(&old));
            put_epoch(&s, &db, 6, &new, &cap_of(&new));
            assert_eq!(blob_bytes(&db), 0, "the control: no blob files before");
        }
        // 80 chunks and the empty value witnessing that the second epoch's
        // leaf reads the first's chunks ([`RUNS_WITNESS`]).
        let written = chunks_left_in_default(dir.path());
        assert_eq!(written, 81, "the control: 80 chunks and a witness");
        // A move cut short after one chunk.
        {
            let mut opts = rocksdb::Options::default();
            opts.create_missing_column_families(true);
            let families = [
                rocksdb::DEFAULT_COLUMN_FAMILY_NAME,
                quil_forest::REPLICA_CHUNKS_FAMILY,
            ];
            let db = rocksdb::DB::open_cf(&opts, dir.path(), families).unwrap();
            let family = db.cf_handle(quil_forest::REPLICA_CHUNKS_FAMILY).unwrap();
            let from = rocksdb::IteratorMode::From(CHUNK_KEYS.0, rocksdb::Direction::Forward);
            let (key, value) = db.iterator(from).next().unwrap().unwrap();
            let mut batch = rocksdb::WriteBatch::default();
            batch.put_cf(family, &key, &value);
            batch.delete(&key);
            db.write(batch).unwrap();
        }
        {
            let db = Arc::new(
                crate::RocksDb::open_counted(dir.path(), crate::write_stats::StoreClass::Workers)
                    .unwrap(),
            );
            let s = ReplicaStore::new(db.clone());
            let (blobs, tables) = (blob_bytes(&db), table_bytes(&db));
            eprintln!("REACH moved blob_bytes={blobs} table_bytes={tables} chunk_bytes={bytes}");
            assert!(
                reads_back(&s, 4, &old) && reads_back(&s, 6, &new),
                "MOVED-UNREAD"
            );
            assert!(
                blobs >= bytes - CHUNK_BYTES && tables < bytes / 16,
                "CHUNKS-INLINE: {bytes} bytes of chunks moved, {blobs} in blob files, \
                 {tables} in table files"
            );
        }
        let left = chunks_left_in_default(dir.path());
        assert_eq!(left, 0, "MOVE-LEFT: {left} chunks in the default family");
        // Reopened, a store with none to move reads them as before.
        {
            let db = Arc::new(
                crate::RocksDb::open_counted(dir.path(), crate::write_stats::StoreClass::Workers)
                    .unwrap(),
            );
            let s = ReplicaStore::new(db.clone());
            assert!(
                reads_back(&s, 4, &old) && reads_back(&s, 6, &new),
                "REOPENED-UNREAD"
            );
        }
        let before = rocksdb::DB::open(&rocksdb::Options::default(), dir.path());
        assert!(
            before.is_err(),
            "ROLLBACK-OPENED: a build without the family opened the store"
        );
    }

    /// What a [`CountingCompactions`] counts.
    #[derive(Default)]
    struct Counts {
        /// Compactions of evicted chunks ([`compact_evicted`]).
        evicted: AtomicU64,
        /// Of those, the ones collecting the blob files too.
        collected: AtomicU64,
        /// Range deletions of chunks.
        chunk_ranges: AtomicU64,
        /// Where each range deletion of chunks starts.
        chunk_range_starts: Mutex<Vec<Vec<u8>>>,
        /// The bounds of each iterator opened.
        iterated: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    }

    /// A store on disk counting the compactions of evicted chunks it ran,
    /// and its range deletions of chunks, on a filesystem reading `space`
    /// (none: the store's own disk is never read).
    struct CountingCompactions {
        inner: Arc<crate::RocksDb>,
        counts: Arc<Counts>,
        space: Option<DiskSpace>,
    }

    impl KvDb for CountingCompactions {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            self.inner.get(key)
        }
        fn get_with(&self, key: &[u8], read: &mut dyn FnMut(&[u8])) -> Result<bool> {
            self.inner.get_with(key, read)
        }
        fn set(&self, key: &[u8], value: &[u8]) -> Result<()> {
            self.inner.set(key, value)
        }
        fn delete(&self, key: &[u8]) -> Result<()> {
            self.inner.delete(key)
        }
        fn new_batch(&self, indexed: bool) -> Result<Box<dyn quil_types::store::Transaction>> {
            self.inner.new_batch(indexed)
        }
        fn new_iter(
            &self,
            lower: &[u8],
            upper: &[u8],
        ) -> Result<Box<dyn quil_types::store::Iterator>> {
            self.counts
                .iterated
                .lock()
                .unwrap()
                .push((lower.to_vec(), upper.to_vec()));
            self.inner.new_iter(lower, upper)
        }
        fn compact(&self, start: &[u8], end: &[u8], parallelize: bool) -> Result<()> {
            self.inner.compact(start, end, parallelize)
        }
        fn compact_reclaiming(
            &self,
            start: &[u8],
            end: &[u8],
            min_file_bytes: u64,
        ) -> Result<bool> {
            let ran = self.inner.compact_reclaiming(start, end, min_file_bytes)?;
            if ran && start == meta_key(HASH_NODES, 0, &[]).as_slice() {
                self.counts.evicted.fetch_add(1, Ordering::SeqCst);
            }
            Ok(ran)
        }
        fn compact_collecting_blobs(&self, start: &[u8], end: &[u8]) -> Result<bool> {
            let ran = self.inner.compact_collecting_blobs(start, end)?;
            if ran && start == meta_key(HASH_NODES, 0, &[]).as_slice() {
                self.counts.evicted.fetch_add(1, Ordering::SeqCst);
                self.counts.collected.fetch_add(1, Ordering::SeqCst);
            }
            Ok(ran)
        }
        fn holds_file_of(&self, start: &[u8], end: &[u8], min_file_bytes: u64) -> Result<bool> {
            self.inner.holds_file_of(start, end, min_file_bytes)
        }
        fn live_file_bytes(&self, range: Option<(&[u8], &[u8])>) -> Result<u64> {
            self.inner.live_file_bytes(range)
        }
        fn blob_file_bytes(&self) -> Result<Option<BlobFileBytes>> {
            self.inner.blob_file_bytes()
        }
        fn store_file_bytes(&self) -> Result<u64> {
            self.inner.store_file_bytes()
        }
        fn compact_all(&self) -> Result<()> {
            self.inner.compact_all()
        }
        fn sync_wal(&self) -> Result<()> {
            self.inner.sync_wal()
        }
        fn close(&self) -> Result<()> {
            self.inner.close()
        }
        fn disk_space(&self) -> Option<DiskSpace> {
            self.space
        }
        fn delete_range(&self, start: &[u8], end: &[u8]) -> Result<()> {
            if start.starts_with(&[STORAGE_REPLICA, META, HASH_NODES]) {
                self.counts.chunk_ranges.fetch_add(1, Ordering::SeqCst);
                self.counts
                    .chunk_range_starts
                    .lock()
                    .unwrap()
                    .push(start.to_vec());
            }
            self.inner.delete_range(start, end)
        }
    }

    /// A replica store over a [`CountingCompactions`] over `inner`, the
    /// store under it, and its counts.
    fn counting_over(
        inner: Arc<crate::RocksDb>,
    ) -> (ReplicaStore, Arc<crate::RocksDb>, Arc<Counts>) {
        counting_on(inner, None)
    }

    /// [`counting_over`], its filesystem reading `space`.
    fn counting_on(
        inner: Arc<crate::RocksDb>,
        space: Option<DiskSpace>,
    ) -> (ReplicaStore, Arc<crate::RocksDb>, Arc<Counts>) {
        let counts = Arc::new(Counts::default());
        let db = CountingCompactions {
            inner: inner.clone(),
            counts: counts.clone(),
            space,
        };
        (ReplicaStore::new(Arc::new(db)), inner, counts)
    }

    /// [`counting_over`] a store in `dir`.
    fn counting(dir: &std::path::Path) -> (ReplicaStore, Arc<crate::RocksDb>, Arc<Counts>) {
        counting_over(Arc::new(crate::RocksDb::open(dir).unwrap()))
    }

    /// Store `nodes` as the leaf at `epoch`, for the next epoch to read
    /// its unchanged chunks from, and write its table file.
    fn put_epoch(s: &ReplicaStore, db: &crate::RocksDb, epoch: u64, nodes: &[u8], cap: &[u8]) {
        s.put_hash(epoch, b"leaf", nodes, cap, &[epoch as u8; 96])
            .unwrap();
        s.note_snapshot(epoch, b"leaf", &[epoch as u8; 32]).unwrap();
        db.inner().flush().unwrap();
    }

    /// Evict below `keep_from` and wait for what it starts: how many
    /// compactions of evicted chunks have run since the store opened.
    fn evict_counted(s: &ReplicaStore, keep_from: u64, counts: &Counts) -> u64 {
        s.evict_below_epoch(keep_from).unwrap();
        assert_eq!(
            wait_for_background_work(std::time::Duration::from_secs(120)),
            0
        );
        counts.evicted.load(Ordering::SeqCst)
    }

    /// An eviction whose range is nearly all chunks a live leaf still
    /// reads leaves it uncompacted: compacting it at every epoch wrote
    /// them all again for little space, about 1/s bytes per byte freed
    /// when a share s of the chunks changes per epoch (25 at 4%).
    #[test]
    fn an_eviction_with_little_to_free_leaves_its_range_uncompacted() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting(dir.path());
        let c = CHUNK_NODES as usize;
        let (e3, cap3) = hash_leaf(64 * c, 41);
        put_epoch(&s, &db, 3, &e3, &cap3);
        // One chunk of 64 changed: 63 kept, one dead.
        let (e4, cap4) = changed(&e3, &[5 * c + 3]);
        put_epoch(&s, &db, 4, &e4, &cap4);
        let compactions = evict_counted(&s, 4, &counts);
        assert_eq!(
            compactions, 0,
            "EVICT-SKIP: an eviction freeing one chunk of 64 compacted its range, writing the \
             63 kept chunks again"
        );
        let read = s.get_hash(4, b"leaf").unwrap().unwrap();
        assert!(read.replica[..] == e4[..], "the live leaf reads as written");
    }

    /// A store on a filesystem of 1 TiB with `free_gib` GiB free, holding
    /// a leaf of 64 chunks at epoch 3 and at epoch 4 eight of them changed;
    /// the compactions an eviction below 4 runs. Eight dead chunks of 56
    /// kept lie between the low-disk share (1/16) and the garbage share
    /// (1/4).
    fn evict_eight_dead_chunks_with_free(free_gib: u64) -> u64 {
        let dir = tempfile::tempdir().unwrap();
        let space = DiskSpace {
            total_bytes: 1 << 40,
            free_bytes: free_gib << 30,
        };
        let (s, db, counts) = counting_on(
            Arc::new(crate::RocksDb::open(dir.path()).unwrap()),
            Some(space),
        );
        let c = CHUNK_NODES as usize;
        let (e3, cap3) = hash_leaf(64 * c, 59);
        put_epoch(&s, &db, 3, &e3, &cap3);
        let nodes: Vec<usize> = (0..8).map(|k| k * 8 * c + 4).collect();
        let (e4, cap4) = changed(&e3, &nodes);
        put_epoch(&s, &db, 4, &e4, &cap4);
        let compactions = evict_counted(&s, 4, &counts);
        let read = s.get_hash(4, b"leaf").unwrap().unwrap();
        assert!(read.replica[..] == e4[..], "the live leaf reads as written");
        compactions
    }

    /// An eviction with too little to free for the garbage share compacts
    /// its range at once while its filesystem's free space is below the
    /// labels' floor (102.4 GiB of 1 TiB): labels no longer make room
    /// there, and deferring left the dead chunks of several epochs,
    /// gigabytes each on a large node.
    #[test]
    fn an_eviction_with_little_to_free_compacts_its_range_when_disk_runs_short() {
        // 1 TiB: floor 102.4 GiB; 100 GiB free.
        let compactions = evict_eight_dead_chunks_with_free(100);
        assert_eq!(
            compactions, 1,
            "EVICT-LOW-DISK: an eviction freeing 8 chunks of 64 with 100 GiB of 1 TiB free \
             ran {compactions} compactions of its range"
        );
    }

    /// Above the labels' floor, inside the band labels keep a node in by
    /// design, an eviction with too little to free for the garbage share
    /// still leaves its range uncompacted: labels label ahead into the
    /// space a compaction frees, so compacting there undid the deferral at
    /// every eviction.
    #[test]
    fn an_eviction_with_little_to_free_defers_inside_the_labels_band() {
        // 1 TiB: floor 102.4 GiB, band up to 128 GiB; 110 GiB free.
        let compactions = evict_eight_dead_chunks_with_free(110);
        assert_eq!(
            compactions, 0,
            "EVICT-IN-BAND: an eviction freeing 8 chunks of 64 with 110 GiB of 1 TiB free \
             compacted its range, writing the 56 kept chunks again"
        );
    }

    /// The decision for a range keeping 16 GiB with `garbage` bytes past
    /// them, first evicted below epoch 4, on a 1 TiB filesystem with `free`
    /// bytes free: below the garbage share (4 GiB) and the eight epochs.
    fn decide_on_tib(garbage: u64, free: u64) -> Option<&'static str> {
        let kept = 16u64 << 30;
        let space = DiskSpace {
            total_bytes: 1 << 40,
            free_bytes: free,
        };
        evicted_compaction(kept + garbage, kept, None, 4, Some(space), 0, None).reason
    }

    /// The decision for a range of 1 MiB of keys keeping 16 GiB of chunks
    /// in blob files beside `garbage` bytes of blob garbage, first evicted
    /// below epoch 4, the filesystem unread: what it compacts for and the
    /// bytes it collects at.
    fn decide_blobs(garbage: u64) -> (Option<&'static str>, Option<u64>) {
        let kept = 16u64 << 30;
        let blobs = BlobFileBytes {
            live: kept + garbage,
            garbage,
        };
        let decided = evicted_compaction(1 << 20, kept, None, 4, None, 0, Some(blobs));
        (decided.reason, decided.collect_at)
    }

    /// Blob garbage alone reaching a quarter of the kept chunks compacts
    /// the range and collects its blob files: only that frees it.
    #[test]
    fn blob_garbage_at_a_quarter_of_the_kept_collects_the_blob_files() {
        let at = (16u64 << 30) / EVICTED_GARBAGE_SHARE;
        assert_eq!(
            decide_blobs(at),
            (Some("garbage"), Some(at)),
            "GARBAGE-UNSEEN: {at} bytes of blob garbage for 16 GiB kept"
        );
    }

    /// A byte less blob garbage than a quarter of the kept chunks leaves
    /// the range as it is: collecting writes every kept chunk again.
    #[test]
    fn blob_garbage_under_a_quarter_of_the_kept_leaves_the_blob_files() {
        let at = (16u64 << 30) / EVICTED_GARBAGE_SHARE;
        assert_eq!(
            decide_blobs(at - 1),
            (None, None),
            "GARBAGE-COMPACTED-EARLY: {} bytes of blob garbage for 16 GiB kept",
            at - 1
        );
    }

    /// Blob garbage alone starts the low-disk compaction, which collects
    /// the blob files: dead chunks in blob files still holding live ones
    /// take space no compaction of keys frees, and they counted nowhere.
    #[test]
    fn blob_garbage_alone_compacts_on_low_disk() {
        let kept = 16u64 << 30;
        let floor = quil_forest::storage_health::disk_floor(1 << 40);
        let decide = |free: u64| {
            let space = DiskSpace {
                total_bytes: 1 << 40,
                free_bytes: free,
            };
            // Keys alone in the range's table files, 2 GiB of garbage
            // beside the kept chunks in blob files, nothing else dead.
            let blobs = BlobFileBytes {
                live: kept + (2 << 30),
                garbage: 2 << 30,
            };
            let decided = evicted_compaction(1 << 20, kept, None, 4, Some(space), 0, Some(blobs));
            (decided.reason, decided.collect_at)
        };
        assert_eq!(
            decide(floor - 1),
            (Some("low disk"), Some(kept / EVICTED_LOW_DISK_SHARE)),
            "GARBAGE-UNSEEN: 2 GiB of blob garbage for 16 GiB kept below the floor"
        );
        assert_eq!(
            decide(floor),
            (None, None),
            "GARBAGE-COMPACTED: 2 GiB of blob garbage for 16 GiB kept at the floor"
        );
    }

    /// The low-disk trigger starts strictly below the labels' floor: at
    /// the floor labels still release themselves to make room.
    #[test]
    fn low_disk_compaction_starts_just_below_the_labels_floor() {
        let floor = quil_forest::storage_health::disk_floor(1 << 40);
        let garbage = 1 << 30;
        assert_eq!(
            decide_on_tib(garbage, floor - 1),
            Some("low disk"),
            "EVICT-BELOW-FLOOR: 1 GiB to free for 16 GiB kept one byte below the floor"
        );
        assert_eq!(
            decide_on_tib(garbage, floor),
            None,
            "EVICT-AT-FLOOR: 1 GiB to free for 16 GiB kept with free space at the floor \
             compacted"
        );
    }

    /// Between the labels' floor and the top of their release band, where
    /// labels keep a node by design, the low-disk trigger stays off.
    #[test]
    fn low_disk_compaction_leaves_the_labels_band_alone() {
        let floor = quil_forest::storage_health::disk_floor(1 << 40);
        let band = quil_forest::storage_health::release_band(floor);
        for free in [floor + 1, floor + band / 2, floor + band - 1] {
            assert_eq!(
                decide_on_tib(1 << 30, free),
                None,
                "EVICT-IN-BAND-EDGE: 1 GiB to free for 16 GiB kept with {free} bytes free, \
                 inside the labels' band from {floor}, compacted"
            );
        }
    }

    /// Below the labels' floor an eviction compacts only once the bytes it
    /// can free reach 1/16 of those it keeps (1 GiB of 16): never for an
    /// estimate's noise, nor for nothing.
    #[test]
    fn low_disk_compaction_needs_a_sixteenth_of_the_kept_chunks_to_free() {
        let free = quil_forest::storage_health::disk_floor(1 << 40) - 1;
        assert_eq!(
            decide_on_tib(0, free),
            None,
            "EVICT-NOTHING-TO-FREE: nothing to free below the floor compacted"
        );
        assert_eq!(
            decide_on_tib((1 << 30) - 1, free),
            None,
            "EVICT-SIXTEENTH: a byte under 1 GiB to free for 16 GiB kept below the floor \
             compacted"
        );
        assert_eq!(
            decide_on_tib(1 << 30, free),
            Some("low disk"),
            "EVICT-SIXTEENTH: 1 GiB to free for 16 GiB kept below the floor"
        );
    }

    /// An eviction freeing at least a quarter of what its range keeps
    /// compacts it, and the dead chunks' space returns.
    #[test]
    fn an_eviction_freeing_a_quarter_of_its_kept_chunks_compacts_its_range() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting(dir.path());
        let c = CHUNK_NODES as usize;
        let chunk = (CHUNK_NODES as usize * NODE_BYTES) as u64;
        let (e3, cap3) = hash_leaf(64 * c, 43);
        put_epoch(&s, &db, 3, &e3, &cap3);
        // 24 chunks of 64 changed: 40 kept, 24 dead.
        let nodes: Vec<usize> = (0..24).map(|k| k * c + 7).collect();
        let (e4, cap4) = changed(&e3, &nodes);
        put_epoch(&s, &db, 4, &e4, &cap4);
        let before = table_bytes(&db);
        let compactions = evict_counted(&s, 4, &counts);
        assert_eq!(
            compactions, 1,
            "EVICT-COMPACT: an eviction freeing 24 chunks of 64 ran {compactions} compactions \
             of its range"
        );
        let after = table_bytes(&db);
        assert!(
            after + 16 * chunk < before,
            "EVICT-COMPACT: the 24 dead chunks still take space: {before} bytes before, \
             {after} after"
        );
        let read = s.get_hash(4, b"leaf").unwrap().unwrap();
        assert!(read.replica[..] == e4[..], "the live leaf reads as written");
    }

    /// A range with too little to free at each eviction is still compacted
    /// at the eighth eviction after its last compaction, or after its
    /// first eviction: dead chunks never pile up longer, and only then are
    /// the kept ones written again.
    #[test]
    fn a_range_with_little_to_free_is_compacted_within_eight_epochs() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting(dir.path());
        let c = CHUNK_NODES as usize;
        let (mut nodes, cap) = hash_leaf(64 * c, 47);
        put_epoch(&s, &db, 3, &nodes, &cap);
        let (mut compactions, mut uncompacted) = (0, 0);
        for epoch in 4..24u64 {
            // One chunk changed at each epoch: one dead at each eviction.
            let (next, cap) = changed(&nodes, &[(epoch as usize % 64) * c + 1]);
            put_epoch(&s, &db, epoch, &next, &cap);
            nodes = next;
            let count = evict_counted(&s, epoch, &counts);
            if count > compactions {
                uncompacted = 0;
            } else {
                uncompacted += 1;
            }
            compactions = count;
            assert!(
                uncompacted <= 8,
                "EVICT-BOUND: {uncompacted} evictions in a row, through epoch {epoch}, left \
                 the range uncompacted"
            );
        }
        assert!(
            compactions <= 3,
            "EVICT-EPOCHS: {compactions} of 20 evictions each freeing one chunk of 64 \
             compacted the range, writing the kept chunks again each time"
        );
        let read = s.get_hash(23, b"leaf").unwrap().unwrap();
        assert!(
            read.replica[..] == nodes[..],
            "the live leaf reads as written"
        );
    }

    /// An eviction freeing less than a quarter of what its range keeps
    /// leaves it uncompacted, though the new epoch's table file, holding
    /// keys on both sides of the range's end, overlaps it: the file counts
    /// without its chunks past the end.
    #[test]
    fn an_eviction_freeing_under_a_quarter_of_its_kept_chunks_leaves_its_range_uncompacted() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting(dir.path());
        let c = CHUNK_NODES as usize;
        let (e3, cap3) = hash_leaf(64 * c, 53);
        put_epoch(&s, &db, 3, &e3, &cap3);
        // 10 chunks of 64 changed: 54 kept, 10 dead, under 54/4.
        let nodes: Vec<usize> = (0..10).map(|k| k * 6 * c + 2).collect();
        let (e4, cap4) = changed(&e3, &nodes);
        put_epoch(&s, &db, 4, &e4, &cap4);
        let compactions = evict_counted(&s, 4, &counts);
        assert_eq!(
            compactions, 0,
            "EVICT-UNDER: an eviction freeing 10 chunks of 64 compacted its range, writing the \
             54 kept chunks again"
        );
        let read = s.get_hash(4, b"leaf").unwrap().unwrap();
        assert!(read.replica[..] == e4[..], "the live leaf reads as written");
    }

    /// The keys under [`HASH_NODES`] below `keep_from` in `s`, chunks and
    /// [`RUNS_WITNESS`] keys.
    fn chunk_key_list(s: &ReplicaStore, keep_from: u64) -> Vec<Vec<u8>> {
        let mut iter =
            s.db.new_iter(
                &meta_key(HASH_NODES, 0, &[]),
                &meta_key(HASH_NODES, keep_from, &[]),
            )
            .unwrap();
        let mut keys = Vec::new();
        let mut ok = iter.first();
        while ok {
            keys.push(iter.key().to_vec());
            ok = iter.next();
        }
        iter.close().unwrap();
        keys
    }

    /// The chunk keys below `keep_from` in `s`, [`RUNS_WITNESS`] keys left
    /// out.
    fn chunk_keys_below(s: &ReplicaStore, keep_from: u64) -> usize {
        chunk_key_list(s, keep_from)
            .iter()
            .filter(|key| !key.ends_with(&RUNS_WITNESS.to_be_bytes()))
            .count()
    }

    /// Evictions at each epoch delete every chunk no live leaf reads, a
    /// leaf no later epoch wrote again included, and keep every one the
    /// live leaf reads.
    #[test]
    fn evictions_delete_every_dead_chunk_and_keep_every_read_one() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting(dir.path());
        let c = CHUNK_NODES as usize;
        let (mut nodes, cap) = hash_leaf(16 * c, 57);
        put_epoch(&s, &db, 3, &nodes, &cap);
        let (gone, gone_cap) = hash_leaf(4 * c, 59);
        s.put_hash(5, b"gone", &gone, &gone_cap, &[5; 96]).unwrap();
        for epoch in 4..12u64 {
            // Two chunks changed at each epoch.
            let e = epoch as usize;
            let (next, cap) = changed(&nodes, &[(e * 3 % 16) * c + 1, (e * 5 + 1) % 16 * c + 1]);
            put_epoch(&s, &db, epoch, &next, &cap);
            nodes = next;
            evict_counted(&s, epoch, &counts);
        }
        let keys = chunk_keys_below(&s, 11);
        assert_eq!(
            keys, 14,
            "EVICT-DEAD: {keys} chunk keys below epoch 11, of which the live leaf reads 14"
        );
        let read = s.get_hash(11, b"leaf").unwrap().unwrap();
        assert!(
            read.replica[..] == nodes[..],
            "the live leaf reads as written"
        );
    }

    /// An eviction with no chunk newly dead lays no range deletion over
    /// the chunks: deleting the gaps between kept chunks again at every
    /// epoch spread range deletions over the whole kept range, which
    /// automatic compaction rewrote to drop.
    #[test]
    fn an_eviction_deletes_no_chunk_range_twice() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting(dir.path());
        let c = CHUNK_NODES as usize;
        let (e3, cap3) = hash_leaf(16 * c, 61);
        put_epoch(&s, &db, 3, &e3, &cap3);
        let (e4, cap4) = changed(&e3, &[2 * c + 1, 9 * c + 1]);
        put_epoch(&s, &db, 4, &e4, &cap4);
        evict_counted(&s, 4, &counts);
        // Epoch 5 changes nothing: it reads epoch 3's and 4's chunks.
        put_epoch(&s, &db, 5, &e4, &cap4);
        let before = counts.chunk_ranges.load(Ordering::SeqCst);
        evict_counted(&s, 5, &counts);
        let again = counts.chunk_ranges.load(Ordering::SeqCst) - before;
        assert_eq!(
            again, 0,
            "EVICT-AGAIN: an eviction with no chunk newly dead laid {again} range deletions \
             over the kept chunks"
        );
        assert_eq!(
            chunk_keys_below(&s, 5),
            16,
            "every chunk epoch 5 reads is kept"
        );
        let read = s.get_hash(5, b"leaf").unwrap().unwrap();
        assert!(read.replica[..] == e4[..], "the live leaf reads as written");
    }

    /// An eviction deletes a gap between kept chunks from its first chunk
    /// on, not from the gap's start: what lies before that chunk an
    /// earlier eviction deleted, and deleting it again lays one more range
    /// deletion over it.
    #[test]
    fn an_eviction_deletes_a_gap_from_its_first_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting(dir.path());
        let c = CHUNK_NODES as usize;
        let (e3, cap3) = hash_leaf(16 * c, 63);
        put_epoch(&s, &db, 3, &e3, &cap3);
        // Epoch 3's chunk 9 dies at epoch 4's eviction, its chunk 10 at
        // epoch 5's: a gap from chunk 9 to 11 then holds chunk 10 alone.
        let (e4, cap4) = changed(&e3, &[9 * c + 1]);
        put_epoch(&s, &db, 4, &e4, &cap4);
        evict_counted(&s, 4, &counts);
        let (e5, cap5) = changed(&e4, &[10 * c + 1]);
        put_epoch(&s, &db, 5, &e5, &cap5);
        let held = chunk_key_list(&s, 5);
        counts.chunk_range_starts.lock().unwrap().clear();
        evict_counted(&s, 5, &counts);
        let starts = std::mem::take(&mut *counts.chunk_range_starts.lock().unwrap());
        assert!(
            s.db.get(&chunk_key(3, b"leaf", 10)).unwrap().is_none(),
            "epoch 3's chunk 10, which no live leaf reads, is deleted"
        );
        let elsewhere = starts.iter().filter(|&start| !held.contains(start)).count();
        assert_eq!(
            elsewhere,
            0,
            "EVICT-FROM: {elsewhere} of the eviction's {} range deletions of chunks start \
             at no chunk it found",
            starts.len()
        );
        let read = s.get_hash(5, b"leaf").unwrap().unwrap();
        assert!(read.replica[..] == e5[..], "the live leaf reads as written");
    }

    /// An eviction finds the chunks to delete without reading the ones it
    /// keeps: an iterator over the whole evicted range copied every kept
    /// chunk into memory, under the lock every replica write waits on.
    #[test]
    fn an_eviction_reads_no_kept_chunk_to_find_the_dead_ones() {
        let dir = tempfile::tempdir().unwrap();
        let (s, db, counts) = counting(dir.path());
        let c = CHUNK_NODES as usize;
        let (e3, cap3) = hash_leaf(16 * c, 67);
        put_epoch(&s, &db, 3, &e3, &cap3);
        let (e4, cap4) = changed(&e3, &[2 * c + 1, 9 * c + 1]);
        put_epoch(&s, &db, 4, &e4, &cap4);
        counts.iterated.lock().unwrap().clear();
        evict_counted(&s, 4, &counts);
        let iterated = std::mem::take(&mut *counts.iterated.lock().unwrap());
        assert_eq!(
            chunk_keys_below(&s, 4),
            14,
            "the eviction keeps the 14 chunks of epoch 3 the live leaf reads"
        );
        let kept = chunk_key_list(&s, 4);
        let read = iterated
            .iter()
            .map(|(lower, upper)| {
                kept.iter()
                    .filter(|key| lower <= *key && *key < upper)
                    .count()
            })
            .max()
            .unwrap_or(0);
        assert_eq!(
            read,
            0,
            "EVICT-LOAD: an iterator of the eviction spans {read} of the {} chunk keys it \
             keeps",
            kept.len()
        );
        let read = s.get_hash(4, b"leaf").unwrap().unwrap();
        assert!(read.replica[..] == e4[..], "the live leaf reads as written");
    }

    /// Bytes RocksDB's compactions wrote, its own and the evictions', over
    /// 24 epoch boundaries of a store in levels as a node's, its sizes
    /// scaled down (1 MiB table files, 4 MiB level base, 32 MiB of
    /// replicas): four leaves of 256 chunks, 10 of each changed at each
    /// epoch, about 4%. Compacting the whole evicted range at every
    /// boundary wrote every kept chunk again each time: at least the
    /// replicas' size per boundary. Keeping the dead chunks instead makes
    /// the table files grow by 4% of the replicas per boundary.
    #[test]
    fn epoch_boundaries_write_the_kept_chunks_again_rarely() {
        use rocksdb::statistics::Ticker;
        const LEAVES: usize = 4;
        const CHUNKS: usize = 256;
        const CHANGED: usize = 10;
        const BOUNDARIES: u64 = 24;
        let dir = tempfile::tempdir().unwrap();
        let mut opts = crate::RocksDb::store_options(8 << 20);
        opts.enable_statistics();
        opts.set_write_buffer_size(1 << 20);
        opts.set_target_file_size_base(1 << 20);
        opts.set_max_bytes_for_level_base(4 << 20);
        let (s, db, counts) = counting_over(Arc::new(
            crate::RocksDb::open_with_options(dir.path(), &opts).unwrap(),
        ));
        // RocksDB's flushes and compactions done.
        let settle = || {
            let started = Instant::now();
            let busy = |name: &str| db.inner().property_int_value(name).unwrap().unwrap_or(0) > 0;
            while [
                "rocksdb.num-running-compactions",
                "rocksdb.num-running-flushes",
                "rocksdb.compaction-pending",
                "rocksdb.mem-table-flush-pending",
            ]
            .into_iter()
            .any(busy)
            {
                assert!(
                    started.elapsed() < Duration::from_secs(600),
                    "RocksDB's background work still pending after 600 s"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let c = CHUNK_NODES as usize;
        let mut leaves: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = (0..LEAVES)
            .map(|l| {
                let (nodes, cap) = hash_leaf(CHUNKS * c, 70 + l as u32);
                (format!("leaf{l}").into_bytes(), nodes, cap)
            })
            .collect();
        for (id, nodes, cap) in &leaves {
            s.put_hash(3, id, nodes, cap, &[3; 96]).unwrap();
            s.note_snapshot(3, id, &[3; 32]).unwrap();
        }
        settle();
        let compacted = || opts.get_ticker_count(Ticker::CompactWriteBytes);
        let flushed = || opts.get_ticker_count(Ticker::FlushWriteBytes);
        let (compacted_from, flushed_from) = (compacted(), flushed());
        let mut per_boundary = Vec::new();
        for epoch in 4..4 + BOUNDARIES {
            let before = compacted();
            for (l, (id, nodes, cap)) in leaves.iter_mut().enumerate() {
                // The cap is left as it was: only the bytes tell which
                // chunks changed, and nothing here reads the leaf back.
                for k in 0..CHANGED {
                    let chunk = (epoch as usize * 97 + l * 7 + k * 26) % CHUNKS;
                    let at = (chunk * c + 1) * NODE_BYTES;
                    let element = u32::from_le_bytes(nodes[at..at + 4].try_into().unwrap());
                    nodes[at..at + 4].copy_from_slice(&((element + 1) % (1 << 30)).to_le_bytes());
                }
                s.put_hash(epoch, id, nodes, cap, &[epoch as u8; 96])
                    .unwrap();
                s.note_snapshot(epoch, id, &[epoch as u8; 32]).unwrap();
            }
            evict_counted(&s, epoch, &counts);
            settle();
            per_boundary.push((compacted() - before) >> 10);
        }
        let replicas = (LEAVES * CHUNKS * CHUNK_NODES as usize * NODE_BYTES) as u64;
        let total = compacted() - compacted_from;
        println!(
            "EVICT-WRITES total boundaries={BOUNDARIES} replicas_mib={} flushed_mib={} \
             compacted_mib={} compacted_replicas_per_boundary={:.2} eviction_compactions={} \
             tables_mib={} per_boundary_kib={per_boundary:?}",
            replicas >> 20,
            (flushed() - flushed_from) >> 20,
            total >> 20,
            total as f64 / (BOUNDARIES * replicas) as f64,
            counts.evicted.load(Ordering::SeqCst),
            table_bytes(&db) >> 20,
        );
        assert!(
            total < BOUNDARIES * replicas / 2,
            "EVICT-WRITES: {BOUNDARIES} epoch boundaries compacted {} MiB, over half the {} MiB \
             of replicas at each",
            total >> 20,
            replicas >> 20
        );
        // Dead chunks up to a quarter of the kept ones, one epoch's more,
        // and the files' own overhead: an eighth of the replicas.
        let tables = table_bytes(&db);
        assert!(
            tables < replicas * 5 / 4 + replicas / 8,
            "EVICT-SPACE: after {BOUNDARIES} epoch boundaries the table files take {} MiB for \
             {} MiB of replicas",
            tables >> 20,
            replicas >> 20
        );
    }

    #[test]
    fn rewriting_or_deleting_a_leaf_replaces_what_is_read() {
        let s = store();
        let (first, first_cap) = hash_leaf(3 * CHUNK_NODES as usize, 4);
        let (second, second_cap) = hash_leaf(100, 5);
        s.put_hash(2, b"leaf", &first, &first_cap, &[1u8; 96])
            .unwrap();
        assert_eq!(
            s.get_hash_leaf(2, b"leaf").unwrap().unwrap().n,
            3 * CHUNK_NODES
        );
        s.put_hash(2, b"leaf", &second, &second_cap, &[2u8; 96])
            .unwrap();
        let leaf = s.get_hash_leaf(2, b"leaf").unwrap().unwrap();
        assert_eq!(
            (leaf.n, leaf.registration_root.clone()),
            (100, vec![2u8; 96])
        );
        assert_eq!(
            &s.get_hash(2, b"leaf").unwrap().unwrap().replica[..],
            &second[..]
        );
        s.delete(2, b"leaf").unwrap();
        assert_eq!(s.get_hash_leaf(2, b"leaf").unwrap(), None);
        assert!(
            s.read_nodes(2, b"leaf", &leaf, 0..1).is_err(),
            "no chunks left"
        );
    }

    #[test]
    fn partitions_and_snapshot_sources_round_trip_and_evict_by_epoch() {
        let s = store();
        let prefixes = vec![vec![], vec![3, 1], vec![63]];
        s.put_partition(5, b"filter", &prefixes).unwrap();
        s.put_snapshot_sources(5, b"filter", b"sources").unwrap();
        assert_eq!(s.get_leaf_nodes(5, b"filter").unwrap(), None);
        s.put_leaf_nodes(5, b"filter", &[2, 1 << 30, 7]).unwrap();
        s.put(5, b"filter", b"replica").unwrap();
        assert_eq!(s.get_partition(5, b"filter").unwrap(), Some(prefixes));
        assert_eq!(
            s.get_leaf_nodes(5, b"filter").unwrap(),
            Some(vec![2, 1 << 30, 7])
        );
        assert_eq!(
            s.get_snapshot_sources(5, b"filter").unwrap().as_deref(),
            Some(&b"sources"[..])
        );
        assert_eq!(
            s.get(5, b"filter").unwrap().as_deref(),
            Some(&b"replica"[..]),
            "beside, not over, the replica"
        );
        assert_eq!(s.get_partition(6, b"filter").unwrap(), None);
        s.put_snapshot_sources(5, b"child", b"sources").unwrap();
        s.put_snapshot_sources(6, b"later", b"sources").unwrap();
        let sources = |epoch| -> Vec<Vec<u8>> {
            let found = s.try_get_snapshot_sources(epoch, || Some(())).unwrap();
            found.into_iter().map(|(filter, _)| filter).collect()
        };
        assert_eq!(
            sources(5),
            vec![b"child".to_vec(), b"filter".to_vec()],
            "the epoch's shards, not another epoch's"
        );
        s.evict_below_epoch(6).unwrap();
        assert_eq!(s.get_partition(5, b"filter").unwrap(), None);
        assert_eq!(s.get_snapshot_sources(5, b"filter").unwrap(), None);
        assert!(sources(5).is_empty());
        assert_eq!(sources(6), vec![b"later".to_vec()]);
        assert_eq!(s.get_leaf_nodes(5, b"filter").unwrap(), None);
    }

    #[test]
    fn epoch_isolated() {
        let s = store();
        s.put(3, b"leaf", b"v3").unwrap();
        s.put(4, b"leaf", b"v4").unwrap();
        assert_eq!(s.get(3, b"leaf").unwrap().as_deref(), Some(&b"v3"[..]));
        assert_eq!(s.get(4, b"leaf").unwrap().as_deref(), Some(&b"v4"[..]));
    }

    #[test]
    fn evict_below_epoch_drops_only_older() {
        let s = store();
        s.put(2, b"l", b"old2").unwrap();
        s.put(3, b"l", b"old3").unwrap();
        s.put(4, b"l", b"cur4").unwrap();
        // New epoch is 4 → drop everything below 4.
        s.evict_below_epoch(4).unwrap();
        assert_eq!(s.get(2, b"l").unwrap(), None);
        assert_eq!(s.get(3, b"l").unwrap(), None);
        assert_eq!(s.get(4, b"l").unwrap().as_deref(), Some(&b"cur4"[..]));
    }

    #[test]
    fn for_each_in_epoch_lists_all_leaves() {
        let s = store();
        s.put(5, b"leaf-1", b"r1").unwrap();
        s.put(5, b"leaf-2", b"r2").unwrap();
        s.put(6, b"leaf-3", b"r3").unwrap(); // different epoch — excluded
        let mut seen: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        s.for_each_in_epoch(5, |id, r| seen.push((id, r))).unwrap();
        seen.sort();
        assert_eq!(
            seen,
            vec![
                (b"leaf-1".to_vec(), b"r1".to_vec()),
                (b"leaf-2".to_vec(), b"r2".to_vec()),
            ]
        );
    }

    /// A store counting the bytes of replica chunks written to it, which
    /// can stop taking writes after a number of them as at a crash: what
    /// it took until then stays.
    struct Recording {
        inner: Arc<crate::RocksDb>,
        chunk_bytes: Arc<AtomicU64>,
        /// Writes it takes before the crash; `u64::MAX` for no crash.
        writes_left: Arc<AtomicU64>,
    }

    struct RecordingBatch {
        inner: Box<dyn quil_types::store::Transaction>,
        chunk_bytes: Arc<AtomicU64>,
        pending: AtomicU64,
        writes_left: Arc<AtomicU64>,
    }

    fn is_chunk(key: &[u8]) -> bool {
        key.starts_with(&[STORAGE_REPLICA, META, HASH_NODES])
    }

    /// Take one write, or fail as a crashed store does.
    fn take_write(left: &AtomicU64) -> Result<()> {
        left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| match left {
            u64::MAX => Some(u64::MAX),
            0 => None,
            left => Some(left - 1),
        })
        .map(|_| ())
        .map_err(|_| QuilError::Store("the store crashed".into()))
    }

    impl quil_types::store::Transaction for RecordingBatch {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            self.inner.get(key)
        }
        fn set(&self, key: &[u8], value: &[u8]) -> Result<()> {
            if is_chunk(key) {
                self.pending.fetch_add(value.len() as u64, Ordering::SeqCst);
            }
            self.inner.set(key, value)
        }
        fn commit(self: Box<Self>) -> Result<()> {
            take_write(&self.writes_left)?;
            let pending = self.pending.load(Ordering::SeqCst);
            self.inner.commit()?;
            self.chunk_bytes.fetch_add(pending, Ordering::SeqCst);
            Ok(())
        }
        fn delete(&self, key: &[u8]) -> Result<()> {
            self.inner.delete(key)
        }
        fn abort(self: Box<Self>) -> Result<()> {
            self.inner.abort()
        }
        fn new_iter(
            &self,
            lower: &[u8],
            upper: &[u8],
        ) -> Result<Box<dyn quil_types::store::Iterator>> {
            self.inner.new_iter(lower, upper)
        }
        fn delete_range(&self, lower: &[u8], upper: &[u8]) -> Result<()> {
            self.inner.delete_range(lower, upper)
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    impl KvDb for Recording {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            self.inner.get(key)
        }
        fn set(&self, key: &[u8], value: &[u8]) -> Result<()> {
            take_write(&self.writes_left)?;
            if is_chunk(key) {
                self.chunk_bytes
                    .fetch_add(value.len() as u64, Ordering::SeqCst);
            }
            self.inner.set(key, value)
        }
        fn delete(&self, key: &[u8]) -> Result<()> {
            take_write(&self.writes_left)?;
            self.inner.delete(key)
        }
        fn new_batch(&self, indexed: bool) -> Result<Box<dyn quil_types::store::Transaction>> {
            Ok(Box::new(RecordingBatch {
                inner: self.inner.new_batch(indexed)?,
                chunk_bytes: self.chunk_bytes.clone(),
                pending: AtomicU64::new(0),
                writes_left: self.writes_left.clone(),
            }))
        }
        fn new_iter(
            &self,
            lower: &[u8],
            upper: &[u8],
        ) -> Result<Box<dyn quil_types::store::Iterator>> {
            self.inner.new_iter(lower, upper)
        }
        fn compact(&self, start: &[u8], end: &[u8], parallelize: bool) -> Result<()> {
            self.inner.compact(start, end, parallelize)
        }
        fn compact_all(&self) -> Result<()> {
            self.inner.compact_all()
        }
        fn sync_wal(&self) -> Result<()> {
            self.inner.sync_wal()
        }
        fn close(&self) -> Result<()> {
            self.inner.close()
        }
        fn delete_range(&self, start: &[u8], end: &[u8]) -> Result<()> {
            take_write(&self.writes_left)?;
            self.inner.delete_range(start, end)
        }
    }

    /// A [`Recording`] store: the replica store over it, the store under
    /// it (to open again after a crash), the chunk bytes it took and the
    /// writes it takes before a crash.
    fn recording() -> (
        ReplicaStore,
        Arc<crate::RocksDb>,
        Arc<AtomicU64>,
        Arc<AtomicU64>,
    ) {
        let inner = Arc::new(crate::RocksDb::open_in_memory().unwrap());
        let chunk_bytes = Arc::new(AtomicU64::new(0));
        let writes_left = Arc::new(AtomicU64::new(u64::MAX));
        let db = Recording {
            inner: inner.clone(),
            chunk_bytes: chunk_bytes.clone(),
            writes_left: writes_left.clone(),
        };
        (
            ReplicaStore::new(Arc::new(db)),
            inner,
            chunk_bytes,
            writes_left,
        )
    }

    /// `nodes` with each node of `changed` set to another canonical value,
    /// and their cap.
    fn changed(nodes: &[u8], changed: &[usize]) -> (Vec<u8>, Vec<u8>) {
        let mut nodes = nodes.to_vec();
        for &node in changed {
            let at = node * NODE_BYTES;
            let element = u32::from_le_bytes(nodes[at..at + 4].try_into().unwrap());
            nodes[at..at + 4].copy_from_slice(&((element + 1) % (1 << 30)).to_le_bytes());
        }
        let cap = quil_crypto::storage_proof::MerkleTree::from_nodes(&nodes)
            .unwrap()
            .cap(quil_crypto::storage_proof::CAP_HEIGHT)
            .to_bytes();
        (nodes, cap)
    }

    /// The registration root of a leaf whose data cap is `cap`.
    fn registered(cap: &[u8]) -> Vec<u8> {
        use quil_crypto::storage_proof::Tree;
        let cap = MerkleCap::from_bytes(cap).unwrap();
        quil_crypto::storage_proof::registration_root(
            &cap.commitment(Tree::Data),
            &[0; 32],
            &cap.commitment(Tree::Replica),
        )
    }

    /// Bytes of the replica chunks a store holds.
    fn stored_chunk_bytes(s: &ReplicaStore) -> u64 {
        let mut iter =
            s.db.new_iter(
                &meta_key(HASH_NODES, 0, &[]),
                &meta_key(HASH_NODES + 1, 0, &[]),
            )
            .unwrap();
        let (mut bytes, mut ok) = (0, iter.first());
        while ok {
            bytes += iter.value().len() as u64;
            ok = iter.next();
        }
        iter.close().unwrap();
        bytes
    }

    /// An epoch's replica of a leaf whose data changed in one place differs
    /// from the last epoch's only in that place's chunk, yet every epoch
    /// wrote all of a leaf's chunks again: 1-1.7 GB a seat for any change
    /// to its shard (2026-11-08).
    #[test]
    fn a_leaf_changed_in_one_chunk_writes_only_that_chunk_again() {
        let (s, _, chunk_bytes, _) = recording();
        let n = 8 * CHUNK_NODES as usize;
        let (first, first_cap) = hash_leaf(n, 3);
        s.put_hash(3, b"leaf", &first, &first_cap, &[1u8; 96])
            .unwrap();
        s.note_snapshot(3, b"leaf", &[3; 32]).unwrap();
        let (second, second_cap) = changed(&first, &[5 * CHUNK_NODES as usize + 17]);
        chunk_bytes.store(0, Ordering::SeqCst);
        s.put_hash(4, b"leaf", &second, &second_cap, &[2u8; 96])
            .unwrap();
        let written = chunk_bytes.load(Ordering::SeqCst);
        let chunk = (CHUNK_NODES as usize * NODE_BYTES) as u64;
        assert_eq!(
            written,
            chunk,
            "CHUNK-WRITES-BYTES: a replica of {} bytes changed in one chunk wrote {written} \
             bytes of chunks, against the {chunk} of that chunk",
            second.len()
        );
        assert_eq!(
            &s.get_hash(4, b"leaf").unwrap().unwrap().replica[..],
            &second[..]
        );
    }

    /// A leaf written in its changed chunks reads, whole and in any range,
    /// as the same leaf written whole: through runs from several epochs, an
    /// alias of them, and an earlier chunk read back damaged.
    #[test]
    fn a_leaf_written_in_changed_chunks_reads_as_one_written_whole() {
        let (s, whole) = (store(), store());
        let c = CHUNK_NODES as usize;
        // Eight chunks, the last one short.
        let n = 7 * c + 300;
        let (e3, cap3) = hash_leaf(n, 11);
        let (e4, cap4) = changed(&e3, &[c + 1, 6 * c, n - 1]);
        let (e5, cap5) = changed(&e4, &[0, 6 * c + 5]);
        let (e7, cap7) = changed(&e5, &[4 * c]);
        let check = |epoch: u64, nodes: &[u8]| {
            let read = s.get_hash(epoch, b"leaf").unwrap().unwrap();
            assert_eq!(
                read,
                whole.get_hash(epoch, b"leaf").unwrap().unwrap(),
                "CHUNK-IDENTITY: epoch {epoch}'s leaf reads other than written whole"
            );
            assert!(
                read.replica[..] == nodes[..],
                "CHUNK-IDENTITY: epoch {epoch}'s replica differs from its nodes"
            );
            let leaf = s.get_hash_leaf(epoch, b"leaf").unwrap().unwrap();
            for range in [0..1, c - 1..c + 1, c..3 * c + 2, 5 * c + 3..7 * c + 1, 0..n] {
                let at = range.start * NODE_BYTES..range.end * NODE_BYTES;
                let range = range.start as u64..range.end as u64;
                assert!(
                    s.read_nodes(epoch, b"leaf", &leaf, range.clone()).unwrap() == nodes[at],
                    "CHUNK-IDENTITY: epoch {epoch}'s nodes {range:?} read other than written"
                );
            }
        };
        let put = |epoch: u64, nodes: &[u8], cap: &[u8]| {
            for store in [&s, &whole] {
                store
                    .put_hash(epoch, b"leaf", nodes, cap, &registered(cap))
                    .unwrap();
                store
                    .put_data_cap(epoch, b"leaf", &MerkleCap::from_bytes(cap).unwrap())
                    .unwrap();
            }
            // Only this store knows the earlier epochs.
            s.note_snapshot(epoch, b"leaf", &[epoch as u8; 32]).unwrap();
        };
        put(3, &e3, &cap3);
        put(4, &e4, &cap4);
        put(5, &e5, &cap5);
        for store in [&s, &whole] {
            assert!(store.alias_hash(6, b"leaf", 5).unwrap());
        }
        s.note_snapshot(6, b"leaf", &[6; 32]).unwrap();
        for (epoch, nodes) in [(3, &e3), (4, &e4), (5, &e5), (6, &e5)] {
            check(epoch, nodes);
        }
        // Chunk 2, unchanged since epoch 3, read back damaged wherever it
        // lies: epoch 7 writes it again rather than keep it.
        for epoch in 3..=6 {
            if s.db.get(&chunk_key(epoch, b"leaf", 2)).unwrap().is_some() {
                s.db.set(&chunk_key(epoch, b"leaf", 2), &vec![0u8; c * NODE_BYTES])
                    .unwrap();
            }
        }
        put(7, &e7, &cap7);
        check(7, &e7);
    }

    /// The replica bytes counted as written are those put: a whole
    /// replica's, and of a leaf written in its changed chunks only those.
    #[test]
    fn counts_the_replica_bytes_it_puts() {
        let s = store();
        let c = CHUNK_NODES as usize;
        let (e3, cap3) = hash_leaf(3 * c, 5);
        let (e4, cap4) = changed(&e3, &[c + 1]);
        let before = replica_bytes_written();
        s.put(2, b"whole", b"abc").unwrap();
        assert_eq!(replica_bytes_written() - before, 3, "whole_uncounted");
        for (epoch, nodes, cap) in [(3, &e3, &cap3), (4, &e4, &cap4)] {
            s.put_hash(epoch, b"leaf", nodes, cap, &registered(cap))
                .unwrap();
            s.put_data_cap(epoch, b"leaf", &MerkleCap::from_bytes(cap).unwrap())
                .unwrap();
            s.note_snapshot(epoch, b"leaf", &[epoch as u8; 32]).unwrap();
        }
        assert_eq!(
            replica_bytes_written() - before,
            3 + e3.len() as u64 + (c * NODE_BYTES) as u64,
            "chunks_miscounted: a whole leaf, then one changed chunk"
        );
    }

    /// A write of a leaf in its changed chunks stopped at any point, as by
    /// a crash, leaves no leaf at its epoch, so its snapshot encodes it
    /// again, and the earlier epoch whose chunks it keeps reads as before;
    /// written again, it reads whole, also once that epoch is evicted.
    #[test]
    fn a_leaf_write_stopped_at_any_point_leaves_no_leaf_to_read() {
        let c = CHUNK_NODES as usize;
        let n = 6 * c;
        let (first, first_cap) = hash_leaf(n, 21);
        let (second, second_cap) = changed(&first, &[1, 3 * c + 2, 5 * c]);
        for writes in 0u64.. {
            let (s, inner, _, writes_left) = recording();
            s.put_hash(3, b"leaf", &first, &first_cap, &[1u8; 96])
                .unwrap();
            s.note_snapshot(3, b"leaf", &[3; 32]).unwrap();
            writes_left.store(writes, Ordering::SeqCst);
            let stopped = s
                .put_hash(4, b"leaf", &second, &second_cap, &[2u8; 96])
                .is_err();
            // The store opened again after the crash.
            let s = ReplicaStore::new(inner);
            if stopped {
                assert!(
                    s.get_hash_leaf(4, b"leaf").unwrap().is_none(),
                    "CHUNK-TORN: a write stopped after {writes} writes left a leaf to read"
                );
                assert!(
                    s.get_hash(3, b"leaf").unwrap().unwrap().replica[..] == first[..],
                    "CHUNK-TORN: a write stopped after {writes} writes changed the epoch before"
                );
                s.put_hash(4, b"leaf", &second, &second_cap, &[2u8; 96])
                    .unwrap();
            }
            assert!(
                s.get_hash(4, b"leaf").unwrap().unwrap().replica[..] == second[..],
                "CHUNK-TORN: after a write stopped after {writes} writes, the leaf written \
                 again reads other than written"
            );
            s.evict_below_epoch(4).unwrap();
            assert!(
                s.get_hash(4, b"leaf").unwrap().unwrap().replica[..] == second[..],
                "CHUNK-TORN: after a write stopped after {writes} writes and an eviction, the \
                 leaf reads other than written"
            );
            if !stopped {
                assert!(writes > 0, "a write takes writes");
                break;
            }
        }
    }

    /// Evicting the epochs below a leaf written in its changed chunks keeps
    /// the earlier chunks it reads and drops those written again since: one
    /// copy of each chunk stays, as of a leaf written whole.
    #[test]
    fn eviction_keeps_one_copy_of_each_chunk_a_live_leaf_reads() {
        let s = store();
        let c = CHUNK_NODES as usize;
        let (e3, cap3) = hash_leaf(8 * c, 31);
        let (e4, cap4) = changed(&e3, &[2 * c + 9]);
        let (e5, cap5) = changed(&e4, &[6 * c]);
        for (epoch, nodes, cap) in [(3, &e3, &cap3), (4, &e4, &cap4), (5, &e5, &cap5)] {
            s.put_hash(epoch, b"leaf", nodes, cap, &[epoch as u8; 96])
                .unwrap();
            s.note_snapshot(epoch, b"leaf", &[epoch as u8; 32]).unwrap();
        }
        s.evict_below_epoch(5).unwrap();
        let read = s
            .get_hash(5, b"leaf")
            .expect("CHUNK-EVICT: the live leaf does not read after eviction")
            .expect("CHUNK-EVICT: the live leaf is gone after eviction");
        assert!(
            read.replica[..] == e5[..],
            "CHUNK-EVICT: the live leaf reads other than written after eviction"
        );
        assert_eq!(
            stored_chunk_bytes(&s),
            e5.len() as u64,
            "CHUNK-EVICT: after eviction the store holds other than one copy of each chunk \
             of a {}-byte replica",
            e5.len()
        );
    }

    /// A build before chunk runs decodes leaf records of versions 1 and 2
    /// only, and evicts every chunk below an epoch but those its aliases
    /// read: a leaf it met in runs would fail every lookup, and its next
    /// snapshot too while its shard is unchanged (2026-11-08). To it such
    /// a leaf is not stored, and encoded again; the earlier chunks its
    /// eviction drops leave the leaf not stored here too, never stored
    /// with chunks missing.
    #[test]
    fn a_leaf_in_runs_is_not_stored_to_an_earlier_build_nor_after_its_eviction() {
        let s = store();
        let c = CHUNK_NODES as usize;
        let (e3, cap3) = hash_leaf(4 * c, 41);
        let (e4, cap4) = changed(&e3, &[c + 3]);
        s.put_hash(3, b"leaf", &e3, &cap3, &[3u8; 96]).unwrap();
        s.note_snapshot(3, b"leaf", &[3; 32]).unwrap();
        s.put_hash(4, b"leaf", &e4, &cap4, &[4u8; 96]).unwrap();
        let mut iter =
            s.db.new_iter(
                &meta_key(HASH_LEAF, 0, &[]),
                &meta_key(HASH_LEAF + 1, 0, &[]),
            )
            .unwrap();
        let mut ok = iter.first();
        while ok {
            assert!(
                [1, 2].contains(&iter.value()[0]),
                "CHUNK-ROLLBACK: a leaf record of version {} that an earlier build fails on",
                iter.value()[0]
            );
            ok = iter.next();
        }
        iter.close().unwrap();
        // An earlier build's eviction below epoch 4, no alias pinning.
        s.db.delete_range(&meta_key(HASH_NODES, 0, &[]), &meta_key(HASH_NODES, 4, &[]))
            .unwrap();
        s.db.delete_range(&meta_key(HASH_LEAF, 0, &[]), &meta_key(HASH_LEAF, 4, &[]))
            .unwrap();
        // Opened again by this build.
        let s = ReplicaStore::new(s.db.clone());
        if let Some(leaf) = s.get_hash_leaf(4, b"leaf").unwrap() {
            assert!(
                s.read_nodes(4, b"leaf", &leaf, 0..leaf.n).is_ok(),
                "CHUNK-ROLLBACK: a leaf whose chunks an earlier build evicted reads as stored"
            );
        } else {
            s.put_hash(4, b"leaf", &e4, &cap4, &[4u8; 96]).unwrap();
        }
        assert!(
            s.get_hash(4, b"leaf").unwrap().unwrap().replica[..] == e4[..],
            "CHUNK-ROLLBACK: the leaf reads other than written after an earlier build's eviction"
        );
    }

    /// What a store's write-ahead log holds not yet synced, on a disk
    /// syncing it at a rate ([`SlowWal`]).
    #[derive(Default)]
    struct WalState {
        /// Replica bytes committed since the last sync.
        unsynced: u64,
        /// Batches committed.
        commits: u64,
        /// The most bytes not yet synced as a batch after the first was
        /// committed: what a synced commit of the store's would have
        /// waited behind.
        tail: u64,
        /// When the first sync ended, and how long until the next batch.
        first_synced: Option<Instant>,
        idle: Option<Duration>,
    }

    /// A store whose log a disk writing `rate` bytes a second syncs: a
    /// sync takes as long as its unsynced bytes take that disk.
    struct SlowWal {
        inner: Arc<crate::RocksDb>,
        rate: f64,
        state: Arc<Mutex<WalState>>,
    }

    struct SlowWalBatch {
        inner: Box<dyn quil_types::store::Transaction>,
        bytes: AtomicU64,
        state: Arc<Mutex<WalState>>,
    }

    impl quil_types::store::Transaction for SlowWalBatch {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            self.inner.get(key)
        }
        fn set(&self, key: &[u8], value: &[u8]) -> Result<()> {
            self.bytes.fetch_add(value.len() as u64, Ordering::SeqCst);
            self.inner.set(key, value)
        }
        fn commit(self: Box<Self>) -> Result<()> {
            let bytes = self.bytes.load(Ordering::SeqCst);
            self.inner.commit()?;
            let mut wal = self.state.lock().unwrap();
            wal.unsynced += bytes;
            wal.commits += 1;
            if wal.commits > 1 {
                wal.tail = wal.tail.max(wal.unsynced);
            }
            if let (Some(synced), None) = (wal.first_synced, wal.idle) {
                wal.idle = Some(synced.elapsed());
            }
            Ok(())
        }
        fn delete(&self, key: &[u8]) -> Result<()> {
            self.inner.delete(key)
        }
        fn abort(self: Box<Self>) -> Result<()> {
            self.inner.abort()
        }
        fn new_iter(
            &self,
            lower: &[u8],
            upper: &[u8],
        ) -> Result<Box<dyn quil_types::store::Iterator>> {
            self.inner.new_iter(lower, upper)
        }
        fn delete_range(&self, lower: &[u8], upper: &[u8]) -> Result<()> {
            self.inner.delete_range(lower, upper)
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    impl KvDb for SlowWal {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            self.inner.get(key)
        }
        fn set(&self, key: &[u8], value: &[u8]) -> Result<()> {
            self.inner.set(key, value)
        }
        fn delete(&self, key: &[u8]) -> Result<()> {
            self.inner.delete(key)
        }
        fn new_batch(&self, indexed: bool) -> Result<Box<dyn quil_types::store::Transaction>> {
            Ok(Box::new(SlowWalBatch {
                inner: self.inner.new_batch(indexed)?,
                bytes: AtomicU64::new(0),
                state: self.state.clone(),
            }))
        }
        fn new_iter(
            &self,
            lower: &[u8],
            upper: &[u8],
        ) -> Result<Box<dyn quil_types::store::Iterator>> {
            self.inner.new_iter(lower, upper)
        }
        fn compact(&self, start: &[u8], end: &[u8], parallelize: bool) -> Result<()> {
            self.inner.compact(start, end, parallelize)
        }
        fn compact_all(&self) -> Result<()> {
            self.inner.compact_all()
        }
        fn sync_wal(&self) -> Result<()> {
            let unsynced = std::mem::take(&mut self.state.lock().unwrap().unsynced);
            std::thread::sleep(Duration::from_secs_f64(unsynced as f64 / self.rate));
            let mut wal = self.state.lock().unwrap();
            if wal.first_synced.is_none() {
                wal.first_synced = Some(Instant::now());
            }
            Ok(())
        }
        fn close(&self) -> Result<()> {
            self.inner.close()
        }
        fn delete_range(&self, start: &[u8], end: &[u8]) -> Result<()> {
            self.inner.delete_range(start, end)
        }
    }

    /// An epoch's replicas, 1-1.7 GB a seat, go into the store the
    /// consensus commits share: written in batches never synced, each
    /// synced commit of the store's took every byte written since the
    /// last with it. Each batch is now synced on its own, cut to what the
    /// disk synced in [`REPLICA_SYNC_TARGET`] once one is timed, and one
    /// synced past it leaves the disk idle as long (2026-11-07).
    #[test]
    fn a_replica_is_synced_a_batch_at_a_time_so_a_store_commit_waits_behind_one() {
        // 32 MiB/s: the first, whole batch of 16 MiB takes it 500 ms.
        let rate = (32u64 << 20) as f64;
        let state = Arc::new(Mutex::new(WalState::default()));
        let wal = SlowWal {
            inner: Arc::new(crate::RocksDb::open_in_memory().unwrap()),
            rate,
            state: state.clone(),
        };
        let s = ReplicaStore::new(Arc::new(wal));
        let chunk_bytes = CHUNK_NODES as usize * NODE_BYTES;
        let chunks = CHUNKS_PER_BATCH + 256;
        let mut replica = vec![0u8; chunks * chunk_bytes];
        for (i, chunk) in replica.chunks_mut(chunk_bytes).enumerate() {
            chunk[..4].copy_from_slice(&(i as u32).to_be_bytes());
        }
        // Not a cap that decodes: the leaf record is compared as bytes.
        let cap = [1u8; 64];
        s.put_hash(6, b"slow", &replica, &cap, &[7u8; 96]).unwrap();
        let wal = state.lock().unwrap();
        let behind = Duration::from_secs_f64(wal.tail as f64 / rate);
        assert!(
            behind <= REPLICA_SYNC_TARGET,
            "PACE-REPLICA-TAIL: after a replica's first batch, a synced commit of the store \
             would have waited {behind:?} behind {} replica bytes not yet synced, past \
             {REPLICA_SYNC_TARGET:?}",
            wal.tail
        );
        let idle = wal.idle.unwrap_or_default();
        assert!(
            idle >= Duration::from_millis(450),
            "PACE-REPLICA-IDLE: a batch synced in 500 ms, 450 ms past the target, left the \
             disk to the store's commits for {idle:?}"
        );
        drop(wal);
        // Batches of every size keep each chunk at its index.
        for (i, chunk) in replica.chunks(chunk_bytes).enumerate() {
            let stored = s.db.get(&chunk_key(6, b"slow", i as u32)).unwrap();
            assert_eq!(stored.as_deref(), Some(chunk), "chunk {i}");
        }
        assert_eq!(
            s.db.get(&chunk_key(6, b"slow", chunks as u32)).unwrap(),
            None
        );
        let n = (replica.len() / NODE_BYTES) as u64;
        assert_eq!(
            s.db.get(&leaf_key(6, b"slow")).unwrap(),
            Some(HashLeaf::encode(n, &cap, &[7u8; 96]))
        );
    }

    /// A slow disk gets replica batches it syncs within
    /// [`REPLICA_SYNC_TARGET`]: a whole batch of 16 MiB took one writing
    /// 40 MB/s 419 ms.
    #[test]
    fn replica_batches_are_cut_to_what_a_slow_disk_syncs_within_the_target() {
        let chunk = (CHUNK_NODES as usize * NODE_BYTES) as f64;
        for mb_s in [40.0, 80.0, 400.0] {
            let rate = mb_s * 1e6;
            let mut pace = WalPace::new();
            let mut chunks = pace.batch_chunks();
            assert_eq!(chunks, CHUNKS_PER_BATCH, "the most until a sync is timed");
            for _ in 0..2 * PACE_WINDOW {
                let bytes = chunks as f64 * chunk;
                pace.synced(bytes as u64, Duration::from_secs_f64(bytes / rate));
                chunks = pace.batch_chunks();
            }
            let took = Duration::from_secs_f64(chunks as f64 * chunk / rate);
            assert!(
                took <= REPLICA_SYNC_TARGET && took >= REPLICA_SYNC_TARGET / 2,
                "PACE-REPLICA-CUT: at {mb_s} MB/s a batch of {chunks} chunks takes {took:?} \
                 to sync, against {REPLICA_SYNC_TARGET:?}"
            );
        }
    }

    /// A disk too slow even for the smallest batch in
    /// [`REPLICA_SYNC_TARGET`] waits as long as a sync overran it before
    /// the next: the store's commits get about half of it.
    #[test]
    fn a_replica_batch_synced_past_the_target_is_followed_by_as_long_a_wait() {
        let mut pace = WalPace::new();
        let batch = (MIN_CHUNKS_PER_BATCH * CHUNK_NODES as usize * NODE_BYTES) as u64;
        let over = Duration::from_millis(100);
        let wait = pace.synced(batch, REPLICA_SYNC_TARGET + over);
        let chunks = pace.batch_chunks();
        assert!(
            wait == over && chunks == MIN_CHUNKS_PER_BATCH,
            "PACE-REPLICA-OVERRUN: a batch of {batch} bytes synced {over:?} past \
             {REPLICA_SYNC_TARGET:?}: a wait of {wait:?}, then {chunks} chunks"
        );
    }

    /// A disk syncing a whole batch well within [`REPLICA_SYNC_TARGET`]
    /// keeps whole batches and never waits; a replica's small end, which
    /// costs more than its bytes, does not count as the disk's speed.
    #[test]
    fn a_fast_disk_keeps_whole_replica_batches_and_no_waits() {
        let chunk = CHUNK_NODES as usize * NODE_BYTES;
        let mut pace = WalPace::new();
        for _ in 0..2 * PACE_WINDOW {
            // 1.7 GB/s.
            let wait = pace.synced((CHUNKS_PER_BATCH * chunk) as u64, Duration::from_millis(10));
            assert!(
                wait.is_zero() && pace.batch_chunks() == CHUNKS_PER_BATCH,
                "PACE-REPLICA-FAST: a fast disk's batches are cut or waited for"
            );
        }
        for _ in 0..PACE_WINDOW {
            let wait = pace.synced((4 * chunk) as u64, Duration::from_millis(5));
            assert!(
                wait.is_zero() && pace.batch_chunks() == CHUNKS_PER_BATCH,
                "PACE-REPLICA-FAST: a replica's small ends cut the batches"
            );
        }
    }
}
