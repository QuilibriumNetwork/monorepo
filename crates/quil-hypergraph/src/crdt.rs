//! Forest-native hypergraph CRDT.
//!
//! The state-commitment authority is the [`quil_forest::Forest`] (a hash-Merkle
//! JMT), NOT a KZG vector-commitment trie. Each shard has four independent JMT
//! phase trees (the OR-set: vertex/hyperedge × adds/removes); their four
//! 32-byte roots are the header `state_roots`.
//!
//! Two stores work together, and neither is a KZG trie:
//! - **The forest** holds the *commitment* — each vertex's fields flattened
//!   into Level-3 leaves (`l3_leaf_key(id, field_key)`), so a branch commit is
//!   a hash, not a G1 multiexp. An empty value is a tombstone leaf keyed by the
//!   id (OR-set `removes` / add-side placeholder) so the phase root reflects
//!   removals.
//! - **The `HypergraphStore` KV keyspace** holds the per-vertex *blobs*
//!   (`save_vertex_underlying`/`load_vertex_underlying_raw`), keyed by id and
//!   RocksDB-prefix-scannable. Reads (`get_vertex_data`) and the PoRep /
//!   shard-info path navigation read from here — plain key-value, no trie.
//!
//! Mutations stage leaf deltas + blobs in memory; `commit` applies the deltas
//! to the forest (JMT `put_value_set` is natively incremental) and persists the
//! blobs, staging forest writes + the durable materialization cursor into one
//! atomic `Transaction` so they can never diverge.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use num_bigint::BigInt;
use num_traits::Zero;

use quil_forest::subtree_proof::same_root;
use quil_forest::{
    app_membership_path_dynamic, app_root_from_shard_paths, canonical_shard_bit_paths,
    rollup_phase_roots, Forest, LostRoot, PHASES,
};
use quil_types::crypto::InclusionProver;
use quil_types::error::{QuilError, Result};
use quil_types::store::{
    HypergraphStore, RecordMutation, ShardKey,
    LOCAL_VERTEX_COMMIT_KEYS_LIMIT as MAX_EXECUTION_OBSERVER_KEYS,
};
use quil_types::thread_probe::Section;

use crate::addressing::{shard_key_for_location, Location};
use crate::commit_timing::ProverShardTiming;
use crate::sealed_shards::SealedShard;
use crate::shared_map::SharedMap;

pub use crate::snapshot::{GenerationHandle, SnapshotManager};

/// Read one of the maps a canonical publication replaces. Its wait is marked:
/// a publication keeps them locked until its commit is on the disk.
fn read_metadata<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    read_marked(lock, Section::CrdtMetadataWait)
}

/// Read `lock`, marking the wait as `section` only when there is one.
fn read_marked<T>(lock: &RwLock<T>, section: Section) -> std::sync::RwLockReadGuard<'_, T> {
    if let Ok(guard) = lock.try_read() {
        return guard;
    }
    let _wait = quil_types::thread_probe::section(section);
    lock.read().unwrap()
}

/// `(set_type, phase_type)` string pair for each phase index (0..4), matching
/// the store's keying and `quil_forest::PHASES` order.
/// The CRDT's commit lock, counting releases: a view captured while holding
/// it is current for as long as nobody has released it since, which lets new
/// wallet scans share one snapshot until the next commit. It also counts the
/// threads waiting for it, so background work holding it can end its hold
/// as soon as a commit or a reader asks.
#[derive(Default)]
pub(crate) struct CommitLock {
    inner: std::sync::Mutex<()>,
    /// The node's GLOBAL CRDT's, which every worker reads: its waits are
    /// marked apart from those for a worker's own store's lock.
    global: AtomicBool,
    releases: AtomicU64,
    waiters: AtomicUsize,
    /// The committed view as of the last release, once a reader asked for
    /// one ([`HypergraphCrdt::capture_committed_snapshot`]).
    view: CommittedViews,
}

type CommittedSnapshot = Arc<dyn quil_types::store::SnapshotReadable>;

/// The committed snapshot as of the last counted release of a [`CommitLock`].
///
/// Taking it waits for no holder. A holder may work for a minute on a busy
/// disk, while worker threads and the master's message loop only need a
/// committed view, and nothing else runs on them while they wait. A reader
/// finding the lock held takes the view of the last release, as if it had
/// read just before the holder began: nothing the holder does is visible, and
/// every commit that returned before the reader asked is, since a holder
/// publishes before it releases.
///
/// Starts with the first reader, so a store nobody reads this way pins no
/// snapshot. The one kept pins overwritten data only until the next release.
#[derive(Default)]
struct CommittedViews {
    capture: std::sync::OnceLock<Box<dyn Fn() -> Option<CommittedSnapshot> + Send + Sync>>,
    latest: std::sync::Mutex<Option<CommittedSnapshot>>,
    /// Per shard a reader asked a whole view of
    /// ([`HypergraphCrdt::capture_whole_snapshot`]).
    whole: std::sync::Mutex<Vec<WholeView>>,
}

/// What [`HypergraphCrdt::settle_sealed_shards`] did for one shard.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IndexedShardRoots {
    /// Entries written; a root already indexed adds none.
    pub added: usize,
    /// Phases whose root is not retained here.
    pub missing: Vec<usize>,
}

/// What [`HypergraphCrdt::settle_sealed_shards`] did.
#[derive(Debug)]
pub struct SettledShards {
    /// For each applied shard what indexing it did, or the read error that
    /// keeps it recorded.
    pub indexed: Vec<Result<IndexedShardRoots>>,
    /// The oldest shards, taken out of the record past its bound.
    pub dropped: Vec<SealedShard>,
}

/// The root-index entries to write for one sealed shard, as (phase, root,
/// version, frame), and the phases whose root is not retained here.
#[derive(Default)]
struct ResolvedShardRoots {
    entries: Vec<(usize, [u8; 32], u64, u64)>,
    missing: Vec<usize>,
}

/// The latest committed snapshot that showed a shard whole: no scope of it
/// listed as partly installed or held by a sync
/// ([`snapshot_sync_incomplete`]). Replaced only under the commit lock, by a
/// later one, so its readers never step back to an older state.
struct WholeView {
    shard: Vec<u8>,
    view: Option<CommittedSnapshot>,
    /// When `view` was kept.
    kept_at: Option<std::time::Instant>,
    reads: WholeViewReads,
}

impl WholeView {
    /// Keep `view` from now, returning the view it replaces.
    fn keep(&mut self, view: CommittedSnapshot) -> Option<CommittedSnapshot> {
        self.kept_at = Some(std::time::Instant::now());
        self.view.replace(view)
    }

    /// Keep `view` if no view is kept.
    fn seed(&mut self, view: &CommittedSnapshot) {
        if self.view.is_none() {
            self.keep(view.clone());
        }
    }
}

/// Reads of a shard's whole view ([`HypergraphCrdt::capture_whole_snapshot`])
/// while a sync of it was installing or held, since the process started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WholeViewReads {
    /// Served the last whole view from before the sync.
    pub prior: u64,
    /// Refused: no whole view of the shard was kept, as after a restart
    /// during a sync.
    pub refused: u64,
}

impl WholeViewReads {
    /// The reads since `earlier`.
    pub fn since(self, earlier: Self) -> Self {
        Self {
            prior: self.prior.saturating_sub(earlier.prior),
            refused: self.refused.saturating_sub(earlier.refused),
        }
    }
}

/// What [`HypergraphCrdt::capture_whole_snapshot`] served.
pub struct WholeSnapshot {
    pub snapshot: Arc<dyn quil_types::store::SnapshotReadable>,
    pub served: WholeServed,
}

/// Which committed view [`WholeSnapshot::snapshot`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WholeServed {
    /// The latest, showing the shard whole.
    Latest,
    /// The last whole view from before a sync of the shard that is still
    /// installing or held.
    Prior,
    /// The latest, showing part of a sync: no whole view was kept.
    Incomplete,
}

impl CommittedViews {
    fn publish(&self) {
        let Some(capture) = self.capture.get() else {
            return;
        };
        self.keep(capture());
    }

    /// Called under the commit lock, so `view` is newer than every view kept
    /// before it.
    fn keep(&self, view: Option<CommittedSnapshot>) {
        if let Some(view) = &view {
            self.keep_whole(view);
        }
        let previous = std::mem::replace(
            &mut *self
                .latest
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            view,
        );
        // Released outside the lock: the last handle frees a store snapshot.
        drop(previous);
    }

    /// Keep `view` as the whole view of each watched shard it shows whole.
    /// A shard it does not, or cannot be read for, keeps its last.
    fn keep_whole(&self, view: &CommittedSnapshot) {
        let mut released = Vec::new();
        {
            let mut whole = self
                .whole
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for entry in whole.iter_mut() {
                if matches!(
                    snapshot_sync_incomplete(view.as_ref(), &entry.shard),
                    Ok(false)
                ) {
                    released.extend(entry.keep(view.clone()));
                }
            }
        }
        // Released outside the lock: the last handle frees a store snapshot.
        drop(released);
    }

    /// Watch `shard`'s whole view from now on.
    fn watch(&self, shard: &[u8]) {
        let mut whole = self
            .whole
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !whole.iter().any(|entry| entry.shard == shard) {
            whole.push(WholeView {
                shard: shard.to_vec(),
                view: None,
                kept_at: None,
                reads: WholeViewReads::default(),
            });
        }
    }

    /// `latest`, taken after [`Self::watch`]ing `shard`, if it shows `shard`
    /// whole; else the whole view kept, if any. `latest` seeds a watch that
    /// has none: no commit since the watch began showed `shard` whole, so it
    /// is the newest view that did.
    fn whole_or_prior(
        &self,
        shard: &[u8],
        latest: CommittedSnapshot,
        incomplete: bool,
    ) -> WholeSnapshot {
        let mut whole = self
            .whole
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = whole.iter_mut().find(|entry| entry.shard == shard);
        let served = |snapshot, served| WholeSnapshot { snapshot, served };
        match (entry, incomplete) {
            (Some(entry), false) => {
                entry.seed(&latest);
                served(latest, WholeServed::Latest)
            }
            (None, false) => served(latest, WholeServed::Latest),
            (Some(entry), true) => match entry.view.clone() {
                Some(prior) => {
                    entry.reads.prior += 1;
                    served(prior, WholeServed::Prior)
                }
                None => {
                    entry.reads.refused += 1;
                    served(latest, WholeServed::Incomplete)
                }
            },
            (None, true) => served(latest, WholeServed::Incomplete),
        }
    }

    /// Keep `latest`, taken after [`Self::watch`]ing `shard` and showing it
    /// whole, for a watch that has no whole view, as
    /// [`Self::whole_or_prior`] does.
    fn seed(&self, shard: &[u8], latest: CommittedSnapshot) {
        let mut whole = self
            .whole
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = whole.iter_mut().find(|entry| entry.shard == shard) {
            entry.seed(&latest);
        }
    }

    /// How long `shard`'s whole view has been kept, if one is.
    fn whole_age(&self, shard: &[u8]) -> Option<std::time::Duration> {
        self.whole
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|entry| entry.shard == shard)
            .and_then(|entry| entry.kept_at)
            .map(|kept_at| kept_at.elapsed())
    }

    fn whole_reads(&self, shard: &[u8]) -> WholeViewReads {
        self.whole
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|entry| entry.shard == shard)
            .map(|entry| entry.reads)
            .unwrap_or_default()
    }

    fn latest(&self) -> Option<CommittedSnapshot> {
        self.latest
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

thread_local! {
    static COMMIT_LOCK_WAIT: std::cell::Cell<std::time::Duration> =
        const { std::cell::Cell::new(std::time::Duration::ZERO) };
}

/// How long this thread has waited, in total, for any CRDT's commit lock
/// while another thread held it. The difference across a call is the part of
/// it spent waiting for commits, syncs or retention pruning rather than
/// reading.
pub fn commit_lock_wait_on_this_thread() -> std::time::Duration {
    COMMIT_LOCK_WAIT.with(std::cell::Cell::get)
}

/// Mutations staged in a CRDT, and the bytes of their ids and values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StagedWrites {
    pub count: u64,
    pub bytes: u64,
}

impl StagedWrites {
    /// What was staged since `earlier`.
    pub fn since(self, earlier: Self) -> Self {
        Self {
            count: self.count.saturating_sub(earlier.count),
            bytes: self.bytes.saturating_sub(earlier.bytes),
        }
    }
}

thread_local! {
    static STAGED_WRITES: std::cell::Cell<StagedWrites> =
        const { std::cell::Cell::new(StagedWrites { count: 0, bytes: 0 }) };
}

/// What this thread has staged, in total, in any CRDT. The difference across
/// the execution of one message is what that message wrote.
pub fn staged_writes_on_this_thread() -> StagedWrites {
    STAGED_WRITES.with(std::cell::Cell::get)
}

fn note_staged_writes(mutations: &[Mutation<'_>]) {
    let mut staged = staged_writes_on_this_thread();
    for mutation in mutations {
        let bytes = match mutation {
            Mutation::AddVertex(_, data) | Mutation::AddHyperedge(_, data) => 64 + data.len(),
            Mutation::RemoveVertex(_) | Mutation::RemoveHyperedge(_) => 64,
            Mutation::Record(record) => {
                record.key.len() + record.value.as_ref().map_or(0, |value| value.len())
            }
        };
        staged.count = staged.count.saturating_add(1);
        staged.bytes = staged.bytes.saturating_add(bytes as u64);
    }
    STAGED_WRITES.with(|total| total.set(staged));
}

/// A held [`CommitLock`]; its release is counted before the lock is free.
pub(crate) struct CommitGuard<'a> {
    _guard: std::sync::MutexGuard<'a, ()>,
    releases: Option<&'a AtomicU64>,
    view: &'a CommittedViews,
}

impl Drop for CommitGuard<'_> {
    fn drop(&mut self) {
        if let Some(releases) = self.releases {
            // A panicking holder may have stopped between its writes; readers
            // keep the last whole view.
            if !std::thread::panicking() {
                self.view.publish();
            }
            releases.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl CommitLock {
    /// Take the lock; its release counts as a commit.
    pub(crate) fn lock(&self) -> std::result::Result<CommitGuard<'_>, ()> {
        let guard = self.wait()?;
        Ok(CommitGuard {
            _guard: guard,
            releases: Some(&self.releases),
            view: &self.view,
        })
    }

    /// Take the lock to read only; its release is not counted.
    fn lock_to_read(&self) -> std::result::Result<CommitGuard<'_>, ()> {
        let guard = self.wait()?;
        Ok(CommitGuard {
            _guard: guard,
            releases: None,
            view: &self.view,
        })
    }

    /// Take the lock, marking the wait on a worker thread's probe: a
    /// commit holding it stalls every task of a worker that waits. A wait
    /// for a held lock is added to this thread's
    /// [`commit_lock_wait_on_this_thread`].
    fn wait(&self) -> std::result::Result<std::sync::MutexGuard<'_, ()>, ()> {
        use quil_types::thread_probe::{section, Section};
        let _probe = section(if self.global.load(Ordering::Relaxed) {
            Section::GlobalCommitLockWait
        } else {
            Section::CommitLockWait
        });
        match self.inner.try_lock() {
            Ok(guard) => Ok(guard),
            Err(std::sync::TryLockError::Poisoned(_)) => Err(()),
            Err(std::sync::TryLockError::WouldBlock) => {
                let _wait = quil_types::lock_wait::wait("CRDT commit", || None);
                let asked = std::time::Instant::now();
                self.waiters.fetch_add(1, Ordering::SeqCst);
                let guard = self.inner.lock().map_err(|_| ());
                self.waiters.fetch_sub(1, Ordering::SeqCst);
                let waited = asked.elapsed();
                COMMIT_LOCK_WAIT.with(|total| total.set(total.get().saturating_add(waited)));
                guard
            }
        }
    }

    /// Take the lock only if it is free, to read; its release is not counted.
    fn try_lock_to_read(&self) -> std::result::Result<Option<CommitGuard<'_>>, ()> {
        match self.inner.try_lock() {
            Ok(guard) => Ok(Some(CommitGuard {
                _guard: guard,
                releases: None,
                view: &self.view,
            })),
            Err(std::sync::TryLockError::WouldBlock) => Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => Err(()),
        }
    }

    /// Counted releases so far.
    fn releases(&self) -> u64 {
        self.releases.load(Ordering::SeqCst)
    }

    /// Threads waiting for the lock now. While one thread holds it, nobody
    /// else stops waiting, so a holder that sees a waiter keeps seeing it.
    fn waiters(&self) -> usize {
        self.waiters.load(Ordering::SeqCst)
    }
}

/// What [`HypergraphCrdt::publish_proposal_snapshot`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalSnapshot {
    Published,
    /// Nothing: the shard no longer has the proposal's roots.
    Moved,
    /// Nothing: the commit lock was held.
    Busy,
}

/// How the tree of an orphaned head marker came to hold nothing, read from the
/// records the store still has of the phase
/// ([`HypergraphCrdt::orphaned_phase_cause`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrphanedPhaseCause {
    /// No record of a removes phase is left: a reset deletes them with the
    /// tree. A store that lost both looks the same.
    Emptied,
    /// A record is left, which a completed reset deletes.
    Lost,
    /// The records do not tell, and why.
    Unknown(String),
}

impl std::fmt::Display for OrphanedPhaseCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Emptied => f.write_str(
                "an old reset emptied it, or the store lost it with its records: none is left",
            ),
            Self::Lost => f.write_str(
                "the store lost it, or a reset stopped midway: it still holds records of it",
            ),
            Self::Unknown(reason) => {
                write!(
                    f,
                    "emptied by an old reset or lost, which is unknown: {reason}"
                )
            }
        }
    }
}

/// Records one page of a phase's record check reads.
const PHASE_RECORD_PAGE: usize = 64;

const PHASE_STR: [(&str, &str); 4] = [
    ("vertex", "adds"),
    ("vertex", "removes"),
    ("hyperedge", "adds"),
    ("hyperedge", "removes"),
];

/// Whether `store` holds a record of a leaf of the phase `phase_idx` of `app`.
/// In a removes phase every record is one, and all are empty: a sync or rewind
/// deletes those of the leaves it drops. In an adds phase both leave an empty
/// record for a dropped leaf, which does not count.
pub fn holds_phase_record(
    store: &dyn HypergraphStore,
    app: &[u8; 32],
    phase_idx: usize,
) -> Result<bool> {
    let mut after = None;
    loop {
        let page = page_phase_records(store, app, phase_idx, after.as_ref())?;
        if page.holds || page.next.is_none() {
            return Ok(page.holds);
        }
        after = page.next;
    }
}

/// One page of [`holds_phase_record`].
struct PhaseRecordPage {
    /// Whether it holds a record that counts.
    holds: bool,
    /// Its records, those that do not count included.
    records: usize,
    /// Where the next page starts, if there is one.
    next: Option<[u8; 32]>,
}

fn page_phase_records(
    store: &dyn HypergraphStore,
    app: &[u8; 32],
    phase_idx: usize,
    after: Option<&[u8; 32]>,
) -> Result<PhaseRecordPage> {
    let shard = ShardKey {
        l1: crate::addressing::get_bloom_filter_indices(app, 256, 3),
        l2: *app,
    };
    let (set, kind) = PHASE_STR[phase_idx];
    let limits = quil_types::store::VertexPageLimits {
        max_entries: PHASE_RECORD_PAGE,
        max_bytes: usize::MAX,
    };
    let page = store.page_vertex_underlying_fixed(set, kind, &shard, app, after, limits)?;
    let removes = phase_idx % 2 == 1;
    let holds = page
        .entries
        .iter()
        .any(|(_, blob)| removes || !blob.is_empty());
    let last = page.entries.last().map(|(address, _)| *address);
    Ok(PhaseRecordPage {
        holds,
        records: page.entries.len(),
        next: last.filter(|_| page.has_more),
    })
}

/// Bound the readable data held by one sync write batch. A large bootstrap
/// commits several batches, each with its leaves and blobs in one transaction.
pub const MAX_SYNC_CHUNK_BYTES: usize = 64 * 1024 * 1024;
/// Four batched blob reads' worth, fetched in flight together: at 256 a
/// multi-million-leaf bootstrap waited out one round trip per 256 leaves.
pub const MAX_SYNC_CHUNK_LEAVES: usize = 1024;

/// Committed phase roots and a database snapshot captured under the same commit
/// lock. Metadata (cursor, outgoing history) must be read from this handle, not
/// from the live store. The caller still establishes authenticated data readiness
/// and excludes concurrent layout changes/external synchronization.
pub struct CommittedShardSnapshot {
    pub roots: [[u8; 32]; 4],
    pub records: Arc<dyn quil_types::store::SnapshotReadable>,
}

/// `(version, vertex key, blob)` of a GLOBAL vertex at a retained root.
type GlobalVertexAt = (u64, Vec<u8>, Vec<u8>);

/// GLOBAL vertex reads at retained roots over one committed view
/// ([`HypergraphCrdt::committed_global_view`]). Every read of one view sees
/// the same commits; none waits for the commit lock.
pub struct CommittedGlobalView(Arc<dyn quil_types::store::SnapshotReadable>);

impl CommittedGlobalView {
    /// The blob of the GLOBAL vertex at `data_address` in the tree whose root
    /// is `root`: the read [`HypergraphCrdt::global_vertex_present_at_root`]
    /// makes under the commit lock. A root this view does not index is
    /// `ExecutionUnavailable`, as there.
    pub fn vertex_blob_at_root(
        &self,
        root: &[u8; 32],
        data_address: &[u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        Ok(self
            .vertex_at_root(root, data_address)?
            .map(|(_, _, blob)| blob))
    }

    /// `(version, vertex key, blob)` of the GLOBAL vertex at `data_address`
    /// at `root`: what [`HypergraphCrdt::global_vertex_blob_at_root`] reads
    /// under the commit lock.
    fn vertex_at_root(
        &self,
        root: &[u8; 32],
        data_address: &[u8; 32],
    ) -> Result<Option<GlobalVertexAt>> {
        let app = [0xff; 32];
        let (version, _) = self
            .0
            .root_version("vertex", "adds", &app, root)?
            .ok_or_else(|| {
                QuilError::ExecutionUnavailable("historical global reward root unavailable".into())
            })?;
        let shard = ShardKey {
            l1: [0; 3],
            l2: app,
        };
        let mut vertex = app.to_vec();
        vertex.extend_from_slice(data_address);
        let blob = self
            .0
            .vertex_underlying_at("vertex", "adds", &shard, &vertex, version)?;
        Ok(blob.map(|blob| (version, vertex, blob)))
    }
}

/// The serving read of GLOBAL vertex proofs at retained roots, for client
/// and peer RPCs: the mint claim witness, the reward witness and a peer's
/// `global_vertex_proof`. Roots, versions and blobs come from one committed
/// view and proofs from the forest, none waiting for the commit lock, so a
/// GLOBAL finalization holding it while it executes a frame (minutes for a
/// large proof) holds up no answer. A proof is the one
/// [`HypergraphCrdt::global_vertex_membership_at_root`] builds for the root.
///
/// Execution (the mint and mint claim in `mint.rs`, delivery, frame
/// validation) keeps that locked live read on purpose: what it accepts must
/// not depend on when a view was last published.
pub struct ServedGlobalReads<'a> {
    crdt: &'a HypergraphCrdt,
    view: CommittedGlobalView,
}

impl ServedGlobalReads<'_> {
    /// Whether this view indexes the GLOBAL prover-shard root `root` and the
    /// forest still holds it at that version:
    /// [`HypergraphCrdt::global_root_available`] read through the view, so a
    /// root chosen here is one [`Self::membership`] can read.
    pub fn root_available(&self, root: &[u8; 32]) -> Result<bool> {
        let app = [0xff; 32];
        let Some((version, _)) = self.view.0.root_version("vertex", "adds", &app, root)? else {
            return Ok(false);
        };
        let forest = self.crdt.forest.read().map_err(|_| {
            QuilError::ExecutionUnavailable("historical global reward forest poisoned".into())
        })?;
        Ok(matches!(
            forest.shard_phase_root(&app, PHASES[0], version),
            Ok(Some(found)) if found == *root
        ))
    }

    /// The blob of the GLOBAL vertex at `data_address` at `root`, read from
    /// this view without a proof
    /// ([`CommittedGlobalView::vertex_blob_at_root`]).
    pub fn vertex_blob_at_root(
        &self,
        root: &[u8; 32],
        data_address: &[u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        self.view.vertex_blob_at_root(root, data_address)
    }

    /// The membership proof of the GLOBAL vertex at `data_address` at `root`,
    /// checked against `root`. A retention prune racing the proof read leaves
    /// a proof that fails to build or to verify: `ExecutionUnavailable`, as
    /// for a root no longer retained.
    pub fn membership(
        &self,
        root: &[u8; 32],
        data_address: &[u8; 32],
    ) -> Result<Option<quil_forest::VertexMembershipProof>> {
        let Some((version, vertex, blob)) = self.view.vertex_at_root(root, data_address)? else {
            return Ok(None);
        };
        self.crdt
            .prove_global_vertex(root, version, &vertex, &blob)
            .map(Some)
    }
}

/// An authenticated diff whose complete reconstruction was checked before
/// the first write. Only `apply_sync_chunk` advances it, after durable commit.
pub struct ForestSyncPlan {
    store: Arc<dyn HypergraphStore>,
    shard_id: Vec<u8>,
    phase_idx: usize,
    bit_path: Vec<bool>,
    base_version: Option<u64>,
    target_root: [u8; 32],
    /// The local root under `bit_path` this was planned against.
    planned_from: [u8; 32],
    repair_existing: bool,
    // None removes a local leaf the source lacks. An add leaf's historical
    // blob versions remain available; the new version stores an absent/empty
    // blob. A removes leaf's blob versions are deleted: any blob there hides
    // its vertex.
    leaves: Vec<([u8; 32], Option<Vec<u8>>)>,
    next: usize,
    /// Leaves absent from the source are removed: a pinned GLOBAL add phase,
    /// or an application shard's sync asked for it.
    removals: bool,
    /// See [`Self::hold_view`].
    hold: bool,
    /// See [`Self::part_of_install`].
    install: bool,
    /// Chunks installed and rebases taken since prepared; logged when the
    /// last chunk's subtree differs from the source.
    chunks: u32,
    rebases: u32,
}

impl ForestSyncPlan {
    pub fn remaining(&self) -> &[([u8; 32], Option<Vec<u8>>)] {
        &self.leaves[self.next..]
    }
    pub fn target_root(&self) -> [u8; 32] {
        self.target_root
    }
    /// Whether a sync prepared afresh resumes from the chunks this plan
    /// installed: it diffs against them. A repair of legacy state audits
    /// every leaf again, so stopping it part way loses its progress.
    pub fn resumable(&self) -> bool {
        !self.repair_existing
    }
    /// Withhold the shard's committed state from the first chunk this plan
    /// installs, in that chunk's commit, until
    /// [`HypergraphCrdt::checkpoint_synced_view`] records the frame the
    /// synced state belongs to. A sync's last chunk otherwise publishes the
    /// synced records with the cursor of the state before them.
    pub fn hold_view(&mut self) {
        self.hold = true;
    }
    /// The local root under the synced path when this was planned.
    pub fn planned_from(&self) -> [u8; 32] {
        self.planned_from
    }
    /// List the shard as partly installed ([`SYNC_INSTALL_SCOPE`]) in the
    /// commit of the first chunk this plan installs: the phase is one of
    /// four that only together are a frame's state.
    pub fn part_of_install(&mut self) {
        self.install = true;
    }
}

/// A forest sync step whose reconstructed subtree was checked against its
/// source, and what the sync knew there; logged by [`sync_step_error`].
struct SyncStep<'a> {
    /// The step's name, its error's prefix.
    step: &'a str,
    shard: &'a [u8],
    phase: usize,
    bit_path_bits: usize,
    base_version: Option<u64>,
    staged_version: u64,
    /// Chunks installed before this one; 0 for a step that is not chunked.
    chunk: u32,
    chunk_leaves: usize,
    planned_leaves: usize,
    rebases: u32,
}

/// A forest commit's failure with its whole cause chain: the JMT wraps the
/// store's error in a "failed to insert key" context, so `{e}` alone hid
/// whether a read cap, a missing node or an I/O error stopped the commit.
fn forest_commit_error(what: &str, e: anyhow::Error) -> QuilError {
    QuilError::ExecutionUnavailable(format!("{what}: {e:#}"))
}

/// A forest sync step's error, prefixed with the step's name. A
/// reconstructed subtree differing from its source also warns once with
/// the step's context and both roots (first 8 bytes): the one place every
/// sync step logs it.
fn sync_step_error(e: anyhow::Error, at: SyncStep<'_>) -> QuilError {
    if let Some(mismatch) = e.downcast_ref::<quil_forest::SubtreeRootMismatch>() {
        // Which of a confinement mid-sync, an unaligned child path or a
        // chunked reconstruction differing from the preview it was:
        // answered from operators' warnings.
        tracing::warn!(
            shard = %hex::encode(at.shard),
            phase = at.phase,
            bit_path_bits = at.bit_path_bits,
            base_version = ?at.base_version,
            staged_version = at.staged_version,
            chunk = at.chunk,
            chunk_leaves = at.chunk_leaves,
            planned_leaves = at.planned_leaves,
            rebases = at.rebases,
            expected_root = %hex::encode(&mismatch.expected[..8]),
            staged_root = %hex::encode(&mismatch.staged[..8]),
            "{}: {mismatch}",
            at.step
        );
    }
    // `{e:#}`: a staged phase commits through the JMT, whose "failed to
    // insert key" context would otherwise hide the cause.
    QuilError::Internal(format!("{}: {e:#}", at.step))
}

/// What [`HypergraphCrdt::checkpoint_synced_view`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncedViewCheckpoint {
    /// The cursor before; `None` when absent.
    pub previous: Option<u64>,
    /// Whether a held sync's records were withheld until this checkpoint.
    pub held: bool,
}

/// The local tree moved under a sync in progress (see
/// [`HypergraphCrdt::rebase_phase_sync`]).
pub const SYNC_PHASE_ADVANCED: &str = "sync phase advanced";
/// Local writes were staged but not yet committed when a chunk was installed.
pub const SYNC_STAGED_WRITES: &str = "sync phase has staged local writes";

/// Whether `error` reports that the local tree moved under a sync.
pub fn sync_phase_advanced(error: &QuilError) -> bool {
    matches!(error, QuilError::ExecutionUnavailable(m) if m.starts_with(SYNC_PHASE_ADVANCED))
}

/// Whether `error` reports staged, uncommitted local writes in the way.
pub fn sync_staged_writes(error: &QuilError) -> bool {
    matches!(error, QuilError::ExecutionUnavailable(m) if m.starts_with(SYNC_STAGED_WRITES))
}

/// The pinned root of phase `phase_idx` of a sync asked to remove what its
/// source lacks: `pinned` holds the application shard's four phase roots, and
/// the sync's `anchor` is this phase's. Anything else is refused, so an
/// unpinned or half-pinned source never decides what is removed.
fn removal_root(
    pinned: &[Vec<u8>],
    shard_id: &[u8],
    phase_idx: usize,
    bit_path: &[bool],
    anchor: Option<quil_forest::SubtreeSyncAnchor>,
) -> Result<[u8; 32]> {
    use quil_forest::SubtreeSyncAnchor::{AppRoot, SubtreeRoot};
    let roots: Vec<[u8; 32]> = pinned
        .iter()
        .filter_map(|root| root.as_slice().try_into().ok())
        .collect();
    let anchored = match anchor {
        Some(SubtreeRoot(root)) => Some(root),
        Some(AppRoot(root)) if bit_path.is_empty() => Some(root),
        _ => None,
    };
    match roots.get(phase_idx) {
        Some(root)
            if pinned.len() == 4
                && roots.len() == 4
                && shard_id.len() == 32
                && shard_id != [0xff; 32]
                && anchored == Some(*root) =>
        {
            Ok(*root)
        }
        _ => Err(QuilError::InvalidArgument(
            "a sync removes leaves only with an application shard's four roots pinned".into(),
        )),
    }
}

/// Tombstones carry the removed blob's size, but store an empty blob. The
/// authenticated leaf itself supplies everything needed to reconstruct them.
pub fn sync_blob_matches(phase_idx: usize, leaf: &[u8], blob: &[u8]) -> Result<bool> {
    if phase_idx >= 4 || leaf.len() != 40 {
        return Ok(false);
    }
    if blob.is_empty() {
        return Ok(leaf[..32] == [0; 32] && (phase_idx % 2 == 1 || leaf[32..] == [0; 8]));
    }
    Ok(quil_tries::vertex_leaf_value(blob)? == leaf)
}

/// Whether a synced vertex blob carries a field value its commitment does not
/// bind (a leaf with a `hash_target`). GLOBAL records never do, apart from the
/// domain's metadata vertex, so with the vertex value binding scheduled a sync
/// refuses such a GLOBAL blob: the authenticated leaf would not cover the
/// field values the node later reads from it.
pub fn sync_blob_has_unbound_values(blob: &[u8]) -> bool {
    quil_tries::deserialize_go_tree(blob)
        .ok()
        .flatten()
        .is_some_and(|root| root.has_unbound_value())
}

/// A confidential field (`hypergraph_intrinsic::confidential`): `[commitment
/// 32][kem_ct 1039][nonce 12][u32 LE aead_len][aead_ct]`, its commitment the
/// leaf's `hash_target`.
const CONFIDENTIAL_HEADER_LEN: usize = 32 + 1039 + 12 + 4;
/// A pre-2.1 verifiable encryption (Go `MPCitHVerEnc.ToBytes`): 621 bytes
/// ending in its 57-byte statement, the leaf's `hash_target`.
const LEGACY_VERENC_LEN: usize = 621;
const LEGACY_VERENC_STATEMENT_AT: usize = 564;
/// Both encrypted field kinds sit at big-endian `u64` index keys
/// (`encrypted_to_vertex_tree`, Go `EncryptedToVertexTree`).
const ENCRYPTED_FIELD_KEY_LEN: usize = 8;

/// Whether the commitment over a vertex's field tree binds `leaf`'s value. A
/// leaf with a `hash_target` commits the target in place of its value (with
/// no mark telling the two apart), so its value is bound only by a relation
/// to the target the node checks here. Each class that legitimately carries
/// one has such a relation:
/// - a sealed sub-tree (a metadata vertex's seals, a token's configuration):
///   the target is the content digest of the tree the value holds, and its
///   reader finds each of its leaves by key, so another value read as
///   another configuration would need a SHA-512 second preimage;
/// - a confidential field at an index key: the value leads with the target as
///   its commitment, which its reader checks the opened plaintext against
///   (a hash of salt and plaintext). The ciphertext is not bound, as it is not
///   for the writer either: a source can make it unreadable, never read as
///   another plaintext;
/// - a pre-2.1 verifiable encryption at an index key: the value ends in the
///   target as its statement.
///
/// The encrypted kinds hold only at index keys: elsewhere an honest 32- or
/// 57-byte field could be moved into the target and served behind a
/// fabricated ciphertext. Records keyed by schema order (coins, registry
/// records, settlement and delivery records) never carry a target.
fn leaf_value_bound(leaf: &quil_tries::LeafNode) -> bool {
    let (value, target) = (leaf.value.as_slice(), leaf.hash_target.as_slice());
    if target.is_empty() {
        return true;
    }
    let sealed = quil_tries::deserialize_go_tree(value).is_ok_and(|root| {
        let tree = quil_tries::VectorCommitmentTree { root };
        tree.content_digest() == target && tree.unreachable_leaf().is_none()
    });
    if sealed {
        return true;
    }
    if leaf.key.len() != ENCRYPTED_FIELD_KEY_LEN {
        return false;
    }
    let confidential = value.len() >= CONFIDENTIAL_HEADER_LEN
        && value[..32] == *target
        && <[u8; 4]>::try_from(&value[CONFIDENTIAL_HEADER_LEN - 4..CONFIDENTIAL_HEADER_LEN])
            .is_ok_and(|len| {
                u32::from_le_bytes(len) as usize == value.len() - CONFIDENTIAL_HEADER_LEN
            });
    let legacy = value.len() == LEGACY_VERENC_LEN && value[LEGACY_VERENC_STATEMENT_AT..] == *target;
    confidential || legacy
}

/// The key of the first field of a synced vertex blob whose value the
/// authenticated leaf does not bind ([`leaf_value_bound`]), or that a
/// reader does not find at its key, if any: the commitment over the field
/// tree leaves out its root's prefix, so a prefix the keys do not share
/// would hide every field. A blob that is not a field tree is committed as
/// raw bytes, so binds them.
pub fn sync_blob_unbound_field(blob: &[u8]) -> Option<Vec<u8>> {
    let root = quil_tries::deserialize_go_tree(blob).ok().flatten()?;
    let tree = quil_tries::VectorCommitmentTree { root: Some(root) };
    if let Some(leaf) = tree.unreachable_leaf() {
        return Some(leaf.key.clone());
    }
    let mut leaves = Vec::new();
    tree.root.as_ref()?.collect_leaves(&mut leaves);
    leaves
        .into_iter()
        .find(|leaf| !leaf_value_bound(leaf))
        .map(|leaf| leaf.key.clone())
}

/// The field ([`sync_blob_unbound_field`]) for which a sync refuses `blob`
/// at phase `phase_idx`, once the vertex value binding is scheduled. Only
/// vertex adds hold field trees their readers read; other phases' blobs
/// (tombstones, hyperedge atoms) are read as raw bytes.
pub fn sync_blob_refused_field(phase_idx: usize, blob: &[u8]) -> Option<Vec<u8>> {
    if phase_idx != 0 || !quil_types::consensus::vertex_value_binding_scheduled() {
        return None;
    }
    sync_blob_unbound_field(blob)
}

/// Marks an application phase whose confinement commit still needs its
/// records outside the kept shards swept (see `confine_forest`).
fn confinement_sweep_key(app: &[u8; 32], phase_idx: usize) -> Vec<u8> {
    let mut key = b"quil/forest-scope/sweep/v1/".to_vec();
    key.extend_from_slice(app);
    key.push(phase_idx as u8);
    key
}

fn sync_data_key(shard_id: &[u8], phase_idx: usize, bit_path: &[bool]) -> Result<Vec<u8>> {
    if shard_id.len() < 32
        || shard_id.len() > u16::MAX as usize
        || phase_idx >= 4
        || bit_path.len() > 256
    {
        return Err(QuilError::InvalidArgument("invalid sync data scope".into()));
    }
    let mut key = b"quil/forest-sync/verified-blobs/v1/".to_vec();
    key.extend_from_slice(&(shard_id.len() as u16).to_be_bytes());
    key.extend_from_slice(shard_id);
    key.push(phase_idx as u8);
    key.extend_from_slice(&(bit_path.len() as u16).to_be_bytes());
    for chunk in bit_path.chunks(8) {
        key.push(
            chunk
                .iter()
                .enumerate()
                .fold(0, |byte, (i, bit)| byte | (u8::from(*bit) << (7 - i))),
        );
    }
    Ok(key)
}

/// The scopes of one shard whose sync installed some chunks but not the
/// last, as `(phase, bit path)`: a scope is listed from its first partial
/// chunk until it completes, across restarts.
fn sync_incomplete_key(shard_id: &[u8]) -> Vec<u8> {
    let mut key = b"quil/forest-sync/incomplete/v1/".to_vec();
    key.extend_from_slice(&(shard_id.len() as u16).to_be_bytes());
    key.extend_from_slice(shard_id);
    key
}

fn decode_sync_scopes(mut bytes: &[u8]) -> Vec<(u8, Vec<bool>)> {
    let mut scopes = Vec::new();
    while bytes.len() >= 3 {
        let (phase, len) = (bytes[0], u16::from_be_bytes([bytes[1], bytes[2]]) as usize);
        let Some(packed) = bytes.get(3..3 + len.div_ceil(8)) else {
            break;
        };
        scopes.push((
            phase,
            (0..len)
                .map(|i| packed[i / 8] & (0x80 >> (i % 8)) != 0)
                .collect(),
        ));
        bytes = &bytes[3 + packed.len()..];
    }
    scopes
}

fn encode_sync_scopes(scopes: &[(u8, Vec<bool>)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (phase, bits) in scopes {
        bytes.push(*phase);
        bytes.extend_from_slice(&(bits.len() as u16).to_be_bytes());
        for chunk in bits.chunks(8) {
            bytes.push(
                chunk
                    .iter()
                    .enumerate()
                    .fold(0, |byte, (i, bit)| byte | (u8::from(*bit) << (7 - i))),
            );
        }
    }
    bytes
}

/// The scope a held sync ([`ForestSyncPlan::hold_view`]) lists from its
/// first chunk until [`HypergraphCrdt::checkpoint_synced_view`]: no phase
/// has this index, and its empty bit path overlaps every scope.
const SYNC_HOLD_SCOPE: usize = 0xff;

/// The scope an install of a shard's four phases
/// ([`ForestSyncPlan::part_of_install`]) lists at the shard's bit path, from
/// its first chunk until [`HypergraphCrdt::settle_synced_subtree`] finds all
/// four phases whole. No phase has this index. Between two phases the shard
/// holds the state of no frame, and no phase of its own is listed. A pull of
/// the GLOBAL prover tree lists it as well, until
/// [`HypergraphCrdt::settle_prover_tree`].
pub const SYNC_INSTALL_SCOPE: u8 = 0xfe;

/// What [`mark_sync_scopes`] staged for a shard's incomplete scopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScopeChange {
    /// Nothing listed or unlisted.
    Unchanged,
    /// A scope listed or unlisted, with some still listed after.
    Changed,
    /// The last listed scope unlisted: once committed, a committed snapshot
    /// shows the shard's synced state ([`snapshot_sync_incomplete`]).
    Completed,
}

/// Stage [`HypergraphCrdt::checkpoint_synced_view`] in `txn`, under the
/// commit lock, and what it staged for the shard's incomplete scopes.
fn stage_synced_view(
    txn: &dyn quil_types::store::Transaction,
    shard_id: &[u8],
    frame: u64,
    cursor_key: &[u8],
) -> Result<(SyncedViewCheckpoint, ScopeChange)> {
    let previous = txn
        .get(cursor_key)?
        .and_then(|bytes| <[u8; 8]>::try_from(bytes.as_slice()).ok())
        .map(u64::from_be_bytes);
    if previous.is_none_or(|previous| previous < frame) {
        txn.set(cursor_key, &frame.to_be_bytes())?;
    }
    let hold: [(usize, &[bool], bool); 1] = [(SYNC_HOLD_SCOPE, &[], false)];
    let change = mark_sync_scopes(txn, shard_id, &hold)?;
    let held = change != ScopeChange::Unchanged;
    Ok((SyncedViewCheckpoint { previous, held }, change))
}

/// List or unlist each `(phase, bit_path)` among `shard_id`'s incomplete
/// scopes in `txn`, in one write: a store transaction does not read its own
/// writes. Callers hold the commit lock, so the read is current.
fn mark_sync_scopes(
    txn: &dyn quil_types::store::Transaction,
    shard_id: &[u8],
    changes: &[(usize, &[bool], bool)],
) -> Result<ScopeChange> {
    let key = sync_incomplete_key(shard_id);
    let mut scopes = txn
        .get(&key)?
        .map(|bytes| decode_sync_scopes(&bytes))
        .unwrap_or_default();
    let mut changed = false;
    for &(phase_idx, bit_path, incomplete) in changes {
        let scope = (phase_idx as u8, bit_path.to_vec());
        let listed = scopes.contains(&scope);
        match (incomplete, listed) {
            (true, false) => scopes.push(scope),
            (false, true) => scopes.retain(|listed| *listed != scope),
            _ => continue,
        }
        changed = true;
    }
    if !changed {
        return Ok(ScopeChange::Unchanged);
    }
    if scopes.is_empty() {
        txn.delete(&key)?;
        Ok(ScopeChange::Completed)
    } else {
        txn.set(&key, &encode_sync_scopes(&scopes))?;
        Ok(ScopeChange::Changed)
    }
}

/// Unlist in `txn` what a complete subtree at `bit_path` settles of
/// `shard_id`'s incomplete scopes, in phase `phase_idx` or, with `None`, in
/// every phase and the hold ([`SYNC_HOLD_SCOPE`]): a scope at or below the
/// path goes, and one above it keeps its claim on the rest, as the siblings
/// along the path. A download interrupted at a parent before a split, or at
/// a child before a merge, otherwise stays listed over data a later download
/// at another path completed. Callers hold the commit lock.
fn settle_sync_scopes(
    txn: &dyn quil_types::store::Transaction,
    shard_id: &[u8],
    phase_idx: Option<usize>,
    bit_path: &[bool],
) -> Result<ScopeChange> {
    let key = sync_incomplete_key(shard_id);
    let listed = txn
        .get(&key)?
        .map(|bytes| decode_sync_scopes(&bytes))
        .unwrap_or_default();
    let mut kept: Vec<(u8, Vec<bool>)> = Vec::new();
    for (phase, bits) in &listed {
        let hold = usize::from(*phase) == SYNC_HOLD_SCOPE;
        let settles = phase_idx.is_none_or(|settled| settled == usize::from(*phase));
        let mut left = Vec::new();
        if !settles || !bits.iter().zip(bit_path).all(|(a, b)| a == b) {
            left.push(bits.clone());
        } else if !hold {
            // Nothing is left of a scope at or below the path.
            for depth in bits.len()..bit_path.len() {
                let mut sibling = bit_path[..=depth].to_vec();
                sibling[depth] = !sibling[depth];
                left.push(sibling);
            }
        }
        for bits in left {
            let scope = (*phase, bits);
            if !kept.contains(&scope) {
                kept.push(scope);
            }
        }
    }
    if kept == listed {
        return Ok(ScopeChange::Unchanged);
    }
    if kept.is_empty() {
        txn.delete(&key)?;
        Ok(ScopeChange::Completed)
    } else {
        txn.set(&key, &encode_sync_scopes(&kept))?;
        Ok(ScopeChange::Changed)
    }
}

/// Whether `root` is an empty phase's: never written, or an empty tree.
fn empty_phase_root(root: &[u8; 32]) -> bool {
    same_root(root, &[0; 32])
}

/// Whether a phase's subtree at `bit_path`, read as `root` at `version`, is
/// what a sync was to reach. A range of a tree is empty in either form
/// ([`same_root`]). A whole tree reads as zeros only without a version: with
/// one, its root is lost.
fn reaches_target(
    target: &[u8; 32],
    root: &[u8; 32],
    bit_path: &[bool],
    version: Option<u64>,
) -> bool {
    root == target || (same_root(target, root) && (!bit_path.is_empty() || version.is_none()))
}

/// Whether committed snapshot `records` lists any scope of `shard_id` as
/// partly installed by a sync: its records then mix the state before the
/// sync with part of the source's, in any phase.
pub fn snapshot_sync_incomplete(
    records: &dyn quil_types::store::SnapshotReadable,
    shard_id: &[u8],
) -> Result<bool> {
    Ok(records
        .read_record(&sync_incomplete_key(shard_id))?
        .is_some_and(|bytes| !decode_sync_scopes(&bytes).is_empty()))
}

/// Expand a UNIFORM 64-way split `depth` into its complete prefix set: depth 0 ⇒
/// `[[]]` (single shard); depth 1 ⇒ `{[0]..[63]}` (QUIL); etc. Used by the
/// convenience [`HypergraphCrdt::set_shard_partition`].
fn expand_uniform_prefixes(depth: u32) -> Vec<Vec<u32>> {
    let mut prefixes = vec![Vec::new()];
    for _ in 0..depth {
        let mut next = Vec::with_capacity(prefixes.len() * 64);
        for p in &prefixes {
            for i in 0..64u32 {
                let mut q = p.clone();
                q.push(i);
                next.push(q);
            }
        }
        prefixes = next;
    }
    prefixes
}

/// Per-shard committed metadata surfaced to the consensus materializer
/// (`ProverShardUpdate` reads `shard_count`/`state_size`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardMetadata {
    /// The four 32-byte phase roots (`state_roots`).
    pub commitment: Vec<Vec<u8>>,
    pub leaf_count: u64,
    pub size: BigInt,
}

/// Staged, not-yet-committed leaf changes for one (shard, phase): the L3 leaf
/// puts (key → value). All forest deltas are puts — the OR-set never deletes a
/// leaf; it writes tombstones instead.
type PhaseDeltas = BTreeMap<Vec<u8>, Vec<u8>>;
/// Staged per-vertex blobs for one (shard, phase): id → blob (persisted to the
/// store KV at commit; also read before commit).
type PhaseBlobs = BTreeMap<Vec<u8>, Vec<u8>>;

/// One mutation in an ordered, atomically staged batch. Data is borrowed until
/// preparation completes; the batch owns only its changed blobs and leaves.
pub enum Mutation<'a> {
    AddVertex(Location, &'a [u8]),
    RemoveVertex(Location),
    AddHyperedge(Location, &'a [u8]),
    RemoveHyperedge(Location),
    Record(&'a RecordMutation),
}

#[derive(Default)]
struct PreparedMutations {
    deltas: HashMap<(ShardKey, usize), PhaseDeltas>,
    blobs: HashMap<(ShardKey, usize), PhaseBlobs>,
    metadata: Vec<(Vec<u8>, i64, i128)>,
    records: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}
impl PreparedMutations {
    fn read(
        &self,
        crdt: &HypergraphCrdt,
        shard: &ShardKey,
        phase: usize,
        id: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        if let Some(blob) = self
            .blobs
            .get(&(shard.clone(), phase))
            .and_then(|m| m.get(id))
        {
            return Ok(Some(blob.clone()));
        }
        crdt.read_blob_checked(shard, phase, id)
    }

    fn stage(
        &mut self,
        shard: &ShardKey,
        phase: usize,
        id: &[u8],
        blob: &[u8],
        tombstone_size: Option<u64>,
    ) -> Result<()> {
        let leaves = match tombstone_size {
            Some(size) => vec![(
                id[32..64].to_vec(),
                quil_tries::sized_tombstone_leaf_value(size)?,
            )],
            None => HypergraphCrdt::per_vertex_leaf(id, blob)?,
        };
        self.deltas
            .entry((shard.clone(), phase))
            .or_default()
            .extend(leaves);
        self.blobs
            .entry((shard.clone(), phase))
            .or_default()
            .insert(id.to_vec(), blob.to_vec());
        Ok(())
    }

    fn bump(
        &mut self,
        crdt: &HypergraphCrdt,
        shard: &ShardKey,
        location: &Location,
        count: i64,
        size: i128,
    ) {
        if shard.l2 != [0xff; 32] {
            self.metadata.push((
                crdt.sub_shard_id_for(&shard.l2, &location.data_address),
                count,
                size,
            ));
        }
    }

    /// The size the removal tombstone of `id` in phase `phase` records,
    /// staged in this batch, staged before it or committed (0 if none).
    fn tombstone_size(
        &self,
        crdt: &HypergraphCrdt,
        shard: &ShardKey,
        phase: usize,
        id: &[u8],
    ) -> Result<u64> {
        let key = &id[32..64];
        if let Some(value) = self
            .deltas
            .get(&(shard.clone(), phase))
            .and_then(|leaves| leaves.get(key))
        {
            return Ok(quil_forest::vertex_leaf_size(value) as u64);
        }
        crdt.staged_tombstone_size(shard, phase, key)
    }
}

/// Own drained work until durable commit succeeds. On failure, restore older
/// entries without overwriting newer writes staged while the commit ran.
struct PendingCommit<'a> {
    crdt: &'a HypergraphCrdt,
    deltas: HashMap<(ShardKey, usize), PhaseDeltas>,
    blobs: HashMap<(ShardKey, usize), PhaseBlobs>,
    records: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    committed: bool,
}
impl Drop for PendingCommit<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut pending = self.crdt.pending.write().unwrap();
        let mut blobs = self.crdt.pending_blobs.write().unwrap();
        for (phase, entries) in std::mem::take(&mut self.deltas) {
            let target = pending.entry(phase).or_default();
            for (key, value) in entries {
                target.entry(key).or_insert(value);
            }
        }
        for (phase, entries) in std::mem::take(&mut self.blobs) {
            let target = blobs.entry(phase).or_default();
            for (key, value) in entries {
                target.entry(key).or_insert(value);
            }
        }
        let mut records = self.crdt.pending_records.write().unwrap();
        for (key, value) in std::mem::take(&mut self.records) {
            records.entry(key).or_insert(value);
        }
    }
}

#[path = "application_state.rs"]
mod application_state;
pub use application_state::{ApplicationChange, ApplicationState};

#[path = "tree_gaps.rs"]
mod tree_gaps;

#[path = "execution_capture.rs"]
mod execution_capture;
pub use execution_capture::{
    ExecutionCapture, ExecutionFork, ExecutionForkLimits, ExecutionMetadataUsage,
    PreparedCrdtAdoption,
};

/// Identifies the CRDT whose coarse forest-write barrier is held. Maintenance
/// routines may use it without reacquiring the same non-reentrant lock.
pub struct ForestWriteGuard<'a> {
    source: &'a HypergraphCrdt,
    _guard: std::sync::MutexGuard<'a, ()>,
}

/// What [`HypergraphCrdt::confine_forest`] did: confinement commits, deleted
/// node and stale records, and leaf-key ranges deleted, the top nodes of
/// dropped subtrees kept for older versions' proofs until the retention
/// pruner reaches them, and the lineages whose subtree a commit dropped
/// ([`HypergraphCrdt::confine_forest_recording`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ForestConfinement {
    pub commits: usize,
    pub nodes: usize,
    pub retained_nodes: usize,
    pub stale_records: usize,
    pub key_ranges: usize,
    pub dropped_lineages: Vec<Vec<u8>>,
    /// The path of a running install that reaches outside the kept shards:
    /// its application was left as it was, for a later pass.
    pub installing: Option<Vec<bool>>,
    /// The caller's condition to go on failed before the confinement
    /// finished; the rest waits for a later pass.
    pub stopped: bool,
    /// The first compaction that failed or was withheld: its tree's records
    /// are deleted, the space they held is not freed, and a later pass
    /// sweeps and compacts that tree again.
    pub compaction_failed: Option<String>,
}

/// A shard filter whose frame history a store keeps, and the writes that
/// record that a confinement dropped its subtree
/// ([`HypergraphCrdt::confine_forest_recording`]).
pub type LineageRecord = (Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>);

/// Each size bucket staging changed since the last commit, with its value
/// before (`None`: absent).
type SizePreImages = HashMap<Vec<u8>, Option<(u64, i128)>>;

#[cfg(test)]
mod supply_observer_tests {
    use super::*;
    use quil_types::store::LocalVertexCommitObserver;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Observer {
        removed: std::sync::Mutex<Vec<Vec<u8>>>,
        invalidations: AtomicUsize,
        panic_after_first: bool,
    }

    impl Observer {
        fn new(panic_after_first: bool) -> Self {
            Self {
                removed: std::sync::Mutex::new(Vec::new()),
                invalidations: AtomicUsize::new(0),
                panic_after_first,
            }
        }
    }

    impl LocalVertexCommitObserver for Observer {
        fn committed<'a>(&self, _: &mut dyn Iterator<Item = (&'a [u8], &'a [u8])>) {}

        fn removed<'a>(&self, keys: &mut dyn Iterator<Item = &'a [u8]>) {
            for key in keys {
                self.removed.lock().unwrap().push(key.to_vec());
                assert!(!self.panic_after_first, "simulated cache failure");
            }
        }

        fn watches_sync(&self, app: &[u8]) -> bool {
            app == [7; 32]
        }
        fn invalidated(&self) {
            self.invalidations.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[test]
    fn removal_chain_replays_consumed_prefix_after_observer_panic() {
        let first = Arc::new(Observer::new(true));
        let second = Arc::new(Observer::new(false));
        let chain = ChainedLocalVertexObserver {
            first,
            second: second.clone(),
        };
        let keys = [[1; 64], [2; 64]];
        chain.removed(&mut keys.iter().map(|key| key.as_slice()));
        assert_eq!(
            *second.removed.lock().unwrap(),
            keys.iter().map(|key| key.to_vec()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn execution_keys_are_bounded_deduplicated_and_filtered_before_overflow() {
        struct KeyObserver;
        impl LocalVertexCommitObserver for KeyObserver {
            fn committed<'a>(&self, _: &mut dyn Iterator<Item = (&'a [u8], &'a [u8])>) {}
            fn execution_key_domains(&self) -> &'static [[u8; 32]] {
                &[[7; 32]]
            }
        }
        let mut changes = ExecutionVertexChanges::new(Arc::new(KeyObserver)).unwrap();
        let mut key = [8; 64];
        for n in 0..=MAX_EXECUTION_OBSERVER_KEYS {
            key[32..40].copy_from_slice(&(n as u64).to_be_bytes());
            changes.record(&key);
        }
        assert!(changes.keys.is_empty());
        assert!(!changes.overflowed);
        key[..32].fill(7);
        // Fill the shared limit; duplicate addresses must not consume capacity.
        for n in 0..MAX_EXECUTION_OBSERVER_KEYS {
            key[32..40].copy_from_slice(&(n as u64).to_be_bytes());
            changes.record(&key);
            changes.record(&key);
        }
        assert_eq!(changes.keys.len(), MAX_EXECUTION_OBSERVER_KEYS);
        assert!(!changes.overflowed);
        key[32..40].copy_from_slice(&(MAX_EXECUTION_OBSERVER_KEYS as u64).to_be_bytes());
        changes.record(&key);
        assert!(changes.keys.is_empty());
        assert!(changes.overflowed);
        changes.record(&[7; 64]);
        assert!(changes.keys.is_empty());
    }

    #[test]
    fn vertex_removes_sync_invalidates_only_interested_observers() {
        let crdt = HypergraphCrdt::new(
            Arc::new(crate::testing::MemStore::new()),
            Arc::new(crate::testing::StubProver),
        );
        let observer = Arc::new(Observer::new(false));
        crdt.set_local_vertex_observer(observer.clone());
        crdt.invalidate_local_observer_after_sync(&[7; 32], 1);
        assert_eq!(observer.invalidations.load(Ordering::Acquire), 1);
        crdt.invalidate_local_observer_after_sync(&[8; 32], 1);
        crdt.invalidate_local_observer_after_sync(&[7; 32], 2);
        assert_eq!(observer.invalidations.load(Ordering::Acquire), 1);
    }
}

struct ChainedLocalVertexObserver {
    first: Arc<dyn quil_types::store::LocalVertexCommitObserver>,
    second: Arc<dyn quil_types::store::LocalVertexCommitObserver>,
}

impl quil_types::store::LocalVertexCommitObserver for ChainedLocalVertexObserver {
    fn committed<'a>(&self, vertices: &mut dyn Iterator<Item = (&'a [u8], &'a [u8])>) {
        let mut consumed = Vec::new();
        let mut first = (&mut *vertices).inspect(|vertex| consumed.push(*vertex));
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.first.committed(&mut first)
        }))
        .is_err()
        {
            tracing::warn!("first local vertex observer panicked after durable commit");
        }
        drop(first);
        self.second
            .committed(&mut consumed.into_iter().chain(vertices));
    }

    fn removed<'a>(&self, keys: &mut dyn Iterator<Item = &'a [u8]>) {
        let mut consumed = Vec::new();
        let mut first = (&mut *keys).inspect(|key| consumed.push(*key));
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.first.removed(&mut first)
        }))
        .is_err()
        {
            tracing::warn!("first local vertex removal observer panicked after durable commit");
        }
        drop(first);
        self.second.removed(&mut consumed.into_iter().chain(keys));
    }

    fn watches_sync(&self, app: &[u8]) -> bool {
        self.first.watches_sync(app) || self.second.watches_sync(app)
    }

    fn invalidated(&self) {
        self.first.invalidated();
        self.second.invalidated();
    }
}

// Optional, per-observer execution journals. They contain addresses only, and
// grow only for apps the observer opted into. Overflow degrades that observer
// to one invalidation at publication, never a failed canonical execution.
#[derive(Clone)]
struct ExecutionVertexChanges {
    observer: Arc<dyn quil_types::store::LocalVertexCommitObserver>,
    domains: &'static [[u8; 32]],
    keys: std::collections::BTreeSet<[u8; 64]>,
    overflowed: bool,
    max_keys: usize,
}

impl ExecutionVertexChanges {
    fn new(observer: Arc<dyn quil_types::store::LocalVertexCommitObserver>) -> Option<Self> {
        let domains = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            observer.execution_key_domains()
        }))
        .ok()?;
        if domains.is_empty() {
            return None;
        }
        Some(Self {
            observer,
            domains,
            keys: Default::default(),
            overflowed: false,
            max_keys: MAX_EXECUTION_OBSERVER_KEYS,
        })
    }

    fn clone_bounded(&self, max_keys: usize) -> Self {
        let overflowed = self.overflowed || self.keys.len() > max_keys;
        Self {
            observer: self.observer.clone(),
            domains: self.domains,
            keys: if overflowed {
                Default::default()
            } else {
                self.keys.clone()
            },
            overflowed,
            max_keys,
        }
    }

    fn record(&mut self, key: &[u8]) {
        if self.overflowed || key.len() != 64 || !self.watches_app(key) {
            return;
        }
        let key: [u8; 64] = key.try_into().expect("checked address width");
        if self.keys.len() == self.max_keys && !self.keys.contains(&key) {
            self.keys.clear();
            self.overflowed = true;
        } else {
            self.keys.insert(key);
        }
    }

    fn watches_app(&self, app: &[u8]) -> bool {
        app.get(..32)
            .is_some_and(|app| self.domains.iter().any(|domain| domain.as_slice() == app))
    }
}

/// The forest-native hypergraph CRDT.
pub struct HypergraphCrdt {
    /// Key-value store: per-vertex blobs, the shard-commit cache, the cursor.
    store: Arc<dyn HypergraphStore>,
    /// Legacy KZG inclusion prover — retained only for the [`prover`](Self::prover)
    /// accessor that a few callers still use to commit ancillary KZG sub-trees.
    /// The CRDT's own state commitment never uses it.
    prover: Arc<dyn InclusionProver>,
    /// The state-commitment forest (JMT). `in_memory` by default so
    /// `MemStore`-backed tests work; production installs the namespaced RocksDB
    /// forest via [`set_forest`](Self::set_forest).
    forest: RwLock<Forest>,
    /// Set while a GLOBAL leader tries its own proposal here
    /// ([`Self::limit_trial`]).
    pub(crate) trial: std::sync::OnceLock<Arc<crate::trial_limit::TrialLimit>>,
    /// Monotonic JMT commit version (roots are content-addressed, so only
    /// monotonicity matters).
    forest_version: AtomicU64,
    /// Coarse serialization for FOREST WRITES. Global-frame materialization
    /// (a whole verify + apply + commit) and prover-tree SYNC both mutate the
    /// forest; they must never interleave. Without this a sync — fired by a
    /// prover-root mismatch — can advance the forest out from under a
    /// materialize's pre-apply prover-root verify (which then reads state AHEAD
    /// of N-1 and forks the root, firing another sync: a self-amplifying loop).
    /// Both the materializer and the syncer hold this for their WHOLE operation,
    /// enforcing the single-writer, monotonic forest invariant.
    forest_write_lock: std::sync::Mutex<()>,
    /// Deterministic per-frame global-prover-shard root: `frame N → the prover
    /// vertex-adds root AFTER materializing frame N`. Written by the frame
    /// materializer the instant it finishes frame N; read by BOTH the leader
    /// (which binds `prover_root_at(N-1)` — the PARENT root — into frame N's
    /// header) and the follower's pre-apply cross-check (which compares its own
    /// `prover_root_at(N-1)`). This replaces reading the LIVE forest at proposal
    /// time, which is RACY: the async materializer may or may not have advanced
    /// the forest to frame N by the moment the leader proposes N, so a live read
    /// lands on N-1 or N unpredictably and forks the commitment. All nodes
    /// materialize a frame to the identical root, so this map is identical
    /// network-wide. Bounded to the most recent frames.
    prover_root_by_frame: RwLock<std::collections::BTreeMap<u64, Vec<u8>>>,
    /// Network world-state size (`total_size`) at the END of each materialized
    /// global frame, recorded with the prover root. The leader stamps
    /// `world_size_at(N-1)` on global frame N and voters check it, so the size
    /// every venue prices from is certified by global consensus.
    world_size_by_frame: RwLock<std::collections::BTreeMap<u64, u64>>,
    /// The exact JMT version each `(shard, phase)` tree was last committed at.
    /// `get_with_proof`/`get_root_hash_option` need the precise version a tree
    /// was written at (they do not walk back to the latest ≤ v), and each
    /// phase commits at its own `next_forest_version()`, so a global
    /// `forest_version` snapshot does not identify a specific tree's head.
    /// The producer ([`build_membership_proof`](Self::build_membership_proof))
    /// reads this to prove against the tree's current root.
    /// Keyed by `(shard_id, phase)` where `shard_id` is the forest tree id:
    /// `addr_path_shard_id(app, prefix)`. For a single-shard app that is just
    /// the app address (`shard.l2`); for a split app (QUIL) it is the app
    /// address ‖ the sub-shard prefix, so each of the 64 sub-shard trees tracks
    /// its own version.
    phase_versions: RwLock<SharedMap<(Vec<u8>, usize), u64>>,
    /// The exact JMT version each Level-1 global bucket tree (keyed by first
    /// address byte `0..=255`) was last committed at — the L1 analogue of
    /// [`phase_versions`](Self::phase_versions). Seeded from the persisted
    /// head marker (`forest.read_global_head_version`, written by the
    /// migration and every live commit) so version-exact reads
    /// ([`global_commitments`](Self::global_commitments)) address the current
    /// bucket root across restarts and on the mem backend.
    global_versions: RwLock<HashMap<u8, u64>>,
    /// Apps that split into address-path sub-shards, mapped to their COMPLETE
    /// shard-prefix set (each prefix a `ShardInfo.prefix`: QUIL 6-bit indices or
    /// split-marker bytes — see [`canonical_shard_bit_paths`]). Absent ⇒ the app
    /// is a single shard (the default — every unsplit app). The node populates
    /// this from the shards store so `commit_inner` splits + aggregates exactly
    /// the apps' real, possibly non-uniform, shard sets (matching the converter).
    #[allow(clippy::type_complexity)]
    app_shard_prefixes: RwLock<SharedMap<[u8; 32], Vec<Vec<u32>>>>,
    /// DEEP-BIFURCATION: each app's shard address BIT-PATHS, stored
    /// DIRECTLY (not derived from `app_shard_prefixes` via
    /// `canonical_shard_bit_paths`, which can't carry a bit-path that skips
    /// uniform bits). When present for an app, [`Self::shard_bit_paths`] returns
    /// these; absent ⇒ it falls back to canonical of `app_shard_prefixes`. MUST
    /// be index-aligned with `app_shard_prefixes` (same order/count) — the routing
    /// indexes both. Empty by default (canonical source); populated at the
    /// deep-bifurcation flag day.
    #[allow(clippy::type_complexity)]
    app_shard_bit_paths: RwLock<SharedMap<[u8; 32], Vec<Vec<bool>>>>,
    /// Layout changes whose size buckets have not yet been rebuilt. Capturing
    /// such an intermediate configuration for execution is forbidden.
    layout_rebuilds: RwLock<std::collections::HashSet<[u8; 32]>>,
    /// Staged L3 leaf deltas per (shard, phase index).
    pending: RwLock<HashMap<(ShardKey, usize), PhaseDeltas>>,
    /// Staged per-vertex blobs per (shard, phase index).
    pending_blobs: RwLock<HashMap<(ShardKey, usize), PhaseBlobs>>,
    /// Ancillary execution records, co-committed with forest state and cursor.
    pending_records: RwLock<BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
    /// Latest committed per-shard metadata.
    shard_metadata: RwLock<SharedMap<ShardKey, ShardMetadata>>,
    /// Per-sub-shard live state metadata: `forest shard_id -> (raw_count, size)`.
    /// `size` is the LIVE byte size accounting for ALL four phases — Σ present
    /// vertices' blob size (adds MINUS removes) + Σ present hyperedges' blob size
    /// (adds MINUS removes) — bucketed by the real forest partition. `raw_count`
    /// is the vertex-adds leaf count (monotonic, tombstone-inclusive), the reward
    /// `shard_count`. `total_size()` is Σ of all sizes (the prover shard 0xff is
    /// excluded — its registry/reward vertices aren't reward-bearing state).
    /// Maintained live in the mutation methods; the migrated baseline is seeded
    /// once by [`warm_sizes`](Self::warm_sizes) at startup. With exact sizes
    /// ([`Self::activate_exact_sizes`]) `size` is the raw sum of committed
    /// leaf sizes, adds minus removal tombstones, which may be negative;
    /// readers count each bucket as at least zero.
    sub_meta: RwLock<SharedMap<Vec<u8>, (u64, i128)>>,
    /// A captured branch's maps as its capture found them, which its own
    /// changes are measured against. `None`: not a branch.
    capture_base: Option<Arc<execution_capture::CapturedMaps>>,
    /// The maps whose tree heads the last capture found right, and the point
    /// the store then had. A branch's are its `capture_base`.
    captured_heads: std::sync::Mutex<Option<execution_capture::CapturedHeads>>,
    /// Which captures of this state were reported, shared with its branches.
    capture_reports: Arc<execution_capture::CaptureReports>,
    /// What size reads found the store had lost, shared with its branches.
    tree_gaps: Arc<tree_gaps::TreeGapLog>,
    /// What the leaves under lost tree nodes proved, shared with its branches:
    /// each proof is paid for once, whichever of them asks first.
    lost_nodes: Arc<quil_forest::LostNodes>,
    /// Each `sub_meta` bucket staging changed since the last commit, with its
    /// value before (`None`: absent), so discarding staged mutations restores
    /// the sizes they counted ([`Self::discard_staged_mutations`]).
    staged_sizes_base: RwLock<SizePreImages>,
    /// Set once `warm_sizes` has seeded the committed baseline.
    sizes_warmed: AtomicBool,
    /// Sizes count every committed leaf exactly, from the exact state-size
    /// epoch on ([`Self::activate_exact_sizes`]).
    exact_sizes: AtomicBool,
    size_warm_lock: std::sync::Mutex<()>,
    /// Snapshot-generation registry for sync `expected_root` gating.
    snapshot_mgr: SnapshotManager,
    local_vertex_observer: RwLock<Option<Arc<dyn quil_types::store::LocalVertexCommitObserver>>>,
    // Keep the registered leaves so adoption never forwards a keys-only
    // notification to an uninterested legacy/witness observer in a chain.
    local_vertex_key_observers: RwLock<Vec<Arc<dyn quil_types::store::LocalVertexCommitObserver>>>,
    execution_vertex_changes: Option<std::sync::Mutex<Vec<ExecutionVertexChanges>>>,
    /// Covered nibble prefix (address gating). Empty = accept all.
    covered_prefix: RwLock<Vec<i32>>,
    /// Serializes mutation batches, commits and coordinated forest updates.
    commit_lock: CommitLock,
    /// UNIFIED-APP-TREE mode. When set,
    /// every app commits ALL its vertices into ONE L3 tree per phase keyed by the
    /// app address (leaves raw-key positioned), so a shard is the in-place subtree
    /// at its prefix and the app-phase root is the JMT root over all shards — no
    /// separate per-sub-shard trees, no `app_root_from_shard_paths` rollup, no
    /// per-frame manifest. Per-shard commitments are read on demand via
    /// [`Forest::app_subtree_root`]. DEFAULT off (legacy separate-tree path);
    /// flipped at the flag-day frame AFTER the one-time consolidation, since
    /// a split app's existing data lives in the per-prefix trees until then.
    unified_tree: AtomicBool,
    /// Per shard, a counter of its syncs' completions, for
    /// [`Self::sync_completions`]; a shard is listed once subscribed.
    sync_completions: std::sync::Mutex<HashMap<Vec<u8>, tokio::sync::watch::Sender<u64>>>,
    /// The application subtrees whose install runs now
    /// ([`Self::install_started`]), once per install.
    installs: std::sync::Mutex<Vec<(Vec<u8>, Vec<bool>)>>,
    /// The prover shard's rows as the store last committed them, kept
    /// across frames once enabled ([`Self::enable_committed_rows`]). They
    /// follow the store's database, which a CRDT never replaces. A branch
    /// forked from a CRDT keeping them reads them through its overlay.
    committed_rows: RwLock<Option<crate::committed_rows::KeptRows>>,
    /// Chunks of GLOBAL sync plans committed ([`Self::global_sync_installs`]).
    global_sync_installs: Arc<AtomicU64>,
    /// Installs of application trees ([`Self::app_sync_installs`]).
    pub(crate) app_sync_installs: AtomicU64,
    /// Searches made ([`Self::shard_root_searches`]).
    #[cfg(any(test, feature = "test-utils"))]
    shard_root_searches: AtomicU64,
}

/// READ-ONLY snapshot of where an app's forest leaves actually live — the
/// UNIFIED app tree (keyed by the bare app address, post-699500 home of state)
/// vs the LEGACY per-prefix byte-suffix sub-shard trees (`addr_path_shard_id(app,
/// [i])`, where pre-cutover / freshly-migrated QUIL state was written). Lets an
/// operator tell "unified tree populated" (healthy) apart from "data stranded in
/// legacy trees, consolidation never drained it". Produced by
/// [`HypergraphCrdt::dump_app_forest_stats`]; not on any consensus path.
#[derive(Clone, Debug)]
pub struct AppForestStats {
    /// Unified app tree, per phase (0=VertexAdds .. 3=HyperedgeRemoves):
    /// `(leaf_count, root, version_read_at)`.
    pub unified: [(u64, [u8; 32], u64); 4],
    /// Legacy byte-suffix trees `[i]` (i in 0..64) with ANY VertexAdds leaves —
    /// `(i, vertex_adds_leaf_count)`. Empty once fully drained into the unified tree.
    pub legacy_nonempty: Vec<(u32, u64)>,
    /// Sum of VertexAdds leaves across ALL 64 legacy per-prefix trees.
    pub legacy_total_vertex_adds: u64,
}

/// The live size of the four phase sizes: adds minus removes, at least zero.
fn live_size([va, vr, ha, hr]: [i128; 4]) -> u64 {
    let live = ((va - vr) + (ha - hr)).max(0);
    u64::try_from(live).unwrap_or(u64::MAX)
}

/// What [`HypergraphCrdt::activate_exact_sizes`] rebuilt.
#[derive(Clone, Copy, Debug)]
pub struct ExactSizeRebuild {
    /// Applications whose size buckets were rebuilt from committed state.
    pub apps: usize,
    /// Size buckets (shards holding data) of the committed state.
    pub shards: usize,
    /// Staged, uncommitted leaves recounted on top of committed state.
    pub staged_leaves: usize,
    /// Time the rebuild took.
    pub elapsed: std::time::Duration,
}

impl HypergraphCrdt {
    /// READ-ONLY diagnostic: the PERSISTED per-sub-shard size buckets
    /// (`SIZE_BUCKETS_KEY`) that `warm_sizes` restores and `sub_meta_for` /
    /// GetAppShards / the reward basis read — returned for `app` as
    /// `(bucket_key_len, raw_count, live_size)`. The key is
    /// `addr_path_shard_id(app, prefix) = app(32) ‖ prefix_bytes`, so the LENGTH
    /// reveals the ENCODING: 36 (`app ‖ [i]`, one u32) = byte-suffix, 60
    /// (`app ‖ [SENTINEL, b×6]`, seven u32) = sentinel. If the buckets are
    /// byte-suffix while the live CRDT prefixes (post-refresh) are sentinel, every
    /// `sub_meta_for` fold misses → GetAppShards reports size 0 → the proposer sees
    /// no join candidates and the reward basis is 0. Does NOT run `warm_sizes`
    /// (no scan) — reads the cache verbatim.
    pub fn dump_persisted_size_buckets(&self, app: &[u8; 32]) -> Vec<(usize, u64, i128)> {
        let read_txn = match self.store.new_transaction(false) {
            Ok(t) => t,
            Err(_) => return Vec::new(),
        };
        let blob = match read_txn.get(SIZE_BUCKETS_KEY) {
            Ok(Some(b)) => b,
            _ => return Vec::new(),
        };
        let mut out: Vec<(usize, u64, i128)> = deserialize_buckets(&blob)
            .unwrap_or_default()
            .into_iter()
            .filter(|(k, _)| k.starts_with(&app[..]))
            .map(|(k, (c, s))| (k.len(), c, s))
            .collect();
        out.sort();
        out
    }

    /// READ-ONLY diagnostic: the persisted `(raw_count, live_size)` bucket of
    /// one sub-shard, keyed `addr_path_shard_id(app, prefix)`, as the last
    /// commit wrote it. Does not run `warm_sizes`.
    pub fn persisted_size_bucket(&self, key: &[u8]) -> Option<(u64, i128)> {
        let read_txn = self.store.new_transaction(false).ok()?;
        let blob = read_txn.get(SIZE_BUCKETS_KEY).ok()??;
        deserialize_buckets(&blob)?.get(key).copied()
    }

    /// READ-ONLY diagnostic (see [`AppForestStats`]): resolve each tree's exact
    /// committed version the same way the live reader does
    /// ([`Self::read_shard_phase_root_checked`]), then read the UNIFIED app tree (keyed by
    /// the bare app address) and the 64 LEGACY per-prefix byte-suffix trees. If
    /// the unified VertexAdds count is ~total and legacy is ~0, state is where the
    /// live path reads it; if unified is ~0 while legacy holds the leaves, the
    /// one-time consolidation never drained them. A tree that cannot be read, or
    /// whose root the store lost, is an error, never an empty tree.
    pub fn dump_app_forest_stats(&self, app: &[u8; 32]) -> Result<AppForestStats> {
        let forest = self.forest.read().unwrap();
        let read = |sid: &[u8], pi: usize| -> Result<(u64, [u8; 32], u64)> {
            let unreadable = |e: &dyn std::fmt::Display| {
                QuilError::ExecutionUnavailable(format!(
                    "tree {} phase {pi}: {e}",
                    hex::encode(sid)
                ))
            };
            let head = self.resolve_phase_version_checked(&forest, sid, pi)?;
            let ver = head.unwrap_or_else(|| self.forest_version.load(Ordering::SeqCst));
            let root = forest
                .shard_phase_root(sid, PHASES[pi], ver)
                .map_err(|e| unreadable(&e))?;
            let Some(root) = root else {
                if Self::tree_is_empty(&forest, sid, pi, head) {
                    return Ok((0, [0u8; 32], ver));
                }
                return Err(unreadable(&"the store holds no root at its head version"));
            };
            let count = forest
                .shard_phase_leaf_count(sid, PHASES[pi], ver)
                .map_err(|e| unreadable(&e))?;
            Ok((count, root, ver))
        };
        let mut unified = [(0u64, [0u8; 32], 0u64); 4];
        for (pi, slot) in unified.iter_mut().enumerate() {
            *slot = read(app, pi)?;
        }
        let mut legacy_nonempty = Vec::new();
        let mut legacy_total_vertex_adds = 0u64;
        for i in 0..64u32 {
            let sid = Forest::addr_path_shard_id(app, &[i]);
            let (count, _, _) = read(&sid, 0)?; // phase 0 = VertexAdds = the state
            if count > 0 {
                legacy_nonempty.push((i, count));
                legacy_total_vertex_adds += count;
            }
        }
        Ok(AppForestStats {
            unified,
            legacy_nonempty,
            legacy_total_vertex_adds,
        })
    }

    pub fn new(store: Arc<dyn HypergraphStore>, prover: Arc<dyn InclusionProver>) -> Self {
        Self {
            store,
            prover,
            forest: RwLock::new(Forest::in_memory()),
            trial: Default::default(),
            forest_version: AtomicU64::new(0),
            forest_write_lock: std::sync::Mutex::new(()),
            prover_root_by_frame: RwLock::new(std::collections::BTreeMap::new()),
            world_size_by_frame: RwLock::new(std::collections::BTreeMap::new()),
            phase_versions: Default::default(),
            global_versions: RwLock::new(HashMap::new()),
            app_shard_prefixes: Default::default(),
            app_shard_bit_paths: Default::default(),
            layout_rebuilds: RwLock::new(std::collections::HashSet::new()),
            pending: RwLock::new(HashMap::new()),
            pending_blobs: RwLock::new(HashMap::new()),
            pending_records: RwLock::new(BTreeMap::new()),
            shard_metadata: Default::default(),
            sub_meta: Default::default(),
            capture_base: None,
            captured_heads: Default::default(),
            capture_reports: Default::default(),
            tree_gaps: Default::default(),
            lost_nodes: Default::default(),
            staged_sizes_base: RwLock::new(HashMap::new()),
            sizes_warmed: AtomicBool::new(false),
            exact_sizes: AtomicBool::new(false),
            size_warm_lock: std::sync::Mutex::new(()),
            snapshot_mgr: SnapshotManager::new(),
            local_vertex_observer: RwLock::new(None),
            local_vertex_key_observers: RwLock::new(Vec::new()),
            execution_vertex_changes: None,
            covered_prefix: RwLock::new(Vec::new()),
            commit_lock: CommitLock::default(),
            unified_tree: AtomicBool::new(false),
            sync_completions: std::sync::Mutex::new(HashMap::new()),
            installs: Default::default(),
            committed_rows: RwLock::new(None),
            global_sync_installs: Arc::new(AtomicU64::new(0)),
            app_sync_installs: AtomicU64::new(0),
            #[cfg(any(test, feature = "test-utils"))]
            shard_root_searches: AtomicU64::new(0),
        }
    }

    /// How many times this CRDT searched an application's retained versions
    /// for a shard's root.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn shard_root_searches(&self) -> u64 {
        self.shard_root_searches.load(Ordering::Relaxed)
    }

    /// How many chunks of GLOBAL sync plans this CRDT committed: each can
    /// add, replace or remove GLOBAL records, which otherwise only grow
    /// (session records among them). A reader that cached records compares
    /// it before trusting them; the counter is shared, so it can be read
    /// without the CRDT.
    pub fn global_sync_installs(&self) -> Arc<AtomicU64> {
        self.global_sync_installs.clone()
    }

    /// How many times a sync installed leaves into an application's tree in
    /// this CRDT, or in the one it was forked from before that. Each can
    /// bring back a root this CRDT did not hold, which frames do not.
    pub fn app_sync_installs(&self) -> u64 {
        self.app_sync_installs.load(Ordering::Acquire)
    }

    /// Count an install of synced leaves into `shard_id`'s tree, committed
    /// under the commit lock.
    fn note_sync_install(&self, shard_id: &[u8]) {
        let global = shard_id.starts_with(&[0xff; 32]);
        let installs = if global {
            &*self.global_sync_installs
        } else {
            &self.app_sync_installs
        };
        installs.fetch_add(1, Ordering::AcqRel);
    }

    /// Count a GLOBAL sync install as [`Self::apply_sync_chunk`] does, for
    /// tests that replace GLOBAL records without a sync plan.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn note_global_sync_install(&self) {
        self.global_sync_installs.fetch_add(1, Ordering::AcqRel);
    }

    /// Keep the prover shard's committed rows across frames
    /// ([`crate::committed_rows`]), up to `max_bytes` of them. `row_of_key`
    /// names the row each watched store key writes. False, keeping none,
    /// when the store's database is not the forest's or watches no keys.
    pub fn enable_committed_rows(
        &self,
        row_of_key: crate::committed_rows::RowOfKey,
        max_bytes: usize,
    ) -> bool {
        let db = {
            let forest = self.forest.read().unwrap();
            match forest.db() {
                Some(db)
                    if self.store.backing_store_identity() == Some(db.backing_store_identity()) =>
                {
                    db.clone()
                }
                _ => return false,
            }
        };
        let rows = crate::committed_rows::CommittedRows::new(db, row_of_key, max_bytes);
        let enabled = rows.is_some();
        *self.committed_rows.write().unwrap() =
            rows.map(|rows| crate::committed_rows::KeptRows::Own(Arc::new(rows)));
        enabled
    }

    /// Whether this CRDT's forest commits to a database of its own, over
    /// which [`Self::enable_committed_rows`] may keep rows. An execution
    /// branch's forest, over its overlay, has none: the branch reads its
    /// durable CRDT's rows, when that keeps any.
    pub fn has_forest_database(&self) -> bool {
        self.forest.read().is_ok_and(|forest| forest.db().is_some())
    }

    /// What the kept prover-shard rows have done; `None` when none are kept.
    pub fn committed_row_stats(&self) -> Option<crate::committed_rows::CommittedRowStats> {
        self.committed_rows().map(|rows| rows.stats())
    }

    /// The kept prover-shard rows' stats as the last call returned them, and
    /// now (a branch's are its durable CRDT's): the difference covers every
    /// reader, commit and publication between two calls.
    pub fn committed_row_report(
        &self,
    ) -> Option<(
        crate::committed_rows::CommittedRowStats,
        crate::committed_rows::CommittedRowStats,
    )> {
        self.committed_rows().map(|rows| rows.report())
    }

    /// The last watched write no commit of this CRDT made that dropped the
    /// kept prover-shard rows, when one did.
    pub fn committed_rows_emptied_by(&self) -> Option<quil_forest::UncapturedWatchedWrite> {
        self.committed_rows().and_then(|rows| rows.emptied_by())
    }

    pub(crate) fn committed_rows(&self) -> Option<crate::committed_rows::KeptRows> {
        self.committed_rows
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The kept rows and the data address of `id`, when it names a row of
    /// the prover shard's vertex adds or removes.
    fn prover_row(
        &self,
        shard: &ShardKey,
        phase_idx: usize,
        id: &[u8],
    ) -> Option<(crate::committed_rows::KeptRows, [u8; 32])> {
        use crate::committed_rows::PROVER_SHARD;
        if phase_idx > 1
            || shard.l2 != PROVER_SHARD
            || shard.l1 != [0u8; 3]
            || id.len() != 64
            || id[..32] != PROVER_SHARD
        {
            return None;
        }
        let address = id[32..].try_into().ok()?;
        Some((self.committed_rows()?, address))
    }

    /// A prover-shard row the registry reads of a snapshot at `point`, as
    /// this CRDT's last commit wrote it, while no other watched write has
    /// landed since: `None` reads the snapshot. `phase` is `"adds"` or
    /// `"removes"`; a row over `max_bytes` is left to the snapshot read.
    pub fn committed_registry_row(
        &self,
        point: &quil_types::store::ScanPoint,
        phase: &str,
        address: &[u8; 32],
        max_bytes: usize,
    ) -> Option<Option<Vec<u8>>> {
        let phase_idx = match phase {
            "adds" => 0,
            "removes" => 1,
            _ => return None,
        };
        self.committed_rows()?
            .own()?
            .committed_for_registry(point, phase_idx, address, max_bytes)
    }

    /// A prover-shard row the registry of this execution branch reads of
    /// `overlay`, the branch's own, as a commit of this CRDT staged it, while
    /// every watched write in the overlay is accounted for by those commits:
    /// `None` reads the overlay. The branch's registry reads the rows its
    /// frames wrote before it publishes; each read of the overlay resolves
    /// the row's newest version beneath it too (~0.6 ms a row on a mainnet
    /// archive, ~3.5 s a frame). `phase` is `"adds"` or `"removes"`; a row
    /// over `max_bytes` less its 64-byte key is left to the overlay read, as
    /// [`Self::committed_registry_row`] leaves it.
    pub fn branch_written_row(
        &self,
        overlay: &quil_forest::ExecutionOverlay,
        phase: &str,
        address: &[u8; 32],
        max_bytes: usize,
    ) -> Option<Option<Vec<u8>>> {
        let phase_idx = match phase {
            "adds" => 0,
            "removes" => 1,
            _ => return None,
        };
        let blob = self
            .committed_rows()?
            .branch()?
            .written_row(overlay, phase_idx, address)?;
        let max_value = max_bytes.checked_sub(64)?;
        (blob.len() <= max_value).then_some(Some(blob))
    }

    /// A receiver whose value changes at each commit that completes a sync
    /// of `shard_id`: the one unlisting its last partly installed scope or
    /// ending a held sync's hold, after which a committed snapshot shows the
    /// synced state ([`snapshot_sync_incomplete`]). A wait on that state
    /// ends at the change, not at its next poll.
    pub fn sync_completions(&self, shard_id: &[u8]) -> tokio::sync::watch::Receiver<u64> {
        self.sync_completions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(shard_id.to_vec())
            .or_insert_with(|| tokio::sync::watch::channel(0).0)
            .subscribe()
    }

    /// An install of the application subtree at `bit_path` runs until
    /// [`Self::install_ended`] of the same arguments. Kept in memory: what an
    /// install leaves behind is listed by [`SYNC_INSTALL_SCOPE`].
    pub fn install_started(&self, shard_id: &[u8], bit_path: &[bool]) {
        let mut installs = self.installs.lock().unwrap_or_else(|e| e.into_inner());
        installs.push((shard_id.to_vec(), bit_path.to_vec()));
    }

    /// See [`Self::install_started`].
    pub fn install_ended(&self, shard_id: &[u8], bit_path: &[bool]) {
        let mut installs = self.installs.lock().unwrap_or_else(|e| e.into_inner());
        let ours = installs
            .iter()
            .position(|(shard, bits)| shard == shard_id && bits == bit_path);
        if let Some(at) = ours {
            installs.swap_remove(at);
        }
    }

    /// Whether an install that covers a leaf under `bit_path` runs now.
    pub fn install_running(&self, shard_id: &[u8], bit_path: &[bool]) -> bool {
        let installs = self.installs.lock().unwrap_or_else(|e| e.into_inner());
        installs.iter().any(|(shard, bits)| {
            shard == shard_id && (bits.starts_with(bit_path) || bit_path.starts_with(bits))
        })
    }

    /// The path of an install of `shard_id` that runs now and writes outside
    /// the kept `paths`: a shard's origin may be wider than the shard. What
    /// lies outside them must stay until it ends.
    pub fn install_outside(&self, shard_id: &[u8], paths: &[Vec<bool>]) -> Option<Vec<bool>> {
        let installs = self.installs.lock().unwrap_or_else(|e| e.into_inner());
        installs
            .iter()
            .find(|(shard, bits)| {
                shard == shard_id && !paths.iter().any(|kept| bits.starts_with(kept))
            })
            .map(|(_, bits)| bits.clone())
    }

    /// A commit completed a sync of `shard_id` ([`Self::sync_completions`]).
    fn sync_completed(&self, shard_id: &[u8]) {
        if let Some(completions) = self
            .sync_completions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(shard_id)
        {
            completions.send_modify(|count| *count = count.wrapping_add(1));
        }
    }

    /// Install a best-effort local cache observer. Canonical commits do not
    /// depend on delivery, and the callback must not reenter the CRDT.
    pub fn set_local_vertex_observer(
        &self,
        observer: Arc<dyn quil_types::store::LocalVertexCommitObserver>,
    ) {
        let mut slot = self.local_vertex_observer.write().unwrap();
        *self.local_vertex_key_observers.write().unwrap() = vec![observer.clone()];
        *slot = Some(observer);
    }

    /// Add a local cache observer without replacing the existing witness
    /// observer. The first observer may consume only a prefix of the stream;
    /// the second still receives every committed vertex.
    pub fn add_local_vertex_observer(
        &self,
        observer: Arc<dyn quil_types::store::LocalVertexCommitObserver>,
    ) {
        let mut slot = self.local_vertex_observer.write().unwrap();
        self.local_vertex_key_observers
            .write()
            .unwrap()
            .push(observer.clone());
        let previous = slot.take();
        *slot = Some(match previous {
            Some(first) => Arc::new(ChainedLocalVertexObserver {
                first,
                second: observer,
            }),
            None => observer,
        });
    }

    /// Invalidate interested caches after an out-of-band shard wipe. Call
    /// under the same forest-write barrier as the reset, before readers can
    /// capture the changed database. Private execution has no live observers.
    pub fn invalidate_local_vertex_observer_for_app(&self, app: &[u8]) {
        if let Some(changes) = &self.execution_vertex_changes {
            if let Ok(mut changes) = changes.lock() {
                for change in changes.iter_mut() {
                    // A branch-local wipe cannot enumerate all removed keys.
                    // Defer invalidation to adoption, just like key deltas.
                    if change.watches_app(app) {
                        change.keys.clear();
                        change.overflowed = true;
                    }
                }
            }
        }
        let observers = self
            .local_vertex_key_observers
            .read()
            .ok()
            .map(|observers| observers.clone())
            .unwrap_or_default();
        for observer in observers {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if observer.watches_sync(app) {
                    observer.invalidated();
                }
            }))
            .is_err()
            {
                tracing::warn!("local vertex reset observer panicked after durable reset");
            }
        }
    }

    fn invalidate_local_observer_after_sync(&self, app: &[u8], phase: usize) {
        if phase <= 1 {
            self.invalidate_local_vertex_observer_for_app(app);
        }
    }

    /// Enable/disable [`unified_tree`](Self::unified_tree) mode. Flag-day gated in
    /// production (set only after the one-time consolidation); tests flip it
    /// directly on a fresh CRDT.
    pub fn set_unified_tree(&self, on: bool) {
        let _guard = self.commit_lock.lock().unwrap();
        self.unified_tree.store(on, Ordering::SeqCst);
    }

    /// Whether unified-app-tree mode is active.
    pub fn unified_tree(&self) -> bool {
        self.unified_tree.load(Ordering::Relaxed)
    }

    /// Install the state-commitment forest (production: the namespaced RocksDB
    /// forest sharing the store's DB). Replaces the default in-memory forest.
    pub fn set_forest(&self, forest: Forest) {
        let _guard = self.commit_lock.lock().unwrap();
        *self.forest.write().unwrap() = forest;
    }

    /// Acquire the coarse forest-write serialization guard. Held for the WHOLE
    /// duration by the global-frame materializer (verify + apply + commit) and
    /// by the prover-tree syncer (its forest apply), so the two never write the
    /// forest concurrently. Poisoning is recovered (a panic mid-write is already
    /// a stop-the-materializer condition upstream). See `forest_write_lock`.
    pub fn lock_forest_writes(&self) -> ForestWriteGuard<'_> {
        let _probe =
            quil_types::thread_probe::section(quil_types::thread_probe::Section::ForestBarrierWait);
        ForestWriteGuard {
            source: self,
            _guard: self
                .forest_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        }
    }

    /// This is the node's GLOBAL CRDT: name waits for its commit lock so, in
    /// what a blocked thread reports, apart from a worker's own store's.
    pub fn name_commit_lock_global(&self) {
        self.commit_lock.global.store(true, Ordering::Relaxed);
    }

    /// Refuse a maintenance token belonging to another CRDT before any reads
    /// or writes. The guard itself cannot be constructed outside this module.
    pub fn check_forest_guard(&self, guard: &ForestWriteGuard<'_>) -> Result<()> {
        if !std::ptr::eq(self, guard.source) {
            return Err(QuilError::ExecutionUnavailable(
                "foreign CRDT forest guard".into(),
            ));
        }
        Ok(())
    }

    /// Execute storage maintenance under this CRDT's forest and commit
    /// barriers. The operation must not reenter CRDT methods. Clear cached head
    /// versions even on failure: a partially completed operation may have
    /// changed them. A tentative owner must discard the branch on failure.
    pub fn maintain_forest<T>(
        &self,
        guard: &ForestWriteGuard<'_>,
        operation: impl FnOnce(&Forest) -> Result<T>,
    ) -> Result<T> {
        self.check_forest_guard(guard)?;
        let poisoned =
            |name| QuilError::ExecutionUnavailable(format!("maintenance {name} lock poisoned"));
        let _commit = self.commit_lock.lock().map_err(|_| poisoned("commit"))?;
        if !self
            .pending
            .read()
            .map_err(|_| poisoned("pending"))?
            .is_empty()
            || !self
                .pending_blobs
                .read()
                .map_err(|_| poisoned("blobs"))?
                .is_empty()
            || !self
                .pending_records
                .read()
                .map_err(|_| poisoned("records"))?
                .is_empty()
        {
            return Err(QuilError::ExecutionUnavailable(
                "maintenance has unfinished CRDT mutations".into(),
            ));
        }
        let forest = self.forest.read().map_err(|_| poisoned("forest"))?;
        let identity = self.store.backing_store_identity().ok_or_else(|| {
            QuilError::ExecutionUnavailable("maintenance requires identifiable storage".into())
        })?;
        if forest.backing_store_identity().as_ref() != Some(&identity) {
            return Err(QuilError::ExecutionUnavailable(
                "maintenance forest/record store mismatch".into(),
            ));
        }
        let mut phases = self
            .phase_versions
            .write()
            .map_err(|_| poisoned("phase versions"))?;
        let mut globals = self
            .global_versions
            .write()
            .map_err(|_| poisoned("global versions"))?;
        let result = operation(&forest);
        phases.clear();
        globals.clear();
        result
    }

    /// Always true now — the CRDT is forest-native. Retained for callers that
    /// gate on it during the transition.
    pub fn has_forest(&self) -> bool {
        true
    }

    /// Whether the installed forest is the persistent (RocksDB-backed) one, as
    /// opposed to the default ephemeral in-memory forest. A node that boots on a
    /// non-migrated store starts in-memory; onboarding via sync must swap in the
    /// persistent forest (see `install_forest_for_sync`) so synced + produced
    /// state actually lands on disk.
    pub fn forest_is_persistent(&self) -> bool {
        self.forest.read().unwrap().db().is_some()
    }

    /// Reads the forest until the returned guard drops, as a sync diff or a
    /// split check does.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn hold_forest_for_test(&self) -> impl Sized + '_ {
        self.forest.read().unwrap()
    }

    /// Declare that `app` splits UNIFORMLY into `64^depth` sub-shards (QUIL =
    /// depth 1 ⇒ 64). Convenience over [`set_app_shard_prefixes`] for the uniform
    /// case; expands to the full prefix set `{[i]}` / `{[i,j]}` / … The set MUST
    /// match the converter's `quil_shards_for_app` and every other node's, since
    /// it changes the committed state root.
    pub fn set_shard_partition(&self, app: [u8; 32], depth: u32) {
        self.set_app_shard_prefixes(app, expand_uniform_prefixes(depth));
    }

    /// Declare `app`'s COMPLETE shard-prefix set explicitly — the general form
    /// that supports dynamic, NON-UNIFORM splits (binary/quaternary/octal at
    /// mixed depths). Each prefix is a `ShardInfo.prefix` exactly as the shards
    /// store holds it. The node populates this from the shards store; the set
    /// must be complete + prefix-free (every split writes all its children).
    /// Returns `true` iff this TRANSITIONED an already-registered app to a
    /// different prefix set (a split or merge just landed) — the caller uses that
    /// to trigger [`rebucket_app`], re-partitioning the size buckets so
    /// freshly-created leaves don't read 0. First-sight population (init /
    /// post-restart priming) returns `false`: the buckets there come from
    /// `warm_sizes` (persisted fast-path or cold scan), which must not be clobbered.
    pub fn set_app_shard_prefixes(&self, app: [u8; 32], prefixes: Vec<Vec<u32>>) -> bool {
        let _guard = self.commit_lock.lock().unwrap();
        self.set_app_shard_prefixes_locked(app, prefixes)
    }

    fn set_app_shard_prefixes_locked(&self, app: [u8; 32], prefixes: Vec<Vec<u32>>) -> bool {
        let set = if prefixes.is_empty() {
            vec![Vec::new()]
        } else {
            prefixes
        };
        // Change-detection is ORDER-INDEPENDENT: a shard set is semantically a
        // SET, and routing is value-matched (an address finds its matching prefix
        // regardless of position), so a mere re-ordering must NOT read as a
        // transition. Comparing the raw `Vec` order once made a boot where the
        // shards-store range order differed from the seeded order (e.g. the forest
        // default vs the reset grid) look like a split EVERY boot, triggering a
        // full `rebucket_app` re-scan of all committed coins (the 30m-2hr hang).
        // Storage keeps the caller's order (routing derives bit-paths from it).
        let sorted = |v: &[Vec<u32>]| {
            let mut s = v.to_vec();
            s.sort();
            s
        };
        let mut w = self.app_shard_prefixes.write().unwrap();
        let changed = match w.get(&app) {
            Some(existing) if sorted(existing) == sorted(&set) => return false, // unchanged set
            Some(_) => {
                w.insert(app, set);
                true // genuine split/merge transition
            }
            None => {
                w.insert(app, set);
                false // first sight — warm_sizes owns the initial buckets
            }
        };
        drop(w);
        if changed
            || !self.buckets_match_current_prefixes(&[app], self.sub_meta.read().unwrap().keys())
        {
            self.layout_rebuilds.write().unwrap().insert(app);
        }
        changed
    }

    /// Coordinate a shard-layout change and its size buckets with commits and
    /// execution captures. On a rebuild error, restore the previous layout so
    /// a retry still sees the transition. This does not supply a snapshot for
    /// callers reading these maps independently; use execution capture for
    /// that. Explicit bit-path overrides use the low-level setters followed by
    /// `rebucket_app` under an outer forest barrier.
    pub fn refresh_app_shard_prefixes(
        &self,
        app: [u8; 32],
        prefixes: Vec<Vec<u32>>,
    ) -> Result<bool> {
        let _guard = self
            .commit_lock
            .lock()
            .map_err(|_| QuilError::ExecutionUnavailable("layout commit lock poisoned".into()))?;
        let previous = self.app_shard_prefixes.read().unwrap().get(&app).cloned();
        let previously_dirty = self.layout_rebuilds.read().unwrap().contains(&app);
        let changed = self.set_app_shard_prefixes_locked(app, prefixes);
        let result = if self.layout_rebuilds.read().unwrap().contains(&app) {
            if self.app_shard_bit_paths.read().unwrap().contains_key(&app) {
                Err(QuilError::ExecutionUnavailable(
                    "layout refresh requires coordinated explicit bit paths".into(),
                ))
            } else {
                tracing::info!(app = %hex::encode(app), unified = self.unified_tree(),
                    "shard layout refresh: rebuilding size buckets before publication");
                self.rebucket_app_locked(&app)
            }
        } else {
            Ok(())
        };
        if let Err(error) = result {
            let mut layouts = self.app_shard_prefixes.write().unwrap();
            match previous {
                Some(prefixes) => {
                    layouts.insert(app, prefixes);
                }
                None => {
                    layouts.remove(&app);
                }
            }
            if !previously_dirty {
                self.layout_rebuilds.write().unwrap().remove(&app);
            }
            return Err(error);
        }
        Ok(changed)
    }

    /// The complete address-path shard prefix set for `app`: a single empty
    /// prefix (the whole app is one shard — the default) unless a split set was
    /// declared via [`set_app_shard_prefixes`] / [`set_shard_partition`]. The set
    /// is COMPLETE + prefix-free so the app-root aggregation is deterministic
    /// across nodes.
    fn app_prefixes(&self, app: &[u8; 32]) -> Vec<Vec<u32>> {
        read_metadata(&self.app_shard_prefixes)
            .get(app)
            .cloned()
            .unwrap_or_else(|| vec![Vec::new()])
    }

    /// Declare `app`'s shard address BIT-PATHS directly (deep-bifurcation).
    /// MUST be index-aligned with the prefix set from [`set_app_shard_prefixes`]
    /// (same order/count) — routing indexes both. Empty ⇒ clears the override
    /// (back to canonical derivation).
    pub fn set_app_shard_bit_paths(&self, app: [u8; 32], bit_paths: Vec<Vec<bool>>) {
        let _guard = self.commit_lock.lock().unwrap();
        let mut w = self.app_shard_bit_paths.write().unwrap();
        let changed = w
            .get(&app)
            .map_or(!bit_paths.is_empty(), |old| *old != bit_paths);
        if bit_paths.is_empty() {
            w.remove(&app);
        } else {
            w.insert(app, bit_paths);
        }
        if changed {
            self.layout_rebuilds.write().unwrap().insert(app);
        }
    }

    /// The canonical address bit-path of every shard of `app`, IN PREFIX ORDER —
    /// the single source the routing (`address_shard_index`) and aggregation
    /// (`app_root_from_shard_paths`) consume. Directly-stored bit-paths
    /// ([`Self::set_app_shard_bit_paths`], the deep-bifurcation path) when present;
    /// otherwise derived from the `Vec<u32>` prefixes via
    /// [`canonical_shard_bit_paths`] (the default — lossless for every current
    /// uniform/marker split, so swapping the source is a no-op until a deep split
    /// stores a bit-path the `Vec<u32>` form can't express).
    fn shard_bit_paths(&self, app: &[u8; 32]) -> Vec<Vec<bool>> {
        if let Some(bp) = read_metadata(&self.app_shard_bit_paths).get(app) {
            return bp.clone();
        }
        let prefixes = self.app_prefixes(app);
        // Deep-bifurcation: a post-cutover app's shards are persisted as
        // SENTINEL-tagged bit-path prefixes (`bit_path_to_prefix`, riding the
        // existing `ShardInfo.prefix`). The migration converts an app's whole set
        // ATOMICALLY, so it's all-sentinel or all-legacy — never mixed (canonical
        // can't resolve a mixed set). All-sentinel ⇒ decode directly; otherwise
        // resolve the legacy set via canonical.
        if !prefixes.is_empty()
            && prefixes
                .iter()
                .all(|p| quil_forest::shard_bit_path_from_prefix(p).is_some())
        {
            return prefixes
                .iter()
                .map(|p| quil_forest::shard_bit_path_from_prefix(p).unwrap())
                .collect();
        }
        canonical_shard_bit_paths(&prefixes)
    }

    /// Commit one shard/phase tree's flattened L3 leaves, staging the forest node
    /// writes + the DB head-version into `txn`, and record the version (in-memory
    /// + DB) so version-exact reads address it. Returns the new 32-byte root.
    ///   `forest` is the caller's held read guard.
    ///
    /// The commit version is this TREE's own last version + 1 (0 for a first
    /// commit) — JMT builds an incremental commit on the root at `version - 1`,
    /// so per-tree versions MUST be contiguous. A single global counter (which
    /// other trees also bump) would leave gaps, and JMT would then build on a
    /// missing base and silently drop the tree's prior leaves.
    ///
    /// Of the prover shard, also what the commit's parts took.
    fn commit_one_shard_phase(
        &self,
        forest: &Forest,
        txn: &dyn quil_types::store::Transaction,
        shard_id: &[u8],
        phase_idx: usize,
        leaves: Vec<(Vec<u8>, Vec<u8>)>,
        versions: &mut HashMap<(Vec<u8>, usize), u64>,
    ) -> Result<([u8; 32], u64, Option<ProverShardTiming>)> {
        let mut parts = shard_id
            .starts_with(&crate::committed_rows::PROVER_SHARD)
            .then(ProverShardTiming::default);
        let reading = std::time::Instant::now();
        let mut head = self.resolve_phase_version_checked(forest, shard_id, phase_idx)?;
        if head.is_some() {
            self.read_shard_phase_root_checked(forest, shard_id, phase_idx)?;
        } else {
            // Older migration output can contain a tree at the fallback
            // version without a head marker. Append to it, never overwrite it
            // as a fresh version-zero tree.
            let fallback = self.forest_version.load(Ordering::SeqCst);
            if forest
                .shard_phase_root(shard_id, PHASES[phase_idx], fallback)
                .map_err(|e| {
                    QuilError::ExecutionUnavailable(format!("read unmarked phase root: {e}"))
                })?
                .is_some()
            {
                head = Some(fallback);
            }
        }
        let ver = head
            .map(|v| {
                v.checked_add(1).ok_or_else(|| {
                    QuilError::ExecutionUnavailable("phase version exhausted".into())
                })
            })
            .transpose()?
            .unwrap_or(0);
        let phase = PHASES[phase_idx];
        let (root, puts) = match &mut parts {
            Some(parts) => {
                parts.root_reads = reading.elapsed();
                forest.commit_shard_phase_raw_timed(shard_id, phase, ver, leaves, &mut parts.tree)
            }
            None => forest.commit_shard_phase_raw_staged(shard_id, phase, ver, leaves),
        }
        .map_err(|e| forest_commit_error("forest commit", e))?;
        versions.insert((shard_id.to_vec(), phase_idx), ver);
        let staging = std::time::Instant::now();
        for (k, v) in puts {
            txn.set(&k, &v)?;
        }
        if let Some((hk, hv)) = forest.head_version_put(shard_id, phase, ver) {
            txn.set(&hk, &hv)?;
        }
        if let Some(parts) = &mut parts {
            parts.tree.node_puts += staging.elapsed();
        }
        Ok((root, ver, parts))
    }

    /// Whether a tree without a root at the version read is an empty one: it
    /// has no head, a reset left its head behind
    /// ([`Forest::orphaned_phase_head`]), or it holds no key at all.
    fn tree_is_empty(
        forest: &Forest,
        shard_id: &[u8],
        phase_idx: usize,
        head: Option<u64>,
    ) -> bool {
        let phase = PHASES[phase_idx];
        head.is_none()
            || matches!(forest.orphaned_phase_head(shard_id, phase), Ok(Some(_)))
            || matches!(
                forest.shard_phase_is_physically_empty(shard_id, phase),
                Ok(true)
            )
    }

    /// The size of one phase of `app`'s unified tree under `bits` at its
    /// `head` (`fallback` without one), and the part the store lost that it
    /// counts as nothing. An empty tree has no such part.
    fn phase_size_read(
        &self,
        forest: &Forest,
        app: &[u8; 32],
        phase_idx: usize,
        (head, fallback): (Option<u64>, u64),
        bits: &[bool],
    ) -> Result<(u128, Option<quil_forest::TreeGap>)> {
        let version = head.unwrap_or(fallback);
        let (size, gap) = forest
            .app_subtree_size_with_gap(app, PHASES[phase_idx], version, bits)
            .map_err(|e| {
                QuilError::ExecutionUnavailable(format!("size accounting forest read: {e}"))
            })?;
        let gap = gap.filter(|gap| {
            gap.missing != quil_forest::MissingPart::Root
                || !Self::tree_is_empty(forest, app, phase_idx, head)
        });
        Ok((size, gap))
    }

    /// Log a part that a committed size of `app` under `bits` missed.
    fn note_size_gap(
        &self,
        app: &[u8; 32],
        bits: &[bool],
        phase_idx: usize,
        reason: tree_gaps::Reason,
    ) {
        let shard = quil_forest::encode_shard_bit_path(app, bits);
        self.tree_gaps
            .note(self.last_sized_frame(), shard, phase_idx, reason);
    }

    /// The last global frame whose sizes are recorded, for a log line; `None`
    /// while that record is being written. Callers hold the forest lock, so
    /// this never waits.
    fn last_sized_frame(&self) -> Option<u64> {
        let sizes = self.world_size_by_frame.try_read().ok()?;
        sizes.keys().next_back().copied()
    }

    /// The size of one phase of `app`'s unified tree under `bits`, for
    /// consensus. The part under a node the store lost or cannot read is
    /// summed from the leaves this store holds, if they give the node's
    /// committed hash. A missing node they do not prove is left out, and the
    /// store counts as damaged: every archive may have lost the same one, and
    /// none may stop for it. Either is logged. What cannot be read (the head,
    /// a node nothing proves, the record of a lost root, leaf values) is this
    /// node's own fault and an error: a guess would order split children
    /// unlike the other nodes. A phase with neither a head nor a root was never
    /// committed and counts as nothing, unless it holds a key other than a size
    /// row: it then lost its head marker, or what told of an unreadable root. A
    /// branch is discarded for an error and its frame runs in place, where the
    /// error stops the node; a restart runs the frame again, and goes on once
    /// the row reads or the store is restored.
    fn phase_size_recovered(
        &self,
        forest: &Forest,
        app: &[u8; 32],
        phase_idx: usize,
        bits: &[bool],
    ) -> Result<u128> {
        let fault =
            |e| QuilError::ExecutionUnavailable(format!("size read of the committed state: {e:#}"));
        let head = self
            .resolve_phase_version_checked(forest, app, phase_idx)
            .inspect_err(|error| {
                self.note_size_gap(app, bits, phase_idx, tree_gaps::Reason::Unreadable(error));
                // A branch may have failed by its own limits.
                if forest.db().is_some() {
                    forest.note_lost_data();
                }
            })?;
        let fallback = self.forest_version.load(Ordering::SeqCst);
        let read = self
            .sizes_recovered(forest, app, phase_idx, (head, fallback), &[bits], false)
            .map_err(fault)?
            .pop()
            .unwrap_or_default();
        let mut unread = None;
        for node in &read.lost {
            self.tree_gaps
                .note_lost(self.last_sized_frame(), app, phase_idx, node);
            let Err(why) = &node.found else {
                continue;
            };
            forest.note_lost_data();
            // Nothing tells of a tree here, and none is: a damaged row next
            // to where its root would be fails that lookup too.
            let never_committed = || {
                Ok::<_, QuilError>(
                    head.is_none()
                        && matches!(why, quil_forest::Unproven::NoRecord)
                        && forest
                            .headless_phase_shows_no_key(app, PHASES[phase_idx])
                            .map_err(fault)?,
                )
            };
            let record = matches!(why, quil_forest::Unproven::RecordUnread(_));
            if record || (node.unreadable.is_some() && !never_committed()?) {
                unread.get_or_insert_with(|| {
                    anyhow::anyhow!(
                        "the node at {:?} of phase {phase_idx} of application {}: {why}",
                        node.gap.path,
                        hex::encode(app),
                    )
                });
            }
        }
        if let Some(unread) = unread {
            return Err(fault(unread));
        }
        if let Some(gap) = &read.value_gap {
            self.note_size_gap(app, bits, phase_idx, tree_gaps::Reason::Absent(gap));
        }
        Ok(read.size)
    }

    /// The sizes of one phase of `app`'s unified tree under each of `paths` at
    /// its `head` (`fallback` without one), and what the store lost of each
    /// ([`Forest::app_subtree_sizes_recovered`]). `stored` sizes are paid by
    /// ([`quil_forest::LostParts::stored`]).
    fn sizes_recovered(
        &self,
        forest: &Forest,
        app: &[u8; 32],
        phase_idx: usize,
        (head, fallback): (Option<u64>, u64),
        paths: &[&[bool]],
        stored: bool,
    ) -> anyhow::Result<Vec<quil_forest::RecoveredSize>> {
        let version = head.unwrap_or(fallback);
        let root = |unreadable: bool| {
            if !unreadable && head.is_none() && forest.supports_checkpoint_reads() {
                // The commit that wrote its keys wrote a head with them.
                return match forest.headless_phase_shows_no_key(app, PHASES[phase_idx]) {
                    Ok(true) => LostRoot::Empty,
                    Ok(false) => LostRoot::Unread("the tree holds keys but no head marker".into()),
                    Err(error) => LostRoot::Unread(format!("{error:#}")),
                };
            }
            if !unreadable && Self::tree_is_empty(forest, app, phase_idx, head) {
                return LostRoot::Empty;
            }
            let (set, phase) = PHASE_STR[phase_idx];
            match self.store.root_at_version(set, phase, app, version) {
                Ok(Some(root)) => LostRoot::Recorded(root),
                Ok(None) => LostRoot::Unrecorded,
                Err(error) => LostRoot::Unread(error.to_string()),
            }
        };
        let parts = quil_forest::LostParts {
            memory: &self.lost_nodes,
            frame: self.last_sized_frame(),
            root: &root,
            stored,
        };
        forest.app_subtree_sizes_recovered(app, PHASES[phase_idx], version, paths, &parts)
    }

    /// The leaves and the size of one phase of `app`'s unified tree under each
    /// of `paths`, for its size buckets, which are stored and paid by. The
    /// part under a lost node is summed from its own leaves, if they give the
    /// node's committed hash. A missing node that the leaves or the records, as
    /// read, do not prove is left out and told of as an error: many archives
    /// may have lost the same one, and none may stop for it. What cannot be
    /// read (a node nothing proves, its leaves, the record of a lost root) is
    /// an error, as buckets are stored: the caller keeps those it has and asks
    /// again.
    fn phase_layouts_recovered(
        &self,
        forest: &Forest,
        app: &[u8; 32],
        phase_idx: usize,
        (head, fallback): (Option<u64>, u64),
        paths: &[&[bool]],
    ) -> Result<Vec<(u64, u128)>> {
        let read_error =
            |e| QuilError::ExecutionUnavailable(format!("size accounting forest read: {e:#}"));
        let reads = self
            .sizes_recovered(forest, app, phase_idx, (head, fallback), paths, true)
            .map_err(read_error)
            .inspect_err(|error| {
                self.note_size_gap(app, &[], phase_idx, tree_gaps::Reason::Unreadable(error));
            })?;
        // A node many shards are under is told of once.
        let mut told = std::collections::HashSet::new();
        let mut refused = None;
        for node in reads.iter().flat_map(|read| &read.lost) {
            if !told.insert(node.gap.path.as_str()) {
                continue;
            }
            self.tree_gaps
                .note_lost(self.last_sized_frame(), app, phase_idx, node);
            let Err(why) = &node.found else {
                continue;
            };
            forest.note_lost_data();
            let unread = matches!(
                why,
                quil_forest::Unproven::RecordUnread(_) | quil_forest::Unproven::LeavesUnread(_)
            );
            if (node.unreadable.is_some() || unread) && refused.is_none() {
                refused = Some(format!(
                    "the store does not give the node at {:?} of phase {phase_idx} of application \
                     {}, and its leaves do not make up for it: {why}",
                    node.gap.path,
                    hex::encode(app),
                ));
            }
        }
        if let Some(refused) = refused {
            return Err(QuilError::ExecutionUnavailable(refused));
        }
        let version = head.unwrap_or(fallback);
        let mut layouts = Vec::with_capacity(paths.len());
        for (bits, read) in paths.iter().zip(&reads) {
            if let Some(gap) = &read.value_gap {
                self.note_size_gap(app, bits, phase_idx, tree_gaps::Reason::Absent(gap));
            }
            let left_out = read.lost.iter().any(|node| node.found.is_err());
            let leaves = match read.leaves {
                Some(leaves) if !left_out => leaves,
                // The buckets count only the leaves of the vertex adds.
                _ if phase_idx == 0 => forest
                    .app_subtree_leaf_count(app, PHASES[phase_idx], version, bits)
                    .map_err(read_error)?,
                _ => 0,
            };
            layouts.push((leaves, read.size));
        }
        Ok(layouts)
    }

    /// Forget the lost tree nodes met so far, and rebuild within `limits`.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_rebuild_limits(&mut self, limits: quil_forest::RebuildLimits) {
        self.lost_nodes = Arc::new(quil_forest::LostNodes::with_limits(limits));
    }

    /// How many times this state and its branches read leaves to prove a lost
    /// tree node.
    pub fn lost_node_rebuilds(&self) -> u64 {
        self.lost_nodes.rebuilds()
    }

    /// The head a retention pass judges a tree's index by. An unreadable one
    /// is answered as version 0, below every later record, so the pass keeps
    /// all of that tree and its blobs, and goes on with the others.
    fn retention_head(
        &self,
        forest: &Forest,
        shard_id: &[u8],
        phase_idx: usize,
        warned: &std::cell::Cell<bool>,
    ) -> Option<u64> {
        self.resolve_phase_version_checked(forest, shard_id, phase_idx)
            .unwrap_or_else(|error| {
                if !warned.replace(true) {
                    tracing::warn!(
                        shard = %hex::encode(shard_id),
                        phase = phase_idx,
                        %error,
                        "retention could not read a tree's head version: this pass prunes nothing \
                         of any such tree (the first is named); check the store's disk"
                    );
                }
                Some(0)
            })
    }

    /// The head version of a shard/phase tree, `None` without one. A failed
    /// read is an error: a caller that takes it for a missing head reads the
    /// tree as empty. Reads off the caller's forest guard, so it is safe while
    /// `self.forest` is read-locked.
    fn resolve_phase_version_checked(
        &self,
        forest: &Forest,
        shard_id: &[u8],
        phase_idx: usize,
    ) -> Result<Option<u64>> {
        if let Some(version) = read_metadata(&self.phase_versions)
            .get(&(shard_id.to_vec(), phase_idx))
            .copied()
        {
            return Ok(Some(version));
        }
        forest
            .read_head_version(shard_id, PHASES[phase_idx])
            .map_err(|e| QuilError::ExecutionUnavailable(format!("read phase head: {e}")))
    }

    fn resolve_global_version(&self, forest: &Forest, index: u8) -> Option<u64> {
        self.resolve_global_version_checked(forest, index)
            .ok()
            .flatten()
    }

    fn resolve_global_version_checked(&self, forest: &Forest, index: u8) -> Result<Option<u64>> {
        if let Some(version) = read_metadata(&self.global_versions).get(&index).copied() {
            return Ok(Some(version));
        }
        forest
            .read_global_head_version(index)
            .map_err(|e| QuilError::ExecutionUnavailable(format!("read global head: {e}")))
    }

    /// The current 32-byte root of one shard/phase tree at its last committed
    /// version (`[0; 32]` if there is no such tree). `forest` is the held guard.
    /// A head without its root, like a failed read, is an error.
    ///
    /// When neither the in-memory map nor a persisted head version identifies the
    /// tree — which is the case for state written by the MIGRATION converter,
    /// committed at version 0 without a head-version marker — fall back to the
    /// global forest version (0 on a freshly-migrated node), matching the legacy
    /// `commit_inner` read. Without this, migrated-but-untouched shards would read
    /// as empty and corrupt the app root.
    fn read_shard_phase_root_checked(
        &self,
        forest: &Forest,
        shard_id: &[u8],
        phase_idx: usize,
    ) -> Result<[u8; 32]> {
        match self.read_phase_head_and_root(forest, shard_id, phase_idx)? {
            (_, Some(root)) => Ok(root),
            (None, None) => Ok([0; 32]),
            (Some(_), None) => Err(QuilError::ExecutionUnavailable(
                "persisted phase head has no root".into(),
            )),
        }
    }

    /// The head version of a shard/phase tree and its root there, or at the
    /// forest version without a head. Only a failed read is an error.
    fn read_phase_head_and_root(
        &self,
        forest: &Forest,
        shard_id: &[u8],
        phase_idx: usize,
    ) -> Result<(Option<u64>, Option<[u8; 32]>)> {
        let head = self.resolve_phase_version_checked(forest, shard_id, phase_idx)?;
        let version = head.unwrap_or_else(|| self.forest_version.load(Ordering::SeqCst));
        let root = forest
            .shard_phase_root(shard_id, PHASES[phase_idx], version)
            .map_err(|e| QuilError::ExecutionUnavailable(format!("read phase root: {e}")))?;
        Ok((head, root))
    }

    /// [`Forest::app_subtree_root`] at `head`, where a tree whose root the
    /// store lost reads as absent (zeros). For a caller that goes on to restore
    /// the tree, or whose error would keep that from happening: a sync reads a
    /// lost root as an empty target and fetches every leaf again. Anything else
    /// the store lacks or cannot read is an error.
    fn subtree_root_or_absent(
        forest: &Forest,
        app: &[u8],
        phase_idx: usize,
        head: Option<u64>,
        bits: &[bool],
    ) -> anyhow::Result<[u8; 32]> {
        let (phase, version) = (PHASES[phase_idx], head.unwrap_or(0));
        match forest.app_subtree_root(app, phase, version, bits) {
            Err(e)
                if e.is::<quil_forest::NotHeld>()
                    && forest.phase_root_lost(app, phase, version)? =>
            {
                Ok([0; 32])
            }
            read => read,
        }
    }

    fn current_app_phase_root(
        &self,
        forest: &Forest,
        app: &[u8; 32],
        prefixes: &[Vec<u32>],
        phase_idx: usize,
    ) -> Vec<u8> {
        self.current_app_phase_root_checked(forest, app, prefixes, phase_idx)
            .unwrap_or_else(|_| vec![0; 32])
    }

    fn current_app_phase_root_checked(
        &self,
        forest: &Forest,
        app: &[u8; 32],
        prefixes: &[Vec<u32>],
        phase_idx: usize,
    ) -> Result<Vec<u8>> {
        self.app_phase_root_by(app, prefixes, |shard_id| {
            self.read_shard_phase_root_checked(forest, shard_id, phase_idx)
        })
    }

    /// One phase root of `app`, from the roots `read` gives for its trees.
    fn app_phase_root_by(
        &self,
        app: &[u8; 32],
        prefixes: &[Vec<u32>],
        mut read: impl FnMut(&[u8]) -> Result<[u8; 32]>,
    ) -> Result<Vec<u8>> {
        if self.unified_tree() || (prefixes.len() == 1 && prefixes[0].is_empty()) {
            return Ok(read(app)?.to_vec());
        }
        let shard_roots: Vec<(Vec<bool>, [u8; 32])> = prefixes
            .iter()
            .zip(self.shard_bit_paths(app))
            .map(|(prefix, bits)| {
                let shard_id = Forest::addr_path_shard_id(app, prefix);
                Ok((bits, read(&shard_id)?))
            })
            .collect::<Result<_>>()?;
        Ok(app_root_from_shard_paths(&shard_roots).to_vec())
    }

    /// Borrow the legacy inclusion prover (ancillary KZG sub-tree callers).
    pub fn prover(&self) -> &Arc<dyn InclusionProver> {
        &self.prover
    }

    /// Record the deterministic global-prover-shard root produced by
    /// materializing `frame` (post-state root). Called by the frame materializer
    /// the instant frame `frame` finishes. Bounded to the most recent 256 frames.
    /// See [`prover_root_by_frame`](Self::prover_root_by_frame).
    pub fn record_prover_root(&self, frame: u64, root: Vec<u8>) {
        self.record_frame_end(frame, root, None);
    }

    /// The live world size, as headers declare it.
    pub fn live_world_size(&self) -> u64 {
        use num_traits::ToPrimitive;
        self.total_size().to_u64().unwrap_or(u64::MAX)
    }

    /// Stage `value` at `key` for the next commit, in whose batch it lands.
    pub fn stage_record(&self, key: Vec<u8>, value: Vec<u8>) {
        let _guard = self.commit_lock.lock().unwrap();
        self.pending_records
            .write()
            .unwrap()
            .insert(key, Some(value));
    }

    /// [`Self::record_prover_root`] with the world size at the end of `frame`
    /// where the caller holds it; `None` captures the live one.
    pub fn record_frame_end(&self, frame: u64, root: Vec<u8>, size: Option<u64>) {
        let _guard = self.commit_lock.lock().unwrap();
        // The world size is captured at the same instant: the materializer
        // records the root the moment frame `frame` finishes.
        {
            let size = size.unwrap_or_else(|| self.live_world_size());
            let mut sizes = self.world_size_by_frame.write().unwrap();
            sizes.insert(frame, size);
            while sizes.len() > 256 {
                let oldest = *sizes.keys().next().unwrap();
                sizes.remove(&oldest);
            }
        }
        if root.is_empty() {
            return;
        }
        let mut map = self.prover_root_by_frame.write().unwrap();
        map.insert(frame, root);
        while map.len() > 256 {
            let oldest = *map.keys().next().unwrap();
            map.remove(&oldest);
        }
    }

    /// Hold what executes here to `limit`: only for a GLOBAL leader's trial
    /// of its own proposal, on a branch it then drops. A fork of this CRDT
    /// is not held to it. A second limit is ignored.
    pub fn limit_trial(&self, limit: Arc<crate::trial_limit::TrialLimit>) {
        let _ = self.trial.set(limit);
    }

    /// The limit of the trial executing here, if one is.
    pub fn trial_limit(&self) -> Option<&Arc<crate::trial_limit::TrialLimit>> {
        self.trial.get()
    }

    /// Count a write of `bytes` to `row`, its domain, address and kind,
    /// against the trial executing here, if one is.
    pub fn admit_trial_write(&self, row: [&[u8]; 3], bytes: usize) -> Result<()> {
        self.trial
            .get()
            .map_or(Ok(()), |trial| trial.admit_write(row, bytes))
    }

    /// Whether the writes of the message executing here may stay, for the
    /// trial executing here, if one is.
    pub fn admit_trial_commit(&self) -> Result<()> {
        self.trial
            .get()
            .map_or(Ok(()), |trial| trial.admit_commit())
    }

    /// The deterministic global-prover-shard root as of the END of `frame`
    /// (post-materialization). `None` if that frame hasn't been recorded yet
    /// (fresh node / pruned). The leader binds `prover_root_at(N-1)` into frame
    /// N's header; the follower verifies against the same. See
    /// [`prover_root_by_frame`](Self::prover_root_by_frame).
    pub fn prover_root_at(&self, frame: u64) -> Option<Vec<u8>> {
        read_metadata(&self.prover_root_by_frame)
            .get(&frame)
            .cloned()
    }

    /// Network world-state size at the END of global frame `frame`, if this
    /// node recorded that frame's materialization. See `world_size_by_frame`.
    pub fn world_size_at(&self, frame: u64) -> Option<u64> {
        read_metadata(&self.world_size_by_frame)
            .get(&frame)
            .copied()
    }

    // ---- covered prefix -------------------------------------------------

    pub fn get_covered_prefix(&self) -> Vec<i32> {
        read_marked(&self.covered_prefix, Section::CoveredPrefixWait).clone()
    }

    pub fn set_covered_prefix(&self, prefix: &[i32]) -> Result<()> {
        let _guard = self
            .commit_lock
            .lock()
            .map_err(|_| QuilError::ExecutionUnavailable("coverage commit lock poisoned".into()))?;
        self.store.set_covered_prefix(prefix)?;
        *self.covered_prefix.write().unwrap() = prefix.to_vec();
        Ok(())
    }

    // ---- per-vertex leaf helper -----------------------------------------

    /// One `(id, blob)` → its SINGLE per-vertex shard leaf: the vertex's own
    /// hash-Merkle commitment `‖ size`, keyed by the vertex's 32-byte DATA
    /// address (`id = app(32) ‖ data(32)` ⇒ `data = id[32..64]`). This is the
    /// per-vertex-subtree model — each vertex is one raw-key leaf in the shard
    /// tree whose value is `vertex_leaf_value(blob)` = `commitment(32) ‖
    /// size(u64 BE)`. Empty/non-tree blobs are handled tolerantly by
    /// [`quil_tries::vertex_leaf_value`]. Mirrors
    /// `quil_forest_migrate::per_vertex_phase_leaves` (kept in sync — migration
    /// and live commit MUST produce identical roots).
    fn per_vertex_leaf(id: &[u8], blob: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let data_address = if id.len() >= 64 {
            id[32..64].to_vec()
        } else {
            id.to_vec()
        };
        let value = quil_tries::vertex_leaf_value(blob)?;
        Ok(vec![(data_address, value)])
    }

    // ---- read helpers (KV blobs + tombstone check) ----------------------

    /// The staged-or-committed blob for `(shard, phase, id)`, or `None`.
    fn read_blob(&self, shard: &ShardKey, phase_idx: usize, id: &[u8]) -> Option<Vec<u8>> {
        self.read_blob_checked(shard, phase_idx, id).ok().flatten()
    }

    fn read_blob_checked(
        &self,
        shard: &ShardKey,
        phase_idx: usize,
        id: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        if let Some(m) = self
            .pending_blobs
            .read()
            .unwrap()
            .get(&(shard.clone(), phase_idx))
        {
            if let Some(b) = m.get(id) {
                return Ok(Some(b.clone()));
            }
        }
        let (set, phase) = PHASE_STR[phase_idx];
        let Some((rows, address)) = self.prover_row(shard, phase_idx, id) else {
            return self.store.load_vertex_underlying_raw(set, phase, shard, id);
        };
        use crate::committed_rows::{store_read, Lookup};
        let load = || {
            store_read(1, || {
                self.store.load_vertex_underlying_raw(set, phase, shard, id)
            })
        };
        match rows.lookup(phase_idx, &address) {
            Lookup::Hit(value, _) if !rows.sample() => Ok(value),
            Lookup::Hit(value, answered) => {
                let stored = load()?;
                if stored == value {
                    rows.verified();
                } else {
                    rows.mismatch(answered, phase_idx, &address);
                }
                Ok(stored)
            }
            Lookup::Miss(ticket) => {
                let stored = load()?;
                if let Some(ticket) = ticket {
                    rows.fill(ticket, phase_idx, &address, stored.as_deref());
                }
                Ok(stored)
            }
        }
    }

    // ---- per-sub-shard live metadata (size + raw count) -----------------

    /// The forest sub-shard id (`addr_path_shard_id(app, prefix)`) a vertex's
    /// DATA address routes to — the same top-6-bit partition the state trees
    /// commit under. Single-shard app ⇒ the app id itself.
    fn sub_shard_id_for(&self, app: &[u8; 32], data_addr: &[u8]) -> Vec<u8> {
        let prefixes = self.app_prefixes(app);
        if prefixes.len() == 1 && prefixes[0].is_empty() {
            Forest::addr_path_shard_id(app, &[])
        } else {
            let bit_paths = self.shard_bit_paths(app);
            let pi = quil_forest::address_shard_index(data_addr, &bit_paths);
            Forest::addr_path_shard_id(app, &prefixes[pi])
        }
    }

    // ---- mutations ------------------------------------------------------

    pub fn add_vertex(&self, location: &Location, data: &[u8]) -> Result<()> {
        self.apply_mutations(&[Mutation::AddVertex(location.clone(), data)])
    }

    pub fn remove_vertex(&self, location: &Location) -> Result<()> {
        self.apply_mutations(&[Mutation::RemoveVertex(location.clone())])
    }

    pub fn add_hyperedge(&self, location: &Location, data: &[u8]) -> Result<()> {
        self.apply_mutations(&[Mutation::AddHyperedge(location.clone(), data)])
    }

    pub fn remove_hyperedge(&self, location: &Location) -> Result<()> {
        self.apply_mutations(&[Mutation::RemoveHyperedge(location.clone())])
    }

    /// Prepare the entire ordered batch before publishing any staged state.
    /// Reads see earlier operations in this batch and previously staged work.
    /// Serializes with other mutations, commit and coordinated forest sync.
    /// Success stages work; it does not durably commit a frame.
    pub fn apply_mutations(&self, mutations: &[Mutation<'_>]) -> Result<()> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("CRDT mutation/commit lock poisoned".into())
        })?;
        let mut prepared = PreparedMutations::default();
        // From the exact state-size epoch a mutation counts the change in its
        // leaf's committed size (see `activate_exact_sizes`).
        let exact = self.exact_sizes();
        for mutation in mutations {
            let (location, data, adds_phase) = match mutation {
                Mutation::AddVertex(location, data) => (location, Some(*data), 0),
                Mutation::RemoveVertex(location) => (location, None, 0),
                Mutation::AddHyperedge(location, data) => (location, Some(*data), 2),
                Mutation::RemoveHyperedge(location) => (location, None, 2),
                Mutation::Record(record) => {
                    prepared
                        .records
                        .insert(record.key.clone(), record.value.clone());
                    continue;
                }
            };
            let shard = shard_key_for_location(location);
            let id = location.to_id();
            if let Some(data) = data {
                let new_vertex = if adds_phase == 0 {
                    prepared.read(self, &shard, 0, &id)?.is_none()
                } else {
                    if prepared.read(self, &shard, 3, &id)?.is_some() {
                        continue;
                    }
                    false
                };
                // An overwrite replaces its leaf: only the size change counts.
                let replaced = if exact {
                    prepared
                        .read(self, &shard, adds_phase, &id)?
                        .map_or(0, |blob| blob.len())
                } else {
                    0
                };
                prepared.stage(&shard, adds_phase, &id, data, None)?;
                prepared.bump(
                    self,
                    &shard,
                    location,
                    i64::from(new_vertex),
                    data.len() as i128 - replaced as i128,
                );
            } else {
                let existing = prepared.read(self, &shard, adds_phase, &id)?;
                let removed = prepared.read(self, &shard, adds_phase + 1, &id)?.is_some();
                let size = existing.as_ref().map_or(0, |blob| blob.len());
                let present = size != 0 && !removed;
                let placeholder = existing.is_none();
                // A repeated removal restamps its tombstone with the current
                // add size, so exact sizes count the tombstone's change.
                let replaced = if exact && removed {
                    prepared.tombstone_size(self, &shard, adds_phase + 1, &id)?
                } else {
                    0
                };
                if placeholder {
                    prepared.stage(&shard, adds_phase, &id, &[], None)?;
                }
                prepared.stage(&shard, adds_phase + 1, &id, &[], Some(size as u64))?;
                // Vertex placeholders enter the raw adds count. Hyperedges
                // contribute only live size. Repeated removes keep original size.
                if exact {
                    let change = replaced as i128 - size as i128;
                    let placeholders = i64::from(adds_phase == 0 && placeholder);
                    if change != 0 || placeholders != 0 {
                        prepared.bump(self, &shard, location, placeholders, change);
                    }
                } else if present || (adds_phase == 0 && placeholder) {
                    prepared.bump(
                        self,
                        &shard,
                        location,
                        i64::from(adds_phase == 0 && placeholder),
                        if present { -(size as i128) } else { 0 },
                    );
                }
            }
        }

        // Acquire every publication lock before changing any map. Preparation
        // above cannot leak partial blobs, leaves or metadata on a read error.
        let mut pending = self.pending.write().unwrap();
        let mut blobs = self.pending_blobs.write().unwrap();
        let mut metadata = self.sub_meta.write().unwrap();
        let mut records = self.pending_records.write().unwrap();
        let mut sizes_base = self.staged_sizes_base.write().unwrap();
        let mut next_metadata = HashMap::new();
        for (key, count, size) in prepared.metadata {
            let entry = next_metadata
                .entry(key.clone())
                .or_insert_with(|| metadata.get(&key).copied().unwrap_or((0u64, 0i128)));
            entry.0 = if count >= 0 {
                entry.0.checked_add(count as u64).ok_or_else(|| {
                    QuilError::ExecutionUnavailable("CRDT metadata count overflow".into())
                })?
            } else {
                entry.0.saturating_sub(count.unsigned_abs())
            };
            entry.1 = entry.1.checked_add(size).ok_or_else(|| {
                QuilError::ExecutionUnavailable("CRDT metadata size overflow".into())
            })?;
        }
        for key in next_metadata.keys() {
            sizes_base
                .entry(key.clone())
                .or_insert_with(|| metadata.get(key).copied());
        }
        for (phase, entries) in prepared.deltas {
            pending.entry(phase).or_default().extend(entries);
        }
        for (phase, entries) in prepared.blobs {
            blobs.entry(phase).or_default().extend(entries);
        }
        metadata.extend(next_metadata);
        records.extend(prepared.records);
        note_staged_writes(mutations);
        Ok(())
    }

    /// Drop every mutation staged since the last commit, and restore the
    /// shard sizes staging counted, so the next execution starts from the
    /// committed state. An execution that fails before its commit calls this
    /// before the frame runs again: a retry over its own staged writes
    /// refuses the operations that wrote them (their spent and consumption
    /// markers are staged) and commits the writes without their outcome.
    /// Returns whether anything was staged.
    pub fn discard_staged_mutations(&self) -> Result<bool> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("CRDT mutation/commit lock poisoned".into())
        })?;
        let mut pending = self.pending.write().unwrap();
        let mut blobs = self.pending_blobs.write().unwrap();
        let mut metadata = self.sub_meta.write().unwrap();
        let mut records = self.pending_records.write().unwrap();
        let mut sizes_base = self.staged_sizes_base.write().unwrap();
        let staged = !pending.is_empty()
            || !blobs.is_empty()
            || !records.is_empty()
            || !sizes_base.is_empty();
        for (key, before) in sizes_base.drain() {
            match before {
                Some(value) => {
                    metadata.insert(key, value);
                }
                None => {
                    metadata.remove(&key);
                }
            }
        }
        pending.clear();
        blobs.clear();
        records.clear();
        Ok(staged)
    }

    /// Whether mutations are staged in memory but not committed. A failed
    /// in-place execution can leave them, and any later commit publishes them.
    pub fn has_staged_mutations(&self) -> bool {
        let _guard = self.commit_lock.lock_to_read().unwrap();
        !self.pending.read().unwrap().is_empty()
            || !self.pending_blobs.read().unwrap().is_empty()
            || !self.pending_records.read().unwrap().is_empty()
    }

    /// Execution-only overlay. Callers serialize execution while deriving state.
    /// External readers continue to use the committed store.
    pub fn staged_records(&self) -> BTreeMap<Vec<u8>, Option<Vec<u8>>> {
        let _guard = self.commit_lock.lock_to_read().unwrap();
        self.pending_records.read().unwrap().clone()
    }

    pub fn read_execution_record(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let _guard = self.commit_lock.lock_to_read().unwrap();
        if let Some(value) = self.pending_records.read().unwrap().get(key) {
            return Ok(value.clone());
        }
        self.store.new_transaction(false)?.get(key)
    }

    // ---- ensure (forest loads lazily; these are compatibility no-ops) ---

    pub fn ensure_vertex_adds_tree(&self, _shard_key: &ShardKey) {}
    pub fn ensure_all_phase_trees(&self, _shard_key: &ShardKey) {}

    /// Read one committed fixed-address page. Each store call has its own
    /// snapshot; callers needing a multi-page snapshot must also pin/check a
    /// committed root/version. This does not include staged forest writes.
    pub fn page_committed_vertex_adds(
        &self,
        domain: &[u8; 32],
        after: Option<&[u8; 32]>,
        limits: quil_types::store::VertexPageLimits,
    ) -> Result<quil_types::store::VertexDataPage> {
        let shard = shard_key_for_location(&Location {
            app_address: *domain,
            data_address: [0; 32],
        });
        self.store
            .page_vertex_underlying_fixed("vertex", "adds", &shard, domain, after, limits)
    }

    /// Scan every committed vertex-adds blob of a token `domain` — one shard per
    /// domain, since `ShardKey` derives from `app_address = domain` only. Invokes
    /// `cb(vertex_key, blob)` where `vertex_key = domain ‖ address` (64 bytes).
    /// Used to (re)build the per-token SIS coin accumulator (the shadow tree).
    pub fn for_each_vertex_adds_blob(
        &self,
        domain: &[u8],
        cb: &mut dyn FnMut(Vec<u8>, Vec<u8>),
    ) -> Result<usize> {
        let mut app = [0u8; 32];
        let n = domain.len().min(32);
        app[..n].copy_from_slice(&domain[..n]);
        let location = Location {
            app_address: app,
            data_address: [0u8; 32],
        };
        let shard = shard_key_for_location(&location);
        self.store
            .for_each_vertex_underlying("vertex", "adds", &shard, cb)
    }

    /// Enumerate committed vertex-adds selected by key before the backend
    /// retains payloads. The callback and predicate see the full vertex id.
    pub fn for_each_vertex_adds_blob_matching(
        &self,
        domain: &[u8; 32],
        matches: &dyn Fn(&[u8]) -> bool,
        cb: &mut dyn FnMut(Vec<u8>, Vec<u8>),
    ) -> Result<usize> {
        let shard = shard_key_for_location(&Location {
            app_address: *domain,
            data_address: [0; 32],
        });
        self.store
            .for_each_vertex_underlying_matching("vertex", "adds", &shard, matches, cb)
    }

    /// Visit vertex-adds blobs including writes staged since the last forest
    /// commit: each committed blob no staged write replaces, then the staged
    /// blobs, so not in key order. Execution uses this to derive state from
    /// earlier messages in the same frame. Callers must serialize mutations
    /// while deriving that state; this is not a committed snapshot for
    /// external readers.
    ///
    /// One at a time: collected whole, the QUIL application's blobs (88 GB on
    /// an archive) were held at once while a coin root bootstrap kept a few of
    /// them, and GLOBAL halted at 945,000 for hours (2026-10-28).
    pub fn for_each_live_vertex_add(
        &self,
        domain: &[u8],
        visit: &mut dyn FnMut(Vec<u8>, Vec<u8>),
    ) -> Result<()> {
        let app_address: [u8; 32] = domain.try_into().map_err(|_| {
            QuilError::InvalidArgument("vertex-adds domain must be 32 bytes".into())
        })?;
        let shard = shard_key_for_location(&Location {
            app_address,
            data_address: [0; 32],
        });
        let (set, phase) = PHASE_STR[0];
        let staged: PhaseBlobs = self
            .pending_blobs
            .read()
            .unwrap()
            .get(&(shard.clone(), 0))
            .cloned()
            .unwrap_or_default();
        self.store.for_each_vertex_underlying_matching(
            set,
            phase,
            &shard,
            &|key| !staged.contains_key(key),
            visit,
        )?;
        for (key, blob) in staged {
            visit(key, blob);
        }
        Ok(())
    }

    /// Enumerate committed `(vertex_key, blob)` for an EXPLICIT shard/phase —
    /// used to read the global prover shard ({l1:[0;3], l2:[0xff;32]}) whose
    /// L1 is not derivable from a domain. Reads the committed underlying store
    /// (identical across nodes at a given committed height), so callers get a
    /// deterministic snapshot for consensus-critical enumeration.
    pub fn for_each_vertex_underlying_shard(
        &self,
        set_type: &str,
        phase_type: &str,
        shard: &ShardKey,
        cb: &mut dyn FnMut(Vec<u8>, Vec<u8>),
    ) -> Result<usize> {
        self.store
            .for_each_vertex_underlying(set_type, phase_type, shard, cb)
    }

    /// Read candidate application domains from persisted vertex-adds roots.
    pub fn vertex_adds_domains(&self) -> Result<Vec<[u8; 32]>> {
        self.store.range_vertex_adds_domains()
    }

    // ---- commit ---------------------------------------------------------

    pub fn commit(&self, frame_number: u64) -> Result<HashMap<ShardKey, Vec<Vec<u8>>>> {
        self.commit_inner(frame_number, None, &[])
    }

    /// Commit frame state and its execution cursor in one store transaction.
    pub fn commit_with_frame_cursor(
        &self,
        frame_number: u64,
        cursor_key: &[u8],
    ) -> Result<HashMap<ShardKey, Vec<Vec<u8>>>> {
        self.commit_with_frame_cursor_and_records(frame_number, cursor_key, &[])
    }

    /// Publish frame history in the same transaction as its state and cursor.
    /// The records must use the namespaces of stores sharing this state DB.
    pub fn commit_with_frame_cursor_and_records(
        &self,
        frame_number: u64,
        cursor_key: &[u8],
        records: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<HashMap<ShardKey, Vec<Vec<u8>>>> {
        self.commit_inner(frame_number, Some(cursor_key), records)
    }

    /// Checkpoint an already completed external state import. This writes only
    /// the cursor; it neither flushes pending mutations nor makes the import
    /// atomic with this transaction.
    pub fn checkpoint_frame_cursor(&self, frame_number: u64, cursor_key: &[u8]) -> Result<()> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("frame checkpoint commit lock poisoned".into())
        })?;
        let txn = self.store.new_transaction(false)?;
        if let Err(error) = txn.set(cursor_key, &frame_number.to_be_bytes()) {
            let _ = txn.abort();
            return Err(error);
        }
        txn.commit()
    }

    /// Record `frame` at `cursor_key` as the frame of `shard_id`'s synced
    /// state and end the hold of its held syncs ([`ForestSyncPlan::hold_view`])
    /// in one commit: a committed snapshot shows their records withheld or
    /// with this cursor, never with the cursor from before them. The cursor
    /// never moves back (a malformed one is replaced); a lower `frame` ends
    /// the hold all the same. On failure the hold stays until a later
    /// checkpoint succeeds.
    pub fn checkpoint_synced_view(
        &self,
        shard_id: &[u8],
        frame: u64,
        cursor_key: &[u8],
    ) -> Result<SyncedViewCheckpoint> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("synced view commit lock poisoned".into())
        })?;
        let txn = self.store.new_transaction(false)?;
        match stage_synced_view(txn.as_ref(), shard_id, frame, cursor_key) {
            Ok((checkpoint, change)) => {
                txn.commit()?;
                if change == ScopeChange::Completed {
                    self.sync_completed(shard_id);
                }
                Ok(checkpoint)
            }
            Err(error) => {
                let _ = txn.abort();
                Err(error)
            }
        }
    }

    /// Read the cursor from the same store that publishes the state. Absence
    /// means genesis; malformed bytes and read failures must not become zero.
    pub fn read_frame_cursor(&self, cursor_key: &[u8]) -> Result<u64> {
        let txn = self.store.new_transaction(true)?;
        let value = txn.get(cursor_key);
        let aborted = txn.abort();
        let value = value?;
        aborted?;
        match value {
            None => Ok(0),
            Some(bytes) => Ok(u64::from_be_bytes(bytes.as_slice().try_into().map_err(
                |_| QuilError::ExecutionUnavailable("malformed materialized frame cursor".into()),
            )?)),
        }
    }

    pub fn commit_with_global_cursor(
        &self,
        frame_number: u64,
        cursor_key: &[u8],
    ) -> Result<HashMap<ShardKey, Vec<Vec<u8>>>> {
        self.commit_with_frame_cursor(frame_number, cursor_key)
    }

    fn commit_inner(
        &self,
        frame_number: u64,
        cursor_key: Option<&[u8]>,
        records: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<HashMap<ShardKey, Vec<Vec<u8>>>> {
        let locking = std::time::Instant::now();
        let _guard = self.commit_lock.lock().unwrap();
        // Each part's time, for `take_commit_timing` on this thread.
        let mut timing = crate::commit_timing::CommitTiming {
            commits: 1,
            lock_wait: locking.elapsed(),
            ..Default::default()
        };
        let mut part = std::time::Instant::now();
        let mut lap = || std::mem::replace(&mut part, std::time::Instant::now()).elapsed();

        // Complete fallible store setup before taking ownership of staged
        // writes. An unavailable transaction or root read must leave them
        // intact for retry; the drained work below has its own recovery guard.
        let txn = self.store.new_transaction(false)?;
        let cached = self.store.get_root_commits(frame_number)?;

        // Drain the pending deltas + blobs for this commit.
        let mut staged = PendingCommit {
            crdt: self,
            deltas: std::mem::take(&mut *self.pending.write().unwrap()),
            blobs: std::mem::take(&mut *self.pending_blobs.write().unwrap()),
            records: std::mem::take(&mut *self.pending_records.write().unwrap()),
            committed: false,
        };
        let pending = &staged.deltas;
        let pending_blobs = &staged.blobs;
        let mut phase_versions = HashMap::new();
        let mut global_versions = HashMap::new();
        let mut shard_metadata = HashMap::new();

        let forest = self.forest.read().unwrap();

        // The shards touched this commit. The roots recorded under this number
        // are no guide to the others: each application shard numbers its own
        // frames and GLOBAL commits use the same numbers, so a record can be
        // older than the current root.
        let mut shard_keys: Vec<ShardKey> = Vec::new();
        for (sk, _) in pending.keys() {
            if !shard_keys.contains(sk) {
                shard_keys.push(sk.clone());
            }
        }
        // The prover shard is also reported when this number has its record:
        // the materializer publishes a snapshot under the root it gets here.
        for sk in cached.keys() {
            if sk.l2 == crate::committed_rows::PROVER_SHARD && !shard_keys.contains(sk) {
                shard_keys.push(sk.clone());
            }
        }

        let empty_root = vec![0u8; 32];
        let mut result: HashMap<ShardKey, Vec<Vec<u8>>> = HashMap::new();
        // Level-1 global buckets touched this frame: first address byte →
        // apps' `(app_address, AppEntry)` leaves. Committed after the shard
        // loop into the same txn so `global_commitments` can retrieve the
        // per-bucket roots. The global prover shard (`0xff..ff`) is excluded —
        // its root is carried separately as `prover_tree_commitment`.
        let mut l1_buckets: HashMap<u8, Vec<(Vec<u8>, quil_forest::AppEntry)>> = HashMap::new();

        timing.setup = lap();
        for shard in &shard_keys {
            let shard_deltas: usize = (0..4)
                .map(|phase| pending.get(&(shard.clone(), phase)).map_or(0, |d| d.len()))
                .sum();
            let prefixes = self.app_prefixes(&shard.l2);
            // UNIFIED mode commits every app as a SINGLE tree keyed by the app
            // address (all vertices raw-key positioned) — the existing
            // single-shard path IS the unified commit (one tree, root = app
            // root, one version). Per-shard commitments are read separately via
            // `Forest::app_subtree_root`. Legacy split apps keep the per-prefix
            // trees + `app_root_from_shard_paths` rollup until the flag-day
            // consolidation flips `unified_tree`.
            let single_shard =
                self.unified_tree() || (prefixes.len() == 1 && prefixes[0].is_empty());
            let mut roots: [Vec<u8>; 4] = [
                empty_root.clone(),
                empty_root.clone(),
                empty_root.clone(),
                empty_root.clone(),
            ];
            let mut va_leaf_count: u64 = 0;
            let mut va_size = BigInt::zero();
            let is_prover = shard.l2 == crate::committed_rows::PROVER_SHARD;
            let prover_parts = &mut timing.prover_parts;

            for phase_idx in 0..4 {
                let (set, phase) = PHASE_STR[phase_idx];
                let deltas = pending.get(&(shard.clone(), phase_idx));
                let blobs = pending_blobs.get(&(shard.clone(), phase_idx));

                if deltas.is_none() {
                    // Nothing staged: read the current root, a single tree's or
                    // the aggregate of the app's sub-shard roots.
                    let reading = std::time::Instant::now();
                    roots[phase_idx] = self
                        .current_app_phase_root_checked(&forest, &shard.l2, &prefixes, phase_idx)?;
                    if is_prover {
                        prover_parts.root_reads += reading.elapsed();
                    }
                    continue;
                }
                let deltas = deltas.unwrap();
                if is_prover {
                    let blobs = blobs.into_iter().flat_map(|blobs| blobs.values());
                    prover_parts.count_leaves(phase_idx, deltas.len(), blobs.map(Vec::as_slice));
                }

                // Commit the phase's per-vertex deltas FIRST (staging forest writes
                // into the same txn), because the versioned blob writes below need
                // each vertex's committed `version`. A single-shard app is one tree
                // keyed by the app address; a split app (QUIL) routes each delta to
                // its sub-shard by data address, commits the touched sub-shards,
                // reads the untouched ones, aggregates the sub-shard roots into the
                // app phase root, and records a manifest so the aggregate root is
                // syncable by hash. Each committed root is indexed
                // `root → (version, frame)` (`put_root_version`) so a peer can
                // resolve OUR local version from the content-addressed root the
                // syncing node already trusts.
                let app_root: [u8; 32];
                let bit_paths = if single_shard {
                    Vec::new()
                } else {
                    self.shard_bit_paths(&shard.l2)
                };
                // `sub_vers` maps a blob's routing → the version of the tree it
                // belongs to (identity for single-shard; per-sub-shard for split),
                // so each blob is written at the exact version its forest leaf was
                // committed at (the load-bearing pairing invariant).
                let sub_vers: Vec<u64>;
                if single_shard {
                    let leaves: Vec<(Vec<u8>, Vec<u8>)> =
                        deltas.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                    let (root, ver, parts) = self.commit_one_shard_phase(
                        &forest,
                        txn.as_ref(),
                        &shard.l2,
                        phase_idx,
                        leaves,
                        &mut phase_versions,
                    )?;
                    prover_parts.add(parts.unwrap_or_default());
                    app_root = root;
                    sub_vers = vec![ver];
                    self.store.put_root_version(
                        txn.as_ref(),
                        set,
                        phase,
                        &shard.l2,
                        &root,
                        ver,
                        frame_number,
                    )?;
                } else {
                    // Under the per-vertex model the delta key IS the vertex's
                    // 32-byte data address, so route on the whole key.
                    let mut by_shard: HashMap<usize, Vec<(Vec<u8>, Vec<u8>)>> = HashMap::new();
                    for (k, v) in deltas {
                        let pi = quil_forest::address_shard_index(&k, &bit_paths);
                        by_shard.entry(pi).or_default().push((k.clone(), v.clone()));
                    }
                    let mut shard_roots: Vec<(Vec<bool>, [u8; 32])> =
                        Vec::with_capacity(prefixes.len());
                    let mut vers: Vec<u64> = vec![0; prefixes.len()];
                    let mut manifest: Vec<(Vec<u8>, [u8; 32], u64)> =
                        Vec::with_capacity(prefixes.len());
                    for (i, prefix) in prefixes.iter().enumerate() {
                        let shard_id = Forest::addr_path_shard_id(&shard.l2, prefix);
                        let (root, ver) = match by_shard.remove(&i) {
                            Some(leaves) => {
                                let (root, ver, parts) = self.commit_one_shard_phase(
                                    &forest,
                                    txn.as_ref(),
                                    &shard_id,
                                    phase_idx,
                                    leaves,
                                    &mut phase_versions,
                                )?;
                                prover_parts.add(parts.unwrap_or_default());
                                (root, ver)
                            }
                            None => (
                                self.read_shard_phase_root_checked(&forest, &shard_id, phase_idx)?,
                                self.resolve_phase_version_checked(&forest, &shard_id, phase_idx)?
                                    .unwrap_or(0),
                            ),
                        };
                        vers[i] = ver;
                        shard_roots.push((bit_paths[i].clone(), root));
                        self.store.put_root_version(
                            txn.as_ref(),
                            set,
                            phase,
                            &shard_id,
                            &root,
                            ver,
                            frame_number,
                        )?;
                        // Manifest prefix = each u32 level as 4 BE bytes.
                        let prefix_bytes: Vec<u8> =
                            prefix.iter().flat_map(|n| n.to_be_bytes()).collect();
                        manifest.push((prefix_bytes, root, ver));
                    }
                    app_root = app_root_from_shard_paths(&shard_roots);
                    sub_vers = vers;
                    self.store.put_app_manifest(
                        txn.as_ref(),
                        set,
                        phase,
                        &shard.l2,
                        &app_root,
                        &manifest,
                        frame_number,
                    )?;
                }

                // Persist the per-vertex blobs into the txn at their tree's
                // version. Blobs stay keyed by the app ShardKey (reads use it); for
                // a split app each blob routes to its sub-shard's version.
                if let Some(blobs) = blobs {
                    let saving = std::time::Instant::now();
                    for (id, blob) in blobs {
                        let ver = if single_shard {
                            sub_vers[0]
                        } else {
                            let routing_key: &[u8] =
                                if id.len() >= 64 { &id[32..64] } else { &id[..] };
                            let pi = quil_forest::address_shard_index(routing_key, &bit_paths);
                            sub_vers[pi]
                        };
                        self.store.save_vertex_underlying_versioned(
                            txn.as_ref(),
                            set,
                            phase,
                            shard,
                            id,
                            blob,
                            ver,
                        )?;
                    }
                    if is_prover {
                        prover_parts.vertex_saves += saving.elapsed();
                    }
                }

                self.store.set_shard_commit(
                    txn.as_ref(),
                    frame_number,
                    phase,
                    set,
                    &shard.l2,
                    &app_root,
                )?;
                roots[phase_idx] = app_root.to_vec();

                if phase_idx == 0 {
                    if let Some(blobs) = blobs {
                        va_leaf_count = blobs.len() as u64;
                        va_size = blobs.values().map(|b| BigInt::from(b.len() as u64)).sum();
                    }
                }
            }

            shard_metadata.insert(
                shard.clone(),
                ShardMetadata {
                    commitment: roots.to_vec(),
                    leaf_count: va_leaf_count,
                    size: va_size,
                },
            );

            // Accumulate this app's Level-1 leaf: value = AppEntry(app_root ‖
            // num_leaves ‖ total_size ‖ metadata). `app_root` rolls the four
            // committed phase roots up (same as the migration's `convert_app`);
            // num_leaves/total_size are the app's maintained LIVE totals
            // (`sub_meta`, all four phases, tombstone-accounted — consistent
            // with `total_size()`). The global prover shard is excluded.
            if shard.l2 != [0xffu8; 32] {
                let mut phase_roots = [[0u8; 32]; 4];
                for (p, slot) in phase_roots.iter_mut().enumerate() {
                    if roots[p].len() == 32 {
                        slot.copy_from_slice(&roots[p]);
                    }
                }
                let app_root = quil_forest::rollup_phase_roots(&phase_roots);
                let (num_leaves, live_size) = self.sub_meta_for(&shard.l2, &[]);
                l1_buckets.entry(shard.l2[0]).or_default().push((
                    shard.l2.to_vec(),
                    quil_forest::AppEntry {
                        app_root,
                        num_leaves,
                        total_size: live_size.max(0) as u128,
                        metadata: Vec::new(),
                    },
                ));
            }
            result.insert(shard.clone(), roots.to_vec());
            let took = lap();
            if is_prover {
                timing.prover_shard += took;
                timing.prover_deltas += shard_deltas;
            } else {
                timing.other_shard(&shard.l2, shard_deltas, took);
            }
        }

        // Commit the touched Level-1 global buckets into the SAME txn (atomic
        // with the L2/L3 shard commits). Each call upserts only this frame's
        // touched apps; untouched apps in the bucket persist because
        // `put_value_set` builds on the bucket tree's prior version. The head
        // version is staged + cached so version-exact reads
        // (`global_commitments`) address the new root.
        for (bucket, apps) in l1_buckets {
            let mut head = self.resolve_global_version_checked(&forest, bucket)?;
            let version = head.unwrap_or_else(|| self.forest_version.load(Ordering::SeqCst));
            let root = forest
                .global_root(bucket, version)
                .map_err(|e| QuilError::ExecutionUnavailable(format!("read global root: {e}")))?;
            if root.is_none() && head.is_some() {
                return Err(QuilError::ExecutionUnavailable(
                    "persisted global head has no root".into(),
                ));
            }
            if root.is_some() {
                head = Some(version);
            }
            let ver = head
                .map(|v| {
                    v.checked_add(1).ok_or_else(|| {
                        QuilError::ExecutionUnavailable("global version exhausted".into())
                    })
                })
                .transpose()?
                .unwrap_or(0);
            match forest.commit_global_staged(bucket, ver, apps) {
                Ok((_root, puts)) => {
                    for (k, v) in puts {
                        txn.set(&k, &v)?;
                    }
                    if let Some((hk, hv)) = forest.global_head_version_put(bucket, ver) {
                        txn.set(&hk, &hv)?;
                    }
                    global_versions.insert(bucket, ver);
                }
                Err(e) => {
                    return Err(forest_commit_error(
                        &format!("L1 global bucket {bucket} commit failed"),
                        e,
                    ));
                }
            }
        }

        timing.buckets = lap();
        for (key, value) in &staged.records {
            match value {
                Some(value) => txn.set(key, value)?,
                None => txn.delete(key)?,
            }
        }
        for (key, value) in records {
            // Content-addressed reports recur across frames. Retain one copy
            // without rewriting it into the WAL at every materialization.
            if txn.get(key)?.as_deref() != Some(value.as_slice()) {
                txn.set(key, value)?;
            }
        }
        if let Some(cursor_key) = cursor_key {
            txn.set(cursor_key, &frame_number.to_be_bytes())?;
        }
        // Persist the live-size buckets ATOMICALLY with the tree commit, so a
        // restart loads the small per-sub-shard baseline (O(#sub-shards)) instead
        // of re-streaming the whole state. The buckets already reflect this
        // frame's committed mutations (they are bumped at stage time).
        let changes_sizes = pending
            .iter()
            .any(|((shard, _), leaves)| shard.l2 != [0xFFu8; 32] && !leaves.is_empty());
        self.stage_size_record(txn.as_ref(), changes_sizes)?;
        timing.records = lap();
        // The kept prover-shard rows take this batch's own writes, as the
        // write barrier records them; an error drops them all.
        // A branch's commit instead records the rows it wrote, for its
        // publication to give the durable CRDT's kept rows.
        let kept_rows = self.committed_rows();
        let window = kept_rows
            .as_ref()
            .and_then(|rows| rows.own())
            .map(|rows| rows.begin_commit());
        let branch_rows = kept_rows.as_ref().and_then(|rows| rows.branch());
        let branch_before = branch_rows.map(|rows| rows.before_commit());
        let (written, captured) = match &window {
            Some(_) => quil_forest::capture_watched_write(|| txn.commit()),
            None => (txn.commit(), quil_forest::WatchedCapture::None),
        };
        timing.write = lap();
        let prover_shard = ShardKey {
            l1: [0u8; 3],
            l2: crate::committed_rows::PROVER_SHARD,
        };
        if let (Some(rows), Some(before)) = (branch_rows, branch_before) {
            if written.is_ok() {
                rows.committed(
                    before,
                    (0..2).flat_map(|phase| {
                        pending_blobs
                            .get(&(prover_shard.clone(), phase))
                            .into_iter()
                            .flatten()
                            .filter_map(move |(id, blob)| {
                                let address: [u8; 32] = id
                                    .strip_prefix(&crate::committed_rows::PROVER_SHARD[..])?
                                    .try_into()
                                    .ok()?;
                                Some((phase, address, blob.as_slice()))
                            })
                    }),
                );
            } else {
                rows.taint();
            }
        }
        written?;
        staged.committed = true;
        if let Some(window) = window {
            window.finish(&captured, |phase, address| {
                let id = [&crate::committed_rows::PROVER_SHARD[..], &address[..]].concat();
                pending_blobs
                    .get(&(prover_shard.clone(), phase))
                    .and_then(|blobs| blobs.get(id.as_slice()))
                    .cloned()
            });
        }
        // The committed sizes now include what staging counted.
        self.staged_sizes_base.write().unwrap().clear();
        // Publish only heads whose nodes and blobs are now durable. A failed
        // transaction must retry from the previous head, not a missing version.
        self.phase_versions.write().unwrap().extend(phase_versions);
        self.global_versions
            .write()
            .unwrap()
            .extend(global_versions);
        self.shard_metadata.write().unwrap().extend(shard_metadata);
        if let Some(changes) = &self.execution_vertex_changes {
            // Only this private CRDT owns these journals. No callback escapes
            // until its overlay is successfully committed and adopted.
            if let Ok(mut changes) = changes.lock() {
                for change in changes.iter_mut() {
                    if change.overflowed {
                        continue;
                    }
                    'groups: for ((_, phase), blobs) in pending_blobs.iter() {
                        if *phase <= 1 {
                            for key in blobs.keys() {
                                change.record(key);
                                if change.overflowed {
                                    break 'groups;
                                }
                            }
                        }
                    }
                }
            }
        }
        let observer = self
            .local_vertex_observer
            .read()
            .ok()
            .and_then(|observer| observer.clone());
        if let Some(observer) = observer {
            let mut vertices = pending_blobs
                .iter()
                .filter(|((_, phase), _)| *phase == 0)
                .flat_map(|(_, blobs)| {
                    blobs
                        .iter()
                        .map(|(key, value)| (key.as_slice(), value.as_slice()))
                })
                .chain(staged.records.iter().filter_map(|(key, value)| {
                    value
                        .as_ref()
                        .map(|value| (key.as_slice(), value.as_slice()))
                }));
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                observer.committed(&mut vertices)
            }))
            .is_err()
            {
                tracing::warn!("local vertex commit observer panicked after durable commit");
            }
            let mut removed = pending_blobs
                .iter()
                .filter(|((_, phase), _)| *phase == 1)
                .flat_map(|(_, blobs)| blobs.keys().map(Vec::as_slice));
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                observer.removed(&mut removed)
            }))
            .is_err()
            {
                tracing::warn!("local vertex removal observer panicked after durable commit");
            }
        }

        timing.after = lap();
        crate::commit_timing::record_commit(timing);
        Ok(result)
    }

    // ---- roots / metadata ----------------------------------------------

    /// World-state size for reward/fee issuance = Σ of every sub-shard's LIVE
    /// size (all four phases, tombstone-accounted). EXCLUDES the global prover
    /// shard (`0xff`) — its registry / reward vertices are not reward-bearing
    /// state (enforced in [`bump_meta`](Self::bump_meta), so no `0xff` bucket
    /// ever exists). Held MID-frame as shards grow (live mutation counters), not
    /// just at commit boundaries. Requires [`warm_sizes`](Self::warm_sizes) to
    /// have seeded the migrated baseline.
    /// The 256 Level-1 global bucket roots. `global_commitments[i]` is the
    /// root of the tree whose leaves are the `AppEntry`s (`app_root ‖
    /// num_leaves ‖ total_size ‖ metadata`) of every app whose FIRST address
    /// byte is `i` — empty (`vec![]`) for a bucket with no apps. Retrieved
    /// live from the forest (maintained per-frame by `commit_inner`), read at
    /// each bucket's exact committed version. The leader binds these into the
    /// global frame header's `global_commitments`. Always length 256.
    pub fn global_commitments(&self) -> Vec<Vec<u8>> {
        let forest = self.forest.read().unwrap();
        (0u8..=255)
            .map(|i| match self.resolve_global_version(&forest, i) {
                Some(ver) => forest
                    .global_root(i, ver)
                    .ok()
                    .flatten()
                    .map(|r| r.to_vec())
                    .unwrap_or_default(),
                None => Vec::new(),
            })
            .collect()
    }

    /// Read all current global bucket roots without treating an unavailable
    /// version or root as an empty bucket. Execution checkpointing must retain
    /// that distinction; a head without its root is incomplete state.
    pub fn global_commitments_checked(&self) -> Result<Vec<Vec<u8>>> {
        let forest = self.forest.read().map_err(|_| {
            QuilError::ExecutionUnavailable("global commitment forest lock poisoned".into())
        })?;
        (0u8..=255)
            .map(|index| {
                let Some(version) = self.resolve_global_version_checked(&forest, index)? else {
                    return Ok(Vec::new());
                };
                forest
                    .global_root(index, version)
                    .map_err(|error| {
                        QuilError::ExecutionUnavailable(format!("global commitment read: {error}"))
                    })?
                    .map(|root| root.to_vec())
                    .ok_or_else(|| {
                        QuilError::ExecutionUnavailable("global commitment head has no root".into())
                    })
            })
            .collect()
    }

    pub fn total_size(&self) -> BigInt {
        // Exact buckets are raw sums; each counts as at least zero, as the
        // clamped rebuilds before the exact state-size epoch did.
        let exact = self.exact_sizes();
        let sum: i128 = read_metadata(&self.sub_meta)
            .values()
            .map(|(_, s)| if exact { (*s).max(0) } else { *s })
            .sum();
        BigInt::from(sum.max(0))
    }

    /// Summed `(raw_count, live_size)` of every declared sub-shard at/under a
    /// query `(app, prefix)` — an O(#sub-shards) read of the maintained buckets,
    /// no tree scan. `prefix` empty ⇒ whole app.
    fn sub_meta_for(&self, app: &[u8; 32], prefix: &[u32]) -> (u64, i128) {
        // Match by CANONICAL bit-path, not raw `starts_with`: the lookup prefix
        // and the CRDT's stored prefixes can be in DIFFERENT encodings (a byte-
        // suffix `[i]` vs a sentinel `[SENTINEL, bits]` after a reset). A raw
        // compare misses — a sentinel prefix never `starts_with([i])` — so every
        // sentinel-shard lookup returned size 0, zeroing rewards and making
        // GetAppShards report empty (post-v5 "no rewards / no join candidates").
        // `shard_bit_paths` is the SPLIT-AWARE canonical decode (aligned with
        // `app_prefixes`), so this handles non-uniform / non-6-bit splits too.
        // `prefix` empty ⇒ whole app.
        let prefixes = self.app_prefixes(app);
        let bit_paths = self.shard_bit_paths(app);
        // The lookup prefix's canonical bits: its entry in the set if it IS a
        // current shard, else a best-effort decode (a parent prefix not itself a
        // current shard — sentinel-tagged if present, else the 6-bit QUIL split).
        let lookup_bits = prefixes
            .iter()
            .position(|p| p == prefix)
            .and_then(|i| bit_paths.get(i).cloned())
            .unwrap_or_else(|| {
                if prefix.is_empty() {
                    Vec::new()
                } else {
                    quil_forest::shard_bit_path_from_prefix(prefix)
                        .unwrap_or_else(|| quil_forest::prefix_to_bits(prefix, 6))
                }
            });
        let exact = self.exact_sizes();
        let m = self.sub_meta.read().unwrap();
        prefixes
            .iter()
            .enumerate()
            .filter(|(i, _)| {
                bit_paths
                    .get(*i)
                    .map(|b| b.starts_with(&lookup_bits))
                    .unwrap_or(false)
            })
            .filter_map(|(_, p)| m.get(&Forest::addr_path_shard_id(app, p)).copied())
            .map(|(count, size)| (count, if exact { size.max(0) } else { size }))
            .fold((0u64, 0i128), |(c, s), (pc, ps)| (c + pc, s + ps))
    }

    /// Whether a size-bucket map is keyed consistently with each app's CURRENT
    /// `app_prefixes` — every bucket key for an app must be one of that app's
    /// current-prefix shard ids (`addr_path_shard_id(app, prefix)`). A cache
    /// written under a since-replaced encoding (byte-suffix vs sentinel) or under
    /// a pre-split parent prefix carries keys absent from the current set and
    /// fails this, so [`warm_sizes`] rebuilds instead of restoring stale keys.
    /// Missing expected keys are fine (a shard with no data has no bucket); only
    /// UNEXPECTED keys (belonging to a prior encoding/partition) reject the cache.
    fn buckets_match_current_prefixes<'a>(
        &self,
        apps: &[[u8; 32]],
        mut buckets: impl Iterator<Item = &'a Vec<u8>>,
    ) -> bool {
        let expected: HashMap<[u8; 32], std::collections::HashSet<Vec<u8>>> = apps
            .iter()
            // prover shard excluded from world size (never bucketed)
            .filter(|app| **app != [0xFFu8; 32])
            .map(|app| {
                let shards = self.app_prefixes(app);
                let shards = shards.iter().map(|p| Forest::addr_path_shard_id(app, p));
                (*app, shards.collect())
            })
            .collect();
        buckets.all(|key| {
            key.first_chunk::<32>()
                .and_then(|app| expected.get(app))
                .is_none_or(|shards| shards.contains(key))
        })
    }

    /// Re-key a stale-encoded bucket map to the CURRENT prefixes by canonical
    /// bit-path, WITHOUT rescanning committed state. A byte-suffix `[i]` bucket and
    /// the sentinel `binary(i)` bucket describe the SAME shard and carry the same
    /// `(raw_count, live_size)`, so an encoding flip is a pure key remap. Returns
    /// `None` — signalling the caller to do a full rescan — if any app-owned bucket
    /// maps to zero or more-than-one current prefix (a genuine partition change,
    /// e.g. a split, needs real re-attribution, not a remap). Keys not owned by any
    /// `apps` entry pass through unchanged.
    fn transcode_buckets_to_current(
        &self,
        apps: &[[u8; 32]],
        stale: &HashMap<Vec<u8>, (u64, i128)>,
    ) -> Option<HashMap<Vec<u8>, (u64, i128)>> {
        let per_app: HashMap<[u8; 32], (Vec<Vec<u32>>, Vec<Vec<bool>>)> = apps
            .iter()
            .map(|&app| (app, (self.app_prefixes(&app), self.shard_bit_paths(&app))))
            .collect();
        let mut out: HashMap<Vec<u8>, (u64, i128)> = HashMap::new();
        for (k, v) in stale {
            let Some(&app) = apps.iter().find(|a| k.starts_with(&a[..])) else {
                out.insert(k.clone(), *v); // foreign key — keep verbatim
                continue;
            };
            let (prefixes, bit_paths) = per_app.get(&app).unwrap();
            // Already a current-prefix key ⇒ keep as-is.
            if prefixes
                .iter()
                .any(|p| Forest::addr_path_shard_id(&app, p) == *k)
            {
                let e = out.entry(k.clone()).or_insert((0, 0));
                e.0 += v.0;
                e.1 += v.1;
                continue;
            }
            // Decode the stale key's prefix (`app(32) ‖ u32-BE levels`) → bit-path,
            // then find the single current prefix sharing those canonical bits.
            let prefix_bytes = &k[app.len().min(k.len())..];
            if prefix_bytes.len() % 4 != 0 {
                return None;
            }
            let stale_prefix: Vec<u32> = prefix_bytes
                .chunks_exact(4)
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            let stale_bits = quil_forest::shard_bit_path_from_prefix(&stale_prefix)
                .unwrap_or_else(|| quil_forest::prefix_to_bits(&stale_prefix, 6));
            let mut matched: Option<&Vec<u32>> = None;
            for (i, b) in bit_paths.iter().enumerate() {
                if *b == stale_bits {
                    if matched.is_some() {
                        return None; // ambiguous — needs a real scan
                    }
                    matched = prefixes.get(i);
                }
            }
            let cur_prefix = matched?; // no current shard with these bits ⇒ rescan
            let e = out
                .entry(Forest::addr_path_shard_id(&app, cur_prefix))
                .or_insert((0, 0));
            e.0 += v.0;
            e.1 += v.1;
        }
        Some(out)
    }

    /// Load the per-sub-shard live-size buckets. MUST be called once at startup,
    /// BEFORE any frame is processed (mutation counters accumulate on top).
    /// Idempotent (`sizes_warmed`).
    ///
    /// Every commit persists the buckets of all applications as one record, so
    /// a restart restores them in O(#sub-shards). `apps` are the applications
    /// with shard rows: one whose stored buckets no longer match its layout is
    /// sized again, alone ([`Self::sizes_for_current_layouts`]). Without a
    /// record that decodes, every application of the committed tree is
    /// ([`Self::sizes_from_committed_tree`]). An error leaves the record and
    /// the buckets in memory as they were.
    pub fn warm_sizes(&self, apps: &[[u8; 32]]) -> Result<()> {
        let _commit_guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("size warm commit lock poisoned".into())
        })?;
        if self.sizes_warmed.load(Ordering::Acquire) {
            return Ok(());
        }
        if !self.pending.read().unwrap().is_empty()
            || !self.pending_blobs.read().unwrap().is_empty()
        {
            return Err(QuilError::ExecutionUnavailable(
                "cannot initialize size accounting with staged mutations".into(),
            ));
        }
        let _guard = self.size_warm_lock.lock().unwrap();
        if self.sizes_warmed.load(Ordering::Acquire) {
            return Ok(());
        }
        let started = std::time::Instant::now();
        let (record, exact) = self
            .read_size_record()
            .map_err(|e| size_error("read the stored application sizes", e))?;
        // Buckets persisted since the exact-size rebuild count exactly.
        if exact {
            self.exact_sizes.store(true, Ordering::Release);
        }
        let stored = record.as_deref().and_then(deserialize_buckets);
        if let (Some(record), None) = (&record, &stored) {
            tracing::warn!(
                record_bytes = record.len(),
                "stored application sizes do not decode; rebuilding them from the committed tree"
            );
        }
        let restored = stored.is_some();
        let (buckets, rebuilt) = match stored {
            Some(stored) => self.sizes_for_current_layouts(apps, stored, exact),
            None => self.sizes_from_committed_tree(apps, exact),
        }
        .map_err(|e| size_error("rebuild application sizes from the committed tree", e))?;
        let serialized = serialize_buckets(&buckets);
        if !restored || rebuilt > 0 {
            self.write_size_record(&serialized)
                .map_err(|e| size_error("store the rebuilt application sizes", e))?;
        }
        let applications: std::collections::HashSet<&[u8]> =
            buckets.keys().filter_map(|key| key.get(..32)).collect();
        tracing::info!(
            applications = applications.len(),
            buckets = buckets.len(),
            record_bytes = serialized.len(),
            elapsed_ms = started.elapsed().as_millis() as u64,
            source = if restored { "restored" } else { "rebuilt" },
            rebuilt_applications = rebuilt,
            "application sizes loaded"
        );
        *self.sub_meta.write().unwrap() = buckets.into();
        self.sizes_warmed.store(true, Ordering::Release);
        self.layout_rebuilds
            .write()
            .unwrap()
            .retain(|app| !apps.contains(app));
        Ok(())
    }

    /// The stored size record, and whether its sizes count exactly.
    fn read_size_record(&self) -> Result<(Option<Vec<u8>>, bool)> {
        let txn = self.store.new_transaction(false)?;
        Ok((
            txn.get(SIZE_BUCKETS_KEY)?,
            txn.get(SIZE_EXACT_KEY)?.as_deref() == Some(SIZE_EXACT_VERSION),
        ))
    }

    fn write_size_record(&self, record: &[u8]) -> Result<()> {
        let txn = self.store.new_transaction(false)?;
        txn.set(SIZE_BUCKETS_KEY, record)?;
        txn.commit()
    }

    /// `stored` with the buckets of each of `apps` whose layout changed since
    /// they were written replaced, and how many were: by the buckets this boot
    /// already rebuilt in memory (by the legacy rule, so not under `exact`),
    /// else by a re-keying when only the shards' encoding changed, else from
    /// the forest. Every other application keeps its stored buckets: legacy
    /// sizes depend on the order of past writes, which a rebuild cannot see.
    fn sizes_for_current_layouts(
        &self,
        apps: &[[u8; 32]],
        mut stored: SizeBuckets,
        exact: bool,
    ) -> Result<(SizeBuckets, usize)> {
        // One pass for all of them: most starts find no layout changed.
        if self.buckets_match_current_prefixes(apps, stored.keys()) {
            return Ok((stored, 0));
        }
        fn of_app<'a>(
            app: &[u8; 32],
            buckets: impl Iterator<Item = (&'a Vec<u8>, &'a (u64, i128))>,
        ) -> SizeBuckets {
            buckets
                .filter(|(key, _)| key.starts_with(app))
                .map(|(key, value)| (key.clone(), *value))
                .collect()
        }
        let mut rebuilt = 0;
        for app in apps {
            let own = of_app(app, stored.iter());
            if self.buckets_match_current_prefixes(&[*app], own.keys()) {
                continue;
            }
            let in_memory = of_app(app, self.sub_meta.read().unwrap().iter());
            let fresh = if !exact
                && !in_memory.is_empty()
                && self.buckets_match_current_prefixes(&[*app], in_memory.keys())
            {
                in_memory
            } else if let Some(re_keyed) = self.transcode_buckets_to_current(&[*app], &own) {
                re_keyed
            } else {
                let mut fresh = HashMap::new();
                self.forest_app_buckets_with(app, &mut fresh, exact)?;
                fresh
            };
            stored.retain(|key, _| !key.starts_with(app));
            stored.extend(fresh);
            rebuilt += 1;
        }
        Ok((stored, rebuilt))
    }

    /// The buckets of every application the committed tree holds, and how many
    /// applications that is. Per application on the unified tree O(shards ×
    /// depth) reads of the size index, off it a scan of its leaves.
    fn sizes_from_committed_tree(
        &self,
        apps: &[[u8; 32]],
        exact: bool,
    ) -> Result<(SizeBuckets, usize)> {
        let all = self.committed_applications(apps)?;
        let mut buckets = HashMap::new();
        for app in &all {
            self.forest_app_buckets_with(app, &mut buckets, exact)?;
        }
        Ok((buckets, all.len()))
    }

    /// `apps` and every application the forest has a tree for, with or without
    /// shard rows, except the global prover tree. Costs one key read per
    /// shard and phase tree ([`Forest::committed_shard_ids`]).
    fn committed_applications(
        &self,
        apps: &[[u8; 32]],
    ) -> Result<std::collections::BTreeSet<[u8; 32]>> {
        let ids = self
            .forest
            .read()
            .map_err(|_| {
                QuilError::ExecutionUnavailable("size accounting forest lock poisoned".into())
            })?
            .committed_shard_ids()
            .map_err(|e| {
                QuilError::ExecutionUnavailable(format!("list committed applications: {e}"))
            })?;
        let mut all: std::collections::BTreeSet<[u8; 32]> = apps.iter().copied().collect();
        all.extend(
            ids.iter()
                .filter_map(|id| <[u8; 32]>::try_from(id.get(..32)?).ok()),
        );
        all.remove(&[0xFFu8; 32]);
        Ok(all)
    }

    /// The applications whose committed tree holds state while the loaded
    /// sizes have no bucket for them, each with the leaf count and size its
    /// tree gives by the rule in use. Loaded sizes keep such a gap from start
    /// to start, and the GLOBAL roots carry it. Changes no size,
    /// record or root, but stores each size sum it computes that the forest's
    /// size index lacks.
    ///
    /// One key read per shard and phase tree ([`Forest::committed_shard_ids`])
    /// plus, for each application without a bucket, O(shards × depth) reads
    /// of the size index. Off the unified tree sizing one scans its leaves, so
    /// nothing is compared and the list is empty.
    pub fn applications_missing_from_sizes(&self) -> Result<Vec<([u8; 32], u64, i128)>> {
        if !self.unified_tree() {
            return Ok(Vec::new());
        }
        let sized: std::collections::HashSet<[u8; 32]> = self
            .sub_meta
            .read()
            .unwrap()
            .keys()
            .filter_map(|key| key.first_chunk().copied())
            .collect();
        let mut missing = Vec::new();
        for app in self.committed_applications(&[])? {
            if sized.contains(&app) {
                continue;
            }
            let mut buckets = HashMap::new();
            self.forest_app_buckets(&app, &mut buckets)?;
            let (count, size) = buckets.values().fold((0, 0), |(count, size), bucket| {
                (count + bucket.0, size + bucket.1)
            });
            if !buckets.is_empty() {
                missing.push((app, count, size));
            }
        }
        Ok(missing)
    }

    /// Stage the size record of a commit. The buckets in memory are complete
    /// only once loaded ([`Self::warm_sizes`]): until then a commit never
    /// writes them, and one that `changes_sizes` drops the record it makes
    /// stale, so the next start rebuilds it from the tree.
    fn stage_size_record(
        &self,
        txn: &dyn quil_types::store::Transaction,
        changes_sizes: bool,
    ) -> Result<()> {
        if self.sizes_warmed.load(Ordering::Acquire) {
            txn.set(
                SIZE_BUCKETS_KEY,
                &serialize_buckets(self.sub_meta.read().unwrap().iter()),
            )
        } else if changes_sizes {
            txn.delete(SIZE_BUCKETS_KEY)
        } else {
            Ok(())
        }
    }

    /// One-time backfill of the forest Merkle-sum size index (the per-node
    /// `TAG_SIZE` side column) over a pre-existing tree, so the write-time
    /// maintenance ([`quil_forest::batch_size_sums`]) keeps it warm from a
    /// complete baseline. Returns `true` iff it actually seeded (so the caller
    /// can log), `false` if it was skipped (marker already set, or non-unified).
    ///
    /// Marker-gated (`SIZE_INDEX_SEEDED_KEY`): walks each phase tree at most once
    /// per DB. MUST run at boot BEFORE the materializer replays or produces and
    /// BEFORE the first `rebucket_app`, so the size walk lands on a quiescent DB
    /// (~the "30m–2h archive boot") rather than cold-walking on the consensus
    /// hot path at an epoch-boundary split (the network-wide halt this fixes).
    /// Idempotent: a crash mid-seed leaves the marker unset and re-seeds next
    /// boot — already-memoized nodes are cheap hits, so the re-walk resumes.
    pub fn warm_size_index(&self, apps: &[[u8; 32]]) -> Result<bool> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("size index commit lock poisoned".into())
        })?;
        // NOTE: NOT gated on `unified_tree()` — this must run at boot BEFORE the
        // unified flag is set (which happens in `boot_consolidate_and_gate`,
        // after the first `rebucket_app` in `refresh_crdt_shard_prefixes`). It
        // seeds the on-disk tree regardless of the in-memory routing mode;
        // seeding a non-unified node's trees is harmless (its `rebucket_app`
        // uses the legacy scan and never reads the index). The marker gate keeps
        // it a once-per-DB operation.
        {
            let read_txn = self.store.new_transaction(false)?;
            if read_txn.get(SIZE_INDEX_SEEDED_KEY)?.is_some() {
                return Ok(false);
            }
        }
        {
            let forest = self.forest.read().unwrap();
            let fallback_ver = self.forest_version.load(Ordering::SeqCst);
            for &app in apps {
                if app == [0xFFu8; 32] {
                    continue; // prover shard excluded from world size
                }
                tracing::info!(
                    app = %hex::encode(&app[..4]),
                    "size-index backfill: seeding app — ONE-TIME sequential full-tree sweep (node \
                     will not produce until done; restarts cleanly if interrupted; progress logged \
                     periodically)"
                );
                let start = std::time::Instant::now();
                let mut total: u128 = 0;
                for ph in 0..4 {
                    // A phase left unseeded is summed on its first size read.
                    let unseeded = |error: &dyn std::fmt::Display| {
                        tracing::warn!(
                            app = %hex::encode(&app[..4]),
                            phase = ph,
                            %error,
                            "size-index backfill: could not read a phase tree, so its index stays \
                             incomplete and its first size read is slow; check the store's disk"
                        );
                    };
                    let ver = match self.resolve_phase_version_checked(&forest, &app, ph) {
                        Ok(head) => head.unwrap_or(fallback_ver),
                        Err(error) => {
                            unseeded(&error);
                            continue;
                        }
                    };
                    // Throttled progress heartbeat (~every 30s). `nodes` is the cumulative
                    // count of size-index entries written for this phase tree (leaves as they
                    // stream in, then internals summed bottom-up), so the rate reflects the
                    // sequential sweep's throughput.
                    let ph_start = std::time::Instant::now();
                    let last_log_s = std::sync::atomic::AtomicU64::new(0);
                    let on_flush = |nodes: u64| {
                        let el = ph_start.elapsed().as_secs();
                        let prev = last_log_s.load(Ordering::Relaxed);
                        if el >= prev.saturating_add(30)
                            && last_log_s
                                .compare_exchange(prev, el, Ordering::Relaxed, Ordering::Relaxed)
                                .is_ok()
                        {
                            tracing::info!(
                                app = %hex::encode(&app[..4]),
                                phase = ph,
                                nodes_seeded = nodes,
                                elapsed_s = el,
                                nodes_per_s = nodes / el.max(1),
                                "size-index backfill: progress"
                            );
                        }
                    };
                    total = total.saturating_add(
                        forest
                            .seed_size_index(&app, PHASES[ph], ver, &on_flush)
                            .unwrap_or_else(|error| {
                                unseeded(&error);
                                0
                            }),
                    );
                }
                tracing::info!(
                    app = %hex::encode(&app[..4]),
                    size = total as u64,
                    ms = start.elapsed().as_millis() as u64,
                    "size-index backfill: seeded app phase trees (one-time)"
                );
            }
        }
        let txn = self.store.new_transaction(false)?;
        txn.set(SIZE_INDEX_SEEDED_KEY, b"1")?;
        txn.commit()?;
        Ok(true)
    }

    /// Stream `app`'s committed vertex/hyperedge adds+removes and accumulate the
    /// per-sub-shard `(raw_count, live_size)` buckets into `buckets`, routing each
    /// leaf by the CURRENT prefix set (`app_prefixes` / `shard_bit_paths`). The
    /// single scan pass mirrors the incremental [`bump_meta`] accounting so a fresh
    /// scan reproduces the running totals. The global prover shard (`l2 == 0xff`)
    /// is excluded from world size. Shared by [`warm_sizes`] (cold path) and
    /// [`rebucket_app`] (post-split/-merge re-partition).
    fn scan_app_buckets(
        &self,
        app: &[u8; 32],
        buckets: &mut HashMap<Vec<u8>, (u64, i128)>,
    ) -> Result<()> {
        self.scan_app_buckets_with(app, buckets, self.exact_sizes())
    }

    /// [`Self::scan_app_buckets`] by the legacy or the `exact` rule. Exact
    /// sizes count every add leaf and subtract what each removal tombstone
    /// records, leaf by leaf what the forest's size index sums, so a removed
    /// vertex added again counts the same in both.
    fn scan_app_buckets_with(
        &self,
        app: &[u8; 32],
        buckets: &mut HashMap<Vec<u8>, (u64, i128)>,
        exact: bool,
    ) -> Result<()> {
        if *app == [0xFFu8; 32] {
            return Ok(()); // prover shard excluded from world size
        }
        let l1 = crate::addressing::get_bloom_filter_indices(app, 256, 3);
        let shard_key = ShardKey { l1, l2: *app };
        let prefixes = self.app_prefixes(app);
        let single = prefixes.len() == 1 && prefixes[0].is_empty();
        let bit_paths = if single {
            Vec::new()
        } else {
            self.shard_bit_paths(app)
        };
        let route = |vk: &[u8]| -> Vec<u8> {
            let data: &[u8] = if vk.len() >= 64 { &vk[32..64] } else { vk };
            let pi = if single {
                0
            } else {
                quil_forest::address_shard_index(data, &bit_paths)
            };
            Forest::addr_path_shard_id(app, &prefixes[pi])
        };
        // Load the tombstone sets ONCE (a streaming pass), so "present" is an
        // O(1) membership test — NOT a per-leaf versioned store lookup, which
        // on a large migrated shard is millions of reads and appears to hang.
        let mut v_removed: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        self.store
            .for_each_vertex_underlying("vertex", "removes", &shard_key, &mut |vk, _| {
                v_removed.insert(vk);
            })?;
        let mut he_removed: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        self.store.for_each_vertex_underlying(
            "hyperedge",
            "removes",
            &shard_key,
            &mut |vk, _| {
                he_removed.insert(vk);
            },
        )?;
        // Vertex adds: raw count for every leaf; live size only if present.
        self.store
            .for_each_vertex_underlying("vertex", "adds", &shard_key, &mut |vk, blob| {
                let e = buckets.entry(route(&vk)).or_insert((0, 0));
                e.0 += 1;
                if !blob.is_empty() && (exact || !v_removed.contains(&vk)) {
                    e.1 += blob.len() as i128;
                }
            })?;
        // Hyperedge adds: live size only (no vertex-count contribution).
        self.store.for_each_vertex_underlying(
            "hyperedge",
            "adds",
            &shard_key,
            &mut |vk, blob| {
                if !blob.is_empty() && (exact || !he_removed.contains(&vk)) {
                    buckets.entry(route(&vk)).or_insert((0, 0)).1 += blob.len() as i128;
                }
            },
        )?;
        if exact {
            let forest = self.forest.read().map_err(|_| {
                QuilError::ExecutionUnavailable("size accounting forest lock poisoned".into())
            })?;
            for (phase_idx, removed) in [(1, &v_removed), (3, &he_removed)] {
                for vk in removed {
                    let data: &[u8] = if vk.len() >= 64 {
                        &vk[32..64]
                    } else {
                        vk.as_slice()
                    };
                    let size = match self.committed_leaf_size(&forest, app, phase_idx, data)? {
                        Some(size) => size,
                        None => {
                            self.note_lost_leaf(&forest, app, phase_idx, data)?;
                            0
                        }
                    };
                    if size != 0 {
                        let e = buckets.entry(route(vk.as_slice())).or_insert((0, 0));
                        e.1 -= i128::from(size);
                    }
                }
            }
        }
        Ok(())
    }

    /// The live committed size of the unified app tree under `bits`, from the
    /// forest's Merkle-sum index (the same `(VA − VR) + (HA − HR)` as
    /// [`Self::forest_app_buckets`]), or `None` off the unified tree. For a
    /// subtree this node received by sync or inherited at a split or merge,
    /// the CRDT's size metadata was never written; the forest still knows.
    /// Consensus orders split children by it, so a node the store lost must
    /// not change it ([`Self::phase_size_recovered`], which also says what is
    /// an error, and how that ends). [`Self::unified_live_size_checked`]
    /// refuses such a tree.
    pub fn unified_live_size_at_bits(&self, app: &[u8; 32], bits: &[bool]) -> Result<Option<u64>> {
        if !self.unified_tree() {
            return Ok(None);
        }
        let forest = self.forest.read().unwrap_or_else(|e| e.into_inner());
        let mut sizes = [0i128; 4];
        for (ph, size) in sizes.iter_mut().enumerate() {
            *size = self.phase_size_recovered(&forest, app, ph, bits)? as i128;
        }
        Ok(Some(live_size(sizes)))
    }

    /// [`Self::unified_live_size_at_bits`] for this node's own decisions: a
    /// phase that cannot be read whole is an error, never a smaller (or, for
    /// a removes phase, larger) size.
    pub fn unified_live_size_checked(&self, app: &[u8; 32], bits: &[bool]) -> Result<Option<u64>> {
        if !self.unified_tree() {
            return Ok(None);
        }
        let forest = self
            .forest
            .read()
            .map_err(|_| QuilError::ExecutionUnavailable("forest lock poisoned".into()))?;
        let fallback_ver = self.forest_version.load(Ordering::SeqCst);
        let mut sizes = [0i128; 4];
        for (ph, slot) in sizes.iter_mut().enumerate() {
            let head = self.resolve_phase_version_checked(&forest, app, ph)?;
            let (size, gap) = self.phase_size_read(&forest, app, ph, (head, fallback_ver), bits)?;
            if let Some(gap) = gap {
                return Err(QuilError::ExecutionUnavailable(format!(
                    "the store lost part of phase {ph}: {gap:?}"
                )));
            }
            *slot = size as i128;
        }
        Ok(Some(live_size(sizes)))
    }

    /// Forest-aggregate equivalent of [`scan_app_buckets`]: build `app`'s
    /// per-sub-shard `(raw_count, live_size)` buckets from the unified app tree's
    /// Merkle-sum aggregates — [`Forest::app_subtree_leaf_count`] (count) +
    /// [`Forest::app_subtree_size`] (size) at each current shard's bit-path —
    /// instead of a full O(all-leaves) leaf iteration. **O(shards × depth)**: the
    /// epoch-boundary [`rebucket_app`] no longer rescans the whole tree (the ~2h
    /// QUIL stall that stalled FrameHeader flow → froze rewards). `size` is the
    /// LIVE size `(VertexAdds − VertexRemoves) + (HyperedgeAdds − HyperedgeRemoves)`
    /// (the removes tombstones carry the removed sizes — see
    /// [`Self::stage_sized_tombstone`]); `count` is the VertexAdds subtree leaf
    /// count (incl. removed leaves, matching the scan's raw count). Produces
    /// byte-identical buckets to `scan_app_buckets` — unit-validated for adds,
    /// removes, and hyperedges. Falls back to the scan only when the app isn't on
    /// the unified tree.
    fn forest_app_buckets(
        &self,
        app: &[u8; 32],
        buckets: &mut HashMap<Vec<u8>, (u64, i128)>,
    ) -> Result<()> {
        self.forest_app_buckets_with(app, buckets, self.exact_sizes())
    }

    /// [`Self::forest_app_buckets`] by the legacy or the `exact` rule: exact
    /// buckets keep each shard's raw sum, which readers clamp at zero, so a
    /// later mutation's change adds to it as it adds to the forest.
    fn forest_app_buckets_with(
        &self,
        app: &[u8; 32],
        buckets: &mut HashMap<Vec<u8>, (u64, i128)>,
        exact: bool,
    ) -> Result<()> {
        if *app == [0xFFu8; 32] {
            return Ok(()); // prover shard excluded from world size
        }
        if !self.unified_tree() {
            return self.scan_app_buckets_with(app, buckets, exact);
        }
        let prefixes = self.app_prefixes(app);
        let single = prefixes.len() == 1 && prefixes[0].is_empty();
        let bit_paths = if single {
            vec![Vec::new()]
        } else {
            self.shard_bit_paths(app)
        };
        let forest = self.forest.read().unwrap();
        // Same version resolution as `propose_split_children`: the per-phase
        // head, else the global forest version (NOT 0, which reads an empty
        // tree). Each phase tree resolves independently.
        let fallback_ver = self.forest_version.load(Ordering::SeqCst);
        let mut heads = [None; 4];
        for (ph, head) in heads.iter_mut().enumerate() {
            *head = self
                .resolve_phase_version_checked(&forest, app, ph)
                .inspect_err(|error| {
                    self.note_size_gap(app, &[], ph, tree_gaps::Reason::Unreadable(error));
                })?;
        }
        if bit_paths.len() != prefixes.len() {
            return Err(QuilError::ExecutionUnavailable(
                "size accounting has misaligned shard paths".into(),
            ));
        }
        let paths: Vec<&[bool]> = bit_paths.iter().map(Vec::as_slice).collect();
        let phase = |ph: usize| {
            self.phase_layouts_recovered(&forest, app, ph, (heads[ph], fallback_ver), &paths)
        };
        let phases = [phase(0)?, phase(1)?, phase(2)?, phase(3)?];
        // Exact buckets keep the raw sum; legacy ones clamp each shard at zero.
        let floor = if exact { i128::MIN } else { 0 };
        for (i, prefix) in prefixes.iter().enumerate() {
            // COUNT: raw VertexAdds leaf count — INCLUDING removed leaves (whose add
            // leaf, or an empty placeholder, is retained), matching
            // `scan_app_buckets` (`e.0 += 1` for every add, no `v_removed` check).
            let count = phases[0][i].0;
            // SIZE: LIVE size = adds − removes across both vertex and hyperedge
            // phases. The forest add-trees RETAIN removed leaves (removes are a
            // SEPARATE phase tree, not deletions), and each removes-phase tombstone
            // now carries the removed leaf's original size (`stage_sized_tombstone`
            // / `sized_tombstone_leaf_value`), so the removes subtree-size sums the
            // removed sizes exactly. Thus `scan_app_buckets`'s present-only
            // `blob.len()` sum == (VertexAdds − VertexRemoves) + (HyperedgeAdds −
            // HyperedgeRemoves) — a pure O(depth) subtree subtraction, no leaf scan.
            // Clamp at 0 (a shard can't have negative live size).
            let size_at = |ph: usize| -> Result<i128> {
                i128::try_from(phases[ph][i].1)
                    .map_err(|_| QuilError::ExecutionUnavailable("size accounting overflow".into()))
            };
            let (va, vr, ha, hr) = (size_at(0)?, size_at(1)?, size_at(2)?, size_at(3)?);
            let size = va
                .checked_sub(vr)
                .and_then(|v| v.checked_add(ha))
                .and_then(|v| v.checked_sub(hr))
                .ok_or_else(|| QuilError::ExecutionUnavailable("size accounting overflow".into()))?
                .max(floor);
            // Match `scan_app_buckets`, which only creates a bucket for a shard a
            // leaf actually routes to — never an empty `(0, 0)` placeholder.
            if count == 0 && size == 0 {
                continue;
            }
            let e = buckets
                .entry(Forest::addr_path_shard_id(app, prefix))
                .or_insert((0, 0));
            e.0 += count;
            e.1 += size;
        }
        Ok(())
    }

    /// Re-partition `app`'s per-sub-shard size buckets against the CURRENT prefix
    /// set. Called when a shard split/merge changes an app's registered shards:
    /// the incremental [`bump_meta`] only routes NEW writes, so data written before
    /// the split stays stranded in the now-removed parent bucket (a deep-split leaf
    /// reads size 0 → provers churn, proposing to "leave" the data-bearing child).
    /// This drops the app's existing buckets and rebuilds them from committed state
    /// by the new routing — zero-copy (data stays in place, only the
    /// shard boundaries move), so the app's TOTAL size is preserved and only the
    /// per-sub-shard attribution changes. Deterministic across nodes: every node
    /// runs it at the same frame the split's new prefixes become visible (the
    /// per-frame `refresh_crdt_shard_prefixes` change-detection), over identical
    /// committed state. Idempotent for an unchanged prefix set.
    pub fn rebucket_app(&self, app: &[u8; 32]) -> Result<()> {
        let _guard = self
            .commit_lock
            .lock()
            .map_err(|_| QuilError::ExecutionUnavailable("rebucket commit lock poisoned".into()))?;
        self.rebucket_app_locked(app)
    }

    fn rebucket_app_locked(&self, app: &[u8; 32]) -> Result<()> {
        if self
            .pending
            .read()
            .unwrap()
            .iter()
            .any(|((shard, _), values)| shard.l2 == *app && !values.is_empty())
            || self
                .pending_blobs
                .read()
                .unwrap()
                .iter()
                .any(|((shard, _), values)| shard.l2 == *app && !values.is_empty())
        {
            return Err(QuilError::ExecutionUnavailable(
                "cannot rebuild size buckets with staged application mutations".into(),
            ));
        }
        // Rebuild the app's buckets from committed state under a lock held across
        // the swap so a concurrent commit can't interleave a stale partition.
        let mut fresh: HashMap<Vec<u8>, (u64, i128)> = HashMap::new();
        self.forest_app_buckets(app, &mut fresh)?;
        // Validation shadow (`QUIL_REBUCKET_SHADOW=1`): recompute the buckets via
        // the legacy full-leaf `scan_app_buckets` and log any divergence. The
        // forest Merkle-sum MUST be byte-identical to the scan — the per-shard
        // `(count, size)` is the consensus-relevant reward/join basis, so a
        // mismatch would be a soft-fork. OFF in production: the scan is exactly
        // the O(all-leaves) cost the forest aggregate replaces (the ~2h QUIL
        // epoch-boundary stall). Used to validate value-preservation on localnet
        // across real splits + vertex removes + hyperedges before relying on it.
        if std::env::var("QUIL_REBUCKET_SHADOW").as_deref() == Ok("1") {
            let mut scan: HashMap<Vec<u8>, (u64, i128)> = HashMap::new();
            match self.scan_app_buckets(app, &mut scan) {
                Err(e) => tracing::warn!(error = %e, "rebucket shadow: scan_app_buckets failed"),
                Ok(()) if scan == fresh => tracing::info!(
                    app = %hex::encode(&app[..4]),
                    shards = fresh.len(),
                    "rebucket shadow: forest == scan OK"
                ),
                Ok(()) => {
                    let mut keys: std::collections::BTreeSet<&Vec<u8>> = scan.keys().collect();
                    keys.extend(fresh.keys());
                    for k in keys {
                        let sv = scan.get(k).copied().unwrap_or((0, 0));
                        let fv = fresh.get(k).copied().unwrap_or((0, 0));
                        if sv != fv {
                            tracing::error!(
                                app = %hex::encode(&app[..4]),
                                shard = %hex::encode(k),
                                scan_count = sv.0, scan_size = sv.1,
                                forest_count = fv.0, forest_size = fv.1,
                                "REBUCKET SHADOW MISMATCH — forest aggregate != leaf scan"
                            );
                        }
                    }
                }
            }
        }
        let mut m = self.sub_meta.write().unwrap();
        // Drop every bucket belonging to this app (keys are `app(32) ‖ prefix`),
        // clearing the orphaned parent/ancestor buckets, then install the fresh set.
        m.retain_keys(|k| !k.starts_with(&app[..]));
        for (k, v) in fresh {
            m.insert(k, v);
        }
        self.layout_rebuilds.write().unwrap().remove(app);
        Ok(())
    }

    /// Whether sizes count every committed leaf exactly (see
    /// [`Self::activate_exact_sizes`]).
    pub fn exact_sizes(&self) -> bool {
        self.exact_sizes.load(Ordering::Acquire)
    }

    /// Switch to exact size accounting, before the first GLOBAL frame of the
    /// exact state-size epoch executes. Rebuilds every application's size
    /// buckets from the committed leaf sizes the forest's size index sums:
    /// per shard `(vertex adds − vertex removes) + (hyperedge adds −
    /// hyperedge removes)`, unclamped, and the vertex adds leaf count. Staged
    /// mutations count as each staged leaf's size against its committed
    /// leaf. The committed buckets persist with a marker, so a restart keeps
    /// the rule ([`Self::warm_sizes`]). From then on a mutation counts the
    /// change in its leaf's size, so the incremental buckets, a rebuild and
    /// the leaf scan agree on every node whatever its restart or sync
    /// history. `apps` adds to the applications this CRDT and its forest know
    /// of; the global prover tree stays excluded. Cost per unified application:
    /// O(shards × depth) reads of the size index (a full leaf scan off the
    /// unified tree), plus one leaf read per staged leaf. `None` once active.
    pub fn activate_exact_sizes(&self, apps: &[[u8; 32]]) -> Result<Option<ExactSizeRebuild>> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("exact size commit lock poisoned".into())
        })?;
        if self.exact_sizes() {
            return Ok(None);
        }
        let started = std::time::Instant::now();
        let mut all = self.committed_applications(apps)?;
        all.extend(self.app_shard_prefixes.read().unwrap().keys().copied());
        all.extend(
            self.sub_meta
                .read()
                .unwrap()
                .keys()
                .filter_map(|key| <[u8; 32]>::try_from(key.get(..32)?).ok()),
        );
        all.remove(&[0xFFu8; 32]);
        let mut buckets: HashMap<Vec<u8>, (u64, i128)> = HashMap::new();
        for app in &all {
            self.forest_app_buckets_with(app, &mut buckets, true)?;
        }
        let shards = buckets.len();
        let txn = self.store.new_transaction(false)?;
        txn.set(SIZE_BUCKETS_KEY, &serialize_buckets(&buckets))?;
        txn.set(SIZE_EXACT_KEY, SIZE_EXACT_VERSION)?;
        txn.commit()?;
        // Staged leaves persist with the next commit's buckets.
        let staged: Vec<(ShardKey, usize, Vec<u8>, Vec<u8>)> = self
            .pending
            .read()
            .unwrap()
            .iter()
            .filter(|((shard, _), _)| shard.l2 != [0xFFu8; 32])
            .flat_map(|((shard, phase_idx), leaves)| {
                leaves.iter().map(move |(key, value)| {
                    (shard.clone(), *phase_idx, key.clone(), value.clone())
                })
            })
            .collect();
        if !staged.is_empty() {
            let forest = self.forest.read().map_err(|_| {
                QuilError::ExecutionUnavailable("size accounting forest lock poisoned".into())
            })?;
            for (shard, phase_idx, key, value) in &staged {
                let committed = self.committed_leaf_size(&forest, &shard.l2, *phase_idx, key)?;
                let change = quil_forest::vertex_leaf_size(value) as i128
                    - i128::from(committed.unwrap_or(0));
                let entry = buckets
                    .entry(self.sub_shard_id_for(&shard.l2, key))
                    .or_insert((0, 0));
                if *phase_idx == 0 && committed.is_none() {
                    entry.0 += 1;
                }
                entry.1 += if *phase_idx % 2 == 0 { change } else { -change };
            }
        }
        *self.sub_meta.write().unwrap() = buckets.into();
        // The rebuilt sizes count staged leaves exactly; sizes from before
        // the rebuild must never be restored over them.
        self.staged_sizes_base.write().unwrap().clear();
        self.layout_rebuilds
            .write()
            .unwrap()
            .retain(|app| !all.contains(app));
        self.exact_sizes.store(true, Ordering::Release);
        self.sizes_warmed.store(true, Ordering::Release);
        Ok(Some(ExactSizeRebuild {
            apps: all.len(),
            shards,
            staged_leaves: staged.len(),
            elapsed: started.elapsed(),
        }))
    }

    /// The size `app`'s committed leaf for `data` records in phase
    /// `phase_idx`, or `None` without such a leaf: one term of the size index
    /// [`Self::forest_app_buckets`] sums.
    fn committed_leaf_size(
        &self,
        forest: &Forest,
        app: &[u8; 32],
        phase_idx: usize,
        data: &[u8],
    ) -> Result<Option<u64>> {
        let (tree, head) = self.leaf_tree(forest, app, phase_idx, data)?;
        let value = forest
            .serve_value(
                &tree,
                PHASES[phase_idx],
                head.unwrap_or_else(|| self.forest_version.load(Ordering::SeqCst)),
                quil_forest::shard_path_key_hash(data).0,
            )
            .map_err(|e| {
                QuilError::ExecutionUnavailable(format!("size accounting leaf read: {e}"))
            })?;
        Ok(value.map(|value| quil_forest::vertex_leaf_size(&value) as u64))
    }

    /// The tree that holds `app`'s leaf for `data` in phase `phase_idx`, and
    /// its head version.
    fn leaf_tree(
        &self,
        forest: &Forest,
        app: &[u8; 32],
        phase_idx: usize,
        data: &[u8],
    ) -> Result<(Vec<u8>, Option<u64>)> {
        let tree = if self.unified_tree() {
            app.to_vec()
        } else {
            self.sub_shard_id_for(app, data)
        };
        let head = self.resolve_phase_version_checked(forest, &tree, phase_idx)?;
        Ok((tree, head))
    }

    /// Log why [`Self::committed_leaf_size`] found no leaf for `data`, if the
    /// store lost it rather than never had it.
    fn note_lost_leaf(
        &self,
        forest: &Forest,
        app: &[u8; 32],
        phase_idx: usize,
        data: &[u8],
    ) -> Result<()> {
        let (tree, head) = self.leaf_tree(forest, app, phase_idx, data)?;
        let gap = forest.leaf_value_gap(
            &tree,
            PHASES[phase_idx],
            head.unwrap_or_else(|| self.forest_version.load(Ordering::SeqCst)),
            quil_forest::shard_path_key_hash(data).0,
        );
        let reason = match &gap {
            Ok(None) => return Ok(()),
            Ok(Some(gap))
                if gap.missing == quil_forest::MissingPart::Root
                    && Self::tree_is_empty(forest, &tree, phase_idx, head) =>
            {
                return Ok(());
            }
            Ok(Some(gap)) => tree_gaps::Reason::Absent(gap),
            Err(error) => tree_gaps::Reason::Unreadable(error),
        };
        self.note_size_gap(app, &[], phase_idx, reason);
        Ok(())
    }

    /// The size the staged or committed removal tombstone at data address
    /// `key` records in phase `phase` (0 if there is none).
    fn staged_tombstone_size(&self, shard: &ShardKey, phase: usize, key: &[u8]) -> Result<u64> {
        if let Some(value) = self
            .pending
            .read()
            .unwrap()
            .get(&(shard.clone(), phase))
            .and_then(|leaves| leaves.get(key))
        {
            return Ok(quil_forest::vertex_leaf_size(value) as u64);
        }
        let forest = self.forest.read().map_err(|_| {
            QuilError::ExecutionUnavailable("size accounting forest lock poisoned".into())
        })?;
        Ok(self
            .committed_leaf_size(&forest, &shard.l2, phase, key)?
            .unwrap_or(0))
    }

    pub fn shard_metadata_for_address(&self, filter: &[u8]) -> Option<ShardMetadata> {
        if filter.len() < 32 {
            return None;
        }
        let mut app = [0u8; 32];
        app.copy_from_slice(&filter[..32]);
        let l1 = crate::addressing::get_bloom_filter_indices(&app, 256, 3);
        let shard_key = ShardKey { l1, l2: app };
        read_metadata(&self.shard_metadata).get(&shard_key).cloned()
    }

    /// Per-SUB-SHARD vertex-adds metadata (size + leaf_count) for a
    /// (possibly split-app) coverage `filter` = `app(32) ‖ prefix-byte-per-level`
    /// (`coverage.rs` appends `prefix as u8` per level). Unlike
    /// [`shard_metadata_for_address`](Self::shard_metadata_for_address), which
    /// truncates to the 32-byte app and returns WHOLE-APP metadata, this resolves
    /// the specific sub-shard subtree the filter addresses — the storage a single
    /// covering worker actually holds. This is the correct reward basis: a worker
    /// covering `QUIL‖[d]` is paid for that sub-shard's leaves, not the whole app
    /// (otherwise every one of an app's N sub-shards would be credited the full
    /// app size = N× over-reward). An unsplit app (bare 32-byte filter, empty
    /// prefix) yields whole-app metadata, matching `shard_metadata_for_address`.
    /// Reads the maintained per-sub-shard bucket (live size + raw count) — O(1),
    /// no tree scan, deterministic across nodes given the same committed state +
    /// warm. `size` is the LIVE all-phase size; `leaf_count` the raw vertex-adds
    /// count. `None` if malformed or the sub-shard is empty.
    pub fn sub_shard_metadata_for_filter(&self, filter: &[u8]) -> Option<quil_tries::NodeMetadata> {
        if filter.len() < 32 {
            return None;
        }
        let mut app = [0u8; 32];
        app.copy_from_slice(&filter[..32]);
        // Decode the filter suffix into a prefix `sub_meta_for` can canonicalize.
        // A SENTINEL filter (`app ‖ bit_len ‖ packed`, ≥2 suffix bytes) must be
        // decoded to its bit-path — NOT read byte-for-byte, which yields garbage
        // like `[0,6,0]` that matches no shard. A legacy 1-byte byte-suffix and
        // the bare-app root are passed through (canonicalized downstream).
        let suffix = &filter[32..];
        let prefix: Vec<u32> = if suffix.is_empty() {
            Vec::new()
        } else if suffix.len() == 1 {
            vec![suffix[0] as u32]
        } else if let Some((_, bits)) = quil_forest::decode_shard_filter_or_root(filter, 32) {
            quil_forest::bit_path_to_prefix(&bits)
        } else {
            suffix.iter().map(|&b| b as u32).collect()
        };
        let (count, size) = self.sub_meta_for(&app, &prefix);
        if count == 0 && size == 0 {
            return None;
        }
        Some(quil_tries::NodeMetadata {
            commitment: Vec::new(),
            leaf_count: count,
            size: BigInt::from(size.max(0)),
        })
    }

    /// The current 32-byte forest root for one shard/phase (read-only).
    pub fn compute_shard_root(
        &self,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
    ) -> Vec<u8> {
        let phase_idx = match (set_type, phase_type) {
            ("vertex", "adds") => 0,
            ("vertex", "removes") => 1,
            ("hyperedge", "adds") => 2,
            ("hyperedge", "removes") => 3,
            _ => return Vec::new(),
        };
        // Read at each tree's EXACT committed version (JMT is version-exact). A
        // single-shard app is one tree; a split app (QUIL) aggregates its
        // sub-shard roots — the same value `commit_inner` puts in the header.
        let forest = self.forest.read().unwrap();
        let prefixes = self.app_prefixes(&shard_key.l2);
        self.current_app_phase_root(&forest, &shard_key.l2, &prefixes, phase_idx)
    }

    /// The four phase roots a proposal for the shard of `filter` states, in
    /// the header's order: those of [`Self::sub_shard_commitment_for_filter`]
    /// under the unified tree (a worker that holds only its shard's subtree
    /// cannot tell the application's root), else of
    /// [`Self::compute_shard_root`], zero for a phase without a tree. A failed
    /// read is an error, never a zero root. A head whose root is absent, not
    /// unreadable, states zero as it does there: a reset can leave such a head
    /// for good. Empty for a phase without an answer (a filter without an
    /// application).
    pub fn proposal_state_roots(&self, filter: &[u8]) -> Result<[Vec<u8>; 4]> {
        let mut roots = <[Vec<u8>; 4]>::default();
        for (phase_idx, root) in roots.iter_mut().enumerate() {
            *root = if self.unified_tree() {
                match self.registered_shard_of(filter) {
                    Some((app, prefix)) => self.sub_shard_root(&app, &prefix, phase_idx)?,
                    None => Vec::new(),
                }
            } else {
                let mut app = [0u8; 32];
                let len = filter.len().min(32);
                app[..len].copy_from_slice(&filter[..len]);
                let forest = self.forest.read().unwrap();
                let mut absent = false;
                let read = self.app_phase_root_by(&app, &self.app_prefixes(&app), |shard_id| {
                    let (head, root) =
                        self.read_phase_head_and_root(&forest, shard_id, phase_idx)?;
                    absent |= head.is_some() && root.is_none();
                    Ok(root.unwrap_or_default())
                })?;
                if absent {
                    vec![0; 32]
                } else {
                    read
                }
            };
        }
        Ok(roots)
    }

    /// A SPECIFIC sub-shard's phase commitment (vs [`compute_shard_root`], which
    /// is the app aggregate). UNIFIED mode: the in-place subtree root via
    /// [`Forest::app_subtree_root`] at the shard's canonical bit-path — a READ,
    /// no separate tree. LEGACY: the shard's own per-prefix tree root. Both
    /// compose to `compute_shard_root` (the app-phase root the header carries) —
    /// natively via `subtree_hash` under unified, via `app_root_from_shard_paths`
    /// under legacy. `prefix` is a `ShardInfo.prefix` (e.g. `[i]` for a QUIL
    /// 64-way shard). Used by attestation / coverage / sync to read one shard's
    /// commitment without materializing the whole app aggregate. Returns `vec![]`
    /// for an unknown phase.
    pub fn sub_shard_commitment(
        &self,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        prefix: &[u32],
    ) -> Vec<u8> {
        let phase_idx = match (set_type, phase_type) {
            ("vertex", "adds") => 0,
            ("vertex", "removes") => 1,
            ("hyperedge", "adds") => 2,
            ("hyperedge", "removes") => 3,
            _ => return Vec::new(),
        };
        // An unreadable head answers like an unreadable root.
        self.sub_shard_root(&shard_key.l2, prefix, phase_idx)
            .unwrap_or_else(|_| {
                if self.unified_tree() {
                    Vec::new()
                } else {
                    vec![0; 32]
                }
            })
    }

    /// [`Self::sub_shard_commitment`] of one phase, with a failed read as an
    /// error. A shard without data has a root: a path that ends above it
    /// answers. So does a store synced for this shard alone, which holds the
    /// whole path to it. Only a node that the one above it names and the store
    /// lacks fails here, until the store is restored.
    fn sub_shard_root(&self, app: &[u8; 32], prefix: &[u32], phase_idx: usize) -> Result<Vec<u8>> {
        let forest = self.forest.read().unwrap();
        if self.unified_tree() {
            // The shard's canonical bit-path within the app's COMPLETE prefix set
            // (handles non-uniform splits; the isolated `prefix_to_bits` is only a
            // fallback for a prefix not in the declared set).
            let prefixes = self.app_prefixes(app);
            let bit_paths = self.shard_bit_paths(app);
            let bits = prefixes
                .iter()
                .position(|p| p == prefix)
                .map(|i| bit_paths[i].clone())
                .unwrap_or_else(|| {
                    quil_forest::shard_bit_path_from_prefix(prefix)
                        .unwrap_or_else(|| quil_forest::prefix_to_bits(prefix, 6))
                });
            let head = self.resolve_phase_version_checked(&forest, app, phase_idx)?;
            // A lost root states zero: an error would refuse every retry of a
            // sync whose source holds nothing here, which installs nothing and
            // so leaves the root lost.
            Self::subtree_root_or_absent(&forest, app, phase_idx, head, &bits)
                .map(|r| r.to_vec())
                .map_err(|e| QuilError::ExecutionUnavailable(format!("read shard root: {e}")))
        } else {
            let sid = Forest::addr_path_shard_id(app, prefix);
            let (_, root) = self.read_phase_head_and_root(&forest, &sid, phase_idx)?;
            Ok(root.unwrap_or_default().to_vec())
        }
    }

    /// The covered shard's subtree commitment addressed by its WIRE FILTER
    /// (`app(32) ‖ encoded prefix`), i.e. the per-shard `state_root` under the
    /// sharded unified model — computable from partial (subtree-only) storage,
    /// unlike [`compute_shard_root`] (the whole-app aggregate a subtree-only
    /// worker cannot reproduce). Resolves the filter to a registered
    /// `ShardInfo.prefix` by matching against `app_prefixes` (handling BOTH
    /// sentinel bit-path and byte-suffix encodings), then defers to
    /// [`sub_shard_commitment`] (unified → `app_subtree_root` at the canonical
    /// bit-path; legacy → the per-prefix tree root). A bare-app filter (unsplit)
    /// resolves to the empty prefix, whose subtree root IS the app root — so an
    /// unsplit app is a no-op vs `compute_shard_root`. `vec![]` on a malformed
    /// filter / unknown phase.
    pub fn sub_shard_commitment_for_filter(
        &self,
        set_type: &str,
        phase_type: &str,
        filter: &[u8],
    ) -> Vec<u8> {
        let Some((app, prefix)) = self.registered_shard_of(filter) else {
            return Vec::new();
        };
        let shard_key = ShardKey {
            l1: crate::addressing::get_bloom_filter_indices(&app, 256, 3),
            l2: app,
        };
        self.sub_shard_commitment(set_type, phase_type, &shard_key, &prefix)
    }

    /// The application of a wire filter and its registered prefix, or the
    /// filter's own without one; `None` for a filter without an application.
    fn registered_shard_of(&self, filter: &[u8]) -> Option<([u8; 32], Vec<u32>)> {
        let app: [u8; 32] = filter.get(..32)?.try_into().ok()?;
        // The registered prefix for this filter's shard, matched by CANONICAL
        // bit-path (NOT a byte-exact wire compare, which misses when the filter
        // and the stored prefix are in different encodings — a byte-suffix
        // filter vs a sentinel prefix post-reset — silently falling back to the
        // whole-app root). Decode the filter suffix to its bit-path and find the
        // registered shard with the same canonical bits. Empty ⇒ whole app.
        let suffix = &filter[32..];
        let lookup_prefix: Vec<u32> = if suffix.is_empty() {
            Vec::new()
        } else if suffix.len() == 1 {
            vec![suffix[0] as u32]
        } else if let Some((_, bits)) = quil_forest::decode_shard_filter_or_root(filter, 32) {
            quil_forest::bit_path_to_prefix(&bits)
        } else {
            suffix.iter().map(|&b| b as u32).collect()
        };
        let prefixes = self.app_prefixes(&app);
        let bit_paths = self.shard_bit_paths(&app);
        let lookup_bits = prefixes
            .iter()
            .position(|p| p == &lookup_prefix)
            .and_then(|i| bit_paths.get(i).cloned())
            .unwrap_or_else(|| {
                if lookup_prefix.is_empty() {
                    Vec::new()
                } else {
                    quil_forest::shard_bit_path_from_prefix(&lookup_prefix)
                        .unwrap_or_else(|| quil_forest::prefix_to_bits(&lookup_prefix, 6))
                }
            });
        let prefix = prefixes
            .iter()
            .enumerate()
            .find(|(i, _)| {
                bit_paths
                    .get(*i)
                    .map(|b| *b == lookup_bits)
                    .unwrap_or(false)
            })
            .map(|(_, p)| p.clone())
            .unwrap_or(lookup_prefix);
        Some((app, prefix))
    }

    /// Build a forest membership proof for one or more vertices in a
    /// shard/phase — the PRODUCER side of the token/prover-spend traversal
    /// proof. Each `(vertex_address, field_keys)` becomes a
    /// [`quil_forest::VertexMembershipProof`] binding those flat L3 fields
    /// under the current shard/phase root; a wallet verifies the result with
    /// [`quil_forest::verify_vertex_membership`]. The proof reads at the same
    /// forest version [`compute_shard_root`](Self::compute_shard_root) exposes,
    /// so it verifies against the root the header advertises. Only meaningful
    /// on a forest-active (migrated) node; on the KZG path callers use the
    /// legacy `prove_multiple` generator instead.
    pub fn build_membership_proof(
        &self,
        set_type: &str,
        phase_type: &str,
        shard_key: &ShardKey,
        vertices: &[(Vec<u8>, Vec<Vec<u8>>)],
    ) -> Result<quil_forest::MembershipProof> {
        let phase_idx = match (set_type, phase_type) {
            ("vertex", "adds") => 0,
            ("vertex", "removes") => 1,
            ("hyperedge", "adds") => 2,
            ("hyperedge", "removes") => 3,
            _ => {
                return Err(QuilError::InvalidArgument(format!(
                    "build_membership_proof: bad phase ({set_type}, {phase_type})"
                )))
            }
        };
        let forest = self.forest.read().unwrap();
        let prefixes = self.app_prefixes(&shard_key.l2);
        // Unified mode: one app tree, so a vertex leaf proves DIRECTLY against
        // the app-phase root the header advertises — no per-sub-shard tree, no
        // co-path aggregation (a shard-scoped verifier folds the co-path itself).
        // Same direct path as a genuinely single-shard app.
        let single_shard = self.unified_tree() || (prefixes.len() == 1 && prefixes[0].is_empty());
        let never_committed = || {
            QuilError::InvalidArgument(format!(
                "build_membership_proof: shard/phase ({set_type}, {phase_type}) never committed"
            ))
        };
        let mut inputs = Vec::with_capacity(vertices.len());
        for (vertex_address, _field_keys) in vertices {
            // Per-vertex-subtree proofs carry the WHOLE vertex blob (the small
            // blob IS the field opening); the verifier recomputes
            // `vertex_leaf_value(blob)` and reads the queried fields from it, so
            // the builder needs the blob rather than a field-key list.
            let vertex_blob = self
                .read_blob(shard_key, phase_idx, vertex_address)
                .unwrap_or_default();
            if single_shard {
                // One tree keyed by the app address; the vertex leaf proves
                // directly against the header root (no aggregation).
                let v = self
                    .resolve_phase_version_checked(&forest, &shard_key.l2, phase_idx)?
                    .ok_or_else(never_committed)?;
                let vp = forest
                    .build_vertex_membership_proof(
                        &shard_key.l2,
                        PHASES[phase_idx],
                        v,
                        vertex_address,
                        &vertex_blob,
                    )
                    .map_err(|e| QuilError::Internal(format!("build_membership_proof: {e}")))?;
                inputs.push(vp);
            } else {
                // Split app: the vertex lives in the sub-shard whose canonical
                // bit-path matches its data-address bits (generalizes QUIL
                // top-6-bits to non-uniform splits). Prove the fields against that
                // sub-shard tree, then attach the co-path binding the sub-shard
                // root up to the app phase root the header advertises.
                let bit_paths = self.shard_bit_paths(&shard_key.l2);
                let data = if vertex_address.len() > 32 {
                    &vertex_address[32..]
                } else {
                    &[][..]
                };
                let pi = quil_forest::address_shard_index(data, &bit_paths);
                let prefix = &prefixes[pi];
                let shard_id = Forest::addr_path_shard_id(&shard_key.l2, prefix);
                let v = self
                    .resolve_phase_version_checked(&forest, &shard_id, phase_idx)?
                    .ok_or_else(never_committed)?;
                let mut vp = forest
                    .build_vertex_membership_proof(
                        &shard_id,
                        PHASES[phase_idx],
                        v,
                        vertex_address,
                        &vertex_blob,
                    )
                    .map_err(|e| QuilError::Internal(format!("build_membership_proof: {e}")))?;
                // No verifier accepts a proof over a zero in place of a root.
                let shard_phase_root =
                    self.read_shard_phase_root_checked(&forest, &shard_id, phase_idx)?;
                let all_roots = prefixes
                    .iter()
                    .zip(&bit_paths)
                    .map(|(p, bits)| {
                        let sid = Forest::addr_path_shard_id(&shard_key.l2, p);
                        let root = self.read_shard_phase_root_checked(&forest, &sid, phase_idx)?;
                        Ok((bits.clone(), root))
                    })
                    .collect::<Result<Vec<(Vec<bool>, [u8; 32])>>>()?;
                let prefix_bits = bit_paths[pi].clone();
                let copath = app_membership_path_dynamic(&all_roots, &prefix_bits);
                vp.shard_aggregation = Some(quil_forest::ShardAggregation {
                    shard_phase_root,
                    prefix_bits,
                    copath,
                });
                inputs.push(vp);
            }
        }
        Ok(quil_forest::MembershipProof { inputs })
    }

    /// Forest-sync SERVER: serve one JMT node (`borsh(NodeKey)` → `borsh(Node)`)
    /// of a shard/phase tree, for a peer running the Merkle diff. Read-only
    /// proxy; the diff client authenticates against the trusted header root.
    pub fn serve_forest_node(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        node_key: &[u8],
    ) -> Option<Vec<u8>> {
        if phase_idx >= 4 {
            return None;
        }
        self.forest
            .read()
            .unwrap()
            .serve_node(shard_id, PHASES[phase_idx], node_key)
            .ok()
            .flatten()
    }

    /// Forest-sync SERVER: the head `(version, root)` of a shard/phase tree, for
    /// a client's version-discovery step before it diffs.
    pub fn serve_forest_head(&self, shard_id: &[u8], phase_idx: usize) -> Option<(u64, [u8; 32])> {
        if phase_idx >= 4 {
            return None;
        }
        let forest = self.forest.read().unwrap();
        // `None` also when the head cannot be read: the peer asks another.
        let v = self
            .resolve_phase_version_checked(&forest, shard_id, phase_idx)
            .ok()
            .flatten()?;
        let root = forest
            .shard_phase_root(shard_id, PHASES[phase_idx], v)
            .ok()
            .flatten()?;
        Some((v, root))
    }

    /// Read one physical tree's current root without treating unreadable state
    /// as an empty tree. Sync uses this when the authenticated source is empty.
    /// The phases of `shard_id` whose head marker an old reset left on an
    /// emptied tree (see [`Forest::orphaned_phase_head`]): `(phase, version)`.
    pub fn orphaned_phase_heads(&self, shard_id: &[u8]) -> Result<Vec<(usize, u64)>> {
        let forest = self
            .forest
            .read()
            .map_err(|_| QuilError::ExecutionUnavailable("forest lock poisoned".into()))?;
        let mut orphaned = Vec::new();
        for (phase_idx, phase) in PHASES.iter().enumerate() {
            if let Some(version) = forest
                .orphaned_phase_head(shard_id, *phase)
                .map_err(|e| QuilError::ExecutionUnavailable(format!("read phase head: {e}")))?
            {
                orphaned.push((phase_idx, version));
            }
        }
        Ok(orphaned)
    }

    /// Drop the orphaned head markers of `shard_id`, so each such phase reads
    /// as the empty tree it is and its next commit rebuilds from version 0.
    /// Holds the forest write guard, so no commit or sync interleaves.
    pub fn drop_orphaned_phase_heads(&self, shard_id: &[u8]) -> Result<Vec<(usize, u64)>> {
        let poisoned = |name| QuilError::ExecutionUnavailable(format!("{name} lock poisoned"));
        let forest = self.forest.write().map_err(|_| poisoned("forest"))?;
        let mut dropped = Vec::new();
        for (phase_idx, phase) in PHASES.iter().enumerate() {
            if dropped.is_empty()
                && forest
                    .orphaned_phase_head(shard_id, *phase)
                    .map_err(|e| QuilError::ExecutionUnavailable(format!("read phase head: {e}")))?
                    .is_some()
            {
                self.store.invalidate_coin_changes()?;
            }
            if let Some(version) = forest
                .drop_orphaned_phase_head(shard_id, *phase)
                .map_err(|e| QuilError::ExecutionUnavailable(format!("drop phase head: {e}")))?
            {
                self.phase_versions
                    .write()
                    .map_err(|_| poisoned("phase versions"))?
                    .remove(&(shard_id.to_vec(), phase_idx));
                dropped.push((phase_idx, version));
            }
        }
        Ok(dropped)
    }

    /// [`Self::drop_orphaned_phase_heads`] for the single-shard tree
    /// `shard_id` (a 32-byte application address), of the phases a wipe
    /// emptied: it deletes a phase's records before its tree. A phase with a
    /// record left lost its tree instead, and keeps its marker.
    pub fn finish_stopped_phase_resets(&self, shard_id: &[u8]) -> Result<Vec<(usize, u64)>> {
        let app: [u8; 32] = shard_id.try_into().map_err(|_| {
            QuilError::InvalidArgument("a phase reset needs a 32-byte shard".into())
        })?;
        let poisoned = |name| QuilError::ExecutionUnavailable(format!("{name} lock poisoned"));
        let _forest_guard = self
            .forest_write_lock
            .lock()
            .map_err(|_| poisoned("forest write"))?;
        let _guard = self.commit_lock.lock().map_err(|_| poisoned("commit"))?;
        let mut finished = Vec::new();
        for (phase_idx, version) in self.orphaned_phase_heads(&app)? {
            if holds_phase_record(self.store.as_ref(), &app, phase_idx)? {
                continue;
            }
            if finished.is_empty() {
                self.store.invalidate_coin_changes()?;
            }
            let forest = self.forest.read().map_err(|_| poisoned("forest"))?;
            self.finish_phase_wipe(&forest, &app, phase_idx)?;
            finished.push((phase_idx, version));
        }
        Ok(finished)
    }

    /// The phases of the single-shard tree `shard_id` (a 32-byte application
    /// address) whose tree is lost: its marker and a record of its leaves are
    /// there, but no key of it ([`Self::finish_stopped_phase_resets`]).
    pub fn lost_phase_trees(&self, shard_id: &[u8]) -> Result<Vec<usize>> {
        let app: [u8; 32] = shard_id.try_into().map_err(|_| {
            QuilError::InvalidArgument("a lost phase tree needs a 32-byte shard".into())
        })?;
        let mut lost = Vec::new();
        for (phase_idx, _) in self.orphaned_phase_heads(&app)? {
            if holds_phase_record(self.store.as_ref(), &app, phase_idx)? {
                lost.push(phase_idx);
            }
        }
        Ok(lost)
    }

    /// Why the tree of the phase `phase_idx` of `app`, whose head marker is or
    /// was orphaned ([`Self::orphaned_phase_heads`]), holds nothing. Reads one
    /// page of its records. A completed reset writes the adds phases again, so
    /// only a removes phase without records reads as emptied.
    pub fn orphaned_phase_cause(&self, app: &[u8; 32], phase_idx: usize) -> OrphanedPhaseCause {
        match page_phase_records(self.store.as_ref(), app, phase_idx, None) {
            Ok(page) if page.holds => OrphanedPhaseCause::Lost,
            Ok(page) if page.records > 0 => OrphanedPhaseCause::Unknown(format!(
                "its first {} records are of removed leaves",
                page.records
            )),
            Ok(_) if phase_idx.is_multiple_of(2) => OrphanedPhaseCause::Unknown(
                "no record of it is left, but a completed reset writes this phase again".into(),
            ),
            Ok(_) => OrphanedPhaseCause::Emptied,
            Err(error) => {
                OrphanedPhaseCause::Unknown(format!("its records could not be read: {error}"))
            }
        }
    }

    pub fn current_forest_phase_root(&self, shard_id: &[u8], phase_idx: usize) -> Result<[u8; 32]> {
        if shard_id.len() < 32 || phase_idx >= PHASES.len() {
            return Err(QuilError::InvalidArgument(
                "invalid forest phase scope".into(),
            ));
        }
        self.read_shard_phase_root_checked(&self.forest.read().unwrap(), shard_id, phase_idx)
    }

    /// Whether this scope has been checked or built by atomic blob/tree sync.
    /// A legacy tree may have reached its root before its blob downloads failed;
    /// it needs one complete leaf/data check before root equality is sufficient.
    pub fn sync_data_ready(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        bit_path: &[bool],
    ) -> Result<bool> {
        let key = sync_data_key(shard_id, phase_idx, bit_path)?;
        let txn = self.store.new_transaction(false)?;
        let ready = txn.get(&key)?.as_deref() == Some(&[1]);
        txn.abort()?;
        Ok(ready)
    }

    /// Whether an interrupted sync left a scope of `shard_id` overlapping
    /// `bit_path` (one path a prefix of the other) partly installed, in any
    /// phase. Such a subtree holds leaves but not the state it commits to.
    pub fn sync_incomplete(&self, shard_id: &[u8], bit_path: &[bool]) -> Result<bool> {
        Ok(!self.incomplete_scopes(shard_id, bit_path)?.is_empty())
    }

    /// The scopes [`Self::sync_incomplete`] finds, as `(phase, bit path)`;
    /// phase 255 is a held sync's, [`SYNC_INSTALL_SCOPE`] that of an install
    /// of the shard's four phases.
    pub fn incomplete_scopes(
        &self,
        shard_id: &[u8],
        bit_path: &[bool],
    ) -> Result<Vec<(u8, Vec<bool>)>> {
        let txn = self.store.new_transaction(false)?;
        let scopes = txn.get(&sync_incomplete_key(shard_id))?;
        txn.abort()?;
        let mut scopes = scopes.map_or_else(Vec::new, |bytes| decode_sync_scopes(&bytes));
        scopes.retain(|(_, bits)| bits.iter().zip(bit_path).all(|(a, b)| a == b));
        Ok(scopes)
    }

    /// Whether a pull of the GLOBAL prover tree wrote part of it and none
    /// since left it whole ([`SYNC_INSTALL_SCOPE`]): the tree then holds the
    /// state of no frame. Kept across restarts. A held sync's hold
    /// ([`ForestSyncPlan::hold_view`]) alone does not count: it stands over a
    /// whole tree too.
    pub fn prover_tree_unfinished(&self) -> Result<bool> {
        let listed = self.read_execution_record(&sync_incomplete_key(&[0xff; 32]))?;
        Ok(listed.is_some_and(|bytes| {
            decode_sync_scopes(&bytes)
                .iter()
                .any(|(phase, _)| *phase == SYNC_INSTALL_SCOPE)
        }))
    }

    /// End a pull of the GLOBAL prover tree whose phases reached `roots`:
    /// unlist it ([`Self::prover_tree_unfinished`]) if the tree has all four
    /// roots, each phase's blobs having been checked as it was installed.
    /// False, with nothing written, if a phase changed meanwhile. A held
    /// sync's hold stays for [`Self::checkpoint_synced_view`].
    pub fn settle_prover_tree(&self, roots: &[[u8; 32]; 4]) -> Result<bool> {
        if !self.prover_tree_unfinished()? {
            return Ok(true);
        }
        let prover = [0xff; 32];
        let _forest_guard = self.forest_write_lock.lock().unwrap();
        let _guard = self.commit_lock.lock().unwrap();
        let forest = self.forest.read().unwrap();
        for (phase_idx, root) in roots.iter().enumerate() {
            let local = self.read_shard_phase_root_checked(&forest, &prover, phase_idx)?;
            if !same_root(root, &local) {
                return Ok(false);
            }
        }
        let whole: [(usize, &[bool], bool); 5] = [
            (0, &[], false),
            (1, &[], false),
            (2, &[], false),
            (3, &[], false),
            (usize::from(SYNC_INSTALL_SCOPE), &[], false),
        ];
        let txn = self.store.new_transaction(false)?;
        let change = mark_sync_scopes(txn.as_ref(), &prover, &whole)?;
        txn.commit()?;
        if change == ScopeChange::Completed {
            self.sync_completed(&prover);
        }
        Ok(true)
    }

    /// Whether the application subtree at `bit_path` holds the state whose
    /// per-phase roots are `roots`, whole: each phase has its root, and each
    /// leaf the blob it commits to. If so its incomplete scopes are settled
    /// ([`settle_sync_scopes`]) and its phases recorded as checked
    /// ([`Self::sync_data_ready`]); if not, nothing is written. A phase
    /// whose root the store lost is not whole, and a head that cannot be
    /// read is an error, also where an empty root is asked for. A phase
    /// recorded as checked at the path or above it is not read again; any
    /// other has every leaf's blob read, without a write lock, so this is
    /// for a start or the end of a download, never for a periodic check.
    pub fn settle_synced_subtree(
        &self,
        shard_id: &[u8],
        bit_path: &[bool],
        roots: &[[u8; 32]; 4],
    ) -> Result<bool> {
        let app = <[u8; 32]>::try_from(shard_id)
            .ok()
            .filter(|app| *app != [0xff; 32] && self.unified_tree())
            .ok_or_else(|| {
                QuilError::InvalidArgument(
                    "only an application's unified subtree can be settled".into(),
                )
            })?;
        let shard = ShardKey {
            l1: crate::addressing::get_bloom_filter_indices(&app, 256, 3),
            l2: app,
        };
        let mut versions = [None; 4];
        let mut checked = Vec::new();
        {
            let forest = self.forest.read().unwrap();
            for phase_idx in 0..4 {
                let version = self.resolve_phase_version_checked(&forest, &app, phase_idx)?;
                versions[phase_idx] = version;
                let root =
                    Self::subtree_root_or_absent(&forest, &app, phase_idx, version, bit_path)
                        .map_err(|e| QuilError::Internal(format!("settled root: {e}")))?;
                if !same_root(&roots[phase_idx], &root) {
                    return Ok(false);
                }
                if empty_phase_root(&root) {
                    // A tree whose root the store lost reads as empty too.
                    let lost = !Self::tree_is_empty(&forest, &app, phase_idx, version)
                        && forest
                            .shard_phase_root(&app, PHASES[phase_idx], version.unwrap_or(0))
                            .map_err(|e| QuilError::Internal(format!("settled root: {e}")))?
                            .is_none();
                    if lost {
                        return Ok(false);
                    }
                    continue;
                }
                let mut ready = false;
                for depth in 0..=bit_path.len() {
                    ready = ready || self.sync_data_ready(&app, phase_idx, &bit_path[..depth])?;
                }
                if ready {
                    continue;
                }
                let reader = forest.shard_phase_reader(&app, PHASES[phase_idx]);
                let nothing = Forest::in_memory().shard_phase_reader(&app, PHASES[phase_idx]);
                let (leaves, _) = quil_forest::diff_leaves_under_prefix(
                    &reader,
                    version.unwrap_or(0),
                    &nothing,
                    0,
                    bit_path,
                    None,
                )
                .map_err(|e| QuilError::Internal(format!("settled leaves: {e}")))?;
                for (key, leaf) in leaves {
                    let mut id = app.to_vec();
                    id.extend_from_slice(&key.0);
                    let blob = self
                        .read_blob_checked(&shard, phase_idx, &id)?
                        .unwrap_or_default();
                    if !sync_blob_matches(phase_idx, &leaf, &blob).unwrap_or(false)
                        || sync_blob_refused_field(phase_idx, &blob).is_some()
                    {
                        return Ok(false);
                    }
                }
                checked.push(phase_idx);
            }
        }
        let _forest_guard = self.forest_write_lock.lock().unwrap();
        let _guard = self.commit_lock.lock().unwrap();
        let forest = self.forest.read().unwrap();
        for (phase_idx, version) in versions.iter().enumerate() {
            if self.resolve_phase_version_checked(&forest, &app, phase_idx)? != *version {
                return Err(QuilError::ExecutionUnavailable(format!(
                    "{SYNC_PHASE_ADVANCED} during its check; retry"
                )));
            }
        }
        let txn = self.store.new_transaction(false)?;
        for phase_idx in &checked {
            txn.set(&sync_data_key(&app, *phase_idx, bit_path)?, &[1])?;
        }
        let change = settle_sync_scopes(txn.as_ref(), &app, None, bit_path)?;
        if checked.is_empty() && change == ScopeChange::Unchanged {
            txn.abort()?;
            return Ok(true);
        }
        txn.commit()?;
        if change == ScopeChange::Completed {
            self.sync_completed(&app);
        }
        Ok(true)
    }

    /// Authenticate and preview a sync before downloading its readable blobs.
    /// Remote reads and reconstruction do not hold the materializer's write
    /// lock. Each later chunk rechecks the local version under that lock.
    ///
    /// `removals`: the application shard's four pinned phase roots, for a sync
    /// that makes this phase exactly the pinned one: local leaves under
    /// `bit_path` that the source lacks are removed, and with an empty pinned
    /// root all of them, without reading the source. `None` keeps them, except
    /// in a pinned GLOBAL add phase.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_phase_sync<S: quil_forest::BatchTreeReader>(
        &self,
        source: &S,
        source_version: u64,
        shard_id: &[u8],
        phase_idx: usize,
        bit_path: &[bool],
        anchor: Option<quil_forest::SubtreeSyncAnchor>,
        removals: Option<&[Vec<u8>]>,
    ) -> Result<ForestSyncPlan> {
        if phase_idx >= 4 || shard_id.len() < 32 {
            return Err(QuilError::InvalidArgument(
                "invalid sync shard or phase".into(),
            ));
        }
        let pinned = removals
            .map(|pinned| removal_root(pinned, shard_id, phase_idx, bit_path, anchor))
            .transpose()?;
        // An adding sync of an application shard that cannot reach its
        // pinned roots says so: its caller may then ask for removals.
        let adds_to_pin = pinned.is_none() && anchor.is_some() && shard_id != [0xff; 32];
        let differs = |text: String| {
            if adds_to_pin {
                QuilError::SyncRootsDiffer(text)
            } else {
                QuilError::Internal(text)
            }
        };
        let emptied = pinned.is_some_and(|root| empty_phase_root(&root));
        // A pinned GLOBAL add phase removes too; see below.
        let removals = pinned.is_some()
            || (phase_idx.is_multiple_of(2)
                && shard_id == [0xff; 32]
                && bit_path.is_empty()
                && anchor.is_some());
        let forest = self.forest.read().unwrap();
        let base_version = self.resolve_phase_version_checked(&forest, shard_id, phase_idx)?;
        // This sync restores a lost root.
        let read_local =
            || Self::subtree_root_or_absent(&forest, shard_id, phase_idx, base_version, bit_path);
        let local_root =
            read_local().map_err(|e| QuilError::Internal(format!("local sync root: {e}")))?;
        let repair_existing = local_root != [0; 32]
            && local_root != *b"SPARSE_MERKLE_PLACEHOLDER_HASH__"
            && !self.sync_data_ready(shard_id, phase_idx, bit_path)?;
        let target = if repair_existing {
            // A one-time audit also repairs previously torn installations. Its
            // existing correct blobs can be reused without network downloads.
            Forest::in_memory().shard_phase_reader(shard_id, PHASES[phase_idx])
        } else {
            forest.shard_phase_reader(shard_id, PHASES[phase_idx])
        };
        // The reverse walk descends through remote nodes the forward walk has
        // read; hold them for it. With no reverse walk nothing is held.
        let memo_bytes = if removals {
            quil_forest::WALK_MEMO_BYTES
        } else {
            0
        };
        let source = quil_forest::WalkMemo::new(source, memo_bytes);
        let (leaves, target_root) = if emptied {
            // An emptied tree reads as the placeholder, a part of one in
            // either form.
            let root = if bit_path.is_empty() {
                *b"SPARSE_MERKLE_PLACEHOLDER_HASH__"
            } else {
                [0; 32]
            };
            (Vec::new(), root)
        } else {
            quil_forest::diff_leaves_under_prefix(
                &source,
                source_version,
                &target,
                base_version.unwrap_or(0),
                bit_path,
                anchor,
            )
            .map_err(|e| QuilError::Internal(format!("sync diff: {e}")))?
        };
        let mut updates: std::collections::BTreeMap<_, _> = leaves
            .into_iter()
            .map(|(key, value)| (key.0, Some(value)))
            .collect();
        // Regular masters used to replay GLOBAL operations against local shard
        // metadata that could miss an archive's split/merge freeze. A rejected
        // join then created local-only prover records and a membership edge,
        // and a put-only diff could never recover. Under a pinned GLOBAL root,
        // reconcile those extra adds too. GLOBAL remove phases, and application
        // data whose caller did not ask for it (`removals`), retain their
        // existing monotonic-sync contract.
        if removals {
            let local = forest.shard_phase_reader(shard_id, PHASES[phase_idx]);
            let version = base_version.unwrap_or(0);
            let (local_changes, _) = if emptied {
                let nothing = Forest::in_memory().shard_phase_reader(shard_id, PHASES[phase_idx]);
                quil_forest::diff_leaves_under_prefix(&local, version, &nothing, 0, bit_path, None)
            } else {
                quil_forest::diff_leaves_under_prefix(
                    &local,
                    version,
                    &source,
                    source_version,
                    bit_path,
                    None,
                )
            }
            .map_err(|e| QuilError::Internal(format!("reverse sync diff: {e}")))?;
            for (key, _) in local_changes {
                // A changed common key occurs in both diffs; keep its source
                // value. A key occurring only in the reverse diff is absent
                // from the source. Full root reconstruction verifies the set.
                updates.entry(key.0).or_insert(None);
            }
        }
        // The held nodes are not needed for the reconstruction below.
        drop(source);
        let leaves: Vec<_> = updates.into_iter().collect();
        if leaves.is_empty() {
            let local = read_local().map_err(|e| QuilError::Internal(format!("sync root: {e}")))?;
            if !reaches_target(&target_root, &local, bit_path, base_version) {
                return Err(differs(
                    "sync would retain leaves absent from its source".into(),
                ));
            }
        } else {
            let version = base_version
                .map_or(Some(0), |v| v.checked_add(1))
                .ok_or_else(|| QuilError::Internal("sync version overflow".into()))?;
            // Verify the complete result, including removals, without
            // building a whole-tree database batch before bounded installation.
            forest
                .preview_synced_phase(
                    shard_id,
                    PHASES[phase_idx],
                    version,
                    &leaves,
                    bit_path,
                    target_root,
                )
                .map_err(|e| {
                    let mismatch = e.is::<quil_forest::SubtreeRootMismatch>();
                    let error = sync_step_error(
                        e,
                        SyncStep {
                            step: &format!("sync phase {phase_idx} reconstruction"),
                            shard: shard_id,
                            phase: phase_idx,
                            bit_path_bits: bit_path.len(),
                            base_version,
                            staged_version: version,
                            chunk: 0,
                            chunk_leaves: leaves.len(),
                            planned_leaves: leaves.len(),
                            rebases: 0,
                        },
                    );
                    match error {
                        QuilError::Internal(text) if mismatch => differs(text),
                        error => error,
                    }
                })?;
        }
        Ok(ForestSyncPlan {
            store: self.store.clone(),
            shard_id: shard_id.to_vec(),
            phase_idx,
            bit_path: bit_path.to_vec(),
            base_version,
            target_root,
            planned_from: local_root,
            repair_existing,
            leaves,
            next: 0,
            removals,
            hold: false,
            install: false,
            chunks: 0,
            rebases: 0,
        })
    }

    /// Bring a sync up to date after the local tree moved under it, without
    /// reading the source again. A regular node commits GLOBAL frame messages
    /// itself every few minutes, and a cold prover-tree download takes longer
    /// than that, so the download used to be thrown away each time.
    ///
    /// The source tree is fixed, and every key outside the plan held the
    /// source's value at the plan's base version (only planned keys are ever
    /// written by the sync). So a key the local commits changed is put back to
    /// its base value unless the plan targets it, and every planned key not
    /// already at its target (including one a local commit overwrote) is
    /// installed again. A key the local commits created that the source lacks
    /// can be removed only where the plan removes keys; elsewhere the sync
    /// fails as before. The final root check still decides. Returns the
    /// leaves left to install.
    ///
    /// Only GLOBAL records are put back this way. A key of an application
    /// shard changes under a sync because a frame of the shard materialized,
    /// and putting it back would undo that frame while the cursor names it:
    /// the rebase is refused with the plan and the store unchanged, and the
    /// next recovery picks its checkpoint anew. A sibling shard's commit
    /// moves the version alone, and a frame may have written what the sync
    /// installs: neither is undone, and the sync goes on.
    pub fn rebase_phase_sync(&self, plan: &mut ForestSyncPlan) -> Result<usize> {
        use quil_forest::TreeReader as _;
        if !Arc::ptr_eq(&self.store, &plan.store) {
            return Err(QuilError::InvalidArgument(
                "sync plan belongs to another store".into(),
            ));
        }
        let forest = self.forest.read().unwrap();
        let current =
            self.resolve_phase_version_checked(&forest, &plan.shard_id, plan.phase_idx)?;
        let (Some(base), Some(now)) = (plan.base_version, current) else {
            return Err(QuilError::ExecutionUnavailable(format!(
                "{SYNC_PHASE_ADVANCED} from an empty tree; retry"
            )));
        };
        if now == base {
            return Ok(plan.remaining().len());
        }
        let reader = forest.shard_phase_reader(&plan.shard_id, PHASES[plan.phase_idx]);
        let (changed, _) = quil_forest::diff_leaves_under_prefix(
            &reader,
            now,
            &reader,
            base,
            &plan.bit_path,
            None,
        )
        .map_err(|e| QuilError::Internal(format!("local sync rebase diff: {e}")))?;
        if plan.shard_id != [0xff; 32] {
            let (dropped, _) = quil_forest::diff_leaves_under_prefix(
                &reader,
                base,
                &reader,
                now,
                &plan.bit_path,
                None,
            )
            .map_err(|e| QuilError::Internal(format!("local sync rebase diff: {e}")))?;
            let wanted: HashMap<&[u8; 32], &Option<Vec<u8>>> =
                plan.leaves.iter().map(|(key, want)| (key, want)).collect();
            for (key, _) in changed.iter().chain(&dropped) {
                let at = |version| {
                    reader
                        .get_value_option(version, *key)
                        .map_err(|e| QuilError::Internal(format!("local sync rebase read: {e}")))
                };
                let after = at(now)?;
                // The diff also lists a leaf that only moved in the tree.
                if after != at(base)? && wanted.get(&key.0) != Some(&&after) {
                    return Err(QuilError::ExecutionUnavailable(format!(
                        "{SYNC_PHASE_ADVANCED} by a frame of the shard itself, which is kept; \
                         retry from a current checkpoint"
                    )));
                }
            }
        }
        let mut target: std::collections::BTreeMap<[u8; 32], Option<Vec<u8>>> =
            std::mem::take(&mut plan.leaves).into_iter().collect();
        for (key, _) in changed {
            if target.contains_key(&key.0) {
                continue;
            }
            let at_base = reader
                .get_value_option(base, key)
                .map_err(|e| QuilError::Internal(format!("local sync rebase read: {e}")))?;
            if at_base.is_none() && !plan.removals {
                return Err(QuilError::ExecutionUnavailable(format!(
                    "{SYNC_PHASE_ADVANCED} with a key the source lacks; retry"
                )));
            }
            target.insert(key.0, at_base);
        }
        let mut remaining = Vec::new();
        for (key, want) in target {
            let have = reader
                .get_value_option(now, quil_forest::KeyHash(key))
                .map_err(|e| QuilError::Internal(format!("local sync rebase read: {e}")))?;
            if have != want {
                remaining.push((key, want));
            }
        }
        plan.leaves = remaining;
        plan.next = 0;
        plan.base_version = Some(now);
        plan.rebases = plan.rebases.saturating_add(1);
        Ok(plan.leaves.len())
    }

    /// Install the next leaves and their verified blobs in one transaction.
    /// A fetch failure before this call changes nothing. A failed transaction
    /// leaves both the durable head and the plan at the preceding chunk, so a
    /// retry or restart includes all data that still needs installation.
    pub fn apply_sync_chunk(&self, plan: &mut ForestSyncPlan, blobs: &[Vec<u8>]) -> Result<()> {
        let bytes = blobs
            .iter()
            .try_fold(0usize, |n, blob| n.checked_add(blob.len()));
        if !Arc::ptr_eq(&self.store, &plan.store)
            || blobs.is_empty()
            || blobs.len() > plan.remaining().len()
            || blobs.len() > MAX_SYNC_CHUNK_LEAVES
            || bytes.is_none_or(|bytes| bytes > MAX_SYNC_CHUNK_BYTES)
        {
            return Err(QuilError::InvalidArgument(
                "invalid or oversized sync chunk".into(),
            ));
        }
        let leaves = &plan.remaining()[..blobs.len()];
        let scheduled = quil_types::consensus::vertex_value_binding_scheduled();
        let bind_values =
            scheduled && plan.phase_idx == 0 && plan.shard_id.starts_with(&[0xff; 32]);
        for ((key, leaf), blob) in leaves.iter().zip(blobs) {
            let matches = match leaf {
                Some(leaf) => sync_blob_matches(plan.phase_idx, leaf, blob)?,
                None => blob.is_empty(),
            };
            if !matches {
                return Err(QuilError::InvalidArgument(
                    "synced blob does not match its authenticated leaf".into(),
                ));
            }
            if bind_values && *key != [0xff; 32] && sync_blob_has_unbound_values(blob) {
                return Err(QuilError::InvalidArgument(
                    "synced GLOBAL vertex carries a field its commitment does not bind".into(),
                ));
            }
            // On every shard, a field behind a `hash_target` installs only
            // with the value its target binds, and every field where its
            // reader finds it: the leaf authenticates the target and the
            // tree's slots, and the node reads the value by key.
            if let Some(field) = sync_blob_refused_field(plan.phase_idx, blob) {
                return Err(QuilError::InvalidArgument(format!(
                    "synced vertex {} carries field {} whose value its commitment does not \
                     bind",
                    hex::encode(key),
                    hex::encode(field)
                )));
            }
        }
        let _forest_guard = self.forest_write_lock.lock().unwrap();
        let _guard = self.commit_lock.lock().unwrap();
        let forest = self.forest.read().unwrap();
        let current =
            self.resolve_phase_version_checked(&forest, &plan.shard_id, plan.phase_idx)?;
        if current != plan.base_version {
            return Err(QuilError::ExecutionUnavailable(format!(
                "{SYNC_PHASE_ADVANCED} during download; retry"
            )));
        }
        let app: [u8; 32] = plan.shard_id[..32].try_into().unwrap();
        let shard = ShardKey {
            l1: crate::addressing::get_bloom_filter_indices(&app, 256, 3),
            l2: app,
        };
        if self
            .pending
            .read()
            .unwrap()
            .get(&(shard.clone(), plan.phase_idx))
            .is_some_and(|m| !m.is_empty())
        {
            return Err(QuilError::ExecutionUnavailable(format!(
                "{SYNC_STAGED_WRITES}; retry"
            )));
        }
        let version = current
            .map_or(Some(0), |v| v.checked_add(1))
            .ok_or_else(|| QuilError::Internal("sync version overflow".into()))?;
        let final_chunk = blobs.len() == plan.remaining().len();
        let staged = forest
            .stage_synced_phase(
                &plan.shard_id,
                PHASES[plan.phase_idx],
                version,
                leaves
                    .iter()
                    .map(|(key, value)| (quil_forest::KeyHash(*key), value.clone())),
                &plan.bit_path,
                final_chunk.then_some(plan.target_root),
            )
            .map_err(|e| {
                sync_step_error(
                    e,
                    SyncStep {
                        step: "stage sync chunk",
                        shard: &plan.shard_id,
                        phase: plan.phase_idx,
                        bit_path_bits: plan.bit_path.len(),
                        // The current version: a differing one returned above.
                        base_version: plan.base_version,
                        staged_version: version,
                        chunk: plan.chunks,
                        chunk_leaves: blobs.len(),
                        planned_leaves: plan.leaves.len(),
                        rebases: plan.rebases,
                    },
                )
            })?;
        let txn = self.store.new_transaction(false)?;
        for (key, value) in staged.puts() {
            txn.set(key, value)?;
        }
        if let Some((key, value)) =
            forest.head_version_put(&plan.shard_id, PHASES[plan.phase_idx], version)
        {
            txn.set(&key, &value)?;
        }
        let (set, phase) = PHASE_STR[plan.phase_idx];
        for ((key, leaf), blob) in leaves.iter().zip(blobs) {
            let mut id = app.to_vec();
            id.extend_from_slice(key);
            if leaf.is_none() && plan.phase_idx % 2 == 1 {
                // Any blob of a removes phase, an empty one too, hides its
                // vertex.
                self.store.delete_vertex_underlying_versions_from(
                    txn.as_ref(),
                    set,
                    phase,
                    &shard,
                    &id,
                    0,
                )?;
                continue;
            }
            // An empty add blob hides an absent record from live reads and
            // registry decoding without erasing its historical versions.
            self.store.save_vertex_underlying_versioned(
                txn.as_ref(),
                set,
                phase,
                &shard,
                &id,
                blob,
                version,
            )?;
        }
        // Synced leaves never pass through the mutation methods, so count
        // their size changes here, in the same transaction as the leaves.
        let sizes = self.synced_size_changes(&forest, &app, plan.phase_idx, leaves)?;
        if !sizes.is_empty() {
            // A record that does not decode stays, for the next start to
            // rebuild.
            let record = txn.get(SIZE_BUCKETS_KEY)?;
            if let Some(persisted) = record.as_deref().and_then(deserialize_buckets) {
                let mut persisted = persisted.into();
                apply_size_changes(&mut persisted, &sizes);
                txn.set(SIZE_BUCKETS_KEY, &serialize_buckets(persisted.iter()))?;
            }
        }
        // A scope that began empty is complete after every chunk. Repair of
        // legacy state becomes complete only after checking every source leaf.
        if !plan.repair_existing || final_chunk {
            txn.set(
                &sync_data_key(&plan.shard_id, plan.phase_idx, &plan.bit_path)?,
                &[1],
            )?;
        }
        // Each chunk's blobs match its leaves, but the subtree holds the
        // state it commits to only once the last chunk is in. A held sync
        // withholds it until its cursor is recorded as well.
        let scope = (plan.phase_idx, plan.bit_path.as_slice(), !final_chunk);
        let mut scopes = vec![scope];
        if plan.hold {
            scopes.push((SYNC_HOLD_SCOPE, &[][..], true));
        }
        if plan.install {
            scopes.push((usize::from(SYNC_INSTALL_SCOPE), &plan.bit_path, true));
        }
        let change = mark_sync_scopes(txn.as_ref(), &plan.shard_id, &scopes)?;
        if leaves.iter().any(|(_, leaf)| leaf.is_none()) {
            // Additions remain ordinary arrivals. A destructive repair resets
            // the baseline in the same transaction as its removals.
            self.store
                .invalidate_coin_changes_in_transaction(txn.as_ref())?;
        }
        txn.commit()?;
        // Any phase of a GLOBAL plan, whatever it binds: its leaves may
        // replace records readers cached.
        self.note_sync_install(&plan.shard_id);
        self.invalidate_local_observer_after_sync(&app, plan.phase_idx);
        staged
            .publish_memory()
            .map_err(|e| QuilError::Internal(format!("publish synced memory tree: {e}")))?;
        self.phase_versions
            .write()
            .unwrap()
            .insert((plan.shard_id.clone(), plan.phase_idx), version);
        if !sizes.is_empty() && self.sizes_warmed.load(Ordering::Acquire) {
            apply_size_changes(&mut self.sub_meta.write().unwrap(), &sizes);
        }
        plan.base_version = Some(version);
        plan.next += blobs.len();
        plan.chunks = plan.chunks.saturating_add(1);
        if change == ScopeChange::Completed {
            self.sync_completed(&plan.shard_id);
        }
        Ok(())
    }

    /// The size bucket changes installing `leaves` into phase `phase_idx` of
    /// `app` makes under exact sizes: per leaf the change in its size (a
    /// removes phase subtracts it), and in the vertex adds phase one more or
    /// one fewer leaf. Read against the committed tree before the install.
    /// Nothing before the exact state-size epoch, whose rebuild counts the
    /// synced state, nor for the global prover tree, which has no buckets.
    fn synced_size_changes(
        &self,
        forest: &Forest,
        app: &[u8; 32],
        phase_idx: usize,
        leaves: &[([u8; 32], Option<Vec<u8>>)],
    ) -> Result<Vec<(Vec<u8>, i64, i128)>> {
        if *app == [0xff; 32] || !self.exact_sizes() {
            return Ok(Vec::new());
        }
        let mut changes = Vec::new();
        for (key, leaf) in leaves {
            let old = self.committed_leaf_size(forest, app, phase_idx, key)?;
            let new = leaf
                .as_ref()
                .map(|leaf| quil_forest::vertex_leaf_size(leaf) as u64);
            let size = i128::from(new.unwrap_or(0)) - i128::from(old.unwrap_or(0));
            let size = if phase_idx.is_multiple_of(2) {
                size
            } else {
                -size
            };
            let count = if phase_idx == 0 {
                i64::from(new.is_some()) - i64::from(old.is_some())
            } else {
                0
            };
            if size != 0 || count != 0 {
                changes.push((self.sub_shard_id_for(app, key), count, size));
            }
        }
        Ok(changes)
    }

    /// Completion is a current local root check, including a no-op diff.
    pub fn finish_phase_sync(&self, plan: &ForestSyncPlan) -> Result<[u8; 32]> {
        if !Arc::ptr_eq(&self.store, &plan.store) || !plan.remaining().is_empty() {
            return Err(QuilError::InvalidArgument("unfinished sync plan".into()));
        }
        let _forest_guard = self.forest_write_lock.lock().unwrap();
        let _guard = self.commit_lock.lock().unwrap();
        let forest = self.forest.read().unwrap();
        let current =
            self.resolve_phase_version_checked(&forest, &plan.shard_id, plan.phase_idx)?;
        if current != plan.base_version {
            return Err(QuilError::ExecutionUnavailable(format!(
                "{SYNC_PHASE_ADVANCED} before completion; retry"
            )));
        }
        // A plan over a lost root whose source holds nothing installs nothing.
        let root = Self::subtree_root_or_absent(
            &forest,
            &plan.shard_id,
            plan.phase_idx,
            current,
            &plan.bit_path,
        )
        .map_err(|e| QuilError::Internal(format!("synced root: {e}")))?;
        if !reaches_target(&plan.target_root, &root, &plan.bit_path, current) {
            return Err(QuilError::ExecutionUnavailable(
                "sync root changed before completion; retry".into(),
            ));
        }
        // A retry can find nothing left to install (its source already equal
        // to the partial tree); the scope is complete all the same, and so
        // is what an earlier download listed of this phase inside it.
        let txn = self.store.new_transaction(false)?;
        let change = settle_sync_scopes(
            txn.as_ref(),
            &plan.shard_id,
            Some(plan.phase_idx),
            &plan.bit_path,
        )?;
        if change == ScopeChange::Unchanged {
            txn.abort()?;
        } else {
            txn.commit()?;
            if change == ScopeChange::Completed {
                self.sync_completed(&plan.shard_id);
            }
        }
        Ok(plan.target_root)
    }

    /// The roots under `bits` of `app`'s four phase trees at their heads.
    /// A lost root reads as absent: a rewind over it restores every leaf of its
    /// target.
    fn head_roots(
        &self,
        forest: &Forest,
        app: &[u8; 32],
        bits: &[bool],
    ) -> Result<[Option<[u8; 32]>; 4]> {
        let mut roots = [None; 4];
        for (phase_idx, root) in roots.iter_mut().enumerate() {
            if let Some(head) = self.resolve_phase_version_checked(forest, app, phase_idx)? {
                *root = Some(
                    Self::subtree_root_or_absent(forest, app, phase_idx, Some(head), bits)
                        .map_err(|e| QuilError::Internal(format!("rewind root: {e}")))?,
                );
            }
        }
        Ok(roots)
    }

    /// Roll one application shard's committed state back to the retained
    /// state whose per-phase subtree roots are `roots`, as a fresh commit at
    /// each changed phase's next version. Versions stay monotonic, so no stale
    /// tree record or newer blob version can shadow the restored state: a leaf
    /// changed since is restored from its blob at the old version, an add made
    /// since is hidden by an empty blob, and a removal made since has its blob
    /// versions above the old version deleted, or all of them where the old
    /// state had no removals (any removes-phase blob hides its vertex). Every
    /// phase is checked against its root before anything is written. A member
    /// whose session GLOBAL fenced below its head rewinds to the fence this
    /// way. Returns how many leaves it removed.
    ///
    /// Refused as [`SYNC_PHASE_ADVANCED`], with nothing written, once a
    /// commit moved the shard while the rewind looked for its target; a
    /// sibling shard's moves only the trees' versions and refuses nothing.
    pub fn rewind_app_shard(&self, filter: &[u8], roots: &[[u8; 32]; 4]) -> Result<usize> {
        self.rewind_app_shard_since(filter, roots, None)
    }

    /// [`Self::rewind_app_shard`], refused the same way once the frame cursor
    /// of `since`, a key and the frame read there before the caller decided
    /// on `roots`, names another frame: every frame commits its cursor with
    /// its leaves, and those stay.
    pub fn rewind_app_shard_since(
        &self,
        filter: &[u8],
        roots: &[[u8; 32]; 4],
        since: Option<(&[u8], u64)>,
    ) -> Result<usize> {
        if !self.unified_tree() || filter.len() < 32 {
            return Err(QuilError::InvalidArgument(
                "a rewind needs an application shard of a unified tree".into(),
            ));
        }
        let bits = self.canonical_bits_for_filter(filter).ok_or_else(|| {
            QuilError::InvalidArgument("rewind filter is not a shard of its application".into())
        })?;
        let app: [u8; 32] = filter[..32].try_into().unwrap();
        let shard = ShardKey {
            l1: crate::addressing::get_bloom_filter_indices(&app, 256, 3),
            l2: app,
        };
        let before = self.head_roots(&self.forest.read().unwrap(), &app, &bits)?;
        // An empty target has no version. A search for one could name a pruned
        // version, which reads as empty too, and leave the blob of a removal
        // made at or before it.
        let targets = (0..4)
            .map(|phase_idx| {
                if empty_phase_root(&roots[phase_idx]) {
                    return Ok(None);
                }
                match self.resolve_root_checked(filter, phase_idx, roots[phase_idx])? {
                    Some((version, _)) => Ok(Some(version)),
                    None => Err(QuilError::ExecutionUnavailable(format!(
                        "rewind target of phase {phase_idx} is not retained here"
                    ))),
                }
            })
            .collect::<Result<Vec<Option<u64>>>>()?;
        let _forest_guard = self.forest_write_lock.lock().unwrap();
        let _guard = self.commit_lock.lock().unwrap();
        if self
            .pending
            .read()
            .unwrap()
            .iter()
            .any(|((key, _), values)| key.l2 == app && !values.is_empty())
            || self
                .pending_blobs
                .read()
                .unwrap()
                .iter()
                .any(|((key, _), values)| key.l2 == app && !values.is_empty())
        {
            return Err(QuilError::ExecutionUnavailable(
                "cannot rewind with staged application mutations".into(),
            ));
        }
        let forest = self.forest.read().unwrap();
        let heads = self.head_roots(&forest, &app, &bits)?;
        if heads != before {
            return Err(QuilError::ExecutionUnavailable(format!(
                "{SYNC_PHASE_ADVANCED} under a rewind; retry"
            )));
        }
        if let Some((cursor, frame)) = since {
            let now = self.read_frame_cursor(cursor)?;
            if now != frame {
                return Err(QuilError::ExecutionUnavailable(format!(
                    "{SYNC_PHASE_ADVANCED} by a frame of the shard itself (frame {frame}, now \
                     {now}), which a rewind keeps; retry"
                )));
            }
        }
        let txn = self.store.new_transaction(false)?;
        let mut staged = Vec::new();
        let mut wiped = Vec::new();
        let mut without_head = Vec::new();
        let mut removed = 0usize;
        for (phase_idx, target) in targets.into_iter().enumerate() {
            let Some(head) = self.resolve_phase_version_checked(&forest, &app, phase_idx)? else {
                without_head.push(phase_idx);
                continue;
            };
            if heads[phase_idx] == Some(roots[phase_idx]) {
                continue;
            }
            let reader = forest.shard_phase_reader(&app, PHASES[phase_idx]);
            let nothing = Forest::in_memory().shard_phase_reader(&app, PHASES[phase_idx]);
            let (set, kind) = PHASE_STR[phase_idx];
            if target.is_none() && roots[phase_idx] == [0; 32] && bits.is_empty() {
                // The whole phase tree postdates the target, which reads it as
                // never committed: remove it rather than leave an empty tree,
                // whose root reads differently. A shard narrower than its
                // application reads as empty either way, and the tree holds
                // its siblings' leaves: only its own go, below.
                removed += self.stage_phase_wipe(&forest, txn.as_ref(), &shard, phase_idx, head)?;
                wiped.push(phase_idx);
                continue;
            }
            let (restore, since) = match target {
                Some(target) => {
                    let (restore, source_root) = quil_forest::diff_leaves_under_prefix(
                        &reader, target, &reader, head, &bits, None,
                    )
                    .map_err(|e| {
                        // The head was read above, so what is missing is the
                        // target's: a prune that stopped, or a loss, left its
                        // root and not every record under it.
                        if e.is::<quil_forest::NotHeld>() {
                            QuilError::ExecutionUnavailable(format!(
                                "rewind target of phase {phase_idx} not retained here in full: {e}"
                            ))
                        } else {
                            QuilError::Internal(format!("rewind diff: {e}"))
                        }
                    })?;
                    if source_root != roots[phase_idx] {
                        // The search above ran without the locks: a prune
                        // since can have removed the version's tree root, and
                        // a version without one reads as empty.
                        let held = forest
                            .shard_phase_root(&app, PHASES[phase_idx], target)
                            .map_err(|e| QuilError::Internal(format!("rewind target: {e}")))?;
                        return Err(if held.is_some() {
                            QuilError::Internal(
                                "rewind target version differs from its root".into(),
                            )
                        } else {
                            QuilError::ExecutionUnavailable(format!(
                                "rewind target of phase {phase_idx} is not retained here any more"
                            ))
                        });
                    }
                    let (since, _) = quil_forest::diff_leaves_under_prefix(
                        &reader, head, &reader, target, &bits, None,
                    )
                    .map_err(|e| QuilError::Internal(format!("rewind reverse diff: {e}")))?;
                    (restore, since)
                }
                None => {
                    let (since, _) = quil_forest::diff_leaves_under_prefix(
                        &reader, head, &nothing, 0, &bits, None,
                    )
                    .map_err(|e| QuilError::Internal(format!("rewind reverse diff: {e}")))?;
                    (Vec::new(), since)
                }
            };
            let mut updates: BTreeMap<[u8; 32], Option<Vec<u8>>> = restore
                .into_iter()
                .map(|(key, value)| (key.0, Some(value)))
                .collect();
            for (key, _) in since {
                updates.entry(key.0).or_insert(None);
            }
            removed += updates.values().filter(|value| value.is_none()).count();
            let version = head
                .checked_add(1)
                .ok_or_else(|| QuilError::Internal("rewind version overflow".into()))?;
            let phase = forest
                .stage_synced_phase(
                    &app,
                    PHASES[phase_idx],
                    version,
                    updates
                        .iter()
                        .map(|(key, value)| (quil_forest::KeyHash(*key), value.clone())),
                    &bits,
                    target.map(|_| roots[phase_idx]),
                )
                .map_err(|e| QuilError::Internal(format!("rewind phase {phase_idx}: {e:#}")))?;
            if target.is_none() && !empty_phase_root(&phase.root()) {
                return Err(QuilError::Internal(format!(
                    "rewind phase {phase_idx} did not empty the shard"
                )));
            }
            for (key, value) in phase.puts() {
                txn.set(key, value)?;
            }
            if let Some((key, value)) = forest.head_version_put(&app, PHASES[phase_idx], version) {
                txn.set(&key, &value)?;
            }
            for (key, value) in &updates {
                let mut id = app.to_vec();
                id.extend_from_slice(key);
                match value {
                    Some(_) => {
                        let target = target.expect("restored leaves come from a retained target");
                        let blob = self
                            .store
                            .load_vertex_underlying_at(set, kind, &shard, &id, target)?
                            .ok_or_else(|| {
                                QuilError::ExecutionUnavailable(
                                    "rewind blob is not retained here".into(),
                                )
                            })?;
                        self.store.save_vertex_underlying_versioned(
                            txn.as_ref(),
                            set,
                            kind,
                            &shard,
                            &id,
                            &blob,
                            version,
                        )?;
                    }
                    None if phase_idx % 2 == 0 => {
                        self.store.save_vertex_underlying_versioned(
                            txn.as_ref(),
                            set,
                            kind,
                            &shard,
                            &id,
                            &[],
                            version,
                        )?;
                    }
                    None => self.store.delete_vertex_underlying_versions_from(
                        txn.as_ref(),
                        set,
                        kind,
                        &shard,
                        &id,
                        target.map_or(0, |target| target + 1),
                    )?,
                }
            }
            staged.push((phase_idx, version, phase));
        }
        let coin_scope = [b"rewind/".as_slice(), filter].concat();
        let unchanged = staged.is_empty() && wiped.is_empty();
        if unchanged {
            match self.store.is_coin_changes_installing(&coin_scope) {
                Ok(true) => {}
                state => {
                    if let Err(error) = state {
                        tracing::warn!(
                            filter = %hex::encode(filter),
                            %error,
                            "cannot query optional Coin rewind recovery; keeping its state unchanged"
                        );
                    }
                    txn.abort()?;
                    return Ok(0);
                }
            }
        }
        let mut unverified = false;
        for phase_idx in without_head {
            // A headless phase may still contain migrated nodes. Only physical
            // absence proves it empty. Clear root indices only for whole-phase
            // rewinds.
            let verified_absent = if empty_phase_root(&roots[phase_idx]) {
                match self.read_shard_phase_root_checked(&forest, &app, phase_idx) {
                    Ok(root) => root == [0; 32],
                    Err(error) if unchanged => {
                        txn.abort()?;
                        return Err(error);
                    }
                    Err(_) => false,
                }
            } else {
                false
            };
            if verified_absent {
                if bits.is_empty() {
                    wiped.push(phase_idx);
                }
            } else if unchanged {
                txn.abort()?;
                tracing::warn!(
                    filter = %hex::encode(filter),
                    phase_idx,
                    "cannot verify optional Coin rewind recovery; keeping canonical state and its feed fence unchanged"
                );
                return Ok(0);
            } else {
                unverified = true;
            }
        }
        // Unverified recovery keeps the feed fenced without failing this rewind.
        let finish_scope = if !unchanged && unverified {
            match self.store.is_coin_changes_installing(&coin_scope) {
                Ok(false) => true,
                state => {
                    tracing::warn!(
                        filter = %hex::encode(filter),
                        scope_state = ?state,
                        "rewind cannot verify an earlier installation; keeping its Coin feed fence"
                    );
                    false
                }
            }
        } else {
            true
        };
        if unchanged {
            txn.abort()?;
        } else {
            self.store.begin_coin_changes_rewind(&coin_scope, roots)?;
            // Counted again below. Stopped before that, the next start counts
            // the sizes from the tree.
            txn.delete(SIZE_BUCKETS_KEY)?;
            txn.commit()?;
            self.invalidate_local_observer_after_sync(&app, 0);
            for (phase_idx, version, phase) in staged {
                phase.publish_memory().map_err(|e| {
                    QuilError::Internal(format!("publish rewound memory tree: {e}"))
                })?;
                self.phase_versions
                    .write()
                    .unwrap()
                    .insert((app.to_vec(), phase_idx), version);
            }
        }
        for phase_idx in wiped {
            self.finish_phase_wipe(&forest, &app, phase_idx)?;
        }
        drop(forest);
        self.rebucket_app_locked(&app)?;
        if self.sizes_warmed.load(Ordering::Acquire) {
            let record = serialize_buckets(self.sub_meta.read().unwrap().iter());
            self.write_size_record(&record)?;
        }
        if finish_scope {
            self.store.set_coin_changes_installing(&coin_scope, false)?;
        }
        Ok(removed)
    }

    /// Empty one phase tree of the single-shard tree `shard_id` (a 32-byte
    /// application address) whose current root is `expected`, deleting every
    /// blob version of its leaves, so the phase reads as never committed and
    /// none of its records shadows another phase (any removes-phase blob hides
    /// its vertex). Sync uses it for a phase its source holds nothing in, which
    /// a reset emptied on the source after this store last synced it. Refused
    /// while mutations of the shard are staged, and once the phase no longer
    /// has the root `expected`, both as [`SYNC_PHASE_ADVANCED`]. Size buckets
    /// are not rebuilt: an application whose size accounting reads the phase
    /// needs [`Self::rebucket_app`] (the prover shard has none). Returns how
    /// many leaves the phase held.
    pub fn wipe_shard_phase(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        expected: [u8; 32],
    ) -> Result<usize> {
        self.wipe_shard_phase_inner(shard_id, phase_idx, expected, false, false)
    }

    /// [`Self::wipe_shard_phase`] as part of a pull of the GLOBAL prover
    /// tree: the same commit lists the tree as partly pulled
    /// ([`Self::prover_tree_unfinished`]).
    pub fn wipe_pulled_prover_phase(&self, phase_idx: usize, expected: [u8; 32]) -> Result<usize> {
        self.wipe_shard_phase_inner(&[0xff; 32], phase_idx, expected, false, true)
    }

    /// Resume an empty phase wipe only while its durable scope is active.
    /// Unfenced empty and placeholder phases remain unchanged.
    pub fn resume_empty_shard_phase_wipe(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        expected: [u8; 32],
    ) -> Result<usize> {
        if expected != [0; 32] && expected != *b"SPARSE_MERKLE_PLACEHOLDER_HASH__" {
            return Err(QuilError::InvalidArgument(
                "a phase wipe resume needs an empty phase".into(),
            ));
        }
        self.wipe_shard_phase_inner(shard_id, phase_idx, expected, true, false)
    }

    fn wipe_shard_phase_inner(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        expected: [u8; 32],
        only_if_installing: bool,
        install: bool,
    ) -> Result<usize> {
        let app: [u8; 32] = shard_id
            .try_into()
            .map_err(|_| QuilError::InvalidArgument("a phase wipe needs a 32-byte shard".into()))?;
        if phase_idx >= PHASES.len() {
            return Err(QuilError::InvalidArgument(
                "invalid forest phase scope".into(),
            ));
        }
        let shard = ShardKey {
            l1: crate::addressing::get_bloom_filter_indices(&app, 256, 3),
            l2: app,
        };
        let coin_scope = [b"wipe/".as_slice(), shard_id, &[phase_idx as u8]].concat();
        let installing = || match self.store.is_coin_changes_installing(&coin_scope) {
            Ok(active) => active,
            Err(error) => {
                tracing::warn!(
                    shard = %hex::encode(shard_id),
                    phase_idx,
                    %error,
                    "cannot query optional Coin phase wipe recovery; keeping its state unchanged"
                );
                false
            }
        };
        if only_if_installing && !installing() {
            return Ok(0);
        }
        let _forest_guard = self.forest_write_lock.lock().unwrap();
        let _guard = self.commit_lock.lock().unwrap();
        // A concurrent wipe can finish while we wait for the locks.
        let resuming = only_if_installing && installing();
        if only_if_installing && !resuming {
            return Ok(0);
        }
        if self
            .pending
            .read()
            .unwrap()
            .iter()
            .any(|((key, _), values)| key.l2 == app && !values.is_empty())
            || self
                .pending_blobs
                .read()
                .unwrap()
                .iter()
                .any(|((key, _), values)| key.l2 == app && !values.is_empty())
        {
            return Err(QuilError::ExecutionUnavailable(format!(
                "{SYNC_PHASE_ADVANCED}: mutations of the shard are staged before its wipe; retry"
            )));
        }
        let forest = self.forest.read().unwrap();
        let root = self.read_shard_phase_root_checked(&forest, &app, phase_idx)?;
        if root != expected {
            return Err(QuilError::ExecutionUnavailable(format!(
                "{SYNC_PHASE_ADVANCED} before its wipe; retry"
            )));
        }
        if root == [0; 32] {
            if resuming || installing() {
                // A reset can succeed before its root-index cleanup fails.
                // Finish both before declaring this exact wipe complete.
                self.finish_phase_wipe(&forest, &app, phase_idx)?;
                self.store.set_coin_changes_installing(&coin_scope, false)?;
            }
            return Ok(0);
        }
        // A migrated tree has no head marker; its root reads at the forest version.
        let head = self
            .resolve_phase_version_checked(&forest, &app, phase_idx)?
            .unwrap_or_else(|| self.forest_version.load(Ordering::SeqCst));
        let txn = self.store.new_transaction(false)?;
        let leaves = self.stage_phase_wipe(&forest, txn.as_ref(), &shard, phase_idx, head)?;
        if install {
            let listed: [(usize, &[bool], bool); 1] =
                [(usize::from(SYNC_INSTALL_SCOPE), &[], true)];
            mark_sync_scopes(txn.as_ref(), shard_id, &listed)?;
        }
        self.store.set_coin_changes_installing(&coin_scope, true)?;
        txn.commit()?;
        self.invalidate_local_observer_after_sync(&app, phase_idx);
        self.finish_phase_wipe(&forest, &app, phase_idx)?;
        self.store.set_coin_changes_installing(&coin_scope, false)?;
        Ok(leaves)
    }

    /// Stage into `txn` the deletion of every blob version of the leaves the
    /// whole phase tree of `shard` holds at `head`, for a phase
    /// [`Self::finish_phase_wipe`] empties once `txn` commits. Returns how
    /// many leaves the tree held.
    fn stage_phase_wipe(
        &self,
        forest: &Forest,
        txn: &dyn quil_types::store::Transaction,
        shard: &ShardKey,
        phase_idx: usize,
        head: u64,
    ) -> Result<usize> {
        let reader = forest.shard_phase_reader(&shard.l2, PHASES[phase_idx]);
        let nothing = Forest::in_memory().shard_phase_reader(&shard.l2, PHASES[phase_idx]);
        let (set, kind) = PHASE_STR[phase_idx];
        let (all, _) = quil_forest::diff_leaves_under_prefix(&reader, head, &nothing, 0, &[], None)
            .map_err(|e| QuilError::Internal(format!("phase wipe listing: {e}")))?;
        for (key, _) in &all {
            let mut id = shard.l2.to_vec();
            id.extend_from_slice(&key.0);
            self.store
                .delete_vertex_underlying_versions_from(txn, set, kind, shard, &id, 0)?;
        }
        Ok(all.len())
    }

    /// Reset a phase tree whose blobs [`Self::stage_phase_wipe`] deleted: it
    /// reads as never committed, and no root index entry resolves to its old
    /// versions. The caller holds the forest and commit locks.
    fn finish_phase_wipe(&self, forest: &Forest, shard_id: &[u8], phase_idx: usize) -> Result<()> {
        forest
            .reset_shard_phase_tree(shard_id, PHASES[phase_idx])
            .map_err(|e| QuilError::Internal(format!("phase reset: {e}")))?;
        // The tree is gone even if clearing its root index fails. A stale
        // cached head would prevent the retry from recognizing the empty tree.
        self.phase_versions
            .write()
            .unwrap()
            .remove(&(shard_id.to_vec(), phase_idx));
        let (set, kind) = PHASE_STR[phase_idx];
        self.store.clear_phase_root_versions(set, kind, shard_id)?;
        Ok(())
    }

    /// Confine each application's phase trees to the kept shards in `keep`
    /// (shard filters, or an application address for all of it). A unified
    /// store's frames commit only the subtree roots of the shards it serves,
    /// so the subtrees of shards it left are dead weight. Each phase gets one
    /// commit at its next version dropping them, then their records at every
    /// version are deleted in sweeps of at most `scan_budget` node records,
    /// each under the forest and commit locks and only while the head still
    /// reaches nothing outside the kept shards, and the tree is compacted; a
    /// failed compaction stops nothing
    /// ([`ForestConfinement::compaction_failed`]). Applications without a
    /// kept shard are untouched. A later assignment syncs a dropped shard as
    /// it would on a fresh store.
    pub fn confine_forest(
        &self,
        keep: &[Vec<u8>],
        scan_budget: usize,
    ) -> Result<ForestConfinement> {
        self.confine_forest_recording(keep, scan_budget, &[], &|| true)
    }

    /// [`Self::confine_forest`], recording which of `lineages` each
    /// confinement commit drops: a lineage of the confined application that
    /// no kept scope covers loses its subtree, wholly or in part, so that
    /// commit also stages the lineage's writes and names it in
    /// [`ForestConfinement::dropped_lineages`]. The frames and cursor a store
    /// keeps for a shard claim a state its trees no longer hold; the record
    /// tells a later binding to that shard so, in the same write as the drop.
    /// A filter that does not decode is taken as covered. `proceed` is asked
    /// under the forest locks before each confinement commit and sweep
    /// batch; once it says no, the confinement stops
    /// ([`ForestConfinement::stopped`]), as when the store's binding changed
    /// to a shard `keep` does not protect. An application is left to a later
    /// pass while an install of it reaches outside the kept shards
    /// ([`ForestConfinement::installing`]): dropping what it installed would
    /// fail it at its last chunk.
    pub fn confine_forest_recording(
        &self,
        keep: &[Vec<u8>],
        scan_budget: usize,
        lineages: &[LineageRecord],
        proceed: &dyn Fn() -> bool,
    ) -> Result<ForestConfinement> {
        let mut outcome = ForestConfinement::default();
        if !self.unified_tree() || !self.forest_is_persistent() {
            return Ok(outcome);
        }
        let mut apps: BTreeMap<[u8; 32], Vec<Vec<bool>>> = BTreeMap::new();
        for filter in keep {
            let Some(app) = filter
                .get(..32)
                .and_then(|app| <[u8; 32]>::try_from(app).ok())
            else {
                continue;
            };
            let paths = apps.entry(app).or_default();
            // Both decodings of a filter stay protected where they differ.
            match (
                quil_forest::decode_shard_filter_or_root(filter, 32),
                self.canonical_bits_for_filter(filter),
            ) {
                (Some((_, decoded)), canonical) => {
                    paths.push(decoded);
                    paths.extend(canonical);
                }
                // An undecodable kept filter protects its whole application.
                (None, _) => paths.push(Vec::new()),
            }
        }
        'apps: for (app, paths) in apps {
            if paths.iter().any(|bits| bits.is_empty()) {
                continue;
            }
            // The lineages a confinement commit of this application drops.
            let uncovered: Vec<(&[u8], &[(Vec<u8>, Vec<u8>)])> = lineages
                .iter()
                .filter(|(filter, _)| {
                    filter.get(..32) == Some(&app[..]) && !self.lineage_covered(filter, &paths)
                })
                .map(|(filter, writes)| (filter.as_slice(), writes.as_slice()))
                .collect();
            {
                let _forest_guard = self.forest_write_lock.lock().unwrap();
                let _guard = self.commit_lock.lock().unwrap();
                if !proceed() {
                    outcome.stopped = true;
                    return Ok(outcome);
                }
                if let Some(installing) = self.install_outside(&app, &paths) {
                    outcome.installing = Some(installing);
                    continue 'apps;
                }
                if self
                    .pending
                    .read()
                    .unwrap()
                    .iter()
                    .any(|((key, _), values)| key.l2 == app && !values.is_empty())
                    || self
                        .pending_blobs
                        .read()
                        .unwrap()
                        .iter()
                        .any(|((key, _), values)| key.l2 == app && !values.is_empty())
                {
                    return Err(QuilError::ExecutionUnavailable(
                        "cannot confine a forest with staged application mutations".into(),
                    ));
                }
                let forest = self.forest.read().unwrap();
                let txn = self.store.new_transaction(false)?;
                let mut staged = Vec::new();
                for phase_idx in 0..4 {
                    let Some(head) =
                        self.resolve_phase_version_checked(&forest, &app, phase_idx)?
                    else {
                        continue;
                    };
                    let version = head.checked_add(1).ok_or_else(|| {
                        QuilError::Internal("confinement version overflow".into())
                    })?;
                    let Some((_, puts)) = forest
                        .stage_scope_confinement(&app, PHASES[phase_idx], head, version, &paths)
                        .map_err(|e| {
                            QuilError::Internal(format!("confine phase {phase_idx}: {e}"))
                        })?
                    else {
                        continue;
                    };
                    for (key, value) in &puts {
                        txn.set(key, value)?;
                    }
                    if let Some((key, value)) =
                        forest.head_version_put(&app, PHASES[phase_idx], version)
                    {
                        txn.set(&key, &value)?;
                    }
                    txn.set(&confinement_sweep_key(&app, phase_idx), &[1])?;
                    staged.push((phase_idx, version));
                }
                let mut dropped = Vec::new();
                if !staged.is_empty() {
                    for (filter, writes) in &uncovered {
                        for (key, value) in *writes {
                            txn.set(key, value)?;
                        }
                        dropped.push(filter.to_vec());
                    }
                }
                if staged.is_empty() {
                    txn.abort()?;
                } else {
                    self.store
                        .invalidate_coin_changes_in_transaction(txn.as_ref())?;
                    txn.commit()?;
                    outcome.dropped_lineages.extend(dropped);
                    for (phase_idx, version) in &staged {
                        self.phase_versions
                            .write()
                            .unwrap()
                            .insert((app.to_vec(), *phase_idx), *version);
                    }
                    outcome.commits += staged.len();
                    drop(forest);
                    self.rebucket_app_locked(&app)?;
                }
            }
            // A sweep the confinement commit recorded, possibly left unfinished
            // by an earlier pass, until it completes.
            for phase_idx in 0..4 {
                let marker = confinement_sweep_key(&app, phase_idx);
                let txn = self.store.new_transaction(false)?;
                let pending = txn.get(&marker)?.is_some();
                txn.abort()?;
                if !pending {
                    continue;
                }
                let mut cursor = None;
                loop {
                    let _forest_guard = self.forest_write_lock.lock().unwrap();
                    let _guard = self.commit_lock.lock().unwrap();
                    if !proceed() {
                        outcome.stopped = true;
                        return Ok(outcome);
                    }
                    // The marker has a later pass sweep the rest.
                    if let Some(installing) = self.install_outside(&app, &paths) {
                        outcome.installing = Some(installing);
                        continue 'apps;
                    }
                    let forest = self.forest.read().unwrap();
                    let Some(head) =
                        self.resolve_phase_version_checked(&forest, &app, phase_idx)?
                    else {
                        break;
                    };
                    let deletion = forest
                        .delete_outside_scope(
                            &app,
                            PHASES[phase_idx],
                            head,
                            &paths,
                            cursor,
                            scan_budget,
                        )
                        .map_err(|e| {
                            QuilError::ExecutionUnavailable(format!(
                                "confine phase {phase_idx} records: {e}"
                            ))
                        })?;
                    outcome.nodes += deletion.nodes;
                    outcome.retained_nodes += deletion.retained;
                    outcome.stale_records += deletion.stale_records;
                    outcome.key_ranges += deletion.key_ranges;
                    cursor = deletion.cursor;
                    if cursor.is_none() {
                        break;
                    }
                }
                let compacted = self
                    .forest
                    .read()
                    .unwrap()
                    .compact_shard_phase(&app, PHASES[phase_idx]);
                if let Err(e) = compacted {
                    // The records are deleted: only their space is left, and
                    // the marker has a later pass compact again.
                    outcome
                        .compaction_failed
                        .get_or_insert_with(|| format!("compact phase {phase_idx} records: {e}"));
                    continue;
                }
                let txn = self.store.new_transaction(false)?;
                txn.delete(&marker)?;
                txn.commit()?;
            }
        }
        Ok(outcome)
    }

    /// Whether a kept scope (canonical bit paths in `paths`) covers the whole
    /// subtree of shard `filter`: in either of its decodings, as kept filters
    /// are protected. One that does not decode counts as covered.
    fn lineage_covered(&self, filter: &[u8], paths: &[Vec<bool>]) -> bool {
        let inside = |bits: &[bool]| {
            paths
                .iter()
                .any(|kept| bits.len() >= kept.len() && bits[..kept.len()] == kept[..])
        };
        match (
            quil_forest::decode_shard_filter_or_root(filter, 32),
            self.canonical_bits_for_filter(filter),
        ) {
            (Some((_, decoded)), canonical) => {
                inside(&decoded) || canonical.is_some_and(|bits| inside(&bits))
            }
            (None, _) => true,
        }
    }

    /// The persistent store under the forest, for reads of keyspaces this
    /// CRDT does not own (the frame cursors and records of the stores sharing
    /// it); `None` for an in-memory forest.
    pub fn forest_store(&self) -> Option<quil_forest::CoordinatedDb> {
        self.forest.read().unwrap().db().cloned()
    }

    /// Forest-sync CLIENT: pull one shard/phase tree from a remote `source` (at
    /// `source_version`) via the efficient Merkle diff and apply the differing
    /// leaves into this CRDT's forest at a fresh, COORDINATED version (so it
    /// doesn't collide with live `commit_inner` versions). Returns the new root
    /// for the caller to verify against the trusted target.
    ///
    /// The diff walk (remote reads) runs LOCK-FREE — it takes neither
    /// `forest_write_lock` nor `commit_lock`. JMT reads are version-exact, so the
    /// diff stays consistent even if the materializer advances the tree mid-walk;
    /// only the apply takes the locks (forest_write_lock THEN commit_lock, the
    /// same order the materializer uses). Because the diff is lock-free, the
    /// version it read (`v_t`) is revalidated under the write lock before the
    /// apply: if a commit advanced this phase in between, the diff's leaves are
    /// stale and the apply is aborted for the caller to retry — so an expensive
    /// full-tree diff can never block the global-frame materializer.
    pub fn sync_shard_phase_from<S: quil_forest::BatchTreeReader>(
        &self,
        source: &S,
        source_version: u64,
        shard_id: &[u8],
        phase_idx: usize,
    ) -> Result<([u8; 32], u64, Vec<([u8; 32], Vec<u8>)>)> {
        if phase_idx >= 4 {
            return Err(QuilError::InvalidArgument("phase_idx >= 4".into()));
        }
        // Lock-free diff (no forest_write_lock, no commit_lock). Capture the
        // version it read (`v_t_opt`) so we can revalidate it under the write lock
        // before applying.
        let (v_t_opt, leaves) = {
            let forest = self.forest.read().unwrap();
            let v_t_opt = self.resolve_phase_version_checked(&forest, shard_id, phase_idx)?;
            let target = forest.shard_phase_reader(shard_id, PHASES[phase_idx]);
            let leaves =
                quil_forest::diff_leaves(source, source_version, &target, v_t_opt.unwrap_or(0))
                    .map_err(|e| QuilError::Internal(format!("diff_leaves: {e}")))?;
            (v_t_opt, leaves)
        };
        // The changed leaves as `(key_hash, leaf_value)` pairs. Under the
        // per-vertex-subtree model the raw-key `key_hash` IS the vertex's 32-byte
        // DATA address (no hashing, no preimage), and `leaf_value` is its
        // committed `commitment ‖ size` — the caller derives `vertex_id =
        // app ‖ key_hash` directly and verifies each fetched blob against
        // `leaf_value` (a peer cannot serve data not matching the commitment).
        let changed: Vec<([u8; 32], Vec<u8>)> =
            leaves.iter().map(|(k, v)| (k.0, v.clone())).collect();
        // Take the forest-write lock ONLY around the apply — the diff above ran
        // lock-free, so an O(tree) diff no longer starves the global-frame
        // materializer (which holds `forest_write_lock` across its whole
        // verify+apply). Lock order matches the materializer: forest_write_lock
        // BEFORE commit_lock.
        let _forest_guard = self.forest_write_lock.lock().unwrap();
        let _guard = self.commit_lock.lock().unwrap();
        let forest = self.forest.read().unwrap();
        // Revalidate the version the lock-free diff read against. If a commit
        // advanced this phase between the diff and here, `leaves` is stale
        // (computed against `v_t_opt`) and applying it would build a divergent
        // version — abort so the caller re-diffs against the new head. (Under the
        // old whole-sync forest lock this couldn't happen; the diff is now
        // lock-free, so the guard moves here.)
        let cur_opt = self.resolve_phase_version_checked(&forest, shard_id, phase_idx)?;
        if cur_opt != v_t_opt {
            return Err(QuilError::Internal(format!(
                "sync phase {phase_idx} advanced {v_t_opt:?}→{cur_opt:?} during diff — retry"
            )));
        }
        // Per-tree contiguous version (JMT builds on `version - 1`), same as
        // `commit_one_shard_phase`.
        let ver = cur_opt.map(|v| v + 1).unwrap_or(0);
        let (root, puts) = forest
            .apply_synced_shard_phase(shard_id, PHASES[phase_idx], ver, leaves)
            .map_err(|e| QuilError::Internal(format!("apply synced shard: {e}")))?;
        let txn = self.store.new_transaction(false)?;
        for (k, v) in puts {
            txn.set(&k, &v)?;
        }
        if let Some((hk, hv)) = forest.head_version_put(shard_id, PHASES[phase_idx], ver) {
            txn.set(&hk, &hv)?;
        }
        txn.commit()?;
        self.phase_versions
            .write()
            .unwrap()
            .insert((shard_id.to_vec(), phase_idx), ver);
        // Return `ver` so the caller can persist the fetched vertex blobs at the
        // SAME version the tree was applied at (see `save_synced_blob`), keeping
        // the blob keyspace consistent with the forest it was synced against.
        Ok((root, ver, changed))
    }

    /// UNIFIED shard-prover subtree-range sync: pull ONLY the leaves under
    /// `bit_path` (this prover's shard prefix) from `source`'s app tree and apply
    /// them to the LOCAL app tree (keyed by `app`), returning the local SUBTREE
    /// root — the shard commitment. `anchor` names either the whole app root or
    /// the covered subtree root; the source is authenticated against it
    /// (so a peer can't serve a fake subtree), and the applied local subtree root
    /// is verified to equal the authenticated source subtree root. A shard prover
    /// thus stores only its subtree yet holds a commitment that composes to the
    /// global app root — never pulling the whole app. Empty `bit_path` ==
    /// [`sync_shard_phase_from`] over the whole app tree.
    pub fn sync_shard_subtree_phase_from<S: quil_forest::BatchTreeReader>(
        &self,
        source: &S,
        source_version: u64,
        app: &[u8],
        phase_idx: usize,
        bit_path: &[bool],
        anchor: Option<quil_forest::SubtreeSyncAnchor>,
    ) -> Result<([u8; 32], u64, Vec<([u8; 32], Vec<u8>)>)> {
        if phase_idx >= 4 {
            return Err(QuilError::InvalidArgument("phase_idx >= 4".into()));
        }
        // Lock-free subtree diff + authenticated source subtree root.
        let (v_t_opt, leaves, src_subtree_root) = {
            let forest = self.forest.read().unwrap();
            let v_t_opt = self.resolve_phase_version_checked(&forest, app, phase_idx)?;
            let target = forest.shard_phase_reader(app, PHASES[phase_idx]);
            let (leaves, src_root) = quil_forest::diff_leaves_under_prefix(
                source,
                source_version,
                &target,
                v_t_opt.unwrap_or(0),
                bit_path,
                anchor,
            )
            .map_err(|e| QuilError::Internal(format!("diff_leaves_under_prefix: {e}")))?;
            (v_t_opt, leaves, src_root)
        };
        let changed: Vec<([u8; 32], Vec<u8>)> =
            leaves.iter().map(|(k, v)| (k.0, v.clone())).collect();

        // Nothing to pull — already synced. Return the current local subtree root
        // without bumping the tree version.
        if changed.is_empty() {
            let forest = self.forest.read().unwrap();
            let ver = v_t_opt.unwrap_or(0);
            // As in `finish_phase_sync`.
            let local = Self::subtree_root_or_absent(&forest, app, phase_idx, v_t_opt, bit_path)
                .map_err(|e| QuilError::Internal(format!("app_subtree_root: {e}")))?;
            if anchor.is_some() && local != src_subtree_root {
                return Err(QuilError::Internal(
                    "local subtree root != authenticated source subtree root (no-op path)".into(),
                ));
            }
            return Ok((local, ver, changed));
        }

        let _forest_guard = self.forest_write_lock.lock().unwrap();
        let _guard = self.commit_lock.lock().unwrap();
        let forest = self.forest.read().unwrap();
        let cur_opt = self.resolve_phase_version_checked(&forest, app, phase_idx)?;
        if cur_opt != v_t_opt {
            return Err(QuilError::Internal(format!(
                "sync subtree phase {phase_idx} advanced {v_t_opt:?}→{cur_opt:?} during diff — retry"
            )));
        }
        let ver = cur_opt.map(|v| v + 1).unwrap_or(0);
        let (local, puts) = forest
            .apply_synced_subtree_phase(
                app,
                PHASES[phase_idx],
                ver,
                leaves,
                bit_path,
                src_subtree_root,
            )
            .map_err(|e| {
                sync_step_error(
                    e,
                    SyncStep {
                        step: "apply synced subtree",
                        shard: app,
                        phase: phase_idx,
                        bit_path_bits: bit_path.len(),
                        base_version: cur_opt,
                        staged_version: ver,
                        chunk: 0,
                        chunk_leaves: changed.len(),
                        planned_leaves: changed.len(),
                        rebases: 0,
                    },
                )
            })?;
        let txn = self.store.new_transaction(false)?;
        for (k, v) in puts {
            txn.set(&k, &v)?;
        }
        if let Some((hk, hv)) = forest.head_version_put(app, PHASES[phase_idx], ver) {
            txn.set(&hk, &hv)?;
        }
        txn.commit()?;
        self.phase_versions
            .write()
            .unwrap()
            .insert((app.to_vec(), phase_idx), ver);

        // The staged tree was checked against the source BEFORE the write.
        Ok((local, ver, changed))
    }

    /// The canonical bit-path of one shard `prefix` within an app's COMPLETE
    /// prefix set — the input to unified subtree-range sync
    /// ([`sync_shard_subtree_phase_from`](Self::sync_shard_subtree_phase_from))
    /// and [`Forest::app_subtree_root`]. Falls back to an isolated
    /// [`quil_forest::prefix_to_bits`] (6-bit levels) for a prefix not in the
    /// declared set.
    pub fn canonical_bits_for_prefix(&self, app: &[u8; 32], prefix: &[u32]) -> Vec<bool> {
        let prefixes = self.app_prefixes(app);
        let bit_paths = self.shard_bit_paths(app);
        prefixes
            .iter()
            .position(|p| p == prefix)
            .map(|i| bit_paths[i].clone())
            .unwrap_or_else(|| {
                quil_forest::shard_bit_path_from_prefix(prefix)
                    .unwrap_or_else(|| quil_forest::prefix_to_bits(prefix, 6))
            })
    }

    /// Decode the wire filter before interpreting its prefix. A deep filter's
    /// length and packed path bytes are not legacy six-bit shard indices.
    pub fn canonical_bits_for_filter(&self, filter: &[u8]) -> Option<Vec<bool>> {
        let (app, bits) = quil_forest::decode_shard_filter_or_root(filter, 32)?;
        if filter.len() == 33 {
            let app: [u8; 32] = app.try_into().ok()?;
            Some(self.canonical_bits_for_prefix(&app, &[filter[32] as u32]))
        } else {
            Some(bits)
        }
    }

    /// Leaf count under a `bit_path` in the unified app tree (see
    /// [`quil_forest::Forest::app_subtree_leaf_count_checked`]). A legacy
    /// tree, an unknown phase, a failed read (of the head version or of a
    /// node) or a part the store lost is `None` (unknown) rather than zero.
    /// An absent tree or subtree is zero.
    pub fn unified_subtree_leaf_count_checked(
        &self,
        set_type: &str,
        phase_type: &str,
        app: &[u8],
        bit_path: &[bool],
    ) -> Option<u64> {
        if !self.unified_tree() {
            return None;
        }
        let phase_idx = match (set_type, phase_type) {
            ("vertex", "adds") => 0,
            ("vertex", "removes") => 1,
            ("hyperedge", "adds") => 2,
            ("hyperedge", "removes") => 3,
            _ => return None,
        };
        let forest = self.forest.read().unwrap();
        let head = self
            .resolve_phase_version_checked(&forest, app, phase_idx)
            .ok()?;
        // A migrated tree at version 0 has no head marker.
        forest
            .app_subtree_leaf_count_checked(app, PHASES[phase_idx], head.unwrap_or(0), bit_path)
            .ok()?
            .or_else(|| Self::tree_is_empty(&forest, app, phase_idx, head).then_some(0))
    }

    /// Whether this store holds committed state of `app` under `bit_path`: a
    /// leaf in any phase, or the part of one a download has installed so far.
    /// Read from the trees this CRDT commits `app` to: its one tree, which a
    /// store past the unified cutover has before the flag is set again, and
    /// while the flag is off its per-shard trees too, whatever `bit_path`. A
    /// part that cannot be read is an error, never an empty subtree.
    pub fn holds_committed_app_state(&self, app: &[u8; 32], bit_path: &[bool]) -> Result<bool> {
        if self.sync_incomplete(app, bit_path)? {
            return Ok(true);
        }
        let mut trees = vec![(app.to_vec(), bit_path)];
        if !self.unified_tree() {
            let prefixes = self.app_prefixes(app);
            let split = prefixes.iter().filter(|prefix| !prefix.is_empty());
            trees.extend(split.map(|p| (Forest::addr_path_shard_id(app, p), &[][..])));
        }
        let forest = self.forest.read().unwrap();
        for (tree, bits) in trees {
            for (phase_idx, phase) in PHASES.iter().enumerate() {
                let head = self.resolve_phase_version_checked(&forest, &tree, phase_idx)?;
                // A migrated tree at version 0 has no head marker.
                let leaves = forest
                    .app_subtree_leaf_count_checked(&tree, *phase, head.unwrap_or(0), bits)
                    .map_err(|e| QuilError::ExecutionUnavailable(format!("count leaves: {e}")))?;
                match leaves {
                    Some(0) => {}
                    Some(_) => return Ok(true),
                    None if Self::tree_is_empty(&forest, &tree, phase_idx, head) => {}
                    None => {
                        return Err(QuilError::ExecutionUnavailable(
                            "the store lost the root of a committed tree".into(),
                        ))
                    }
                }
            }
        }
        Ok(false)
    }

    /// DEEP-BIFURCATION split PROPOSAL: compute a shard's MEANINGFUL
    /// split children as bit-path shard filters. Runs
    /// [`Forest::first_split_bifurcation`] on the app tree from the shard's
    /// `shard_bits` — descending past any uniform run to the shallowest bit where
    /// the data divides — and encodes each child bit-path via
    /// [`quil_forest::encode_shard_bit_path`]. `None` when the shard is
    /// unsplittable (<2 leaves, or no branch within `max_extra_bits`) — the
    /// caller then proposes nothing (the empty-split guard: not
    /// a one-sided cut but a real bifurcation) — or when the descent would pass
    /// an empty side that `reachable` says outputs can still land in (it would
    /// become a spine with no committee), or when the tree could not be read
    /// whole. Only meaningful under unified (the
    /// app tree is the data source); returns `None` otherwise.
    pub fn propose_split_children(
        &self,
        set_type: &str,
        phase_type: &str,
        app: &[u8],
        shard_bits: &[bool],
        max_extra_bits: usize,
        reachable: &dyn Fn(&[bool]) -> bool,
    ) -> Option<Vec<Vec<u8>>> {
        if !self.unified_tree() {
            return None;
        }
        let phase_idx = match (set_type, phase_type) {
            ("vertex", "adds") => 0,
            ("vertex", "removes") => 1,
            ("hyperedge", "adds") => 2,
            ("hyperedge", "removes") => 3,
            _ => return None,
        };
        let forest = self.forest.read().unwrap();
        let head = self.resolve_phase_version_checked(&forest, app, phase_idx);
        let resolved = head.as_ref().ok().copied().flatten();
        // Fall back to the global forest version — NOT 0 — exactly like
        // `read_shard_phase_root_checked`. The unified app tree's version is often not
        // tracked under the app-address key (no phase_versions entry / head
        // marker), so `resolve` returns None; reading at version 0 sees an EMPTY
        // tree (leaf_count 0 → empty-split guard → NO split ever proposed), while
        // the forest version reads the real committed state.
        let ver = resolved.unwrap_or_else(|| self.forest_version.load(Ordering::SeqCst));
        let parent_leaves = forest
            .app_subtree_leaf_count_checked(app, PHASES[phase_idx], ver, shard_bits)
            .ok()
            .flatten();
        // DIAGNOSTIC: whole-tree leaf count at `ver` (empty bit-path) distinguishes
        // a VERSION problem (no whole_tree ⇒ the store holds no whole app tree at
        // `ver`, or cannot read it) from a BIT-PATH problem (whole_tree>0 but
        // parent_leaves==0 ⇒ data present but not under `shard_bits`). Plus the
        // persisted head version for the app-address key and the raw forest_version.
        let whole_tree_leaves = forest
            .app_subtree_leaf_count_checked(app, PHASES[phase_idx], ver, &[])
            .ok()
            .flatten();
        let head_ver_app = forest
            .read_head_version(app, PHASES[phase_idx])
            .ok()
            .flatten();
        let forest_ver = self.forest_version.load(Ordering::SeqCst);
        let bifurcation = head.map_err(|error| error.to_string()).and_then(|_| {
            forest
                .first_split_bifurcation(
                    app,
                    PHASES[phase_idx],
                    ver,
                    shard_bits,
                    max_extra_bits,
                    reachable,
                )
                .map_err(|error| error.to_string())
        });
        let (children_bits, withheld, unreadable) = match bifurcation {
            Ok(quil_forest::SplitBifurcation::Children(children)) => (Some(children), None, None),
            Ok(quil_forest::SplitBifurcation::Withheld(side)) => (None, Some(side), None),
            Ok(quil_forest::SplitBifurcation::Unsplittable) => (None, None, None),
            Err(error) => (None, None, Some(error)),
        };
        // Split-proposer diagnostic: pins WHY an over-crowded shard does / doesn't
        // produce children. `resolved_version=None` ⇒ version fell back to 0 (an
        // empty read → leaf_count 0 → no split; the read_shard_phase_root_checked path
        // instead falls back to forest_version); `parent_leaves<2` ⇒ empty-split
        // guard fired; `children=0` with parent_leaves≥2 ⇒ data too clustered to
        // bifurcate within the bit budget, or `withheld_empty_side` names the
        // empty side outputs can still reach (the split waits for data there);
        // `unreadable` names a node the store lost, or its unreadable head (no
        // split until it is back).
        tracing::info!(
            app = hex::encode(app),
            shard_bits_len = shard_bits.len(),
            phase_idx,
            resolved_version = ?resolved,
            used_version = ver,
            forest_version = forest_ver,
            head_ver_app = ?head_ver_app,
            parent_leaves = ?parent_leaves,
            whole_tree_leaves = ?whole_tree_leaves,
            children = children_bits.as_ref().map(|c| c.len()).unwrap_or(0),
            withheld_empty_side = %withheld
                .as_ref()
                .map(|side| side.iter().map(|b| if *b { '1' } else { '0' }).collect::<String>())
                .unwrap_or_default(),
            unreadable = %unreadable.unwrap_or_default(),
            "split-proposer: bifurcation probe"
        );
        Some(
            children_bits?
                .iter()
                .map(|b| quil_forest::encode_shard_bit_path(app, b))
                .collect(),
        )
    }

    /// The address-path sub-shards of an app: `(shard_id, prefix_bits)` for each
    /// (a single `(app, [])` for a single-shard app; 64 for QUIL). A sync client
    /// enumerates these to fetch each sub-shard's head and verify the set.
    pub fn app_sub_shards(&self, app: &[u8; 32]) -> Vec<(Vec<u8>, Vec<bool>)> {
        let prefixes = self.app_prefixes(app);
        let bit_paths = self.shard_bit_paths(app);
        prefixes
            .into_iter()
            .zip(bit_paths)
            .map(|(p, bits)| (Forest::addr_path_shard_id(app, &p), bits))
            .collect()
    }

    /// Whether a split app's sub-shard roots aggregate to `expected_app_root`
    /// (the model-B binding, [`app_root_from_shard_paths`]). The sync client
    /// calls this over the COMPLETE sub-shard set (absent sub-shards contribute
    /// the empty root `[0; 32]`, matching `commit_inner`) to authenticate every
    /// sub-shard root against the trusted app root in one shot.
    pub fn app_root_matches(
        &self,
        sub_roots: &[(Vec<bool>, [u8; 32])],
        expected_app_root: &[u8],
    ) -> bool {
        app_root_from_shard_paths(sub_roots).as_slice() == expected_app_root
    }

    /// Forest-sync SERVER: the raw l3 key a `key_hash` was committed from
    /// (`vertex_id ‖ field_key`) — lets the client map a diff's changed leaves
    /// to the vertices whose blobs it must fetch.
    pub fn serve_forest_preimage(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        key_hash: [u8; 32],
    ) -> Option<Vec<u8>> {
        if phase_idx >= 4 {
            return None;
        }
        self.forest
            .read()
            .unwrap()
            .get_preimage(shard_id, PHASES[phase_idx], key_hash)
            .ok()
            .flatten()
    }

    /// Forest-sync SERVER: the committed blob of a vertex (the readable data the
    /// client stores). `shard` is the app ShardKey the blob is keyed under.
    pub fn serve_vertex_blob(
        &self,
        shard: &ShardKey,
        phase_idx: usize,
        id: &[u8],
        version: Option<u64>,
    ) -> Option<Vec<u8>> {
        if phase_idx >= 4 {
            return None;
        }
        let Some(version) = version else {
            return self
                .read_blob(shard, phase_idx, id)
                .filter(|b| !b.is_empty());
        };
        let (set, phase) = PHASE_STR[phase_idx];
        self.store
            .load_vertex_underlying_at(set, phase, shard, id, version)
            .ok()
            .flatten()
            .filter(|b| !b.is_empty())
    }

    /// Sync CLIENT read: the staged-or-committed blob for `(shard, phase, id)`,
    /// so `forest_sync::fetch_changed_blobs` can skip re-fetching a vertex it
    /// already holds (and verify a fetched blob against what it committed).
    pub fn peek_synced_blob(
        &self,
        shard: &ShardKey,
        phase_idx: usize,
        id: &[u8],
    ) -> Option<Vec<u8>> {
        if phase_idx >= 4 {
            return None;
        }
        self.read_blob(shard, phase_idx, id)
    }

    /// Sync-by-hash SERVER: translate an authenticated tree `root` to THIS
    /// node's local `(version, global_frame)` for a `(shard_id, phase)` tree.
    /// `None` ⇒ never committed here (behind) or pruned past it.
    pub fn resolve_root(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        root: [u8; 32],
    ) -> Option<(u64, u64)> {
        self.resolve_root_checked(shard_id, phase_idx, root)
            .ok()
            .flatten()
    }

    /// [`Self::resolve_root`], where a failed read is an error instead of a
    /// root this node does not hold.
    fn resolve_root_checked(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        root: [u8; 32],
    ) -> Result<Option<(u64, u64)>> {
        if phase_idx >= 4 {
            return Ok(None);
        }
        // An index entry that cannot be read leaves the search below to answer.
        let indexed = self.indexed_root_version_checked(shard_id, phase_idx, &root);
        if matches!(indexed, Ok(Some(_))) || !self.unified_tree() || shard_id.len() <= 32 {
            return indexed;
        }
        // Unified shard headers name a SUBTREE of the app tree. The app's
        // root->version index cannot resolve that commitment. Search retained
        // versions of the app, newest first, comparing only the covered subtree.
        // This also works for databases written before subtree sync was wired.
        // Bound unknown-root requests; no unauthenticated tree is returned when
        // a peer is behind or the required history has been pruned.
        //
        // The bound counts the subtree's OWN changes. It used to count the
        // app's versions, which every sub-shard's frame advances: with a dozen
        // QUIL shards producing, 720 versions were about 20 minutes, and an
        // idle shard's state before its last frame could not be served to a
        // member joining its next session (2026-10-14).
        const SUBTREE_ROOT_LOOKBACK: usize = 720;
        let Some(bits) = self.canonical_bits_for_filter(shard_id) else {
            return indexed;
        };
        let app = &shard_id[..32];
        let forest = self
            .forest
            .read()
            .map_err(|_| QuilError::ExecutionUnavailable("forest lock poisoned".into()))?;
        let Some(head) = self.resolve_phase_version_checked(&forest, app, phase_idx)? else {
            return indexed;
        };
        #[cfg(any(test, feature = "test-utils"))]
        self.shard_root_searches.fetch_add(1, Ordering::Relaxed);
        // Version is exact; a subtree lookup has no recorded global frame. Its
        // sync caller uses the certified shard header's frame, never this zero,
        // to advance its materialized cursor.
        let unread =
            |e: anyhow::Error| QuilError::ExecutionUnavailable(format!("search a shard root: {e}"));
        let found = match forest.app_subtree_version_of(
            app,
            PHASES[phase_idx],
            head,
            &bits,
            root,
            SUBTREE_ROOT_LOOKBACK,
        ) {
            // The search starts at the head, so without its root this node holds
            // no version. That answer sends a rewind to the archives.
            Err(e)
                if e.is::<quil_forest::NotHeld>()
                    && forest
                        .phase_root_lost(app, PHASES[phase_idx], head)
                        .map_err(unread)? =>
            {
                None
            }
            found => found.map_err(unread)?,
        };
        match found {
            Some(version) => Ok(Some((version, 0))),
            None => indexed,
        }
    }

    /// Whether this node retains the GLOBAL prover-shard (vertex-adds) tree at
    /// `root` — committed here or indexed after a verified sync — so a proof
    /// against it can be served.
    pub fn global_root_available(&self, root: &[u8; 32]) -> Result<bool> {
        Ok(self.indexed_root_version(&[0xff; 32], 0, root).is_some())
    }

    /// The indexed `(version, global_frame)` of `root`, only while the tree at
    /// that version still has that root. An index entry outlives its tree when
    /// a reset clears the tree without clearing the index (mainnet's prover-tree
    /// resets at 747,000, 754,000 and 759,000 ran on builds that kept it), and
    /// a rebuilt tree may reuse the version for a different root. Answering
    /// with such an entry named a version no sync could read ("missing source
    /// for the pinned header root"); the caller is told the root is
    /// unavailable instead.
    fn indexed_root_version(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        root: &[u8; 32],
    ) -> Option<(u64, u64)> {
        self.indexed_root_version_checked(shard_id, phase_idx, root)
            .ok()
            .flatten()
    }

    /// [`Self::indexed_root_version`], where an index entry or its tree's root
    /// that cannot be read is an error. A version that lacks a node on the way
    /// to the shard is one held in part, so not held: a prune that stopped left
    /// it so. If the head lacks that node too, the search in
    /// [`Self::resolve_root_checked`] fails.
    fn indexed_root_version_checked(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        root: &[u8; 32],
    ) -> Result<Option<(u64, u64)>> {
        let Some((set, phase)) = PHASE_STR.get(phase_idx) else {
            return Ok(None);
        };
        let Some((version, frame)) = self.store.get_root_version(set, phase, shard_id, root)?
        else {
            return Ok(None);
        };
        let forest = self
            .forest
            .read()
            .map_err(|_| QuilError::ExecutionUnavailable("forest lock poisoned".into()))?;
        let found = if self.unified_tree() && shard_id.len() > 32 {
            // A shard of a unified tree has no tree of its own: its entries
            // ([`Self::settle_sealed_shards`]) name versions of its application's.
            let Some(bits) = self.canonical_bits_for_filter(shard_id) else {
                return Ok(None);
            };
            forest
                .app_subtree_root(&shard_id[..32], PHASES[phase_idx], version, &bits)
                .map(Some)
        } else {
            forest.shard_phase_root(shard_id, PHASES[phase_idx], version)
        };
        let found = match found {
            Err(e) if e.is::<quil_forest::NotHeld>() => None,
            found => found
                .map_err(|e| QuilError::ExecutionUnavailable(format!("read indexed root: {e}")))?,
        };
        Ok(match found {
            Some(found) if found == *root => Some((version, frame)),
            _ => {
                tracing::debug!(
                    shard = %hex::encode(shard_id),
                    phase = phase_idx,
                    version,
                    root = %hex::encode(root),
                    "root index names a version whose tree no longer has that root; unavailable",
                );
                None
            }
        })
    }

    /// Prove one GLOBAL vertex against a retained root, using the blob from
    /// that root's exact version. Global headers bind parent state, so live
    /// blobs and live proofs cannot serve reward claims once the head advances.
    /// Serializes with commit/pruning so the blob and JMT path survive the read.
    pub fn global_vertex_membership_at_root(
        &self,
        root: &[u8; 32],
        data_address: &[u8; 32],
    ) -> Result<Option<quil_forest::VertexMembershipProof>> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("historical proof commit lock poisoned".into())
        })?;
        let Some((version, vertex, blob)) = self.global_vertex_blob_at_root(root, data_address)?
        else {
            return Ok(None);
        };
        self.prove_global_vertex(root, version, &vertex, &blob)
            .map(Some)
    }

    /// The serving read of GLOBAL vertex proofs: one committed view
    /// ([`Self::committed_global_view`]) and proofs built without the commit
    /// lock ([`ServedGlobalReads`]).
    pub fn served_global_reads(&self) -> Result<ServedGlobalReads<'_>> {
        Ok(ServedGlobalReads {
            crdt: self,
            view: self.committed_global_view()?,
        })
    }

    /// The membership proof of a GLOBAL vertex read at `version`, checked
    /// against `root`. JMT nodes of a version never change; only retention
    /// pruning removes them, which the check turns into
    /// `ExecutionUnavailable`.
    fn prove_global_vertex(
        &self,
        root: &[u8; 32],
        version: u64,
        vertex: &[u8],
        blob: &[u8],
    ) -> Result<quil_forest::VertexMembershipProof> {
        let forest = self.forest.read().unwrap();
        let proof = forest
            .build_vertex_membership_proof(&[0xff; 32], PHASES[0], version, vertex, blob)
            .map_err(|e| {
                QuilError::ExecutionUnavailable(format!("historical global reward proof: {e}"))
            })?;
        // Also detects alternate backends that only implement latest-blob reads.
        quil_forest::verify_vertex_membership(root, &proof, &[]).map_err(|_| {
            QuilError::ExecutionUnavailable("historical global reward blob/root mismatch".into())
        })?;
        Ok(proof)
    }

    /// Whether a GLOBAL vertex exists at a retained root: the read of
    /// [`Self::global_vertex_membership_at_root`] without building a proof, so
    /// a caller checking several roots holds the commit lock only for two
    /// point reads each.
    pub fn global_vertex_present_at_root(
        &self,
        root: &[u8; 32],
        data_address: &[u8; 32],
    ) -> Result<bool> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("historical proof commit lock poisoned".into())
        })?;
        Ok(self
            .global_vertex_blob_at_root(root, data_address)?
            .is_some())
    }

    /// A committed view for GLOBAL vertex reads at retained roots, taken as
    /// [`Self::capture_committed_snapshot`] takes it: once any capture has
    /// returned (a node's periodic health read makes one), it waits for no
    /// commit lock holder. A GLOBAL finalization holds that lock while it
    /// executes a frame, minutes when the frame carries a large proof, and
    /// a holder changes nothing readers see until it releases.
    pub fn committed_global_view(&self) -> Result<CommittedGlobalView> {
        Ok(CommittedGlobalView(self.capture_committed_snapshot()?))
    }

    /// `(version, vertex key, blob)` of a GLOBAL vertex at a retained root. The
    /// caller holds the commit lock.
    fn global_vertex_blob_at_root(
        &self,
        root: &[u8; 32],
        data_address: &[u8; 32],
    ) -> Result<Option<GlobalVertexAt>> {
        let app = [0xff; 32];
        let (version, _) = self
            .store
            .get_root_version("vertex", "adds", &app, root)?
            .ok_or_else(|| {
                QuilError::ExecutionUnavailable("historical global reward root unavailable".into())
            })?;
        let shard = ShardKey {
            l1: [0; 3],
            l2: app,
        };
        let mut vertex = app.to_vec();
        vertex.extend_from_slice(data_address);
        let blob = self
            .store
            .load_vertex_underlying_at("vertex", "adds", &shard, &vertex, version)?;
        Ok(blob.map(|blob| (version, vertex, blob)))
    }

    /// Index the current head root of (`shard_id`, `phase_idx`) into the
    /// sync-by-hash `root → (version, frame)` map at `frame` — but ONLY if that
    /// head root still equals `expect_root` (the just-verified sync anchor).
    ///
    /// This is what lets a node that obtained a tree via SYNC/reconcile
    /// ([`crate::forest_sync`]) rather than via its own [`commit_inner`] later
    /// SERVE [`resolve_root`] for that root. `commit_inner` maintains the
    /// root→version index via [`put_root_version`], but the sync install path
    /// (`sync_shard_phase_from`) writes the tree at its coordinated version WITHOUT
    /// touching that index — so an archive that reconciled its prover tree (instead
    /// of materializing it frame-by-frame) answers `resolve_root` with a MISS for
    /// its CURRENT roots and can't be a bootstrap source, even though it holds the
    /// exact tree. Calling this after a verified phase sync closes that gap.
    ///
    /// The head-root equality guard makes it race-safe against a concurrent commit
    /// that moved the head to a different root: we index the version at which the
    /// synced root actually lives, or skip if the head no longer matches. A head
    /// without a root has nothing to serve and is skipped too.
    ///
    /// A root already indexed at that version keeps its frame if that is no
    /// later: the sync left the phase as it was, and a peer tells by the frame
    /// whether the phase changed since the state it is pinned to.
    pub fn index_synced_root(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        expect_root: &[u8],
        frame: u64,
    ) -> Result<()> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("sync root index commit lock poisoned".into())
        })?;
        if phase_idx >= 4 || expect_root.len() != 32 || frame == 0 {
            return Ok(());
        }
        let (set, phase) = PHASE_STR[phase_idx];
        let (ver, head_root) =
            self.read_phase_head_and_root(&self.forest.read().unwrap(), shard_id, phase_idx)?;
        if head_root.is_none_or(|root| root != expect_root) {
            return Ok(()); // head moved under us (concurrent commit) — don't mis-map
        }
        let Some(ver) = ver else { return Ok(()) };
        let indexed = self
            .store
            .get_root_version(set, phase, shard_id, expect_root)?;
        // Frame 0 names no frame.
        if indexed.is_some_and(|(at, since)| at == ver && (1..=frame).contains(&since)) {
            return Ok(());
        }
        let txn = self.store.new_transaction(false)?;
        self.store
            .put_root_version(txn.as_ref(), set, phase, shard_id, expect_root, ver, frame)?;
        txn.commit()?;
        Ok(())
    }

    /// The sealed shard states recorded at `record_key` as still to index
    /// ([`Self::settle_sealed_shards`]). `None` when its bytes do not decode:
    /// the next settling write removes and reports them.
    pub fn owed_sealed_shards(&self, record_key: &[u8]) -> Result<Option<Vec<SealedShard>>> {
        let txn = self.store.new_transaction(true)?;
        let read = txn.get(record_key);
        txn.abort()?;
        Ok(crate::sealed_shards::decode(&read?.unwrap_or_default()))
    }

    /// Settle sealed shard states in one store batch: index each of `applied`,
    /// whose sealed frame this node has applied, add `owed` to the record at
    /// `record_key`, and take `applied` and `ended` out of it. An applied shard
    /// whose state cannot be read is recorded instead, and the others are
    /// settled. Past `bound` shards the oldest leave the record, and a record
    /// that does not decode is removed: either costs lookups, never state.
    ///
    /// Indexing records the retained version at which the shard of a unified
    /// tree had each root, so [`Self::resolve_root`] finds that state however
    /// often the subtree changes afterwards: its own search looks back over a
    /// bounded number of changes, and after a split every frame of either half
    /// changes the parent's subtree. An entry is a hint: a lookup checks the
    /// tree at that version, so once the version is gone the root is
    /// unavailable, never another tree. It records frame 0, as a searched root
    /// does. An empty phase has nothing to serve, and a whole application's
    /// roots are indexed by its commits.
    pub fn settle_sealed_shards(
        &self,
        record_key: &[u8],
        bound: usize,
        owed: &[SealedShard],
        applied: &[SealedShard],
        ended: &[SealedShard],
    ) -> Result<SettledShards> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("shard root index commit lock poisoned".into())
        })?;
        let txn = self.store.new_transaction(false)?;
        let bytes = txn.get(record_key)?.unwrap_or_default();
        let recorded = crate::sealed_shards::decode(&bytes);
        let malformed = recorded.is_none();
        let recorded = recorded.unwrap_or_default();
        let resolved: Vec<_> = applied
            .iter()
            .map(|shard| self.resolve_shard_roots(&shard.filter, &shard.roots))
            .collect();
        let (mut done, mut unread) = (Vec::new(), Vec::new());
        for (shard, resolved) in applied.iter().zip(&resolved) {
            if resolved.is_ok() {
                done.push(shard);
            } else {
                unread.push(shard);
            }
        }
        let mut left = recorded.clone();
        left.retain(|shard| {
            !done.iter().any(|done| done.same_seal(shard))
                && !ended.iter().any(|ended| ended.same_seal(shard))
        });
        for shard in owed.iter().chain(unread) {
            if !left.iter().any(|known| known.same_seal(shard)) {
                left.push(shard.clone());
            }
        }
        let over = left.len().saturating_sub(bound);
        let dropped = left.drain(..over).collect();
        let mut writing = malformed || left != recorded;
        if writing && left.is_empty() {
            txn.delete(record_key)?;
        } else if writing {
            txn.set(record_key, &crate::sealed_shards::encode(&left))?;
        }
        let mut indexed = Vec::new();
        for (shard, resolved) in applied.iter().zip(resolved) {
            let ResolvedShardRoots { entries, missing } = match resolved {
                Ok(resolved) => resolved,
                Err(error) => {
                    indexed.push(Err(error));
                    continue;
                }
            };
            for (phase_idx, root, version, frame) in &entries {
                let (set, phase) = PHASE_STR[*phase_idx];
                self.store.put_root_version(
                    txn.as_ref(),
                    set,
                    phase,
                    &shard.filter,
                    root,
                    *version,
                    *frame,
                )?;
            }
            writing |= !entries.is_empty();
            indexed.push(Ok(IndexedShardRoots {
                added: entries.len(),
                missing,
            }));
        }
        if writing {
            txn.commit()?;
        } else {
            txn.abort()?;
        }
        if malformed {
            tracing::error!(
                bytes = bytes.len(),
                "the record of sealed shard states still to index was malformed and is removed; \
                 their successors may need another archive"
            );
        }
        Ok(SettledShards { indexed, dropped })
    }

    /// The index entries [`Self::settle_sealed_shards`] writes for shard
    /// `filter` at `roots`, under the commit lock. A root already indexed has
    /// none.
    fn resolve_shard_roots(
        &self,
        filter: &[u8],
        roots: &[[u8; 32]; 4],
    ) -> Result<ResolvedShardRoots> {
        let mut resolved = ResolvedShardRoots::default();
        if !self.unified_tree() || filter.len() <= 32 {
            return Ok(resolved);
        }
        for (phase_idx, root) in roots.iter().enumerate() {
            if Self::is_empty_phase_root(root)
                || self.indexed_root_version(filter, phase_idx, root).is_some()
            {
                continue;
            }
            match self.resolve_root_checked(filter, phase_idx, *root)? {
                Some((version, frame)) => resolved.entries.push((phase_idx, *root, version, frame)),
                None => resolved.missing.push(phase_idx),
            }
        }
        Ok(resolved)
    }

    /// Sync-by-hash SERVER (split apps): the sub-shard manifest that folds into
    /// an aggregate `app_root` — `[(prefix_words, sub_root, sub_version)]`.
    /// `app` is the 32-byte app address (ShardKey.l2). `None` ⇒ not a known
    /// aggregate root here (single-shard, behind, or pruned).
    #[allow(clippy::type_complexity)]
    pub fn serve_app_manifest(
        &self,
        app: &[u8],
        phase_idx: usize,
        app_root: [u8; 32],
    ) -> Option<Vec<(Vec<u8>, [u8; 32], u64)>> {
        if phase_idx >= 4 {
            return None;
        }
        let (set, phase) = PHASE_STR[phase_idx];
        self.store
            .get_app_manifest(set, phase, app, &app_root)
            .ok()
            .flatten()
    }

    /// Wipe ALL FOUR forest phase trees of a single shard back to empty and
    /// forget its in-memory phase versions, so the NEXT commit rebuilds the
    /// shard from version 0. The forest half of the shard-scoped prover-tree
    /// reset (the engine clears the underlying blob keyspace via
    /// `RocksHypergraphStore::clear_shard_underlying`, then re-seeds genesis and
    /// commits). `shard_l2` is the shard's 32-byte l2 — the same id the CRDT
    /// commits the shard under (`&shard.l2`); for the global prover shard it is
    /// `[0xff; 32]`. Serialized against commits via the forest write + commit
    /// locks. Idempotent.
    pub fn reset_shard_forest_trees(&self, shard_l2: &[u8]) -> Result<()> {
        let guard = self.lock_forest_writes();
        self.reset_shard_forest_trees_with_guard(&guard, shard_l2)
    }

    pub fn reset_shard_forest_trees_with_guard(
        &self,
        guard: &ForestWriteGuard<'_>,
        shard_l2: &[u8],
    ) -> Result<()> {
        self.maintain_forest(guard, |forest| {
            let coin_scope = [b"reset/".as_slice(), shard_l2].concat();
            self.store.set_coin_changes_installing(&coin_scope, true)?;
            forest.reset_shard_phase_trees(shard_l2).map_err(|e| {
                QuilError::ExecutionUnavailable(format!("reset_shard_forest_trees: {e}"))
            })?;
            // The index maps roots to versions of the tree just wiped. Left behind
            // it resolves old roots to the rebuilt tree's reused versions, and the
            // retention pruner reads the restart as a history it must not touch.
            self.store.clear_root_versions(shard_l2)?;
            self.store.set_coin_changes_installing(&coin_scope, false)
        })
    }

    /// Versioned-snapshot pruner: cull blob versions + forest nodes older than
    /// `cull_frame`, returning `(tree_watermarks, forest_nodes_reclaimed)`.
    pub fn prune_to_frame(&self, cull_frame: u64) -> Result<(usize, usize)> {
        let _guard = self.commit_lock.lock().unwrap();
        let watermarks = self.store.prune_versioned(cull_frame)?;
        let forest = self.forest.read().unwrap();
        let mut nodes = 0usize;
        for (shard_id, phase_idx, min_ver) in &watermarks {
            if *phase_idx >= 4 {
                continue;
            }
            match forest.prune_shard_phase(shard_id, PHASES[*phase_idx], *min_ver) {
                Ok(n) => nodes += n,
                Err(e) => tracing::warn!(
                    shard = %hex::encode(shard_id),
                    phase = *phase_idx,
                    error = %e,
                    "forest prune of a shard/phase tree failed (will retry next cycle)",
                ),
            }
        }
        Ok((watermarks.len(), nodes))
    }

    /// Retention pruner: each tree keeps the last `retain_frames` of its own
    /// frames (see `quil_store`'s retention plan), at most `max_blob_deletes`
    /// blob versions go per call, and a forest watermark above the tree's head
    /// (a store whose versions ran backwards) is refused. Returns
    /// `(trees pruned, forest nodes reclaimed)`.
    pub fn prune_retaining(
        &self,
        retain_frames: u64,
        max_blob_deletes: usize,
    ) -> Result<(usize, usize)> {
        self.prune_retaining_with(retain_frames, max_blob_deletes, None)
            .map(|pass| (pass.trees, pass.nodes))
    }

    /// [`Self::prune_retaining`], also deleting superseded JMT leaf values
    /// below each pruned tree's watermark, at most `max_value_deletes` per call
    /// (`None`: values are kept).
    pub fn prune_retaining_with(
        &self,
        retain_frames: u64,
        max_blob_deletes: usize,
        max_value_deletes: Option<usize>,
    ) -> Result<crate::retention::RetentionPass> {
        self.prune_retaining_observed(
            retain_frames,
            max_blob_deletes,
            max_value_deletes,
            &mut |_| {},
        )
    }

    /// [`Self::prune_retaining_with`], telling `observe` each
    /// [`RetentionStep`](crate::retention::RetentionStep) as it is reached.
    pub fn prune_retaining_observed(
        &self,
        retain_frames: u64,
        max_blob_deletes: usize,
        max_value_deletes: Option<usize>,
        observe: &mut dyn FnMut(crate::retention::RetentionStep),
    ) -> Result<crate::retention::RetentionPass> {
        self.prune_retaining_paced(
            retain_frames,
            max_blob_deletes,
            max_value_deletes,
            crate::retention::RetentionPacing::default(),
            observe,
        )
    }

    /// [`Self::prune_retaining_observed`] with its holds of the commit lock
    /// sized by `pacing`.
    ///
    /// The index, blob-version and leaf-value scans, which read the whole
    /// keyspace of every pruned tree, run without the commit lock: they only
    /// find where superseded versions may lie. So does the search for each
    /// tree's first stale node record: it and the oldest version of each vertex
    /// and leaf key lie behind the rows earlier passes deleted, which a seek
    /// steps over until a compaction drops them, and no budget ends a seek.
    /// The pass keeps no such position for the next one, as a rewind, an import
    /// or a restart may put records below it. Every deletion is decided under
    /// the commit lock, from the live index and heads
    /// ([`HypergraphStore::retention_replan`]) and the versions the store holds
    /// then, exactly as a pass holding the lock throughout would decide it at
    /// that moment, in holds of at most about `pacing.hold`, each ended as soon
    /// as another thread waits for the lock: every deletion step checks after
    /// each record (a stale node record, a vertex's or a leaf key's versions),
    /// so a commit or a reader waits for one record, not for a scan or a
    /// chunk. A hold still deletes at least one record, so the pass advances
    /// however busy the lock is. A version committed after the scan lies
    /// above every watermark it read, and a tree reset or rebuilt meanwhile
    /// loses its watermark in the live index, so neither is deleted.
    ///
    /// A replan stays valid while nobody else has taken the lock to write:
    /// every writer of the index or of a tree head does so under it, and its
    /// release is counted, so a hold replans only
    /// after a commit, sync or reset, not every time. A tree wiped or whose
    /// head is dropped meanwhile (the forest's tree generation moves; a head
    /// drop holds the forest write lock, not this one) ends the pass; the next
    /// one plans afresh.
    pub fn prune_retaining_paced(
        &self,
        retain_frames: u64,
        max_blob_deletes: usize,
        max_value_deletes: Option<usize>,
        pacing: crate::retention::RetentionPacing,
        observe: &mut dyn FnMut(crate::retention::RetentionStep),
    ) -> Result<crate::retention::RetentionPass> {
        self.prune_retaining_in(
            retain_frames,
            max_blob_deletes,
            max_value_deletes,
            pacing,
            crate::retention::RetentionScope::All,
            None,
            observe,
        )
    }

    /// Apply a store's retention policy, including its application scope and
    /// per-pass forest-node budget. Archive policies never enqueue APP work,
    /// including APP root-index deletions or versioned blobs.
    pub fn prune_retaining_policy(
        &self,
        policy: &crate::retention::RetentionPolicy,
        observe: &mut dyn FnMut(crate::retention::RetentionStep),
    ) -> Result<crate::retention::RetentionPass> {
        self.prune_retaining_in(
            policy.retain_frames,
            policy.max_blob_deletes,
            policy.max_value_deletes,
            crate::retention::RetentionPacing::default(),
            policy.scope,
            policy.max_node_deletes,
            observe,
        )
    }

    fn prune_retaining_in(
        &self,
        retain_frames: u64,
        max_blob_deletes: usize,
        max_value_deletes: Option<usize>,
        pacing: crate::retention::RetentionPacing,
        retention_scope: crate::retention::RetentionScope,
        max_node_deletes: Option<usize>,
        observe: &mut dyn FnMut(crate::retention::RetentionStep),
    ) -> Result<crate::retention::RetentionPass> {
        use crate::retention::{RetentionPass, RetentionStep};
        use std::collections::{HashSet, VecDeque};
        use std::time::Instant;
        /// The trees and blob keyspace one live replan covers: `(set, phase,
        /// application or shorter tree id)`.
        type Scope = (u8, u8, Vec<u8>);
        fn scope_of(shard_id: &[u8], phase_idx: usize) -> Scope {
            (
                (phase_idx / 2) as u8,
                (phase_idx % 2) as u8,
                shard_id[..shard_id.len().min(32)].to_vec(),
            )
        }
        enum Work {
            Blobs {
                keyspace: quil_types::store::RetentionKeyspace,
                vertices: Vec<Vec<u8>>,
                next: usize,
            },
            Nodes {
                shard_id: Vec<u8>,
                phase_idx: usize,
                from: Option<Vec<u8>>,
            },
            Values {
                shard_id: Vec<u8>,
                phase_idx: usize,
                /// Each key hash with the oldest version the scan found.
                key_hashes: Vec<quil_forest::SupersededKey>,
                next: usize,
            },
            /// Only the live replan of the tree's scope, which deletes its
            /// expired root-index entries: the search for the tree's stale
            /// nodes failed, so none of them go.
            Replan { shard_id: Vec<u8>, phase_idx: usize },
        }
        impl Work {
            fn scope(&self) -> Scope {
                match self {
                    Work::Blobs { keyspace, .. } => {
                        (keyspace.set, keyspace.phase, keyspace.application.to_vec())
                    }
                    Work::Nodes {
                        shard_id,
                        phase_idx,
                        ..
                    }
                    | Work::Values {
                        shard_id,
                        phase_idx,
                        ..
                    }
                    | Work::Replan {
                        shard_id,
                        phase_idx,
                    } => scope_of(shard_id, *phase_idx),
                }
            }
        }
        let (hold_budget, chunk, node_batch) =
            (pacing.hold, pacing.chunk.max(1), pacing.node_batch.max(1));
        let poisoned = |name: &str| {
            QuilError::ExecutionUnavailable(format!("retention prune {name} lock poisoned"))
        };

        let started = Instant::now();
        let generation = quil_forest::tree_generation();
        let head_warned = std::cell::Cell::new(false);
        let mut plan = self
            .store
            .retention_plan(retain_frames, &|shard_id, phase_idx| {
                if phase_idx >= 4 {
                    return None;
                }
                let forest = self.forest.read().ok()?;
                self.retention_head(&forest, shard_id, phase_idx, &head_warned)
            })?;
        plan.trees.retain(|(id, _, _)| retention_scope.includes(id));
        plan.keyspaces
            .retain(|keyspace| retention_scope.includes(&keyspace.application));
        let mut pass = RetentionPass {
            scanned: plan.index_entries,
            ..RetentionPass::default()
        };
        observe(RetentionStep::Planned {
            trees: plan.trees.len(),
            keyspaces: plan.keyspaces.len(),
            index_entries: plan.index_entries,
        });

        // A handle sharing the forest's database: the scans hold no lock.
        let forest = self.forest.read().map_err(|_| poisoned("forest"))?.clone();
        // Where superseded versions lie, read without any lock.
        let mut queue: VecDeque<Work> = VecDeque::new();
        let (mut blob_vertices, mut value_keys) = (0usize, 0usize);
        let mut scan_budget = max_blob_deletes;
        for keyspace in &plan.keyspaces {
            if scan_budget == 0 {
                break;
            }
            let candidates = self
                .store
                .retention_blob_candidates(keyspace, &mut scan_budget);
            let (vertices, read) = match candidates {
                Ok(candidates) => candidates,
                Err(error) => {
                    let blobs = || {
                        let app = hex::encode(keyspace.application);
                        format!("blobs of {app} {} {}", keyspace.set, keyspace.phase)
                    };
                    // Past a damaged block the keyspace keeps its versions,
                    // as one the budget does not reach does.
                    if pass.tree_failed(forest.db(), blobs, &error.to_string()) {
                        return Err(error);
                    }
                    continue;
                }
            };
            pass.scanned += read;
            if !vertices.is_empty() {
                blob_vertices += vertices.len();
                queue.push_back(Work::Blobs {
                    keyspace: keyspace.clone(),
                    vertices,
                    next: 0,
                });
            }
        }
        let mut value_scan_budget = max_value_deletes.unwrap_or(0);
        for (shard_id, phase_idx, watermark) in &plan.trees {
            match forest.shard_phase_first_stale(shard_id, PHASES[*phase_idx]) {
                Ok(from) => queue.push_back(Work::Nodes {
                    shard_id: shard_id.clone(),
                    phase_idx: *phase_idx,
                    from,
                }),
                Err(e) => {
                    let tree = || format!("shard {} phase {phase_idx}", hex::encode(shard_id));
                    if pass.tree_failed(forest.db(), tree, &e.to_string()) {
                        tracing::warn!(
                            shard = %hex::encode(shard_id), phase = *phase_idx, error = %e,
                            "forest stale-node search of a shard/phase tree failed (will retry next cycle)");
                    }
                    queue.push_back(Work::Replan {
                        shard_id: shard_id.clone(),
                        phase_idx: *phase_idx,
                    });
                }
            }
            if value_scan_budget == 0 {
                continue;
            }
            match forest.shard_phase_value_candidates(
                shard_id,
                PHASES[*phase_idx],
                *watermark,
                &mut value_scan_budget,
            ) {
                Ok((key_hashes, read)) => {
                    pass.scanned += read;
                    if !key_hashes.is_empty() {
                        value_keys += key_hashes.len();
                        queue.push_back(Work::Values {
                            shard_id: shard_id.clone(),
                            phase_idx: *phase_idx,
                            key_hashes,
                            next: 0,
                        });
                    }
                }
                Err(e) => {
                    let tree = || format!("shard {} phase {phase_idx}", hex::encode(shard_id));
                    if pass.tree_failed(forest.db(), tree, &e.to_string()) {
                        tracing::warn!(
                            shard = %hex::encode(shard_id), phase = *phase_idx, error = %e,
                            "forest value scan of a shard/phase tree failed (will retry next cycle)");
                    }
                }
            }
        }
        drop(forest);
        // One live replan per scope serves all of the scope's work, so keep
        // it together. A replan deletes the index entries below the live
        // watermarks before any node or value goes: a root the index still
        // resolves stays readable.
        queue.make_contiguous().sort_by_key(|work| {
            let rank = match work {
                Work::Blobs { .. } => 0,
                Work::Nodes { .. } | Work::Replan { .. } => 1,
                Work::Values { .. } => 2,
            };
            (work.scope(), rank)
        });
        pass.scan = started.elapsed();
        observe(RetentionStep::Scanned {
            blob_vertices,
            value_keys,
            scanned: pass.scanned,
            scan: pass.scan,
        });

        // The deletions, in short holds of the commit lock.
        let mut blob_budget = max_blob_deletes;
        let mut value_budget = max_value_deletes.unwrap_or(0);
        let mut node_budget = max_node_deletes.unwrap_or(usize::MAX);
        // Live plans, valid while the lock's release count is ours.
        let mut lives: HashMap<Scope, quil_types::store::RetentionLive> = HashMap::new();
        let mut released_at: Option<u64> = None;
        let mut warned: HashSet<(Vec<u8>, usize)> = HashSet::new();
        let mut refused = 0usize;
        while !queue.is_empty() {
            let guard = self.commit_lock.lock().map_err(|_| poisoned("commit"))?;
            let held = Instant::now();
            let mut steps = crate::retention::HoldSteps::default();
            let barrier_before = quil_forest::thread_barrier_wait();
            let write_before = quil_forest::thread_store_write_time();
            let forest = self.forest.read().map_err(|_| poisoned("forest"))?;
            if quil_forest::tree_generation() != generation {
                pass.abandoned = true;
                break;
            }
            if released_at != Some(self.commit_lock.releases()) {
                lives.clear();
            }
            let head = |shard_id: &[u8], phase_idx: usize| {
                (phase_idx < 4)
                    .then(|| self.retention_head(&forest, shard_id, phase_idx, &head_warned))
                    .flatten()
            };
            // The hold ends once its budget is spent or anybody waits for
            // the lock; a waiter cannot stop waiting while we hold it.
            let stop = || self.commit_lock.waiters() > 0 || held.elapsed() >= hold_budget;
            let mut worked = false;
            while let Some(work) = queue.pop_front() {
                // At least one record per hold, so a slow replan or a busy
                // lock cannot stall the pass; after it, the hold ends at
                // `stop`.
                if worked && stop() {
                    queue.push_front(work);
                    break;
                }
                worked = true;
                let scope = work.scope();
                if !lives.contains_key(&scope) {
                    let replanned = Instant::now();
                    let mut live = self.store.retention_replan(
                        retain_frames,
                        scope.0,
                        scope.1,
                        &scope.2,
                        &head,
                    )?;
                    pass.replans += 1;
                    let replan = replanned.elapsed();
                    steps.replan += replan;
                    pass.max_replan = pass.max_replan.max(replan);
                    if !live.delete_roots.is_empty() {
                        let txn = self.store.new_transaction(false)?;
                        for key in &live.delete_roots {
                            txn.delete(key)?;
                        }
                        txn.commit()?;
                        pass.roots += live.delete_roots.len();
                        live.delete_roots.clear();
                    }
                    lives.insert(scope.clone(), live);
                }
                let live = &lives[&scope];
                let tree_watermark = |shard_id: &[u8], phase_idx: usize| {
                    live.trees
                        .iter()
                        .find(|(id, idx, _)| id.as_slice() == shard_id && *idx == phase_idx)
                        .map(|(_, _, watermark)| *watermark)
                };
                // The tree's watermark now, if the head still admits it.
                let mut checked_watermark = |shard_id: &[u8], phase_idx: usize| {
                    let min_ver = tree_watermark(shard_id, phase_idx)?;
                    match self.resolve_phase_version_checked(&forest, shard_id, phase_idx) {
                        Ok(Some(head)) if head >= min_ver => Some(min_ver),
                        head => {
                            if warned.insert((shard_id.to_vec(), phase_idx)) {
                                refused += 1;
                                tracing::warn!(shard = %hex::encode(shard_id), phase = phase_idx, min_ver, ?head,
                                    "retention watermark is above the tree head; not pruning its nodes");
                            }
                            None
                        }
                    }
                };
                match work {
                    Work::Blobs {
                        keyspace,
                        vertices,
                        mut next,
                    } => {
                        let (Some(watermark), true) = (live.keyspace, blob_budget > 0) else {
                            continue;
                        };
                        let keyspace = quil_types::store::RetentionKeyspace {
                            watermark,
                            ..keyspace
                        };
                        let txn = self.store.new_transaction(false)?;
                        loop {
                            let end = (next + chunk).min(vertices.len());
                            let (deleted, judged) = self.store.retention_prune_vertices(
                                txn.as_ref(),
                                &keyspace,
                                &vertices[next..end],
                                &mut blob_budget,
                                &stop,
                            )?;
                            pass.blobs += deleted;
                            next += judged.max(1).min(end - next);
                            if next == vertices.len() || blob_budget == 0 || stop() {
                                break;
                            }
                        }
                        let kept = self.committed_rows();
                        match kept.as_ref().and_then(|rows| rows.own()) {
                            Some(rows) => rows.commit_prune(|| txn.commit())?,
                            None => txn.commit()?,
                        }
                        if next < vertices.len() && blob_budget > 0 {
                            queue.push_front(Work::Blobs {
                                keyspace,
                                vertices,
                                next,
                            });
                            break;
                        }
                    }
                    Work::Nodes {
                        shard_id,
                        phase_idx,
                        mut from,
                    } => {
                        if node_budget == 0 {
                            pass.trees_left += 1;
                            continue;
                        }
                        let Some(min_ver) = checked_watermark(&shard_id, phase_idx) else {
                            continue;
                        };
                        let more = loop {
                            match forest.prune_shard_phase_batch(
                                &shard_id,
                                PHASES[phase_idx],
                                min_ver,
                                from.as_deref(),
                                node_batch.min(node_budget),
                                &stop,
                            ) {
                                Ok((reclaimed, None)) => {
                                    pass.nodes += reclaimed;
                                    node_budget = node_budget.saturating_sub(reclaimed);
                                    pass.trees += 1;
                                    break false;
                                }
                                Ok((reclaimed, Some(next))) => {
                                    pass.nodes += reclaimed;
                                    node_budget = node_budget.saturating_sub(reclaimed);
                                    from = Some(next);
                                    if node_budget == 0 {
                                        // Deleted stale-index rows are the durable
                                        // cursor: the next pass resumes here.
                                        pass.trees_left += 1;
                                        break false;
                                    }
                                    if stop() {
                                        break true;
                                    }
                                }
                                Err(e) => {
                                    let tree = || {
                                        format!(
                                            "shard {} phase {phase_idx}",
                                            hex::encode(&shard_id)
                                        )
                                    };
                                    if pass.tree_failed(forest.db(), tree, &e.to_string()) {
                                        tracing::warn!(
                                            shard = %hex::encode(&shard_id),
                                            phase = phase_idx,
                                            error = %e,
                                            "forest prune of a shard/phase tree failed (will retry next cycle)",
                                        );
                                    }
                                    break false;
                                }
                            }
                        };
                        if more {
                            queue.push_front(Work::Nodes {
                                shard_id,
                                phase_idx,
                                from,
                            });
                            break;
                        }
                    }
                    Work::Values {
                        shard_id,
                        phase_idx,
                        key_hashes,
                        mut next,
                    } => {
                        if value_budget == 0 {
                            continue;
                        }
                        let Some(min_ver) = checked_watermark(&shard_id, phase_idx) else {
                            continue;
                        };
                        loop {
                            let end = (next + chunk).min(key_hashes.len());
                            match forest.prune_shard_phase_values_of(
                                &shard_id,
                                PHASES[phase_idx],
                                min_ver,
                                &key_hashes[next..end],
                                &mut value_budget,
                                &stop,
                            ) {
                                Ok((deleted, judged)) => {
                                    pass.values += deleted;
                                    next += judged.max(1).min(end - next);
                                }
                                Err(e) => {
                                    let tree = || {
                                        format!(
                                            "shard {} phase {phase_idx}",
                                            hex::encode(&shard_id)
                                        )
                                    };
                                    if pass.tree_failed(forest.db(), tree, &e.to_string()) {
                                        tracing::warn!(
                                            shard = %hex::encode(&shard_id),
                                            phase = phase_idx,
                                            error = %e,
                                            "forest value prune of a shard/phase tree failed (will retry next cycle)",
                                        );
                                    }
                                    next = key_hashes.len();
                                }
                            }
                            if next == key_hashes.len() || value_budget == 0 || stop() {
                                break;
                            }
                        }
                        if next < key_hashes.len() && value_budget > 0 {
                            queue.push_front(Work::Values {
                                shard_id,
                                phase_idx,
                                key_hashes,
                                next,
                            });
                            break;
                        }
                    }
                    // Done by the replan above.
                    Work::Replan { .. } => {}
                }
            }
            if self.commit_lock.waiters() > 0 {
                pass.yields += 1;
            }
            drop(forest);
            let hold = held.elapsed();
            // Our own release is the only one until somebody else writes.
            released_at = Some(self.commit_lock.releases() + 1);
            drop(guard);
            steps.barrier = quil_forest::thread_barrier_wait() - barrier_before;
            steps.write = quil_forest::thread_store_write_time() - write_before;
            pass.held(hold, steps);
            observe(RetentionStep::Held { hold });
            if !queue.is_empty() {
                // Let the commits and readers that queued meanwhile in. A hold
                // that overran (a slow replan) is followed by as long a pause,
                // so the lock is free at least half the time.
                let pause = if hold > hold_budget {
                    hold
                } else {
                    pacing.pause
                };
                std::thread::sleep(pause.max(pacing.pause));
            }
        }
        pass.refused_trees = refused;
        Ok(pass)
    }

    /// Forest-sync CLIENT: store a blob pulled during sync (the readable data),
    /// keyed under the app ShardKey — so `get_vertex_data` / the prover registry
    /// (which read the blob keyspace, not the forest) see the synced state.
    /// (Re-recording forest key preimages so a synced node can itself SERVE this
    /// vertex is a later refinement — a synced node reads fine without it.)
    pub fn save_synced_blob(
        &self,
        shard: &ShardKey,
        phase_idx: usize,
        id: &[u8],
        blob: &[u8],
        version: u64,
    ) -> Result<()> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("sync blob commit lock poisoned".into())
        })?;
        if phase_idx >= 4 {
            return Err(QuilError::InvalidArgument("phase_idx >= 4".into()));
        }
        let (set, phase) = PHASE_STR[phase_idx];
        let txn = self.store.new_transaction(false)?;
        // VERSIONED write at the applied tree version — MUST mirror
        // `commit_inner` (which uses `save_vertex_underlying_versioned`), NOT the
        // legacy unversioned `save_vertex_underlying`. The read path prefers the
        // V2 MVCC keyspace (`load_vertex_underlying_at`); a V1 write is only found
        // via a fragile legacy fallback and, for a MUTABLE vertex (e.g. a prover
        // reward balance that grows every frame), the stale V1 blob shadows the
        // real one → the vertex reads empty/old forever. Writing at `version` (the
        // version the synced tree was applied at) makes the versioned read resolve
        // it and lets this node re-serve the correct blob.
        self.store.save_vertex_underlying_versioned(
            txn.as_ref(),
            set,
            phase,
            shard,
            id,
            blob,
            version,
        )?;
        txn.commit()?;
        self.invalidate_local_observer_after_sync(&shard.l2, phase_idx);
        Ok(())
    }

    /// Forest-sync CLIENT: record a raw-key preimage received during sync (from
    /// the peer's `get_forest_preimage`) into this node's forest, so a node that
    /// later syncs FROM us can recover the same mapping. Without it a synced node
    /// reads fine but cannot re-serve preimages downstream.
    pub fn save_synced_preimage(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        raw_key: &[u8],
    ) -> Result<()> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("sync preimage commit lock poisoned".into())
        })?;
        if phase_idx >= 4 {
            return Err(QuilError::InvalidArgument("phase_idx >= 4".into()));
        }
        self.forest
            .read()
            .unwrap()
            .write_preimage(shard_id, PHASES[phase_idx], raw_key)
            .map_err(|e| QuilError::Internal(format!("write_preimage: {e}")))
    }

    /// Forest-sync SERVER: serve a leaf value by `KeyHash` at `version`.
    pub fn serve_forest_value(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        version: u64,
        key_hash: [u8; 32],
    ) -> Option<Vec<u8>> {
        if phase_idx >= 4 {
            return None;
        }
        self.forest
            .read()
            .unwrap()
            .serve_value(shard_id, PHASES[phase_idx], version, key_hash)
            .ok()
            .flatten()
    }

    /// Forest-sync SERVER: leaves of a shard/phase tree in `[first, last]`
    /// after `after` at `version`, in key order (see
    /// [`quil_forest::Forest::serve_leaves`]).
    #[allow(clippy::too_many_arguments)]
    pub fn serve_forest_leaves(
        &self,
        shard_id: &[u8],
        phase_idx: usize,
        version: u64,
        first: &[u8; 32],
        last: &[u8; 32],
        after: Option<&[u8; 32]>,
        max_leaves: usize,
        max_bytes: usize,
    ) -> Option<(Vec<([u8; 32], Vec<u8>)>, bool)> {
        if phase_idx >= 4 {
            return None;
        }
        let (leaves, more) = self
            .forest
            .read()
            .unwrap()
            .serve_leaves(
                shard_id,
                PHASES[phase_idx],
                version,
                first,
                last,
                after,
                max_leaves,
                max_bytes,
            )
            .ok()?;
        Some((
            leaves
                .into_iter()
                .map(|(key, value)| (key.0, value))
                .collect(),
            more,
        ))
    }

    pub fn invalidate_domain_shard_commit(
        &self,
        frame_number: u64,
        app_address: &[u8],
    ) -> Result<()> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("shard commit invalidation lock poisoned".into())
        })?;
        self.store.delete_shard_commits(frame_number, app_address)
    }

    pub fn get_shard_commits(
        &self,
        frame_number: u64,
        shard_address: &[u8],
    ) -> Result<Vec<Vec<u8>>> {
        let va = self
            .store
            .get_shard_commit(frame_number, "adds", "vertex", shard_address)?;
        let vr = self
            .store
            .get_shard_commit(frame_number, "removes", "vertex", shard_address)?;
        let ha = self
            .store
            .get_shard_commit(frame_number, "adds", "hyperedge", shard_address)?;
        let hr =
            self.store
                .get_shard_commit(frame_number, "removes", "hyperedge", shard_address)?;
        Ok(vec![va, vr, ha, hr])
    }

    pub fn shard_count(&self) -> usize {
        let mut keys: Vec<ShardKey> = Vec::new();
        for (sk, _) in self.pending.read().unwrap().keys() {
            if !keys.contains(sk) {
                keys.push(sk.clone());
            }
        }
        for sk in self.shard_metadata.read().unwrap().keys() {
            if !keys.contains(sk) {
                keys.push(sk.clone());
            }
        }
        keys.len()
    }

    // ---- reads ----------------------------------------------------------

    pub fn lookup_vertex(&self, location: &Location) -> bool {
        self.get_vertex_data(location).is_some()
    }

    /// A matching staged add supplies the visible bytes unless a tombstone
    /// hides the vertex. Never use a drained or discarded stage as evidence.
    pub fn staged_vertex_matches(&self, location: &Location, expected: &[u8]) -> bool {
        let shard = shard_key_for_location(location);
        let id = location.to_id();
        let staged = self.pending_blobs.read().unwrap();
        !staged
            .get(&(shard.clone(), 1))
            .is_some_and(|rows| rows.contains_key(id.as_slice()))
            && staged
                .get(&(shard, 0))
                .and_then(|rows| rows.get(id.as_slice()))
                .is_some_and(|blob| blob == expected)
    }

    pub fn get_vertex_data(&self, location: &Location) -> Option<Vec<u8>> {
        self.get_vertex_data_checked(location).ok().flatten()
    }

    /// Execution must distinguish absent state from an unavailable database.
    pub fn get_vertex_data_checked(&self, location: &Location) -> Result<Option<Vec<u8>>> {
        let shard = shard_key_for_location(location);
        let id = location.to_id();
        if self.read_blob_checked(&shard, 1, &id)?.is_some() {
            return Ok(None); // removed
        }
        Ok(self
            .read_blob_checked(&shard, 0, &id)?
            .filter(|b| !b.is_empty()))
    }

    /// The bytes last written at `location`, also where a removal record
    /// hides the vertex from [`Self::get_vertex_data_checked`]. A removal of
    /// an address never written leaves nothing to read here either.
    pub fn get_written_vertex_checked(&self, location: &Location) -> Result<Option<Vec<u8>>> {
        let shard = shard_key_for_location(location);
        Ok(self
            .read_blob_checked(&shard, 0, &location.to_id())?
            .filter(|b| !b.is_empty()))
    }

    /// Read a bounded group in one application shard. Pin the durable view
    /// and its pending adds/removes together, then release the commit lock
    /// before doing any database seeks.
    pub fn get_vertex_data_batch(
        &self,
        domain: &[u8; 32],
        addresses: &[[u8; 32]],
    ) -> Result<BTreeMap<[u8; 32], Vec<u8>>> {
        use quil_types::store::{VertexBatchRead, VERTEX_READ_BATCH};
        let Some(&first) = addresses.first() else {
            return Ok(BTreeMap::new());
        };
        if addresses.len() > VERTEX_READ_BATCH {
            return Err(QuilError::InvalidArgument("vertex read batch limit".into()));
        }
        let shard = shard_key_for_location(&Location {
            app_address: *domain,
            data_address: first,
        });
        let id = |address| {
            Location {
                app_address: *domain,
                data_address: address,
            }
            .to_id()
        };
        use crate::committed_rows::KeptBatch;
        let kept = (shard.l1 == [0u8; 3] && *domain == crate::committed_rows::PROVER_SHARD)
            .then(|| self.committed_rows())
            .flatten();
        let (snapshot, candidates, mut rows, mut known) = {
            let _guard = self.commit_lock.lock_to_read().map_err(|_| {
                QuilError::ExecutionUnavailable("CRDT mutation/commit lock poisoned".into())
            })?;
            let staged = self.pending_blobs.read().unwrap();
            let removes = staged.get(&(shard.clone(), 1));
            let adds = staged.get(&(shard.clone(), 0));
            let mut candidates = Vec::with_capacity(addresses.len());
            let mut rows = BTreeMap::new();
            for &address in addresses {
                let key = id(address);
                if removes.is_some_and(|r| r.contains_key(key.as_slice())) {
                    continue;
                }
                candidates.push(address);
                if let Some(blob) = adds.and_then(|r| r.get(key.as_slice())) {
                    rows.insert(address, blob.clone());
                }
            }
            if candidates.is_empty() {
                return Ok(rows);
            }
            // Kept rows are looked up where the snapshot is taken, so a
            // commit between the two cannot add a row read before it.
            let known = KeptBatch::look_up(kept.as_ref(), &candidates, &rows);
            let snapshot = if known.complete() {
                None
            } else {
                self.store.capture_tree_snapshot()?
            };
            (snapshot, candidates, rows, known)
        };
        let read = |phase: &str, keys: &[[u8; 32]]| -> Result<Vec<Option<Vec<u8>>>> {
            if keys.is_empty() {
                return Ok(Vec::new());
            }
            if let Some(snap) = snapshot.as_ref().filter(|s| s.has_snapshot_vertex_reads()) {
                let values =
                    snap.vertex_batch(phase, &shard, domain, keys, VertexBatchRead::Execution)?;
                if values.len() != keys.len() {
                    return Err(QuilError::Store("incomplete vertex read batch".into()));
                }
                Ok(values)
            } else {
                keys.iter()
                    .map(|a| {
                        self.store
                            .load_vertex_underlying_raw("vertex", phase, &shard, &id(*a))
                    })
                    .collect()
            }
        };
        let removes = known.resolve(kept.as_ref(), 1, &candidates, |keys| read("removes", keys))?;
        let mut missing = Vec::new();
        for (address, removed) in candidates.into_iter().zip(removes) {
            if removed.is_some() {
                rows.remove(&address);
            } else if !rows.contains_key(&address) {
                missing.push(address);
            }
        }
        let adds = known.resolve(kept.as_ref(), 0, &missing, |keys| read("adds", keys))?;
        rows.extend(
            missing
                .into_iter()
                .zip(adds)
                .filter_map(|(a, v)| v.map(|blob| (a, blob))),
        );
        rows.retain(|_, blob| !blob.is_empty());
        Ok(rows)
    }

    pub fn get_vertex_underlying_tree_bytes(&self, location: &Location) -> Option<Vec<u8>> {
        self.get_vertex_data(location)
    }

    pub fn lookup_hyperedge(&self, location: &Location) -> bool {
        self.get_hyperedge_data(location).is_some()
    }

    pub fn get_hyperedge_data(&self, location: &Location) -> Option<Vec<u8>> {
        self.get_hyperedge_data_checked(location).ok().flatten()
    }

    pub fn get_hyperedge_data_checked(&self, location: &Location) -> Result<Option<Vec<u8>>> {
        let shard = shard_key_for_location(location);
        let id = location.to_id();
        if self.read_blob_checked(&shard, 3, &id)?.is_some() {
            return Ok(None);
        }
        Ok(self
            .read_blob_checked(&shard, 2, &id)?
            .filter(|b| !b.is_empty()))
    }

    pub fn get_hyperedge_extrinsic_ids(&self, location: &Location) -> Vec<[u8; 64]> {
        let Some(blob) = self.get_hyperedge_data(location) else {
            return Vec::new();
        };
        let mut tree = quil_tries::VectorCommitmentTree::new();
        match quil_tries::deserialize_go_tree(&blob) {
            Ok(Some(root)) => tree.root = Some(root),
            _ => return Vec::new(),
        }
        let mut out = Vec::new();
        for (key, _v) in tree.leaves() {
            if key.len() == 64 {
                let mut id = [0u8; 64];
                id.copy_from_slice(&key);
                out.push(id);
            }
        }
        out
    }

    // ---- PoRep / shard-info (KV prefix scan, no trie) -------------------

    /// Collect a phase's committed `(id, blob)` leaves whose id matches the
    /// nibble `path` prefix, from the store KV. `path` is a 6-bit-nibble path
    /// (the KZG tree's branching); an empty path matches all. Ascending by id.
    fn collect_phase_leaves(
        &self,
        shard: &ShardKey,
        phase_idx: usize,
        path: &[i32],
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let (set, phase) = PHASE_STR[phase_idx];
        // Committed store leaves, then staged (uncommitted) blobs overlaid on
        // top — so metadata reflects mutations made this frame before commit
        // (the old in-memory KZG tree held them; the forest-native path merges).
        let mut map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        self.store.for_each_vertex_underlying_matching(
            set,
            phase,
            shard,
            &|key| path.is_empty() || id_matches_path(key, path),
            &mut |key, blob| {
                map.insert(key, blob);
            },
        )?;
        if let Some(pb) = self
            .pending_blobs
            .read()
            .unwrap()
            .get(&(shard.clone(), phase_idx))
        {
            for (k, v) in pb {
                if path.is_empty() || id_matches_path(k, path) {
                    map.insert(k.clone(), v.clone());
                }
            }
        }
        Ok(map.into_iter().collect())
    }

    /// `[vertex_adds, vertex_removes, hyperedge_adds, hyperedge_removes]`
    /// metadata at `full_path`. Slot 0 (the only one consumed by
    /// `get_app_shard_metadata`) carries the maintained per-sub-shard LIVE size +
    /// raw vertex-adds count — an O(1) bucket read, no tree scan. Slots 1–3 are
    /// `None` (their commitments already decode as zero downstream).
    pub fn phase_set_metadata_at_path(
        &self,
        shard_key: &ShardKey,
        full_path: &[i32],
    ) -> Result<[Option<quil_tries::NodeMetadata>; 4]> {
        let app = shard_key.l2;
        let app_path_len = quil_tries::get_full_path(&app).len();
        let prefix: Vec<u32> = if full_path.len() > app_path_len {
            full_path[app_path_len..]
                .iter()
                .map(|&n| n as u32)
                .collect()
        } else {
            Vec::new()
        };
        let (count, size) = self.sub_meta_for(&app, &prefix);
        let phase0 = if count == 0 && size == 0 {
            None
        } else {
            Some(quil_tries::NodeMetadata {
                commitment: Vec::new(),
                leaf_count: count,
                size: BigInt::from(size.max(0)),
            })
        };
        Ok([phase0, None, None, None])
    }

    /// Canonical PoRep leaf-data body: per phase (fixed order)
    /// `set_tag(1B) || entry_count(u32 BE) || (key_len||key||val_len||val)*`,
    /// entries ascending by id, read from committed KV state at `full_path`.
    pub fn serialize_phase_subtrees(
        &self,
        shard_key: &ShardKey,
        full_path: &[i32],
    ) -> Result<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        for phase_idx in 0..4 {
            out.push(phase_idx as u8);
            let entries = self.collect_phase_leaves(shard_key, phase_idx, full_path)?;
            out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            for (key, val) in &entries {
                out.extend_from_slice(&(key.len() as u32).to_be_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&(val.len() as u32).to_be_bytes());
                out.extend_from_slice(val);
            }
        }
        Ok(out)
    }

    /// [`Self::serialize_phase_subtrees`] over committed state as `snapshot`
    /// captured it ([`Self::capture_committed_snapshot`]), so a leaf's data can
    /// be read after the state has moved on (storage-proof snapshots). Pages
    /// the application's rows from the first address `full_path` admits and
    /// stops past the last one; the bytes equal the live serializer's at the
    /// commit the snapshot was captured at.
    pub fn serialize_phase_subtrees_at(
        snapshot: &dyn quil_types::store::SnapshotReadable,
        shard_key: &ShardKey,
        full_path: &[i32],
    ) -> Result<Vec<u8>> {
        const LIMITS: quil_types::store::VertexPageLimits = quil_types::store::VertexPageLimits {
            max_entries: 4096,
            max_bytes: 256 << 20,
        };
        let domain = shard_key.l2;
        let (lower, upper) = path_address_bounds(full_path);
        let mut out: Vec<u8> = Vec::new();
        for (phase_idx, (set, phase)) in PHASE_STR.iter().enumerate() {
            out.push(phase_idx as u8);
            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            let mut after = address_before(&lower);
            'pages: loop {
                let page = snapshot.page_vertex_underlying_fixed(
                    set,
                    phase,
                    shard_key,
                    &domain,
                    after.as_ref(),
                    LIMITS,
                )?;
                for (address, blob) in &page.entries {
                    if *address > upper {
                        break 'pages;
                    }
                    let key = [domain.as_slice(), address.as_slice()].concat();
                    if id_matches_path(&key, full_path) {
                        entries.push((key, blob.clone()));
                    }
                }
                match (page.has_more, page.entries.last()) {
                    (true, Some((last, _))) => after = Some(*last),
                    _ => break,
                }
            }
            out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            for (key, val) in &entries {
                out.extend_from_slice(&(key.len() as u32).to_be_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&(val.len() as u32).to_be_bytes());
                out.extend_from_slice(val);
            }
        }
        Ok(out)
    }

    // ---- storage-proof snapshots at certified roots ----------------------

    /// Whether a shard header's phase root names an empty phase.
    pub fn is_empty_phase_root(root: &[u8]) -> bool {
        <&[u8; 32]>::try_from(root).is_ok_and(empty_phase_root)
    }

    /// The retained version of each phase of `app`'s unified tree at which
    /// the subtree at `bits` had `roots` (a shard header's), `None` for an
    /// empty phase. `None` overall when a non-empty phase is not retained
    /// here: this node never held that state, or has pruned it. Takes the
    /// bits rather than a filter, so a store that holds only a synced subtree
    /// (and not the app's shard grid) answers the same.
    pub fn snapshot_versions(
        &self,
        app: &[u8; 32],
        bits: &[bool],
        roots: &[[u8; 32]; 4],
    ) -> Option<[Option<u64>; 4]> {
        const LOOKBACK: usize = 720;
        let forest = self.forest.read().ok()?;
        let mut versions = [None; 4];
        for (phase, root) in roots.iter().enumerate() {
            if Self::is_empty_phase_root(root) {
                continue;
            }
            let head = self
                .resolve_phase_version_checked(&forest, app, phase)
                .ok()
                .flatten()?;
            let found = forest
                .app_subtree_version_of(app, PHASES[phase], head, bits, *root, LOOKBACK)
                .ok()
                .flatten()?;
            versions[phase] = Some(found);
        }
        Some(versions)
    }

    /// Whether retention removed a part of the added vertices or hyperedges
    /// under `bits` at `versions` ([`Self::snapshot_versions`], which reads
    /// only the way to `bits`), a node, a value or a blob, or a wipe the whole
    /// phase. Then this store does not hold that state, and another node may.
    /// A missing part that the phase's head names too is damage and not
    /// reported here: a read of the state fails on it
    /// ([`Forest::app_subtree_pruned`], and its cost).
    pub fn snapshot_pruned(
        &self,
        app: &[u8; 32],
        bits: &[bool],
        versions: &[Option<u64>; 4],
    ) -> Result<bool> {
        let shard = ShardKey {
            l1: crate::addressing::get_bloom_filter_indices(app, 256, 3),
            l2: *app,
        };
        // A copy, so that the walk holds up no writer.
        let forest = self
            .forest
            .read()
            .map_err(|_| QuilError::ExecutionUnavailable("forest lock poisoned".into()))?
            .clone();
        for phase_idx in [0, 2] {
            let Some(version) = versions[phase_idx] else {
                continue;
            };
            // It had a head when `version` was found: the phase was wiped since.
            let Some(head) = self.resolve_phase_version_checked(&forest, app, phase_idx)? else {
                return Ok(true);
            };
            let (set, phase) = PHASE_STR[phase_idx];
            let blob_held = |key: &[u8; 32], version: u64, value: &[u8]| {
                let id = [app.as_slice(), key].concat();
                let blob = self
                    .store
                    .load_vertex_underlying_at(set, phase, &shard, &id, version)?;
                Ok(blob.is_some_and(|blob| !blob.is_empty())
                    || quil_forest::vertex_leaf_size(value) == 0)
            };
            let pruned = forest
                .app_subtree_pruned(app, PHASES[phase_idx], version, head, bits, &blob_held)
                .map_err(|e| {
                    QuilError::ExecutionUnavailable(format!(
                        "phase {phase_idx} at version {version}: {e}"
                    ))
                })?;
            if pruned {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether the added vertices or hyperedges under `bits` at `versions` are
    /// another state than `roots`, for which [`Self::snapshot_versions`] found
    /// them: a wiped phase counts its versions anew, so what is written after
    /// the wipe can reach a version it had before. A version without a tree, or
    /// one that cannot be read, is left to [`Self::snapshot_pruned`].
    pub fn snapshot_replaced(
        &self,
        app: &[u8; 32],
        bits: &[bool],
        roots: &[[u8; 32]; 4],
        versions: &[Option<u64>; 4],
    ) -> bool {
        let Ok(forest) = self.forest.read() else {
            return false;
        };
        [0, 2].into_iter().any(|phase_idx| {
            let phase = PHASES[phase_idx];
            versions[phase_idx].is_some_and(|version| {
                matches!(forest.shard_phase_root(app, phase, version), Ok(Some(_)))
                    && forest
                        .app_subtree_root(app, phase, version, bits)
                        .is_ok_and(|found| found != roots[phase_idx])
            })
        })
    }

    /// The committed versions of `app`'s unified vertex and hyperedge add
    /// trees, by phase index, one absent when nothing was ever added to it.
    /// A head whose root the store does not hold is an error.
    pub fn unified_added_versions_checked(
        &self,
        app: &[u8; 32],
    ) -> Result<[(usize, Option<u64>); 2]> {
        let forest = self
            .forest
            .read()
            .map_err(|_| QuilError::ExecutionUnavailable("forest lock poisoned".into()))?;
        let mut versions = [(0, None), (2, None)];
        for (phase_idx, version) in &mut versions {
            let head = self.resolve_phase_version_checked(&forest, app, *phase_idx)?;
            // A migrated tree has no head marker: see `read_shard_phase_root_checked`.
            let at = head.unwrap_or_else(|| self.forest_version.load(Ordering::SeqCst));
            let root = forest
                .shard_phase_root(app, PHASES[*phase_idx], at)
                .map_err(|e| QuilError::ExecutionUnavailable(format!("read phase root: {e}")))?;
            *version = match (root, head) {
                (Some(_), _) => Some(at),
                (None, None) => None,
                (None, Some(_)) => {
                    return Err(QuilError::ExecutionUnavailable(format!(
                        "the store holds no root of phase {phase_idx} at its head version {at}"
                    )))
                }
            };
        }
        Ok(versions)
    }

    /// Exact serialized value bytes and entry count at one retained root.
    /// Counts and length sums come from the versioned forest, never the live
    /// reward-size cache (which subtracts removals). A root, node or value
    /// the store does not hold is an error, not an empty subtree.
    pub fn unified_phase_layout_checked(
        &self,
        app: &[u8; 32],
        phase_idx: usize,
        version: u64,
        bits: &[bool],
    ) -> Result<(u64, u128)> {
        let phase = *PHASES
            .get(phase_idx)
            .ok_or_else(|| QuilError::InvalidArgument("snapshot phase".into()))?;
        let forest = self
            .forest
            .read()
            .map_err(|_| QuilError::ExecutionUnavailable("forest lock poisoned".into()))?;
        forest
            .app_subtree_layout_checked(app, phase, version, bits)
            .map_err(|e| QuilError::ExecutionUnavailable(format!("phase {phase_idx}: {e}")))?
            .ok_or_else(|| {
                QuilError::ExecutionUnavailable(format!(
                    "the store holds no root of phase {phase_idx} at version {version}"
                ))
            })
    }

    /// A raw-key proof of `key` in phase `phase_idx` of `app`'s unified tree
    /// at `version`, for a key present or not (storage bindings).
    pub fn unified_phase_proof_at(
        &self,
        app: &[u8; 32],
        phase_idx: usize,
        version: u64,
        key: &[u8; 32],
    ) -> Result<quil_forest::subtree_proof::CompactProof> {
        let forest = self
            .forest
            .read()
            .map_err(|_| QuilError::ExecutionUnavailable("forest lock poisoned".into()))?;
        let (_, proof) = forest
            .shard_phase_get_with_proof_raw(app, PHASES[phase_idx], version, key)
            .map_err(|e| {
                QuilError::ExecutionUnavailable(format!("proof at version {version}: {e}"))
            })?;
        Ok(quil_forest::subtree_proof::CompactProof::of(&proof))
    }

    /// One added value at an immutable snapshot version. Membership is checked
    /// in that version before the versioned blob is read; a current value must
    /// never substitute for a retained snapshot's value.
    pub fn unified_phase_value_at(
        &self,
        app: &[u8; 32],
        phase_idx: usize,
        version: u64,
        address: &[u8; 32],
    ) -> Result<Vec<u8>> {
        if phase_idx != 0 && phase_idx != 2 {
            return Err(QuilError::InvalidArgument("snapshot value phase".into()));
        }
        let proof = self.unified_phase_proof_at(app, phase_idx, version, address)?;
        let Some((key, _)) = proof.leaf.filter(|(key, _)| key == address) else {
            return Err(QuilError::ExecutionUnavailable(
                "snapshot value is absent".into(),
            ));
        };
        let shard = ShardKey {
            l1: crate::addressing::get_bloom_filter_indices(app, 256, 3),
            l2: *app,
        };
        let (set, phase) = PHASE_STR[phase_idx];
        self.store
            .load_vertex_underlying_at(
                set,
                phase,
                &shard,
                &[app.as_slice(), key.as_slice()].concat(),
                version,
            )?
            .ok_or_else(|| QuilError::ExecutionUnavailable("snapshot value is not retained".into()))
    }

    /// Every `(app ‖ address, blob)` of phase `phase_idx` whose address
    /// starts with `bits`, in `app`'s unified tree at `version`, ascending by
    /// address. A removal (phases 1 and 3) is its key alone, with an empty
    /// value, however this node holds its tombstone. An added leaf whose blob
    /// is not retained at that version fails the read rather than reading as
    /// absent.
    pub fn unified_phase_entries_at(
        &self,
        app: &[u8; 32],
        phase_idx: usize,
        version: u64,
        bits: &[bool],
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        const PAGE_LEAVES: usize = 4096;
        const PAGE_BYTES: usize = 64 << 20;
        let (first, last) = bit_address_bounds(bits);
        let shard = ShardKey {
            l1: crate::addressing::get_bloom_filter_indices(app, 256, 3),
            l2: *app,
        };
        let (set, phase) = PHASE_STR[phase_idx];
        let mut entries = Vec::new();
        let mut after: Option<[u8; 32]> = None;
        loop {
            let (leaves, more) = {
                let forest = self
                    .forest
                    .read()
                    .map_err(|_| QuilError::ExecutionUnavailable("forest lock poisoned".into()))?;
                forest
                    .serve_leaves(
                        app,
                        PHASES[phase_idx],
                        version,
                        &first,
                        &last,
                        after.as_ref(),
                        PAGE_LEAVES,
                        PAGE_BYTES,
                    )
                    .map_err(|e| {
                        QuilError::ExecutionUnavailable(format!(
                            "subtree leaves at version {version}: {e}"
                        ))
                    })?
            };
            for (key, value) in &leaves {
                let id = [app.as_slice(), key.0.as_slice()].concat();
                if phase_idx % 2 == 1 {
                    entries.push((id, Vec::new()));
                    continue;
                }
                let blob = self
                    .store
                    .load_vertex_underlying_at(set, phase, &shard, &id, version)?
                    .unwrap_or_default();
                if blob.is_empty() && quil_forest::vertex_leaf_size(value) > 0 {
                    return Err(QuilError::ExecutionUnavailable(format!(
                        "the blob of {} (phase {phase_idx}) is not retained at version {version}",
                        hex::encode(&id)
                    )));
                }
                entries.push((id, blob));
            }
            match (more, leaves.last()) {
                (true, Some((key, _))) => after = Some(key.0),
                _ => break,
            }
        }
        Ok(entries)
    }

    // ---- snapshots (unchanged, width-agnostic) --------------------------

    pub fn prepare_snapshot_publication(
        &self,
        root: Vec<u8>,
        frame_number: u64,
    ) -> Result<crate::snapshot::PreparedSnapshotPublication<'_>> {
        self.snapshot_mgr.prepare_publication(root, frame_number)
    }

    pub fn publish_snapshot(&self, root: Vec<u8>, frame_number: u64) {
        self.snapshot_mgr.publish(root, frame_number);
    }

    pub fn publish_snapshot_with_store(
        &self,
        root: Vec<u8>,
        frame_number: u64,
        snapshot: Arc<dyn quil_types::store::SnapshotReadable>,
    ) {
        self.snapshot_mgr
            .publish_with_snapshot(root, frame_number, snapshot);
    }

    pub fn publish_snapshot_capturing(&self, root: Vec<u8>, frame_number: u64) -> Result<bool> {
        match self.store.capture_tree_snapshot()? {
            Some(snap) => {
                self.snapshot_mgr
                    .publish_with_snapshot(root, frame_number, snap);
                Ok(true)
            }
            None => {
                self.snapshot_mgr.publish(root, frame_number);
                Ok(false)
            }
        }
    }

    /// [`Self::publish_snapshot_capturing`] under the vertex adds root of
    /// `roots`, which [`Self::proposal_state_roots`] gave for the shard of
    /// `filter`, if they are still its roots. No commit runs from that check
    /// to the capture, so the snapshot holds what the root commits to. This
    /// never waits for a commit.
    pub fn publish_proposal_snapshot(
        &self,
        filter: &[u8],
        roots: &[Vec<u8>; 4],
        frame_number: u64,
    ) -> Result<ProposalSnapshot> {
        let Some(_guard) = self
            .commit_lock
            .try_lock_to_read()
            .map_err(|_| QuilError::ExecutionUnavailable("snapshot commit lock poisoned".into()))?
        else {
            return Ok(ProposalSnapshot::Busy);
        };
        if self.proposal_state_roots(filter)? != *roots {
            return Ok(ProposalSnapshot::Moved);
        }
        self.publish_snapshot_capturing(roots[0].clone(), frame_number)?;
        Ok(ProposalSnapshot::Published)
    }

    pub fn acquire_snapshot(&self, expected_root: &[u8]) -> Option<GenerationHandle> {
        self.snapshot_mgr.acquire(expected_root)
    }

    /// Hold the commit lock, as a long commit does, until the guard drops;
    /// test utility only.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn hold_commit_lock(&self) -> impl Drop + '_ {
        self.commit_lock.lock().unwrap()
    }

    /// Capture committed state and metadata together, excluding execution's
    /// staged blobs and records. The caller owns the handle and must release it
    /// promptly; this does not add a retained snapshot to the serving cache.
    ///
    /// Waits for no holder once a first capture has returned: with the commit
    /// lock held, it is the view of the lock's last release
    /// ([`CommittedViews`]).
    pub fn capture_committed_snapshot(
        &self,
    ) -> Result<Arc<dyn quil_types::store::SnapshotReadable>> {
        let poisoned =
            |_: ()| QuilError::ExecutionUnavailable("snapshot commit lock poisoned".into());
        let free = self.commit_lock.try_lock_to_read().map_err(poisoned)?;
        if free.is_none() {
            if let Some(view) = self.commit_lock.view.latest() {
                return Ok(view);
            }
        }
        // The lock is free, or there is no view yet: the first reader, or the
        // last capture failed.
        let _guard = match free {
            Some(guard) => guard,
            None => self.commit_lock.lock_to_read().map_err(poisoned)?,
        };
        let view = self.store.capture_tree_snapshot()?.ok_or_else(|| {
            QuilError::ExecutionUnavailable("committed snapshots unsupported by this store".into())
        })?;
        let views = &self.commit_lock.view;
        views.capture.get_or_init(|| {
            let store = self.store.clone();
            Box::new(move || store.capture_tree_snapshot().ok().flatten())
        });
        views.keep(Some(view.clone()));
        Ok(view)
    }

    /// A committed snapshot showing `shard_id` whole
    /// ([`snapshot_sync_incomplete`]): the latest, as
    /// [`Self::capture_committed_snapshot`] takes it, or, while a sync of the
    /// shard is installing or held ([`ForestSyncPlan::hold_view`]), the last
    /// committed one that showed it whole before that sync, kept until a
    /// commit shows the shard whole again. Readers switch from the one to
    /// the other in one step and never see part of a sync. With no whole view
    /// kept, the latest is served as [`WholeServed::Incomplete`]: one is kept
    /// from the first call for the shard on, so a sync a restart left
    /// incomplete has none.
    pub fn capture_whole_snapshot(&self, shard_id: &[u8]) -> Result<WholeSnapshot> {
        let views = &self.commit_lock.view;
        views.watch(shard_id);
        let latest = self.capture_committed_snapshot()?;
        let incomplete = snapshot_sync_incomplete(latest.as_ref(), shard_id)?;
        Ok(views.whole_or_prior(shard_id, latest, incomplete))
    }

    /// Watch `shard_id`'s whole view as [`Self::capture_whole_snapshot`]
    /// does, without a read: called before a sync of the shard starts, it
    /// keeps the view from before that sync for readers that come only
    /// while it installs.
    pub fn watch_whole_view(&self, shard_id: &[u8]) -> Result<()> {
        let views = &self.commit_lock.view;
        views.watch(shard_id);
        let latest = self.capture_committed_snapshot()?;
        if !snapshot_sync_incomplete(latest.as_ref(), shard_id)? {
            views.seed(shard_id, latest);
        }
        Ok(())
    }

    /// The reads [`Self::capture_whole_snapshot`] served from a prior view
    /// of `shard_id`, or refused, since the process started.
    pub fn whole_view_reads(&self, shard_id: &[u8]) -> WholeViewReads {
        self.commit_lock.view.whole_reads(shard_id)
    }

    /// How long the whole view of `shard_id` served in place of the latest
    /// ([`Self::capture_whole_snapshot`]) has been kept, while the latest
    /// committed view shows a sync of the shard installing or held: from the
    /// commit, or the first read or watch, that kept it. None while the
    /// latest shows the shard whole, or with no whole view kept. For that
    /// long the kept view holds a store snapshot open.
    pub fn prior_view_age(&self, shard_id: &[u8]) -> Result<Option<std::time::Duration>> {
        let latest = self.capture_committed_snapshot()?;
        if !snapshot_sync_incomplete(latest.as_ref(), shard_id)? {
            return Ok(None);
        }
        Ok(self.commit_lock.view.whole_age(shard_id))
    }

    /// Forget every whole view kept and its watch, as a restart does: a
    /// sync listed now is read as [`WholeServed::Incomplete`] until a
    /// commit shows its shard whole.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn forget_whole_views_for_test(&self) {
        let forgotten = std::mem::take(
            &mut *self
                .commit_lock
                .view
                .whole
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        drop(forgotten);
    }

    /// Capture a fresh view after the active commit releases its lock. Local
    /// indexes use this to align their snapshot with commit notifications.
    pub fn capture_fresh_committed_snapshot(
        &self,
    ) -> Result<Arc<dyn quil_types::store::SnapshotReadable>> {
        self.capture_fresh_committed_snapshot_with(|| ())
            .map(|(snapshot, ())| snapshot)
    }

    /// Pair a committed snapshot with a local observer's position while the
    /// same forest/commit barriers exclude its notifications. `at_capture`
    /// must only read local state; it must not block or reenter this CRDT.
    pub fn capture_fresh_committed_snapshot_with<T>(
        &self,
        at_capture: impl FnOnce() -> T,
    ) -> Result<(Arc<dyn quil_types::store::SnapshotReadable>, T)> {
        // Out-of-band resets hold the forest barrier across the entire wipe
        // and reseed. Wait until that maintenance completes, so a local index
        // cannot publish a snapshot of the intermediate cleared keyspace.
        let _forest = self.forest_write_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("snapshot forest barrier poisoned".into())
        })?;
        let _guard = self
            .commit_lock
            .lock_to_read()
            .map_err(|_| QuilError::ExecutionUnavailable("snapshot commit lock poisoned".into()))?;
        let snapshot = self.store.capture_tree_snapshot()?.ok_or_else(|| {
            QuilError::ExecutionUnavailable("committed snapshots unsupported by this store".into())
        })?;
        Ok((snapshot, at_capture()))
    }

    /// Capture a full-filter checkpoint without interpreting read failures as
    /// empty state. The forest must use the same persistent database as the
    /// hypergraph store. Persisted phase heads are authoritative here; pending
    /// deltas, blobs and metadata never contribute to the returned checkpoint.
    pub fn capture_committed_shard(&self, filter: &[u8]) -> Result<CommittedShardSnapshot> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("checkpoint commit lock poisoned".into())
        })?;
        self.capture_committed_shard_locked(filter)
    }

    /// Commit recovered metadata only if its input checkpoint still holds.
    /// Application state, its cursor, and pending mutations are untouched.
    /// The recovery progress marker belongs in `records`, so it shares the
    /// same atomic batch as the records it certifies.
    pub fn checkpoint_shard_records(
        &self,
        filter: &[u8],
        expected_roots: &[[u8; 32]; 4],
        cursor_key: &[u8],
        expected_cursor: u64,
        records: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<()> {
        let _guard = self.commit_lock.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("history recovery commit lock poisoned".into())
        })?;
        let current = self.capture_committed_shard_locked(filter)?;
        if current.roots != *expected_roots
            || current.records.read_record(cursor_key)?.as_deref()
                != Some(expected_cursor.to_be_bytes().as_slice())
        {
            return Err(QuilError::ExecutionUnavailable(
                "history recovery checkpoint changed".into(),
            ));
        }
        let txn = self.store.new_transaction(false)?;
        for (key, value) in records {
            if let Err(error) = txn.set(key, value) {
                let _ = txn.abort();
                return Err(error);
            }
        }
        txn.commit()
    }

    fn capture_committed_shard_locked(&self, filter: &[u8]) -> Result<CommittedShardSnapshot> {
        let (app, bits) = quil_forest::decode_shard_filter_or_root(filter, 32)
            .filter(|(_, bits)| bits.len() <= 256)
            .ok_or_else(|| QuilError::InvalidArgument("invalid checkpoint shard filter".into()))?;
        if filter.len() == 33 && filter[32] >= 64 {
            return Err(QuilError::InvalidArgument(
                "aliased legacy checkpoint filter".into(),
            ));
        }
        let app: [u8; 32] = app.try_into().map_err(|_| {
            QuilError::InvalidArgument("invalid checkpoint application address".into())
        })?;
        let forest = self.forest.read().map_err(|_| {
            QuilError::ExecutionUnavailable("checkpoint forest lock poisoned".into())
        })?;
        if !forest.supports_checkpoint_reads() {
            return Err(QuilError::ExecutionUnavailable(
                "checkpoint requires versioned forest storage".into(),
            ));
        }
        let unified = self.unified_tree();
        let shard_id = if unified {
            app.to_vec()
        } else {
            let prefixes = self.app_prefixes(&app);
            let paths = self.shard_bit_paths(&app);
            let matches: Vec<_> = paths
                .iter()
                .enumerate()
                .filter(|(_, p)| **p == bits)
                .collect();
            if paths.len() != prefixes.len() || matches.len() != 1 {
                return Err(QuilError::ExecutionUnavailable(
                    "checkpoint shard layout is unknown or ambiguous".into(),
                ));
            }
            Forest::addr_path_shard_id(&app, &prefixes[matches[0].0])
        };
        let records = self.store.capture_tree_snapshot()?.ok_or_else(|| {
            QuilError::ExecutionUnavailable("committed snapshots unsupported by this store".into())
        })?;
        let read_error =
            |error| QuilError::ExecutionUnavailable(format!("checkpoint forest read: {error}"));
        let mut roots = [[0; 32]; 4];
        for (i, phase) in PHASES.iter().copied().enumerate() {
            let head = forest
                .read_head_version(&shard_id, phase)
                .map_err(read_error)?;
            // The migration importer may have a real version-zero tree without
            // a marker. Never substitute a different app's global forest version.
            let version = head.unwrap_or(0);
            let root = forest
                .shard_phase_root(&shard_id, phase, version)
                .map_err(read_error)?;
            if root.is_none() && head.is_some() {
                return Err(QuilError::ExecutionUnavailable(
                    "checkpoint phase head has no root".into(),
                ));
            }
            roots[i] = if unified && !bits.is_empty() {
                forest
                    .app_subtree_root(&app, phase, version, &bits)
                    .map_err(read_error)?
            } else {
                root.unwrap_or([0; 32])
            };
        }
        Ok(CommittedShardSnapshot { roots, records })
    }

    pub fn acquire_scan_snapshot(&self, id: Option<&[u8; 32]>) -> Option<GenerationHandle> {
        self.snapshot_mgr.acquire_scan(id)
    }

    /// Start a new wallet scan at the current committed store, independently of
    /// historical root publication. A boot-time prover snapshot may remain the
    /// latest published generation while application coins keep changing.
    /// Continuations still use their exact retained identity, never a new view.
    /// A scan started with no commit since the last capture shares that
    /// snapshot (it is the current state), so an archive serving every wallet
    /// no longer takes the commit lock and pins a store snapshot per scan.
    pub fn acquire_or_capture_scan_snapshot(
        &self,
        id: Option<&[u8; 32]>,
    ) -> Result<Option<GenerationHandle>> {
        if id.is_some() {
            return Ok(self.snapshot_mgr.acquire_scan(id));
        }
        if let Some(shared) = self.snapshot_mgr.current_scan(self.commit_lock.releases()) {
            return Ok(Some(shared));
        }
        let _guard = self.commit_lock.lock_to_read().map_err(|_| {
            QuilError::ExecutionUnavailable("scan snapshot commit lock poisoned".into())
        })?;
        // Another scan may have captured while this one waited for the lock.
        let releases = self.commit_lock.releases();
        if let Some(shared) = self.snapshot_mgr.current_scan(releases) {
            return Ok(Some(shared));
        }
        Ok(match self.store.capture_tree_snapshot()? {
            Some(snapshot) => self.snapshot_mgr.publish_current_scan(
                self.forest_version.load(Ordering::SeqCst),
                snapshot,
                releases,
            ),
            None => None,
        })
    }

    /// Capture a new Coin scan snapshot under the forest maintenance lock.
    /// A current shared scan is immutable and needs no maintenance lock.
    /// Reject snapshots with an incomplete sync for this domain.
    pub fn acquire_or_capture_coin_scan_snapshot(
        &self,
        id: Option<&[u8; 32]>,
        domain: &[u8; 32],
    ) -> Result<Option<GenerationHandle>> {
        let check_sync = |view: &GenerationHandle| -> Result<()> {
            if let Some(records) = view.db_snapshot.as_ref() {
                if snapshot_sync_incomplete(records.as_ref(), domain)? {
                    return Err(QuilError::ExecutionUnavailable(
                        "Coin scan snapshot contains an incomplete sync".into(),
                    ));
                }
            }
            Ok(())
        };
        if id.is_none() {
            if let Some(shared) = self.snapshot_mgr.current_scan(self.commit_lock.releases()) {
                check_sync(&shared)?;
                return Ok(Some(shared));
            }
        }
        let _forest_guard = self.lock_forest_writes();
        let snapshot = self.acquire_or_capture_scan_snapshot(id)?;
        if let Some(view) = snapshot.as_ref() {
            check_sync(view)?;
        }
        Ok(snapshot)
    }

    /// See [`SnapshotManager::scan_remaining`].
    pub fn scan_snapshot_remaining(&self, id: &[u8; 32]) -> Option<std::time::Duration> {
        self.snapshot_mgr.scan_remaining(id)
    }

    pub fn known_snapshot_roots(&self) -> Vec<Vec<u8>> {
        self.snapshot_mgr.known_roots()
    }

    /// Keep store snapshots only on the newest `limit` published generations
    /// (see [`SnapshotManager::set_pinned_limit`]).
    pub fn set_snapshot_pinned_limit(&self, limit: usize) {
        self.snapshot_mgr.set_pinned_limit(limit);
    }

    /// Release published-generation snapshots past their pin window and
    /// expired scans, then count those held (see
    /// [`SnapshotManager::release_expired`]). For a periodic caller.
    pub fn release_expired_snapshots(&self) -> Option<crate::snapshot::HeldSnapshots> {
        self.snapshot_mgr.release_expired()
    }

    pub fn close_snapshots(&self) {
        self.snapshot_mgr.close();
    }

    pub fn reopen_snapshots(&self) {
        self.snapshot_mgr.reopen();
    }

    /// Commit the current per-shard contents into the forest, returning each
    /// shard's four phase roots + rollup. Thin wrapper over [`commit`] kept for
    /// callers that want the rollup form.
    pub fn commit_to_forest(
        &self,
        frame_number: u64,
    ) -> Result<HashMap<ShardKey, quil_forest::ShardRoots>> {
        let commits = self.commit(frame_number)?;
        let mut out = HashMap::new();
        for (sk, roots) in commits {
            let mut phase_roots = [[0u8; 32]; 4];
            for (i, r) in roots.iter().enumerate().take(4) {
                if r.len() == 32 {
                    phase_roots[i].copy_from_slice(r);
                }
            }
            out.insert(
                sk,
                quil_forest::ShardRoots {
                    commitment: rollup_phase_roots(&phase_roots),
                    phase_roots,
                },
            );
        }
        Ok(out)
    }
}

/// Raw leaf count and live size per shard id.
type SizeBuckets = HashMap<Vec<u8>, (u64, i128)>;

/// KV key for the persisted per-sub-shard live-size buckets (one small blob).
/// A writer that adds an application's tree without its buckets deletes the
/// record; the next [`HypergraphCrdt::warm_sizes`] then counts them all.
pub const SIZE_BUCKETS_KEY: &[u8] = b"hgsz:buckets";
/// Marker: the forest Merkle-sum size index has been backfilled over this DB's
/// pre-existing tree ([`HypergraphCrdt::warm_size_index`]). Present ⇒ the index
/// is warm and kept so by write-time maintenance; absent ⇒ backfill on boot.
const SIZE_INDEX_SEEDED_KEY: &[u8] = b"hgsz:seeded";
/// Marker: sizes count every committed leaf exactly
/// ([`HypergraphCrdt::activate_exact_sizes`]), and the persisted buckets do.
/// Its value is the rule's version; another value or none rebuilds.
const SIZE_EXACT_KEY: &[u8] = b"hgsz:exact";
/// Version 2 rebuilds buckets persisted before synced state was counted
/// (a node that received an application by sync counted none of it).
const SIZE_EXACT_VERSION: &[u8] = b"2";

/// Add `(bucket, count, size)` changes to a size bucket map.
fn apply_size_changes(m: &mut SharedMap<Vec<u8>, (u64, i128)>, changes: &[(Vec<u8>, i64, i128)]) {
    for (key, count, size) in changes {
        let (counted, sized) = m.get(key).copied().unwrap_or((0, 0));
        m.insert(
            key.clone(),
            (
                counted.saturating_add_signed(*count),
                sized.saturating_add(*size),
            ),
        );
    }
}

/// `[count u32][ (klen u32)(shard_id)(count u64)(size i128) ]*` — the persisted
/// per-sub-shard `(raw_count, live_size)` map. Small (one entry per sub-shard).
fn serialize_buckets<'a>(
    buckets: impl IntoIterator<Item = (&'a Vec<u8>, &'a (u64, i128))>,
) -> Vec<u8> {
    let mut out = vec![0; 4];
    let mut count = 0u32;
    for (k, (c, s)) in buckets {
        count += 1;
        out.extend_from_slice(&(k.len() as u32).to_be_bytes());
        out.extend_from_slice(k);
        out.extend_from_slice(&c.to_be_bytes());
        out.extend_from_slice(&s.to_be_bytes());
    }
    out[..4].copy_from_slice(&count.to_be_bytes());
    out
}

/// The map [`serialize_buckets`] wrote, or `None` unless the record is whole.
fn deserialize_buckets(record: &[u8]) -> Option<HashMap<Vec<u8>, (u64, i128)>> {
    let (entries, mut rest) = record.split_first_chunk::<4>()?;
    let mut m = HashMap::new();
    for _ in 0..u32::from_be_bytes(*entries) {
        let (key_len, tail) = rest.split_first_chunk::<4>()?;
        let (key, tail) = tail.split_at_checked(u32::from_be_bytes(*key_len) as usize)?;
        let (count, tail) = tail.split_first_chunk::<8>()?;
        let (size, tail) = tail.split_first_chunk::<16>()?;
        m.insert(
            key.to_vec(),
            (u64::from_be_bytes(*count), i128::from_be_bytes(*size)),
        );
        rest = tail;
    }
    rest.is_empty().then_some(m)
}

/// `error` with the step of the size accounting that failed.
fn size_error(step: &str, error: QuilError) -> QuilError {
    QuilError::ExecutionUnavailable(format!("could not {step}: {error}"))
}

/// The lowest and highest data address a 64-byte id matching `path` can have:
/// the path's bits past the 32-byte application are the address's leading
/// bits ([`id_matches_path`] reads the id as one bit string).
fn path_address_bounds(path: &[i32]) -> ([u8; 32], [u8; 32]) {
    let (mut lower, mut upper) = ([0u8; 32], [0xFFu8; 32]);
    for (level, &nibble) in path.iter().enumerate() {
        for j in 0..6 {
            let Some(bit) = (level * 6 + j).checked_sub(256) else {
                continue;
            };
            if bit >= 256 {
                return (lower, upper);
            }
            let mask = 0x80u8 >> (bit % 8);
            if (nibble >> (5 - j)) & 1 == 1 {
                lower[bit / 8] |= mask;
            } else {
                upper[bit / 8] &= !mask;
            }
        }
    }
    (lower, upper)
}

/// The lowest and highest 32-byte addresses that start with `bits`.
fn bit_address_bounds(bits: &[bool]) -> ([u8; 32], [u8; 32]) {
    let (mut lower, mut upper) = ([0u8; 32], [0xFFu8; 32]);
    for (bit, &set) in bits.iter().take(256).enumerate() {
        let mask = 0x80u8 >> (bit % 8);
        if set {
            lower[bit / 8] |= mask;
        } else {
            upper[bit / 8] &= !mask;
        }
    }
    (lower, upper)
}

/// The address just below `address`, `None` below zero.
fn address_before(address: &[u8; 32]) -> Option<[u8; 32]> {
    let mut before = *address;
    let index = before.iter().rposition(|&b| b != 0)?;
    before[index] -= 1;
    before[index + 1..].fill(0xFF);
    Some(before)
}

/// Whether an id's 6-bit-nibble representation begins with `path`. The KZG
/// vector trie branched 64-ary (6 bits per level); the PoRep path is such a
/// nibble sequence. Bytes are big-endian bit order.
fn id_matches_path(id: &[u8], path: &[i32]) -> bool {
    for (level, &nib) in path.iter().enumerate() {
        let bit = level * 6;
        let byte = bit / 8;
        if byte >= id.len() {
            return false;
        }
        // Extract 6 bits starting at absolute bit offset `bit`.
        let mut acc: u32 = 0;
        for j in 0..6 {
            let b = bit + j;
            let by = b / 8;
            if by >= id.len() {
                return false;
            }
            let bitval = (id[by] >> (7 - (b % 8))) & 1;
            acc = (acc << 1) | bitval as u32;
        }
        if acc as i32 != nib {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod size_index_tests {
    use super::*;
    use crate::testing::{MemStore, StubProver};
    use std::sync::Arc;

    fn crdt() -> HypergraphCrdt {
        HypergraphCrdt::new(Arc::new(MemStore::new()), Arc::new(StubProver))
    }

    /// The size records' text keys start with the byte the store's prefix
    /// table declares for them, so no other keyspace can take it.
    #[test]
    fn size_record_keys_start_with_their_declared_prefix() {
        for key in [SIZE_BUCKETS_KEY, SIZE_INDEX_SEEDED_KEY, SIZE_EXACT_KEY] {
            let text = String::from_utf8_lossy(key);
            assert!(text.starts_with("hgsz:"), "{text}");
            assert_eq!(key[0], quil_store::encoding::SIZE_RECORD, "{text}");
        }
    }

    #[test]
    fn selective_phase_serialization_preserves_canonical_bytes_and_pending_overlay() {
        let store = Arc::new(MemStore::new());
        let hg = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
        let shard = ShardKey {
            l1: [1, 2, 3],
            l2: [0x42; 32],
        };
        let keys = [vec![0x00; 64], vec![0x03; 64], vec![0x04; 64]];
        let txn = store.new_transaction(false).unwrap();
        for (phase_idx, (set, phase)) in PHASE_STR.iter().enumerate() {
            for (idx, key) in keys.iter().enumerate() {
                store
                    .save_vertex_underlying(
                        txn.as_ref(),
                        set,
                        phase,
                        &shard,
                        key,
                        &[phase_idx as u8, idx as u8],
                    )
                    .unwrap();
            }
            hg.pending_blobs.write().unwrap().insert(
                (shard.clone(), phase_idx),
                [
                    (keys[0].clone(), vec![9, phase_idx as u8]),
                    (vec![0x01; 64], vec![8]),
                ]
                .into_iter()
                .collect(),
            );
        }
        txn.commit().unwrap();
        for path in [
            vec![],
            vec![0],
            vec![0, 0],
            vec![1],
            vec![63],
            vec![64],
            vec![-1],
            vec![0; 86],
        ] {
            let mut expected = Vec::new();
            for (phase_idx, (set, phase)) in PHASE_STR.iter().enumerate() {
                let mut rows = BTreeMap::new();
                store
                    .for_each_vertex_underlying(set, phase, &shard, &mut |key, blob| {
                        if id_matches_path(&key, &path) {
                            rows.insert(key, blob);
                        }
                    })
                    .unwrap();
                for (key, blob) in &hg.pending_blobs.read().unwrap()[&(shard.clone(), phase_idx)] {
                    if id_matches_path(key, &path) {
                        rows.insert(key.clone(), blob.clone());
                    }
                }
                expected.push(phase_idx as u8);
                expected.extend_from_slice(&(rows.len() as u32).to_be_bytes());
                for (key, blob) in rows {
                    expected.extend_from_slice(&(key.len() as u32).to_be_bytes());
                    expected.extend_from_slice(&key);
                    expected.extend_from_slice(&(blob.len() as u32).to_be_bytes());
                    expected.extend_from_slice(&blob);
                }
            }
            assert_eq!(
                hg.serialize_phase_subtrees(&shard, &path).unwrap(),
                expected,
                "path {path:?}"
            );
        }
    }

    /// The world size is recorded per materialized frame with the prover root
    /// (even when the root is degenerate) and pruned with the same bound.
    #[test]
    fn world_size_recorded_with_each_frame() {
        let hg = crdt();
        assert_eq!(hg.world_size_at(7), None);
        hg.record_prover_root(7, vec![1; 32]);
        assert_eq!(hg.world_size_at(7), Some(0));
        hg.add_vertex(&at([0x42; 32], 0, 1, 2), &vec![9u8; 512])
            .unwrap();
        hg.record_prover_root(8, Vec::new());
        let grown = hg.world_size_at(8).unwrap();
        assert!(grown > 0, "recorded size reflects state at that frame");
        assert_eq!(
            hg.world_size_at(7),
            Some(0),
            "earlier frames keep their size"
        );
        for frame in 9..300 {
            hg.record_prover_root(frame, vec![1; 32]);
        }
        assert_eq!(hg.world_size_at(7), None);
        assert!(hg.world_size_at(299).is_some());
    }

    /// A coin-shaped vertex whose data-address top bits route it to a shard.
    /// The binary grid `[0]`/`[1]` the tests below use resolves to the one-bit
    /// paths `0`/`1`, so byte0's top bit selects the shard (`< 0x80` → `[0]`,
    /// `>= 0x80` → `[1]`); the rest disambiguates the leaf.
    fn at(app: [u8; 32], b0: u8, b1: u8, b2: u8) -> Location {
        Location {
            app_address: app,
            data_address: {
                let mut a = [0u8; 32];
                a[0] = b0;
                a[1] = b1;
                a[2] = b2;
                a
            },
        }
    }

    /// The forest Merkle-sum aggregate (`forest_app_buckets`) MUST produce
    /// byte-identical per-shard `(count, size)` to the legacy full-leaf scan
    /// (`scan_app_buckets`). The per-shard basis is consensus-relevant (reward +
    /// join gate), so the O(depth) fast path can't change any value. This is the
    /// pure-adds case across a 2-way split grid — the split/rebucket path the
    /// localnet genesis shard is too small to exercise.
    #[test]
    fn forest_buckets_match_scan_adds_split() {
        let app = [7u8; 32];
        let c = crdt();
        c.set_unified_tree(true);
        // Binary split grid: shard `[0]` (top address bit 0) and `[1]` (bit 1).
        c.set_app_shard_prefixes(app, vec![vec![0u32], vec![1u32]]);
        // Three leaves under `[0]` (byte0 0x00) + one under `[1]` (byte0 0x80).
        c.add_vertex(&at(app, 0x00, 0xFF, 0x11), b"coin-a").unwrap();
        c.add_vertex(&at(app, 0x00, 0xFE, 0x22), b"coin-bb")
            .unwrap();
        c.add_vertex(&at(app, 0x00, 0xF0, 0x33), b"coin-ccc")
            .unwrap();
        c.add_vertex(&at(app, 0x80, 0xAB, 0x44), b"coin-dddd")
            .unwrap();
        c.commit(1).unwrap();

        let mut scan = HashMap::new();
        c.scan_app_buckets(&app, &mut scan).unwrap();
        let mut forest = HashMap::new();
        c.forest_app_buckets(&app, &mut forest).unwrap();

        assert!(
            scan.values().any(|(cnt, _)| *cnt > 0),
            "precondition: scan found leaves (grid/version wired)"
        );
        assert!(
            nonzero(&scan).len() >= 2,
            "precondition: leaves populate both shards\nscan={scan:?}"
        );
        assert_eq!(
            forest, scan,
            "forest Merkle-sum buckets must equal the leaf-scan buckets\n\
             forest={forest:?}\nscan={scan:?}"
        );
    }

    /// Same equality invariant, now stressing the removes paths that most diverge
    /// between the two code sides: `scan_app_buckets` excludes a removed leaf from
    /// `live_size` (but still counts it in `raw_count`), while the forest retains
    /// the add leaf and nets it out via the sized removes tombstone. Covers a spent
    /// coin, a DOUBLE remove (tombstone must re-stamp the same size, not zero it), a
    /// removed-but-never-added placeholder, and a removed hyperedge.
    #[test]
    fn forest_buckets_match_scan_with_removes() {
        let app = [8u8; 32];
        let c = crdt();
        c.set_unified_tree(true);
        c.set_app_shard_prefixes(app, vec![vec![0u32], vec![1u32]]);
        c.add_vertex(&at(app, 0x00, 0xFF, 0x11), b"coin-a").unwrap();
        c.add_vertex(&at(app, 0x80, 0xAB, 0x44), b"coin-dddd")
            .unwrap();
        // Add then remove a leaf under `[0]` — a spent coin, removed TWICE (the
        // second remove must not zero the tombstone's recorded size).
        let spent = at(app, 0x00, 0x12, 0x99);
        c.add_vertex(&spent, b"spent-coin-xyz").unwrap();
        c.remove_vertex(&spent).unwrap();
        c.remove_vertex(&spent).unwrap();
        // Remove an id that was never added — an empty add placeholder + tombstone.
        c.remove_vertex(&at(app, 0x00, 0x77, 0x77)).unwrap();
        // A live hyperedge and a removed one under `[1]`.
        c.add_hyperedge(&at(app, 0x80, 0x01, 0x02), b"edge-live")
            .unwrap();
        let dead_edge = at(app, 0x80, 0x03, 0x04);
        c.add_hyperedge(&dead_edge, b"edge-dead-longer").unwrap();
        c.remove_hyperedge(&dead_edge).unwrap();
        c.commit(1).unwrap();

        let mut scan = HashMap::new();
        c.scan_app_buckets(&app, &mut scan).unwrap();
        let mut forest = HashMap::new();
        c.forest_app_buckets(&app, &mut forest).unwrap();

        assert!(
            nonzero(&scan).len() >= 2,
            "precondition: leaves populate both shards\nscan={scan:?}"
        );
        assert_eq!(
            forest, scan,
            "forest vs scan must agree under removes (spent, double-remove, \
             never-added, removed hyperedge)\nforest={forest:?}\nscan={scan:?}"
        );
    }

    /// Buckets holding nothing: incremental counting may keep one where a
    /// rebuild creates none.
    fn nonzero(buckets: &HashMap<Vec<u8>, (u64, i128)>) -> HashMap<Vec<u8>, (u64, i128)> {
        buckets
            .iter()
            .filter(|(_, value)| **value != (0, 0))
            .map(|(key, value)| (key.clone(), *value))
            .collect()
    }

    /// Exact sizes count every mutation as the change in its leaf's size, so
    /// the incremental buckets equal the size index's rebuild and the leaf
    /// scan through overwrites, a removed vertex added again (larger, and
    /// smaller so that its shard's raw sum turns negative), a removal repeated
    /// after such an add, an add after a removal of a never-added vertex, and
    /// hyperedge overwrites and removals.
    #[test]
    fn exact_sizes_match_forest_and_scan_through_overwrites_and_readds() {
        let app = [9u8; 32];
        let c = crdt();
        c.set_unified_tree(true);
        c.set_app_shard_prefixes(app, vec![vec![0u32], vec![1u32]]);
        assert!(c.activate_exact_sizes(&[app]).unwrap().is_some());
        assert!(c.activate_exact_sizes(&[app]).unwrap().is_none(), "once");
        // Shard `[0]`: a coin overwritten larger, then smaller.
        let coin = at(app, 0x00, 0x01, 0x01);
        c.add_vertex(&coin, b"coin-aaaa").unwrap();
        c.commit(1).unwrap();
        c.add_vertex(&coin, b"coin-aaaa-grown").unwrap();
        c.add_vertex(&coin, b"coin").unwrap();
        // Removed, added again larger, removed again after a commit.
        let spent = at(app, 0x00, 0x02, 0x02);
        c.add_vertex(&spent, b"spent").unwrap();
        c.remove_vertex(&spent).unwrap();
        c.add_vertex(&spent, b"spent-again-larger").unwrap();
        c.commit(2).unwrap();
        c.remove_vertex(&spent).unwrap();
        // Removed before any add, then added.
        let early = at(app, 0x00, 0x03, 0x03);
        c.remove_vertex(&early).unwrap();
        c.add_vertex(&early, b"added-after-removal").unwrap();
        // Hyperedges: an overwrite, and an add after a removal (ignored).
        let edge = at(app, 0x00, 0x05, 0x05);
        c.add_hyperedge(&edge, b"edge").unwrap();
        c.add_hyperedge(&edge, b"edge-rewritten").unwrap();
        let dead = at(app, 0x00, 0x04, 0x04);
        c.add_hyperedge(&dead, b"dead-edge").unwrap();
        c.remove_hyperedge(&dead).unwrap();
        c.add_hyperedge(&dead, b"dead-edge-again").unwrap();
        // Shard `[1]` (the binary grid's top address bit set): a removed
        // vertex added again smaller.
        let shrunk = at(app, 0x80, 0x01, 0x01);
        c.add_vertex(&shrunk, b"a-long-original-value").unwrap();
        c.commit(3).unwrap();
        c.remove_vertex(&shrunk).unwrap();
        c.add_vertex(&shrunk, b"x").unwrap();
        c.add_vertex(&at(app, 0x80, 0x02, 0x02), b"coin-b").unwrap();
        c.commit(4).unwrap();

        let kept =
            deserialize_buckets(&serialize_buckets(c.sub_meta.read().unwrap().iter())).unwrap();
        let incremental = nonzero(&kept);
        let mut forest = HashMap::new();
        c.forest_app_buckets(&app, &mut forest).unwrap();
        let mut scan = HashMap::new();
        c.scan_app_buckets(&app, &mut scan).unwrap();
        let expected: HashMap<Vec<u8>, (u64, i128)> = [
            (Forest::addr_path_shard_id(&app, &[0]), (3, 4 + 19 + 14)),
            (Forest::addr_path_shard_id(&app, &[1]), (2, 1 - 21 + 6)),
        ]
        .into_iter()
        .collect();
        assert_eq!(incremental, expected, "incremental buckets");
        assert_eq!(nonzero(&forest), expected, "size index rebuild");
        assert_eq!(nonzero(&scan), expected, "leaf scan");
        assert_eq!(
            c.total_size(),
            BigInt::from(37),
            "a negative shard counts 0"
        );
    }

    /// Switching with mutations staged under the legacy rule recounts them,
    /// persists only the committed buckets, and a CRDT opened later over the
    /// same store keeps the rule.
    #[test]
    fn exact_sizes_recount_staged_mutations_and_persist_the_rule() {
        let store = Arc::new(MemStore::new());
        let c = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
        let app = [10u8; 32];
        let coin = at(app, 0x00, 0x01, 0x01);
        c.add_vertex(&coin, b"original").unwrap();
        c.commit(1).unwrap();
        c.add_vertex(&coin, b"rewritten-value").unwrap();
        assert_eq!(c.total_size(), BigInt::from(23), "legacy rule");
        let rebuild = c.activate_exact_sizes(&[app]).unwrap().unwrap();
        assert_eq!(
            (rebuild.apps, rebuild.shards, rebuild.staged_leaves),
            (1, 1, 1)
        );
        assert_eq!(c.total_size(), BigInt::from(15));
        let key = Forest::addr_path_shard_id(&app, &[]);
        assert_eq!(c.persisted_size_bucket(&key), Some((1, 8)), "committed");
        c.commit(2).unwrap();
        assert_eq!(c.persisted_size_bucket(&key), Some((1, 15)));
        let reopened = HypergraphCrdt::new(store, Arc::new(StubProver));
        assert!(!reopened.exact_sizes());
        reopened.warm_sizes(&[app]).unwrap();
        assert!(reopened.exact_sizes(), "the marker keeps the rule");
        assert_eq!(reopened.total_size(), BigInt::from(15));
        reopened.add_vertex(&coin, b"short").unwrap();
        assert_eq!(reopened.total_size(), BigInt::from(5));
    }

    /// Before the switch the legacy rule stands: an overwrite and an add
    /// after a removal each count their full size.
    #[test]
    fn legacy_sizes_are_unchanged_before_the_switch() {
        let c = crdt();
        let coin = at([11u8; 32], 0x00, 0x01, 0x01);
        c.add_vertex(&coin, b"original").unwrap();
        c.add_vertex(&coin, b"replaced").unwrap();
        assert_eq!(c.total_size(), BigInt::from(16));
        c.remove_vertex(&coin).unwrap();
        assert_eq!(c.total_size(), BigInt::from(8));
        c.add_vertex(&coin, b"again").unwrap();
        assert_eq!(c.total_size(), BigInt::from(13));
    }
}

#[cfg(test)]
mod sync_value_binding_tests {
    use super::*;
    use crate::testing::{CrdtTreeReader, MemStore, StubProver};

    fn crdt() -> Arc<HypergraphCrdt> {
        let crdt = HypergraphCrdt::new(Arc::new(MemStore::new()), Arc::new(StubProver));
        Arc::new(crdt)
    }

    fn blob(key: &[u8], value: &[u8], hash_target: &[u8]) -> Vec<u8> {
        let mut tree = quil_tries::VectorCommitmentTree::new();
        tree.insert(&[0xff; 32], &[7; 32], &[], &BigInt::from(32))
            .unwrap();
        tree.insert(key, value, hash_target, &BigInt::from(value.len()))
            .unwrap();
        quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap()
    }

    /// Install `blob` as the one GLOBAL vertex at `data_address` on a fresh
    /// node, by a sync from a node that holds it.
    fn sync_one(data_address: [u8; 32], blob: &[u8]) -> Result<()> {
        sync_into([0xff; 32], data_address, blob)
    }

    /// [`sync_one`] into the shard of `address`.
    fn sync_into(address: [u8; 32], data_address: [u8; 32], blob: &[u8]) -> Result<()> {
        let archive = crdt();
        let location = Location {
            app_address: address,
            data_address,
        };
        archive.add_vertex(&location, blob).unwrap();
        archive.commit(1).unwrap();
        let (version, root) = archive.serve_forest_head(&address, 0).unwrap();
        let reader = CrdtTreeReader {
            source: archive,
            shard_id: address.to_vec(),
            phase: 0,
        };
        let target = crdt();
        let mut plan = target
            .prepare_phase_sync(
                &reader,
                version,
                &address,
                0,
                &[],
                Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
                None,
            )
            .unwrap();
        target.apply_sync_chunk(&mut plan, &[blob.to_vec()])
    }

    /// GLOBAL records carry no `hash_target` leaf. Once the binding is
    /// scheduled, a synced GLOBAL vertex whose field the authenticated leaf
    /// does not bind is refused; the metadata vertex may seal sub-trees,
    /// bound by their content digest.
    #[test]
    fn a_scheduled_binding_refuses_a_global_vertex_with_an_unbound_field() {
        let bound = blob(&[4], &[0xaa; 8], &[]);
        let unbound = blob(&[4], &[0xaa; 8], &[0xbb; 8]);
        let mut sub = quil_tries::VectorCommitmentTree::new();
        sub.insert(&[0], b"configuration", &[], &BigInt::from(13))
            .unwrap();
        let sealed = blob(
            &[16 << 2],
            &quil_tries::serialize_go_tree(sub.root.as_ref()).unwrap(),
            &sub.content_digest(),
        );
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(Some(u64::MAX));
        assert!(sync_one([1; 32], &unbound).is_ok(), "inert until scheduled");
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(Some(10));
        assert!(sync_one([1; 32], &bound).is_ok());
        assert!(sync_one([1; 32], &unbound).is_err());
        assert!(sync_one([0xff; 32], &sealed).is_ok());
        assert!(sync_one([0xff; 32], &unbound).is_err());
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(None);
    }

    /// A confidential field's canonical bytes: `commitment`, a KEM ciphertext,
    /// a nonce and `aead_len` AEAD bytes, whose contents a sync never reads.
    fn confidential(commitment: &[u8; 32], aead_len: usize) -> Vec<u8> {
        let mut field = commitment.to_vec();
        field.extend_from_slice(&[0x5a; 1039 + 12]);
        field.extend_from_slice(&(aead_len as u32).to_le_bytes());
        field.resize(field.len() + aead_len, 0xa5);
        field
    }

    /// A pre-2.1 verifiable encryption's 621 bytes, ending in `statement`.
    fn legacy_verenc(statement: &[u8; 57]) -> Vec<u8> {
        let mut field = vec![0x6b; 564];
        field.extend_from_slice(statement);
        field
    }

    /// Sync each of `cases` alone into an application shard; each must be
    /// refused.
    fn refused_on_an_app_shard(cases: Vec<(&str, Vec<u8>)>) {
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(Some(0));
        for (case, blob) in cases {
            if sync_into([0x2a; 32], [1; 32], &blob).is_ok() {
                quil_types::consensus::set_vertex_value_binding_epoch_for_thread(None);
                panic!("UNBOUND-FIELD: an application-shard sync installed {case}");
            }
        }
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(None);
    }

    /// A leaf with a `hash_target` commits the target, not its value. On
    /// an application shard a source serves a field whose value that target
    /// does not bind: a coin position moved into the target beside a forged
    /// one, an arbitrary target, a sealed sub-tree under another digest, and
    /// encrypted fields under another commitment or statement. Each is
    /// refused, as on GLOBAL.
    #[test]
    fn an_app_shard_sync_refuses_a_field_its_hash_target_does_not_bind() {
        let mut sub = quil_tries::VectorCommitmentTree::new();
        sub.insert(&[0], b"forged configuration", &[], &BigInt::from(20))
            .unwrap();
        let sub = quil_tries::serialize_go_tree(sub.root.as_ref()).unwrap();
        // Coin position key `[4 << 2]`; a token's configuration `[16 << 2]`.
        refused_on_an_app_shard(vec![
            (
                "a forged coin position",
                blob(&[4 << 2], &900_001u64.to_be_bytes(), &3u64.to_be_bytes()),
            ),
            (
                "a field under an arbitrary target",
                blob(&[0; 8], &[0xcc; 64], &[0xee; 32]),
            ),
            (
                "a sealed sub-tree under another digest",
                blob(&[16 << 2], &sub, &[0xdd; 64]),
            ),
            (
                "a confidential field under another commitment",
                blob(&[0; 8], &confidential(&[0x11; 32], 48), &[0x22; 32]),
            ),
            (
                "a verifiable encryption under another statement",
                blob(&[0; 8], &legacy_verenc(&[0x33; 57]), &[0x44; 57]),
            ),
        ]);
    }

    /// Encrypted fields bind their value through the commitment or statement
    /// inside it, so they install at the index keys they live at and nowhere
    /// else: elsewhere an honest 32- or 57-byte field, moved into the target,
    /// would be served behind a fabricated ciphertext.
    #[test]
    fn an_app_shard_sync_binds_encrypted_fields_only_at_index_keys() {
        let (commitment, statement) = ([0x11; 32], [0x33; 57]);
        let at_index = [
            blob(&[0; 8], &confidential(&commitment, 48), &commitment),
            blob(&1u64.to_be_bytes(), &legacy_verenc(&statement), &statement),
        ];
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(Some(0));
        for field in at_index {
            let synced = sync_into([0x2a; 32], [1; 32], &field);
            assert!(
                synced.is_ok(),
                "an encrypted field at its index installs: {synced:?}"
            );
        }
        // A coin's owner `[1 << 2]` and commitment `[2 << 2]` keys.
        refused_on_an_app_shard(vec![
            (
                "a 32-byte field behind a confidential field",
                blob(&[1 << 2], &confidential(&commitment, 48), &commitment),
            ),
            (
                "a 57-byte field behind a verifiable encryption",
                blob(&[2 << 2], &legacy_verenc(&statement), &statement),
            ),
        ]);
    }

    /// `serialized` with every stored commitment and size dropped (a reader
    /// recomputes or ignores them) and a root prefix none of its keys share,
    /// padded back to its length: the same leaves in the same order, none
    /// of them where a reader looks for it by key.
    fn unnavigable(serialized: &[u8]) -> Vec<u8> {
        fn strip(node: &mut quil_tries::VectorCommitmentNode) {
            match node {
                quil_tries::VectorCommitmentNode::Leaf(leaf) => {
                    leaf.commitment.clear();
                    leaf.size = BigInt::from(0);
                }
                quil_tries::VectorCommitmentNode::Branch(branch) => {
                    branch.commitment.clear();
                    branch.size = BigInt::from(0);
                    for child in branch.children.iter_mut().flatten() {
                        strip(child);
                    }
                }
            }
        }
        let mut root = quil_tries::deserialize_go_tree(serialized)
            .unwrap()
            .unwrap();
        strip(&mut root);
        let quil_tries::VectorCommitmentNode::Branch(branch) = &mut root else {
            panic!("precondition: a tree of several fields");
        };
        branch.prefix = vec![63];
        let mut forged = quil_tries::serialize_go_tree(Some(&root)).unwrap();
        assert!(
            forged.len() <= serialized.len(),
            "precondition: room in the dropped fields"
        );
        forged.resize(serialized.len(), 0);
        forged
    }

    /// Install `honest`, then refuse `forged` served for the same
    /// authenticated leaf, as `case`, on an application shard.
    fn refused_for_the_honest_leaf(case: &str, honest: &[u8], forged: Vec<u8>) {
        assert_eq!(
            quil_tries::vertex_leaf_value(&forged).unwrap(),
            quil_tries::vertex_leaf_value(honest).unwrap(),
            "precondition: {case} keeps the authenticated leaf"
        );
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(Some(0));
        let synced = sync_into([0x2a; 32], [1; 32], honest);
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(None);
        assert!(synced.is_ok(), "the honest blob installs: {synced:?}");
        refused_on_an_app_shard(vec![(case, forged)]);
    }

    /// A sealed sub-tree's target: its content digest.
    fn seal_digest(tree: &quil_tries::VectorCommitmentTree) -> Vec<u8> {
        tree.content_digest()
    }

    /// Sealed shape: A sealed sub-tree's content digest binds its
    /// leaves in tree order, not the shape its reader navigates by key. A
    /// source keeps a token configuration's leaves and their order under a
    /// root prefix none of its keys share: the digest and the authenticated
    /// leaf still match, and the node reads a configuration with no field
    /// (each one its default). The sync must refuse it.
    #[test]
    fn an_app_shard_sync_refuses_a_sealed_sub_tree_its_reader_cannot_navigate() {
        let mut sub = quil_tries::VectorCommitmentTree::new();
        for (i, field) in [&b"mint"[..], b"units", b"supply", b"name", b"symbol"]
            .into_iter()
            .enumerate()
        {
            sub.insert(&[(i as u8) << 2], field, &[], &BigInt::from(field.len()))
                .unwrap();
        }
        let honest = quil_tries::serialize_go_tree(sub.root.as_ref()).unwrap();
        let forged = unnavigable(&honest);
        let read = quil_tries::VectorCommitmentTree {
            root: quil_tries::deserialize_go_tree(&forged).unwrap(),
        };
        assert_eq!(seal_digest(&read), seal_digest(&sub));
        assert_eq!(
            read.get(&[2 << 2]),
            None,
            "precondition: the field is hidden"
        );
        let digest = seal_digest(&sub);
        refused_for_the_honest_leaf(
            "a sealed sub-tree its reader cannot navigate",
            &blob(&[16 << 2], &honest, &digest),
            blob(&[16 << 2], &forged, &digest),
        );
    }

    /// Vertex shape: The vertex commitment binds each field's key and
    /// slot and each inner branch's prefix, but not the root's own prefix. A
    /// source serves a coin's fields under a root prefix none of its keys
    /// share: the authenticated leaf still matches, and the node finds no
    /// field of the coin (it reads no coin there). The sync must refuse it.
    #[test]
    fn an_app_shard_sync_refuses_a_vertex_its_reader_cannot_navigate() {
        let mut coin = quil_tries::VectorCommitmentTree::new();
        // A coin's frame, owner, commitment and position keys.
        let fields: [(u8, &[u8]); 4] = [
            (0, &[1; 8]),
            (1 << 2, &[2; 32]),
            (2 << 2, &[3; 56]),
            (4 << 2, &[4; 8]),
        ];
        for (key, value) in fields {
            coin.insert(&[key], value, &[], &BigInt::from(value.len()))
                .unwrap();
        }
        let honest = quil_tries::serialize_go_tree(coin.root.as_ref()).unwrap();
        let forged = unnavigable(&honest);
        let read = quil_tries::VectorCommitmentTree {
            root: quil_tries::deserialize_go_tree(&forged).unwrap(),
        };
        assert_eq!(
            read.get(&[4 << 2]),
            None,
            "precondition: the field is hidden"
        );
        refused_for_the_honest_leaf("a vertex its reader cannot navigate", &honest, forged);
    }

    /// Only vertex adds hold field trees their readers read, so a sync
    /// checks the fields of those alone, once the binding is scheduled.
    #[test]
    fn a_sync_checks_the_fields_of_vertex_adds_only() {
        let unbound = blob(&[4 << 2], &[9; 8], &[3; 8]);
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(Some(u64::MAX));
        assert_eq!(
            sync_blob_refused_field(0, &unbound),
            None,
            "inert until scheduled"
        );
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(Some(0));
        assert_eq!(sync_blob_refused_field(0, &unbound), Some(vec![4 << 2]));
        for phase in 1..4 {
            assert_eq!(
                sync_blob_refused_field(phase, &unbound),
                None,
                "phase {phase}"
            );
        }
        quil_types::consensus::set_vertex_value_binding_epoch_for_thread(None);
    }
}

#[cfg(test)]
mod phase_wipe_tests {
    use super::*;
    use crate::testing::{CrdtTreeReader, MemStore, StubProver};
    use std::sync::Arc;

    fn at(app: [u8; 32], byte: u8) -> Location {
        Location {
            app_address: app,
            data_address: [byte; 32],
        }
    }

    #[test]
    fn coin_feed_resets_for_semantic_wipe_and_rewind_but_not_commits_or_retention() {
        let store = Arc::new(MemStore::new());
        let hg = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
        hg.set_unified_tree(true);
        let app = [5; 32];
        hg.add_vertex(&at(app, 1), b"coin").unwrap();
        hg.remove_vertex(&at(app, 1)).unwrap();
        hg.commit(1).unwrap();
        hg.prune_to_frame(1).unwrap();
        assert_eq!(store.coin_change_resets(), 0);

        let root = hg.current_forest_phase_root(&app, 1).unwrap();
        let stale = hg.wipe_shard_phase(&app, 1, [7; 32]);
        assert!(
            stale.as_ref().is_err_and(sync_phase_advanced),
            "STALE-WIPE-NOT-RETRYABLE: {stale:?}"
        );
        assert_eq!(store.coin_change_resets(), 0, "a refused wipe is unchanged");
        hg.wipe_shard_phase(&app, 1, root).unwrap();
        let after_wipe = store.coin_change_resets();
        assert!(
            after_wipe > 0,
            "a semantic wipe invalidates existing cursors"
        );
        assert!(!store.coin_change_installing());
        hg.wipe_shard_phase(&app, 1, [0; 32]).unwrap();
        assert_eq!(
            store.coin_change_resets(),
            after_wipe,
            "an empty wipe is a no-op"
        );

        hg.rewind_app_shard(&app, &[[0; 32]; 4]).unwrap();
        assert!(
            store.coin_change_resets() > after_wipe,
            "a rewind invalidates cursors"
        );
        assert!(!store.coin_change_installing());
        let after_rewind = store.coin_change_resets();
        hg.rewind_app_shard(&app, &[[0; 32]; 4]).unwrap();
        assert_eq!(
            store.coin_change_resets(),
            after_rewind,
            "an unchanged rewind is a no-op"
        );
    }

    #[test]
    fn coin_feed_resets_for_destructive_sync_but_not_regular_arrivals() {
        let app = [0xff; 32];
        let source = Arc::new(HypergraphCrdt::new(
            Arc::new(MemStore::new()),
            Arc::new(StubProver),
        ));
        source.set_unified_tree(true);
        let mut tree = quil_tries::VectorCommitmentTree::new();
        tree.insert(&[0], b"value", &[], &BigInt::from(5)).unwrap();
        let blob = quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap();
        source.add_vertex(&at(app, 1), &blob).unwrap();
        source.commit(1).unwrap();
        let (version, root) = source.serve_forest_head(&app, 0).unwrap();
        let reader = CrdtTreeReader {
            source,
            shard_id: app.to_vec(),
            phase: 0,
        };
        let store = Arc::new(MemStore::new());
        let target = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
        target.set_unified_tree(true);
        let prepare = || {
            target
                .prepare_phase_sync(
                    &reader,
                    version,
                    &app,
                    0,
                    &[],
                    Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
                    None,
                )
                .unwrap()
        };
        let mut additions = prepare();
        target
            .apply_sync_chunk(&mut additions, &[blob.clone()])
            .unwrap();
        assert_eq!(store.coin_change_resets(), 0, "ordinary sync is an arrival");

        target.add_vertex(&at(app, 2), &blob).unwrap();
        target.commit(2).unwrap();
        let mut repair = prepare();
        assert!(repair.remaining().iter().any(|(_, value)| value.is_none()));
        let blobs = repair
            .remaining()
            .iter()
            .map(|(_, value)| value.as_ref().map_or_else(Vec::new, |_| blob.clone()))
            .collect::<Vec<_>>();
        target.apply_sync_chunk(&mut repair, &blobs).unwrap();
        assert!(
            store.coin_change_resets() > 0,
            "a destructive repair invalidates cursors"
        );
    }

    /// A sub-shard's bits; [`under`] places a location inside it (`0x04`) or
    /// in a sibling.
    const SUB: [bool; 8] = [false, false, false, false, false, true, false, false];

    fn under(app: [u8; 32], first: u8, byte: u8) -> Location {
        let mut data_address = [byte; 32];
        data_address[0] = first;
        Location {
            app_address: app,
            data_address,
        }
    }

    impl HypergraphCrdt {
        fn shard_roots(&self, filter: &[u8]) -> [[u8; 32]; 4] {
            PHASE_STR.map(|(set, phase)| {
                self.sub_shard_commitment_for_filter(set, phase, filter)
                    .try_into()
                    .unwrap_or([0; 32])
            })
        }
    }

    // The removes tree is first written after the target, by the shard and
    // its sibling in one commit: no version of it reads empty under the shard.
    #[test]
    fn a_rewind_of_a_sub_shard_keeps_a_siblings_leaf_in_a_phase_it_empties() {
        let app = [5; 32];
        let filter = quil_forest::encode_shard_bit_path(&app, &SUB);
        let hg = HypergraphCrdt::new(Arc::new(MemStore::new()), Arc::new(StubProver));
        hg.set_unified_tree(true);
        let (inside, sibling) = (under(app, 0x04, 1), under(app, 0x81, 1));
        hg.add_vertex(&inside, b"inside").unwrap();
        hg.add_vertex(&sibling, b"sibling").unwrap();
        hg.commit(1).unwrap();
        let target = hg.shard_roots(&filter);
        assert_eq!(target[1], [0; 32]);
        hg.remove_vertex(&inside).unwrap();
        hg.remove_vertex(&sibling).unwrap();
        hg.commit(2).unwrap();
        assert_eq!(hg.resolve_root(&filter, 1, target[1]), None, "unresolved");

        hg.rewind_app_shard(&filter, &target).unwrap();
        assert_eq!(hg.shard_roots(&filter), target);
        assert_eq!(hg.get_vertex_data(&inside), Some(b"inside".to_vec()));
        assert_eq!(
            hg.get_vertex_data(&sibling),
            None,
            "SIBLING-WIPED: a sibling's removal was undone"
        );
    }

    /// A rewind finds its target before it takes the locks. A prune that
    /// removes the target's tree root, or only a node between it and the
    /// shard, before the rewind has them leaves a state not retained here.
    #[test]
    fn a_target_pruned_while_its_rewind_waits_for_the_lock_is_not_retained() {
        let app = [5; 32];
        let filter = quil_forest::encode_shard_bit_path(&app, &SUB);
        let adds = PHASES[0];
        let (mut rootless, mut cut) = (0, 0);
        for records in 1.. {
            let db = quil_store::RocksDb::open_in_memory().unwrap();
            let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
            let hg = HypergraphCrdt::new(store, Arc::new(StubProver));
            hg.set_forest(Forest::with_namespace(
                db.inner(),
                quil_store::FOREST_NAMESPACE,
            ));
            hg.set_unified_tree(true);
            for leaf in [under(app, 0x04, 1), under(app, 0x04, 2)] {
                hg.add_vertex(&leaf, &[1; 40]).unwrap();
            }
            hg.add_vertex(&under(app, 0x81, 1), &[1; 40]).unwrap();
            hg.commit(1).unwrap();
            // The target's root is newer than its nodes above the shard.
            hg.add_vertex(&under(app, 0x81, 2), &[1; 40]).unwrap();
            hg.commit(2).unwrap();
            let target = hg.shard_roots(&filter);
            let (past, _) = hg.serve_forest_head(&app, 0).unwrap();
            hg.add_vertex(&under(app, 0x04, 1), &[2; 40]).unwrap();
            hg.commit(3).unwrap();
            let (head, _) = hg.serve_forest_head(&app, 0).unwrap();

            let forest = hg.forest.read().unwrap().clone();
            let (pruned, refused) = std::thread::scope(|scope| {
                let held = hg.hold_commit_lock();
                let rewind = scope.spawn(|| hg.rewind_app_shard(&filter, &target));
                while hg.commit_lock.waiters() == 0 {
                    assert!(!rewind.is_finished(), "premise: the rewind waits");
                    std::thread::yield_now();
                }
                let pruned = forest
                    .prune_shard_phase_batch(&app, adds, head, None, records, &|| false)
                    .unwrap()
                    .0;
                drop(held);
                (pruned, rewind.join().unwrap())
            });
            if pruned < records {
                break;
            }
            let rooted = forest.shard_phase_root(&app, adds, past).unwrap();
            let lost = if rooted.is_none() {
                rootless += 1;
                "ROOT"
            } else if forest.app_subtree_root(&app, adds, past, &SUB).is_err() {
                cut += 1;
                "PATH"
            } else {
                continue;
            };
            assert!(
                matches!(&refused, Err(QuilError::ExecutionUnavailable(why))
                    if why.contains("not retained here")),
                "PRUNED-{lost}-NOT-SAID: {records} records: {refused:?}"
            );
        }
        assert!(rootless > 0, "premise: a target without its tree root");
        assert!(cut > 0, "premise: a rooted target, a node above it gone");
    }

    /// A rewind searches for its target without the locks. A prune that
    /// removes the target during the search leaves a state not retained here,
    /// which an archive is asked for.
    #[test]
    fn a_target_pruned_while_its_rewind_searches_for_it_is_not_retained() {
        const REWINDS: usize = 100_000;
        const FOUND: &str = "staged application mutations";
        let app = [5; 32];
        let filter = quil_forest::encode_shard_bit_path(&app, &SUB);
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let hg = HypergraphCrdt::new(store, Arc::new(StubProver));
        hg.set_forest(Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        hg.set_unified_tree(true);
        for leaf in [under(app, 0x04, 1), under(app, 0x81, 1)] {
            hg.add_vertex(&leaf, &[1; 40]).unwrap();
        }
        hg.commit(1).unwrap();
        let target = hg.shard_roots(&filter);
        hg.add_vertex(&under(app, 0x04, 1), &[2; 40]).unwrap();
        hg.commit(2).unwrap();
        let (head, _) = hg.serve_forest_head(&app, 0).unwrap();
        // Staged, so that a rewind that found its target changes nothing.
        hg.add_vertex(&under(app, 0x81, 2), &[1; 40]).unwrap();

        let forest = hg.forest.read().unwrap().clone();
        let rows = || -> Vec<_> {
            db.inner()
                .iterator(rocksdb::IteratorMode::Start)
                .map(|row| row.unwrap())
                .collect()
        };
        let prune = || {
            forest
                .prune_shard_phase_batch(&app, PHASES[0], head, None, 64, &|| false)
                .unwrap()
        };
        let mut lost = rows();
        assert!(prune().0 > 0, "premise: the target is pruned");
        let kept = rows();
        lost.retain(|row| !kept.contains(row));

        let done = AtomicBool::new(false);
        let (mut found, mut gone) = (0, 0);
        let other = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    for (key, value) in &lost {
                        db.inner().put(key, value).unwrap();
                    }
                    prune();
                }
            });
            let other = (0..REWINDS).find_map(|rewind| {
                match hg.rewind_app_shard(&filter, &target) {
                    Err(QuilError::ExecutionUnavailable(why)) if why.contains(FOUND) => found += 1,
                    Err(QuilError::ExecutionUnavailable(why))
                        if why.contains("not retained here") =>
                    {
                        gone += 1
                    }
                    other => return Some(format!("rewind {rewind}: {other:?}")),
                }
                None
            });
            done.store(true, Ordering::Relaxed);
            other
        });
        assert_eq!(other, None, "PRUNED-TARGET-NOT-SAID");
        assert!(found > 0 && gone > 0, "premise: {found} found, {gone} gone");
    }

    /// Archives only: no other node indexes the roots of sealed shards. The
    /// version an entry names is pruned while its root is looked up: the root
    /// is then not held, never an error. Where the head's own tree lacks a
    /// node, the lookup fails.
    #[test]
    fn an_indexed_sub_shard_version_pruned_while_it_is_read_is_not_held() {
        const LOOKUPS: usize = 100_000;
        let app = [5; 32];
        let filter = quil_forest::encode_shard_bit_path(&app, &SUB);
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let hg = HypergraphCrdt::new(store, Arc::new(StubProver));
        hg.set_forest(Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        hg.set_unified_tree(true);
        for leaf in [
            under(app, 0x04, 1),
            under(app, 0x81, 1),
            under(app, 0x91, 1),
        ] {
            hg.add_vertex(&leaf, &[1; 40]).unwrap();
        }
        hg.commit(1).unwrap();
        let roots = hg.shard_roots(&filter);
        let sealed = SealedShard {
            filter: filter.clone(),
            generation: 1,
            sealed_frame: 1,
            recorded_at: 1,
            roots,
        };
        let settled = hg.settle_sealed_shards(b"test/owed", 1, &[], &[sealed], &[]);
        assert_eq!(settled.unwrap().indexed.remove(0).unwrap().added, 1);
        hg.add_vertex(&under(app, 0x04, 1), &[2; 40]).unwrap();
        hg.commit(2).unwrap();
        let (head, _) = hg.serve_forest_head(&app, 0).unwrap();

        let forest = hg.forest.read().unwrap().clone();
        let rows = || -> Vec<_> {
            db.inner()
                .iterator(rocksdb::IteratorMode::Start)
                .map(|row| row.unwrap())
                .collect()
        };
        let prune = || {
            forest
                .prune_shard_phase_batch(&app, PHASES[0], head, None, 64, &|| false)
                .unwrap()
        };
        let mut lost = rows();
        assert!(prune().0 > 0, "premise: the indexed version is pruned");
        let kept = rows();
        lost.retain(|row| !kept.contains(row));

        let done = AtomicBool::new(false);
        let (mut found, mut gone) = (0, 0);
        let failed = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    for (key, value) in &lost {
                        db.inner().put(key, value).unwrap();
                    }
                    prune();
                }
            });
            let failed = (0..LOOKUPS).find_map(|lookup| {
                match hg.indexed_root_version_checked(&filter, 0, &roots[0]) {
                    Ok(Some(_)) => found += 1,
                    Ok(None) => gone += 1,
                    Err(error) => return Some(format!("lookup {lookup}: {error}")),
                }
                None
            });
            done.store(true, Ordering::Relaxed);
            failed
        });
        assert_eq!(failed, None, "PRUNED-INDEX-UNTYPED");
        assert!(found > 0 && gone > 0, "premise: {found} found, {gone} gone");

        forest.lose_unproven(&app, PHASES[0], 0).unwrap();
        let damaged = hg.resolve_root_checked(&filter, 0, roots[0]);
        assert!(damaged.is_err(), "HEAD-LOSS-NOT-SAID: {damaged:?}");
    }

    /// A commit made while a rewind waits for the lock is not undone: the
    /// rewind was asked for the state before it. A sibling shard's commit
    /// refuses nothing.
    #[test]
    fn a_rewind_overtaken_by_a_commit_removes_nothing() {
        let app = [5; 32];
        let filter = quil_forest::encode_shard_bit_path(&app, &SUB);
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let open = || {
            let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
            let hg = HypergraphCrdt::new(store, Arc::new(StubProver));
            hg.set_forest(Forest::with_namespace(
                db.inner(),
                quil_store::FOREST_NAMESPACE,
            ));
            hg.set_unified_tree(true);
            hg
        };
        let hg = open();
        hg.add_vertex(&under(app, 0x04, 1), &[1; 40]).unwrap();
        hg.commit(1).unwrap();
        let target = hg.shard_roots(&filter);
        hg.add_vertex(&under(app, 0x04, 2), &[1; 40]).unwrap();
        hg.commit(2).unwrap();

        // A rewind that waits while another handle of the store commits `leaf`.
        let overtaken_by = |leaf: Location, frame: u64| {
            std::thread::scope(|scope| {
                let held = hg.hold_commit_lock();
                let rewind = scope.spawn(|| hg.rewind_app_shard(&filter, &target));
                while hg.commit_lock.waiters() == 0 {
                    assert!(!rewind.is_finished(), "premise: the rewind waits");
                    std::thread::yield_now();
                }
                let other = open();
                other.add_vertex(&leaf, &[1; 40]).unwrap();
                other.commit(frame).unwrap();
                let (version, _) = other.serve_forest_head(&app, 0).unwrap();
                hg.phase_versions
                    .write()
                    .unwrap()
                    .insert((app.to_vec(), 0), version);
                drop(held);
                rewind.join().unwrap()
            })
        };
        let refused = overtaken_by(under(app, 0x04, 3), 3);
        assert!(
            refused.as_ref().is_err_and(sync_phase_advanced),
            "OVERTAKEN-REWOUND: {refused:?}"
        );
        for leaf in [1, 2, 3] {
            let held = open().get_vertex_data(&under(app, 0x04, leaf));
            assert_eq!(held, Some(vec![1; 40]), "OVERTAKEN-REMOVED: {leaf}");
        }

        let sibling = under(app, 0x05, 4);
        let rewound = overtaken_by(sibling.clone(), 4);
        assert!(matches!(rewound, Ok(2)), "SIBLING-REFUSED: {rewound:?}");
        assert_eq!(hg.shard_roots(&filter), target);
        assert_eq!(open().get_vertex_data(&sibling), Some(vec![1; 40]));
    }

    /// A tree of an application, with `leaves` committed in one commit.
    fn holding(leaves: &[Location]) -> Arc<HypergraphCrdt> {
        let hg = Arc::new(HypergraphCrdt::new(
            Arc::new(MemStore::new()),
            Arc::new(StubProver),
        ));
        hg.set_unified_tree(true);
        for leaf in leaves {
            hg.add_vertex(leaf, &leaf.data_address).unwrap();
        }
        hg.commit(1).unwrap();
        hg
    }

    fn serving(source: &Arc<HypergraphCrdt>) -> CrdtTreeReader {
        CrdtTreeReader {
            source: source.clone(),
            shard_id: vec![5; 32],
            phase: 0,
        }
    }

    /// An archive that lists `first`'s leaves in bulk, then answers node by
    /// node from `then`: its answers do not belong to one tree.
    struct TwoFaced {
        first: CrdtTreeReader,
        then: CrdtTreeReader,
        listed: AtomicBool,
    }

    impl TwoFaced {
        fn now(&self) -> &CrdtTreeReader {
            if self.listed.load(Ordering::Relaxed) {
                &self.then
            } else {
                &self.first
            }
        }
    }

    impl quil_forest::BatchTreeReader for TwoFaced {
        fn leaves_under(
            &self,
            version: jmt::Version,
            bit_path: &[bool],
        ) -> anyhow::Result<Option<Vec<(jmt::KeyHash, jmt::OwnedValue)>>> {
            let nothing = Forest::in_memory().shard_phase_reader(&[5; 32], PHASES[0]);
            let (mut leaves, _) = quil_forest::diff_leaves_under_prefix(
                &self.first,
                version,
                &nothing,
                0,
                bit_path,
                None,
            )?;
            leaves.sort_by_key(|(key, _)| key.0);
            self.listed.store(true, Ordering::Relaxed);
            Ok(Some(leaves))
        }
    }

    impl jmt::storage::TreeReader for TwoFaced {
        fn get_node_option(
            &self,
            key: &jmt::storage::NodeKey,
        ) -> anyhow::Result<Option<jmt::storage::Node>> {
            self.now().get_node_option(key)
        }
        fn get_value_option(
            &self,
            version: jmt::Version,
            key: jmt::KeyHash,
        ) -> anyhow::Result<Option<jmt::OwnedValue>> {
            self.now().get_value_option(version, key)
        }
        fn get_rightmost_leaf(
            &self,
        ) -> anyhow::Result<Option<(jmt::storage::NodeKey, jmt::storage::LeafNode)>> {
            self.now().get_rightmost_leaf()
        }
    }

    // The leaves to add are authenticated; those to remove follow from what
    // the archive then says it lacks. A listing holds no nodes for that second
    // walk, so an archive can name a leaf there that its tree lacks: the root
    // the whole change would give tells, before any of it is written.
    #[test]
    fn a_removing_sync_refuses_an_archive_that_names_a_leaf_it_lacks() {
        use quil_forest::SubtreeSyncAnchor::SubtreeRoot;
        let app = [5; 32];
        let filter = quil_forest::encode_shard_bit_path(&app, &SUB);
        let leaf = |byte| under(app, 0x04, byte);
        let honest = holding(&[leaf(1), leaf(2)]);
        let (version, _) = honest.serve_forest_head(&app, 0).unwrap();
        let roots = honest.shard_roots(&filter);
        let pinned: Vec<Vec<u8>> = roots.iter().map(|root| root.to_vec()).collect();
        let anchor = Some(SubtreeRoot(roots[0]));
        // Its blobs not checked yet, so the archive lists the whole shard.
        let local = holding(&[leaf(1), leaf(2), leaf(3), leaf(4), under(app, 0x81, 1)]);
        let held = local.shard_roots(&filter);
        let before = local.serve_forest_head(&app, 0);

        let archive = TwoFaced {
            first: serving(&honest),
            then: serving(&holding(&[leaf(1), leaf(2), leaf(3)])),
            listed: AtomicBool::new(false),
        };
        let refused =
            local.prepare_phase_sync(&archive, version, &app, 0, &SUB, anchor, Some(&pinned));
        assert!(archive.listed.into_inner(), "premise: the shard was listed");
        assert!(refused.is_err(), "NOT-REFUSED: the archive names a leaf");
        assert_eq!(local.serve_forest_head(&app, 0), before, "WRITTEN");

        assert!(local.settle_synced_subtree(&app, &SUB, &held).unwrap());
        let archive = serving(&honest);
        let mut plan = local
            .prepare_phase_sync(&archive, version, &app, 0, &SUB, anchor, Some(&pinned))
            .unwrap();
        assert_eq!(plan.remaining().len(), 2, "an honest one is followed");
        local
            .apply_sync_chunk(&mut plan, &[Vec::new(), Vec::new()])
            .unwrap();
        local.finish_phase_sync(&plan).unwrap();
        assert_eq!(local.shard_roots(&filter), roots);
        assert!(local.get_vertex_data(&under(app, 0x81, 1)).is_some());
    }

    #[test]
    fn a_sync_removes_only_with_four_pinned_roots() {
        use quil_forest::SubtreeSyncAnchor::{AppRoot, SubtreeRoot};
        let app = [5; 32];
        let filter = quil_forest::encode_shard_bit_path(&app, &SUB);
        let leaf = |byte| under(app, 0x04, byte);
        let archive = holding(&[leaf(1)]);
        let (version, _) = archive.serve_forest_head(&app, 0).unwrap();
        let roots = archive.shard_roots(&filter);
        let pinned: Vec<Vec<u8>> = roots.iter().map(|root| root.to_vec()).collect();
        let anchor = Some(SubtreeRoot(roots[0]));
        let local = holding(&[leaf(1), leaf(2)]);
        let before = local.serve_forest_head(&app, 0);
        let reader = serving(&archive);
        let mut short = pinned.clone();
        short[3].pop();
        for (case, removals, anchor) in [
            ("no roots", &[][..], anchor),
            ("three roots", &pinned[..3], anchor),
            ("a root unpinned", &short[..], anchor),
            ("no anchor", &pinned[..], None),
            ("another anchor", &pinned[..], Some(SubtreeRoot([7; 32]))),
            (
                "the application's root",
                &pinned[..],
                Some(AppRoot(roots[0])),
            ),
        ] {
            let refused =
                local.prepare_phase_sync(&reader, version, &app, 0, &SUB, anchor, Some(removals));
            let error = refused.err().map(|error| error.to_string());
            assert!(
                error
                    .as_deref()
                    .is_some_and(|error| error.contains("only with an application shard's four")),
                "NOT-REFUSED: {case}: {error:?}"
            );
        }
        // Pinned, and removals not asked for: the local leaf is kept, so the
        // sync cannot reach the root.
        let kept = local.prepare_phase_sync(&reader, version, &app, 0, &SUB, anchor, None);
        assert!(kept.is_err(), "REMOVES-UNASKED");
        assert_eq!(local.serve_forest_head(&app, 0), before);
        assert!(local.get_vertex_data(&leaf(2)).is_some());
    }

    // The target's phase is empty and no archive tree says so: every local
    // leaf of the shard goes with its blobs, and its sibling's stay.
    #[test]
    fn a_removing_sync_of_an_empty_phase_keeps_a_siblings_leaves() {
        let app = [5; 32];
        let filter = quil_forest::encode_shard_bit_path(&app, &SUB);
        let (inside, sibling) = (under(app, 0x04, 1), under(app, 0x81, 1));
        let hg = holding(&[inside.clone(), sibling.clone()]);
        let roots = hg.shard_roots(&filter);
        assert_eq!(roots[1], [0; 32]);
        hg.remove_vertex(&inside).unwrap();
        hg.remove_vertex(&sibling).unwrap();
        hg.commit(2).unwrap();
        let pinned: Vec<Vec<u8>> = roots.iter().map(|root| root.to_vec()).collect();
        let nothing = Forest::in_memory().shard_phase_reader(&app, PHASES[1]);
        let mut plan = hg
            .prepare_phase_sync(
                &nothing,
                0,
                &app,
                1,
                &SUB,
                Some(quil_forest::SubtreeSyncAnchor::SubtreeRoot([0; 32])),
                Some(&pinned),
            )
            .expect("NOT-PREPARED: more than the shard's own leaf");
        assert_eq!(plan.remaining().len(), 1, "only the shard's own leaf");
        hg.apply_sync_chunk(&mut plan, &[Vec::new()]).unwrap();
        assert_eq!(hg.finish_phase_sync(&plan).unwrap(), [0; 32]);
        assert_eq!(hg.shard_roots(&filter), roots);
        assert!(hg.get_vertex_data(&inside).is_some(), "STILL-REMOVED");
        assert!(hg.get_vertex_data(&sibling).is_none(), "SIBLING-WIPED");
    }

    /// Bits shared by four first bytes (`0x04` to `0x07`). The other bytes
    /// below `0x10` are siblings on the same tree node.
    const PART: [bool; 6] = [false, false, false, false, false, true];

    const NO_LEAVES: [u8; 32] = quil_forest::subtree_proof::EMPTY_ROOT;

    /// A store that removed, of phase 1, one vertex inside [`PART`] and one
    /// at each of `siblings`, and holds a vertex at `0x01` and `0x09`.
    fn removed_beside(siblings: &[u8]) -> Arc<HypergraphCrdt> {
        let app = [5; 32];
        let hg = holding(&[
            under(app, 0x04, 1),
            under(app, 0x01, 1),
            under(app, 0x09, 1),
        ]);
        for first in [&[0x04][..], siblings].concat() {
            hg.remove_vertex(&under(app, first, 1)).unwrap();
        }
        hg.commit(2).unwrap();
        hg
    }

    /// The sync that empties phase 1 of `hg` under `bits`.
    fn emptying(hg: &HypergraphCrdt, bits: &[bool]) -> Result<ForestSyncPlan> {
        let app = [5; 32];
        let nothing = Forest::in_memory().shard_phase_reader(&app, PHASES[1]);
        let empty = vec![vec![0; 32]; 4];
        hg.prepare_phase_sync(
            &nothing,
            0,
            &app,
            1,
            bits,
            Some(quil_forest::SubtreeSyncAnchor::SubtreeRoot([0; 32])),
            Some(&empty),
        )
    }

    /// Phase 1's root under [`PART`] in `hg`.
    fn part_root(hg: &HypergraphCrdt) -> [u8; 32] {
        hg.shard_roots(&quil_forest::encode_shard_bit_path(&[5; 32], &PART))[1]
    }

    // Previewed, the emptied range reads as zeros: one sibling is left. A
    // second one committed before the chunk turns it into the placeholder.
    #[test]
    fn an_emptied_range_finishes_after_a_sibling_was_added() {
        let hg = removed_beside(&[0x01]);
        let mut plan = emptying(&hg, &PART).unwrap();
        hg.remove_vertex(&under([5; 32], 0x09, 1)).unwrap();
        hg.commit(3).unwrap();
        assert_eq!(hg.rebase_phase_sync(&mut plan).unwrap(), 1);
        hg.apply_sync_chunk(&mut plan, &[Vec::new()])
            .expect("ADDED-NOT-INSTALLED");
        assert_eq!(part_root(&hg), NO_LEAVES, "the form changed");
        hg.finish_phase_sync(&plan).expect("ADDED-NOT-FINISHED");
        let again = emptying(&hg, &PART).expect("ADDED-NOT-HELD");
        assert!(again.remaining().is_empty());
        hg.finish_phase_sync(&again).unwrap();
    }

    // Installed, the emptied range reads as the placeholder: two siblings
    // are left. A sync that empties one of them turns it into zeros.
    #[test]
    fn an_emptied_range_finishes_after_a_sibling_was_removed() {
        let hg = removed_beside(&[0x01, 0x09]);
        let mut plan = emptying(&hg, &PART).expect("REMOVED-NOT-PREPARED");
        hg.apply_sync_chunk(&mut plan, &[Vec::new()])
            .expect("REMOVED-NOT-INSTALLED");
        assert_eq!(part_root(&hg), NO_LEAVES);
        let sibling = [false, false, false, false, true, false, false, true];
        let mut other = emptying(&hg, &sibling).unwrap();
        hg.apply_sync_chunk(&mut other, &[Vec::new()]).unwrap();
        hg.finish_phase_sync(&other).unwrap();
        assert_eq!(part_root(&hg), [0; 32], "the form changed");
        assert_eq!(hg.rebase_phase_sync(&mut plan).unwrap(), 0);
        hg.finish_phase_sync(&plan).expect("REMOVED-NOT-FINISHED");
    }

    // Only a pin that is itself empty takes an empty result, in either form,
    // and a whole tree with a version never reads as zeros.
    #[test]
    fn an_empty_result_against_a_pin_with_leaves_is_refused() {
        for siblings in [&[0x01][..], &[0x01, 0x09]] {
            let hg = removed_beside(siblings);
            let held = part_root(&hg);
            let mut plan = emptying(&hg, &PART).unwrap();
            let version = plan.base_version.unwrap() + 1;
            let preview = hg.forest.read().unwrap().preview_synced_phase(
                &[5; 32],
                PHASES[1],
                version,
                &plan.leaves,
                &PART,
                held,
            );
            assert!(preview.is_err(), "EMPTY-TAKEN at the preview");
            let empty = std::mem::replace(&mut plan.target_root, held);
            assert!(
                hg.apply_sync_chunk(&mut plan, &[Vec::new()]).is_err(),
                "EMPTY-TAKEN at the last chunk"
            );
            plan.target_root = empty;
            hg.apply_sync_chunk(&mut plan, &[Vec::new()]).unwrap();
            plan.target_root = held;
            assert!(
                hg.finish_phase_sync(&plan).is_err(),
                "EMPTY-TAKEN at the finish"
            );
        }
        assert!(!reaches_target(&NO_LEAVES, &[0; 32], &[], Some(1)));
        assert!(reaches_target(&NO_LEAVES, &[0; 32], &[], None));
    }

    // A pin that is empty, in either form, takes no result with leaves.
    #[test]
    fn a_result_with_leaves_against_an_empty_pin_is_refused() {
        let app = [5; 32];
        for pin in [[0; 32], NO_LEAVES] {
            let hg = removed_beside(&[0x01]);
            hg.add_vertex(&under(app, 0x05, 1), b"second").unwrap();
            hg.remove_vertex(&under(app, 0x05, 1)).unwrap();
            hg.commit(3).unwrap();
            let mut plan = emptying(&hg, &PART).unwrap();
            assert_eq!(plan.leaves.len(), 2);
            plan.target_root = pin;
            let second = plan.leaves.pop().unwrap();
            let version = plan.base_version.unwrap() + 1;
            let preview = hg.forest.read().unwrap().preview_synced_phase(
                &app,
                PHASES[1],
                version,
                &plan.leaves,
                &PART,
                pin,
            );
            assert!(preview.is_err(), "LEAVES-TAKEN at the preview");
            assert!(
                hg.apply_sync_chunk(&mut plan, &[Vec::new()]).is_err(),
                "LEAVES-TAKEN at the last chunk"
            );
            plan.leaves.push(second);
            hg.apply_sync_chunk(&mut plan, &[Vec::new()]).unwrap();
            plan.leaves.pop();
            assert!(
                hg.finish_phase_sync(&plan).is_err(),
                "LEAVES-TAKEN at the finish"
            );
        }
    }

    #[test]
    fn coin_feed_keeps_a_failed_wipes_fence_until_that_scope_is_repaired() {
        let store = Arc::new(MemStore::new());
        let hg = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
        hg.set_unified_tree(true);
        let (first, second) = ([5; 32], [6; 32]);
        for app in [first, second] {
            hg.add_vertex(&at(app, 1), b"coin").unwrap();
        }
        hg.commit(1).unwrap();
        let first_root = hg.current_forest_phase_root(&first, 0).unwrap();
        let second_root = hg.current_forest_phase_root(&second, 0).unwrap();
        store.fail_phase_root_clear(true);
        assert!(hg.wipe_shard_phase(&first, 0, first_root).is_err());
        assert!(
            store.coin_change_installing(),
            "failure leaves its durable fence"
        );
        store.fail_phase_root_clear(false);
        hg.wipe_shard_phase(&second, 0, second_root).unwrap();
        assert!(
            store.coin_change_installing(),
            "another scope cannot clear the fence"
        );
        hg.wipe_shard_phase(&first, 0, [0; 32]).unwrap();
        assert!(
            !store.coin_change_installing(),
            "the completed retry clears its fence"
        );
    }

    #[test]
    fn an_empty_wipe_retry_keeps_its_fence_until_root_index_cleanup_succeeds() {
        let store = Arc::new(MemStore::new());
        let hg = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
        hg.set_unified_tree(true);
        let app = [5; 32];
        hg.add_vertex(&at(app, 1), b"coin").unwrap();
        hg.commit(1).unwrap();
        let root = hg.current_forest_phase_root(&app, 0).unwrap();
        store.fail_phase_root_clear(true);
        assert!(hg.wipe_shard_phase(&app, 0, root).is_err());
        assert_eq!(hg.current_forest_phase_root(&app, 0).unwrap(), [0; 32]);
        assert!(hg.wipe_shard_phase(&app, 0, [0; 32]).is_err());
        assert!(store.coin_change_installing());
        store.fail_phase_root_clear(false);
        hg.wipe_shard_phase(&app, 0, [0; 32]).unwrap();
        assert!(!store.coin_change_installing());
    }

    #[test]
    fn an_unchanged_rewind_retry_keeps_its_fence_until_root_index_cleanup_succeeds() {
        let store = Arc::new(MemStore::new());
        let hg = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
        hg.set_unified_tree(true);
        let app = [5; 32];
        hg.add_vertex(&at(app, 1), b"coin").unwrap();
        hg.commit(1).unwrap();
        store.fail_phase_root_clear(true);
        assert!(hg.rewind_app_shard(&app, &[[0; 32]; 4]).is_err());
        assert_eq!(hg.current_forest_phase_root(&app, 0).unwrap(), [0; 32]);
        assert!(hg.rewind_app_shard(&app, &[[0; 32]; 4]).is_err());
        assert!(store.coin_change_installing());
        store.fail_phase_root_clear(false);
        hg.rewind_app_shard(&app, &[[0; 32]; 4]).unwrap();
        assert!(!store.coin_change_installing());
    }

    #[test]
    fn a_prefix_rewind_retry_can_verify_absent_phases_without_clearing_whole_phase_indices() {
        let store = Arc::new(MemStore::new());
        let hg = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
        hg.set_unified_tree(true);
        let app = [5; 32];
        let filter = [app.as_slice(), &[1]].concat();
        let scope = [b"rewind/".as_slice(), filter.as_slice()].concat();
        store.set_coin_changes_installing(&scope, true).unwrap();
        // Empty phases prove the prefix target, but do not permit clearing
        // the application's indices.
        store.fail_phase_root_clear(true);
        hg.rewind_app_shard(&filter, &[[0; 32]; 4]).unwrap();
        assert!(!store.coin_change_installing());
    }

    #[test]
    fn an_unchanged_prefix_rewind_keeps_an_unverified_phase_and_its_optional_fence() {
        let store = Arc::new(MemStore::new());
        let hg = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
        hg.set_unified_tree(true);
        let app = [5; 32];
        // Migrated trees can have version-zero nodes without a head marker.
        // A missing head alone therefore cannot prove a wipe completed.
        let staged = hg
            .forest
            .read()
            .unwrap()
            .stage_synced_phase(
                &app,
                PHASES[0],
                0,
                [(quil_forest::KeyHash([1; 32]), Some(vec![9]))],
                &[],
                None,
            )
            .unwrap();
        let root = staged.root();
        staged.publish_memory().unwrap();
        let filter = [app.as_slice(), &[1]].concat();
        let scope = [b"rewind/".as_slice(), filter.as_slice()].concat();
        store.set_coin_changes_installing(&scope, true).unwrap();
        hg.rewind_app_shard(&filter, &[[0; 32]; 4]).unwrap();
        assert!(store.coin_change_installing());
        assert_eq!(hg.current_forest_phase_root(&app, 0).unwrap(), root);
    }

    /// An app with a vertex and a hyperedge over `db`, and its versions.
    fn snapshot_in(db: &quil_store::RocksDb, app: [u8; 32]) -> (HypergraphCrdt, [Option<u64>; 4]) {
        let hg = snapshot_over(db);
        hg.add_vertex(&at(app, 1), &[1; 40]).unwrap();
        hg.add_hyperedge(&at(app, 2), &[2; 40]).unwrap();
        hg.commit(1).unwrap();
        let roots = hg.capture_committed_shard(&app).unwrap().roots;
        let versions = hg.snapshot_versions(&app, &[], &roots).unwrap();
        assert!(versions[0].is_some() && versions[2].is_some());
        assert!(!hg.snapshot_pruned(&app, &[], &versions).unwrap());
        (hg, versions)
    }

    fn snapshot_over(db: &quil_store::RocksDb) -> HypergraphCrdt {
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let hg = HypergraphCrdt::new(store, Arc::new(StubProver));
        hg.set_forest(Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        hg.set_unified_tree(true);
        hg
    }

    /// A snapshot one of whose phases was wiped since is not held here, though
    /// the phase has no head left to compare with.
    #[test]
    fn a_snapshot_with_a_wiped_phase_is_pruned() {
        for phase in [0, 2] {
            let app = [5; 32];
            let db = quil_store::RocksDb::open_in_memory().unwrap();
            let (hg, versions) = snapshot_in(&db, app);
            let root = hg.current_forest_phase_root(&app, phase).unwrap();
            assert_eq!(hg.wipe_shard_phase(&app, phase, root).unwrap(), 1);
            assert!(
                hg.snapshot_pruned(&app, &[], &versions).unwrap(),
                "WIPED-HELD: phase {phase} is gone and is taken for held"
            );
        }
    }

    /// A head that cannot be read is no wiped phase: the error is passed on.
    #[test]
    fn a_snapshot_whose_phase_head_cannot_be_read_is_not_taken_for_pruned() {
        let app = [5; 32];
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let (_, versions) = snapshot_in(&db, app);
        let forest = Forest::with_namespace(db.inner(), quil_store::FOREST_NAMESPACE);
        let (key, _) = forest.head_version_put(&app, PHASES[0], 1).unwrap();
        db.inner().put(key, b"torn").unwrap();
        // Opened again: the first one remembers the head it wrote.
        let pruned = snapshot_over(&db).snapshot_pruned(&app, &[], &versions);
        assert!(
            pruned.is_err(),
            "UNREADABLE-PRUNED: {pruned:?} of a head that cannot be read"
        );
    }

    /// A phase wipe empties one phase tree with the blobs of its leaves, so a
    /// vertex it removed reads again, and leaves the shard's other phases and
    /// other shards alone. Staged writes of the shard refuse it, and so does a
    /// phase that moved past the root it was asked to wipe.
    #[test]
    fn a_phase_wipe_empties_one_phase_and_its_blobs_only() {
        let hg = HypergraphCrdt::new(Arc::new(MemStore::new()), Arc::new(StubProver));
        hg.set_unified_tree(true);
        let (prover, other) = ([0xff; 32], [5; 32]);
        for app in [prover, other] {
            hg.add_vertex(&at(app, 1), b"kept").unwrap();
            hg.remove_vertex(&at(app, 1)).unwrap();
            hg.add_hyperedge(&at(app, 2), b"edge").unwrap();
        }
        hg.commit(1).unwrap();
        let roots = |app: &[u8; 32]| {
            (0..4)
                .map(|phase| hg.current_forest_phase_root(app, phase).unwrap())
                .collect::<Vec<_>>()
        };
        let (before, other_before) = (roots(&prover), roots(&other));
        assert_ne!(before[1], [0; 32]);
        assert_eq!(hg.get_vertex_data(&at(prover, 1)), None);

        hg.add_vertex(&at(prover, 3), b"staged").unwrap();
        assert!(
            hg.wipe_shard_phase(&prover, 1, before[1]).is_err(),
            "staged writes refuse a wipe"
        );
        assert_eq!(roots(&prover), before);
        hg.commit(2).unwrap();
        let before = roots(&prover);
        assert!(
            hg.wipe_shard_phase(&prover, 1, [7; 32]).is_err(),
            "a moved phase refuses a wipe"
        );
        assert_eq!(roots(&prover), before);

        assert_eq!(hg.wipe_shard_phase(&prover, 1, before[1]).unwrap(), 1);
        let after = roots(&prover);
        assert_eq!(after[1], [0; 32]);
        assert_eq!(
            (after[0], after[2], after[3]),
            (before[0], before[2], before[3])
        );
        assert_eq!(roots(&other), other_before);
        assert_eq!(
            hg.get_vertex_data(&at(prover, 1)).as_deref(),
            Some(&b"kept"[..])
        );
        assert_eq!(hg.get_vertex_data(&at(other, 1)), None);
        assert_eq!(
            hg.get_hyperedge_data(&at(prover, 2)).as_deref(),
            Some(&b"edge"[..])
        );
        assert_eq!(
            hg.wipe_shard_phase(&prover, 1, [0; 32]).unwrap(),
            0,
            "an emptied phase has nothing left"
        );
    }
}

#[cfg(test)]
mod committed_view_tests {
    use super::*;
    use crate::testing::{MemStore, StubProver};
    use std::sync::Arc;
    use std::time::Duration;

    const KEY: &[u8] = b"cursor";

    fn crdt() -> (Arc<MemStore>, HypergraphCrdt) {
        let store = Arc::new(MemStore::new());
        store.capture_snapshots();
        let crdt = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
        (store, crdt)
    }

    fn commit(store: &MemStore, value: &[u8]) {
        let txn = store.new_transaction(false).unwrap();
        txn.set(KEY, value).unwrap();
        txn.commit().unwrap();
    }

    fn read(hg: &HypergraphCrdt) -> Option<Vec<u8>> {
        hg.capture_committed_snapshot()
            .unwrap()
            .read_record(KEY)
            .unwrap()
    }

    #[test]
    fn a_coin_scan_waits_until_the_entire_forest_maintenance_finishes() {
        let (store, hg) = crdt();
        commit(&store, b"before");
        let (asked_tx, asked_rx) = std::sync::mpsc::channel();
        let (snapshot_tx, snapshot_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let guard = hg.lock_forest_writes();
            scope.spawn(|| {
                asked_tx.send(()).unwrap();
                let snapshot = hg
                    .acquire_or_capture_coin_scan_snapshot(None, &[5; 32])
                    .unwrap()
                    .unwrap();
                snapshot_tx.send(snapshot).unwrap();
            });
            asked_rx.recv().unwrap();
            let early = snapshot_rx.recv_timeout(Duration::from_millis(100));
            commit(&store, b"after");
            drop(guard);
            let snapshot = match early {
                Ok(snapshot) => snapshot,
                Err(_) => snapshot_rx.recv_timeout(Duration::from_secs(30)).unwrap(),
            };
            assert_eq!(
                snapshot
                    .db_snapshot
                    .unwrap()
                    .read_record(KEY)
                    .unwrap()
                    .as_deref(),
                Some(&b"after"[..]),
                "Coin bootstrap must not capture a maintenance intermediate state"
            );
        });
    }

    #[test]
    fn a_shared_coin_scan_does_not_wait_for_forest_maintenance() {
        let (_store, hg) = crdt();
        let domain = [5; 32];
        let shared = hg
            .acquire_or_capture_coin_scan_snapshot(None, &domain)
            .unwrap()
            .unwrap();
        let (asked_tx, asked_rx) = std::sync::mpsc::channel();
        let (snapshot_tx, snapshot_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let guard = hg.lock_forest_writes();
            scope.spawn(|| {
                asked_tx.send(()).unwrap();
                let snapshot = hg.acquire_or_capture_coin_scan_snapshot(None, &domain);
                snapshot_tx.send(snapshot).unwrap();
            });
            asked_rx.recv().unwrap();
            let early = snapshot_rx.recv_timeout(Duration::from_secs(2));
            drop(guard);
            let snapshot = early.expect("a shared scan must not wait for forest maintenance");
            assert_eq!(snapshot.unwrap().unwrap().scan_id, shared.scan_id);
        });
    }

    #[test]
    fn an_unmarked_empty_phase_wipe_does_not_wait_for_forest_maintenance() {
        let (_store, hg) = crdt();
        let shard = [5; 32];
        let (asked_tx, asked_rx) = std::sync::mpsc::channel();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let guard = hg.lock_forest_writes();
            scope.spawn(|| {
                asked_tx.send(()).unwrap();
                result_tx
                    .send(hg.resume_empty_shard_phase_wipe(&shard, 0, [0; 32]))
                    .unwrap();
            });
            asked_rx.recv().unwrap();
            let early = result_rx.recv_timeout(Duration::from_secs(2));
            drop(guard);
            assert_eq!(early.expect("an unmarked wipe must not wait").unwrap(), 0);
        });
    }

    /// What a complete subtree settles: scopes at or below its path go,
    /// one above keeps its claim on the siblings, another phase's stay
    /// unless every phase is settled, and with them a held sync.
    #[test]
    fn a_complete_subtree_settles_only_the_scopes_it_covers() {
        let (store, _hg) = crdt();
        let app = [5; 32];
        let settle = |phase: Option<usize>, path: &[bool]| {
            let txn = store.new_transaction(false).unwrap();
            let listed = [
                (0u8, vec![true]),
                (0, vec![true, false, true]),
                (0, vec![false]),
                (1, vec![true, false]),
                (0xff, vec![]),
            ];
            txn.set(&sync_incomplete_key(&app), &encode_sync_scopes(&listed))
                .unwrap();
            txn.commit().unwrap();
            let txn = store.new_transaction(false).unwrap();
            let change = settle_sync_scopes(txn.as_ref(), &app, phase, path).unwrap();
            txn.commit().unwrap();
            let txn = store.new_transaction(false).unwrap();
            let left = txn.get(&sync_incomplete_key(&app)).unwrap();
            txn.abort().unwrap();
            (change, left.map(|bytes| decode_sync_scopes(&bytes)))
        };
        assert_eq!(
            settle(Some(0), &[true, false]),
            (
                ScopeChange::Changed,
                Some(vec![
                    (0, vec![true, true]),
                    (0, vec![false]),
                    (1, vec![true, false]),
                    (0xff, vec![]),
                ])
            ),
            "one phase"
        );
        assert_eq!(
            settle(None, &[true, false]),
            (
                ScopeChange::Changed,
                Some(vec![(0, vec![true, true]), (0, vec![false])])
            ),
            "every phase and the hold"
        );
        assert_eq!(settle(None, &[]), (ScopeChange::Completed, None));
    }

    /// Equal roots settle nothing while a leaf's blob is missing, and other
    /// roots never do.
    #[test]
    fn a_subtree_with_a_missing_blob_is_not_settled_by_its_roots() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let hg = HypergraphCrdt::new(store.clone(), Arc::new(StubProver));
        hg.set_forest(Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        hg.set_unified_tree(true);
        let app = [5; 32];
        for byte in [1u8, 2] {
            let at = Location {
                app_address: app,
                data_address: [byte; 32],
            };
            hg.add_vertex(&at, &[byte; 40]).unwrap();
        }
        hg.commit(1).unwrap();
        let list = || {
            let txn = store.new_transaction(false).unwrap();
            mark_sync_scopes(txn.as_ref(), &app, &[(0, &[], true)]).unwrap();
            txn.commit().unwrap();
        };
        let roots = hg.capture_committed_shard(&app).unwrap().roots;
        list();
        let mut other = roots;
        other[0][0] ^= 1;
        assert!(!hg.settle_synced_subtree(&app, &[], &other).unwrap());
        let key = ShardKey {
            l1: crate::addressing::get_bloom_filter_indices(&app, 256, 3),
            l2: app,
        };
        let id = [app, [2; 32]].concat();
        let blob = store
            .load_vertex_underlying_raw("vertex", "adds", &key, &id)
            .unwrap()
            .unwrap();
        let txn = store.new_transaction(false).unwrap();
        store
            .delete_vertex_underlying_versions_from(txn.as_ref(), "vertex", "adds", &key, &id, 0)
            .unwrap();
        txn.commit().unwrap();
        assert!(
            !hg.settle_synced_subtree(&app, &[], &roots).unwrap(),
            "settle_refuses_a_missing_blob"
        );
        assert!(hg.sync_incomplete(&app, &[]).unwrap());
        assert!(!hg.sync_data_ready(&app, 0, &[]).unwrap());

        let txn = store.new_transaction(false).unwrap();
        store
            .save_vertex_underlying_versioned(txn.as_ref(), "vertex", "adds", &key, &id, &blob, 1)
            .unwrap();
        txn.commit().unwrap();
        assert!(hg.settle_synced_subtree(&app, &[], &roots).unwrap());
        assert!(!hg.sync_incomplete(&app, &[]).unwrap());
        assert!(
            hg.sync_data_ready(&app, 0, &[]).unwrap(),
            "not read a second time"
        );
    }

    #[test]
    fn a_coin_scan_refuses_an_incomplete_sync_but_keeps_an_older_retained_view() {
        let (store, hg) = crdt();
        let app = [5; 32];
        let before = hg
            .acquire_or_capture_coin_scan_snapshot(None, &app)
            .unwrap()
            .unwrap();
        {
            let _guard = hg.commit_lock.lock().unwrap();
            let txn = store.new_transaction(false).unwrap();
            mark_sync_scopes(txn.as_ref(), &app, &[(0, &[], true)]).unwrap();
            txn.commit().unwrap();
        }
        assert!(hg
            .acquire_or_capture_coin_scan_snapshot(None, &app)
            .is_err());
        assert!(
            hg.acquire_or_capture_coin_scan_snapshot(None, &app)
                .is_err(),
            "a shared current scan must still reject an incomplete sync"
        );
        assert!(hg
            .acquire_or_capture_coin_scan_snapshot(before.scan_id.as_ref(), &app)
            .unwrap()
            .is_some());
        assert!(
            hg.acquire_or_capture_coin_scan_snapshot(None, &[6; 32])
                .unwrap()
                .is_some(),
            "another application's sync does not withhold this scan"
        );
    }

    /// With a holder at work, a reader neither waits for it nor sees its
    /// writes: it gets every commit that returned before it asked. Once the
    /// holder releases, the holder's commit shows.
    #[test]
    fn a_reader_during_a_held_commit_gets_the_last_release_without_waiting() {
        let (store, hg) = crdt();
        commit(&store, b"0");
        assert_eq!(read(&hg).as_deref(), Some(&b"0"[..]));
        // A commit nobody read: only its release can have published it.
        drop({
            let guard = hg.commit_lock.lock().unwrap();
            commit(&store, b"1");
            guard
        });

        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|scope| {
            // Moved in: a channel's receiver cannot be shared between threads.
            let (holder, written) = (&hg, &store);
            scope.spawn(move || {
                let _guard = holder.commit_lock.lock().unwrap();
                commit(written, b"2");
                held_tx.send(()).unwrap();
                done_rx.recv_timeout(Duration::from_secs(30)).unwrap();
            });
            held_rx.recv().unwrap();
            let before = commit_lock_wait_on_this_thread();
            let asked = std::time::Instant::now();
            assert_eq!(
                read(&hg).as_deref(),
                Some(&b"1"[..]),
                "the view of the last release, not the holder's writes"
            );
            assert!(asked.elapsed() < Duration::from_secs(5));
            assert_eq!(commit_lock_wait_on_this_thread(), before);
            done_tx.send(()).unwrap();
        });
        assert_eq!(read(&hg).as_deref(), Some(&b"2"[..]));
    }

    /// The first reader has no view to take: it waits for the holder, as
    /// every reader did, and sees its commit.
    #[test]
    fn the_first_reader_waits_for_the_holder() {
        let (store, hg) = crdt();
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let _guard = hg.commit_lock.lock().unwrap();
                held_tx.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(300));
                commit(&store, b"held");
            });
            held_rx.recv().unwrap();
            assert_eq!(read(&hg).as_deref(), Some(&b"held"[..]));
        });
    }

    /// A store nobody reads this way captures nothing; once read, each commit
    /// captures one view and a read of the lock none, so commits replace one
    /// kept view.
    #[test]
    fn only_commits_of_a_read_store_capture_a_view() {
        let (store, hg) = crdt();
        drop(hg.commit_lock.lock().unwrap());
        drop(hg.commit_lock.lock_to_read().unwrap());
        assert_eq!(store.snapshots_captured(), 0);
        read(&hg);
        assert_eq!(store.snapshots_captured(), 1);
        drop(hg.commit_lock.lock().unwrap());
        assert_eq!(store.snapshots_captured(), 2);
        drop(hg.commit_lock.lock_to_read().unwrap());
        assert_eq!(store.snapshots_captured(), 2);
    }

    /// A holder that panicked leaves readers the last whole view, and the
    /// poisoned lock still refuses them once it is free.
    #[test]
    fn a_panicking_holder_publishes_nothing() {
        let (store, hg) = crdt();
        commit(&store, b"whole");
        read(&hg);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = hg.commit_lock.lock().unwrap();
            commit(&store, b"half");
            panic!("a holder stops between its writes");
        }));
        assert!(panicked.is_err());
        assert_eq!(store.snapshots_captured(), 1);
        assert!(hg.capture_committed_snapshot().is_err());
    }
}

#[cfg(test)]
mod commit_lock_wait_tests {
    use super::*;
    use crate::testing::{MemStore, StubProver};
    use std::sync::Arc;
    use std::time::Duration;

    /// A thread that waits for a commit lock another thread holds counts the
    /// wait; an uncontended take counts nothing.
    #[test]
    fn a_wait_for_a_held_commit_lock_is_counted_on_the_waiting_thread() {
        let hg = HypergraphCrdt::new(Arc::new(MemStore::new()), Arc::new(StubProver));
        let before = commit_lock_wait_on_this_thread();
        hg.read_execution_record(b"uncontended").unwrap();
        assert_eq!(commit_lock_wait_on_this_thread(), before);
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let _guard = hg.commit_lock.lock().unwrap();
                held_tx.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(300));
            });
            held_rx.recv().unwrap();
            hg.read_execution_record(b"contended").unwrap();
        });
        let waited = commit_lock_wait_on_this_thread() - before;
        assert!(
            waited >= Duration::from_millis(200),
            "the wait is counted: {waited:?}"
        );
    }
}

#[cfg(test)]
mod sync_mismatch_log_tests {
    use super::*;
    use crate::testing::{CrdtTreeReader, MemStore, StubProver};
    use std::sync::Mutex;

    /// The lines logged at warn or above from now on. Installs this
    /// process's subscriber (nextest runs each test in its own process).
    fn capture_warnings() -> Arc<Mutex<Vec<u8>>> {
        #[derive(Clone)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Sink(lines.clone());
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::WARN)
                .with_ansi(false)
                .with_writer(move || sink.clone())
                .finish(),
        )
        .expect("no other subscriber in this test's process");
        lines
    }

    fn location(app: [u8; 32], byte: u8) -> Location {
        Location {
            app_address: app,
            data_address: [byte; 32],
        }
    }

    const APP: [u8; 32] = [0x74; 32];

    /// A store holding `APP`'s vertices `bytes` (each `[byte; 48]`),
    /// committed, and its phase 0 head.
    fn holding(bytes: &[u8]) -> (Arc<HypergraphCrdt>, u64, [u8; 32]) {
        let crdt = Arc::new(HypergraphCrdt::new(
            Arc::new(MemStore::new()),
            Arc::new(StubProver),
        ));
        for &byte in bytes {
            crdt.add_vertex(&location(APP, byte), &[byte; 48]).unwrap();
        }
        crdt.commit(1).unwrap();
        let (version, root) = crdt.serve_forest_head(&APP, 0).unwrap();
        (crdt, version, root)
    }

    fn reader(source: &Arc<HypergraphCrdt>) -> CrdtTreeReader {
        CrdtTreeReader {
            source: source.clone(),
            shard_id: APP.to_vec(),
            phase: 0,
        }
    }

    /// The source's blobs of the plan's next `count` leaves.
    fn blobs(source: &HypergraphCrdt, plan: &ForestSyncPlan, count: usize) -> Vec<Vec<u8>> {
        plan.remaining()[..count]
            .iter()
            .map(|(key, _)| {
                source
                    .get_vertex_data_checked(&location(APP, key[0]))
                    .unwrap()
                    .unwrap()
            })
            .collect()
    }

    /// The one captured line holding `text`, asserted to hold each field.
    fn assert_one_line(logs: &Mutex<Vec<u8>>, text: &str, fields: &[String]) {
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = logs.lines().filter(|line| line.contains(text)).collect();
        assert_eq!(lines.len(), 1, "one line: {logs}");
        for field in fields {
            assert!(lines[0].contains(field.as_str()), "{field}: {}", lines[0]);
        }
    }

    /// The fields every step's line gives, each with its value (a
    /// trailing space ends a value; `staged_root` ends the line). `phase`
    /// and `bit_path_bits` hold their fields, `counts` the chunk, leaf and
    /// rebase fields, `expected_root` its field.
    fn mismatch_fields(
        phase: &str,
        bit_path_bits: &str,
        base_version: u64,
        counts: &str,
        expected_root: String,
        staged: &[u8; 32],
    ) -> Vec<String> {
        vec![
            format!("shard={} ", hex::encode(APP)),
            phase.into(),
            bit_path_bits.into(),
            format!("base_version=Some({base_version}) "),
            format!("staged_version={} ", base_version + 1),
            counts.into(),
            expected_root,
            format!("staged_root={}", hex::encode(&staged[..8])),
        ]
    }

    const STAGE_MISMATCH: &str =
        "stage sync chunk: reconstructed subtree differs from the authenticated source";

    /// A sync's last chunk whose reconstructed subtree differs from the
    /// source is refused, and one warning gives what separates the causes
    /// operators' nodes report: the phase, the subtree's path length, the
    /// versions, the chunk, the rebases taken and both roots.
    #[test]
    fn a_last_chunk_differing_from_its_source_is_logged_with_its_sync_context() {
        let logs = capture_warnings();
        let (source, version, root) = holding(&[0x10, 0x90]);
        let target = HypergraphCrdt::new(Arc::new(MemStore::new()), Arc::new(StubProver));
        let mut plan = target
            .prepare_phase_sync(
                &reader(&source),
                version,
                &APP,
                0,
                &[],
                Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
                None,
            )
            .unwrap();
        assert_eq!(plan.remaining().len(), 2, "two leaves to install");
        let first = blobs(&source, &plan, 1);
        target.apply_sync_chunk(&mut plan, &first).unwrap();
        let base = plan.base_version.expect("the first chunk's version");
        // A source root the reconstruction cannot reach.
        plan.target_root = [0xee; 32];
        let last = blobs(&source, &plan, 1);
        let error = target.apply_sync_chunk(&mut plan, &last).unwrap_err();
        assert!(error.to_string().contains(STAGE_MISMATCH), "{error}");
        let fields = mismatch_fields(
            "phase=0 ",
            "bit_path_bits=0 ",
            base,
            "chunk=1 chunk_leaves=1 planned_leaves=2 rebases=0 ",
            "expected_root=eeeeeeeeeeeeeeee ".into(),
            &root,
        );
        assert_one_line(&logs, STAGE_MISMATCH, &fields);
    }

    /// After a sibling shard's commit moved the tree under a sync and it was
    /// rebased onto it, a last chunk differing from its source is logged
    /// with the rebase counted and the rebased plan's leaves.
    #[test]
    fn a_last_chunk_differing_after_a_rebase_is_logged_with_the_rebase() {
        let logs = capture_warnings();
        let (source, version, _) = holding(&[0x10, 0x20, 0x90]);
        let target = HypergraphCrdt::new(Arc::new(MemStore::new()), Arc::new(StubProver));
        let mut plan = target
            .prepare_phase_sync(&reader(&source), version, &APP, 0, &[false], None, None)
            .unwrap();
        let first = blobs(&source, &plan, 1);
        target.apply_sync_chunk(&mut plan, &first).unwrap();
        let before = plan.base_version;
        // Another shard of the application commits a frame.
        target
            .add_vertex(&location(APP, 0x90), b"local frame write")
            .unwrap();
        target.commit(2).unwrap();
        assert_eq!(target.rebase_phase_sync(&mut plan).unwrap(), 1, "0x20");
        let root = plan.target_root;
        let base = plan.base_version.expect("the sibling commit's version");
        assert_ne!(Some(base), before, "the rebase moved the plan's base");
        plan.target_root = [0xee; 32];
        let last = blobs(&source, &plan, 1);
        let error = target.apply_sync_chunk(&mut plan, &last).unwrap_err();
        assert!(error.to_string().contains(STAGE_MISMATCH), "{error}");
        let fields = mismatch_fields(
            "phase=0 ",
            "bit_path_bits=1 ",
            base,
            "chunk=1 chunk_leaves=1 planned_leaves=1 rebases=1 ",
            "expected_root=eeeeeeeeeeeeeeee ".into(),
            &root,
        );
        assert_one_line(&logs, STAGE_MISMATCH, &fields);
    }

    /// A removes-phase sync under an unaligned child path (three bits)
    /// whose last chunk differs from its source is logged with that phase
    /// and the path's length: what separates a child path's mismatch from
    /// an app root's.
    #[test]
    fn a_last_chunk_differing_under_a_child_path_is_logged_with_its_phase_and_path() {
        let logs = capture_warnings();
        let unified = || {
            let crdt = Arc::new(HypergraphCrdt::new(
                Arc::new(MemStore::new()),
                Arc::new(StubProver),
            ));
            crdt.set_unified_tree(true);
            crdt
        };
        let bits = [true, false, true];
        // Two vertices under the path (0b101...) and one outside it, removed.
        let source = unified();
        for byte in [0xa1, 0xb2, 0x10] {
            source
                .add_vertex(&location(APP, byte), &[byte; 48])
                .unwrap();
        }
        source.commit(1).unwrap();
        for byte in [0xa1, 0xb2, 0x10] {
            source.remove_vertex(&location(APP, byte)).unwrap();
        }
        source.commit(2).unwrap();
        let (version, _) = source.serve_forest_head(&APP, 1).unwrap();
        let reader = CrdtTreeReader {
            source: source.clone(),
            shard_id: APP.to_vec(),
            phase: 1,
        };
        let target = unified();
        let mut plan = target
            .prepare_phase_sync(&reader, version, &APP, 1, &bits, None, None)
            .unwrap();
        let keys: Vec<u8> = plan.remaining().iter().map(|(key, _)| key[0]).collect();
        assert_eq!(keys, [0xa1, 0xb2], "the two removals under the path");
        // A removal's blob is empty.
        let removal = vec![Vec::new()];
        target.apply_sync_chunk(&mut plan, &removal).unwrap();
        let base = plan.base_version.expect("the first chunk's version");
        let source_root = plan.target_root;
        plan.target_root = [0xee; 32];
        let error = target.apply_sync_chunk(&mut plan, &removal).unwrap_err();
        assert!(error.to_string().contains(STAGE_MISMATCH), "{error}");
        let fields = mismatch_fields(
            "phase=1 ",
            "bit_path_bits=3 ",
            base,
            "chunk=1 chunk_leaves=1 planned_leaves=2 rebases=0 ",
            "expected_root=eeeeeeeeeeeeeeee ".into(),
            &source_root,
        );
        assert_one_line(&logs, STAGE_MISMATCH, &fields);
    }

    /// A target holding a leaf its source lacks: what a sync of the
    /// source's two leaves reconstructs there, and the target's version.
    fn target_with_an_extra_leaf() -> (Arc<HypergraphCrdt>, u64, [u8; 32]) {
        let (target, base, _) = holding(&[0x50]);
        let (_, _, reconstructed) = holding(&[0x10, 0x50, 0x90]);
        (target, base, reconstructed)
    }

    /// A sync whose preview of the complete result differs from its source
    /// is refused before any chunk, logged with its versions and both roots.
    #[test]
    fn a_preview_differing_from_its_source_is_logged_with_its_sync_context() {
        let logs = capture_warnings();
        let (source, version, root) = holding(&[0x10, 0x90]);
        let (target, base, reconstructed) = target_with_an_extra_leaf();
        let error = target
            .prepare_phase_sync(&reader(&source), version, &APP, 0, &[], None, None)
            .err()
            .expect("the preview differs");
        let text = "sync phase 0 reconstruction: reconstructed subtree differs from the \
                    authenticated source";
        assert!(error.to_string().contains(text), "{error}");
        let fields = mismatch_fields(
            "phase=0 ",
            "bit_path_bits=0 ",
            base,
            "chunk=0 chunk_leaves=2 planned_leaves=2 rebases=0 ",
            format!("expected_root={} ", hex::encode(&root[..8])),
            &reconstructed,
        );
        assert_one_line(&logs, text, &fields);
    }

    /// A one-shot subtree sync whose result differs from its source is
    /// refused, logged with its versions and both roots.
    #[test]
    fn an_applied_subtree_differing_from_its_source_is_logged_with_its_sync_context() {
        let logs = capture_warnings();
        let (source, version, root) = holding(&[0x10, 0x90]);
        let (target, base, reconstructed) = target_with_an_extra_leaf();
        let error = target
            .sync_shard_subtree_phase_from(&reader(&source), version, &APP, 0, &[], None)
            .unwrap_err();
        let text = "apply synced subtree: reconstructed subtree differs from the authenticated \
                    source";
        assert!(error.to_string().contains(text), "{error}");
        let fields = mismatch_fields(
            "phase=0 ",
            "bit_path_bits=0 ",
            base,
            "chunk=0 chunk_leaves=2 planned_leaves=2 rebases=0 ",
            format!("expected_root={} ", hex::encode(&root[..8])),
            &reconstructed,
        );
        assert_one_line(&logs, text, &fields);
    }
}

#[cfg(test)]
mod forest_commit_error_tests {
    use super::*;

    /// A commit the JMT stops names its cause, not only the context it adds.
    #[test]
    fn a_forest_commit_error_carries_its_cause() {
        let stopped = anyhow::anyhow!("overlay read operation limit: 5 reads allowed")
            .context("failed to insert key 0 for version 4");
        let text = forest_commit_error("forest commit", stopped).to_string();
        assert!(
            text.contains("forest commit: failed to insert key 0 for version 4"),
            "{text}"
        );
        assert!(text.contains("overlay read operation limit"), "{text}");
    }

    /// A sync step the JMT stops names its cause too.
    #[test]
    fn a_sync_step_error_carries_its_cause() {
        let stopped = anyhow::anyhow!("overlay read operation limit: 5 reads allowed")
            .context("failed to insert key 0 for version 4");
        let step = SyncStep {
            step: "stage synced phase",
            shard: &[0x74; 32],
            phase: 0,
            bit_path_bits: 0,
            base_version: None,
            staged_version: 4,
            chunk: 0,
            chunk_leaves: 1,
            planned_leaves: 1,
            rebases: 0,
        };
        let text = sync_step_error(stopped, step).to_string();
        assert!(
            text.contains("stage synced phase: failed to insert key 0 for version 4"),
            "{text}"
        );
        assert!(text.contains("overlay read operation limit"), "{text}");
    }
}

#[cfg(test)]
mod commit_lock_label_tests {
    use super::*;
    use crate::testing::{MemStore, StubProver};
    use quil_types::thread_probe::{install, Section, ThreadProbe};
    use std::sync::Arc;
    use std::time::Duration;

    /// What a thread waiting for `hg`'s commit lock is marked as waiting in.
    fn marked_wait(hg: &HypergraphCrdt) -> Section {
        let probe = ThreadProbe::new();
        let held = hg.commit_lock.lock().unwrap();
        std::thread::scope(|scope| {
            let waiter_probe = probe.clone();
            scope.spawn(move || {
                let _installed = install(waiter_probe);
                hg.read_execution_record(b"key").unwrap();
            });
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let section = loop {
                if let Some(mark) = probe.snapshot().section {
                    break mark.section;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the waiter never marked"
                );
                std::thread::sleep(Duration::from_millis(5));
            };
            drop(held);
            section
        })
    }

    /// A blocked thread's report tells the GLOBAL CRDT's lock from a worker
    /// store's: which of them a fence rewind waits for was unknowable.
    #[test]
    fn a_wait_names_whose_commit_lock_it_is() {
        let hg = HypergraphCrdt::new(Arc::new(MemStore::new()), Arc::new(StubProver));
        assert_eq!(marked_wait(&hg), Section::CommitLockWait);
        hg.name_commit_lock_global();
        assert_eq!(marked_wait(&hg), Section::GlobalCommitLockWait);
    }
}

#[cfg(test)]
mod synced_size_tests {
    use super::*;
    use crate::testing::{CrdtTreeReader, MemStore, StubProver};

    fn node(store: Arc<MemStore>, app: [u8; 32]) -> Arc<HypergraphCrdt> {
        let crdt = Arc::new(HypergraphCrdt::new(store, Arc::new(StubProver)));
        crdt.set_unified_tree(true);
        crdt.warm_sizes(&[app]).unwrap();
        assert!(crdt.activate_exact_sizes(&[app]).unwrap().is_some());
        crdt
    }

    fn location(app: [u8; 32], byte: u8) -> Location {
        Location {
            app_address: app,
            data_address: [byte; 32],
        }
    }

    /// The reward basis and world size GLOBAL issuance reads.
    fn sizes(crdt: &HypergraphCrdt, app: &[u8; 32]) -> (Option<(u64, BigInt)>, BigInt) {
        (
            crdt.sub_shard_metadata_for_filter(app)
                .map(|md| (md.leaf_count, md.size)),
            crdt.total_size(),
        )
    }

    /// Install `source`'s committed vertex adds of `app` on `target` by a
    /// forest sync, as a catch-up or state jump does.
    fn sync_adds(source: &Arc<HypergraphCrdt>, target: &HypergraphCrdt, app: [u8; 32]) {
        let (version, root) = source.serve_forest_head(&app, 0).unwrap();
        let reader = CrdtTreeReader {
            source: source.clone(),
            shard_id: app.to_vec(),
            phase: 0,
        };
        let mut plan = target
            .prepare_phase_sync(
                &reader,
                version,
                &app,
                0,
                &[],
                Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
                None,
            )
            .unwrap();
        while let Some((key, _)) = plan.remaining().first() {
            let blob = source
                .get_vertex_data_checked(&location(app, key[0]))
                .unwrap()
                .unwrap();
            target.apply_sync_chunk(&mut plan, &[blob]).unwrap();
        }
        assert_eq!(target.finish_phase_sync(&plan).unwrap(), root);
    }

    /// A node that received an application's state by forest sync prices
    /// issuance from the same reward basis and world size as a node that
    /// executed it, then and after both execute the next frame and restart.
    #[test]
    fn a_synced_node_counts_the_sizes_of_an_executing_node() {
        let app = [0x74; 32];
        let executed = node(Arc::new(MemStore::new()), app);
        for byte in [0x10, 0x50, 0x90] {
            executed
                .add_vertex(&location(app, byte), &[byte; 48])
                .unwrap();
        }
        executed.commit(1).unwrap();
        let store = Arc::new(MemStore::new());
        let synced = node(store.clone(), app);
        sync_adds(&executed, &synced, app);
        assert_eq!(
            synced
                .get_vertex_data_checked(&location(app, 0x50))
                .unwrap(),
            Some(vec![0x50; 48]),
            "the synced state is readable"
        );
        assert_eq!(
            sizes(&synced, &app),
            sizes(&executed, &app),
            "the synced node's buckets match the executing node's"
        );
        let early = Arc::new(HypergraphCrdt::new(store.clone(), Arc::new(StubProver)));
        early.set_unified_tree(true);
        early.warm_sizes(&[app]).unwrap();
        assert_eq!(
            sizes(&early, &app),
            sizes(&executed, &app),
            "a restart before the next commit keeps the synced buckets"
        );
        for crdt in [&executed, &synced] {
            crdt.add_vertex(&location(app, 0xd0), &[0xd0; 20]).unwrap();
            crdt.commit(2).unwrap();
        }
        assert_eq!(
            sizes(&synced, &app),
            sizes(&executed, &app),
            "the buckets agree after both execute the next frame"
        );
        let reopened = Arc::new(HypergraphCrdt::new(store, Arc::new(StubProver)));
        reopened.set_unified_tree(true);
        reopened.warm_sizes(&[app]).unwrap();
        assert_eq!(
            sizes(&reopened, &app),
            sizes(&executed, &app),
            "a restart restores the counted buckets"
        );
    }

    /// A stored size record that does not decode is left for the next start to
    /// rebuild: a sync must not write it back as the few sizes it could read.
    #[test]
    fn a_sync_leaves_a_record_that_does_not_decode() {
        let app = [0x76; 32];
        let source = node(Arc::new(MemStore::new()), app);
        source
            .add_vertex(&location(app, 0x10), &[0x10; 48])
            .unwrap();
        source.commit(1).unwrap();
        let store = Arc::new(MemStore::new());
        let target = node(store.clone(), app);
        let txn = store.new_transaction(false).unwrap();
        txn.set(SIZE_BUCKETS_KEY, b"cut").unwrap();
        txn.commit().unwrap();
        sync_adds(&source, &target, app);
        let txn = store.new_transaction(false).unwrap();
        assert_eq!(
            txn.get(SIZE_BUCKETS_KEY).unwrap().as_deref(),
            Some(&b"cut"[..])
        );
    }

    /// Buckets persisted under the first exact rule may lack synced state,
    /// so a store carrying them rebuilds once from the committed leaves.
    #[test]
    fn buckets_persisted_before_synced_state_counted_rebuild_once() {
        let app = [0x75; 32];
        let store = Arc::new(MemStore::new());
        let crdt = node(store.clone(), app);
        crdt.add_vertex(&location(app, 0x10), &[0x10; 48]).unwrap();
        crdt.commit(1).unwrap();
        let counted = sizes(&crdt, &app);
        let txn = store.new_transaction(false).unwrap();
        txn.set(SIZE_BUCKETS_KEY, &serialize_buckets(&HashMap::new()))
            .unwrap();
        txn.set(SIZE_EXACT_KEY, b"1").unwrap();
        txn.commit().unwrap();
        // A restarted node reopens its forest with the store; the test forest
        // lives in memory and keeps no head versions, so share it and carry
        // the heads a RocksDB forest persists.
        let reopened = Arc::new(HypergraphCrdt::new(store, Arc::new(StubProver)));
        reopened.set_forest(crdt.forest.read().unwrap().clone());
        *reopened.phase_versions.write().unwrap() = crdt.phase_versions.read().unwrap().clone();
        reopened.set_unified_tree(true);
        reopened.warm_sizes(&[app]).unwrap();
        assert!(
            reopened.activate_exact_sizes(&[app]).unwrap().is_some(),
            "the first rule's buckets are rebuilt"
        );
        assert_eq!(
            sizes(&reopened, &app),
            counted,
            "the rebuild counts the committed leaves"
        );
        assert!(
            reopened.activate_exact_sizes(&[app]).unwrap().is_none(),
            "once"
        );
    }
}
