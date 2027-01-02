//! A shard put back at the state GLOBAL committed, over real trees: the
//! local state holds leaves past it, and the archive is another tree.

use super::*;
use crate::app_handoff::{
    read_reanchor_marker, reanchor_gate_at, rebase_for_reanchor, write_reanchor_marker,
    ReanchorGate, ReanchorMarker, SealedStateMismatch,
};
use quil_hypergraph::crdt::sync_blob_matches;
use quil_hypergraph::testing::{CrdtTreeReader, StubProver};
use quil_hypergraph::{HypergraphCrdt, Location};
use quil_store::{encoding, RocksClockStore, RocksDb, RocksHypergraphStore};
use quil_types::error::QuilError;
use quil_types::store::{ClockStore, HypergraphStore, ShardKey};
use std::sync::Mutex;

const APP: [u8; 32] = [5; 32];
const BITS: [bool; 8] = [false, false, false, false, false, true, false, false];
/// The frame GLOBAL committed last. Its header names the state after
/// frame 7, which the shard goes back to.
const TIP: u64 = 8;
/// The local head, past it.
const HEAD: u64 = 9;

fn filter() -> Vec<u8> {
    filter_of(&BITS)
}

fn filter_of(bits: &[bool]) -> Vec<u8> {
    quil_forest::encode_shard_bit_path(&APP, bits)
}

fn at(first: u8, byte: u8) -> Location {
    let mut data_address = [byte; 32];
    data_address[0] = first;
    Location {
        app_address: APP,
        data_address,
    }
}

/// A leaf of the shard, and one of its sibling.
fn inside(byte: u8) -> Location {
    at(0x04, byte)
}
fn sibling(byte: u8) -> Location {
    at(0x81, byte)
}

fn blob(byte: u8) -> Vec<u8> {
    vec![byte; 48]
}

fn shard_key() -> ShardKey {
    ShardKey {
        l1: quil_hypergraph::addressing::get_bloom_filter_indices(&APP, 256, 3),
        l2: APP,
    }
}

fn crdt_on(db: &RocksDb) -> Arc<HypergraphCrdt> {
    let crdt = Arc::new(HypergraphCrdt::new(
        Arc::new(RocksHypergraphStore::new(db.inner())),
        Arc::new(StubProver),
    ));
    crdt.set_forest(quil_forest::Forest::with_namespace(
        db.inner(),
        quil_store::FOREST_NAMESPACE,
    ));
    crdt.set_unified_tree(true);
    crdt
}

fn commit(crdt: &HypergraphCrdt, frame: u64) {
    commit_of(crdt, &filter(), frame);
}

/// Commit `frame` of shard `filter`.
fn commit_of(crdt: &HypergraphCrdt, filter: &[u8], frame: u64) {
    let cursor = encoding::consensus_materialized_cursor_key(filter);
    crdt.commit_with_frame_cursor_and_records(frame, &cursor, &[])
        .unwrap();
}

fn add(crdt: &HypergraphCrdt, leaves: &[Location]) {
    for leaf in leaves {
        crdt.add_vertex(leaf, &blob(leaf.data_address[31])).unwrap();
    }
}

fn roots_of(crdt: &HypergraphCrdt) -> [[u8; 32]; 4] {
    roots_in(crdt, &filter())
}

fn roots_in(crdt: &HypergraphCrdt, filter: &[u8]) -> [[u8; 32]; 4] {
    crdt.capture_committed_shard(filter).unwrap().roots
}

fn listed(roots: &[[u8; 32]; 4]) -> Vec<Vec<u8>> {
    roots.iter().map(|root| root.to_vec()).collect()
}

/// The committed state as an archive holds it: three leaves, one of them
/// removed, and leaves of the sibling's that this node lacks.
fn archive() -> Arc<HypergraphCrdt> {
    let archive = crdt_on(&RocksDb::open_in_memory().unwrap());
    add(
        &archive,
        &[inside(1), inside(2), inside(6), sibling(1), sibling(7)],
    );
    commit(&archive, 6);
    archive.remove_vertex(&inside(6)).unwrap();
    commit(&archive, 7);
    archive
}

/// The same state, then three leaves more, one leaf removed, and a
/// sibling's leaf, in frame [`HEAD`]. `held`: the committed state was a
/// commit of its own here; otherwise this node never had it.
fn local(db: &RocksDb, held: bool) -> Arc<HypergraphCrdt> {
    let local = crdt_on(db);
    add(&local, &[inside(1), inside(2), inside(6), sibling(1)]);
    if held {
        commit(&local, 6);
        local.remove_vertex(&inside(6)).unwrap();
        commit(&local, 7);
        assert_eq!(roots_of(&local), roots_of(&archive()));
    }
    add(&local, &[inside(3), inside(4), inside(5), sibling(2)]);
    if held {
        local.remove_vertex(&inside(2)).unwrap();
    } else {
        commit(&local, HEAD - 1);
        local.remove_vertex(&inside(2)).unwrap();
        local.remove_vertex(&inside(6)).unwrap();
    }
    commit(&local, HEAD);
    local
}

/// The shard as its committed state has it, the sibling as it was.
fn assert_restored(local: &HypergraphCrdt, target: &[[u8; 32]; 4]) {
    assert_eq!(roots_of(local), *target, "NOT-RESTORED");
    for (leaf, held) in [(1, true), (2, true), (3, false), (4, false), (6, false)] {
        assert_eq!(
            local.get_vertex_data(&inside(leaf)),
            held.then(|| blob(leaf)),
            "LEAF-DIFFERS: {leaf}"
        );
    }
    for leaf in [1, 2] {
        assert_eq!(
            local.get_vertex_data(&sibling(leaf)),
            Some(blob(leaf)),
            "SIBLING-CHANGED"
        );
    }
}

fn rows(db: &RocksDb) -> Vec<[Box<[u8]>; 2]> {
    db.inner()
        .iterator(rocksdb::IteratorMode::Start)
        .map(|row| row.map(|(key, value)| [key, value]))
        .collect::<std::result::Result<_, _>>()
        .unwrap()
}

/// What a sync that fails answers.
type Failure = fn() -> Result<bool>;

/// A syncer over a local tree and an archive's, chunk by chunk of one leaf.
struct Trees {
    local: Arc<HypergraphCrdt>,
    archive: Mutex<Option<Arc<HypergraphCrdt>>>,
    /// The archive goes away after this many removals.
    leaves_after: Mutex<Option<usize>>,
    /// How the adding sync fails.
    fails: Mutex<Option<Failure>>,
    /// The archive holds no frame of the shard.
    frameless: AtomicBool,
    /// Runs once, after the first sync that finishes the vertex adds.
    between: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    calls: Mutex<Vec<&'static str>>,
    /// The height each sync was told its state was checked at.
    since: Mutex<Vec<Option<ShardHeight>>>,
}

impl Trees {
    fn new(local: &Arc<HypergraphCrdt>, archive: Option<Arc<HypergraphCrdt>>) -> Self {
        Self {
            local: local.clone(),
            archive: Mutex::new(archive),
            leaves_after: Mutex::new(None),
            fails: Mutex::new(None),
            frameless: AtomicBool::new(false),
            between: Mutex::new(None),
            calls: Mutex::new(Vec::new()),
            since: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    fn sync(&self, filter: &[u8], roots: &[Vec<u8>], removing: bool) -> Result<Option<usize>> {
        let Some(source) = self.archive.lock().unwrap().clone() else {
            return Ok(None);
        };
        let (_, bits) = quil_forest::decode_shard_bit_path(filter, 32).unwrap();
        let mut removed = 0;
        for phase in 0..4usize {
            let root: Option<[u8; 32]> = roots
                .get(phase)
                .map(|root| root.as_slice().try_into().unwrap());
            let version = match root {
                Some([0, ..]) if root == Some([0; 32]) => 0,
                Some(root) => match source.resolve_root(filter, phase, root) {
                    Some((version, _)) => version,
                    None => return Ok(None),
                },
                None => match source.serve_forest_head(&APP, phase) {
                    Some((version, _)) => version,
                    None => continue,
                },
            };
            if root == Some([0; 32]) && !removing {
                if roots_in(&self.local, filter)[phase] != [0; 32] {
                    return Err(QuilError::SyncRootsDiffer("a phase is not empty".into()));
                }
                continue;
            }
            let reader = CrdtTreeReader {
                source: source.clone(),
                shard_id: APP.to_vec(),
                phase,
            };
            let mut plan = self.local.prepare_phase_sync(
                &reader,
                version,
                &APP,
                phase,
                &bits,
                root.map(quil_forest::SubtreeSyncAnchor::SubtreeRoot),
                removing.then_some(roots),
            )?;
            while let Some((key, leaf)) = plan.remaining().first().cloned() {
                let id = [APP, key].concat();
                let bytes = match &leaf {
                    None => Vec::new(),
                    Some(leaf) if sync_blob_matches(phase, leaf, &[])? => Vec::new(),
                    Some(_) => source.peek_synced_blob(&shard_key(), phase, &id).unwrap(),
                };
                self.local.apply_sync_chunk(&mut plan, &[bytes])?;
                removed += usize::from(leaf.is_none());
                if *self.leaves_after.lock().unwrap() == Some(removed) {
                    return Err(QuilError::ExecutionUnavailable(
                        "the archive went away".into(),
                    ));
                }
            }
            self.local.finish_phase_sync(&plan)?;
            if let Some(then) = self.between.lock().unwrap().take() {
                then();
            }
        }
        Ok(Some(removed))
    }
}

#[async_trait]
impl ProverTreeSyncer for Trees {
    async fn sync_prover_tree(&self, _: &[Vec<u8>]) -> Result<bool> {
        unreachable!("no GLOBAL tree here")
    }
    async fn sync_shard_tree(&self, filter: &[u8], roots: &[Vec<u8>]) -> Result<bool> {
        self.calls.lock().unwrap().push("sync");
        if let Some(failure) = *self.fails.lock().unwrap() {
            return failure();
        }
        Ok(self.sync(filter, roots, false)?.is_some())
    }
    async fn rewind_shard_tree(
        &self,
        filter: &[u8],
        roots: &[Vec<u8>],
        since: Option<&ShardHeight>,
    ) -> Result<ShardRewind> {
        self.calls.lock().unwrap().push("rewind");
        rewind_shard_state(&self.local, filter, roots, since).await
    }
    async fn replace_shard_tree(&self, filter: &[u8], roots: &[Vec<u8>]) -> Result<Option<usize>> {
        self.calls.lock().unwrap().push("replace");
        self.sync(filter, roots, true)
    }
    fn shard_height(&self, filter: &[u8]) -> Result<Option<ShardHeight>> {
        ShardHeight::read(&self.local, filter).map(Some)
    }
    async fn sync_shard_tree_since(
        &self,
        filter: &[u8],
        roots: &[Vec<u8>],
        removes: bool,
        since: Option<&ShardHeight>,
    ) -> Result<Option<usize>> {
        self.since.lock().unwrap().push(since.cloned());
        if removes {
            return self.replace_shard_tree(filter, roots).await;
        }
        let synced = self.sync_shard_tree(filter, roots).await?;
        Ok(synced.then_some(0))
    }
    async fn only_shard_within(&self, filter: &[u8], source: &[u8]) -> Result<bool> {
        crate::worker_payload_eviction::only_shard_within(&self.local, filter, source)
    }
    async fn get_app_shard_frame(&self, _: &[u8], number: u64) -> Result<Option<AppShardFrame>> {
        if self.frameless.load(Ordering::Relaxed) {
            return Ok(None);
        }
        // Frame 0 asks for the latest.
        let number = if number == 0 { TIP } else { number };
        Ok(Some(frame(number, &roots_of(&archive()))))
    }
}

/// Frame `number` of the shard, whose header names state `roots`.
fn frame(number: u64, roots: &[[u8; 32]; 4]) -> AppShardFrame {
    AppShardFrame {
        header: Some(quil_types::proto::global::FrameHeader {
            address: filter(),
            frame_number: number,
            rank: number,
            output: number.to_be_bytes().to_vec(),
            state_roots: listed(roots),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// What the shard is put back for.
enum Owes {
    Reanchor(ReanchorMarker),
    SealedState([[u8; 32]; 4]),
}

/// A worker's stores and what it owes; its install is the engine's rebase.
struct Worker {
    local: Arc<HypergraphCrdt>,
    clock: RocksClockStore,
    owes: Owes,
    install_fails: AtomicBool,
}

impl Worker {
    fn owing_a_reanchor(local: &Arc<HypergraphCrdt>, clock: &RocksDb) -> Self {
        let clock = RocksClockStore::new(clock.inner());
        let marker = ReanchorMarker {
            generation: 3,
            fence: TIP - 1,
            from_cursor: HEAD,
            head: None,
        };
        write_reanchor_marker(&clock, &filter(), &marker).unwrap();
        Self::restarted(local, clock)
    }

    /// A worker that finds its re-anchor in its clock store.
    fn restarted(local: &Arc<HypergraphCrdt>, clock: RocksClockStore) -> Self {
        let marker = read_reanchor_marker(&clock, &filter()).unwrap();
        let marker = marker.expect("NOT-OWED: no re-anchor is recorded");
        Self {
            local: local.clone(),
            clock,
            owes: Owes::Reanchor(marker),
            install_fails: AtomicBool::new(false),
        }
    }

    fn gate(&self) -> ReanchorGate {
        let marker = read_reanchor_marker(&self.clock, &filter()).unwrap();
        reanchor_gate_at(&self.local, &self.clock, &filter(), marker).unwrap()
    }

    async fn recover(&self, syncer: &Trees) -> Result<ShardRecoveryProgress> {
        let head = frame(HEAD, &roots_of(&self.local));
        recover_shard_from_latest(syncer, &filter(), Some(head), self, &[], None).await
    }
}

#[async_trait]
impl ShardRecoveryTarget for Worker {
    fn materialized(&self) -> u64 {
        HEAD
    }
    async fn replay(&self, _: AppShardFrame, _: Vec<AppShardFrame>) -> Result<u64> {
        unreachable!("the shard is put back first")
    }
    async fn validate(&self, _: AppShardFrame, _: Option<AppShardFrame>) -> Result<bool> {
        Ok(true)
    }
    async fn install(&self, _: AppShardFrame, predecessor: Option<AppShardFrame>) -> Result<()> {
        let Owes::Reanchor(marker) = &self.owes else {
            unreachable!("only a re-anchor installs an anchor");
        };
        rebase_for_reanchor(
            &self.local,
            &self.clock,
            &filter(),
            marker,
            TIP,
            predecessor.as_ref(),
            |_| {
                if self.install_fails.load(Ordering::Relaxed) {
                    return Err(QuilError::ExecutionUnavailable("stopped".into()));
                }
                Ok(())
            },
        )
        .map(|_| ())
    }
    fn inherited(&self) {
        unreachable!("the state is pinned")
    }
    async fn committed_tip(&self) -> Option<u64> {
        Some(TIP)
    }
    async fn reanchor_fence(&self) -> ReanchorAttempt {
        match &self.owes {
            Owes::Reanchor(marker) => ReanchorAttempt::Take(marker.fence),
            Owes::SealedState(_) => ReanchorAttempt::NotOwed,
        }
    }
    async fn sealed_state_mismatch(&self) -> Option<SealedStateMismatch> {
        let Owes::SealedState(sealed_roots) = self.owes else {
            return None;
        };
        let local_roots = roots_of(&self.local);
        (local_roots != sealed_roots).then_some(SealedStateMismatch {
            generation: 3,
            frame: TIP - 1,
            local_roots,
            sealed_roots,
        })
    }
}

fn db() -> RocksDb {
    RocksDb::open_in_memory().unwrap()
}

#[tokio::test]
async fn a_reanchor_goes_back_to_a_state_held_here_without_an_archive() {
    let (store, clock) = (db(), db());
    let local = local(&store, true);
    let worker = Worker::owing_a_reanchor(&local, &clock);
    let syncer = Trees::new(&local, None);
    let done = worker.recover(&syncer).await;
    assert!(
        matches!(done, Ok(ShardRecoveryProgress::Anchored { frame: TIP })),
        "NOT-ANCHORED: {done:?}"
    );
    assert_restored(&local, &roots_of(&archive()));
    assert_eq!(syncer.calls(), ["rewind"]);
    assert_eq!(worker.gate(), ReanchorGate::Absent);
}

// The leaf this shard removed past the committed state reads again, so its
// removal left no blob behind, and the leaf removed at it stays removed.
#[tokio::test]
async fn a_reanchor_to_a_state_not_held_here_takes_it_from_an_archive() {
    let (store, clock) = (db(), db());
    let local = local(&store, false);
    let worker = Worker::owing_a_reanchor(&local, &clock);
    let syncer = Trees::new(&local, Some(archive()));
    let done = worker.recover(&syncer).await;
    assert!(
        matches!(done, Ok(ShardRecoveryProgress::Anchored { frame: TIP })),
        "NOT-ANCHORED: {done:?}"
    );
    assert_restored(&local, &roots_of(&archive()));
    assert_eq!(syncer.calls(), ["rewind", "replace"]);
}

#[tokio::test]
async fn a_sealed_state_is_installed_over_local_leaves_past_it() {
    let (store, clock) = (db(), db());
    let local = local(&store, true);
    let sealed = roots_of(&archive());
    let worker = Worker {
        local: local.clone(),
        clock: RocksClockStore::new(clock.inner()),
        owes: Owes::SealedState(sealed),
        install_fails: AtomicBool::new(false),
    };
    let syncer = Trees::new(&local, Some(archive()));
    let done = worker.recover(&syncer).await;
    assert!(
        matches!(
            done,
            Ok(ShardRecoveryProgress::SealedStateInstalled { frame }) if frame == TIP - 1
        ),
        "NOT-INSTALLED: {done:?}"
    );
    assert_restored(&local, &sealed);
}

#[tokio::test]
async fn a_reanchor_stopped_between_removals_stays_owed_and_ends_at_another_archive() {
    let (store, clock) = (db(), db());
    let local = local(&store, false);
    let worker = Worker::owing_a_reanchor(&local, &clock);
    let first = Trees::new(&local, Some(archive()));
    *first.leaves_after.lock().unwrap() = Some(1);
    let stopped = worker.recover(&first).await;
    assert!(stopped.is_err(), "{stopped:?}");
    assert!(
        matches!(worker.gate(), ReanchorGate::Owed(_)),
        "NOT-OWED after a stopped sync"
    );
    let asked = first.calls();
    drop((first, worker));
    drop(local);

    // Started again, on the same stores.
    let local = crdt_on(&store);
    let worker = Worker::restarted(&local, RocksClockStore::new(clock.inner()));
    let second = Trees::new(&local, Some(archive()));
    worker.install_fails.store(true, Ordering::Relaxed);
    let stopped = worker.recover(&second).await;
    assert!(stopped.is_err(), "{stopped:?}");
    assert!(
        matches!(worker.gate(), ReanchorGate::Owed(_)),
        "NOT-OWED after a stopped rebase"
    );
    worker.install_fails.store(false, Ordering::Relaxed);
    let done = worker.recover(&second).await;
    assert!(
        matches!(done, Ok(ShardRecoveryProgress::Anchored { frame: TIP })),
        "NOT-ANCHORED: {done:?}"
    );
    assert_restored(&local, &roots_of(&archive()));
    assert_eq!(worker.gate(), ReanchorGate::Absent);
    assert_eq!(asked, ["rewind", "replace"]);
}

/// The consensus rows of the shard: what its votes and restarts read.
fn plant_consensus_rows(clock: &RocksClockStore) -> Vec<(Vec<u8>, Vec<u8>)> {
    let filter = filter();
    let planted: Vec<_> = [
        encoding::consensus_state_key(&filter),
        encoding::consensus_liveness_key(&filter),
        encoding::clock_proposal_vote_key(&filter, HEAD, &[1; 32]),
        encoding::clock_timeout_vote_key(&filter, HEAD, &[1; 32]),
    ]
    .into_iter()
    .zip(1u8..)
    .map(|(key, byte)| (key, vec![byte; 24]))
    .collect();
    let txn = clock.new_transaction(false).unwrap();
    for (key, value) in &planted {
        txn.set(key, value).unwrap();
    }
    txn.commit().unwrap();
    planted
}

#[tokio::test]
async fn a_reanchor_leaves_the_consensus_rows_as_they_were() {
    for held in [true, false] {
        let (store, clock) = (db(), db());
        let local = local(&store, held);
        let worker = Worker::owing_a_reanchor(&local, &clock);
        let planted = plant_consensus_rows(&worker.clock);
        let before = rows(&clock);
        let syncer = Trees::new(&local, Some(archive()));
        let roots = listed(&roots_of(&archive()));
        assert!(
            restore_committed_state(&syncer, &filter(), &roots, TIP, None)
                .await
                .unwrap()
        );
        assert!(rows(&clock) == before, "putting the state back wrote here");
        worker.recover(&syncer).await.unwrap();
        let after = rows(&clock);
        for (key, value) in planted {
            assert!(
                after.iter().any(|row| *row[0] == *key && *row[1] == *value),
                "CONSENSUS-ROW-LOST: {}",
                hex::encode(&key[..2])
            );
        }
    }
}

// Retention deletes a tree's old blobs before its old nodes: between the
// two, a state's roots resolve while a blob of it is gone.
#[tokio::test]
async fn a_rewind_without_a_blob_changes_nothing_and_an_archive_supplies_it() {
    let store = db();
    let local = crdt_on(&store);
    add(&local, &[inside(1), inside(2), inside(6), sibling(1)]);
    commit(&local, 6);
    local.remove_vertex(&inside(6)).unwrap();
    commit(&local, 7);
    let target = roots_of(&local);
    local.add_vertex(&inside(2), &blob(9)).unwrap();
    add(&local, &[inside(3), sibling(2)]);
    commit(&local, HEAD);
    RocksHypergraphStore::new(store.inner())
        .prune_versioned(HEAD)
        .unwrap();
    assert!(local.resolve_root(&filter(), 0, target[0]).is_some());

    let before = rows(&store);
    let refused = rewind_shard_state(&local, &filter(), &listed(&target), None).await;
    assert!(
        refused
            .as_ref()
            .is_err_and(crate::app_handoff::not_retained),
        "{refused:?}"
    );
    assert!(rows(&store) == before, "REFUSED-REWIND-WROTE");

    let syncer = Trees::new(&local, Some(archive()));
    assert!(
        restore_committed_state(&syncer, &filter(), &listed(&target), TIP, None)
            .await
            .unwrap()
    );
    assert_restored(&local, &target);
}

/// Leaves written at two frames, the second one's beside the first's under
/// the shard, then a sibling's: the state after frame 7, whose nodes are of
/// three versions.
fn of_three_versions(db: &RocksDb) -> Arc<HypergraphCrdt> {
    let crdt = crdt_on(db);
    add(&crdt, &[inside(0x11), inside(0x12), sibling(1)]);
    commit(&crdt, 5);
    add(&crdt, &[inside(0x21), inside(0x22)]);
    commit(&crdt, 6);
    add(&crdt, &[sibling(2)]);
    commit(&crdt, 7);
    crdt
}

/// [`of_three_versions`], every leaf of it changed in frame [`HEAD`], and
/// what frame 7's state was. Then retention stopped after `nodes` of the
/// records it had to delete, and with `values`, had gone on to the leaf
/// values. The last answer is whether the state's tree root is still there.
/// `None`: there are fewer records. `indexed`: the state was indexed, as a
/// sealed session's is.
fn stopped_prune(
    db: &RocksDb,
    nodes: usize,
    values: bool,
    indexed: bool,
) -> Option<(Arc<HypergraphCrdt>, [[u8; 32]; 4], bool)> {
    let local = of_three_versions(db);
    let target = roots_of(&local);
    if indexed {
        index_sealed(&local, target);
    }
    let (past, _) = local.serve_forest_head(&APP, 0).unwrap();
    for leaf in [0x11, 0x12, 0x21, 0x22] {
        local.add_vertex(&inside(leaf), &blob(9)).unwrap();
    }
    add(&local, &[inside(0x13)]);
    commit(&local, HEAD);
    let (head, _) = local.serve_forest_head(&APP, 0).unwrap();
    let forest = quil_forest::Forest::with_namespace(db.inner(), quil_store::FOREST_NAMESPACE);
    let adds = quil_forest::PHASES[0];
    if nodes > 0 {
        let pruned = forest.prune_shard_phase_batch(&APP, adds, head, None, nodes, &|| false);
        if pruned.unwrap().0 < nodes {
            return None;
        }
    }
    if values {
        let keys = [0x11, 0x12, 0x21, 0x22].map(|leaf| (inside(leaf).data_address, 0));
        let mut budget = usize::MAX;
        let (deleted, _) = forest
            .prune_shard_phase_values_of(&APP, adds, head, &keys, &mut budget, &|| false)
            .unwrap();
        assert_eq!(deleted, keys.len(), "premise: the old values are gone");
    }
    let rooted = forest.shard_phase_root(&APP, adds, past).unwrap();
    Some((local, target, rooted.is_some()))
}

/// Index the shard's state `roots` as that of a sealed session.
fn index_sealed(crdt: &HypergraphCrdt, roots: [[u8; 32]; 4]) {
    let sealed = quil_hypergraph::SealedShard {
        filter: filter(),
        generation: 1,
        sealed_frame: 7,
        recorded_at: 7,
        roots,
    };
    let settled = crdt.settle_sealed_shards(b"test/owed", 1, &[], &[sealed], &[]);
    let indexed = settled.unwrap().indexed.remove(0).unwrap();
    assert!(indexed.added > 0, "premise: the state is indexed");
}

/// The state is refused as not held here, with nothing written, and
/// `archive` then supplies it.
async fn assert_an_archive_supplies(
    store: &RocksDb,
    local: &Arc<HypergraphCrdt>,
    target: &[[u8; 32]; 4],
    archive: Arc<HypergraphCrdt>,
    case: &str,
) {
    let before = rows(store);
    let refused = rewind_shard_state(local, &filter(), &listed(target), None).await;
    assert!(
        refused
            .as_ref()
            .is_err_and(crate::app_handoff::not_retained),
        "NO-ARCHIVE-ASKED: {case}: {refused:?}"
    );
    assert!(rows(store) == before, "REFUSED-REWIND-WROTE: {case}");
    let syncer = Trees::new(local, Some(archive));
    let restored = restore_committed_state(&syncer, &filter(), &listed(target), TIP, None).await;
    assert!(restored.unwrap(), "NOT-RESTORED: {case}");
    assert_eq!(syncer.calls(), ["rewind", "replace"], "{case}");
    assert_eq!(roots_of(local), *target, "NOT-RESTORED: {case}");
    assert_eq!(local.get_vertex_data(&inside(0x13)), None, "{case}");
}

// Retention deletes the records of old versions one by one, a child before
// its root when an older version wrote it, and can stop after any of them.
#[tokio::test]
async fn a_prune_stopped_at_any_record_leaves_a_state_an_archive_supplies() {
    let whole = db();
    let (local, target, _) = stopped_prune(&whole, 0, false, false).unwrap();
    let held = rewind_shard_state(&local, &filter(), &listed(&target), None).await;
    assert_eq!(held.unwrap(), ShardRewind::Held { removed: 1 });

    let (mut found, mut unfound) = (0, 0);
    for nodes in 1.. {
        let store = db();
        let Some((local, target, rooted)) = stopped_prune(&store, nodes, false, false) else {
            break;
        };
        // Whether the search still finds the state's root tells the two
        // apart: a node missing below the shard's, or on the way to it.
        let resolved = local.resolve_root(&filter(), 0, target[0]).is_some();
        let gone = rewind_shard_state(&local, &filter(), &listed(&target), None).await;
        if matches!(gone, Ok(ShardRewind::Held { .. })) {
            // Only records of versions before the state are gone.
            assert_eq!((found, unfound), (0, 0), "nodes {nodes}");
            continue;
        }
        found += usize::from(rooted && resolved);
        unfound += usize::from(rooted && !resolved);
        let archive = of_three_versions(&db());
        let case = format!("nodes {nodes}");
        assert_an_archive_supplies(&store, &local, &target, archive, &case).await;
    }
    assert!(found > 0, "premise: a state found with a node missing");
    assert!(unfound > 0, "premise: a state not found, its root there");
}

// An index entry outlives the records of the version it names.
#[tokio::test]
async fn an_indexed_state_a_stopped_prune_cut_comes_from_an_archive() {
    let mut cut = 0;
    for nodes in 1.. {
        let store = db();
        let Some((local, target, rooted)) = stopped_prune(&store, nodes, false, true) else {
            break;
        };
        if rooted && local.resolve_root(&filter(), 0, target[0]).is_none() {
            cut += 1;
            let archive = of_three_versions(&db());
            let case = format!("INDEXED, nodes {nodes}");
            assert_an_archive_supplies(&store, &local, &target, archive, &case).await;
        }
    }
    assert!(cut > 0, "premise: a state cut on the way to its shard");
}

#[tokio::test]
async fn a_state_whose_leaf_values_were_pruned_before_its_nodes_comes_from_an_archive() {
    let store = db();
    let (local, target, _) = stopped_prune(&store, 0, true, false).unwrap();
    let found = local.resolve_root(&filter(), 0, target[0]);
    assert!(found.is_some(), "premise: the nodes are held");
    let archive = of_three_versions(&db());
    assert_an_archive_supplies(&store, &local, &target, archive, "values").await;
}

/// A shard of one leaf is that leaf, found on the way down to the shard.
#[tokio::test]
async fn a_shard_of_one_leaf_whose_value_was_pruned_comes_from_an_archive() {
    let one_leaf = |db: &RocksDb| {
        let crdt = crdt_on(db);
        add(&crdt, &[inside(0x11), sibling(1)]);
        commit(&crdt, 5);
        crdt
    };
    let store = db();
    let local = one_leaf(&store);
    let target = roots_of(&local);
    local.add_vertex(&inside(0x11), &blob(9)).unwrap();
    commit(&local, HEAD);
    let (head, _) = local.serve_forest_head(&APP, 0).unwrap();
    let forest = quil_forest::Forest::with_namespace(store.inner(), quil_store::FOREST_NAMESPACE);
    let adds = quil_forest::PHASES[0];
    let key = [(inside(0x11).data_address, 0)];
    let mut budget = usize::MAX;
    let (deleted, _) = forest
        .prune_shard_phase_values_of(&APP, adds, head, &key, &mut budget, &|| false)
        .unwrap();
    assert_eq!(deleted, 1, "premise: the old value is gone");
    let found = local.resolve_root(&filter(), 0, target[0]);
    assert!(found.is_some(), "premise: the nodes are held");
    assert_an_archive_supplies(&store, &local, &target, one_leaf(&db()), "one leaf").await;
}

#[tokio::test]
async fn a_leaf_removed_for_an_archives_state_stays_in_a_snapshot_taken_before() {
    let store = db();
    let local = local(&store, false);
    let pinned = local.capture_committed_shard(&filter()).unwrap().records;
    let (version, _) = local.serve_forest_head(&APP, 0).unwrap();
    let syncer = Trees::new(&local, Some(archive()));
    let roots = listed(&roots_of(&archive()));
    assert!(
        restore_committed_state(&syncer, &filter(), &roots, TIP, None)
            .await
            .unwrap()
    );
    let read = |leaf: u8, phase: &str| {
        pinned
            .load_vertex_underlying_raw("vertex", phase, &shard_key(), &inside(leaf).to_id())
            .unwrap()
    };
    assert_eq!(local.get_vertex_data(&inside(3)), None);
    assert_eq!(read(3, "adds"), Some(blob(3)), "SNAPSHOT-CHANGED");
    assert!(read(2, "removes").is_some(), "SNAPSHOT-CHANGED: removal");
    // Its version stays too, for a reader pinned to a version.
    let past = RocksHypergraphStore::new(store.inner())
        .load_vertex_underlying_at("vertex", "adds", &shard_key(), &inside(3).to_id(), version)
        .unwrap();
    assert_eq!(past, Some(blob(3)), "SNAPSHOT-CHANGED: version");
}

/// The leaves and bytes `crdt` counts for the application.
fn sizes(crdt: &HypergraphCrdt) -> Option<(u64, String)> {
    crdt.sub_shard_metadata_for_filter(&APP)
        .map(|sizes| (sizes.leaf_count, sizes.size.to_string()))
}

/// Put back from what is held here, with the sizes loaded or not, or from an
/// archive, also one that went away between two removals: the next start has
/// the sizes of the tree as it then is.
#[tokio::test]
async fn a_start_after_a_state_was_put_back_has_its_sizes() {
    for (held, loaded, leaves_after) in [
        (true, true, None),
        (true, false, None),
        (false, true, None),
        (false, true, Some(1)),
    ] {
        let store = db();
        let mut local = local(&store, held);
        local.warm_sizes(&[APP]).unwrap();
        local.activate_exact_sizes(&[APP]).unwrap();
        let before = sizes(&local);
        if !loaded {
            local = crdt_on(&store);
        }
        let syncer = Trees::new(&local, Some(archive()));
        *syncer.leaves_after.lock().unwrap() = leaves_after;
        let roots = listed(&roots_of(&archive()));
        let restored = restore_committed_state(&syncer, &filter(), &roots, TIP, None).await;
        assert_eq!(restored.is_ok(), leaves_after.is_none(), "{restored:?}");

        if held && loaded {
            let stored = local.dump_persisted_size_buckets(&APP);
            assert!(!stored.is_empty(), "SIZES-NOT-STORED");
        }
        let started = crdt_on(&store);
        started.warm_sizes(&[APP]).unwrap();
        assert_eq!(started.applications_missing_from_sizes().unwrap(), []);
        let restarted = sizes(&started);
        started.rebucket_app(&APP).unwrap();
        let case = format!("held {held}, loaded {loaded}, stopped {leaves_after:?}");
        assert_eq!(restarted, sizes(&started), "SIZES-STALE: {case}");
        assert_ne!(restarted, before, "premise: the sizes changed, {case}");
        if loaded {
            assert_eq!(sizes(&local), restarted, "SIZES-STALE: running, {case}");
        }
    }
}

// What cannot be read may well be held here: no archive is asked, and the
// next try goes back locally.
#[tokio::test]
async fn a_rewind_that_cannot_read_a_head_does_not_take_its_state_for_absent() {
    let store = db();
    drop(local(&store, true));
    // Started again: the heads are read from the store.
    let local = crdt_on(&store);
    let syncer = Trees::new(&local, Some(archive()));
    let target = roots_of(&archive());
    let roots = listed(&target);
    let forest = quil_forest::Forest::with_namespace(store.inner(), quil_store::FOREST_NAMESPACE);
    let (head, _) = forest
        .head_version_put(&APP, quil_forest::PHASES[0], 0)
        .unwrap();
    let unreadable = quil_store::testing::UnreadableValue::new(&store.inner(), &head);
    let refused = restore_committed_state(&syncer, &filter(), &roots, TIP, None).await;
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(syncer.calls(), ["rewind"], "READ-AS-ABSENT");
    unreadable.repair();
    assert!(
        restore_committed_state(&syncer, &filter(), &roots, TIP, None)
            .await
            .unwrap()
    );
    assert_restored(&local, &target);
    assert_eq!(syncer.calls(), ["rewind", "rewind"]);
}

#[tokio::test]
async fn a_rewind_that_cannot_read_the_root_index_does_not_take_its_state_for_absent() {
    let store = db();
    let local = crdt_on(&store);
    add(&local, &[inside(1)]);
    commit(&local, 6);
    let roots: [_; 4] =
        std::array::from_fn(|phase| local.current_forest_phase_root(&APP, phase).unwrap());
    add(&local, &[inside(3)]);
    commit(&local, HEAD);
    let entry = encoding::hypergraph_root_version_key("vertex", "adds", &APP, &roots[0]);
    let unreadable = quil_store::testing::UnreadableValue::new(&store.inner(), &entry);
    let roots = listed(&roots);
    let refused = rewind_shard_state(&local, &APP, &roots, None).await;
    assert!(
        refused
            .as_ref()
            .is_err_and(|error| !crate::app_handoff::not_retained(error)),
        "READ-AS-ABSENT: {refused:?}"
    );
    unreadable.repair();
    let rewound = rewind_shard_state(&local, &APP, &roots, None)
        .await
        .unwrap();
    assert_eq!(rewound, ShardRewind::Held { removed: 1 });
}

/// A bootstrap makes the shard's state its authenticated checkpoint's: leaves
/// that state lacks go, and the sibling's stay.
#[tokio::test]
async fn a_checkpoint_install_sheds_the_leaves_its_state_lacks() {
    let store = db();
    let local = local(&store, false);
    let target = roots_of(&archive());
    let syncer = Trees::new(&local, Some(archive()));
    let synced = sync_shard_from_latest(&syncer, &filter(), None, &[], Some(TIP), |_, _| async {
        Ok(true)
    })
    .await
    .unwrap();
    assert!(
        matches!(synced, ShardSyncResult::Anchored { .. }),
        "EXTRA-LEAF-KEPT: the checkpoint is not installed"
    );
    assert_restored(&local, &target);
}

/// A checkpoint validation refuses removes nothing.
#[tokio::test]
async fn a_refused_checkpoint_removes_no_leaf() {
    let store = db();
    let local = local(&store, false);
    let before = roots_of(&local);
    let syncer = Trees::new(&local, Some(archive()));
    let synced = sync_shard_from_latest(&syncer, &filter(), None, &[], Some(TIP), |_, _| async {
        Ok(false)
    })
    .await
    .unwrap();
    assert_eq!(syncer.calls(), [""; 0], "REFUSED-CHECKPOINT-SYNCED");
    assert!(matches!(synced, ShardSyncResult::NotReady(_)));
    assert_eq!(roots_of(&local), before);
}

/// Each install is told the height the shard had before the state it installs
/// was checked, whatever materializes during the check: the checkpoint's, and
/// a base's, whose origins have filters of their own.
#[tokio::test]
async fn an_install_is_told_the_height_from_before_its_state_was_checked() {
    let target = roots_of(&archive());
    let cursor = quil_store::encoding::consensus_materialized_cursor_key(&filter());
    let origins = [(filter_of(&[true]), target)];
    for (case, accepted, origins, committed) in [
        ("checkpoint", true, &[][..], Some(TIP)),
        ("origins of a base", false, &origins[..], Some(0)),
        ("attested base", false, &[][..], Some(0)),
    ] {
        let store = db();
        let local = local(&store, false);
        local.checkpoint_frame_cursor(HEAD, &cursor).unwrap();
        let syncer = Trees::new(&local, Some(archive()));
        let moves = || local.checkpoint_frame_cursor(HEAD + 1, &cursor).unwrap();
        let _ = sync_shard_from_latest_attested(
            &syncer,
            &filter(),
            None,
            origins,
            committed,
            |_, _| async {
                moves();
                Ok(accepted)
            },
            |_| async { Ok(Some(listed(&target))) },
        )
        .await;
        let checked_at = ShardHeight {
            filter: filter(),
            frame: HEAD,
        };
        assert_eq!(
            *syncer.since.lock().unwrap(),
            [Some(checked_at)],
            "HEIGHT-READ-LATE: {case}"
        );
    }
}

/// The callers that install a base remove nothing: the local leaf past the
/// state stays, and they ask for neither step.
#[tokio::test]
async fn the_other_syncs_of_a_shard_remove_nothing() {
    let store = db();
    let local = local(&store, false);
    let before = roots_of(&local);
    let target = roots_of(&archive());
    let origins = [(filter(), target)];
    let refused = || frame(TIP, &target);
    let syncer = Trees::new(&local, Some(archive()));
    let filter = filter();

    let _ = sync_unexecuted_base(
        &syncer,
        &filter,
        &origins,
        refused(),
        None,
        &mut |_| async { unreachable!("the origins are pinned") },
    )
    .await;
    let _ = sync_unexecuted_base(&syncer, &filter, &[], refused(), None, &mut |_| async {
        Ok(Some(listed(&target)))
    })
    .await;
    let _ = sync_pinned_origins(&syncer, &filter, &origins, TIP, None).await;
    let _ = sync_origins(&syncer, &filter, &[], None).await;

    assert_eq!(syncer.calls(), ["sync"; 4], "REMOVES");
    for leaf in [3, 4, 5] {
        assert_eq!(
            local.get_vertex_data(&inside(leaf)),
            Some(blob(leaf)),
            "REMOVED: {leaf}"
        );
    }
    let after = roots_of(&local);
    assert_eq!(after[1], before[1], "REMOVED: a removal was undone");
}

/// A sync of a state GLOBAL sealed.
#[derive(Clone, Copy, Debug)]
enum Caller {
    Sealed,
    FrameZero,
    Origins,
}
const CALLERS: [Caller; 3] = [Caller::Sealed, Caller::FrameZero, Caller::Origins];

impl Caller {
    /// Whether the state came in, for a shard at the height it has now.
    async fn sync(self, syncer: &Trees, target: [[u8; 32]; 4]) -> Result<bool> {
        let filter = filter();
        let origins = [(filter.clone(), target)];
        let since = ShardHeight::read(&syncer.local, &filter)?;
        let since = Some(&since);
        Ok(match self {
            Self::Sealed => matches!(
                sync_unexecuted_base(
                    syncer,
                    &filter,
                    &origins,
                    frame(TIP, &target),
                    since,
                    &mut |_| async { unreachable!("the origins are pinned") }
                )
                .await?,
                ShardSyncResult::Inherited { pinned: true }
            ),
            Self::FrameZero => sync_origins(syncer, &filter, &origins, since)
                .await?
                .is_ok(),
            Self::Origins => sync_pinned_origins(syncer, &filter, &origins, TIP, since)
                .await?
                .is_none(),
        })
    }
}

/// [`local`], with the shard's cursor at `frame`.
fn local_at(db: &RocksDb, held: bool, frame: u64) -> Arc<HypergraphCrdt> {
    let local = local(db, held);
    let cursor = encoding::consensus_materialized_cursor_key(&filter());
    local.checkpoint_frame_cursor(frame, &cursor).unwrap();
    local
}

/// A member with leaves past a state GLOBAL sealed goes back to it, from its
/// own store or an archive, and on with the shard from there.
#[tokio::test]
async fn a_member_with_leaves_past_its_base_goes_back_and_on() {
    for held in [true, false] {
        for (caller, height) in [
            (Caller::Sealed, 0),
            (Caller::FrameZero, 0),
            (Caller::Origins, 0),
            (Caller::Origins, TIP - 1),
        ] {
            let case = format!("{caller:?}, held: {held}, height: {height}");
            let store = db();
            let local = local_at(&store, held, height);
            let archive = archive();
            let target = roots_of(&archive);
            let syncer = Trees::new(&local, Some(archive.clone()));
            let synced = caller.sync(&syncer, target).await;
            assert!(matches!(synced, Ok(true)), "STALLED: {case}: {synced:?}");
            let steps: &[_] = if held {
                &["sync", "rewind"]
            } else {
                &["sync", "rewind", "replace"]
            };
            assert_eq!(syncer.calls(), steps, "{case}");
            assert_restored(&local, &target);

            for crdt in [&local, &archive] {
                add(crdt, &[inside(8)]);
                commit(crdt, HEAD + 1);
            }
            let next = roots_of(&archive);
            assert_eq!(roots_of(&local), next, "NOT-ON: {case}");
            let on = syncer.sync_shard_tree(&filter(), &listed(&next)).await;
            assert!(matches!(on, Ok(true)), "NOT-ON: {case}: {on:?}");
        }
    }
}

/// A shard whose own frames reached the one after its base keeps its leaves:
/// the base is behind them.
#[tokio::test]
async fn a_shard_at_a_frame_over_its_base_does_not_go_back() {
    for caller in CALLERS {
        let store = db();
        let local = local_at(&store, true, TIP);
        let before = rows(&store);
        let syncer = Trees::new(&local, Some(archive()));
        let synced = caller.sync(&syncer, roots_of(&archive())).await;
        assert!(!matches!(synced, Ok(true)), "PAST-BASE-REWOUND: {caller:?}");
        assert_eq!(syncer.calls(), ["sync"], "PAST-BASE-REWOUND: {caller:?}");
        assert!(rows(&store) == before, "PAST-BASE-REWOUND: {caller:?}");
    }
}

/// An archive that cannot be reached, or lacks the state, is no reason to
/// remove anything, though this member holds the state itself.
#[tokio::test]
async fn an_archive_that_failed_rewinds_nothing() {
    let failures: [Failure; 5] = [
        || Err(QuilError::P2p("connect refused".into())),
        || Err(QuilError::ExecutionUnavailable("no archive known".into())),
        || Err(QuilError::NotFound("root".into())),
        || Err(QuilError::Internal("sync leaf values: went away".into())),
        || Ok(false),
    ];
    for (nr, failure) in failures.into_iter().enumerate() {
        for caller in CALLERS {
            let store = db();
            let local = local_at(&store, true, 0);
            let before = rows(&store);
            let syncer = Trees::new(&local, Some(archive()));
            *syncer.fails.lock().unwrap() = Some(failure);
            let synced = caller.sync(&syncer, roots_of(&archive())).await;
            assert!(!matches!(synced, Ok(true)), "REWOUND: {nr}, {caller:?}");
            assert_eq!(syncer.calls(), ["sync"], "REWOUND: {nr}, {caller:?}");
            assert!(rows(&store) == before, "REWOUND: {nr}, {caller:?}");
        }
    }
}

/// A split child's worker with no frame of its own yet, whose origin sealed
/// the archive's state.
#[derive(Default)]
struct Child {
    cursor: AtomicU64,
    /// The recovery said the state is in: the worker votes from it.
    opened: AtomicBool,
}

#[async_trait]
impl ShardRecoveryTarget for Child {
    fn materialized(&self) -> u64 {
        self.cursor.load(Ordering::Relaxed)
    }
    async fn replay(&self, _: AppShardFrame, _: Vec<AppShardFrame>) -> Result<u64> {
        unreachable!("no archive holds a frame past the worker's")
    }
    async fn validate(&self, _: AppShardFrame, _: Option<AppShardFrame>) -> Result<bool> {
        Ok(true)
    }
    async fn install(&self, _: AppShardFrame, _: Option<AppShardFrame>) -> Result<()> {
        self.opened.store(true, Ordering::Relaxed);
        Ok(())
    }
    fn inherited(&self) {
        self.opened.store(true, Ordering::Relaxed);
    }
    async fn origin_anchors(&self) -> Result<Vec<(Vec<u8>, [[u8; 32]; 4])>> {
        Ok(vec![(filter(), roots_of(&archive()))])
    }
}

/// Frame 1 of the shard, over the archive's state.
fn materialize_first(local: &HypergraphCrdt) {
    add(local, &[inside(3)]);
    local.remove_vertex(&inside(1)).unwrap();
    commit(local, 1);
}

/// The worker materializes its first frame between two phases of the sync of
/// its base, which then finds that frame's leaves past the state it was asked
/// for. The state is retained here, so that a rewind would reach it.
#[tokio::test]
async fn a_frame_materialized_between_the_phases_of_a_base_sync_keeps_its_leaves() {
    let store = Arc::new(db());
    let local = crdt_on(&store);
    // All of the state but one leaf.
    add(&local, &[inside(1), inside(6), sibling(1)]);
    local.remove_vertex(&inside(6)).unwrap();
    commit(&local, 0);
    let syncer = Trees::new(&local, Some(archive()));
    syncer.frameless.store(true, Ordering::Relaxed);
    let after = Arc::new(Mutex::new(Vec::new()));
    let (from, to, seen) = (store.clone(), local.clone(), after.clone());
    *syncer.between.lock().unwrap() = Some(Box::new(move || {
        materialize_first(&to);
        *seen.lock().unwrap() = rows(&from);
    }));
    let child = Child::default();
    let ended = recover_shard_from_latest(&syncer, &filter(), None, &child, &[], None).await;
    assert!(!after.lock().unwrap().is_empty(), "premise: {ended:?}");
    assert!(
        rows(&store) == *after.lock().unwrap(),
        "FRAME-REMOVED: {ended:?}"
    );
    assert!(
        !child.opened.load(Ordering::Relaxed),
        "VOTES-FROM-THE-BASE: {ended:?}"
    );
    assert!(
        ended
            .as_ref()
            .is_err_and(quil_hypergraph::crdt::sync_phase_advanced),
        "NOT-RETRIED: {ended:?}"
    );
    assert_eq!(syncer.calls(), ["sync", "rewind"]);
}

/// A claim can wait hours for its turn while the worker materializes its
/// first frames: the attempt then starts from them, and not from the state
/// the claim was made on.
#[tokio::test]
async fn a_claim_that_waited_recovers_from_the_frames_materialized_meanwhile() {
    let store = db();
    let local = crdt_on(&store);
    add(&local, &[inside(1), inside(2), inside(6), sibling(1)]);
    local.remove_vertex(&inside(6)).unwrap();
    commit(&local, 0);
    assert_eq!(roots_of(&local), roots_of(&archive()), "premise");
    let syncer = Trees::new(&local, Some(archive()));
    syncer.frameless.store(true, Ordering::Relaxed);
    let child = Child::default();
    let turns = crate::recovery_turns::RecoveryTurns::new(1);
    let execution = crate::worker_execution::SharedWorkerExecution::default();
    // Asked when the claim is made, and again once it has its turn.
    let asked = AtomicU64::new(0);
    let after = Mutex::new(Vec::new());
    let ended = recover_in_turns(
        &turns,
        &syncer,
        &filter(),
        1,
        &child,
        &execution,
        || {
            let first = child.cursor.load(Ordering::Relaxed) == 1;
            Ok(first.then(|| frame(1, &roots_of(&archive()))))
        },
        |_| {
            if asked.fetch_add(1, Ordering::Relaxed) == 1 {
                materialize_first(&local);
                child.cursor.store(1, Ordering::Relaxed);
                *after.lock().unwrap() = rows(&store);
            }
            false
        },
    )
    .await;
    assert_eq!(asked.load(Ordering::Relaxed), 2, "premise: {ended:?}");
    assert!(
        rows(&store) == *after.lock().unwrap(),
        "WAITED-FRAME-REMOVED: {ended:?}"
    );
    assert_eq!(syncer.calls(), [""; 0], "WAITED-FRAME-REMOVED: {ended:?}");
    assert!(!child.opened.load(Ordering::Relaxed));
}

/// The base state a certified first frame attests replaces the shard's tree
/// where no frame of the shard materialized; past one it only adds.
#[tokio::test]
async fn an_attested_base_sheds_the_leaves_its_state_lacks() {
    let target = roots_of(&archive());
    for (frame_here, call) in [(0, "replace"), (HEAD, "sync")] {
        let store = db();
        let local = crdt_on(&store);
        add(&local, &[inside(1), inside(3), sibling(2)]);
        commit(&local, HEAD);
        local
            .checkpoint_frame_cursor(
                frame_here,
                &encoding::consensus_materialized_cursor_key(&filter()),
            )
            .unwrap();
        let since = ShardHeight::read(&local, &filter()).unwrap();
        assert_eq!(since.frame, frame_here, "premise");
        let syncer = Trees::new(&local, Some(archive()));
        let synced = sync_unexecuted_base(
            &syncer,
            &filter(),
            &[],
            frame(TIP, &target),
            Some(&since),
            &mut |_| async { Ok(Some(listed(&target))) },
        )
        .await;
        assert_eq!(syncer.calls(), [call], "BASE-CALL");
        if frame_here == 0 {
            assert!(
                matches!(synced, Ok(ShardSyncResult::Inherited { pinned: true })),
                "BASE-NOT-REPLACED"
            );
            assert_eq!(roots_of(&local), target, "BASE-NOT-REPLACED");
        } else {
            assert_eq!(local.get_vertex_data(&inside(3)), Some(blob(3)), "UNDONE");
        }
        assert_eq!(local.get_vertex_data(&sibling(2)), Some(blob(2)));
    }
}

/// The sealed state of an origin wider than the shard replaces that range
/// at the shard's session base, unless a frame of the shard or of another
/// one inside the range materialized here, which it could undo.
#[tokio::test]
async fn a_wider_origin_sheds_the_leaves_its_state_lacks() {
    let origin = filter_of(&BITS[..7]);
    let beside = filter_of(&[false, false, false, false, false, true, false, true]);
    let archive = || {
        let archive = crdt_on(&RocksDb::open_in_memory().unwrap());
        add(&archive, &[inside(1), inside(2), at(0x05, 1), sibling(1)]);
        commit_of(&archive, &origin, 7);
        archive
    };
    let sealed = roots_in(&archive(), &origin);
    let origins = [(origin.clone(), sealed)];
    for (case, own, other, call) in [
        ("no frame here", 0, 0, "replace"),
        ("a frame of the shard", 3, 0, "sync"),
        ("a frame of the shard beside it", 0, 3, "sync"),
    ] {
        for refused in [false, true] {
            let store = db();
            let local = crdt_on(&store);
            add(&local, &[inside(1), inside(3), at(0x05, 9), sibling(2)]);
            commit_of(&local, &beside, 1);
            for (shard, frame) in [(filter(), own), (beside.clone(), other)] {
                let cursor = encoding::consensus_materialized_cursor_key(&shard);
                local.checkpoint_frame_cursor(frame, &cursor).unwrap();
            }
            let since = ShardHeight::read(&local, &filter()).unwrap();
            let trees = Trees::new(&local, Some(archive()));
            let syncer = CountedSyncs {
                syncer: &trees,
                turn: None,
            };
            let whole = if refused {
                let synced = sync_unexecuted_base(
                    &syncer,
                    &filter(),
                    &origins,
                    frame(TIP, &sealed),
                    Some(&since),
                    &mut |_| async { unreachable!("the origins are pinned") },
                )
                .await;
                matches!(synced, Ok(ShardSyncResult::Inherited { pinned: true }))
            } else {
                let synced =
                    sync_pinned_origins(&syncer, &filter(), &origins, TIP, Some(&since)).await;
                matches!(synced, Ok(None))
            };
            assert_eq!(trees.calls(), [call], "ORIGIN-CALL: {case}");
            assert_eq!(whole, call == "replace", "ORIGIN-NOT-REPLACED: {case}");
            if whole {
                assert_eq!(roots_in(&local, &origin), sealed, "ORIGIN-NOT-REPLACED");
            } else {
                for leaf in [inside(3), at(0x05, 9)] {
                    assert!(local.get_vertex_data(&leaf).is_some(), "UNDONE: {case}");
                }
            }
            assert_eq!(local.get_vertex_data(&sibling(2)), Some(blob(2)));
        }
    }
}

/// A shard of six bits, a range of one node's children. [`BITS`] is a node.
const SIX: [bool; 6] = [false, false, false, false, false, true];
/// The shards a worker leaves for, by the first byte of their leaves: one
/// under the node above both shards, and one under another.
const SERVED: [u8; 2] = [0x08, 0x81];

fn served_filter(first: u8) -> Vec<u8> {
    let bits: Vec<bool> = (0..8).map(|bit| first >> (7 - bit) & 1 == 1).collect();
    filter_of(&bits)
}

/// A shard's leaves, one of them removed, and those of the shards beside it.
fn before_leaving(db: &RocksDb, left: &[u8]) -> Arc<HypergraphCrdt> {
    let crdt = crdt_on(db);
    add(&crdt, &[inside(1), inside(2), inside(6), at(0x05, 1)]);
    add(&crdt, &SERVED.map(|first| at(first, 1)));
    commit_of(&crdt, left, 6);
    crdt.remove_vertex(&inside(6)).unwrap();
    commit_of(&crdt, left, 7);
    crdt
}

/// A worker that left shard `left` for the one at `first`: its payload is
/// evicted and, with `confined`, its forest confined, as a worker's eviction
/// passes do. Then its new shard went on.
fn left_for(db: &RocksDb, left: &[u8], first: u8, confined: bool) -> Arc<HypergraphCrdt> {
    // Only a worker's own store lets go of a shard's history.
    let role = quil_forest::StoreRole::Worker(1);
    assert!(db.inner().register_store(role));
    let crdt = before_leaving(db, left);
    let keep = [served_filter(first)];
    let evicted = crate::worker_payload_eviction::evict_outside(&crdt, &keep).unwrap();
    assert!(evicted.removed_records > 0, "premise: payload is evicted");
    if confined {
        let dropped = crate::test_support::confine_to_shards(&crdt, &keep).unwrap();
        assert!(
            dropped.iter().any(|shard| shard == left),
            "premise: {dropped:?}"
        );
        add(&crdt, &[at(first, 2)]);
        commit_of(&crdt, &keep[0], HEAD);
    }
    crdt
}

/// The shard's state at an archive, `changed` since the worker left it.
fn archive_since(left: &[u8], changed: bool) -> Arc<HypergraphCrdt> {
    let archive = before_leaving(&db(), left);
    if changed {
        add(&archive, &[inside(7)]);
        archive.remove_vertex(&inside(2)).unwrap();
        commit_of(&archive, left, TIP);
    }
    archive
}

/// The shard's state is `archive`'s, and the served shard's as it was.
fn assert_taken_from(local: &HypergraphCrdt, archive: &HypergraphCrdt, left: &[u8], first: u8) {
    assert_eq!(
        roots_in(local, left),
        roots_in(archive, left),
        "NOT-RESTORED"
    );
    for leaf in [1, 2, 6, 7] {
        assert_eq!(
            local.get_vertex_data(&inside(leaf)),
            archive.get_vertex_data(&inside(leaf)),
            "LEAF-DIFFERS: {leaf}"
        );
    }
    assert_eq!(
        local.get_vertex_data(&at(first, 1)),
        Some(blob(1)),
        "SERVED-CHANGED"
    );
}

/// A worker bound again to a shard whose records its eviction swept takes
/// the committed state from an archive, whichever shard it had left it for.
async fn assert_a_swept_shard_is_rebuilt(bits: &[bool], changed: bool, label: &str) {
    let left = filter_of(bits);
    let archive = archive_since(&left, changed);
    let target = listed(&roots_in(&archive, &left));
    let mut unasked = Vec::new();
    for first in SERVED {
        let store = db();
        let local = left_for(&store, &left, first, true);
        let before = rows(&store);
        let refused = rewind_shard_state(&local, &left, &target, None).await;
        assert!(rows(&store) == before, "REFUSED-REWIND-WROTE: {first:#x}");
        if !refused
            .as_ref()
            .is_err_and(crate::app_handoff::not_retained)
        {
            unasked.push(format!("left for {first:#x}: {refused:?}"));
            continue;
        }
        let syncer = Trees::new(&local, Some(archive.clone()));
        let restored = restore_committed_state(&syncer, &left, &target, TIP, None).await;
        assert!(restored.unwrap(), "NOT-RESTORED: {first:#x}");
        assert_eq!(syncer.calls(), ["rewind", "replace"]);
        assert_taken_from(&local, &archive, &left, first);
    }
    assert!(unasked.is_empty(), "{label}: no archive asked: {unasked:?}");
}

#[tokio::test]
async fn a_swept_shard_of_six_bits_unchanged_since_is_rebuilt_from_an_archive() {
    assert_a_swept_shard_is_rebuilt(&SIX, false, "SWEPT-SIX-UNCHANGED").await;
}

#[tokio::test]
async fn a_swept_shard_of_eight_bits_unchanged_since_is_rebuilt_from_an_archive() {
    assert_a_swept_shard_is_rebuilt(&BITS, false, "SWEPT-EIGHT-UNCHANGED").await;
}

#[tokio::test]
async fn a_swept_shard_of_six_bits_changed_since_is_rebuilt_from_an_archive() {
    assert_a_swept_shard_is_rebuilt(&SIX, true, "SWEPT-SIX-CHANGED").await;
}

#[tokio::test]
async fn a_swept_shard_of_eight_bits_changed_since_is_rebuilt_from_an_archive() {
    assert_a_swept_shard_is_rebuilt(&BITS, true, "SWEPT-EIGHT-CHANGED").await;
}

/// A worker bound again between its two passes has the shard's tree, at the
/// committed roots, and none of its blobs.
#[tokio::test]
async fn a_shard_whose_payload_alone_was_evicted_gets_it_from_an_archive() {
    for bits in [&SIX[..], &BITS] {
        let left = filter_of(bits);
        let archive = archive_since(&left, false);
        let target = roots_in(&archive, &left);
        let store = db();
        let local = left_for(&store, &left, SERVED[0], false);
        assert_eq!(roots_in(&local, &left), target, "premise: the tree is held");
        assert_eq!(local.get_vertex_data(&inside(1)), None, "premise");
        let syncer = Trees::new(&local, Some(archive.clone()));
        let restored = restore_committed_state(&syncer, &left, &listed(&target), TIP, None).await;
        assert!(restored.unwrap(), "NOT-RESTORED");
        assert_eq!(syncer.calls(), ["rewind", "sync"], "HELD-WITHOUT-BLOBS");
        assert_taken_from(&local, &archive, &left, SERVED[0]);
    }
}

/// The keys of the nodes of the application's adds: all, or those `version`
/// wrote below the tree's root.
fn nodes(db: &RocksDb, version: Option<u64>) -> Vec<Vec<u8>> {
    let mut prefix = quil_store::FOREST_NAMESPACE.to_vec();
    prefix.extend_from_slice(&[3, 33, quil_forest::Phase::VertexAdds as u8]);
    prefix.extend_from_slice(&APP);
    prefix.push(b'n');
    // Then the node's version and its depth, eight bytes each.
    let (at, depth) = (prefix.len(), prefix.len() + 8);
    let mut keys: Vec<_> = rows(db).into_iter().map(|[key, _]| key.to_vec()).collect();
    keys.retain(|key| key.starts_with(&prefix));
    if let Some(version) = version {
        keys.retain(|key| {
            key[at..depth] == version.to_le_bytes() && key[depth..depth + 8] != [0; 8]
        });
    }
    assert!(!keys.is_empty(), "premise: nodes of version {version:?}");
    keys
}

/// What a rewind to the state held at frame 7, `indexed` or found by search,
/// answers when `damage` has hit one node: refused or not, never that the
/// state is not retained.
async fn assert_damage_is_an_error(
    version: impl Fn(&HypergraphCrdt) -> Option<u64>,
    damage: impl Fn(&RocksDb, &[u8]) -> Option<quil_store::testing::UnreadableValue>,
    label: &str,
    indexed: bool,
) {
    let built = |store: &RocksDb| {
        let crdt = of_three_versions(store);
        let target = roots_of(&crdt);
        if indexed {
            index_sealed(&crdt, target);
        }
        add(&crdt, &[inside(0x13), sibling(3)]);
        commit(&crdt, HEAD);
        (version(&crdt), target)
    };
    let store = db();
    let (version, _) = built(&store);
    let mut refusals = 0;
    for node in nodes(&store, version) {
        let store = db();
        let (_, target) = built(&store);
        // Started again: nothing is read from memory.
        let local = crdt_on(&store);
        let damaged = damage(&store, &node);
        let rewound = rewind_shard_state(&local, &filter(), &listed(&target), None).await;
        if let Err(error) = &rewound {
            assert!(!crate::app_handoff::not_retained(error), "{label}: {error}");
            refusals += 1;
        }
        if let Some(damaged) = damaged {
            damaged.repair();
        }
    }
    assert!(refusals > 0, "premise: a rewind reads a damaged node");
}

#[tokio::test]
async fn a_rewind_that_cannot_read_a_node_does_not_take_its_state_for_absent() {
    let unreadable = |db: &RocksDb, node: &[u8]| {
        let damaged = quil_store::testing::UnreadableValue::new(&db.inner(), node);
        Some(damaged)
    };
    for indexed in [false, true] {
        assert_damage_is_an_error(|_| None, unreadable, "UNREADABLE-AS-ABSENT", indexed).await;
    }
}

/// The head of a shard held here is whole: a node it lacks is a loss.
#[tokio::test]
async fn a_node_missing_of_a_held_shards_head_is_an_error() {
    let lost = |db: &RocksDb, node: &[u8]| {
        db.inner().delete(node).unwrap();
        None
    };
    let head = |crdt: &HypergraphCrdt| crdt.serve_forest_head(&APP, 0).map(|head| head.0);
    for indexed in [false, true] {
        assert_damage_is_an_error(head, lost, "HEAD-LOSS-AS-ABSENT", indexed).await;
    }
}
