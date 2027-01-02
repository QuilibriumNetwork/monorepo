//! A node whose application sizes or shard layouts cannot be read does not
//! start, leaves its stored sizes as they are for the next start, and tells the
//! operator the step that gets it going again. One that only lost a part of its
//! trees starts, and one that lost applications from its stored sizes starts and
//! names them.

use std::io::Write;
use std::sync::{Arc, Mutex};

use quil_execution::global_intrinsic::materialize::unified_tree_cutover_frame;
use quil_hypergraph::{HypergraphCrdt, Location};
use quil_types::error::{QuilError, Result};
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
use quil_types::store::{ClockStore, ShardInfo, ShardsStore, Transaction};

use super::engines::{bootstrap_genesis, init_engines, reprime_after_genesis, EngineHandles};
use super::storage::StorageHandles;
use super::worker_manager::{build_thread_worker_hypergraph, initialize_worker_size_accounting};

const APP: [u8; 32] = [0x2a; 32];
/// An application without shard rows.
const ROWLESS: [u8; 32] = [0x2c; 32];
const SIZE_RECORD: &[u8] = b"hgsz:buckets";
/// Not mainnet: its token would be declared with the genesis grid.
const NETWORK: u8 = 99;

fn storage(path: &std::path::Path) -> StorageHandles {
    let db_arc = Arc::new(quil_store::RocksDb::open(path).unwrap());
    let db = db_arc.inner();
    StorageHandles {
        db_path: path.to_path_buf(),
        clock_store: Arc::new(quil_store::RocksClockStore::new(db.clone())),
        key_store: Arc::new(quil_store::RocksKeyStore::new(db.clone())),
        shards_store: Arc::new(quil_store::RocksShardsStore::new(db.clone())),
        hg_store: Arc::new(quil_store::RocksHypergraphStore::new(db)),
        db_arc,
    }
}

fn start(storage: &StorageHandles) -> anyhow::Result<EngineHandles> {
    start_as(storage, true)
}

fn start_as(storage: &StorageHandles, archive_mode: bool) -> anyhow::Result<EngineHandles> {
    init_engines(
        storage,
        NETWORK,
        archive_mode,
        #[cfg(feature = "native-proof")]
        None,
    )
}

fn put_shards(storage: &StorageHandles, prefixes: &[Vec<u32>]) {
    let mut shard_key =
        quil_hypergraph::addressing::get_bloom_filter_indices(&APP, 256, 3).to_vec();
    shard_key.extend_from_slice(&APP);
    let txn = storage.clock_store.new_transaction(false).unwrap();
    for prefix in prefixes {
        let shard = ShardInfo {
            shard_key: shard_key.clone(),
            prefix: prefix.clone(),
            size: vec![],
            data_shards: 0,
            commitment: vec![],
        };
        storage
            .shards_store
            .put_app_shard(txn.as_ref(), &shard)
            .unwrap();
    }
    txn.commit().unwrap();
}

fn delete_shard(storage: &StorageHandles, prefix: &[u32]) {
    let shard_key = storage.shards_store.range_app_shards().unwrap()[0]
        .shard_key
        .clone();
    let txn = storage.clock_store.new_transaction(false).unwrap();
    storage
        .shards_store
        .delete_app_shard(txn.as_ref(), &shard_key, prefix)
        .unwrap();
    txn.commit().unwrap();
}

/// From this frame on an application's state is one tree, which sizes are
/// read from.
fn put_cutover_frame(storage: &StorageHandles) {
    let frame = GlobalFrame {
        header: Some(GlobalFrameHeader {
            frame_number: unified_tree_cutover_frame(),
            output: vec![7; 516],
            ..Default::default()
        }),
        ..Default::default()
    };
    let txn = storage.clock_store.new_transaction(false).unwrap();
    storage
        .clock_store
        .put_global_clock_frame(&frame, txn.as_ref())
        .unwrap();
    txn.commit().unwrap();
}

fn write(crdt: &HypergraphCrdt) {
    write_to(crdt, APP, 1);
}

fn write_to(crdt: &HypergraphCrdt, app: [u8; 32], version: u64) {
    for first in [0x00, 0x80] {
        let mut data_address = [0u8; 32];
        data_address[0] = first;
        let location = Location {
            app_address: app,
            data_address,
        };
        crdt.add_vertex(&location, b"committed").unwrap();
    }
    crdt.commit(version).unwrap();
}

/// The log lines of this thread since [`Log::start`].
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        let log = Self::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish();
        (log, tracing::subscriber::set_default(subscriber))
    }

    /// The lines that contain `text`.
    fn lines(&self, text: &str) -> Vec<String> {
        let log = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        log.lines()
            .filter(|line| line.contains(text))
            .map(str::to_owned)
            .collect()
    }
}

impl Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Log {
    type Writer = Log;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// The line that says the sizes were not loaded tells a regular node to move
/// this store aside.
fn assert_names_the_recovery(log: &Log, line: &str, store: &str) {
    let lines = log.lines(line);
    assert_eq!(lines.len(), 1, "one line says the start failed: {lines:?}");
    let step = format!("move the {store} store's directory aside");
    assert!(
        lines[0].contains(&step),
        "the line names the recovery step: {}",
        lines[0]
    );
}

/// The store's head marker of [`APP`]'s first tree.
fn head_marker() -> Vec<u8> {
    let mut marker = quil_store::FOREST_NAMESPACE.to_vec();
    marker.extend_from_slice(&[0xfe, 3, 33, 0]);
    marker.extend_from_slice(&APP);
    marker
}

/// Change bytes on disk of the stored size record, so reading it fails.
fn damage_size_record(db: &quil_forest::CoordinatedDb) {
    let files = || -> std::collections::BTreeSet<String> {
        let files = db.live_files().unwrap();
        files.into_iter().map(|file| file.name).collect()
    };
    db.flush().unwrap();
    // Below the record's file: with one level of few files RocksDB looks in
    // all of them for any key, and opening the store would meet the damage.
    db.compact_range(None::<&[u8]>, None::<&[u8]>).unwrap();
    let before = files();
    db.put(SIZE_RECORD, 0u32.to_be_bytes()).unwrap();
    db.flush().unwrap();
    let added: Vec<String> = files().difference(&before).cloned().collect();
    assert_eq!(added.len(), 1, "one file holds the record alone: {added:?}");
    let path = db.path().join(added[0].trim_start_matches('/'));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[8] ^= 0xff;
    std::fs::write(&path, bytes).unwrap();
}

/// Shard rows that do not read.
pub(super) struct UnreadableShards;

impl ShardsStore for UnreadableShards {
    fn range_app_shards(&self) -> Result<Vec<ShardInfo>> {
        Err(QuilError::Store("range app shards: unreadable".into()))
    }
    fn get_app_shards(&self, _: &[u8], _: &[u32]) -> Result<Vec<ShardInfo>> {
        self.range_app_shards()
    }
    fn put_app_shard(&self, _: &dyn Transaction, _: &ShardInfo) -> Result<()> {
        Ok(())
    }
    fn delete_app_shard(&self, _: &dyn Transaction, _: &[u8], _: &[u32]) -> Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_failed_size_read_stops_the_start_and_keeps_the_stored_sizes() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(dir.path());
    put_shards(&storage, &[vec![]]);
    let engines = start(&storage).unwrap();
    write(&engines.crdt);
    let total = engines.crdt.total_size();
    drop(engines);
    put_cutover_frame(&storage);

    // The application split, so the next start sizes its shards from the
    // tree, and the tree's head marker does not read.
    delete_shard(&storage, &[]);
    put_shards(&storage, &[vec![0], vec![128]]);
    let db = storage.db_arc.inner();
    let marker = head_marker();
    let head = db.get(&marker).unwrap().expect("the tree has a head");
    db.put(&marker, b"bad").unwrap();
    let record = db.get(b"hgsz:buckets").unwrap().unwrap();

    assert!(
        start(&storage).is_err(),
        "a start without sizes must not succeed"
    );
    assert_eq!(
        db.get(b"hgsz:buckets").unwrap().unwrap(),
        record,
        "the failed start leaves the stored sizes"
    );

    db.put(&marker, &head).unwrap();
    let engines = start(&storage).unwrap();
    assert_eq!(engines.crdt.total_size(), total);
    assert_eq!(engines.crdt.dump_persisted_size_buckets(&APP).len(), 2);
}

const PROVER_TREE: [u8; 32] = [0xff; 32];
const PROVER_SHARD: quil_types::store::ShardKey = quil_types::store::ShardKey {
    l1: [0; 3],
    l2: PROVER_TREE,
};

/// A store whose GLOBAL prover tree holds two vertices, a hyperedge and the
/// removal of a third vertex, without the trees of `phases`, whose head markers
/// and records stay.
fn without_prover_trees(path: &std::path::Path, phases: &[quil_forest::Phase]) -> StorageHandles {
    let node = storage(path);
    let engines = start(&node).unwrap();
    let edge = Location {
        app_address: PROVER_TREE,
        data_address: [0x20; 32],
    };
    engines.crdt.add_hyperedge(&edge, b"edge").unwrap();
    write_to(&engines.crdt, PROVER_TREE, 1);
    let gone = Location {
        app_address: PROVER_TREE,
        data_address: [0x40; 32],
    };
    engines.crdt.add_vertex(&gone, b"gone").unwrap();
    engines.crdt.commit(2).unwrap();
    engines.crdt.remove_vertex(&gone).unwrap();
    engines.crdt.commit(3).unwrap();
    drop(engines);
    let forest =
        quil_forest::Forest::with_namespace(node.db_arc.inner(), quil_store::FOREST_NAMESPACE);
    for phase in phases {
        let head = forest.read_head_version(&PROVER_TREE, *phase).unwrap();
        let head = head.expect("premise: the phase was committed");
        forest.reset_shard_phase_tree(&PROVER_TREE, *phase).unwrap();
        forest
            .write_head_version(&PROVER_TREE, *phase, head)
            .unwrap();
    }
    node
}

/// Start `node`; its lines on dropped head markers.
fn dropped_marker_lines(node: &StorageHandles) -> Vec<String> {
    dropped_marker_lines_as(node, true)
}

fn dropped_marker_lines_as(node: &StorageHandles, archive_mode: bool) -> Vec<String> {
    let (log, guard) = Log::start();
    let started = start_as(node, archive_mode);
    drop(guard);
    started.expect("the node starts");
    log.lines("head marker")
}

const STORE_STEP: &str = "move the master store's directory aside";

/// A prover tree the store lost is not reported as one a reset emptied: its
/// records are still there. The record of a removal is empty and counts.
#[tokio::test]
async fn a_lost_prover_tree_is_reported_as_lost() {
    let dir = tempfile::tempdir().unwrap();
    let phases = [
        quil_forest::Phase::VertexAdds,
        quil_forest::Phase::VertexRemoves,
    ];
    let node = without_prover_trees(dir.path(), &phases);
    let lines = dropped_marker_lines(&node);
    assert_eq!(lines.len(), 2, "one line per phase: {lines:?}");
    for (phase, line) in lines.iter().enumerate() {
        assert!(
            line.contains("the store lost it")
                && line.contains("it still holds records of it")
                && line.contains(&format!("phase={phase} "))
                && !line.contains("old reset"),
            "LOST-NOT-NAMED: {line}"
        );
        assert!(
            line.contains("or a reset stopped midway"),
            "LOST-HIDES-A-STOPPED-RESET: {line}"
        );
        assert!(line.contains(STORE_STEP), "LOST-WITHOUT-A-STEP: {line}");
    }
    assert_eq!(dropped_marker_lines(&node), Vec::<String>::new());
}

/// An old reset deleted a phase's records with its tree and kept the marker.
/// The line admits that a store which lost both looks the same.
#[tokio::test]
async fn a_prover_tree_an_old_reset_emptied_is_reported_as_emptied() {
    let dir = tempfile::tempdir().unwrap();
    let node = without_prover_trees(dir.path(), &[quil_forest::Phase::VertexRemoves]);
    node.hg_store.clear_shard_underlying(&PROVER_SHARD).unwrap();
    let lines = dropped_marker_lines(&node);
    assert_eq!(lines.len(), 1, "one line per phase: {lines:?}");
    assert!(
        lines[0].contains("an old reset emptied it")
            && lines[0].contains("No action needed")
            && !lines[0].contains(STORE_STEP),
        "EMPTIED-NOT-NAMED: {}",
        lines[0]
    );
    assert!(
        lines[0].contains("or the store lost it with its records"),
        "EMPTIED-HIDES-A-LOSS: {}",
        lines[0]
    );
}

/// A reset writes the adds phases again, so one that ended leaves neither
/// without records.
#[tokio::test]
async fn an_adds_phase_without_records_is_not_reported_as_emptied() {
    let dir = tempfile::tempdir().unwrap();
    let phases = [
        quil_forest::Phase::VertexAdds,
        quil_forest::Phase::HyperedgeAdds,
    ];
    let node = without_prover_trees(dir.path(), &phases);
    node.hg_store.clear_shard_underlying(&PROVER_SHARD).unwrap();
    let lines = dropped_marker_lines(&node);
    assert_eq!(lines.len(), 2, "one line per phase: {lines:?}");
    for line in &lines {
        assert!(
            line.contains("which is unknown: no record of it is left")
                && line.contains(STORE_STEP)
                && !line.contains("No action needed"),
            "ADDS-READ-AS-EMPTIED: {line}"
        );
    }
}

/// No GLOBAL header commits the hyperedge adds, so no frame shows an archive
/// that it lost them: the line promises no pull and names the step at once.
#[tokio::test]
async fn an_archive_that_lost_the_hyperedge_adds_is_told_the_step_at_once() {
    quil_forest::storage_health::set_archive_node(true);
    let dir = tempfile::tempdir().unwrap();
    let node = without_prover_trees(dir.path(), &[quil_forest::Phase::HyperedgeAdds]);
    let lines = dropped_marker_lines(&node);
    assert_eq!(lines.len(), 1, "one line per phase: {lines:?}");
    assert!(
        lines[0].contains("phase=2 ")
            && lines[0].contains("No GLOBAL frame shows that this phase differs")
            && lines[0].contains("restore it from a backup")
            && !lines[0].contains("once a GLOBAL frame shows"),
        "HYPEREDGE-LOSS-PROMISES-A-PULL: {}",
        lines[0]
    );
}

/// A regular node pulls the whole prover tree in every sync, so it gets lost
/// hyperedge adds back without a step.
#[tokio::test]
async fn a_regular_node_that_lost_the_hyperedge_adds_is_told_of_its_next_sync() {
    let dir = tempfile::tempdir().unwrap();
    let node = without_prover_trees(dir.path(), &[quil_forest::Phase::HyperedgeAdds]);
    let lines = dropped_marker_lines_as(&node, false);
    assert_eq!(lines.len(), 1, "one line per phase: {lines:?}");
    assert!(
        lines[0].contains("phase=2 ")
            && lines[0].contains("with its next prover tree sync")
            && !lines[0].contains(STORE_STEP),
        "HYPEREDGE-LOSS-NAMES-NO-SYNC: {}",
        lines[0]
    );
}

/// A start reads one page of records. One of removed leaves alone shows
/// neither a reset nor a loss, and the line says so.
#[tokio::test]
async fn a_prover_tree_whose_records_do_not_tell_is_reported_as_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let node = with_removed_leaves_alone(dir.path(), 65);
    assert_reported_as_unknown(&node, 64, "UNKNOWN-NOT-NAMED");
}

/// A few records of removed leaves are records that are left.
#[tokio::test]
async fn a_prover_tree_with_a_few_removed_leaves_is_reported_as_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let node = with_removed_leaves_alone(dir.path(), 3);
    assert_reported_as_unknown(&node, 3, "REMOVED-LEAVES-NOT-NAMED");
}

/// A store without its GLOBAL vertex adds tree, whose only records of it are of
/// `leaves` removed leaves.
fn with_removed_leaves_alone(path: &std::path::Path, leaves: u8) -> StorageHandles {
    use quil_types::store::HypergraphStore as _;
    let node = without_prover_trees(path, &[quil_forest::Phase::VertexAdds]);
    node.hg_store.clear_shard_underlying(&PROVER_SHARD).unwrap();
    let txn = node.hg_store.new_transaction(false).unwrap();
    for leaf in 0..leaves {
        let id = [PROVER_TREE, [leaf; 32]].concat();
        node.hg_store
            .save_vertex_underlying_versioned(
                txn.as_ref(),
                "vertex",
                "adds",
                &PROVER_SHARD,
                &id,
                &[],
                4,
            )
            .unwrap();
    }
    txn.commit().unwrap();
    node
}

fn assert_reported_as_unknown(node: &StorageHandles, read: usize, failure: &str) {
    let lines = dropped_marker_lines(node);
    assert_eq!(lines.len(), 1, "one line per phase: {lines:?}");
    assert!(
        lines[0].contains("emptied by an old reset or lost, which is unknown")
            && lines[0].contains(&format!("its first {read} records are of removed leaves"))
            && lines[0].contains(STORE_STEP),
        "{failure}: {}",
        lines[0]
    );
}

/// A lost tree node that nothing proves may be lost on every archive, so none
/// may stop for it: a split application whose shards are sized from the tree
/// starts, without the part it lost.
#[tokio::test]
async fn an_unproven_loss_does_not_stop_the_start_of_a_split_application() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(dir.path());
    put_shards(&storage, &[vec![]]);
    let engines = start(&storage).unwrap();
    write(&engines.crdt);
    drop(engines);
    put_cutover_frame(&storage);

    delete_shard(&storage, &[]);
    put_shards(&storage, &[vec![0], vec![128]]);
    quil_forest::Forest::with_namespace(storage.db_arc.inner(), quil_store::FOREST_NAMESPACE)
        .lose_unproven(&APP, quil_forest::Phase::VertexAdds, 8)
        .unwrap();

    let started = start(&storage);
    assert!(
        started.is_ok(),
        "START-STOPS: {:?}",
        started.err().map(|error| error.to_string())
    );
    let crdt = started.unwrap().crdt;
    assert_eq!(crdt.total_size(), b"committed".len().into());
    assert_eq!(crdt.dump_persisted_size_buckets(&APP).len(), 2);
}

/// The tree's head marker stays unreadable however often the node starts. The
/// logged step gets a regular node going; a copy of the store from before the
/// damage, an archive's step, does too.
#[tokio::test]
async fn a_damaged_tree_names_the_recovery_that_works() {
    let root = tempfile::tempdir().unwrap();
    let (path, backup) = (root.path().join("store"), root.path().join("backup"));
    let node = storage(&path);
    put_shards(&node, &[vec![]]);
    let engines = start(&node).unwrap();
    write(&engines.crdt);
    let total = engines.crdt.total_size();
    drop(engines);
    put_cutover_frame(&node);
    delete_shard(&node, &[]);
    put_shards(&node, &[vec![0], vec![128]]);
    node.db_arc.inner().flush().unwrap();
    // Closed, so that no compaction deletes a table during the copy.
    drop(node);
    std::fs::create_dir(&backup).unwrap();
    for file in std::fs::read_dir(&path).unwrap() {
        let file = file.unwrap();
        if file.file_type().unwrap().is_file() {
            std::fs::copy(file.path(), backup.join(file.file_name())).unwrap();
        }
    }
    let node = storage(&path);
    node.db_arc.inner().put(head_marker(), b"bad").unwrap();

    let (log, guard) = Log::start();
    assert!(start(&node).is_err());
    drop(guard);
    assert_names_the_recovery(&log, "application sizes not loaded", "master");
    assert!(start(&node).is_err(), "a restart alone meets it again");
    drop(node);

    std::fs::rename(&path, root.path().join("aside")).unwrap();
    start(&storage(&path)).expect("a node starts once its store is aside");
    let engines = start(&storage(&backup)).expect("a node starts on the earlier copy");
    assert_eq!(engines.crdt.total_size(), total);
}

/// A worker in the master's process runs on without its sizes, and says how
/// they come back.
#[tokio::test]
async fn a_thread_worker_without_sizes_names_the_recovery_that_works() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("worker");
    let prover = || Arc::new(quil_tries::ShaInclusionProver);
    let db = Arc::new(quil_store::RocksDb::open(&path).unwrap());
    damage_size_record(&db.inner());

    let (log, guard) = Log::start();
    drop(build_thread_worker_hypergraph(&db, prover(), false));
    drop(guard);
    assert_names_the_recovery(&log, "worker application sizes not loaded", "worker");
    drop(db);

    std::fs::rename(&path, root.path().join("aside")).unwrap();
    let db = Arc::new(quil_store::RocksDb::open(&path).unwrap());
    let crdt = build_thread_worker_hypergraph(&db, prover(), false);
    initialize_worker_size_accounting(&crdt, "worker").expect("sizes load once it is aside");
}

/// A worker process ends without its sizes, and says how it starts again.
#[tokio::test]
async fn a_worker_process_without_sizes_names_the_recovery_that_works() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("worker");
    let mut config = quil_config::Config::default();
    config.db.path = root.path().join("store").display().to_string();
    config.db.worker_paths = vec![path.display().to_string()];
    config.proof_worker.disabled = true;
    let db = quil_store::RocksDb::open(&path).unwrap();
    damage_size_record(&db.inner());
    drop(db);

    let (log, guard) = Log::start();
    let started = crate::worker_node::start(
        quil_lifecycle::Supervisor::new(),
        &config,
        root.path(),
        1,
        0,
    )
    .await;
    drop(guard);
    assert!(started.is_err(), "a worker without sizes must not start");
    assert_names_the_recovery(&log, "worker application sizes not loaded", "worker");

    // The process's end lets go of the store; this one goes on and holds it, so
    // the store that replaces it takes another path.
    let anew = root.path().join("anew");
    let db = Arc::new(quil_store::RocksDb::open(&anew).unwrap());
    let prover = Arc::new(quil_tries::ShaInclusionProver);
    let crdt = build_thread_worker_hypergraph(&db, prover, false);
    initialize_worker_size_accounting(&crdt, "worker").expect("sizes load once it is aside");
}

/// Without its shard rows a start would restore sizes stored for older layouts
/// and commit GLOBAL roots of them.
#[tokio::test]
async fn unreadable_shard_layouts_stop_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = storage(dir.path());
    put_shards(&node, &[vec![]]);
    let engines = start(&node).unwrap();
    write(&engines.crdt);
    drop(engines);
    let record = node.db_arc.inner().get(SIZE_RECORD).unwrap();

    let rows = std::mem::replace(&mut node.shards_store, Arc::new(UnreadableShards));
    let (log, guard) = Log::start();
    assert!(
        start(&node).is_err(),
        "a start without shard layouts must not succeed"
    );
    drop(guard);
    assert_names_the_recovery(&log, "application shard layouts not loaded", "master");
    assert_eq!(
        node.db_arc.inner().get(SIZE_RECORD).unwrap(),
        record,
        "the failed start leaves the stored sizes"
    );
    node.shards_store = rows;
    start(&node).expect("a node starts once its shard rows read");
}

/// A start whose genesis does not read is refused with one line that names
/// the store and the remedy, and leaves that genesis; a fresh store still
/// gets one, and the next start keeps it.
#[tokio::test]
async fn a_genesis_that_does_not_read_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let node = storage(dir.path());
    let engines = start(&node).unwrap();
    let config = quil_config::Config::default();
    let bootstrap = || bootstrap_genesis(NETWORK, &config, &node, &engines, &[0xEE; 585]);
    bootstrap().expect("a fresh store bootstraps");
    let genesis = node.clock_store.get_global_clock_frame(0).unwrap();

    let key = quil_store::encoding::clock_global_frame_key(0);
    let db = node.db_arc.inner();
    let header = db.get(&key).unwrap().unwrap();
    db.put(&key, [0xff; 16]).unwrap();
    let (log, guard) = Log::start();
    let refused = bootstrap();
    drop(guard);
    assert!(refused.is_err(), "SECOND-GENESIS: the start went on");
    db.put(&key, header).unwrap();
    assert_names_the_recovery(
        &log,
        "the genesis frame in the master store does not read",
        "master",
    );
    let kept = || node.clock_store.get_global_clock_frame(0).unwrap() == genesis;
    assert!(kept(), "SECOND-GENESIS");
    bootstrap().expect("the genesis reads again");
    assert!(kept(), "SECOND-GENESIS");
}

/// The same after genesis, which adds shard rows: unreadable ones, and one
/// whose application keeps the layout from before.
#[tokio::test]
async fn shard_layouts_not_loaded_after_genesis_stop_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let node = storage(dir.path());
    put_shards(&node, &[vec![]]);
    let engines = start(&node).unwrap();
    write(&engines.crdt);
    assert!(
        reprime_after_genesis(&engines.crdt, &UnreadableShards).is_err(),
        "unreadable rows must not pass"
    );
    reprime_after_genesis(&engines.crdt, node.shards_store.as_ref()).unwrap();

    delete_shard(&node, &[]);
    put_shards(&node, &[vec![0], vec![128]]);
    // Paths of the old layout make the rebuild for the new one fail.
    engines.crdt.set_app_shard_bit_paths(APP, vec![vec![]]);
    assert!(
        reprime_after_genesis(&engines.crdt, node.shards_store.as_ref()).is_err(),
        "a layout that was not applied must not pass"
    );
}

/// A store on the unified tree that holds [`APP`] and [`ROWLESS`], and the
/// size record from before the second was written.
fn two_applications(node: &StorageHandles) -> Vec<u8> {
    put_shards(node, &[vec![]]);
    write(&start(node).unwrap().crdt);
    put_cutover_frame(node);
    let engines = start(node).unwrap();
    let record = node.db_arc.inner().get(SIZE_RECORD).unwrap().unwrap();
    write_to(&engines.crdt, ROWLESS, 2);
    record
}

const MISSING: &str = "stored application sizes leave out applications";

/// Sizes feed the GLOBAL roots, so a start names what its record lacks and
/// changes nothing.
#[tokio::test]
async fn a_start_names_applications_its_stored_sizes_leave_out() {
    let dir = tempfile::tempdir().unwrap();
    let node = storage(dir.path());
    let short = two_applications(&node);
    let db = node.db_arc.inner();
    db.put(SIZE_RECORD, &short).unwrap();

    let (log, guard) = Log::start();
    let engines = start(&node).unwrap();
    drop(guard);
    let lines = log.lines(MISSING);
    assert_eq!(lines.len(), 1, "one line names what is missing: {lines:?}");
    let named = format!("{} (2 leaves, 18 bytes)", hex::encode(ROWLESS));
    assert!(
        lines[0].contains(" WARN ")
            && lines[0].contains("missing=1 ")
            && lines[0].contains(&named)
            && lines[0].contains("move the master store's directory aside"),
        "{}",
        lines[0]
    );
    assert!(!lines[0].contains(&hex::encode(APP)), "{}", lines[0]);
    assert!(
        engines
            .crdt
            .sub_shard_metadata_for_filter(&ROWLESS)
            .is_none(),
        "the start sizes nothing"
    );
    assert_eq!(
        db.get(SIZE_RECORD).unwrap().unwrap(),
        short,
        "the start leaves the stored sizes"
    );
}

/// A node whose record is whole hears only how long the check took, and keeps
/// its sizes, record and roots.
#[tokio::test]
async fn a_healthy_start_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let node = storage(dir.path());
    two_applications(&node);
    let db = node.db_arc.inner();
    let state = |engines: &EngineHandles| {
        let mut buckets: Vec<_> = [APP, ROWLESS]
            .iter()
            .map(|app| engines.crdt.dump_persisted_size_buckets(app))
            .collect();
        buckets.iter_mut().for_each(|own| own.sort_unstable());
        (
            buckets,
            engines.crdt.total_size(),
            engines.crdt.global_commitments(),
        )
    };
    let before = state(&start(&node).unwrap());
    assert_eq!(before.0.iter().map(Vec::len).collect::<Vec<_>>(), [1, 1]);
    let bytes = db.get(SIZE_RECORD).unwrap().unwrap().len();

    let (log, guard) = Log::start();
    let engines = start(&node).unwrap();
    drop(guard);
    assert_eq!(log.lines(MISSING), Vec::<String>::new());
    let checked = log.lines("application sizes cover every application");
    assert_eq!(
        checked.len(),
        1,
        "a healthy start logs its check: {checked:?}"
    );
    assert!(checked[0].contains("check_ms="), "{checked:?}");
    assert_eq!(state(&engines), before, "sizes, record and roots stay");
    assert_eq!(db.get(SIZE_RECORD).unwrap().unwrap().len(), bytes);
}

/// A store with GLOBAL frames and no forest keeps its un-migrated state out
/// of a new, empty forest. One whose latest frame number does not read does
/// not start: it was taken for a fresh store, which gets that forest.
#[tokio::test]
async fn a_failed_read_of_the_latest_frame_does_not_start_a_store_as_fresh() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(dir.path());
    two_applications(&storage);
    let db = storage.db_arc.inner();
    lose(&db, &[quil_store::encoding::FOREST_PREFIX]);
    let index = quil_store::encoding::clock_global_latest_index();
    db.fail_reads_of(Some(&index));
    let started = start(&storage).map(|engines| engines.crdt.forest_is_persistent());
    assert!(started.is_err(), "LEGACY-AS-FRESH: {started:?}");

    db.fail_reads_of(None);
    let (log, guard) = Log::start();
    let engines = start(&storage).expect("LEGACY-REFUSED");
    drop(guard);
    assert!(!engines.crdt.forest_is_persistent());
    let lines = log.lines("holds GLOBAL frames and application state but no state forest");
    assert_eq!(lines.len(), 1, "one line names the migration: {lines:?}");
    assert!(lines[0].contains("run --migrate-db"), "{}", lines[0]);
}

/// The rows a store keeps its hypergraph and its state forest in.
const STATE_ROWS: [u8; 9] = [
    quil_store::encoding::HYPERGRAPH_SHARD,
    quil_store::encoding::HG_TREE_BLOB_PREFIX,
    quil_store::encoding::HG_VERTEX_DATA_PREFIX,
    quil_store::encoding::HG_VERTEX_DATA_V2,
    quil_store::encoding::HG_TREE_NODE_BY_KEY,
    quil_store::encoding::HG_TREE_NODE_BY_PATH,
    quil_store::encoding::HG_ROOT_VERSION,
    quil_store::encoding::HG_APP_MANIFEST,
    quil_store::encoding::FOREST_PREFIX,
];

/// Delete every row under `prefixes`.
fn lose(db: &quil_forest::CoordinatedDb, prefixes: &[u8]) {
    let mut lost = 0;
    for prefix in prefixes {
        let mut rows = db.raw_iterator();
        rows.seek([*prefix]);
        while let Some(key) = rows.key().filter(|key| key[0] == *prefix) {
            db.delete(key).unwrap();
            lost += 1;
            rows.next();
        }
        rows.status().unwrap();
    }
    assert!(lost > 0, "premise: the store held rows of {prefixes:?}");
}

const LOST: &str = "its hypergraph and state forest are missing";

/// An archive that kept its GLOBAL frames and lost the state they left would
/// execute and answer from nothing. It does not start, says what is missing
/// and how it comes back, and changes nothing; with the state back it starts.
#[tokio::test]
async fn an_archive_that_lost_its_state_does_not_start_until_it_is_back() {
    quil_forest::storage_health::set_archive_node(true);
    let dir = tempfile::tempdir().unwrap();
    let (path, backup) = (dir.path().join("store"), dir.path().join("backup"));
    let node = storage(&path);
    two_applications(&node);
    let healthy = start(&node).unwrap();
    let total = healthy.crdt.total_size();
    drop(healthy);
    node.db_arc.inner().flush().unwrap();
    drop(node);
    std::fs::create_dir(&backup).unwrap();
    for file in std::fs::read_dir(&path).unwrap() {
        let file = file.unwrap();
        if file.file_type().unwrap().is_file() {
            std::fs::copy(file.path(), backup.join(file.file_name())).unwrap();
        }
    }

    let node = storage(&path);
    let db = node.db_arc.inner();
    lose(&db, &STATE_ROWS);
    let record = db.get(SIZE_RECORD).unwrap();
    for attempt in ["first", "second"] {
        let (log, guard) = Log::start();
        let started = start(&node);
        drop(guard);
        assert!(
            started.is_err(),
            "LOST-STATE-STARTED at the {attempt} start"
        );
        let lines = log.lines(LOST);
        assert_eq!(lines.len(), 1, "one line says what is missing: {lines:?}");
        assert!(
            lines[0].contains("ERROR") && lines[0].contains(quil_forest::restore_keeps!()),
            "{}",
            lines[0]
        );
        assert_eq!(db.get(SIZE_RECORD).unwrap(), record, "nothing changes");
        for prefix in STATE_ROWS {
            let mut rows = db.raw_iterator();
            rows.seek([prefix]);
            assert!(
                rows.key().is_none_or(|key| key[0] != prefix),
                "the refused start wrote a row of {prefix:#04x}"
            );
        }
    }

    let restored = start(&storage(&backup)).expect("an archive starts once its state is back");
    assert_eq!(restored.crdt.total_size(), total);
}

/// The GLOBAL prover shard comes back from other archives, the applications do
/// not: a store with rows of that shard alone lost its state too.
#[tokio::test]
async fn the_prover_shard_alone_is_no_application_state() {
    let dir = tempfile::tempdir().unwrap();
    let node = storage(dir.path());
    write_to(&start(&node).unwrap().crdt, [0xff; 32], 1);
    put_cutover_frame(&node);
    lose(&node.db_arc.inner(), &[quil_store::encoding::FOREST_PREFIX]);
    let shards = node.hg_store.state_shard_keys().unwrap();
    assert!(
        !shards.is_empty() && shards.iter().all(|shard| shard.l2 == [0xff; 32]),
        "premise: rows of the prover shard alone: {shards:?}"
    );
    assert!(start(&node).is_err(), "LOST-STATE-STARTED");
}

/// The state check stops no archive that is fresh, healthy, or following
/// frames before the state it adopts has landed.
#[tokio::test]
async fn the_state_check_passes_every_archive_that_lost_nothing() {
    let passes = |node: &StorageHandles, case: &str| {
        let (log, guard) = Log::start();
        let started = start(node);
        drop(guard);
        let started =
            started.unwrap_or_else(|error| panic!("STATE-CHECK-STOPS a {case} store: {error}"));
        assert_eq!(log.lines(LOST), Vec::<String>::new(), "{case}");
        assert_eq!(log.lines("no state forest"), Vec::<String>::new(), "{case}");
        assert!(started.crdt.forest_is_persistent(), "{case}");
        started
    };

    let dir = tempfile::tempdir().unwrap();
    let node = storage(dir.path());
    let engines = passes(&node, "fresh");
    let config = quil_config::Config::default();
    bootstrap_genesis(NETWORK, &config, &node, &engines, &[0xEE; 585]).unwrap();
    drop(engines);
    drop(passes(&node, "genesis-only"));
    put_cutover_frame(&node);
    drop(passes(&node, "following"));

    // A jump clears an application's trees and rows before it writes the new.
    let app_key = quil_types::store::ShardKey {
        l1: quil_hypergraph::addressing::get_bloom_filter_indices(&APP, 256, 3),
        l2: APP,
    };
    let engines = start(&node).unwrap();
    write_to(&engines.crdt, APP, unified_tree_cutover_frame());
    engines.crdt.reset_shard_forest_trees(&APP).unwrap();
    node.hg_store.clear_shard_underlying(&app_key).unwrap();
    drop(engines);
    drop(passes(&node, "half-adopted"));

    let dir = tempfile::tempdir().unwrap();
    let node = storage(dir.path());
    two_applications(&node);
    passes(&node, "healthy");
}

/// A regular node's master takes its state from archives: it starts without.
#[tokio::test]
async fn a_regular_node_starts_without_application_state() {
    let dir = tempfile::tempdir().unwrap();
    let node = storage(dir.path());
    put_cutover_frame(&node);
    let (log, guard) = Log::start();
    let started = init_engines(
        &node,
        NETWORK,
        false,
        #[cfg(feature = "native-proof")]
        None,
    );
    drop(guard);
    assert!(started.is_ok(), "STATE-CHECK-STOPS a regular node");
    assert_eq!(log.lines(LOST), Vec::<String>::new());
}

/// A store without a GLOBAL frame is fresh and gets the persistent forest.
#[tokio::test]
async fn a_fresh_store_starts_with_the_persistent_forest() {
    let dir = tempfile::tempdir().unwrap();
    let engines = start(&storage(dir.path())).unwrap();
    assert!(engines.crdt.forest_is_persistent());
}

/// A state jump syncs the applications of the shard list; one that does not
/// read ends the attempt, where an empty one would commit the jump without
/// their state.
#[test]
fn a_state_jump_takes_no_unread_shard_list_for_an_empty_one() {
    let unread = crate::master_node::archive_sync::apps_to_sync(&UnreadableShards);
    assert!(unread.is_err(), "JUMPED-WITHOUT-APPS");
}
