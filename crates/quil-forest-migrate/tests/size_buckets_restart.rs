//! A restart keeps every application's size buckets, whatever happened to the
//! shard layout of some of them. Each test runs the same history on a node
//! that restarts and on one that never does, and compares the sizes and the
//! GLOBAL roots, whose leaves carry them, before and after the next commit.

use std::path::Path;
use std::sync::Arc;

use num_bigint::BigInt;
use quil_forest::Forest;
use quil_hypergraph::testing::StubProver;
use quil_hypergraph::{HypergraphCrdt, Location};
use quil_store::{RocksHypergraphStore, FOREST_NAMESPACE};
use quil_types::store::HypergraphStore;

/// The key of the one record holding every application's size buckets.
const SIZE_RECORD: &[u8] = b"hgsz:buckets";

/// Two applications with shard rows, one without, and one without that holds
/// only a hyperedge.
const SPLIT: [u8; 32] = [0x2a; 32];
const GRID: [u8; 32] = [0x2b; 32];
const ROWLESS: [u8; 32] = [0x2c; 32];
const EDGES: [u8; 32] = [0x2d; 32];
const APPS: [[u8; 32]; 4] = [SPLIT, GRID, ROWLESS, EDGES];

struct Node {
    crdt: HypergraphCrdt,
    db: quil_forest::CoordinatedDb,
}

fn open(path: &Path) -> Node {
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    let db = quil_forest::CoordinatedDb::new(rocksdb::DB::open(&options, path).unwrap());
    let store = Arc::new(RocksHypergraphStore::new(db.clone()));
    let crdt = HypergraphCrdt::new(store as Arc<dyn HypergraphStore>, Arc::new(StubProver));
    crdt.set_forest(Forest::with_namespace(
        db.clone(),
        FOREST_NAMESPACE.to_vec(),
    ));
    crdt.set_unified_tree(true);
    Node { crdt, db }
}

fn at(app: [u8; 32], first: u8, tag: u8) -> Location {
    let mut data_address = [0u8; 32];
    data_address[0] = first;
    data_address[31] = tag;
    Location {
        app_address: app,
        data_address,
    }
}

fn whole() -> Vec<Vec<u32>> {
    vec![Vec::new()]
}

fn halves() -> Vec<Vec<u32>> {
    vec![vec![0], vec![128]]
}

/// The 64-shard grid keyed by shard number, as older stores have it.
fn numbered_grid() -> Vec<Vec<u32>> {
    (0..64).map(|shard| vec![shard]).collect()
}

/// A node's first run: `SPLIT` in one shard, `GRID` in the numbered grid, and
/// a frame that writes to every application.
fn first_run(path: &Path) -> Node {
    let node = open(path);
    node.crdt.set_app_shard_prefixes(SPLIT, whole());
    node.crdt.set_app_shard_prefixes(GRID, numbered_grid());
    node.crdt.warm_sizes(&[SPLIT, GRID]).unwrap();
    for (index, app) in [SPLIT, GRID, ROWLESS].into_iter().enumerate() {
        let filler = vec![7u8; 10 + index];
        node.crdt.add_vertex(&at(app, 0x00, 1), &filler).unwrap();
        node.crdt.add_vertex(&at(app, 0x80, 2), &filler).unwrap();
        node.crdt.add_vertex(&at(app, 0xff, 3), b"last").unwrap();
    }
    node.crdt.remove_vertex(&at(ROWLESS, 0xff, 3)).unwrap();
    node.crdt
        .add_hyperedge(&at(EDGES, 0x10, 4), b"an edge alone")
        .unwrap();
    node.crdt.commit(1).unwrap();
    node
}

fn sizes(node: &Node) -> (Vec<Option<(u64, BigInt)>>, BigInt) {
    let app_sizes = |app: &[u8; 32]| {
        node.crdt
            .sub_shard_metadata_for_filter(app)
            .map(|metadata| (metadata.leaf_count, metadata.size))
    };
    (APPS.iter().map(app_sizes).collect(), node.crdt.total_size())
}

/// Every application's stored buckets, as `(key length, count, size)`.
fn stored(node: &Node) -> Vec<Vec<(usize, u64, i128)>> {
    let app_buckets = |app: &[u8; 32]| {
        let mut buckets = node.crdt.dump_persisted_size_buckets(app);
        buckets.sort_unstable();
        buckets
    };
    APPS.iter().map(app_buckets).collect()
}

/// `restarted` holds what `running` holds, now and once both commit a frame
/// that touches every application.
fn assert_same_node(restarted: &Node, running: &Node) {
    assert_eq!(sizes(restarted), sizes(running), "sizes after the restart");
    assert_eq!(
        restarted.crdt.global_commitments(),
        running.crdt.global_commitments(),
        "GLOBAL roots after the restart"
    );
    for node in [restarted, running] {
        for app in APPS {
            node.crdt.add_vertex(&at(app, 0x81, 9), b"next").unwrap();
        }
        node.crdt.commit(2).unwrap();
    }
    assert_eq!(sizes(restarted), sizes(running), "sizes after a frame");
    assert_eq!(stored(restarted), stored(running), "stored buckets");
    assert_eq!(
        restarted.crdt.global_commitments(),
        running.crdt.global_commitments(),
        "GLOBAL roots after a frame"
    );
}

/// The first run of a node that keeps running and of one that stops after it.
fn two_nodes(running: &Path, restarted: &Path) -> Node {
    drop(first_run(restarted));
    first_run(running)
}

/// The start already rebuilt the split application's buckets in memory: its
/// layout was declared once before the shard rows gave the split one.
#[test]
fn buckets_rebuilt_in_memory_replace_only_their_application() {
    let (kept, reopened) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let running = two_nodes(kept.path(), reopened.path());
    assert!(running
        .crdt
        .refresh_app_shard_prefixes(SPLIT, halves())
        .unwrap());

    let restarted = open(reopened.path());
    restarted.crdt.set_app_shard_prefixes(SPLIT, whole());
    restarted.crdt.set_app_shard_prefixes(GRID, numbered_grid());
    assert!(restarted
        .crdt
        .refresh_app_shard_prefixes(SPLIT, halves())
        .unwrap());
    restarted.crdt.warm_sizes(&[SPLIT, GRID]).unwrap();
    assert_same_node(&restarted, &running);
}

/// One application's shards only changed their key encoding, so its buckets
/// are re-keyed, while another one split and is rebuilt.
#[test]
fn re_keyed_buckets_survive_the_split_of_another_application() {
    let (kept, reopened) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let running = two_nodes(kept.path(), reopened.path());
    let layouts = [
        (SPLIT, halves()),
        (GRID, quil_forest::genesis_grid_prefixes(0)),
    ];
    for (app, layout) in layouts.clone() {
        assert!(running
            .crdt
            .refresh_app_shard_prefixes(app, layout)
            .unwrap());
    }

    let restarted = open(reopened.path());
    for (app, layout) in layouts {
        restarted
            .crdt
            .refresh_app_shard_prefixes(app, layout)
            .unwrap();
    }
    restarted.crdt.warm_sizes(&[SPLIT, GRID]).unwrap();
    assert_same_node(&restarted, &running);
}

/// A split since the record was written, met on the first sight of the shard
/// rows: only a rebuild from the tree can size the new shards.
#[test]
fn a_split_rebuilds_only_the_split_application() {
    let (kept, reopened) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let running = two_nodes(kept.path(), reopened.path());
    assert!(running
        .crdt
        .refresh_app_shard_prefixes(SPLIT, halves())
        .unwrap());

    let restarted = open(reopened.path());
    restarted
        .crdt
        .refresh_app_shard_prefixes(SPLIT, halves())
        .unwrap();
    restarted
        .crdt
        .refresh_app_shard_prefixes(GRID, numbered_grid())
        .unwrap();
    restarted.crdt.warm_sizes(&[SPLIT, GRID]).unwrap();
    assert_same_node(&restarted, &running);
}

/// Restart after `change` altered the stored size record.
fn restart_with_record(change: impl Fn(&quil_forest::CoordinatedDb)) {
    let (kept, reopened) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let running = two_nodes(kept.path(), reopened.path());
    let restarted = open(reopened.path());
    change(&restarted.db);
    restarted.crdt.set_app_shard_prefixes(SPLIT, whole());
    restarted.crdt.set_app_shard_prefixes(GRID, numbered_grid());
    restarted.crdt.warm_sizes(&[SPLIT, GRID]).unwrap();
    assert_same_node(&restarted, &running);
}

/// Without a record every application of the tree is counted, not only those
/// with shard rows.
#[test]
fn a_missing_record_is_rebuilt_for_every_application() {
    restart_with_record(|db| db.delete(SIZE_RECORD).unwrap());
}

/// A record cut short is rebuilt, not read as the entries it still holds.
#[test]
fn a_cut_record_is_rebuilt_for_every_application() {
    restart_with_record(|db| {
        let record = db.get(SIZE_RECORD).unwrap().unwrap();
        db.put(SIZE_RECORD, &record[..record.len() - 1]).unwrap();
    });
}

/// A node whose sizes were never loaded keeps the stored record through a
/// commit that changes no application, and drops it with one that does: the
/// next start then counts the tree instead of trusting a stale record.
#[test]
fn a_commit_before_the_sizes_are_loaded_never_writes_them() {
    let (kept, reopened) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let running = two_nodes(kept.path(), reopened.path());
    let unloaded = open(reopened.path());
    let record = unloaded.db.get(SIZE_RECORD).unwrap().unwrap();
    unloaded.crdt.commit(0).unwrap();
    assert_eq!(
        unloaded.db.get(SIZE_RECORD).unwrap().unwrap(),
        record,
        "an empty commit keeps the record"
    );
    let written = at(ROWLESS, 0x40, 8);
    unloaded.crdt.add_vertex(&written, b"unloaded").unwrap();
    unloaded.crdt.commit(2).unwrap();
    drop(unloaded);
    running.crdt.add_vertex(&written, b"unloaded").unwrap();
    running.crdt.commit(2).unwrap();

    let restarted = open(reopened.path());
    restarted.crdt.set_app_shard_prefixes(SPLIT, whole());
    restarted.crdt.set_app_shard_prefixes(GRID, numbered_grid());
    restarted.crdt.warm_sizes(&[SPLIT, GRID]).unwrap();
    assert_eq!(
        sizes(&restarted),
        sizes(&running),
        "sizes counted from the tree"
    );
}

/// Sizes that cannot be read are an error that leaves the record for the next
/// start, also when the node commits before that.
#[test]
fn a_failed_size_read_keeps_the_stored_sizes() {
    let (kept, reopened) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let running = two_nodes(kept.path(), reopened.path());
    assert!(running
        .crdt
        .refresh_app_shard_prefixes(SPLIT, halves())
        .unwrap());

    let failed = open(reopened.path());
    let record = failed.db.get(SIZE_RECORD).unwrap().unwrap();
    // The head marker of the split application's first tree.
    let mut marker = FOREST_NAMESPACE.to_vec();
    marker.extend_from_slice(&[0xfe, 3, 33, 0]);
    marker.extend_from_slice(&SPLIT);
    let head = failed
        .db
        .get(&marker)
        .unwrap()
        .expect("the tree has a head");
    failed.db.put(&marker, b"bad").unwrap();
    failed.crdt.set_app_shard_prefixes(SPLIT, halves());
    failed.crdt.set_app_shard_prefixes(GRID, numbered_grid());
    assert!(failed.crdt.warm_sizes(&[SPLIT, GRID]).is_err());
    failed.db.put(&marker, &head).unwrap();
    failed.crdt.commit(0).unwrap();
    assert_eq!(
        failed.db.get(SIZE_RECORD).unwrap().unwrap(),
        record,
        "a failed read keeps the record"
    );
    drop(failed);

    let restarted = open(reopened.path());
    restarted.crdt.set_app_shard_prefixes(SPLIT, halves());
    restarted.crdt.set_app_shard_prefixes(GRID, numbered_grid());
    restarted.crdt.warm_sizes(&[SPLIT, GRID]).unwrap();
    assert_same_node(&restarted, &running);
}

/// The switch to exact sizes counts every application of the tree, also those
/// a start of an earlier version dropped from the record.
#[test]
fn exact_sizes_count_applications_missing_from_the_record() {
    let (kept, reopened) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let running = two_nodes(kept.path(), reopened.path());
    let restarted = open(reopened.path());
    restarted.db.put(SIZE_RECORD, 0u32.to_be_bytes()).unwrap();
    restarted.crdt.set_app_shard_prefixes(SPLIT, whole());
    restarted.crdt.set_app_shard_prefixes(GRID, numbered_grid());
    restarted.crdt.warm_sizes(&[SPLIT, GRID]).unwrap();
    for node in [&running, &restarted] {
        assert!(node
            .crdt
            .activate_exact_sizes(&[SPLIT, GRID])
            .unwrap()
            .is_some());
    }
    assert_same_node(&restarted, &running);
}

/// Under the exact rule a shard's raw sum may be negative. Buckets a start
/// rebuilt before it read which rule holds clamp it at zero, so they are not
/// kept.
#[test]
fn exact_buckets_are_not_replaced_by_clamped_ones() {
    let (kept, reopened) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let exact_run = |path: &Path| {
        let node = first_run(path);
        node.crdt.activate_exact_sizes(&[SPLIT, GRID]).unwrap();
        let shrunk = at(SPLIT, 0x80, 2);
        node.crdt.remove_vertex(&shrunk).unwrap();
        node.crdt.add_vertex(&shrunk, b"x").unwrap();
        node.crdt.commit(1).unwrap();
        node
    };
    drop(exact_run(reopened.path()));
    let running = exact_run(kept.path());
    assert!(running
        .crdt
        .refresh_app_shard_prefixes(SPLIT, halves())
        .unwrap());

    let restarted = open(reopened.path());
    restarted.crdt.set_app_shard_prefixes(SPLIT, whole());
    restarted.crdt.set_app_shard_prefixes(GRID, numbered_grid());
    assert!(restarted
        .crdt
        .refresh_app_shard_prefixes(SPLIT, halves())
        .unwrap());
    restarted.crdt.warm_sizes(&[SPLIT, GRID]).unwrap();
    assert_same_node(&restarted, &running);
}
