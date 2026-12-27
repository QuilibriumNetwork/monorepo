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

/// What a node pays by: every application's stored buckets, the size its
/// header names, and the prover root over a row that holds what those give.
type Paid = (Vec<Vec<(usize, u64, i128)>>, Option<u64>, [u8; 32]);

const PROVERS: [u8; 32] = [0xff; 32];

/// A size's part of the basis, by the square root of its count: a fixed rule
/// of this test, so a change of the network's own does not move the pin below.
fn share_of(basis: &BigInt, size: &BigInt, world: &BigInt, count: u64) -> BigInt {
    if size <= &BigInt::from(0) || count == 0 {
        return BigInt::from(0);
    }
    let sqrt = (BigInt::from(count) << 106u32).sqrt();
    ((size * basis) << 53u32) / (world * 2 * sqrt)
}

fn paid(node: &Node) -> Paid {
    let (apps, _) = sizes(node);
    node.crdt.record_prover_root(1, Vec::new());
    let world = node.crdt.world_size_at(1);
    let basis = quil_execution::pricing::frame_pomw_basis(160_000, world.unwrap()).unwrap();
    let mut row = Vec::new();
    for (count, size) in apps.into_iter().flatten() {
        let share = share_of(&basis.into(), &size, &world.unwrap().into(), count);
        row.extend_from_slice(format!("{share} ").as_bytes());
    }
    node.crdt
        .add_vertex(&at(PROVERS, 0x77, 1), &row)
        .expect("a row of the global tree");
    node.crdt.commit(2).unwrap();
    let root = node.crdt.current_forest_phase_root(&PROVERS, 0).unwrap();
    (stored(node), world, root)
}

/// The ways a node comes to buckets counted from its tree.
#[derive(Clone, Copy, Debug)]
enum Way {
    /// A layout change while it runs.
    Rebucket,
    /// A start after a layout change.
    Warm,
    /// A start without a stored record.
    Tree,
    /// The switch to exact sizes.
    Exact,
}

const WAYS: [Way; 4] = [Way::Rebucket, Way::Warm, Way::Tree, Way::Exact];

/// A node that is one step from counting its buckets this `way`, and what
/// that step gives.
fn before(way: Way, path: &Path) -> Node {
    let node = first_run(path);
    match way {
        Way::Rebucket => node,
        Way::Exact => {
            node.crdt
                .refresh_app_shard_prefixes(SPLIT, halves())
                .unwrap();
            node
        }
        Way::Warm | Way::Tree => {
            drop(node);
            let node = open(path);
            if matches!(way, Way::Tree) {
                node.db.delete(SIZE_RECORD).unwrap();
            }
            node.crdt.set_app_shard_prefixes(SPLIT, halves());
            node.crdt.set_app_shard_prefixes(GRID, numbered_grid());
            node
        }
    }
}

fn count(way: Way, node: &Node) -> quil_types::error::Result<()> {
    match way {
        Way::Rebucket => node
            .crdt
            .refresh_app_shard_prefixes(SPLIT, halves())
            .map(|changed| assert!(changed)),
        Way::Warm | Way::Tree => node.crdt.warm_sizes(&[SPLIT, GRID]),
        Way::Exact => node
            .crdt
            .activate_exact_sizes(&[SPLIT, GRID])
            .map(|rebuild| assert!(rebuild.is_some())),
    }
}

/// What a node with all its rows pays by.
fn paid_whole(way: Way) -> Paid {
    let dir = tempfile::tempdir().unwrap();
    let node = before(way, dir.path());
    count(way, &node).unwrap();
    paid(&node)
}

/// A stored key and its value.
type Row = (Box<[u8]>, Box<[u8]>);

/// The rows of the split application's vertex adds that `kind` and then
/// `rest` begin, oldest first.
fn rows(node: &Node, kind: u8, rest: &[u8]) -> Vec<Row> {
    let mut prefix = FOREST_NAMESPACE.to_vec();
    prefix.extend_from_slice(&[3, 33, 0]);
    prefix.extend_from_slice(&SPLIT);
    prefix.push(kind);
    prefix.extend_from_slice(rest);
    let from = rocksdb::IteratorMode::From(&prefix, rocksdb::Direction::Forward);
    node.db
        .iterator(from)
        .map(|row| row.unwrap())
        .take_while(|(key, _)| key.starts_with(&prefix))
        .collect()
}

/// The newest node row `nibbles` levels deep: the root, or the last leaf of
/// the upper half. Drops the memoized sums that would answer for it.
fn newest_node(node: &Node, nibbles: u64) -> Row {
    Forest::with_namespace(node.db.clone(), FOREST_NAMESPACE.to_vec())
        .clear_size_index(&SPLIT, quil_forest::Phase::VertexAdds)
        .unwrap();
    // After the prefix the node's version and its depth, eight bytes each.
    let depth = FOREST_NAMESPACE.len() + 3 + 32 + 1 + 8;
    let mut nodes = rows(node, b'n', &[]);
    nodes.retain(|(key, _)| key[depth..depth + 8] == nibbles.to_le_bytes());
    nodes.pop().expect("a node that deep")
}

/// The buckets a whole store counts, and what follows from them, are the same
/// whichever way they are counted, and never change: other nodes hold them.
#[test]
fn a_whole_store_pays_by_the_same_sizes_every_way() {
    let mut ways = Vec::new();
    for way in WAYS {
        let dir = tempfile::tempdir().unwrap();
        let node = before(way, dir.path());
        count(way, &node).unwrap();
        // The trees' own counts and sums, read apart.
        let forest = Forest::with_namespace(node.db.clone(), FOREST_NAMESPACE.to_vec());
        let head = forest
            .read_head_version(&SPLIT, quil_forest::Phase::VertexAdds)
            .unwrap()
            .unwrap();
        let half = |bits: &[bool]| {
            let phase = quil_forest::Phase::VertexAdds;
            let leaves = forest.app_subtree_leaf_count(&SPLIT, phase, head, bits);
            let size = forest.app_subtree_size(&SPLIT, phase, head, bits);
            (36, leaves.unwrap(), size.unwrap() as i128)
        };
        let paid = paid(&node);
        let halves = [half(&[false]), half(&[true])];
        assert_eq!(paid.0[0], halves, "BUCKET-READ: {way:?}");
        assert_eq!(node.crdt.lost_node_rebuilds(), 0, "WHOLE-REBUILT: {way:?}");
        ways.push(paid);
    }
    let [first, rest @ ..] = &ways[..] else {
        unreachable!()
    };
    assert!(rest.iter().all(|way| way == first), "WAYS-DIFFER: {ways:?}");
    let pinned: Paid = (
        vec![
            vec![(36, 1, 10), (36, 2, 14)],
            vec![(36, 1, 4), (36, 1, 11), (36, 1, 11)],
            vec![(32, 3, 24)],
            vec![(32, 0, 13)],
        ],
        Some(87),
        [
            0x33, 0x57, 0x89, 0x69, 0x29, 0xe9, 0xea, 0xcc, 0x10, 0x8f, 0x95, 0x9c, 0x5e, 0xe3,
            0x3e, 0x2c, 0x29, 0x68, 0xb1, 0xd4, 0x0c, 0x6b, 0xed, 0x91, 0xda, 0x85, 0xfd, 0xbb,
            0x43, 0xa0, 0x2d, 0x9c,
        ],
    );
    assert_eq!(*first, pinned, "BUCKETS-MOVED");
}

/// A store that lost a tree node, or cannot read it, counts what a whole one
/// does, every way.
#[test]
fn a_store_that_lost_a_node_pays_by_the_sizes_of_a_whole_one() {
    for way in WAYS {
        let whole = paid_whole(way);
        for (nibbles, unreadable) in [(1, false), (0, false), (1, true), (0, true)] {
            let dir = tempfile::tempdir().unwrap();
            let node = before(way, dir.path());
            let (row, _) = newest_node(&node, nibbles);
            if unreadable {
                node.db.put(&row, b"bad").unwrap();
            } else {
                node.db.delete(&row).unwrap();
            }
            let counted = count(way, &node);
            assert!(
                counted.is_ok() && paid(&node) == whole,
                "LOST-PAID: {way:?}, {nibbles} deep, unreadable {unreadable}: {counted:?}, {:?}",
                stored(&node)
            );
            assert_eq!(node.crdt.lost_node_rebuilds(), 1, "LOST-TWICE: {way:?}");
        }
    }
}

/// A lost node its leaves do not prove, or a root, stops no way of counting:
/// the buckets are those of a plain read, which leaves the node out, and these
/// values are what other nodes with the same loss hold.
#[test]
fn a_loss_that_cannot_be_proven_pays_by_the_sizes_of_a_plain_read() {
    let paid_with = |halves: &[(usize, u64, i128)], world, root| -> Paid {
        let apps = vec![
            halves.to_vec(),
            vec![(36, 1, 4), (36, 1, 11), (36, 1, 11)],
            vec![(32, 3, 24)],
            vec![(32, 0, 13)],
        ];
        (apps, Some(world), root)
    };
    let pinned = [
        (
            1,
            paid_with(
                &[(36, 1, 10), (36, 2, 10)],
                83,
                [
                    0x96, 0x02, 0x9a, 0x97, 0x90, 0xac, 0x38, 0xae, 0x4d, 0x72, 0xbd, 0x33, 0x27,
                    0xf9, 0xfe, 0xb2, 0xf1, 0xa9, 0x7d, 0x5c, 0x73, 0x14, 0x18, 0xbd, 0x29, 0x52,
                    0x73, 0x86, 0x53, 0x64, 0x17, 0x92,
                ],
            ),
        ),
        (
            0,
            paid_with(
                &[],
                63,
                [
                    0xf4, 0x54, 0x0b, 0xd5, 0xd3, 0x2e, 0x01, 0x01, 0x6d, 0x0a, 0x7d, 0xea, 0x41,
                    0xa0, 0x6b, 0xd6, 0x17, 0xe3, 0x53, 0x24, 0xa0, 0x24, 0x36, 0xdd, 0x09, 0x77,
                    0x14, 0x8e, 0xf0, 0x03, 0x02, 0x31,
                ],
            ),
        ),
    ];
    for way in WAYS {
        for (nibbles, pinned) in &pinned {
            let dir = tempfile::tempdir().unwrap();
            let node = before(way, dir.path());
            let (row, _) = newest_node(&node, *nibbles);
            node.db.delete(&row).unwrap();
            let (value, _) = rows(&node, b'v', &[0xff]).pop().expect("the last leaf");
            node.db.delete(&value).unwrap();
            let counted = count(way, &node);
            assert!(counted.is_ok(), "UNPROVEN-STOPS: {way:?}: {counted:?}");
            assert_eq!(node.crdt.exact_sizes(), matches!(way, Way::Exact));
            assert_eq!(
                paid(&node),
                *pinned,
                "UNPROVEN-MOVED: {way:?}, {nibbles} deep"
            );
        }
    }
}

/// An installed snapshot brings the record of a source that holds fewer
/// applications than this store. The next start sizes them all, as on a node
/// that installed none.
#[test]
fn a_snapshot_install_keeps_the_sizes_of_other_applications() {
    let (kept, reopened) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let running = two_nodes(kept.path(), reopened.path());
    // The source: the split application alone, as the first run writes it.
    let source = open(&reopened.path().join("snapshot"));
    source.crdt.set_app_shard_prefixes(SPLIT, whole());
    source.crdt.warm_sizes(&[SPLIT]).unwrap();
    let filler = vec![7u8; 10];
    for (first, tag, blob) in [
        (0x00, 1, &filler[..]),
        (0x80, 2, &filler),
        (0xff, 3, b"last"),
    ] {
        source
            .crdt
            .add_vertex(&at(SPLIT, first, tag), blob)
            .unwrap();
    }
    source.crdt.commit(1).unwrap();
    source.db.flush().unwrap();
    drop(source);

    let installing = open(reopened.path());
    RocksHypergraphStore::new(installing.db.clone())
        .apply_snapshot(reopened.path().to_str().unwrap())
        .unwrap();
    assert!(!reopened.path().join("snapshot").exists(), "installed");
    drop(installing);

    let restarted = open(reopened.path());
    restarted.crdt.set_app_shard_prefixes(SPLIT, whole());
    restarted.crdt.set_app_shard_prefixes(GRID, numbered_grid());
    restarted.crdt.warm_sizes(&[SPLIT, GRID]).unwrap();
    assert_same_node(&restarted, &running);
}
