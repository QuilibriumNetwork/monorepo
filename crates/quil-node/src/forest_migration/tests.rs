use super::{ensure_conversion_finished, run_discard_worker_state, run_migrate_db};
use quil_execution::domains::QUIL_TOKEN;
use quil_execution::token_intrinsic::legacy_migration as coins;
use quil_hypergraph::{shard_key_for_location, HypergraphCrdt, Location};
use quil_store::encoding as keys;
use quil_store::{RocksClockStore, RocksDb, RocksHypergraphStore};
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
use quil_types::store::{ClockStore, HypergraphStore};
use std::path::Path;
use std::sync::Arc;

const APP: [u8; 32] = [0x21; 32];
const HEAD: u64 = 300_000;

/// Open a store that a dropped worker may hold for a moment longer.
fn open(path: &Path) -> Arc<RocksDb> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        match RocksDb::open(path) {
            Ok(db) => return Arc::new(db),
            Err(error)
                if std::time::Instant::now() < deadline && error.to_string().contains("lock") =>
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(error) => panic!("open the store: {error}"),
        }
    }
}

/// The documented step, on the store at `path`.
fn migrate(path: &Path) -> anyhow::Result<()> {
    drop(open(path));
    let config = quil_config::Config::default();
    assert_eq!(config.p2p.network, 0, "premise: a mainnet configuration");
    run_migrate_db(path, &config)
}

/// The hypergraph a mainnet worker opens over its store when it starts.
fn start(db: &Arc<RocksDb>) -> Arc<HypergraphCrdt> {
    crate::master_node::worker_manager::build_thread_worker_hypergraph(
        db,
        Arc::new(quil_tries::ShaInclusionProver),
        true,
    )
}

/// The hypergraph of a build that kept its forest in memory only.
fn legacy(db: &RocksDb) -> HypergraphCrdt {
    HypergraphCrdt::new(
        Arc::new(RocksHypergraphStore::new(db.inner())),
        Arc::new(quil_tries::ShaInclusionProver),
    )
}

fn at(app: [u8; 32], data: [u8; 32]) -> Location {
    Location {
        app_address: app,
        data_address: data,
    }
}

/// A coin's vertex, as `amount` changes it.
fn coin(id: u8, amount: u128) -> Vec<u8> {
    let tree = coins::create_transparent_coin_tree(
        &coins::TransparentCoin {
            owner_address: [9; 32],
            amount,
        },
        &coins::transparent_type_hash(&QUIL_TOKEN).unwrap(),
        &[id; 32],
    )
    .unwrap();
    quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap()
}

fn header(number: u64) -> GlobalFrameHeader {
    GlobalFrameHeader {
        frame_number: number,
        output: vec![5; 516],
        ..Default::default()
    }
}

fn roots(crdt: &HypergraphCrdt, filter: &[u8]) -> [[u8; 32]; 4] {
    match crdt.capture_committed_shard(filter) {
        Ok(captured) => captured.roots,
        Err(error) => panic!("the worker cannot read its tip: {error}"),
    }
}

/// Five frames of `app`: one vertex changed by each, one per address byte in
/// `ids`, and one removed again. QUIL also gets two hyperedges, one of them
/// removed; another app's hyperedge phases stay untouched.
fn five_frames(crdt: &HypergraphCrdt, app: [u8; 32], ids: &[u8]) {
    for frame in 1..=5u8 {
        crdt.add_vertex(&at(app, [7; 32]), &coin(7, frame.into()))
            .unwrap();
        for id in ids {
            crdt.add_vertex(&at(app, [*id; 32]), &coin(*id, 40))
                .unwrap();
        }
        if frame == 2 {
            crdt.add_vertex(&at(app, [8; 32]), &coin(8, 1)).unwrap();
        }
        if frame == 4 {
            crdt.remove_vertex(&at(app, [8; 32])).unwrap();
        }
        if app == QUIL_TOKEN {
            crdt.add_hyperedge(&at(app, [5; 32]), &coin(5, frame.into()))
                .unwrap();
            match frame {
                2 => crdt.add_hyperedge(&at(app, [6; 32]), &coin(6, 1)).unwrap(),
                4 => crdt.remove_hyperedge(&at(app, [6; 32])).unwrap(),
                _ => {}
            }
        }
        commit_frame(crdt, &app, frame.into());
    }
}

/// Commit `frame` of the shard `filter` as its engine does, with its cursor.
fn commit_frame(crdt: &HypergraphCrdt, filter: &[u8], frame: u64) {
    crdt.commit_with_frame_cursor(frame, &keys::consensus_materialized_cursor_key(filter))
        .unwrap();
}

/// The store's rows under one-byte prefix `tag`, in key order.
fn rows_under(db: &RocksDb, tag: u8) -> Vec<(Vec<u8>, Vec<u8>)> {
    let db = db.inner();
    let mut found = Vec::new();
    let mut rows = db.raw_iterator();
    rows.seek([tag]);
    while let Some((key, value)) = rows.item().filter(|(key, _)| key[0] == tag) {
        found.push((key.to_vec(), value.to_vec()));
        rows.next();
    }
    rows.status().unwrap();
    found
}

fn receipt(db: &RocksDb) -> Option<(u64, u128)> {
    coins::read_migration_receipt_raw(&RocksHypergraphStore::new(db.inner()), &QUIL_TOKEN).unwrap()
}

/// Every member of the shard computes `expected`; the worker started on the
/// store at `path` reads the same roots, and reads back what it writes next.
fn assert_votes(path: &Path, expected: &HypergraphCrdt, app: [u8; 32], filters: &[Vec<u8>]) {
    let db = open(path);
    let worker = start(&db);
    for filter in filters {
        assert_eq!(
            roots(&worker, filter),
            roots(expected, filter),
            "the migrated worker's roots differ from its committee's"
        );
    }
    for crdt in [&*worker, expected] {
        crdt.add_vertex(&at(app, [7; 32]), &coin(7, 600)).unwrap();
        crdt.commit(6).unwrap();
        assert_eq!(
            crdt.get_vertex_data_checked(&at(app, [7; 32])).unwrap(),
            Some(coin(7, 600)),
            "the migrated worker reads an older blob than it wrote"
        );
    }
    for filter in filters {
        assert_eq!(roots(&worker, filter), roots(expected, filter));
    }
}

/// A worker process keeps GLOBAL headers and commits its shard at the shard's
/// own frame numbers, far below the GLOBAL ones. The step its refusal names
/// must let it vote.
#[test]
fn a_refused_worker_process_store_votes_after_the_migration() {
    let dir = tempfile::tempdir().unwrap();
    {
        let db = open(dir.path());
        five_frames(&legacy(&db), APP, &[0xc1]);
        RocksClockStore::new(db.inner())
            .put_global_clock_frame_header(&header(HEAD))
            .unwrap();
        assert!(
            start(&db).capture_committed_shard(&APP).is_err(),
            "premise: the store is refused"
        );
    }
    migrate(dir.path()).unwrap();
    let native = Arc::new(RocksDb::open_in_memory().unwrap());
    let expected = start(&native);
    five_frames(&expected, APP, &[0xc1]);
    assert_votes(dir.path(), &expected, APP, &[APP.to_vec()]);
}

/// A thread worker's store holds no GLOBAL frame at all.
#[test]
fn a_refused_thread_worker_store_votes_after_the_migration() {
    let dir = tempfile::tempdir().unwrap();
    five_frames(&legacy(&open(dir.path())), APP, &[0xc1]);
    migrate(dir.path()).unwrap();
    let native = Arc::new(RocksDb::open_in_memory().unwrap());
    let expected = start(&native);
    five_frames(&expected, APP, &[0xc1]);
    assert_votes(dir.path(), &expected, APP, &[APP.to_vec()]);
}

/// The changes one frame makes to the application.
type Frame = fn(&HypergraphCrdt);

/// `frames` from frame 1, over one hypergraph, as the shard's other members
/// ran them.
fn native(frames: &[Frame]) -> Arc<HypergraphCrdt> {
    let db = Arc::new(RocksDb::open_in_memory().unwrap());
    let crdt = start(&db);
    for (frame, run) in (1..).zip(frames) {
        run(&crdt);
        crdt.commit(frame).unwrap();
    }
    crdt
}

/// The same frames, of the shard `filter`, in a build without the persistent
/// forest, which restarted before each frame in `restarts`.
fn legacy_store(path: &Path, filter: &[u8], frames: &[Frame], restarts: &[u64]) {
    let db = open(path);
    let mut crdt = legacy(&db);
    for (frame, run) in (1..).zip(frames) {
        if restarts.contains(&frame) {
            crdt = legacy(&db);
        }
        run(&crdt);
        commit_frame(&crdt, filter, frame);
    }
}

/// Write `len` bytes to the application's vertex `id`.
fn write(crdt: &HypergraphCrdt, id: u8, len: usize) {
    write_to(crdt, APP, id, len);
}

fn write_to(crdt: &HypergraphCrdt, app: [u8; 32], id: u8, len: usize) {
    crdt.add_vertex(&at(app, [id; 32]), &vec![id; len]).unwrap();
}

fn remove(crdt: &HypergraphCrdt, id: u8) {
    crdt.remove_vertex(&at(APP, [id; 32])).unwrap();
}

/// The migration refuses the store at `path`, names the step that helps and
/// leaves no forest.
fn assert_refused(path: &Path, case: &str) {
    let Err(error) = migrate(path) else {
        panic!("{case}: a state that cannot be told was converted");
    };
    let text = error.to_string();
    assert!(
        text.contains("NOT migrated") && text.contains("--discard-worker-state"),
        "{case}: {text}"
    );
    let db = open(path);
    assert!(rows_under(&db, keys::FOREST_PREFIX).is_empty(), "{case}");
    assert!(start(&db).capture_committed_shard(&APP).is_err(), "{case}");
}

/// A removal records the size it removed, whatever was written after it.
#[test]
fn a_removed_vertex_written_again_keeps_its_removed_size() {
    let cases: [(&str, Vec<Frame>); 4] = [
        (
            "written in a later frame",
            vec![|crdt| write(crdt, 8, 10), |crdt| remove(crdt, 8), |crdt| {
                write(crdt, 8, 30)
            }],
        ),
        (
            "written, then removed, in one frame",
            vec![
                |crdt| write(crdt, 8, 10),
                |crdt| {
                    write(crdt, 8, 22);
                    remove(crdt, 8);
                },
                |crdt| write(crdt, 8, 30),
            ],
        ),
        (
            "removed, then written, in one frame",
            vec![|crdt| write(crdt, 8, 10), |crdt| {
                remove(crdt, 8);
                write(crdt, 8, 22);
            }],
        ),
        (
            "removed twice",
            vec![
                |crdt| write(crdt, 8, 10),
                |crdt| remove(crdt, 8),
                |crdt| write(crdt, 8, 30),
                |crdt| remove(crdt, 8),
                |crdt| write(crdt, 8, 50),
            ],
        ),
    ];
    for (case, frames) in cases {
        println!("{case}");
        let dir = tempfile::tempdir().unwrap();
        legacy_store(dir.path(), &APP, &frames, &[]);
        migrate(dir.path()).unwrap();
        assert_votes(dir.path(), &native(&frames), APP, &[APP.to_vec()]);
    }
}

/// The blob a removal removed is in no row if the same frame wrote another.
#[test]
fn a_removed_size_no_row_holds_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    legacy_store(
        dir.path(),
        &APP,
        &[
            |crdt| write(crdt, 8, 10),
            |crdt| {
                write(crdt, 8, 22);
                remove(crdt, 8);
                write(crdt, 8, 30);
            },
        ],
        &[],
    );
    assert_refused(dir.path(), "a removal between two writes of one frame");
}

/// A build without the persistent forest numbered its versions from zero at
/// each start. Restarted before every frame it leaves one row of each vertex,
/// its newest, which converts.
#[test]
fn a_store_restarted_before_every_frame_converts() {
    let frames: [Frame; 3] = [
        |crdt| {
            write(crdt, 7, 10);
            write(crdt, 9, 5);
        },
        |crdt| write(crdt, 7, 11),
        |crdt| write(crdt, 7, 12),
    ];
    let dir = tempfile::tempdir().unwrap();
    legacy_store(dir.path(), &APP, &frames, &[2, 3]);
    migrate(dir.path()).unwrap();
    assert_votes(dir.path(), &native(&frames), APP, &[APP.to_vec()]);
}

/// Restarted between frames, it can leave an older blob above the newest one,
/// or no order between a write and a removal. The migration refuses those, and
/// the step it names gives a store its worker starts on, as one whose shard
/// state was dropped: with its frames and votes, and a shard to take again.
#[test]
fn a_store_whose_restarts_lost_the_order_is_refused_until_discarded() {
    let shadowed: &[Frame] = &[
        |crdt| write(crdt, 7, 10),
        |crdt| write(crdt, 7, 11),
        |crdt| write(crdt, 7, 12),
        |crdt| write(crdt, 7, 13),
    ];
    let removed: &[Frame] = &[
        |crdt| write(crdt, 8, 10),
        |crdt| remove(crdt, 8),
        |crdt| write(crdt, 8, 30),
    ];
    for (case, frames, restarts) in [
        ("an older blob above the newest", shadowed, &[4][..]),
        ("a removal before a restart", removed, &[3][..]),
    ] {
        let dir = tempfile::tempdir().unwrap();
        legacy_store(dir.path(), &APP, frames, restarts);
        let cursor = keys::consensus_materialized_cursor_key(&APP);
        let vote = keys::consensus_state_key(&APP);
        {
            let db = open(dir.path()).inner();
            db.put(&cursor, 4u64.to_be_bytes()).unwrap();
            db.put(&vote, b"a vote").unwrap();
        }
        assert_refused(dir.path(), case);

        run_discard_worker_state(dir.path()).unwrap();
        let db = open(dir.path());
        let worker = start(&db);
        roots(&worker, &APP);
        assert_eq!(
            quil_engine::app_handoff::dropped_lineage(
                &worker,
                &RocksClockStore::new(db.inner()),
                &APP
            )
            .unwrap(),
            Some(4),
            "{case}: the engine would not take the shard's state again"
        );
        assert_eq!(
            db.inner().get(&vote).unwrap().as_deref(),
            Some(&b"a vote"[..]),
            "{case}: the worker lost its vote"
        );
    }
}

/// A root the tree returns to keeps the entry of its last commit only, so the
/// entries can rise with the frames over a restart.
#[test]
fn a_store_whose_repeated_roots_hide_a_restart_is_refused() {
    let value: &[Frame] = &[
        |crdt| write(crdt, 7, 10),
        |crdt| write(crdt, 7, 11),
        |crdt| write(crdt, 7, 10),
        |crdt| write(crdt, 7, 10),
        |crdt| write(crdt, 7, 11),
        |crdt| write(crdt, 9, 5),
    ];
    let size: &[Frame] = &[
        |crdt| write(crdt, 8, 10),
        |crdt| write(crdt, 8, 20),
        |crdt| remove(crdt, 8),
        |crdt| write(crdt, 8, 10),
        |crdt| write(crdt, 8, 20),
        |crdt| write(crdt, 8, 30),
    ];
    for (case, frames) in [("a value", value), ("a removed size", size)] {
        let dir = tempfile::tempdir().unwrap();
        legacy_store(dir.path(), &APP, frames, &[4]);
        {
            let store = RocksHypergraphStore::new(open(dir.path()).inner());
            let history = store.root_history("vertex", "adds", &APP).unwrap();
            let entries: Vec<_> = history.iter().map(|(f, v, _)| (*f, *v)).collect();
            assert_eq!(entries, [(4, 0), (5, 1), (6, 2)], "premise: {case}");
        }
        assert_refused(dir.path(), case);
    }
}

/// The shard of the application that holds the addresses starting with `bit`.
fn half(bit: u8) -> Vec<u8> {
    [&APP[..], &[0, 1, bit << 7]].concat()
}

/// The half a frame is of, its number there, and its changes.
type HalfFrame = (u8, u64, Frame);

/// The frames of `runs`, in a build without the persistent forest that
/// started before each run.
fn legacy_halves(path: &Path, runs: &[&[HalfFrame]]) {
    let db = open(path);
    for run in runs {
        let crdt = legacy(&db);
        for (bit, frame, change) in *run {
            change(&crdt);
            commit_frame(&crdt, &half(*bit), *frame);
        }
    }
}

/// The `(frame, version)` of each root indexed for the vertices' `phase`.
fn indexed(path: &Path, phase: &str) -> Vec<(u64, u64)> {
    RocksHypergraphStore::new(open(path).inner())
        .root_history("vertex", phase, &APP)
        .unwrap()
        .iter()
        .map(|(frame, version, _)| (*frame, *version))
        .collect()
}

/// The step a refusal names, on the refused store at `path`: its worker then
/// starts, with the state of the shards at `cursors` to take again.
fn assert_starts_once_discarded(path: &Path, cursors: &[(u8, u64)]) {
    run_discard_worker_state(path).unwrap();
    let db = open(path);
    let worker = start(&db);
    worker.set_unified_tree(true);
    let clock = RocksClockStore::new(db.inner());
    for (bit, cursor) in cursors {
        roots(&worker, &half(*bit));
        assert_eq!(
            quil_engine::app_handoff::dropped_lineage(&worker, &clock, &half(*bit)).unwrap(),
            Some(*cursor),
            "the engine would not take the shard's state again"
        );
    }
}

/// The frames of a worker's first run: it leaves shard `0` for the one `then`,
/// far behind, and comes back.
fn away_and_back(then: u8) -> [HalfFrame; 4] {
    [
        (0, 99, |crdt| write(crdt, 7, 5)),
        (0, 100, |crdt| write(crdt, 7, 5)),
        (then, 10, |crdt| write(crdt, 0x87, 10)),
        (0, 101, |crdt| write(crdt, 7, 5)),
    ]
}

/// Each shard numbers its own frames, so a root of one can have a greater
/// frame than a later root of another, and the versions still rise with the
/// frames over the restart between them.
#[test]
fn a_store_of_two_shards_with_two_values_of_an_entry_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let later: &[HalfFrame] = &[(1, 11, |crdt| write(crdt, 0x87, 20))];
    legacy_halves(dir.path(), &[&away_and_back(1), later]);
    assert_eq!(
        indexed(dir.path(), "adds"),
        [(11, 0), (100, 1), (101, 3)],
        "premise: the restart is hidden"
    );
    assert_refused(dir.path(), "a value");
    assert_starts_once_discarded(dir.path(), &[(0, 101), (1, 11)]);
}

/// The same of a removal: the size it recorded last is not the one under the
/// root with the greatest frame.
#[test]
fn a_store_of_two_shards_with_two_removals_of_an_entry_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    legacy_halves(
        dir.path(),
        &[
            &[
                (0, 99, |crdt| {
                    write(crdt, 7, 5);
                    write(crdt, 9, 5);
                    remove(crdt, 9);
                }),
                (0, 100, |crdt| {
                    write(crdt, 7, 5);
                    remove(crdt, 9);
                }),
                (1, 10, |crdt| write(crdt, 0x87, 10)),
                (1, 11, |crdt| remove(crdt, 0x87)),
                (0, 101, |crdt| {
                    write(crdt, 7, 5);
                    remove(crdt, 9);
                }),
            ],
            &[
                (1, 12, |crdt| write(crdt, 0x87, 20)),
                (1, 13, |crdt| remove(crdt, 0x87)),
            ],
        ],
    );
    for (phase, first) in [("adds", 12), ("removes", 13)] {
        assert_eq!(
            indexed(dir.path(), phase),
            [(first, 0), (100, 1), (101, 3)],
            "premise: the restart is hidden in the {phase}"
        );
    }
    assert_refused(dir.path(), "a removed size");
    assert_starts_once_discarded(dir.path(), &[(0, 101), (1, 13)]);
}

/// One shard whose engine moved its cursor back writes in the same order.
#[test]
fn a_store_whose_shard_went_back_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let later: &[HalfFrame] = &[(0, 11, |crdt| write(crdt, 0x87, 20))];
    legacy_halves(dir.path(), &[&away_and_back(0), later]);
    assert_refused(dir.path(), "a cursor moved back");
    assert_starts_once_discarded(dir.path(), &[(0, 11)]);
}

/// The flag day removes every cursor and keeps the state, so the one cursor
/// written since does not show that the worker served one shard.
#[test]
fn a_store_whose_cursors_were_discarded_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    legacy_halves(dir.path(), &[&away_and_back(1)]);
    RocksClockStore::new(open(dir.path()).inner())
        .discard_app_frame_history(HEAD)
        .unwrap();
    let later: &[HalfFrame] = &[(1, 11, |crdt| write(crdt, 0x87, 20)), (1, 200, |_| {})];
    legacy_halves(dir.path(), &[later]);
    assert_refused(dir.path(), "cursors discarded");
    assert_starts_once_discarded(dir.path(), &[(1, 200)]);
}

/// GLOBAL's tree is of no shard and has no such cursor: its own numbers order
/// its rows, whatever shards the worker served.
#[test]
fn a_store_of_two_shards_with_one_value_of_each_entry_converts() {
    const GLOBAL: [u8; 32] = [0xff; 32];
    let dir = tempfile::tempdir().unwrap();
    legacy_halves(dir.path(), &[&away_and_back(1)]);
    let frames: [Frame; 2] = [
        |crdt| write_to(crdt, GLOBAL, 7, 10),
        |crdt| write_to(crdt, GLOBAL, 7, 20),
    ];
    {
        let crdt = legacy(&open(dir.path()));
        for (frame, run) in (HEAD..).zip(frames) {
            run(&crdt);
            crdt.commit(frame).unwrap();
        }
    }
    migrate(dir.path()).unwrap();
    let expected = native(&[
        |crdt| write(crdt, 7, 5),
        |crdt| write(crdt, 0x87, 10),
        frames[0],
        frames[1],
    ]);
    let db = open(dir.path());
    let worker = start(&db);
    // One shard's part of the application's tree is read from the unified one.
    worker.set_unified_tree(true);
    expected.set_unified_tree(true);
    for filter in [&half(0)[..], &half(1), &GLOBAL] {
        assert_eq!(roots(&worker, filter), roots(&expected, filter));
    }
}

/// A coin of an early release, whose slots decrypt to nothing.
fn legacy_coin() -> quil_tries::VectorCommitmentTree {
    let mut slot = vec![0; 621];
    for point in [0, 113, 226, 507, 564] {
        slot[point] = 1; // the identity of the curve
    }
    let mut tree = quil_tries::VectorCommitmentTree::new();
    for index in [1u64, 2] {
        tree.insert(&index.to_be_bytes(), &slot, &[], &621.into())
            .unwrap();
    }
    tree
}

/// A worker's store that holds [`legacy_coin`], as the row an early release
/// wrote, under the rows of `frames`.
fn legacy_coin_store(path: &Path, frames: &[Frame], restarts: &[u64]) {
    let coin = at(QUIL_TOKEN, [0x11; 32]);
    RocksHypergraphStore::new(open(path).inner())
        .migrate_put_vertex_underlying(
            "vertex",
            "adds",
            &shard_key_for_location(&coin),
            &coin.to_id(),
            &quil_tries::serialize_go_tree(legacy_coin().root.as_ref()).unwrap(),
        )
        .unwrap();
    legacy_store(path, &quil_filters()[0], frames, restarts);
}

/// The conversion of coins changes the tree the store's roots are of. That
/// must not refuse a store whose order is known, nor hide a lost one.
#[test]
fn a_store_with_a_legacy_coin_converts_only_if_its_order_is_known() {
    let known: [Frame; 3] = [
        |crdt| write_to(crdt, QUIL_TOKEN, 7, 10),
        |crdt| write_to(crdt, QUIL_TOKEN, 7, 11),
        |crdt| write_to(crdt, QUIL_TOKEN, 9, 5),
    ];
    let dir = tempfile::tempdir().unwrap();
    legacy_coin_store(dir.path(), &known, &[]);
    migrate(dir.path()).unwrap();
    let (address, _, tree) = coins::migrate_legacy_coin(&QUIL_TOKEN, &legacy_coin(), &[0x11; 32])
        .unwrap()
        .expect("premise: the coin is one the migration converts");
    let expected = native(&known);
    expected
        .add_vertex(
            &at(QUIL_TOKEN, address),
            &quil_tries::serialize_go_tree(tree.root.as_ref()).unwrap(),
        )
        .unwrap();
    expected.commit(4).unwrap();
    assert_votes(dir.path(), &expected, QUIL_TOKEN, &quil_filters());

    let hidden: &[Frame] = &[
        |crdt| write_to(crdt, QUIL_TOKEN, 7, 10),
        |crdt| write_to(crdt, QUIL_TOKEN, 7, 11),
        |crdt| write_to(crdt, QUIL_TOKEN, 7, 10),
        |crdt| write_to(crdt, QUIL_TOKEN, 7, 10),
        |crdt| write_to(crdt, QUIL_TOKEN, 7, 11),
        |crdt| write_to(crdt, QUIL_TOKEN, 9, 5),
    ];
    let spent: &[Frame] = &[|crdt| {
        crdt.remove_vertex(&at(QUIL_TOKEN, [0x11; 32])).unwrap();
    }];
    for (case, frames, restarts) in [
        ("a coin beside a hidden restart", hidden, &[4][..]),
        ("a removed coin, whose size went with it", spent, &[]),
    ] {
        let dir = tempfile::tempdir().unwrap();
        legacy_coin_store(dir.path(), frames, restarts);
        assert_refused(dir.path(), case);
    }
}

/// A path without a store is a mistyped one: a step that opened it would make
/// an empty store there and report success.
#[test]
fn a_path_without_a_store_is_refused_and_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let config = quil_config::Config::default();
    for path in [dir.path().join("absent"), dir.path().to_path_buf()] {
        for (step, run) in [
            ("discard", run_discard_worker_state(&path)),
            ("migrate", run_migrate_db(&path, &config)),
            (
                "coins",
                crate::legacy_migration::run_migrate_legacy(&path, &config),
            ),
        ] {
            let Err(error) = run else {
                panic!("{step}: a path without a store was accepted");
            };
            assert!(error.to_string().contains("no store at"), "{step}: {error}");
        }
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "a refused step wrote to the path"
        );
    }
}

/// Only a refused worker's store loses its state to that step.
#[test]
fn a_store_a_node_can_use_is_not_discarded() {
    let worker = tempfile::tempdir().unwrap();
    five_frames(&legacy(&open(worker.path())), APP, &[0xc1]);
    migrate(worker.path()).unwrap();
    let master = tempfile::tempdir().unwrap();
    {
        let db = open(master.path());
        five_frames(&legacy(&db), APP, &[0xc1]);
        let frame = GlobalFrame {
            header: Some(header(HEAD)),
            ..Default::default()
        };
        RocksClockStore::new(db.inner())
            .put_global_frame(&frame, None)
            .unwrap();
    }
    for dir in [worker, master] {
        let blobs = rows_under(&open(dir.path()), keys::HG_VERTEX_DATA_V2);
        assert!(!blobs.is_empty());
        let error = run_discard_worker_state(dir.path()).unwrap_err();
        assert!(error.to_string().contains("nothing discarded"), "{error}");
        assert_eq!(
            rows_under(&open(dir.path()), keys::HG_VERTEX_DATA_V2),
            blobs
        );
    }
}

thread_local! {
    /// The number of applications after which this thread's migration dies.
    static KILLED_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Called by the migration after each application.
pub(super) fn converted(done: usize) {
    assert_ne!(KILLED_AFTER.get(), Some(done), "killed here by the test");
}

/// A run that dies midway cleans nothing up. No node may start on the part of
/// a forest it leaves, and the next run converts the whole store.
#[test]
fn a_migration_killed_midway_is_started_over() {
    let other = [0x33; 32];
    let dir = tempfile::tempdir().unwrap();
    {
        let db = open(dir.path());
        let crdt = legacy(&db);
        five_frames(&crdt, APP, &[0xc1]);
        five_frames(&crdt, other, &[0xc1]);
        RocksClockStore::new(db.inner())
            .put_global_clock_frame_header(&header(HEAD))
            .unwrap();
    }
    KILLED_AFTER.set(Some(1));
    let run = std::panic::catch_unwind(|| migrate(dir.path()));
    KILLED_AFTER.set(None);
    assert!(run.is_err(), "premise: the run died");
    {
        let db = open(dir.path());
        assert!(
            !rows_under(&db, keys::FOREST_PREFIX).is_empty(),
            "premise: it left a part of the forest"
        );
        let worker = start(&db);
        for app in [APP, other] {
            assert!(
                worker.capture_committed_shard(&app).is_err(),
                "a worker started on a part of its forest"
            );
        }
        drop(worker);
        let error = ensure_conversion_finished(&RocksHypergraphStore::new(db.inner()))
            .expect_err("a master would start on a part of its forest");
        assert!(error.to_string().contains("--migrate-db"), "{error}");
    }
    migrate(dir.path()).unwrap();
    {
        let db = open(dir.path());
        ensure_conversion_finished(&RocksHypergraphStore::new(db.inner())).unwrap();
        assert_eq!(
            RocksClockStore::new(db.inner()).get_global_materialized_cursor(),
            Some(HEAD)
        );
    }
    for app in [APP, other] {
        let db = Arc::new(RocksDb::open_in_memory().unwrap());
        let expected = start(&db);
        five_frames(&expected, app, &[0xc1]);
        assert_votes(dir.path(), &expected, app, &[app.to_vec()]);
    }
}

/// Every shard of the mainnet QUIL grid.
fn quil_filters() -> Vec<Vec<u8>> {
    (0..64u8)
        .map(|shard| [&QUIL_TOKEN[..], &[shard]].concat())
        .collect()
}

/// The coin receipt is a vertex of QUIL, so it changes the root of the QUIL
/// shard its address falls in. No other member holds one: a worker must not
/// get it, and one an earlier build's run left must go.
#[test]
fn a_migrated_quil_worker_holds_no_receipt() {
    let native = Arc::new(RocksDb::open_in_memory().unwrap());
    let expected = start(&native);
    five_frames(&expected, QUIL_TOKEN, &[0xc1, 0xfe]);
    {
        let other = Arc::new(RocksDb::open_in_memory().unwrap());
        let with_receipt = start(&other);
        five_frames(&with_receipt, QUIL_TOKEN, &[0xc1, 0xfe]);
        with_receipt
            .add_vertex(&at(QUIL_TOKEN, coins::MIGRATION_RECEIPT_ADDRESS), &[0; 24])
            .unwrap();
        with_receipt.commit(6).unwrap();
        let changed: Vec<Vec<u8>> = quil_filters()
            .into_iter()
            .filter(|filter| roots(&with_receipt, filter) != roots(&expected, filter))
            .collect();
        assert_eq!(
            changed,
            [quil_filters()[63].clone()],
            "premise: the receipt changes one QUIL shard's root"
        );
    }
    for left_by_an_earlier_run in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        {
            let db = open(dir.path());
            five_frames(&legacy(&db), QUIL_TOKEN, &[0xc1, 0xfe]);
            if left_by_an_earlier_run {
                let store = RocksHypergraphStore::new(db.inner());
                coins::write_migration_receipt_raw(&store, &QUIL_TOKEN, 0, 0).unwrap();
            }
        }
        migrate(dir.path()).unwrap();
        assert_eq!(
            receipt(&open(dir.path())),
            None,
            "a worker store got a receipt (left before: {left_by_an_earlier_run})"
        );
        let worker = start(&open(dir.path()));
        for filter in quil_filters() {
            assert_eq!(roots(&worker, &filter), roots(&expected, &filter));
        }
    }
}

/// An earlier build's run on a worker store without state left the receipt
/// alone there, which made the worker refuse the store.
#[test]
fn a_worker_store_holding_only_a_receipt_starts_as_new() {
    let dir = tempfile::tempdir().unwrap();
    {
        let db = open(dir.path());
        let store = RocksHypergraphStore::new(db.inner());
        coins::write_migration_receipt_raw(&store, &QUIL_TOKEN, 0, 0).unwrap();
        assert!(start(&db).capture_committed_shard(&APP).is_err());
    }
    migrate(dir.path()).unwrap();
    let db = open(dir.path());
    assert_eq!(
        receipt(&db),
        None,
        "the earlier run's receipt is still there"
    );
    roots(&start(&db), &APP);
}

/// A store that does not say it is a worker's, and whose GLOBAL frames name
/// none of the shards it holds: nothing is converted, so the run must fail,
/// each time, and leave the store as it found it.
#[test]
fn a_migration_that_converts_nothing_fails() {
    let dir = tempfile::tempdir().unwrap();
    {
        let db = open(dir.path());
        five_frames(&legacy(&db), APP, &[0xc1]);
        let frame = GlobalFrame {
            header: Some(header(HEAD)),
            ..Default::default()
        };
        RocksClockStore::new(db.inner())
            .put_global_frame(&frame, None)
            .unwrap();
    }
    for run in 1..=2 {
        let Err(error) = migrate(dir.path()) else {
            panic!("run {run} converted nothing and reported success");
        };
        assert!(error.to_string().contains("NOT migrated"), "{error}");
        let db = open(dir.path());
        assert!(
            rows_under(&db, keys::FOREST_PREFIX).is_empty(),
            "run {run} left forest rows"
        );
        assert_eq!(receipt(&db), None, "run {run} left a receipt");
        assert_eq!(
            RocksClockStore::new(db.inner()).get_global_materialized_cursor(),
            None,
            "run {run} seeded the cursor"
        );
    }
}

/// A master's or archive's migration, over split and unsplit shards, gives
/// these exact rows: every node must reach the same state roots.
#[test]
fn a_master_store_migrates_to_the_same_bytes() {
    use sha2::Digest as _;
    let split = [0x33; 32];
    let dir = tempfile::tempdir().unwrap();
    {
        let db = open(dir.path());
        let hg = RocksHypergraphStore::new(db.inner());
        for id in [1, 2, 0x81, 0xc1] {
            let vertex = at(QUIL_TOKEN, [id; 32]);
            hg.migrate_put_vertex_underlying(
                "vertex",
                "adds",
                &shard_key_for_location(&vertex),
                &vertex.to_id(),
                &coin(id, 5),
            )
            .unwrap();
        }
        let crdt = legacy(&db);
        for app in [QUIL_TOKEN, APP, split] {
            for id in [7, 0x90, 0xf0] {
                crdt.add_vertex(&at(app, [id; 32]), &coin(id, 3)).unwrap();
            }
        }
        crdt.commit(5).unwrap();
        let key = shard_key_for_location(&at(split, [0; 32]));
        let shards = quil_store::RocksShardsStore::new(db.inner());
        let txn = HypergraphStore::new_transaction(&hg, false).unwrap();
        for prefix in [0x00, 0x80] {
            quil_types::store::ShardsStore::put_app_shard(
                &shards,
                txn.as_ref(),
                &quil_types::store::ShardInfo {
                    shard_key: [&key.l1[..], &key.l2[..]].concat(),
                    prefix: vec![prefix],
                    size: Vec::new(),
                    data_shards: 0,
                    commitment: Vec::new(),
                },
            )
            .unwrap();
        }
        txn.commit().unwrap();
        let frame = GlobalFrame {
            header: Some(header(5)),
            ..Default::default()
        };
        RocksClockStore::new(db.inner())
            .put_global_frame(&frame, None)
            .unwrap();
    }
    migrate(dir.path()).unwrap();
    let db = open(dir.path());
    assert_eq!(receipt(&db), Some((7, 29)));
    assert_eq!(
        RocksClockStore::new(db.inner()).get_global_materialized_cursor(),
        Some(5)
    );
    let mut digest = sha2::Sha256::new();
    let mut rows = 0;
    for tag in [
        keys::HG_VERTEX_DATA_PREFIX,
        keys::HG_VERTEX_DATA_V2,
        keys::FOREST_PREFIX,
    ] {
        for (key, value) in rows_under(&db, tag) {
            rows += 1;
            for part in [&key, &value] {
                digest.update((part.len() as u64).to_be_bytes());
                digest.update(part);
            }
        }
    }
    assert_eq!(
        (rows, hex::encode(digest.finalize())),
        (
            860,
            "e189bbc50c672696c771ac42344535814b57e1ac4c47167db8b535de9ffe8b8f".to_string()
        ),
        "a master store's migrated rows changed"
    );
}

/// Whose store it is, is not known while the mark of a worker's does not read:
/// taken for unmarked, a worker's store was converted as a master's.
#[test]
fn a_worker_store_whose_mark_does_not_read_is_not_a_masters() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(dir.path()).inner();
    let clock = RocksClockStore::new(db.clone());
    clock.keep_worker_global_headers_only().unwrap();
    db.put(keys::clock_global_latest_index(), HEAD.to_be_bytes())
        .unwrap();
    assert!(super::is_worker_store(&db, &clock).unwrap());
    let unreadable = quil_store::testing::UnreadableValue::new(
        &db,
        &keys::clock_global_requests_retained_index(),
    );
    let worker = super::is_worker_store(&db, &clock);
    assert!(worker.is_err(), "AS-A-MASTERS: {worker:?}");
    unreadable.repair();
}
