use super::run_migrate_db;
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
        crdt.commit(frame.into()).unwrap();
    }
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
