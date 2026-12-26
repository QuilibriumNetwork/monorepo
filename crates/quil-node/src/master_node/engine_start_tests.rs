//! A node whose application sizes cannot be read does not start, and leaves
//! its stored sizes as they are for the next start. One that only lost a part
//! of its trees does.

use std::sync::Arc;

use quil_execution::global_intrinsic::materialize::unified_tree_cutover_frame;
use quil_hypergraph::{HypergraphCrdt, Location};
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
use quil_types::store::{ClockStore, ShardInfo};

use super::engines::{init_engines, EngineHandles};
use super::storage::StorageHandles;

const APP: [u8; 32] = [0x2a; 32];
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
    init_engines(
        storage,
        NETWORK,
        true,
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
    for first in [0x00, 0x80] {
        let mut data_address = [0u8; 32];
        data_address[0] = first;
        let location = Location {
            app_address: APP,
            data_address,
        };
        crdt.add_vertex(&location, b"committed").unwrap();
    }
    crdt.commit(1).unwrap();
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
    let mut marker = quil_store::FOREST_NAMESPACE.to_vec();
    marker.extend_from_slice(&[0xfe, 3, 33, 0]);
    marker.extend_from_slice(&APP);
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
