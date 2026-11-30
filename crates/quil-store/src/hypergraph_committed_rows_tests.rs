//! The prover shard's rows a CRDT keeps across commits answer every read as
//! the store does, whoever else writes those rows in between.

use super::*;
use crate::rocksdb_store::RocksDb;
use quil_hypergraph::{HypergraphCrdt, Location};
use std::sync::Arc;

const PROVER_SHARD: [u8; 32] = [0xff; 32];

fn shard() -> ShardKey {
    crate::encoding::prover_registry_shard()
}

fn crdt(db: &RocksDb, keep: bool) -> HypergraphCrdt {
    let store = Arc::new(RocksHypergraphStore::new(db.inner()));
    let crdt = HypergraphCrdt::new(store, Arc::new(quil_types::crypto::NoopInclusionProver));
    crdt.set_forest(quil_forest::Forest::with_namespace(
        db.inner(),
        crate::FOREST_NAMESPACE,
    ));
    if keep {
        assert!(crdt.enable_committed_rows(
            Arc::new(crate::encoding::prover_registry_row_of_key),
            64 << 20,
        ));
    }
    crdt
}

fn address(n: u8) -> [u8; 32] {
    let mut address = [0u8; 32];
    address[0] = n;
    address[31] = 0x5a;
    address
}

fn location(n: u8) -> Location {
    Location {
        app_address: PROVER_SHARD,
        data_address: address(n),
    }
}

fn id(n: u8) -> Vec<u8> {
    location(n).to_id().to_vec()
}

/// Every single and batched read of the keeping CRDT equals the store's,
/// as a CRDT keeping nothing reads it.
fn assert_reads_match(kept: &HypergraphCrdt, plain: &HypergraphCrdt, addresses: u8, step: usize) {
    for n in 0..addresses {
        assert_eq!(
            kept.get_vertex_data_checked(&location(n)).unwrap(),
            plain.get_vertex_data_checked(&location(n)).unwrap(),
            "step {step}: row {n}"
        );
    }
    let all: Vec<[u8; 32]> = (0..addresses).map(address).collect();
    for batch in all.chunks(quil_types::store::VERTEX_READ_BATCH) {
        assert_eq!(
            kept.get_vertex_data_batch(&PROVER_SHARD, batch).unwrap(),
            plain.get_vertex_data_batch(&PROVER_SHARD, batch).unwrap(),
            "step {step}: batch"
        );
    }
}

/// The newest stored version key of a prover-shard row, if any.
fn newest_version_key(db: &RocksDb, phase: &str, n: u8) -> Option<Vec<u8>> {
    let prefix =
        crate::encoding::hypergraph_vertex_data_v2_vk_prefix("vertex", phase, &shard(), &id(n));
    let mut upper = prefix.clone();
    upper.extend_from_slice(&[0xff; 9]);
    let inner = db.inner();
    let mut iter = inner.raw_iterator();
    iter.seek_for_prev(&upper);
    iter.key()
        .filter(|key| key.len() == prefix.len() + 8 && key.starts_with(&prefix))
        .map(<[u8]>::to_vec)
}

/// A deterministic stream of choices.
struct Choices(u64);

impl Choices {
    fn next(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below
    }
}

/// Another writer's write between frames, or between a frame's staging and
/// its commit: it rewrites or deletes a row's newest version, puts a legacy
/// row, range-deletes rows, or writes elsewhere.
fn write_as_another(db: &RocksDb, choices: &mut Choices, rows: u8, frame: u64) {
    let n = choices.next(u64::from(rows)) as u8;
    let phase = if choices.next(4) == 0 {
        "removes"
    } else {
        "adds"
    };
    match choices.next(8) {
        0 => {
            if let Some(key) = newest_version_key(db, phase, n) {
                db.inner().put(key, b"rewritten").unwrap();
            }
        }
        1 => {
            if let Some(key) = newest_version_key(db, phase, n) {
                db.inner().delete(key).unwrap();
            }
        }
        2 => db
            .inner()
            .put(
                hypergraph_vertex_data_key("vertex", phase, &shard(), &id(n)),
                b"legacy",
            )
            .unwrap(),
        3 => {
            let mut batch = rocksdb::WriteBatch::default();
            let vk = |n: u8| {
                crate::encoding::hypergraph_vertex_data_v2_vk_prefix(
                    "vertex",
                    phase,
                    &shard(),
                    &id(n),
                )
            };
            batch.delete_range(vk(n), vk(n.saturating_add(3)));
            db.inner().write(batch).unwrap();
        }
        // An unwatched write moves nothing.
        4 => db.inner().put([0x05, frame as u8], b"other").unwrap(),
        _ => {}
    }
}

/// Frames of adds, rewrites and removals, with other writers between and
/// within them. After each, the keeping CRDT reads exactly what the store
/// holds; and a second pass over unchanged rows needs no store read.
#[test]
fn kept_rows_read_as_the_store_does_whoever_writes() {
    const ROWS: u8 = 40;
    let db = RocksDb::open_in_memory().unwrap();
    let kept = crdt(&db, true);
    let plain = crdt(&db, false);
    let mut choices = Choices(0x9e37_79b9_7f4a_7c15);
    for frame in 1..=80u64 {
        for _ in 0..choices.next(12) + 1 {
            let n = choices.next(u64::from(ROWS)) as u8;
            match choices.next(5) {
                0 => kept.remove_vertex(&location(n)).unwrap(),
                1 => kept.add_vertex(&location(n), &[]).unwrap(),
                _ => kept
                    .add_vertex(&location(n), &[frame as u8, n, choices.next(256) as u8])
                    .unwrap(),
            }
        }
        // Another app's rows ride the same batch.
        kept.add_vertex(
            &Location {
                app_address: [0x11; 32],
                data_address: address(frame as u8),
            },
            b"elsewhere",
        )
        .unwrap();
        // A third of the time another writer lands after the staging reads,
        // so the commit is the first to meet it.
        let within = choices.next(3) == 0;
        if within {
            write_as_another(&db, &mut choices, ROWS, frame);
        }
        kept.commit(frame).unwrap();
        assert_reads_match(&kept, &plain, ROWS, frame as usize);
        if !within {
            write_as_another(&db, &mut choices, ROWS, frame);
            // Half the time the next frame's staging meets the write first.
            if choices.next(2) == 0 {
                continue;
            }
        }
        assert_reads_match(&kept, &plain, ROWS, frame as usize);
        let before = kept.committed_row_stats().unwrap();
        assert_reads_match(&kept, &plain, ROWS, frame as usize);
        let after = kept.committed_row_stats().unwrap();
        assert_eq!(
            after.misses, before.misses,
            "frame {frame}: a second pass over unchanged rows reads no store"
        );
        assert_eq!(after.mismatches, 0);
    }
    let stats = kept.committed_row_stats().unwrap();
    assert!(
        stats.committed > 0 && stats.hits > stats.misses,
        "{stats:?}"
    );
    assert!(
        stats.cleared > 0,
        "other writers dropped the rows: {stats:?}"
    );
}

/// A commit with no other writer leaves its own rows answering, with no
/// store read, the very next frame; another writer's row is read again.
#[test]
fn a_commit_keeps_its_own_rows() {
    let db = RocksDb::open_in_memory().unwrap();
    let kept = crdt(&db, true);
    for n in 0..8 {
        kept.add_vertex(&location(n), &[n; 300]).unwrap();
    }
    kept.commit(1).unwrap();
    let stats = kept.committed_row_stats().unwrap();
    assert_eq!(stats.committed, 8, "{stats:?}");
    let batch: Vec<_> = (0..8).map(address).collect();
    // Adds answer; the removes rows no commit wrote are read once, then kept.
    let rows = kept.get_vertex_data_batch(&PROVER_SHARD, &batch).unwrap();
    assert_eq!(rows.len(), 8);
    let first = kept.committed_row_stats().unwrap();
    assert_eq!(first.misses - stats.misses, 8, "{first:?}");
    assert_eq!(first.fills - stats.fills, 8, "{first:?}");
    kept.get_vertex_data_batch(&PROVER_SHARD, &batch).unwrap();
    let second = kept.committed_row_stats().unwrap();
    assert_eq!(second.misses, first.misses, "{second:?}");

    // The next frame's rewrite is kept as written.
    kept.add_vertex(&location(0), b"frame two").unwrap();
    kept.commit(2).unwrap();
    assert_eq!(
        kept.get_vertex_data_checked(&location(0))
            .unwrap()
            .as_deref(),
        Some(&b"frame two"[..])
    );
    assert_eq!(kept.committed_row_stats().unwrap().misses, second.misses);

    // Another writer between frames: the rows are read again.
    let key = newest_version_key(&db, "adds", 1).unwrap();
    db.inner().put(key, b"theirs").unwrap();
    assert_eq!(
        kept.get_vertex_data_checked(&location(1))
            .unwrap()
            .as_deref(),
        Some(&b"theirs"[..])
    );
    let after = kept.committed_row_stats().unwrap();
    assert!(after.cleared > second.cleared && after.misses > second.misses);
}

/// The registry may read a committed row in place of its snapshot only
/// while the rows hold exactly that snapshot's watched state.
#[test]
fn the_registry_reads_committed_rows_of_the_current_snapshot_only() {
    use quil_types::store::HypergraphStore;
    let db = RocksDb::open_in_memory().unwrap();
    let store = RocksHypergraphStore::new(db.inner());
    let kept = crdt(&db, true);
    kept.add_vertex(&location(3), b"three").unwrap();
    kept.commit(1).unwrap();
    let point = store
        .capture_tree_snapshot()
        .unwrap()
        .unwrap()
        .scan_point()
        .unwrap();
    assert_eq!(
        kept.committed_registry_row(&point, "adds", &address(3), 1 << 20),
        Some(Some(b"three".to_vec()))
    );
    // Over its size bound, or never committed here: the snapshot reads it.
    assert_eq!(
        kept.committed_registry_row(&point, "adds", &address(3), 4),
        None
    );
    assert_eq!(
        kept.committed_registry_row(&point, "adds", &address(4), 1 << 20),
        None
    );
    // A filled row is no committed row.
    kept.get_vertex_data_checked(&location(3)).unwrap();
    assert_eq!(
        kept.committed_registry_row(&point, "removes", &address(3), 1 << 20),
        None
    );

    // A snapshot from before the commit, or one after another write.
    let stale = quil_types::store::ScanPoint {
        from: point.from - 1,
        ..point
    };
    assert_eq!(
        kept.committed_registry_row(&stale, "adds", &address(3), 1 << 20),
        None
    );
    db.inner()
        .put(
            hypergraph_vertex_data_key("vertex", "adds", &shard(), &id(9)),
            b"x",
        )
        .unwrap();
    let point = store
        .capture_tree_snapshot()
        .unwrap()
        .unwrap()
        .scan_point()
        .unwrap();
    assert_eq!(
        kept.committed_registry_row(&point, "adds", &address(3), 1 << 20),
        None
    );
}

/// Rows are kept only over a database that watches them and that the
/// store's commits write.
#[test]
fn rows_are_kept_only_over_a_watching_store() {
    let enable = |store: quil_forest::CoordinatedDb, forest: quil_forest::CoordinatedDb| {
        let crdt = HypergraphCrdt::new(
            Arc::new(RocksHypergraphStore::new(store)),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        );
        crdt.set_forest(quil_forest::Forest::with_namespace(
            forest,
            crate::FOREST_NAMESPACE,
        ));
        let enabled = crdt.enable_committed_rows(
            Arc::new(crate::encoding::prover_registry_row_of_key),
            1 << 20,
        );
        assert_eq!(crdt.committed_row_stats().is_some(), enabled);
        enabled
    };
    let unwatched_dir = tempfile::tempdir().unwrap();
    let unwatched =
        quil_forest::CoordinatedDb::new(rocksdb::DB::open_default(unwatched_dir.path()).unwrap());
    assert!(!enable(unwatched.clone(), unwatched));
    let (one, other) = (
        RocksDb::open_in_memory().unwrap(),
        RocksDb::open_in_memory().unwrap(),
    );
    assert!(!enable(one.inner(), other.inner()));
    assert!(enable(one.inner(), one.inner()));
}

#[test]
fn row_keys_name_their_phase_and_address() {
    use crate::encoding::{hypergraph_vertex_data_v2_key, prover_registry_row_of_key};
    let v2 = hypergraph_vertex_data_v2_key("vertex", "removes", &shard(), &id(7), 42);
    assert_eq!(prover_registry_row_of_key(&v2), Some((1, address(7))));
    let legacy = hypergraph_vertex_data_key("vertex", "adds", &shard(), &id(7));
    assert_eq!(prover_registry_row_of_key(&legacy), Some((0, address(7))));
    // Another length under the prefix, another shard, another set.
    assert_eq!(prover_registry_row_of_key(&v2[..v2.len() - 1]), None);
    let other = ShardKey {
        l1: [0; 3],
        l2: [0x11; 32],
    };
    let mut elsewhere = id(7);
    elsewhere[..32].copy_from_slice(&[0x11; 32]);
    assert_eq!(
        prover_registry_row_of_key(&hypergraph_vertex_data_v2_key(
            "vertex", "adds", &other, &elsewhere, 1
        )),
        None
    );
    assert_eq!(
        prover_registry_row_of_key(&hypergraph_vertex_data_v2_key(
            "hyperedge",
            "adds",
            &shard(),
            &id(7),
            1
        )),
        None
    );
}
