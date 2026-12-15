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

#[test]
fn a_branch_keeps_untouched_rows_across_archive_pruning() {
    let db = RocksDb::open_in_memory().unwrap();
    let kept = forkable(&db, true);
    let policy = quil_hypergraph::RetentionPolicy::for_archive(true);
    let head = 4 * quil_types::consensus::EPOCH_LENGTH_FRAMES;
    let cutoff = head - policy.retain_frames;
    for frame in [1, cutoff - 1, cutoff, cutoff + 1, head] {
        kept.add_vertex(&location(1), &frame.to_be_bytes()).unwrap();
        if frame == 1 {
            for n in 2..66 {
                kept.add_vertex(&location(n), &[n; 32]).unwrap();
            }
        }
        kept.commit(frame).unwrap();
    }
    let plain = forkable(&db, false);
    assert_reads_match(&kept, &plain, 66, 0);
    let ours = branch(&kept);
    let expected = branch(&plain);
    let pass = kept.prune_retaining_policy(&policy, &mut |_| {}).unwrap();
    assert!(pass.blobs > 0);
    let batch: Vec<_> = (2..66).map(address).collect();
    let before = kept.committed_row_stats().unwrap();
    for chunk in batch.chunks(quil_types::store::VERTEX_READ_BATCH) {
        assert_eq!(
            ours.crdt
                .get_vertex_data_batch(&PROVER_SHARD, chunk)
                .unwrap(),
            expected
                .crdt
                .get_vertex_data_batch(&PROVER_SHARD, chunk)
                .unwrap()
        );
    }
    let after = kept.committed_row_stats().unwrap();
    eprintln!(
        "branch after pruning: {} hits, {} misses",
        after.hits - before.hits,
        after.misses - before.misses
    );
    assert_eq!(after.misses, before.misses);
    assert_eq!(after.hits - before.hits, 128);
    assert!(ours.overlay.check_commit_base(&db.inner()).is_err());

    // A later write of a real value must never leak into the old view.
    kept.add_vertex(&location(2), b"new").unwrap();
    kept.commit(head + 1).unwrap();
    assert_branch_reads(&ours.crdt, &expected.crdt, 66, 1);
    assert_eq!(
        ours.crdt.get_vertex_data_checked(&location(2)).unwrap(),
        Some(vec![2; 32])
    );
    assert_eq!(
        kept.get_vertex_data_checked(&location(2)).unwrap(),
        Some(b"new".to_vec())
    );
}

#[test]
fn archive_retention_preserves_latest_rows_including_the_pruned_vertex() {
    let dir = tempfile::tempdir().unwrap();
    let db = RocksDb::open(dir.path()).unwrap();
    let kept = crdt(&db, true);
    let policy = quil_hypergraph::RetentionPolicy::for_archive(true);
    let head = 4 * quil_types::consensus::EPOCH_LENGTH_FRAMES;
    let cutoff = head - policy.retain_frames;
    for frame in [1, cutoff - 1, cutoff, cutoff + 1, head] {
        kept.add_vertex(&location(1), &frame.to_be_bytes()).unwrap();
        if frame == 1 {
            kept.add_vertex(&location(2), b"untouched").unwrap();
        }
        kept.commit(frame).unwrap();
    }
    let plain = crdt(&db, false);
    assert_reads_match(&kept, &plain, 3, 0);
    let before = kept.committed_row_stats().unwrap();
    let pass = kept.prune_retaining_policy(&policy, &mut |_| {}).unwrap();
    assert!(pass.blobs > 0);
    assert_eq!(
        kept.get_vertex_data_checked(&location(2))
            .unwrap()
            .as_deref(),
        Some(&b"untouched"[..])
    );
    let after = kept.committed_row_stats().unwrap();
    assert_eq!(after.cleared, before.cleared);
    assert_eq!(after.unaccounted, before.unaccounted);
    assert_eq!(after.misses, before.misses);
    assert!(after.hits > before.hits);
    assert_reads_match(&kept, &plain, 3, 1);
    assert_eq!(kept.committed_row_stats().unwrap().misses, after.misses);

    db.inner()
        .put(newest_version_key(&db, "adds", 2).unwrap(), b"external")
        .unwrap();
    assert_reads_match(&kept, &plain, 3, 2);
    assert!(kept.committed_row_stats().unwrap().cleared > after.cleared);
}

#[test]
fn retention_journals_every_physical_delete_and_falls_back_on_real_writes() {
    use quil_types::store::{HypergraphStore, RetentionKeyspace};
    let db = RocksDb::open_in_memory().unwrap();
    let inner = db.inner();
    let store = RocksHypergraphStore::new(inner.clone());
    let (_, width) = crate::encoding::prover_registry_row_watch();
    let key =
        |v| crate::encoding::hypergraph_vertex_data_v2_key("vertex", "adds", &shard(), &id(1), v);
    let prune = || {
        let txn = store.new_transaction(false).unwrap();
        let scope = RetentionKeyspace {
            set: 0,
            phase: 0,
            application: PROVER_SHARD,
            watermark: 3,
        };
        let (deleted, _) = store
            .retention_prune_vertices(txn.as_ref(), &scope, &[id(1)], &mut 1, &|| false)
            .unwrap();
        assert_eq!(deleted, 1);
        txn
    };
    for v in 1..=3 {
        inner.put(key(v), v.to_be_bytes()).unwrap();
    }
    let before = inner.latest_sequence_number();
    inner.enable_watched_journal().unwrap();
    assert_eq!(
        inner.watched_rows_since(before, width).unwrap(),
        Some(vec![])
    );
    prune().commit().unwrap();
    prune().commit().unwrap();
    assert!(inner.watched_sequence().unwrap() > before);
    assert_eq!(
        inner.watched_writes_since(before).unwrap(),
        Some(vec![key(1), key(2)])
    );
    assert_eq!(
        inner.watched_rows_since(before, width).unwrap(),
        Some(vec![])
    );

    // Losing the survivor between planning and commit can make the older
    // version visible. A reader after that change must see this delete too.
    inner.put(key(1), b"old").unwrap();
    let txn = prune();
    inner.delete(key(3)).unwrap();
    let exposed = inner.latest_sequence_number();
    txn.commit().unwrap();
    let changed = Some(vec![key(1)[..width].to_vec()]);
    assert_eq!(inner.watched_rows_since(exposed, width).unwrap(), changed);

    // A transaction containing even one ordinary write cannot use the
    // retention shortcut, including a second delete of the surviving key.
    inner.put(key(1), b"old").unwrap();
    inner.put(key(3), b"survivor").unwrap();
    let before = inner.latest_sequence_number();
    let txn = prune();
    txn.delete(&key(3)).unwrap();
    txn.commit().unwrap();
    assert_eq!(inner.watched_rows_since(before, width).unwrap(), changed);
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

// ---- execution branches ------------------------------------------------

fn branch_limits() -> quil_hypergraph::ExecutionForkLimits {
    quil_hypergraph::ExecutionForkLimits {
        overlay: quil_forest::OverlayLimits {
            max_delta_bytes: 16 << 20,
            max_delta_entries: 100_000,
            max_record_bytes: 2 << 20,
            max_read_bytes: 128 << 20,
            max_read_operations: 1_000_000,
            max_cursors: 32,
        },
        max_metadata_entries: 10_000,
        max_metadata_bytes: 4 << 20,
    }
}

fn record_store(
    overlay: Arc<quil_forest::ExecutionOverlay>,
) -> Result<Arc<dyn quil_types::store::HypergraphStore>> {
    Ok(Arc::new(OverlayHypergraphStore::new(overlay)))
}

/// A CRDT a branch can be forked from.
fn forkable(db: &RocksDb, keep: bool) -> HypergraphCrdt {
    let crdt = crdt(db, keep);
    crdt.set_app_shard_prefixes(PROVER_SHARD, vec![vec![]]);
    crdt.warm_sizes(&[PROVER_SHARD]).unwrap();
    crdt
}

fn branch(crdt: &HypergraphCrdt) -> quil_hypergraph::ExecutionFork {
    crdt.lock_execution_capture()
        .unwrap()
        .fork(branch_limits(), record_store)
        .unwrap()
}

/// Publish `branch` through `crdt`, as a GLOBAL publication does: its
/// storage commits under the write barrier, then its metadata is adopted.
fn publish(
    db: &RocksDb,
    crdt: &HypergraphCrdt,
    branch: &quil_hypergraph::ExecutionFork,
) -> std::result::Result<(), String> {
    publish_while(db, crdt, branch, || {})
}

/// [`publish`], running `reading` once the publication's batch has landed
/// and before the CRDT has adopted it, as another thread's reads may.
fn publish_while(
    db: &RocksDb,
    crdt: &HypergraphCrdt,
    branch: &quil_hypergraph::ExecutionFork,
    reading: impl FnOnce(),
) -> std::result::Result<(), String> {
    let capture = crdt.lock_execution_capture().unwrap();
    let mut adoption = capture
        .prepare_adoption(&branch.crdt, &branch.overlay, branch_limits(), record_store)
        .map_err(|e| e.to_string())?;
    let plan = branch.overlay.prepare_commit().map_err(|e| e.to_string())?;
    let inner = db.inner();
    let mut write = inner.lock_writes().map_err(|e| e.to_string())?;
    adoption
        .commit_storage(|| {
            let written = plan.commit_locked(&mut write);
            reading();
            written
        })
        .map_err(|e| e.to_string())?;
    adoption.adopt();
    Ok(())
}

/// Every single and batched read of `branch` equals `expected`'s, a branch
/// of the same view keeping nothing.
fn assert_branch_reads(
    branch: &HypergraphCrdt,
    expected: &HypergraphCrdt,
    addresses: u8,
    step: usize,
) {
    assert_reads_match(branch, expected, addresses, step);
}

/// What `branch`'s registry reads of its overlay for row `n`.
fn registry_read(
    branch: &quil_hypergraph::ExecutionFork,
    phase: &str,
    n: u8,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    use quil_types::store::HypergraphStore;
    let store = OverlayHypergraphStore::new(branch.overlay.clone());
    let snapshot = store.capture_tree_snapshot().unwrap().unwrap();
    let shard = shard();
    snapshot
        .vertex_batch(
            phase,
            &shard,
            &shard.l2,
            &[address(n)],
            quil_types::store::VertexBatchRead::Registry { max_bytes },
        )
        .unwrap()
        .pop()
        .unwrap()
}

/// Every row `branch`'s CRDT holds for its registry is what the registry's
/// read of its overlay gives; the count held.
fn assert_held_rows_read(branch: &quil_hypergraph::ExecutionFork, rows: u8, step: usize) -> usize {
    let mut held = 0;
    for n in 0..rows {
        for phase in ["adds", "removes"] {
            let row = branch
                .crdt
                .branch_written_row(&branch.overlay, phase, &address(n), 1 << 20);
            if let Some(row) = row {
                assert_eq!(
                    row,
                    registry_read(branch, phase, n, 1 << 20),
                    "step {step}: {phase} row {n}"
                );
                held += 1;
            }
        }
    }
    held
}

/// A branch reads the kept rows as its snapshot holds them, and keeps what
/// it reads for the durable CRDT; its publication leaves the rows its
/// commit wrote answering, with no store read, for the next frame.
#[test]
fn a_branch_reads_the_kept_rows_and_publishes_its_own() {
    let db = RocksDb::open_in_memory().unwrap();
    let kept = forkable(&db, true);
    let plain = forkable(&db, false);
    for n in 0..8 {
        kept.add_vertex(&location(n), &[n; 40]).unwrap();
    }
    kept.commit(1).unwrap();
    // The adds rows are the commit's; rows 0..4's removes rows are filled.
    let half: Vec<_> = (0..4).map(address).collect();
    kept.get_vertex_data_batch(&PROVER_SHARD, &half).unwrap();
    let before = kept.committed_row_stats().unwrap();

    let ours = branch(&kept);
    let theirs = branch(&plain);
    assert_branch_reads(&ours.crdt, &theirs.crdt, 8, 0);
    let read = kept.committed_row_stats().unwrap();
    assert!(read.hits > before.hits, "{read:?}");
    // Rows 4..8's removes rows were read from the branch's snapshot, and kept
    // for every reader of that state: a second pass reads no store.
    assert!(read.fills > before.fills, "{read:?}");
    assert_branch_reads(&ours.crdt, &theirs.crdt, 8, 1);
    assert_eq!(kept.committed_row_stats().unwrap().misses, read.misses);
    // The durable CRDT reads them too.
    assert_reads_match(&kept, &plain, 8, 2);
    assert_eq!(kept.committed_row_stats().unwrap().misses, read.misses);

    // The branch's frame rewrites some rows and removes one; its own reads
    // then see its writes, which the durable CRDT does not.
    for n in 0..3 {
        ours.crdt.add_vertex(&location(n), b"branch").unwrap();
        theirs.crdt.add_vertex(&location(n), b"branch").unwrap();
    }
    ours.crdt.remove_vertex(&location(5)).unwrap();
    theirs.crdt.remove_vertex(&location(5)).unwrap();
    ours.crdt.commit(2).unwrap();
    theirs.crdt.commit(2).unwrap();
    assert_branch_reads(&ours.crdt, &theirs.crdt, 8, 3);
    assert_reads_match(&kept, &plain, 8, 4);
    assert_eq!(
        kept.get_vertex_data_checked(&location(0)).unwrap(),
        Some(vec![0; 40])
    );

    publish(&db, &kept, &ours).unwrap();
    theirs.overlay.close();
    let published = kept.committed_row_stats().unwrap();
    // Rows 0..3's adds rows and row 5's removes row.
    assert_eq!(published.committed - read.committed, 4, "{published:?}");
    assert_eq!(published.published - read.published, 1, "{published:?}");
    assert_reads_match(&kept, &plain, 8, 5);
    assert_eq!(
        kept.get_vertex_data_checked(&location(0)).unwrap(),
        Some(b"branch".to_vec())
    );
    assert_eq!(kept.get_vertex_data_checked(&location(5)).unwrap(), None);
    let after = kept.committed_row_stats().unwrap();
    assert_eq!(after.misses, published.misses, "{after:?}");
    assert_eq!(after.mismatches, 0);

    // The next frame's branch answers from the rows the publication gave.
    let next = branch(&kept);
    let expected = branch(&plain);
    assert_branch_reads(&next.crdt, &expected.crdt, 8, 6);
    assert_eq!(kept.committed_row_stats().unwrap().misses, after.misses);
    next.overlay.close();
    expected.overlay.close();
}

/// A private execution reading while another branch publishes neither drops
/// the kept rows nor reads the publication's: the next frame finds every row
/// the publication left untouched, and its own, with no store read.
#[test]
fn a_private_execution_reading_during_a_publication_drops_no_row() {
    const ROWS: u8 = 32;
    let db = RocksDb::open_in_memory().unwrap();
    let kept = forkable(&db, true);
    let plain = forkable(&db, false);
    for n in 0..ROWS {
        kept.add_vertex(&location(n), &[n; 40]).unwrap();
    }
    kept.commit(1).unwrap();
    assert_reads_match(&kept, &plain, ROWS, 0);

    for frame in 2..6u64 {
        let (ours, private) = (branch(&kept), branch(&kept));
        let expected = branch(&plain);
        ours.crdt
            .add_vertex(&location(frame as u8), &[0xf0 | frame as u8; 40])
            .unwrap();
        ours.crdt.commit(frame).unwrap();
        publish_while(&db, &kept, &ours, || {
            assert_branch_reads(&private.crdt, &expected.crdt, ROWS, frame as usize);
            // A reader of the canonical store, as an RPC is.
            kept.get_vertex_data_checked(&location(0)).unwrap();
        })
        .unwrap();
        assert_branch_reads(&private.crdt, &expected.crdt, ROWS, frame as usize);
        private.overlay.close();
        expected.overlay.close();

        let published = kept.committed_row_stats().unwrap();
        let (next, expected) = (branch(&kept), branch(&plain));
        assert_branch_reads(&next.crdt, &expected.crdt, ROWS, 10 + frame as usize);
        let after = kept.committed_row_stats().unwrap();
        assert_eq!(
            after.misses - published.misses,
            0,
            "PUBLICATION-WINDOW: rows read from the store after frame {frame}: {after:?}"
        );
        assert_eq!(after.mismatches, 0);
        next.overlay.close();
        expected.overlay.close();
    }
}

#[test]
fn proposal_child_reuses_only_rows_untouched_by_its_ancestors() {
    use quil_forest::OverlayMutation;
    let db = RocksDb::open_in_memory().unwrap();
    let kept = forkable(&db, true);
    let plain = forkable(&db, false);
    for n in 0..16 {
        kept.add_vertex(&location(n), &[n; 32]).unwrap();
    }
    kept.commit(1).unwrap();
    assert_reads_match(&kept, &plain, 16, 0);
    let parent = branch(&kept);
    let reference = branch(&plain);
    let key = |n| newest_version_key(&db, "adds", n).unwrap();
    for p in [&parent, &reference] {
        p.crdt.add_vertex(&location(0), b"parent").unwrap();
        p.crdt.commit(2).unwrap();
        p.overlay.apply(&[OverlayMutation::Delete(key(1))]).unwrap();
    }
    let child = branch(&parent.crdt);
    let expected = branch(&reference.crdt);
    let batch: Vec<_> = (0..16).map(address).collect();
    let before = kept.committed_row_stats().unwrap();
    let actual = child
        .crdt
        .get_vertex_data_batch(&PROVER_SHARD, &batch)
        .unwrap();
    assert_eq!(
        actual,
        expected
            .crdt
            .get_vertex_data_batch(&PROVER_SHARD, &batch)
            .unwrap()
    );
    let after = kept.committed_row_stats().unwrap();
    eprintln!(
        "inherited trial: {} hits for 14 untouched vertices",
        after.hits - before.hits
    );
    // And the removal rows of the two vertices the parent wrote: it touched
    // their added rows only.
    assert_eq!(after.hits - before.hits, 30);
    assert_eq!(after.misses, before.misses);
    assert_eq!(
        child.crdt.get_vertex_data_checked(&location(0)).unwrap(),
        Some(b"parent".to_vec())
    );
    assert_branch_reads(&child.crdt, &expected.crdt, 16, 1);
    // Nothing vouches for the rows of a parent holding a write no commit
    // made: each such read is counted.
    assert!(kept.committed_row_stats().unwrap().bypassed > after.bypassed);

    // After a child write even the untouched rows go through the overlay.
    for c in [&child, &expected] {
        c.overlay
            .apply(&[OverlayMutation::Put(key(2), b"child".to_vec())])
            .unwrap();
    }
    let before = kept.committed_row_stats().unwrap();
    assert_branch_reads(&child.crdt, &expected.crdt, 16, 2);
    assert_eq!(kept.committed_row_stats().unwrap().hits, before.hits);
    let grandchild = branch(&child.crdt);
    let expected_grandchild = branch(&expected.crdt);
    assert_branch_reads(&grandchild.crdt, &expected_grandchild.crdt, 16, 3);
    assert!(kept.committed_row_stats().unwrap().hits > before.hits);

    // No partial index is trusted when a range might hide another row.
    for c in [&child, &expected] {
        c.overlay
            .apply(&[OverlayMutation::DeleteRange(key(3), key(5))])
            .unwrap();
    }
    let ranged = branch(&child.crdt);
    let ranged_expected = branch(&expected.crdt);
    let before = kept.committed_row_stats().unwrap();
    assert_branch_reads(&ranged.crdt, &ranged_expected.crdt, 16, 4);
    assert_eq!(kept.committed_row_stats().unwrap().hits, before.hits);

    // A watched point with an unknown layout cannot be safely excluded.
    let mut unknown = key(6);
    unknown.pop();
    parent
        .overlay
        .apply(&[OverlayMutation::Delete(unknown)])
        .unwrap();
    let unclassified = branch(&parent.crdt);
    let before = kept.committed_row_stats().unwrap();
    unclassified
        .crdt
        .get_vertex_data_checked(&location(9))
        .unwrap();
    assert_eq!(kept.committed_row_stats().unwrap().hits, before.hits);
    assert_eq!(kept.committed_row_stats().unwrap().mismatches, 0);
    assert_reads_match(&kept, &plain, 16, 5);
}

/// A branch that commits twice, its second commit rewriting a row its first
/// staged: it reads its own writes, never the rows, from its first commit
/// on; its registry reads the rewritten row; and its publication gives the
/// rows each row one commit wrote and drops the rewritten one, whose newest
/// version only the store then answers for.
#[test]
fn a_branch_committing_twice_publishes_only_rows_written_once() {
    let db = RocksDb::open_in_memory().unwrap();
    let kept = forkable(&db, true);
    let plain = forkable(&db, false);
    for n in 0..4 {
        kept.add_vertex(&location(n), &[n; 40]).unwrap();
    }
    kept.commit(1).unwrap();
    assert_reads_match(&kept, &plain, 4, 0);

    let ours = branch(&kept);
    let theirs = branch(&plain);
    let both = |write: &dyn Fn(&HypergraphCrdt)| {
        write(&ours.crdt);
        write(&theirs.crdt);
    };
    assert_branch_reads(&ours.crdt, &theirs.crdt, 4, 1);
    both(&|crdt| {
        crdt.add_vertex(&location(0), b"first").unwrap();
        crdt.add_vertex(&location(1), b"first").unwrap();
        crdt.commit(2).unwrap();
    });
    let before = kept.committed_row_stats().unwrap();
    assert_branch_reads(&ours.crdt, &theirs.crdt, 4, 2);
    // From its first commit on, every read is of its overlay.
    let read = kept.committed_row_stats().unwrap();
    assert_eq!((read.hits, read.misses), (before.hits, before.misses));
    both(&|crdt| {
        crdt.add_vertex(&location(1), b"second").unwrap();
        crdt.add_vertex(&location(2), b"second").unwrap();
        crdt.commit(3).unwrap();
    });
    assert_branch_reads(&ours.crdt, &theirs.crdt, 4, 3);
    assert_eq!(
        ours.crdt.get_vertex_data_checked(&location(1)).unwrap(),
        Some(b"second".to_vec())
    );
    // Rows 0 and 2 are held for the registry; row 1, staged twice, is read.
    assert_eq!(assert_held_rows_read(&ours, 4, 4), 2);
    assert_eq!(
        ours.crdt
            .branch_written_row(&ours.overlay, "adds", &address(1), 1 << 20),
        None
    );

    publish(&db, &kept, &ours).unwrap();
    theirs.overlay.close();
    let published = kept.committed_row_stats().unwrap();
    assert_eq!(published.published - read.published, 1, "{published:?}");
    assert_eq!(published.committed - read.committed, 2, "{published:?}");
    assert_reads_match(&kept, &plain, 4, 5);
    assert_eq!(
        kept.get_vertex_data_checked(&location(1)).unwrap(),
        Some(b"second".to_vec())
    );
    let after = kept.committed_row_stats().unwrap();
    assert_eq!(after.mismatches, 0);

    // The next branch answers each row from the rows, the dropped one as
    // the reads above refilled it.
    let next = branch(&kept);
    let expected = branch(&plain);
    assert_branch_reads(&next.crdt, &expected.crdt, 4, 6);
    assert_eq!(kept.committed_row_stats().unwrap().misses, after.misses);
    next.overlay.close();
    expected.overlay.close();
}

/// A branch reads its snapshot, never the rows, once the store's watched
/// state moved past its view; and a branch holding a watched write its
/// commits did not make gives its publication no rows.
#[test]
fn a_branch_keeps_to_its_own_view() {
    let db = RocksDb::open_in_memory().unwrap();
    let kept = forkable(&db, true);
    let plain = forkable(&db, false);
    for n in 0..4 {
        kept.add_vertex(&location(n), &[n; 40]).unwrap();
    }
    kept.commit(1).unwrap();
    assert_reads_match(&kept, &plain, 4, 0);

    // Another writer after the capture: the rows follow the store, the
    // branch its snapshot.
    let ours = branch(&kept);
    let theirs = branch(&plain);
    let key = newest_version_key(&db, "adds", 1).unwrap();
    db.inner().put(key, b"theirs").unwrap();
    let before = kept.committed_row_stats().unwrap();
    assert_branch_reads(&ours.crdt, &theirs.crdt, 4, 1);
    assert_eq!(
        ours.crdt.get_vertex_data_checked(&location(1)).unwrap(),
        Some(vec![1; 40])
    );
    assert_eq!(kept.committed_row_stats().unwrap().hits, before.hits);
    assert_reads_match(&kept, &plain, 4, 2);
    // Its publication is refused, as the store moved under it.
    assert!(publish(&db, &kept, &ours).is_err());
    theirs.overlay.close();
    assert_reads_match(&kept, &plain, 4, 3);

    // A watched row written into the overlay by no commit of its CRDT.
    assert_reads_match(&kept, &plain, 4, 4);
    let ours = branch(&kept);
    let foreign = newest_version_key(&db, "adds", 2).unwrap();
    ours.overlay
        .apply(&[quil_forest::OverlayMutation::Put(
            foreign,
            b"foreign".to_vec(),
        )])
        .unwrap();
    ours.crdt.add_vertex(&location(3), b"branch").unwrap();
    ours.crdt.commit(2).unwrap();
    let before = kept.committed_row_stats().unwrap();
    publish(&db, &kept, &ours).unwrap();
    assert_reads_match(&kept, &plain, 4, 5);
    assert_eq!(
        kept.get_vertex_data_checked(&location(2)).unwrap(),
        Some(b"foreign".to_vec())
    );
    let after = kept.committed_row_stats().unwrap();
    assert_eq!(after.committed, before.committed, "{after:?}");
    assert!(after.cleared > before.cleared, "{after:?}");
    assert_eq!(after.unpublished - before.unpublished, 1, "{after:?}");
    assert_eq!(after.published, before.published, "{after:?}");
}

/// A branch's registry takes the rows its CRDT's commits staged, as a read
/// of its overlay gives them, and reads the overlay for every row those
/// commits may not hold as it does.
#[test]
fn a_branch_registry_takes_the_rows_its_commits_staged() {
    let db = RocksDb::open_in_memory().unwrap();
    let kept = forkable(&db, true);
    let plain = forkable(&db, false);
    for n in 0..6 {
        kept.add_vertex(&location(n), &[n; 40]).unwrap();
    }
    kept.commit(1).unwrap();

    let ours = branch(&kept);
    let held = |overlay: &quil_forest::ExecutionOverlay, phase, n, max_bytes| {
        ours.crdt
            .branch_written_row(overlay, phase, &address(n), max_bytes)
    };
    assert_eq!(assert_held_rows_read(&ours, 6, 0), 0);
    for n in 0..3 {
        ours.crdt.add_vertex(&location(n), b"branch").unwrap();
    }
    ours.crdt.remove_vertex(&location(4)).unwrap();
    ours.crdt.commit(2).unwrap();
    // Rows 0..3's adds rows and row 4's removes row.
    assert_eq!(assert_held_rows_read(&ours, 6, 1), 4);
    assert_eq!(
        held(&ours.overlay, "adds", 0, 1 << 20),
        Some(Some(b"branch".to_vec()))
    );
    // A row no commit staged, one over the read's bound less its key, or
    // one asked of another overlay is read.
    assert_eq!(held(&ours.overlay, "adds", 5, 1 << 20), None);
    assert_eq!(
        held(&ours.overlay, "adds", 0, 64 + 6),
        Some(Some(b"branch".to_vec()))
    );
    assert_eq!(held(&ours.overlay, "adds", 0, 64 + 5), None);
    let other = branch(&plain);
    assert_eq!(held(&other.overlay, "adds", 0, 1 << 20), None);
    other.overlay.close();
    // The durable CRDT holds no branch's rows.
    assert_eq!(
        kept.branch_written_row(&ours.overlay, "adds", &address(0), 1 << 20),
        None
    );

    // A row a second commit staged again is read; the others still held.
    ours.crdt.add_vertex(&location(1), b"again").unwrap();
    ours.crdt.commit(3).unwrap();
    assert_eq!(held(&ours.overlay, "adds", 1, 1 << 20), None);
    assert_eq!(assert_held_rows_read(&ours, 6, 2), 3);

    // A watched write no commit of the CRDT made: every row is read.
    let foreign = newest_version_key(&db, "adds", 5).unwrap();
    ours.overlay
        .apply(&[quil_forest::OverlayMutation::Put(
            foreign,
            b"foreign".to_vec(),
        )])
        .unwrap();
    assert_eq!(assert_held_rows_read(&ours, 6, 3), 0);
    ours.overlay.close();
}

/// Frames executed in place or on branches, published or abandoned, with
/// other writers between and within them, in the store and in branches.
/// After each, the durable CRDT and every branch read exactly what their
/// views hold.
#[test]
fn kept_rows_read_as_the_store_does_through_branches() {
    const ROWS: u8 = 32;
    let db = RocksDb::open_in_memory().unwrap();
    let kept = forkable(&db, true);
    let plain = forkable(&db, false);
    let mut choices = Choices(0x2545_f491_4f6c_dd1d);
    let mut published = 0;
    let mut held = 0;
    for frame in 1..=60u64 {
        let on_branch = choices.next(4) != 0;
        let ours = on_branch.then(|| branch(&kept));
        let theirs = on_branch.then(|| branch(&plain));
        let executing = ours.as_ref().map_or(&kept, |fork| &*fork.crdt);
        if let (Some(ours), Some(theirs)) = (&ours, &theirs) {
            assert_branch_reads(&ours.crdt, &theirs.crdt, ROWS, frame as usize);
        }
        for _ in 0..choices.next(10) + 1 {
            let n = choices.next(u64::from(ROWS)) as u8;
            let blob = [frame as u8, n, choices.next(256) as u8];
            let apply = |crdt: &HypergraphCrdt, choice| match choice {
                0 => crdt.remove_vertex(&location(n)).unwrap(),
                1 => crdt.add_vertex(&location(n), &[]).unwrap(),
                _ => crdt.add_vertex(&location(n), &blob).unwrap(),
            };
            let choice = choices.next(5);
            apply(executing, choice);
            if let Some(theirs) = &theirs {
                apply(&theirs.crdt, choice);
            }
        }
        // Sometimes another writer lands in the store, or in the branch.
        match choices.next(6) {
            0 => write_as_another(&db, &mut choices, ROWS, frame),
            1 => {
                if let (Some(ours), Some(theirs)) = (&ours, &theirs) {
                    let n = choices.next(u64::from(ROWS)) as u8;
                    if let Some(key) = newest_version_key(&db, "adds", n) {
                        let write = [quil_forest::OverlayMutation::Put(key, b"inside".to_vec())];
                        ours.overlay.apply(&write).unwrap();
                        theirs.overlay.apply(&write).unwrap();
                    }
                }
            }
            _ => {}
        }
        executing.commit(frame).unwrap();
        if let (Some(ours), Some(theirs)) = (&ours, &theirs) {
            theirs.crdt.commit(frame).unwrap();
            // Sometimes a key the commit just wrote is written again.
            if choices.next(4) == 0 {
                let written = ours
                    .overlay
                    .written_keys_under(&crate::encoding::prover_registry_key_prefixes())
                    .unwrap_or_default();
                if let Some(key) = written.get(choices.next(written.len().max(1) as u64) as usize) {
                    let write = [quil_forest::OverlayMutation::Put(
                        key.clone(),
                        b"after".to_vec(),
                    )];
                    ours.overlay.apply(&write).unwrap();
                    theirs.overlay.apply(&write).unwrap();
                }
            }
            assert_branch_reads(&ours.crdt, &theirs.crdt, ROWS, frame as usize);
            held += assert_held_rows_read(ours, ROWS, frame as usize);
            // A fifth of the branches are abandoned.
            if choices.next(5) != 0 && publish(&db, &kept, ours).is_ok() {
                published += 1;
            } else {
                ours.overlay.close();
            }
            theirs.overlay.close();
        }
        assert_reads_match(&kept, &plain, ROWS, frame as usize);
        let stats = kept.committed_row_stats().unwrap();
        assert_eq!(stats.mismatches, 0, "frame {frame}: {stats:?}");
    }
    let stats = kept.committed_row_stats().unwrap();
    assert!(published > 20, "{published} published");
    assert!(held > 50, "{held} rows held for registries");
    assert!(stats.hits > stats.misses, "{stats:?}");
}

/// A frame executed over unpublished ones reads every row they wrote, and
/// every row they did not, without the store, whichever of them wrote it.
#[test]
fn a_descendant_reads_its_ancestors_rows_without_the_store() {
    const ROWS: u8 = 12;
    let db = RocksDb::open_in_memory().unwrap();
    let kept = forkable(&db, true);
    let plain = forkable(&db, false);
    for n in 0..ROWS {
        kept.add_vertex(&location(n), &[n; 40]).unwrap();
    }
    kept.commit(1).unwrap();
    assert_reads_match(&kept, &plain, ROWS, 0);
    let mut ours = vec![branch(&kept)];
    let mut theirs = vec![branch(&plain)];
    for generation in 1..=4u8 {
        for fork in [ours.last().unwrap(), theirs.last().unwrap()] {
            // Row 0 is written by every frame, the others by one, and one is
            // removed by each.
            for n in [0, generation] {
                fork.crdt
                    .add_vertex(&location(n), &[0xA0 | generation, n])
                    .unwrap();
            }
            fork.crdt.remove_vertex(&location(4 + generation)).unwrap();
            fork.crdt.commit(u64::from(generation) + 1).unwrap();
        }
        let child = branch(&ours.last().unwrap().crdt);
        let expected = branch(&theirs.last().unwrap().crdt);
        let batch: Vec<_> = (0..ROWS).map(address).collect();
        let before = kept.committed_row_stats().unwrap();
        child
            .crdt
            .get_vertex_data_batch(&PROVER_SHARD, &batch)
            .unwrap();
        let after = kept.committed_row_stats().unwrap();
        // A removal row each, and an added row each not removed.
        assert_eq!(
            after.hits - before.hits,
            u64::from(2 * ROWS - generation),
            "rows_not_answered_over_generation_{generation}"
        );
        assert_branch_reads(&child.crdt, &expected.crdt, ROWS, usize::from(generation));
        let after = kept.committed_row_stats().unwrap();
        assert_eq!((after.misses, after.mismatches), (before.misses, 0));
        ours.push(child);
        theirs.push(expected);
    }
    for fork in ours.iter().chain(&theirs).rev() {
        fork.overlay.close();
    }
    assert!(ours[4].crdt.get_vertex_data_checked(&location(0)).is_err());
}

/// Chains of unpublished frames, some committing twice and some holding
/// writes no commit made, while the store moves on beneath them: each
/// descendant reads what its view holds, before and after its own writes.
#[test]
fn descendants_read_as_their_overlays_do_whoever_writes() {
    const ROWS: u8 = 24;
    let db = RocksDb::open_in_memory().unwrap();
    let kept = forkable(&db, true);
    let plain = forkable(&db, false);
    for n in 0..ROWS {
        kept.add_vertex(&location(n), &[n; 40]).unwrap();
    }
    kept.commit(1).unwrap();
    let mut choices = Choices(0x9e37_79b9_7f4a_7c15);
    for step in 0..40usize {
        let mut ours = vec![branch(&kept)];
        let mut theirs = vec![branch(&plain)];
        for generation in 0..4u64 {
            let (child, expected) = (ours.last().unwrap(), theirs.last().unwrap());
            assert_branch_reads(&child.crdt, &expected.crdt, ROWS, step);
            let version = 2 + step as u64 + generation;
            for commit in 0..1 + u64::from(choices.next(4) == 0) {
                for _ in 0..choices.next(8) + 1 {
                    let n = choices.next(u64::from(ROWS)) as u8;
                    let choice = choices.next(6);
                    let blob = [step as u8, generation as u8, commit as u8, n];
                    for fork in [child, expected] {
                        match choice {
                            0 => fork.crdt.remove_vertex(&location(n)).unwrap(),
                            1 => fork.crdt.add_vertex(&location(n), &[]).unwrap(),
                            _ => fork.crdt.add_vertex(&location(n), &blob).unwrap(),
                        }
                    }
                }
                for fork in [child, expected] {
                    fork.crdt.commit(version).unwrap();
                }
                assert_branch_reads(&child.crdt, &expected.crdt, ROWS, step);
            }
            if choices.next(4) == 0 {
                let written = child
                    .overlay
                    .written_keys_under(&crate::encoding::prover_registry_key_prefixes())
                    .unwrap();
                let key = written[choices.next(written.len() as u64) as usize].clone();
                let write = [if choices.next(2) == 0 {
                    quil_forest::OverlayMutation::Put(key, b"foreign".to_vec())
                } else {
                    quil_forest::OverlayMutation::Delete(key)
                }];
                child.overlay.apply(&write).unwrap();
                expected.overlay.apply(&write).unwrap();
            }
            if choices.next(3) == 0 {
                write_as_another(&db, &mut choices, ROWS, version);
            }
            let next = (branch(&child.crdt), branch(&expected.crdt));
            ours.push(next.0);
            theirs.push(next.1);
        }
        assert_branch_reads(
            &ours.last().unwrap().crdt,
            &theirs.last().unwrap().crdt,
            ROWS,
            step,
        );
        for fork in ours.iter().chain(&theirs).rev() {
            fork.overlay.close();
        }
        assert_eq!(kept.committed_row_stats().unwrap().mismatches, 0);
    }
}
