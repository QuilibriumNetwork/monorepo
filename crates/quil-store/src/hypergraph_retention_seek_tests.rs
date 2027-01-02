//! A retention pass steps over none of the rows earlier passes deleted while
//! it holds the commit lock: until a compaction drops them a seek reads every
//! one, and no budget ends a seek. Counted by RocksDB, not timed.
use super::*;
use quil_hypergraph::{HypergraphCrdt, Location, RetentionPass, RetentionPolicy, RetentionStep};

const GLOBAL: [u8; 32] = [0xff; 32];
const FRAMES: u64 = 60;

/// A store without compactions whose eight GLOBAL vertices are rewritten at
/// each of [`FRAMES`] frames.
fn rewritten_store() -> (tempfile::TempDir, Arc<HypergraphCrdt>) {
    let dir = tempfile::tempdir().unwrap();
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    options.set_disable_auto_compactions(true);
    let db = quil_forest::CoordinatedDb::new(rocksdb::DB::open(&options, dir.path()).unwrap());
    let crdt = Arc::new(HypergraphCrdt::new(
        Arc::new(RocksHypergraphStore::new(db.clone())),
        Arc::new(quil_tries::ShaInclusionProver),
    ));
    crdt.set_forest(quil_forest::Forest::with_namespace(db, FOREST_NAMESPACE));
    crdt.set_unified_tree(true);
    for frame in 1..=FRAMES {
        for vertex in 1..=8u8 {
            let location = Location {
                app_address: GLOBAL,
                data_address: [vertex; 32],
            };
            crdt.add_vertex(&location, format!("value {frame}").as_bytes())
                .unwrap();
        }
        crdt.commit(frame).unwrap();
    }
    (dir, crdt)
}

/// Keep three frames and delete nothing else; a test adds its own budget.
fn policy() -> RetentionPolicy {
    RetentionPolicy {
        retain_frames: 3,
        max_node_deletes: Some(0),
        max_blob_deletes: 0,
        max_value_deletes: None,
        ..RetentionPolicy::for_archive(true)
    }
}

/// The deleted rows this thread's iterators stepped over so far.
fn deleted_rows_crossed() -> u64 {
    use rocksdb::perf::{PerfContext, PerfMetric};
    PerfContext::default().metric(PerfMetric::InternalDeleteSkippedCount)
}

/// Run six passes under `policy`. Each pass spends its budget, `deleted`, and
/// under the lock crosses no deleted row but those of the root index, which a
/// live replan reads whole.
fn later_passes_cross_no_deleted_row(
    policy: RetentionPolicy,
    deleted: impl Fn(&RetentionPass) -> usize,
) {
    let (_dir, crdt) = rewritten_store();
    let (mut roots, mut before) = (0usize, 0usize);
    for number in 1..=6 {
        let mut scanned = None;
        let pass = crdt
            .prune_retaining_policy(&policy, &mut |step| {
                // The scans are done; the holds of the lock follow.
                if matches!(step, RetentionStep::Scanned { .. }) {
                    scanned = Some(deleted_rows_crossed());
                }
            })
            .unwrap();
        let crossed = deleted_rows_crossed() - scanned.unwrap();
        let index_rows = (roots * pass.replans) as u64;
        assert!(
            crossed <= index_rows,
            "a pass crossed deleted rows under the commit lock: pass {number} crossed {crossed}, \
             {index_rows} of them the root index's; earlier passes deleted {before} rows"
        );
        assert!(deleted(&pass) > 0, "pass {number} found nothing to delete");
        before += deleted(&pass);
        roots += pass.roots;
    }
    assert!(before > roots, "{before} rows deleted, {roots} roots");
}

#[test]
fn a_node_pass_starts_past_the_stale_records_deleted_before() {
    let policy = RetentionPolicy {
        max_node_deletes: Some(40),
        ..policy()
    };
    later_passes_cross_no_deleted_row(policy, |pass| pass.nodes);
}

#[test]
fn a_leaf_value_pass_starts_past_the_versions_deleted_before() {
    let policy = RetentionPolicy {
        max_value_deletes: Some(40),
        ..policy()
    };
    later_passes_cross_no_deleted_row(policy, |pass| pass.values);
}

#[test]
fn a_blob_pass_starts_past_the_versions_deleted_before() {
    let policy = RetentionPolicy {
        max_blob_deletes: 40,
        ..policy()
    };
    later_passes_cross_no_deleted_row(policy, |pass| pass.blobs);
}
