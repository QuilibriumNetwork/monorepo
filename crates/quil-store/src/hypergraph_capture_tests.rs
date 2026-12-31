use super::*;
use quil_hypergraph::{ExecutionFork, ExecutionForkLimits, HypergraphCrdt, Location, Mutation};
use quil_types::store::{HypergraphStore, RecordMutation};
use std::sync::atomic::{AtomicUsize, Ordering};

const APP: [u8; 32] = [7; 32];

fn limits() -> ExecutionForkLimits {
    ExecutionForkLimits {
        overlay: quil_forest::OverlayLimits {
            max_delta_bytes: 16 << 20,
            max_delta_entries: 100_000,
            max_record_bytes: 2 << 20,
            max_read_bytes: 128 << 20,
            max_read_operations: 100_000,
            max_cursors: 32,
        },
        max_metadata_entries: 10_000,
        max_metadata_bytes: 4 << 20,
    }
}

fn record_store(overlay: Arc<quil_forest::ExecutionOverlay>) -> Result<Arc<dyn HypergraphStore>> {
    Ok(Arc::new(OverlayHypergraphStore::new(overlay)))
}

fn capture(crdt: &HypergraphCrdt) -> ExecutionFork {
    crdt.lock_execution_capture()
        .unwrap()
        .fork(limits(), record_store)
        .unwrap()
}

fn location(n: u8) -> Location {
    Location {
        app_address: APP,
        data_address: [n; 32],
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    db: quil_forest::CoordinatedDb,
    store: Arc<RocksHypergraphStore>,
    crdt: Arc<HypergraphCrdt>,
}

impl Fixture {
    fn new(unified: bool, initialize: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = quil_forest::CoordinatedDb::new(rocksdb::DB::open_default(dir.path()).unwrap());
        let store = Arc::new(RocksHypergraphStore::new(db.clone()));
        let crdt = Arc::new(HypergraphCrdt::new(
            store.clone(),
            Arc::new(quil_tries::ShaInclusionProver),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.clone(),
            FOREST_NAMESPACE,
        ));
        crdt.set_unified_tree(unified);
        crdt.set_app_shard_prefixes(APP, vec![vec![]]);
        if initialize {
            crdt.warm_sizes(&[APP]).unwrap();
        }
        Self {
            _dir: dir,
            db,
            store,
            crdt,
        }
    }

    fn seed(&self) {
        self.crdt.add_vertex(&location(1), b"one").unwrap();
        self.crdt.add_vertex(&location(128), b"other").unwrap();
        self.crdt.add_hyperedge(&location(3), b"edge").unwrap();
        self.crdt
            .add_vertex(
                &Location {
                    app_address: [255; 32],
                    data_address: [4; 32],
                },
                b"registry",
            )
            .unwrap();
        self.crdt
            .commit_with_global_cursor(1, &crate::encoding::global_materialized_cursor_key())
            .unwrap();
        let root = self
            .crdt
            .current_forest_phase_root(&[255; 32], 0)
            .unwrap()
            .to_vec();
        self.crdt.record_prover_root(1, root.clone());
        self.crdt.publish_snapshot_capturing(root, 1).unwrap();
        self.crdt
            .set_covered_prefix(&quil_tries::get_full_path(&APP))
            .unwrap();
    }
}

/// The metadata a GLOBAL node lets a branch add.
fn node_limits() -> ExecutionForkLimits {
    let mut limits = limits();
    limits.overlay.max_read_operations = 10_000_000;
    limits.max_metadata_entries = 100_000;
    limits.max_metadata_bytes = 64 << 20;
    limits
}

fn node_capture(crdt: &HypergraphCrdt) -> Result<ExecutionFork> {
    crdt.lock_execution_capture()?
        .fork(node_limits(), record_store)
}

/// Application `n` of those [`deploy`] writes.
fn deployed(n: u32) -> Location {
    let mut app_address = [0x11; 32];
    // The first byte spreads them over the GLOBAL trees.
    app_address[0] = n as u8 & 0x7f;
    app_address[1..5].copy_from_slice(&n.to_be_bytes());
    Location {
        app_address,
        data_address: [1; 32],
    }
}

/// Commit `applications`, of one vertex each, as `frame`.
fn deploy(crdt: &HypergraphCrdt, applications: std::ops::Range<u32>, frame: u64) {
    for n in applications {
        crdt.add_vertex(&deployed(n), b"deployed").unwrap();
    }
    crdt.commit_with_global_cursor(frame, &crate::encoding::global_materialized_cursor_key())
        .unwrap();
}

/// Applications only ever add up. A state holding more of them than a branch
/// may add is captured, executed on and captured again.
#[test]
fn a_state_of_more_applications_than_a_branch_may_add_is_captured() {
    const LIVE: u32 = 12_000;
    let fixture = Fixture::new(true, true);
    deploy(&fixture.crdt, 0..LIVE, 1);
    let branch = node_capture(&fixture.crdt)
        .unwrap_or_else(|error| panic!("CAPTURE-LIVE: a held state was refused: {error}"));
    assert_eq!(branch.crdt.total_size(), fixture.crdt.total_size());
    deploy(&branch.crdt, LIVE..LIVE + 10, 2);
    let child = node_capture(&branch.crdt)
        .unwrap_or_else(|error| panic!("CAPTURE-LIVE: a branch over it was refused: {error}"));
    for n in [0, LIVE - 1, LIVE + 9] {
        assert_eq!(
            child.crdt.get_vertex_data_checked(&deployed(n)).unwrap(),
            Some(b"deployed".to_vec())
        );
    }
    branch.overlay.close();
    child.overlay.close();
}

/// What a branch is charged for is its own work: the same frame costs the same
/// over three applications and over five hundred.
#[test]
fn a_branch_is_charged_for_its_changes_and_not_for_what_lives() {
    let charged = |live: u32| {
        let fixture = Fixture::new(true, true);
        deploy(&fixture.crdt, 0..live, 1);
        let branch = node_capture(&fixture.crdt).unwrap();
        assert_eq!(
            branch.metadata.entries, 1,
            "CAPTURE-CHARGE: only the coverage of a state no branch changed"
        );
        deploy(&branch.crdt, 100_000..100_010, 2);
        let usage = branch.crdt.execution_metadata_usage().unwrap();
        let child = node_capture(&branch.crdt).unwrap();
        assert_eq!(child.metadata, usage);
        assert_eq!(
            child.crdt.execution_metadata_usage().unwrap().entries,
            1,
            "CAPTURE-CHARGE: a child's own work starts at its capture"
        );
        usage
    };
    let few = charged(3);
    assert!(few.entries > 10 && few.bytes > 4096, "{few:?}");
    assert_eq!(charged(500), few, "CAPTURE-CHARGE: what lives is free");
}

/// A split of an application of many shards counts the shards it adds, not
/// the list it is written into, whose bytes it does allocate again.
#[test]
fn a_split_is_charged_for_the_shards_it_adds() {
    let fixture = Fixture::new(true, true);
    fixture.seed();
    let mut paths: Vec<Vec<u32>> = (0..1024).map(|n| vec![n / 32, n % 32]).collect();
    let bits = |paths: &[Vec<u32>]| {
        let bits = |path: &Vec<u32>| {
            let step = |step: &u32| {
                let step = *step;
                (0..6).map(move |bit| step >> (5 - bit) & 1 == 1)
            };
            path.iter().flat_map(step).collect()
        };
        paths.iter().map(bits).collect::<Vec<Vec<bool>>>()
    };
    fixture
        .crdt
        .refresh_app_shard_prefixes(APP, paths.clone())
        .unwrap();
    fixture.crdt.set_app_shard_bit_paths(APP, bits(&paths));
    fixture.crdt.rebucket_app(&APP).unwrap();
    let branch = capture(&fixture.crdt);
    let usage = || branch.crdt.execution_metadata_usage().unwrap();
    let mut before = usage();
    paths.remove(7);
    paths.extend([vec![0, 7, 0], vec![0, 7, 32]]);
    // The application, its list, and two shards.
    let mut charged = |what: &str| {
        let after = usage();
        assert_eq!(after.entries - before.entries, 4, "SPLIT-CHARGE: {what}");
        assert!(
            after.bytes - before.bytes > 1024 * std::mem::size_of::<Vec<u32>>(),
            "SPLIT-CHARGE: {what}: the list is new memory"
        );
        before = after;
    };
    assert!(branch.crdt.set_app_shard_prefixes(APP, paths.clone()));
    charged("prefixes");
    branch.crdt.set_app_shard_bit_paths(APP, bits(&paths));
    charged("bit paths");
    branch.overlay.close();
}

/// The first capture reads every tree head. A later one, and one of a branch,
/// reads those written since, so its cost follows a frame's work and not what
/// lives.
#[test]
fn a_capture_reads_only_the_heads_written_since_an_earlier_one() {
    let reads = |live: u32| {
        let fixture = Fixture::new(true, true);
        deploy(&fixture.crdt, 0..live, 1);
        let read = |crdt: &HypergraphCrdt| {
            let fork = node_capture(crdt).unwrap();
            let operations = fork.overlay.stats().read_operations;
            (fork, operations)
        };
        let first = read(&fixture.crdt).1;
        let unchanged = read(&fixture.crdt).1;
        deploy(&fixture.crdt, 100_000..100_010, 2);
        let (branch, changed) = read(&fixture.crdt);
        deploy(&branch.crdt, 200_000..200_010, 3);
        // A child's overlay also counts one read per row it inherits.
        let inherited = branch.overlay.stats().delta_entries as u64;
        let child = read(&branch.crdt).1 - inherited;
        (first, [unchanged, changed, child])
    };
    let (few_first, few) = reads(3);
    let (many_first, many) = reads(500);
    assert!(few_first < 500 && many_first >= 1_000, "{many_first}");
    assert_eq!(few[0], 0, "CAPTURE-READS: nothing was written");
    assert!(few[1] >= 20 && few[2] >= 20, "{few:?}");
    assert_eq!(many, few, "CAPTURE-READS: heads nothing wrote are not read");
}

/// A head another handle moved after a capture is refused by the next one, in
/// a state and in a branch of it, though the maps themselves did not change.
#[test]
fn a_head_moved_after_a_capture_is_refused_by_the_next() {
    const PHASE: quil_forest::Phase = quil_forest::Phase::VertexAdds;
    let fixture = Fixture::new(true, true);
    deploy(&fixture.crdt, 0..20, 1);
    let branch = node_capture(&fixture.crdt).unwrap();
    let app = deployed(7).app_address;
    for (crdt, forest, name) in [
        (
            &fixture.crdt,
            quil_forest::Forest::with_namespace(fixture.db.clone(), FOREST_NAMESPACE),
            "state",
        ),
        (
            &branch.crdt,
            quil_forest::Forest::on_overlay(branch.overlay.clone(), FOREST_NAMESPACE),
            "branch",
        ),
    ] {
        let phase = forest.read_head_version(&app, PHASE).unwrap().unwrap();
        let global = forest.read_global_head_version(app[0]).unwrap().unwrap();
        let refused = |what: &str| {
            let error = node_capture(crdt).err().map(|error| error.to_string());
            let error = error.unwrap_or_default();
            assert!(
                error.contains(&format!("capture {what} version mismatch")),
                "CAPTURE-MOVED: {what} head of the {name}: {error:?}"
            );
        };
        forest.write_head_version(&app, PHASE, phase + 1).unwrap();
        refused("phase");
        // Refused again: a refusal is no proof of the heads it read.
        refused("phase");
        forest.write_head_version(&app, PHASE, phase).unwrap();
        forest
            .write_global_head_version(app[0], global + 1)
            .unwrap();
        refused("global");
        forest.write_global_head_version(app[0], global).unwrap();
        node_capture(crdt).unwrap().overlay.close();
    }
}

fn size_of(crdt: &HypergraphCrdt, n: u32) -> Option<num_bigint::BigInt> {
    crdt.shard_metadata_for_address(&deployed(n).app_address)
        .map(|metadata| metadata.size)
}

/// Branches share the maps of their source. A write in the source, a branch
/// or its sibling is seen by none of the others, and an adoption installs the
/// branch's maps and leaves the sibling what it captured.
#[test]
fn branches_sharing_maps_stay_isolated_and_adoption_installs_the_branchs() {
    let fixture = Fixture::new(true, true);
    deploy(&fixture.crdt, 0..300, 1);
    let held = fixture.crdt.total_size();
    let branch = node_capture(&fixture.crdt).unwrap();
    let sibling = node_capture(&fixture.crdt).unwrap();
    let rewritten = b"rewritten to another length";
    branch.crdt.add_vertex(&deployed(5), rewritten).unwrap();
    deploy(&branch.crdt, 1_000..1_003, 2);
    deploy(&sibling.crdt, 2_000..2_001, 2);
    let roots = |crdt: &HypergraphCrdt| crdt.global_commitments_checked().unwrap();
    let (branch_roots, sibling_roots) = (roots(&branch.crdt), roots(&sibling.crdt));
    assert_ne!(branch_roots, sibling_roots);
    assert_eq!(fixture.crdt.total_size(), held, "CAPTURE-ISOLATED: source");
    for (crdt, own, name) in [
        (&fixture.crdt, [false, false], "source"),
        (&branch.crdt, [true, false], "branch"),
        (&sibling.crdt, [false, true], "sibling"),
    ] {
        for (n, present) in [(1_000, own[0]), (2_000, own[1])] {
            assert_eq!(
                size_of(crdt, n).is_some(),
                present,
                "CAPTURE-ISOLATED: {n} in {name}"
            );
        }
        assert_eq!(size_of(crdt, 5) == size_of(crdt, 6), !own[0], "{name}");
    }

    let branch_size = branch.crdt.total_size();
    {
        let capture = fixture.crdt.lock_execution_capture().unwrap();
        let mut adoption = capture
            .prepare_adoption(&branch.crdt, &branch.overlay, node_limits(), record_store)
            .unwrap();
        let plan = branch.overlay.prepare_commit().unwrap();
        let mut write = fixture.db.lock_writes().unwrap();
        plan.commit_locked(&mut write).unwrap();
        adoption.adopt();
    }
    assert_eq!(fixture.crdt.total_size(), branch_size, "CAPTURE-ADOPT");
    assert_eq!(roots(&fixture.crdt), branch_roots);
    assert_eq!(roots(&sibling.crdt), sibling_roots);
    // The source goes on: neither branch sees it, and it is no branch.
    deploy(&fixture.crdt, 3_000..3_002, 3);
    for (crdt, name) in [(&branch.crdt, "branch"), (&sibling.crdt, "sibling")] {
        assert_eq!(
            size_of(crdt, 3_000),
            None,
            "CAPTURE-ISOLATED: 3000 in {name}"
        );
    }
    assert_eq!(branch.crdt.total_size(), branch_size);
    let next = node_capture(&fixture.crdt).unwrap();
    assert_eq!(next.metadata.entries, 1);
    assert_eq!(next.crdt.total_size(), fixture.crdt.total_size());
    for fork in [&branch, &sibling, &next] {
        fork.overlay.close();
    }
}

#[derive(Clone, Default)]
struct Captures(Arc<std::sync::Mutex<Vec<String>>>);

impl tracing::Subscriber for Captures {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target().contains("execution_capture") && *metadata.level() == tracing::Level::INFO
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Fields(String);
        impl tracing::field::Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!("{}={value:?} ", field.name()));
            }
        }
        let mut fields = Fields(String::new());
        event.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// A state's captures say once that what it holds doubled, with how much and
/// for how many applications; its branches do not say it again.
#[test]
fn a_capture_reports_the_growth_of_what_is_held_once() {
    let fixture = Fixture::new(true, true);
    let captures = Captures::default();
    let lines = tracing::subscriber::with_default(captures.clone(), || {
        node_capture(&fixture.crdt).unwrap().overlay.close();
        deploy(&fixture.crdt, 0..1_500, 1);
        for _ in 0..2 {
            let branch = node_capture(&fixture.crdt).unwrap();
            node_capture(&branch.crdt).unwrap().overlay.close();
            branch.overlay.close();
        }
        std::mem::take(&mut *captures.0.lock().unwrap())
    });
    let grown: Vec<_> = lines
        .iter()
        .filter(|line| line.contains("applications=1500 "))
        .collect();
    assert_eq!(grown.len(), 1, "CAPTURE-LOG: {lines:?}");
    for field in ["entries=", " bytes=", "elapsed_ms=", "added_entries="] {
        assert!(grown[0].contains(field), "CAPTURE-LOG: {field} {lines:?}");
    }
}

struct Observer(AtomicUsize);
impl quil_types::store::LocalVertexCommitObserver for Observer {
    fn committed<'a>(&self, _: &mut dyn Iterator<Item = (&'a [u8], &'a [u8])>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn execution_capture_preserves_metadata_and_forks_selected_parent_state() {
    for unified in [false, true] {
        let fixture = Fixture::new(unified, true);
        fixture.seed();
        let source = &fixture.crdt;
        let observer = Arc::new(Observer(AtomicUsize::new(0)));
        source.set_local_vertex_observer(observer.clone());
        let sequence = fixture.db.latest_sequence_number();
        let (branch, sibling) = {
            let barrier = source.lock_execution_capture().unwrap();
            (
                barrier.fork(limits(), record_store).unwrap(),
                barrier.fork(limits(), record_store).unwrap(),
            )
        };
        assert_eq!(fixture.db.latest_sequence_number(), sequence);
        assert_eq!(branch.crdt.unified_tree(), unified);
        assert!(
            !branch.crdt.forest_is_persistent(),
            "a fork must not expose a writable primary database"
        );
        assert_eq!(
            branch.crdt.get_covered_prefix(),
            source.get_covered_prefix()
        );
        assert_eq!(
            branch.crdt.app_sub_shards(&APP),
            source.app_sub_shards(&APP)
        );
        assert_eq!(branch.crdt.total_size(), source.total_size());
        assert_eq!(
            branch.crdt.global_commitments(),
            source.global_commitments()
        );
        assert_eq!(branch.crdt.prover_root_at(1), source.prover_root_at(1));
        assert_eq!(branch.crdt.world_size_at(1), source.world_size_at(1));
        assert!(branch.crdt.known_snapshot_roots().is_empty());
        assert!(!source.known_snapshot_roots().is_empty());
        assert_eq!(
            branch.crdt.capture_committed_shard(&APP).unwrap().roots,
            source.capture_committed_shard(&APP).unwrap().roots
        );
        let before_size = branch.crdt.total_size();

        source
            .add_vertex(&location(1), b"new primary value")
            .unwrap();
        source
            .commit_with_global_cursor(2, &crate::encoding::global_materialized_cursor_key())
            .unwrap();
        source.record_prover_root(2, source.prover_root_at(1).unwrap());
        source.close_snapshots();
        source.prune_to_frame(2).unwrap();
        assert_eq!(observer.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            branch.crdt.get_vertex_data_checked(&location(1)).unwrap(),
            Some(b"one".to_vec())
        );
        assert_eq!(branch.crdt.total_size(), before_size);
        assert_eq!(branch.crdt.world_size_at(2), None);
        assert_ne!(source.total_size(), before_size);
        let sequence = fixture.db.latest_sequence_number();
        branch
            .crdt
            .add_vertex(&location(2), b"parent branch")
            .unwrap();
        branch
            .crdt
            .commit_with_global_cursor(2, &crate::encoding::global_materialized_cursor_key())
            .unwrap();
        let child = capture(&branch.crdt);
        let expected = child.crdt.capture_committed_shard(&APP).unwrap().roots;
        branch
            .crdt
            .add_vertex(&location(2), b"later parent")
            .unwrap();
        branch
            .crdt
            .commit_with_global_cursor(3, &crate::encoding::global_materialized_cursor_key())
            .unwrap();
        branch.overlay.close();
        assert_eq!(
            child.crdt.capture_committed_shard(&APP).unwrap().roots,
            expected
        );
        assert_eq!(
            child.crdt.get_vertex_data_checked(&location(2)).unwrap(),
            Some(b"parent branch".to_vec())
        );
        assert!(sibling
            .crdt
            .get_vertex_data_checked(&location(2))
            .unwrap()
            .is_none());
        child.crdt.add_vertex(&location(5), b"child only").unwrap();
        child
            .crdt
            .commit_with_global_cursor(3, &crate::encoding::global_materialized_cursor_key())
            .unwrap();
        assert!(source
            .get_vertex_data_checked(&location(5))
            .unwrap()
            .is_none());
        assert_eq!(
            observer.0.load(Ordering::SeqCst),
            1,
            "tentative commits must not notify a primary cache"
        );
        assert_eq!(fixture.db.latest_sequence_number(), sequence);
        child.overlay.close();
        sibling.overlay.close();
    }
}

#[test]
fn execution_capture_rejects_uninitialized_pending_and_partial_layout_state() {
    let fixture = Fixture::new(true, false);
    let source = &fixture.crdt;
    assert!(source
        .lock_execution_capture()
        .unwrap()
        .fork(limits(), record_store)
        .is_err());
    source.warm_sizes(&[APP]).unwrap();
    fixture.seed();
    source.add_vertex(&location(2), b"pending").unwrap();
    assert!(source
        .lock_execution_capture()
        .unwrap()
        .fork(limits(), record_store)
        .is_err());
    assert!(
        source.rebucket_app(&APP).is_err(),
        "pending size deltas must survive a rejected rebuild"
    );
    source
        .commit_with_global_cursor(2, &crate::encoding::global_materialized_cursor_key())
        .unwrap();
    let record = RecordMutation {
        key: b"capture/test".to_vec(),
        value: Some(vec![3]),
    };
    source
        .apply_mutations(&[Mutation::Record(&record)])
        .unwrap();
    assert!(source
        .lock_execution_capture()
        .unwrap()
        .fork(limits(), record_store)
        .is_err());
    source
        .commit_with_global_cursor(3, &crate::encoding::global_materialized_cursor_key())
        .unwrap();
    let before = source.total_size();
    assert!(source.set_app_shard_prefixes(APP, vec![vec![0], vec![128]]));
    assert!(source
        .lock_execution_capture()
        .unwrap()
        .fork(limits(), record_store)
        .is_err());
    source.rebucket_app(&APP).unwrap();
    assert_eq!(source.total_size(), before);
    let branch = capture(source);
    assert_eq!(
        branch.crdt.app_sub_shards(&APP),
        source.app_sub_shards(&APP)
    );
    assert_eq!(branch.crdt.total_size(), before);
    assert_eq!(
        branch.crdt.read_execution_record(b"capture/test").unwrap(),
        Some(vec![3])
    );
    branch.overlay.close();
}

#[test]
fn execution_capture_checks_store_identity_budgets_and_failed_factory_cleanup() {
    let fixture = Fixture::new(true, true);
    fixture.seed();
    let source = &fixture.crdt;
    // A branch's own work is held to the budget where a child captures it and
    // where it is adopted.
    let branch = capture(source);
    deploy(&branch.crdt, 0..20, 2);
    let added = branch.crdt.execution_metadata_usage().unwrap();
    let mut exact = limits();
    exact.max_metadata_entries = added.entries;
    exact.max_metadata_bytes = added.bytes;
    let child = branch
        .crdt
        .lock_execution_capture()
        .unwrap()
        .fork(exact, record_store)
        .expect("CAPTURE-CAP: at the budget");
    child.overlay.close();
    for limited in [
        ExecutionForkLimits {
            max_metadata_bytes: exact.max_metadata_bytes - 1,
            ..exact
        },
        ExecutionForkLimits {
            max_metadata_entries: exact.max_metadata_entries - 1,
            ..exact
        },
    ] {
        let refused = branch
            .crdt
            .lock_execution_capture()
            .unwrap()
            .fork(limited, |_| panic!("CAPTURE-CAP: refused before the store"))
            .err()
            .expect("CAPTURE-CAP: one past the budget");
        let adopted = source
            .lock_execution_capture()
            .unwrap()
            .prepare_adoption(&branch.crdt, &branch.overlay, limited, record_store)
            .err()
            .expect("CAPTURE-CAP: adopted one past the budget");
        for error in [refused, adopted] {
            assert!(
                error
                    .to_string()
                    .contains("execution metadata budget exceeded"),
                "CAPTURE-CAP: {error}"
            );
        }
    }
    let adoption = source
        .lock_execution_capture()
        .unwrap()
        .prepare_adoption(&branch.crdt, &branch.overlay, exact, record_store)
        .is_ok();
    assert!(adoption, "CAPTURE-CAP: adoption at the budget");
    branch.overlay.close();
    let mut failed_overlay = None;
    let result = source
        .lock_execution_capture()
        .unwrap()
        .fork(limits(), |overlay| {
            failed_overlay = Some(overlay);
            Ok(fixture.store.clone())
        });
    assert!(result.is_err());
    assert!(failed_overlay.unwrap().stats().closed);
    let other = Fixture::new(true, true);
    source.set_forest(quil_forest::Forest::with_namespace(
        other.db,
        FOREST_NAMESPACE,
    ));
    assert!(source
        .lock_execution_capture()
        .unwrap()
        .fork(limits(), |_| panic!(
            "mismatched primary forest must reject first"
        ))
        .is_err());
}

#[test]
fn execution_capture_rejects_stale_heads_and_roots_after_external_resets() {
    for global in [false, true] {
        let fixture = Fixture::new(true, true);
        fixture.seed();
        let forest = quil_forest::Forest::with_namespace(fixture.db.clone(), FOREST_NAMESPACE);
        let version = if global {
            forest.read_global_head_version(APP[0]).unwrap().unwrap()
        } else {
            forest
                .read_head_version(&APP, quil_forest::Phase::VertexAdds)
                .unwrap()
                .unwrap()
        };
        let write_head = |version| {
            if global {
                forest.write_global_head_version(APP[0], version).unwrap();
            } else {
                forest
                    .write_head_version(&APP, quil_forest::Phase::VertexAdds, version)
                    .unwrap();
            }
        };
        let reject = |expected: &str| {
            let error = fixture
                .crdt
                .lock_execution_capture()
                .unwrap()
                .fork(limits(), |_| {
                    panic!("reject inconsistent state before constructing providers")
                })
                .err()
                .expect("external reset must invalidate capture");
            assert!(error.to_string().contains(expected), "{error}");
        };
        write_head(version + 1);
        reject("version mismatch");
        write_head(version);
        let retained = capture(&fixture.crdt);
        let tree = if global {
            quil_forest::TreeId::global(APP[0])
        } else {
            quil_forest::TreeId::shard_phase(&APP, quil_forest::Phase::VertexAdds)
        };
        // An older build's reset could leave the head marker of the tree it
        // removed: no marker is named here.
        quil_forest::RocksTreeStore::with_namespace(fixture.db.clone(), FOREST_NAMESPACE, &tree)
            .clear(&[])
            .unwrap();
        reject("head has no root");
        assert_eq!(
            retained.crdt.get_vertex_data_checked(&location(1)).unwrap(),
            Some(b"one".to_vec())
        );
        retained.overlay.close();
    }
}

#[test]
fn execution_capture_blocks_metadata_writers_until_dependent_construction_finishes() {
    let fixture = Fixture::new(true, true);
    fixture.seed();
    let source = fixture.crdt.clone();
    let barrier = source.lock_execution_capture().unwrap();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let writer_source = source.clone();
    let writer = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        writer_source.set_covered_prefix(&[]).unwrap();
        done_tx.send(()).unwrap();
    });
    started_rx.recv().unwrap();
    assert!(done_rx
        .recv_timeout(std::time::Duration::from_millis(50))
        .is_err());
    let branch = barrier.fork(limits(), record_store).unwrap();
    assert_eq!(
        branch.crdt.get_covered_prefix(),
        quil_tries::get_full_path(&APP)
    );
    drop(barrier);
    done_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    writer.join().unwrap();
    assert!(source.get_covered_prefix().is_empty());
    assert!(!branch.crdt.get_covered_prefix().is_empty());
    branch.overlay.close();
}

#[test]
fn execution_capture_layout_failure_preserves_sizes_and_allows_a_fresh_attempt() {
    let fixture = Fixture::new(true, true);
    fixture.seed();
    let branch = capture(&fixture.crdt);
    let size = branch.crdt.total_size();
    let layout = branch.crdt.app_sub_shards(&APP);
    // Exhaust only the branch's read budget. Rebuild must propagate the read
    // failure, rather than interpreting unavailable subtrees as zero bytes.
    while branch.overlay.get(b"budget probe").is_ok() {}
    assert!(branch
        .crdt
        .refresh_app_shard_prefixes(APP, vec![vec![0], vec![128]])
        .is_err());
    assert_eq!(branch.crdt.total_size(), size);
    assert_eq!(branch.crdt.app_sub_shards(&APP), layout);
    let retry = capture(&branch.crdt);
    assert!(retry
        .crdt
        .refresh_app_shard_prefixes(APP, vec![vec![0], vec![128]])
        .unwrap());
    assert_eq!(retry.crdt.total_size(), size);
    assert_eq!(retry.crdt.app_sub_shards(&APP).len(), 2);
    assert!(!retry
        .crdt
        .refresh_app_shard_prefixes(APP, vec![vec![128], vec![0]])
        .unwrap());
    branch.overlay.close();
    retry.overlay.close();
}

#[derive(Default)]
struct AdoptionObserver {
    keys: std::sync::Mutex<Vec<[u8; 64]>>,
    invalidations: AtomicUsize,
    legacy: AtomicUsize,
}
impl quil_types::store::LocalVertexCommitObserver for AdoptionObserver {
    fn execution_key_domains(&self) -> &'static [[u8; 32]] {
        &[APP]
    }
    fn committed<'a>(&self, _: &mut dyn Iterator<Item = (&'a [u8], &'a [u8])>) {
        self.legacy.fetch_add(1, Ordering::SeqCst);
    }
    fn committed_keys(&self, keys: Vec<[u8; 64]>) {
        self.keys.lock().unwrap().extend(keys);
    }
    fn watches_sync(&self, app: &[u8]) -> bool {
        app == APP
    }
    fn invalidated(&self) {
        self.invalidations.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn canonical_adoption_notifies_live_cache_only_after_publication() {
    let fixture = Fixture::new(true, true);
    fixture.seed();
    let witness = Arc::new(Observer(AtomicUsize::new(0)));
    fixture.crdt.set_local_vertex_observer(witness.clone());
    let cache = Arc::new(AdoptionObserver::default());
    fixture.crdt.add_local_vertex_observer(cache.clone());
    let old = fixture.crdt.capture_fresh_committed_snapshot().unwrap();
    let branch = capture(&fixture.crdt);
    branch
        .crdt
        .add_vertex(&location(1), b"replacement")
        .unwrap();
    branch.crdt.remove_vertex(&location(128)).unwrap();
    branch
        .crdt
        .commit_with_global_cursor(2, &crate::encoding::global_materialized_cursor_key())
        .unwrap();
    let child = capture(&branch.crdt);
    child.crdt.add_vertex(&location(2), b"child").unwrap();
    child
        .crdt
        .commit_with_global_cursor(3, &crate::encoding::global_materialized_cursor_key())
        .unwrap();
    assert!(cache.keys.lock().unwrap().is_empty());
    {
        let capture = fixture.crdt.lock_execution_capture().unwrap();
        let mut adoption = capture
            .prepare_adoption(&child.crdt, &child.overlay, limits(), record_store)
            .unwrap();
        assert!(cache.keys.lock().unwrap().is_empty());
        let plan = child.overlay.prepare_commit().unwrap();
        let mut write = fixture.db.lock_writes().unwrap();
        plan.commit_locked(&mut write).unwrap();
        adoption.adopt();
        adoption.adopt();
    }
    let mut expected = vec![
        location(1).to_id(),
        location(2).to_id(),
        location(128).to_id(),
    ];
    expected.sort();
    assert_eq!(*cache.keys.lock().unwrap(), expected);
    assert_eq!(cache.invalidations.load(Ordering::SeqCst), 0);
    assert_eq!(cache.legacy.load(Ordering::SeqCst), 0);
    assert_eq!(witness.0.load(Ordering::SeqCst), 0);
    assert_eq!(
        fixture.crdt.get_vertex_data_checked(&location(1)).unwrap(),
        Some(b"replacement".to_vec())
    );
    let shard = quil_hypergraph::shard_key_for_location(&location(1));
    assert_eq!(
        old.load_vertex_underlying_raw("vertex", "adds", &shard, &location(1).to_id())
            .unwrap(),
        Some(b"one".to_vec())
    );
    branch.overlay.close();
    child.overlay.close();
}

#[test]
fn discarded_and_failed_adoptions_do_not_notify_local_cache() {
    let fixture = Fixture::new(true, true);
    fixture.seed();
    let cache = Arc::new(AdoptionObserver::default());
    fixture.crdt.set_local_vertex_observer(cache.clone());
    let branch = capture(&fixture.crdt);
    branch.crdt.add_vertex(&location(2), b"discarded").unwrap();
    branch.crdt.commit(2).unwrap();
    let capture = fixture.crdt.lock_execution_capture().unwrap();
    let adoption = capture
        .prepare_adoption(&branch.crdt, &branch.overlay, limits(), record_store)
        .unwrap();
    let plan = branch.overlay.prepare_commit().unwrap();
    fixture.db.put(b"canonical conflict", b"changed").unwrap();
    assert!(plan.commit(&fixture.db).is_err());
    drop(adoption);
    drop(capture);
    branch.overlay.close();
    assert!(cache.keys.lock().unwrap().is_empty());
    assert_eq!(cache.invalidations.load(Ordering::SeqCst), 0);
}

#[test]
fn private_reset_invalidation_waits_for_canonical_adoption() {
    let fixture = Fixture::new(true, true);
    fixture.seed();
    let cache = Arc::new(AdoptionObserver::default());
    fixture.crdt.set_local_vertex_observer(cache.clone());
    let branch = capture(&fixture.crdt);
    branch
        .crdt
        .invalidate_local_vertex_observer_for_app(&[8; 32]);
    branch.crdt.invalidate_local_vertex_observer_for_app(&APP);
    assert_eq!(cache.invalidations.load(Ordering::SeqCst), 0);
    {
        let capture = fixture.crdt.lock_execution_capture().unwrap();
        let mut adoption = capture
            .prepare_adoption(&branch.crdt, &branch.overlay, limits(), record_store)
            .unwrap();
        let plan = branch.overlay.prepare_commit().unwrap();
        let mut write = fixture.db.lock_writes().unwrap();
        plan.commit_locked(&mut write).unwrap();
        adoption.adopt();
        adoption.adopt();
    }
    assert_eq!(cache.invalidations.load(Ordering::SeqCst), 1);
    assert!(cache.keys.lock().unwrap().is_empty());
    branch.overlay.close();
}

#[test]
fn fresh_index_snapshot_waits_for_reset_forest_barrier() {
    let fixture = Fixture::new(true, true);
    fixture.seed();
    let cache = Arc::new(AdoptionObserver::default());
    fixture.crdt.set_local_vertex_observer(cache.clone());
    let guard = fixture.crdt.lock_forest_writes();
    let source = fixture.crdt.clone();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (snapshot_tx, snapshot_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        snapshot_tx
            .send(source.capture_fresh_committed_snapshot().unwrap())
            .unwrap();
    });
    started_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap();
    assert!(snapshot_rx
        .recv_timeout(std::time::Duration::from_millis(50))
        .is_err());
    let shard = quil_hypergraph::shard_key_for_location(&location(1));
    fixture.store.clear_shard_underlying(&shard).unwrap();
    fixture.crdt.invalidate_local_vertex_observer_for_app(&APP);
    assert!(snapshot_rx
        .recv_timeout(std::time::Duration::from_millis(50))
        .is_err());
    drop(guard);
    let snapshot = snapshot_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap();
    assert_eq!(
        snapshot
            .load_vertex_underlying_raw("vertex", "adds", &shard, &location(1).to_id())
            .unwrap(),
        None
    );
    assert_eq!(cache.invalidations.load(Ordering::SeqCst), 1);
    reader.join().unwrap();
}

#[test]
fn observer_registered_after_capture_invalidates_once_then_receives_keys() {
    let fixture = Fixture::new(true, true);
    fixture.seed();
    let branch = capture(&fixture.crdt);
    branch
        .crdt
        .add_vertex(&location(2), b"captured before registration")
        .unwrap();
    branch.crdt.commit(2).unwrap();
    let cache = Arc::new(AdoptionObserver::default());
    fixture.crdt.add_local_vertex_observer(cache.clone());
    {
        let capture = fixture.crdt.lock_execution_capture().unwrap();
        let mut adoption = capture
            .prepare_adoption(&branch.crdt, &branch.overlay, limits(), record_store)
            .unwrap();
        let plan = branch.overlay.prepare_commit().unwrap();
        let mut write = fixture.db.lock_writes().unwrap();
        plan.commit_locked(&mut write).unwrap();
        adoption.adopt();
    }
    assert_eq!(cache.invalidations.load(Ordering::SeqCst), 1);
    assert!(cache.keys.lock().unwrap().is_empty());
    branch.overlay.close();
    let branch = capture(&fixture.crdt);
    branch
        .crdt
        .add_vertex(&location(2), b"captured after registration")
        .unwrap();
    branch.crdt.commit(3).unwrap();
    {
        let capture = fixture.crdt.lock_execution_capture().unwrap();
        let mut adoption = capture
            .prepare_adoption(&branch.crdt, &branch.overlay, limits(), record_store)
            .unwrap();
        let plan = branch.overlay.prepare_commit().unwrap();
        let mut write = fixture.db.lock_writes().unwrap();
        plan.commit_locked(&mut write).unwrap();
        adoption.adopt();
    }
    assert_eq!(cache.invalidations.load(Ordering::SeqCst), 1);
    assert_eq!(*cache.keys.lock().unwrap(), vec![location(2).to_id()]);
    branch.overlay.close();
}

#[test]
fn prepared_adoption_serializes_observer_registration() {
    let fixture = Fixture::new(true, true);
    fixture.seed();
    let branch = capture(&fixture.crdt);
    branch
        .crdt
        .add_vertex(&location(2), b"before registration")
        .unwrap();
    branch.crdt.commit(2).unwrap();
    let capture = fixture.crdt.lock_execution_capture().unwrap();
    let mut adoption = capture
        .prepare_adoption(&branch.crdt, &branch.overlay, limits(), record_store)
        .unwrap();
    let cache = Arc::new(AdoptionObserver::default());
    let registered_cache = cache.clone();
    let source = fixture.crdt.clone();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let registration = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        source.add_local_vertex_observer(registered_cache);
        done_tx.send(()).unwrap();
    });
    started_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap();
    assert!(done_rx
        .recv_timeout(std::time::Duration::from_millis(50))
        .is_err());
    let plan = branch.overlay.prepare_commit().unwrap();
    {
        let mut write = fixture.db.lock_writes().unwrap();
        plan.commit_locked(&mut write).unwrap();
        adoption.adopt();
    }
    assert!(done_rx
        .recv_timeout(std::time::Duration::from_millis(50))
        .is_err());
    drop(adoption);
    done_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap();
    drop(capture);
    registration.join().unwrap();
    let snapshot = fixture.crdt.capture_fresh_committed_snapshot().unwrap();
    let shard = quil_hypergraph::shard_key_for_location(&location(2));
    assert_eq!(
        snapshot
            .load_vertex_underlying_raw("vertex", "adds", &shard, &location(2).to_id())
            .unwrap(),
        Some(b"before registration".to_vec())
    );
    assert_eq!(cache.invalidations.load(Ordering::SeqCst), 0);
    assert!(cache.keys.lock().unwrap().is_empty());
    branch.overlay.close();
}
