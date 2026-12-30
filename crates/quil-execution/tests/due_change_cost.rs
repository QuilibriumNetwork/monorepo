//! What GLOBAL reads to schedule and apply a due split or merge.
//!
//! The pass runs before a frame's first message, in every execution of the
//! frame, and takes the parent's members from a scan of GLOBAL's committed
//! provers. An archive holds those rows decoded, so the pass must not read
//! them all from the store again; the state it leaves must be the one the
//! full scan gives.
//!
//! The global settings are process-wide: these tests rely on nextest running
//! each test in its own process.

#![cfg(feature = "testing-stubs")]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use quil_execution::global_intrinsic::storage_seat::{self, Seat};
use quil_execution::global_intrinsic::{handoff, materialize};
use quil_execution::global_schema::{write_field, GLOBAL_INTRINSIC_ADDRESS};
use quil_execution::hypergraph_state::{
    hyperedge_adds_discriminator, vertex_adds_discriminator, HypergraphState,
};
use quil_execution::prover_registry::{vertex_tree_to_blob, SharedProverRegistry};
use quil_execution::{
    ExecutionBranch, ExecutionBranchLimits, ExecutionEngineManager, RegistryLimits,
};
use quil_hypergraph::trial_limit::{TrialBudget, TrialLimit, TrialStop};
use quil_hypergraph::HypergraphCrdt;
use quil_types::consensus::{CommitteeHandoffPolicy, LegacyHistory};
use quil_types::store::{KvDb as _, PendingShardChange, ShardChangeKind, ShardInfo, ShardsStore};

const EPOCH: u64 = 720;
/// The first frame of the epoch the changes come due in, past every grid
/// reset, the sealed storage epoch and the shard op binding epoch.
const DUE: u64 = 2002 * EPOCH;
const APP: [u8; 32] = [0x31; 32];
const ALLOCATION: &str = "allocation:ProverAllocation";

/// The split parent, its two children and the spine beside them.
const P: &[bool] = &[true];
const C0: &[bool] = &[true, true, false];
const C1: &[bool] = &[true, true, true];
const SPINE: &[bool] = &[true, false];
/// The children's branch, which their merge creates.
const BRANCH: &[bool] = &[true, true];

fn shard(bits: &[bool]) -> Vec<u8> {
    quil_forest::encode_shard_bit_path(&APP, bits)
}

fn split() -> PendingShardChange {
    PendingShardChange {
        kind: ShardChangeKind::Split,
        parent: shard(P),
        children: vec![shard(C0), shard(C1)],
        effective_epoch: DUE / EPOCH,
        proposed_frame: DUE - 2 * EPOCH + 1,
    }
}

fn merge() -> PendingShardChange {
    PendingShardChange {
        kind: ShardChangeKind::Merge,
        parent: shard(BRANCH),
        children: vec![shard(C1), shard(C0)],
        ..split()
    }
}

/// What a store holds beside the change that comes due.
struct Setup<'a> {
    change: PendingShardChange,
    grid: &'a [&'a [bool]],
    /// The shard of each member, by position.
    members: &'a [&'a [bool]],
    /// Whether a committee session governs each shard with members.
    sessions: bool,
    /// Provers on other shards, 16 allocations each.
    others: usize,
    /// Leaves of the application under [`P`].
    leaves: usize,
}

const SPLIT: Setup = Setup {
    change: PendingShardChange {
        kind: ShardChangeKind::Split,
        parent: Vec::new(),
        children: Vec::new(),
        effective_epoch: 0,
        proposed_frame: 0,
    },
    grid: &[&[false], P],
    members: &[P, P, P, P, P],
    sessions: true,
    others: 40,
    leaves: 300,
};

struct World {
    _db: Arc<quil_store::RocksDb>,
    store: Arc<quil_store::RocksHypergraphStore>,
    manager: ExecutionEngineManager,
}

/// A Falcon public key of its own for `n`, the same in every run.
fn key(n: usize) -> Vec<u8> {
    let mut key = vec![0u8; quil_crypto::FALCON_PUBLIC_KEY_LEN];
    key[0] = 0x09;
    for bit in 0..20 {
        key[1 + 2 * bit] = u8::from((n >> bit) & 1 == 1);
    }
    key
}

fn row(bits: &[bool]) -> ShardInfo {
    let mut shard_key =
        quil_hypergraph::addressing::get_bloom_filter_indices(&APP, 256, 3).to_vec();
    shard_key.extend_from_slice(&APP);
    ShardInfo {
        shard_key,
        prefix: quil_forest::bit_path_to_prefix(bits),
        size: vec![],
        data_shards: 0,
        commitment: vec![],
    }
}

/// Write prover `n` with an active allocation on each of `filters`, at the
/// address its key gives it, or at a counted one for the provers a change
/// does not move. A member also gets its seat, sealed for the due epoch.
fn seed(state: &HypergraphState, n: usize, filters: &[Vec<u8>], member: bool) {
    let adds = vertex_adds_discriminator().unwrap();
    let global = &GLOBAL_INTRINSIC_ADDRESS[..];
    let public_key = key(n);
    let address = materialize::prover_address_from_pubkey(&public_key).unwrap();
    let mut prover = materialize::create_prover_vertex_tree(&public_key, 10 + n as u64).unwrap();
    write_field(&mut prover, "prover:Prover", "Status", &[1]).unwrap();
    state
        .set(global, &address, &adds, 1, vertex_tree_to_blob(&prover))
        .unwrap();
    for (at, filter) in filters.iter().enumerate() {
        let mut tree = materialize::create_allocation_vertex_tree(&address, filter, 1).unwrap();
        write_field(&mut tree, ALLOCATION, "Status", &[1]).unwrap();
        for (field, value) in [("JoinConfirmFrameNumber", 0), ("Epoch", DUE / EPOCH + 1000)] {
            write_field(&mut tree, ALLOCATION, field, &u64::to_be_bytes(value)).unwrap();
        }
        let at = if member {
            materialize::allocation_address(&public_key, filter).unwrap()
        } else {
            let mut address = [0x77; 32];
            address[..8].copy_from_slice(&(((n as u64) << 8) | at as u64).to_be_bytes());
            address
        };
        let blob = vertex_tree_to_blob(&tree);
        state.set(global, &at, &adds, 1, blob).unwrap();
        if member {
            let edges =
                materialize::build_prover_allocation_hyperedge_blob(&address, &[(at, &tree)])
                    .unwrap();
            let edge_adds = hyperedge_adds_discriminator().unwrap();
            state.set(global, &address, &edge_adds, 1, edges).unwrap();
            let mut seat = Seat::new(address, filter.clone());
            seat.register(DUE / EPOCH, &[vec![0]], DUE - 10);
            assert!(seat.seal(DUE / EPOCH, DUE - 5));
            storage_seat::write(state, 1, &seat).unwrap();
        }
    }
}

impl World {
    fn new(setup: &Setup) -> Self {
        quil_types::consensus::set_epoch_length_frames(EPOCH);
        quil_types::consensus::set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
            activation_frame: DUE - 10 * EPOCH,
            chain_id: [0x51; 32],
            legacy_history: LegacyHistory::Discard,
            membership_boundary_frame: DUE - 10 * EPOCH,
            first_session_boundary_frame: u64::MAX,
        }));
        let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let prover = Arc::new(quil_tries::ShaInclusionProver);
        let crdt = Arc::new(HypergraphCrdt::new(store.clone(), prover.clone()));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        crdt.set_unified_tree(true);
        crdt.warm_sizes(&[]).unwrap();
        let shards = Arc::new(quil_store::RocksShardsStore::new(db.inner()));
        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        let manager = ExecutionEngineManager::new_with_shards(
            prover,
            stubs.key_manager,
            crdt.clone(),
            stubs.circuit_compiler,
            Arc::new(quil_store::RocksClockStore::new(db.inner())),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            true,
            Some(shards.clone()),
            Some(db.clone()),
        );
        // As on an archive: a branch gets a registry only when its source
        // has one, and without it every pass scans in full.
        manager
            .install_global_frame_header_deps(
                Arc::new(SharedProverRegistry::new()),
                Arc::new(quil_engine::OptRewardIssuance),
                Arc::new(quil_crypto::FalconKeyConstructor),
                Arc::new(quil_tries::ShaInclusionProver),
                Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)),
            )
            .unwrap();

        let txn = db.new_batch(false).unwrap();
        for bits in setup.grid {
            shards.put_app_shard(txn.as_ref(), &row(bits)).unwrap();
        }
        shards
            .put_pending_shard_change(txn.as_ref(), &setup.change)
            .unwrap();
        txn.commit().unwrap();

        let state = HypergraphState::new(crdt.clone());
        for (n, bits) in setup.members.iter().enumerate() {
            seed(&state, n, &[shard(bits)], true);
        }
        for n in 0..setup.others {
            let filters: Vec<_> = (0..16u8)
                .map(|at| quil_forest::encode_shard_bit_path(&[at; 32], &[n % 2 == 0]))
                .collect();
            seed(&state, 1000 + n, &filters, false);
        }
        // The first child holds the most, so the split's order follows the
        // sizes and not the children's names.
        let leaf =
            vertex_tree_to_blob(&materialize::create_prover_vertex_tree(&key(1), 1).unwrap());
        let adds = vertex_adds_discriminator().unwrap();
        for n in 0..setup.leaves {
            let mut address = [0x55; 32];
            let child = if n % 4 == 0 { 0xE0 } else { 0xC0 };
            address[0] = child | (n % 32) as u8;
            address[1..9].copy_from_slice(&(n as u64).to_be_bytes());
            state.set(&APP, &address, &adds, 1, leaf.clone()).unwrap();
        }
        if setup.sessions {
            let mut filters: Vec<&[bool]> = setup.members.to_vec();
            filters.sort();
            filters.dedup();
            for bits in filters {
                let mut members: Vec<_> = (0..setup.members.len())
                    .filter(|n| setup.members[*n] == bits)
                    .map(key)
                    .collect();
                members.sort();
                let session = quil_cw_consensus::handoff::Session {
                    chain_id: [0x51; 32],
                    filter: shard(bits),
                    generation: 1,
                    genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
                    base_frame: 0,
                    authorization: [0; 32],
                    members,
                };
                handoff::initialize(&state, 1, &session).unwrap();
            }
        }
        state.commit().unwrap();
        state.abort();
        crdt.commit_with_global_cursor(1, &quil_store::encoding::global_materialized_cursor_key())
            .unwrap();
        crdt.enable_watched_journal();
        Self {
            _db: db,
            store,
            manager,
        }
    }

    /// The registry a node loads from the store, as the kind of node this
    /// process is now.
    fn registry(&self) -> SharedProverRegistry {
        let registry = SharedProverRegistry::new();
        registry.refresh_from_store(self.store.as_ref()).unwrap();
        registry
    }

    /// A private execution of the next frame, as a proposal, a vote and a
    /// publication each capture one.
    fn fork(&self, registry: &SharedProverRegistry) -> ExecutionBranch {
        let limits = ExecutionBranchLimits {
            state: quil_hypergraph::ExecutionForkLimits {
                overlay: quil_forest::OverlayLimits {
                    max_delta_bytes: 64 << 20,
                    max_delta_entries: 100_000,
                    max_record_bytes: 2 << 20,
                    max_read_bytes: 16 << 30,
                    max_read_operations: 50_000_000,
                    max_cursors: 128,
                },
                max_metadata_entries: 200_000,
                max_metadata_bytes: 64 << 20,
            },
            registry: RegistryLimits {
                max_vertices: 1_000_000,
                max_record_bytes: 2 << 20,
                max_input_bytes: 1 << 30,
                max_cache_entries: 1_000_000,
                max_cache_bytes: 1 << 30,
            },
            max_summary_rebuilds: 1000,
        };
        self.manager
            .capture_execution_branch_seeded(limits, registry)
            .unwrap()
    }
}

/// The store reads GLOBAL's due-change pass of `frame` takes on `branch`.
fn due_pass_reads(branch: &ExecutionBranch, frame: u64) -> u64 {
    let before = branch.overlay().stats().read_operations;
    branch
        .manager()
        .apply_global_due_shard_changes(frame)
        .unwrap();
    branch.overlay().stats().read_operations - before
}

/// Everything the frame leaves: the state roots of GLOBAL and the
/// application, the shard grid, the changes still pending, how many committees
/// `change` is scheduled to become, and how much the branch wrote.
#[derive(Debug, PartialEq)]
struct Left {
    roots: Vec<String>,
    grid: Vec<String>,
    pending: Vec<String>,
    scheduled: Option<usize>,
    written: (usize, usize),
}

impl Left {
    /// The grid's rows of the application whose shard changes.
    fn shards_of_app(&self) -> usize {
        let app = hex::encode(APP);
        self.grid.iter().filter(|row| row.contains(&app)).count()
    }
}

fn commit(branch: &ExecutionBranch, change: &PendingShardChange) -> Left {
    let crdt = branch.manager().crdt();
    crdt.commit_with_global_cursor(DUE, &quil_store::encoding::global_materialized_cursor_key())
        .unwrap();
    let shards = branch.shards_store().unwrap();
    let written = branch.overlay().stats();
    let mut roots = Vec::new();
    for app in [[0xff; 32], APP] {
        for phase in 0..4 {
            roots.push(hex::encode(
                crdt.current_forest_phase_root(&app, phase).unwrap(),
            ));
        }
    }
    Left {
        roots,
        grid: shards
            .range_app_shards()
            .unwrap()
            .iter()
            .map(|row| format!("{}/{:?}", hex::encode(&row.shard_key), row.prefix))
            .collect(),
        pending: shards
            .all_pending_shard_changes()
            .unwrap()
            .iter()
            .map(|change| format!("{:?} {}", change.kind, hex::encode(&change.parent)))
            .collect(),
        scheduled: handoff::schedule::topology_targets(&HypergraphState::new(crdt), change)
            .unwrap()
            .map(|targets| targets.len()),
        written: (written.delta_entries, written.delta_bytes),
    }
}

/// `run` on a fork of a node that reads every committed prover, then of an
/// archive, over one store: both must leave the same. Returns what they left.
fn same_as_full_scan(what: &str, setup: &Setup, run: impl Fn(&ExecutionBranch)) -> Left {
    let world = World::new(setup);
    let full = world.fork(&world.registry());
    run(&full);
    let full = commit(&full, &setup.change);
    quil_execution::enable_archive_execution();
    let archive = world.fork(&world.registry());
    run(&archive);
    let archive = commit(&archive, &setup.change);
    eprintln!("{what} left {archive:?}");
    assert_eq!(archive, full, "{what}: an archive left another state");
    archive
}

fn applied(branch: &ExecutionBranch) {
    branch
        .manager()
        .apply_global_due_shard_changes(DUE)
        .unwrap();
}

/// Hold a due split beside 3,200 allocations of other shards to the reads of
/// a frame without one, and a few for the change's own rows.
fn assert_reads_only_the_change(sessions: bool) {
    quil_execution::enable_archive_execution();
    let world = World::new(&Setup {
        change: split(),
        sessions,
        others: 200,
        leaves: 5_000,
        ..SPLIT
    });
    let registry = world.registry();
    let ordinary = due_pass_reads(&world.fork(&registry), DUE - EPOCH);
    let branch = world.fork(&registry);
    let due = due_pass_reads(&branch, DUE);
    let left = commit(&branch, &split());
    // A governed split waits for its parent's committee to seal.
    assert_eq!(left.pending.len(), usize::from(sessions), "{left:?}");
    assert_eq!(left.scheduled, sessions.then_some(3), "{left:?}");
    assert!(
        due < ordinary + 1_000,
        "DUE-READS: {due} reads with a due split, {ordinary} without"
    );
}

#[test]
fn a_due_split_reads_no_more_than_the_change_needs() {
    assert_reads_only_the_change(false);
}

#[test]
fn scheduling_a_due_split_reads_no_more_than_the_change_needs() {
    assert_reads_only_the_change(true);
}

#[test]
fn a_due_split_leaves_the_state_of_the_full_scan() {
    for sessions in [true, false] {
        let setup = Setup {
            change: split(),
            sessions,
            ..SPLIT
        };
        let left = same_as_full_scan("SPLIT", &setup, applied);
        assert_eq!(left.pending.len(), usize::from(sessions));
        assert_eq!(left.scheduled, sessions.then_some(3));
        assert_eq!(left.shards_of_app(), if sessions { 2 } else { 4 });
    }
}

#[test]
fn a_due_merge_leaves_the_state_of_the_full_scan() {
    for sessions in [true, false] {
        let setup = Setup {
            change: merge(),
            grid: &[&[false], SPINE, C0, C1],
            members: &[C0, C0, C1, C1, C1],
            sessions,
            ..SPLIT
        };
        let left = same_as_full_scan("MERGE", &setup, applied);
        assert_eq!(left.pending.len(), usize::from(sessions));
        assert_eq!(left.scheduled, sessions.then_some(1));
        assert_eq!(left.shards_of_app(), if sessions { 4 } else { 3 });
    }
}

/// A leader's trial runs the pass inside its first message. Stopped there for
/// time, the pass leaves nothing, and the frame's own maintenance then
/// schedules the split as an execution without the trial does.
#[test]
fn a_due_split_stopped_in_a_trial_leaves_the_state_of_the_full_scan() {
    let setup = Setup {
        change: split(),
        ..SPLIT
    };
    let stopped = same_as_full_scan("TRIAL", &setup, |branch| {
        let second = Duration::from_secs(1);
        let now = Arc::new(AtomicU64::new(0));
        let clock = now.clone();
        let limit = Arc::new(TrialLimit::new(
            TrialBudget {
                bytes: 64 << 20,
                writes: 100_000,
                write_bytes: 0,
                summed_bytes: 64 << 20,
                summed_writes: 100_000,
                time: second,
                late: 100 * second,
                end: 200 * second,
            },
            Arc::new(move || Duration::from_secs(clock.load(Ordering::SeqCst))),
        ));
        branch.manager().crdt().limit_trial(limit.clone());
        limit.begin_message().unwrap();
        now.store(5, Ordering::SeqCst);
        let written = branch.overlay().stats().delta_entries;
        // The stop fails the pass, and the trial drops its message.
        let stopped = branch.manager().apply_global_due_shard_changes(DUE);
        assert!(stopped.is_err(), "the pass ran past its stop");
        assert_eq!(limit.messages()[0].stop, Some(TrialStop::Time));
        assert_eq!(branch.overlay().stats().delta_entries, written);
        limit.finish();
        applied(branch);
    });
    let world = World::new(&setup);
    let whole = world.fork(&world.registry());
    applied(&whole);
    assert_eq!(stopped.scheduled, Some(3));
    assert_eq!(
        commit(&whole, &setup.change),
        stopped,
        "the stopped pass left something"
    );
}
