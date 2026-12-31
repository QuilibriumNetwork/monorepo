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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quil_execution::global_intrinsic::prover_release::{write_release, Release};
use quil_execution::global_intrinsic::prover_rings::{write_key, RingKey};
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

/// How a prover stands on its shards as the change comes due.
#[derive(Clone, Copy, PartialEq)]
enum Standing {
    Active,
    Joining,
    Leaving,
    Paused,
    /// Kicked from the shard, still a prover.
    Kicked,
    /// Kicked from the network.
    Evicted,
}

/// A prover of the shards that change.
#[derive(Clone, Copy)]
struct Member<'a> {
    shards: &'a [&'a [bool]],
    standing: Standing,
    /// The ring key and the release its allocations recorded.
    ring: Option<RingKey>,
    release: Option<Release>,
}

impl Member<'_> {
    /// Whether a committee session of `bits` seats it.
    fn seated(&self, bits: &[bool]) -> bool {
        matches!(self.standing, Standing::Active | Standing::Leaving) && self.shards.contains(&bits)
    }
}

const fn member<'a>(shards: &'a [&'a [bool]], standing: Standing) -> Member<'a> {
    Member {
        shards,
        standing,
        ring: None,
        release: None,
    }
}

/// An allocation recorded with a ring key and this build's release. The later
/// members have the higher prover seniority, so a falling `seniority` puts
/// them in another order than an allocation without a key has.
const fn recorded<'a>(shards: &'a [&'a [bool]], standing: Standing, seniority: u64) -> Member<'a> {
    Member {
        ring: Some(RingKey {
            cohort: 1,
            seniority,
        }),
        release: Some(Release::current()),
        ..member(shards, standing)
    }
}

/// What a store holds beside the change that comes due.
struct Setup<'a> {
    change: PendingShardChange,
    grid: &'a [&'a [bool]],
    /// The shard of each member, by position.
    members: &'a [&'a [bool]],
    /// Provers numbered after `members`.
    extra: &'a [Member<'a>],
    /// Changes due beside `change`.
    also: &'a [PendingShardChange],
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
    extra: &[],
    also: &[],
    sessions: true,
    others: 40,
    leaves: 300,
};

struct World {
    db: Arc<quil_store::RocksDb>,
    shards: Arc<quil_store::RocksShardsStore>,
    /// The registry of the node's own, canonical execution.
    canonical: Arc<SharedProverRegistry>,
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

/// The allocation of `member` at `address` on `filter`, as it stands.
fn allocated(
    address: &[u8; 32],
    filter: &[u8],
    member: Option<&Member>,
) -> quil_tries::VectorCommitmentTree {
    let mut tree = materialize::create_allocation_vertex_tree(address, filter, 1).unwrap();
    write_field(&mut tree, ALLOCATION, "Status", &[1]).unwrap();
    for (field, value) in [("JoinConfirmFrameNumber", 0), ("Epoch", DUE / EPOCH + 1000)] {
        write_field(&mut tree, ALLOCATION, field, &u64::to_be_bytes(value)).unwrap();
    }
    let Some(member) = member else { return tree };
    match member.standing {
        Standing::Active => {}
        Standing::Joining => {
            write_field(&mut tree, ALLOCATION, "Status", &[0]).unwrap();
            let joined = u64::to_be_bytes(DUE - 10);
            write_field(&mut tree, ALLOCATION, "JoinFrameNumber", &joined).unwrap();
        }
        Standing::Leaving => materialize::materialize_prover_leave(&mut tree, DUE - 10).unwrap(),
        Standing::Paused => materialize::materialize_prover_pause(&mut tree, DUE - 10).unwrap(),
        Standing::Kicked | Standing::Evicted => {
            materialize::materialize_prover_kick_allocation(&mut tree, DUE - 10).unwrap()
        }
    }
    if let Some(key) = member.ring {
        write_key(&mut tree, key).unwrap();
    }
    if let Some(release) = &member.release {
        write_release(&mut tree, release).unwrap();
    }
    tree
}

/// Write prover `n` with an allocation on each of `filters`, at the address
/// its key gives it, or an active one at a counted address for the provers a
/// change does not move. A member also gets its seat, sealed for the due epoch.
fn seed(state: &HypergraphState, n: usize, filters: &[Vec<u8>], member: Option<&Member>) {
    let adds = vertex_adds_discriminator().unwrap();
    let global = &GLOBAL_INTRINSIC_ADDRESS[..];
    let public_key = key(n);
    let address = materialize::prover_address_from_pubkey(&public_key).unwrap();
    let mut prover = materialize::create_prover_vertex_tree(&public_key, 10 + n as u64).unwrap();
    write_field(&mut prover, "prover:Prover", "Status", &[1]).unwrap();
    if member.is_some_and(|member| member.standing == Standing::Evicted) {
        materialize::materialize_prover_kick(&mut prover, DUE - 10).unwrap();
    }
    state
        .set(global, &address, &adds, 1, vertex_tree_to_blob(&prover))
        .unwrap();
    let mut allocations = Vec::new();
    for (at, filter) in filters.iter().enumerate() {
        let tree = allocated(&address, filter, member);
        let at = if member.is_some() {
            materialize::allocation_address(&public_key, filter).unwrap()
        } else {
            let mut address = [0x77; 32];
            address[..8].copy_from_slice(&(((n as u64) << 8) | at as u64).to_be_bytes());
            address
        };
        let blob = vertex_tree_to_blob(&tree);
        state.set(global, &at, &adds, 1, blob).unwrap();
        if member.is_some() {
            allocations.push((at, tree));
            let mut seat = Seat::new(address, filter.clone());
            seat.register(DUE / EPOCH, &[vec![0]], DUE - 10);
            assert!(seat.seal(DUE / EPOCH, DUE - 5));
            storage_seat::write(state, 1, &seat).unwrap();
        }
    }
    if member.is_some() {
        let atoms: Vec<_> = allocations.iter().map(|(at, tree)| (*at, tree)).collect();
        let edges = materialize::build_prover_allocation_hyperedge_blob(&address, &atoms).unwrap();
        let edge_adds = hyperedge_adds_discriminator().unwrap();
        state.set(global, &address, &edge_adds, 1, edges).unwrap();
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
        let canonical = Arc::new(SharedProverRegistry::new());
        manager
            .install_global_frame_header_deps(
                canonical.clone(),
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
        for change in std::iter::once(&setup.change).chain(setup.also) {
            shards
                .put_pending_shard_change(txn.as_ref(), change)
                .unwrap();
        }
        txn.commit().unwrap();

        let state = HypergraphState::new(crdt.clone());
        let members: Vec<_> = (setup.members.iter())
            .map(|bits| member(std::slice::from_ref(bits), Standing::Active))
            .chain(setup.extra.iter().copied())
            .collect();
        for (n, member) in members.iter().enumerate() {
            let filters: Vec<_> = member.shards.iter().map(|bits| shard(bits)).collect();
            seed(&state, n, &filters, Some(member));
        }
        for n in 0..setup.others {
            let filters: Vec<_> = (0..16u8)
                .map(|at| quil_forest::encode_shard_bit_path(&[at; 32], &[n % 2 == 0]))
                .collect();
            seed(&state, 1000 + n, &filters, None);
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
            let mut filters: Vec<&[bool]> = members
                .iter()
                .flat_map(|member| member.shards.iter().copied())
                .collect();
            filters.sort();
            filters.dedup();
            for bits in filters {
                let mut seated: Vec<_> = (0..members.len())
                    .filter(|n| members[*n].seated(bits))
                    .map(key)
                    .collect();
                seated.sort();
                let session = quil_cw_consensus::handoff::Session {
                    chain_id: [0x51; 32],
                    filter: shard(bits),
                    generation: 1,
                    genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
                    base_frame: 0,
                    authorization: [0; 32],
                    members: seated,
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
            db,
            shards,
            canonical,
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
    let shards = branch.shards_store().unwrap();
    let mut left = left(&branch.manager().crdt(), shards.as_ref(), change);
    // A branch keeps its writes when it commits.
    let written = branch.overlay().stats();
    left.written = (written.delta_entries, written.delta_bytes);
    left
}

fn left(crdt: &Arc<HypergraphCrdt>, shards: &dyn ShardsStore, change: &PendingShardChange) -> Left {
    crdt.commit_with_global_cursor(DUE, &quil_store::encoding::global_materialized_cursor_key())
        .unwrap();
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
        scheduled: handoff::schedule::topology_targets(&HypergraphState::new(crdt.clone()), change)
            .unwrap()
            .map(|targets| targets.len()),
        written: (0, 0),
    }
}

/// Records the `reason` of each info event that has one.
#[derive(Clone, Default)]
struct Reasons(Arc<Mutex<Vec<String>>>);

impl tracing::field::Visit for Reasons {
    fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "reason" {
            self.0.lock().unwrap().push(value.into());
        }
    }
}

impl tracing::Subscriber for Reasons {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let target = event.metadata().target();
        if target.ends_with("global_intrinsic::intrinsic") {
            event.record(&mut self.clone());
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// What `run`'s due passes built their prover scans from, and each reason they
/// logged for reading every prover.
fn scans(run: impl FnOnce()) -> (Vec<&'static str>, Vec<String>) {
    let reasons = Reasons::default();
    let steps = quil_execution::step_timing::collect();
    tracing::subscriber::with_default(reasons.clone(), run);
    let built = steps
        .finish()
        .into_iter()
        .filter_map(|(step, ..)| {
            step.strip_prefix("topology: ")?
                .strip_suffix(" prover scan")
        })
        .collect();
    let reasons = reasons.0.lock().unwrap().clone();
    (built, reasons)
}

/// The full scan's `full` against an archive's `archive`, with what each built
/// its scan from: the same state, by the registry's rows or, when `declined`
/// says why not, by a full scan that logs so once.
fn assert_same(
    what: &str,
    declined: Option<&str>,
    (full, by): (Left, (Vec<&'static str>, Vec<String>)),
    (archive, source): (Left, (Vec<&'static str>, Vec<String>)),
) -> Left {
    eprintln!("{what} left {archive:?}");
    assert_eq!(archive, full, "{what}: an archive left another state");
    // An archive in both places would compare the rows with themselves.
    assert_eq!(by, (vec!["full"], vec![]), "{what}: not a full scan");
    let expected = match declined {
        None => (vec!["indexed"], vec![]),
        Some(reason) => (vec!["full"], vec![reason.to_string()]),
    };
    assert_eq!(source, expected, "{what}: another source of the scan");
    archive
}

/// `run` on a fork of a node that reads every committed prover, then of an
/// archive, over one store that `prepare` has changed: both must leave the
/// same. Returns what they left. Once a process: an archive stays one.
fn forks_agree(
    what: &str,
    setup: &Setup,
    declined: Option<&str>,
    prepare: impl Fn(&World),
    run: impl Fn(&ExecutionBranch),
) -> Left {
    let world = World::new(setup);
    prepare(&world);
    let execute = || {
        let branch = world.fork(&world.registry());
        let source = scans(|| run(&branch));
        (commit(&branch, &setup.change), source)
    };
    let full = execute();
    quil_execution::enable_archive_execution();
    assert_same(what, declined, full, execute())
}

fn same_as_full_scan(what: &str, setup: &Setup, run: impl Fn(&ExecutionBranch)) -> Left {
    forks_agree(what, setup, None, |_| {}, run)
}

/// [`forks_agree`] for the node's own execution, whose registry was read
/// before `written` reached the store.
fn canonical_agrees(
    what: &str,
    setup: &Setup,
    declined: Option<&str>,
    written: impl Fn(&World),
) -> Left {
    let worlds = [World::new(setup), World::new(setup)];
    let execute = |world: &World| {
        world
            .canonical
            .refresh_from_store(world.store.as_ref())
            .unwrap();
        written(world);
        let source = scans(|| world.manager.apply_global_due_shard_changes(DUE).unwrap());
        let crdt = world.manager.crdt();
        (left(&crdt, world.shards.as_ref(), &setup.change), source)
    };
    let full = execute(&worlds[0]);
    quil_execution::enable_archive_execution();
    assert_same(what, declined, full, execute(&worlds[1]))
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

/// A due change applies at once, or waits for the committees that govern its
/// sources to seal (`sessions`).
fn assert_split(sessions: bool, left: &Left) {
    assert_eq!(left.pending.len(), usize::from(sessions));
    assert_eq!(left.scheduled, sessions.then_some(3));
    assert_eq!(left.shards_of_app(), if sessions { 2 } else { 4 });
}

fn assert_merge(sessions: bool, left: &Left) {
    assert_eq!(left.pending.len(), usize::from(sessions));
    assert_eq!(left.scheduled, sessions.then_some(1));
    assert_eq!(left.shards_of_app(), if sessions { 4 } else { 3 });
}

fn split_agrees(what: &str, sessions: bool, extra: &[Member]) {
    let setup = Setup {
        change: split(),
        extra,
        sessions,
        ..SPLIT
    };
    assert_split(sessions, &same_as_full_scan(what, &setup, applied));
}

fn merge_agrees(what: &str, sessions: bool, extra: &[Member]) {
    let setup = Setup {
        change: merge(),
        grid: &[&[false], SPINE, C0, C1],
        members: &[C0, C0, C1, C1, C1],
        extra,
        sessions,
        ..SPLIT
    };
    assert_merge(sessions, &same_as_full_scan(what, &setup, applied));
}

#[test]
fn a_due_split_leaves_the_state_of_the_full_scan() {
    split_agrees("SPLIT", false, &[]);
}

#[test]
fn scheduling_a_due_split_leaves_the_state_of_the_full_scan() {
    split_agrees("SPLIT", true, &[]);
}

#[test]
fn a_due_merge_leaves_the_state_of_the_full_scan() {
    merge_agrees("MERGE", false, &[]);
}

#[test]
fn scheduling_a_due_merge_leaves_the_state_of_the_full_scan() {
    merge_agrees("MERGE", true, &[]);
}

/// Provers of every standing on the split's parent.
const MIXED_SPLIT: &[Member] = &[
    recorded(&[P], Standing::Active, 900),
    recorded(&[P], Standing::Active, 90),
    recorded(&[P], Standing::Active, 9),
    member(&[P], Standing::Joining),
    recorded(&[P], Standing::Leaving, 400),
    recorded(&[P], Standing::Paused, 40),
    recorded(&[P], Standing::Kicked, 700),
    recorded(&[P], Standing::Evicted, 70),
];

#[test]
fn a_due_split_of_provers_in_every_standing_leaves_the_state_of_the_full_scan() {
    split_agrees("MIXED-SPLIT", false, MIXED_SPLIT);
}

#[test]
fn scheduling_a_due_split_of_provers_in_every_standing_leaves_the_state_of_the_full_scan() {
    split_agrees("MIXED-SPLIT", true, MIXED_SPLIT);
}

/// Provers of every standing on the merged children, three on both.
const MIXED_MERGE: &[Member] = &[
    recorded(&[C0, C1], Standing::Active, 900),
    member(&[C1, C0], Standing::Active),
    recorded(&[C0, C1], Standing::Leaving, 90),
    member(&[C0], Standing::Joining),
    recorded(&[C1], Standing::Leaving, 400),
    recorded(&[C0], Standing::Paused, 40),
    recorded(&[C1], Standing::Kicked, 700),
    recorded(&[C0], Standing::Evicted, 70),
];

#[test]
fn a_due_merge_of_provers_in_every_standing_leaves_the_state_of_the_full_scan() {
    merge_agrees("MIXED-MERGE", false, MIXED_MERGE);
}

#[test]
fn scheduling_a_due_merge_of_provers_in_every_standing_leaves_the_state_of_the_full_scan() {
    merge_agrees("MIXED-MERGE", true, MIXED_MERGE);
}

/// The key of the row of `phase` for the vertex `id` of `domain` in the store.
fn prover_row(phase: &str, domain: [u8; 32], id: [u8; 32]) -> Vec<u8> {
    let vertex = [domain, id].concat();
    let shard = quil_store::encoding::prover_registry_shard();
    quil_store::encoding::hypergraph_vertex_data_key("vertex", phase, &shard, &vertex)
}

/// A row the registry does not read and the full scan does puts a kicked
/// member back on the split's parent, so an archive must read every prover. It
/// says why once, though two changes need the scan.
fn assert_declined(sessions: bool) {
    let west = |bits: &[bool]| shard(&[&[false], bits].concat());
    let also = [PendingShardChange {
        parent: west(&[]),
        children: vec![west(&[true, false]), west(&[true, true])],
        ..split()
    }];
    let setup = Setup {
        change: split(),
        extra: &[
            member(&[P], Standing::Kicked),
            member(&[&[false]], Standing::Active),
            member(&[&[false]], Standing::Active),
        ],
        also: &also,
        sessions,
        ..SPLIT
    };
    let foreign = |world: &World| {
        let kicked = materialize::prover_address_from_pubkey(&key(setup.members.len())).unwrap();
        let row = allocated(&kicked, &shard(P), None);
        world
            .db
            .set(
                &prover_row("adds", [0x77; 32], [0x77; 32]),
                &vertex_tree_to_blob(&row),
            )
            .unwrap();
    };
    let reason = "the prover shard holds a row of another domain";
    let left = forks_agree("DECLINED", &setup, Some(reason), foreign, applied);
    assert_eq!(left.pending.len(), if sessions { 2 } else { 0 });
}

#[test]
fn a_due_split_whose_registry_is_declined_leaves_the_state_of_the_full_scan() {
    assert_declined(false);
}

#[test]
fn scheduling_a_due_split_whose_registry_is_declined_leaves_the_state_of_the_full_scan() {
    assert_declined(true);
}

#[test]
fn a_due_split_on_the_canonical_registry_leaves_the_state_of_the_full_scan() {
    let setup = Setup {
        change: split(),
        extra: MIXED_SPLIT,
        sessions: false,
        ..SPLIT
    };
    let left = canonical_agrees("CANONICAL", &setup, None, |_| {});
    assert_split(false, &left);
}

/// The least senior member's allocation is removed after the registry was read:
/// a pass that still counts it sends another member to another child.
#[test]
fn a_due_split_on_a_stale_canonical_registry_leaves_the_state_of_the_full_scan() {
    let setup = Setup {
        change: split(),
        sessions: false,
        ..SPLIT
    };
    let removed = |world: &World| {
        let allocation = materialize::allocation_address(&key(0), &shard(P)).unwrap();
        world
            .db
            .set(
                &prover_row("removes", GLOBAL_INTRINSIC_ADDRESS, allocation),
                b"removed",
            )
            .unwrap();
    };
    let reason = "the registry is not of the store's latest prover rows";
    let left = canonical_agrees("STALE", &setup, Some(reason), removed);
    assert_split(false, &left);
}

/// Records the error lines it sees.
#[derive(Clone, Default)]
struct ErrorLines(Arc<Mutex<Vec<String>>>);
struct Text<'a>(&'a mut String);
impl tracing::field::Visit for Text<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }
}
impl tracing::Subscriber for ErrorLines {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::ERROR
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = String::new();
        event.record(&mut Text(&mut line));
        self.0.lock().unwrap().push(line);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Run the due pass on `branch` in a trial's first message, out of time at its
/// first write.
fn stop_the_pass(branch: &ExecutionBranch) -> Arc<TrialLimit> {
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
    let lines = ErrorLines::default();
    let stopped = tracing::subscriber::with_default(lines.clone(), || {
        branch.manager().apply_global_due_shard_changes(DUE)
    });
    let stopped = stopped.expect_err("the pass ran past its stop");
    assert!(stopped.to_string().contains("Time"), "{stopped}");
    let lines = lines.0.lock().unwrap();
    assert!(
        lines.is_empty(),
        "STOP-REFUSED: the trial's stop was taken for a refusal: {lines:?}"
    );
    assert_eq!(limit.messages()[0].stop, Some(TrialStop::Time));
    assert_eq!(branch.overlay().stats().delta_entries, written);
    limit
}

/// A leader's trial runs the pass inside its first message. Stopped there for
/// time, the pass says so to its caller, refuses no change and leaves nothing.
/// The frame's own maintenance then treats the split as an execution without
/// the trial does, and so does this node's own execution of the frame.
fn assert_stopped_split(sessions: bool) {
    let setup = Setup {
        change: split(),
        sessions,
        ..SPLIT
    };
    let stopped = same_as_full_scan("TRIAL", &setup, |branch| {
        stop_the_pass(branch).finish();
        applied(branch);
    });
    let world = World::new(&setup);
    let registry = world.registry();
    let executed = || {
        let frame = world.fork(&registry);
        applied(&frame);
        commit(&frame, &setup.change)
    };
    let member = executed();
    assert_split(sessions, &member);
    assert_eq!(member, stopped, "the stopped pass left something");
    let trial = world.fork(&registry);
    stop_the_pass(&trial);
    drop(trial);
    assert_eq!(
        executed(),
        member,
        "LEADER-STATE: a dropped trial's stop changed this node's own execution"
    );
}

/// The pass stops as it schedules the split.
#[test]
fn a_due_split_stopped_in_a_trial_leaves_the_state_of_the_full_scan() {
    assert_stopped_split(true);
}

/// The pass stops as it moves the first member.
#[test]
fn a_due_split_no_session_governs_stopped_in_a_trial_leaves_the_state_of_the_full_scan() {
    assert_stopped_split(false);
}
