//! Real-components materialize harness.
//!
//! Wires the production stack with NO network/consensus layer: one real
//! in-memory RocksDB shared by a `RocksHypergraphStore` + `RocksShardsStore`
//! + `RocksClockStore`, a `HypergraphCrdt` backed by that hypergraph store,
//! an `ExecutionEngineManager`, a `SharedProverRegistry`, and a
//! `FrameMaterializer` wired exactly as `allocator_and_lifecycle.rs` wires it
//! (eviction registry + shared hypergraph store + shard-size source).
//!
//! This is the seam the unit tests with mock registries miss: the registry
//! refreshes from the FLAT per-vertex keyspace while the materializer mutates
//! the CRDT and persists via `commit_frame`. Store-vs-CRDT divergence bugs
//! surface at this seam.

use std::collections::HashMap;
use std::sync::Arc;

use quil_engine::frame_maintenance::{GlobalMaintenance, PROVER_RESET_V3_MARKER_KEY};
use quil_engine::frame_materializer::{
    FrameMaterializer, HeldBoundary, ReconciledHead, UnfinishedExecution,
    GLOBAL_EVICTION_ACTIVATION_FRAME,
};
use quil_execution::global_intrinsic::materialize::{
    create_allocation_vertex_tree, create_prover_vertex_tree,
};
use quil_execution::global_schema::{read_field, write_field};
use quil_execution::prover_registry::{
    boundary_pass_marker, rebuild_vertex_tree_from_blob, vertex_tree_to_blob, SharedProverRegistry,
    BOUNDARY_PASS_EVICTIONS, BOUNDARY_PASS_PENALTIES,
};
use quil_types::consensus::ProverRegistry;
use quil_types::crypto::{InclusionProver, NoopInclusionProver};
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
use quil_types::store::{ClockStore, ShardKey, ShardsStore};

const STATUS_ACTIVE: u8 = 1;

pub struct MaterializeHarness {
    _rocks: quil_store::RocksDb,
    pub hg_store: Arc<quil_store::RocksHypergraphStore>,
    pub shards_store: Arc<quil_store::RocksShardsStore>,
    pub clock_store: Arc<quil_store::RocksClockStore>,
    pub crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    pub registry: Arc<SharedProverRegistry>,
    pub materializer: FrameMaterializer,
    pub prover_address: Vec<u8>,
    inclusion_prover: Arc<dyn InclusionProver>,
}

impl MaterializeHarness {
    pub fn new(archive_mode: bool, inclusion_prover: Arc<dyn InclusionProver>) -> Self {
        let rocks = quil_store::RocksDb::open_in_memory().expect("open in-memory db");
        let db = rocks.inner();
        let hg_store = Arc::new(quil_store::RocksHypergraphStore::new(db.clone()));
        let shards_store = Arc::new(quil_store::RocksShardsStore::new(db.clone()));
        let clock_store = Arc::new(quil_store::RocksClockStore::new(db.clone()));

        // CRDT backed by the REAL hypergraph store — so `commit_frame`
        // persists into the same store the registry refreshes from.
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            hg_store.clone() as Arc<dyn quil_types::store::HypergraphStore>,
            inclusion_prover.clone(),
        ));

        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        let hg_resolver: Arc<dyn quil_execution::hypergraph_intrinsic::HypergraphConfigResolver> =
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver);
        let exec_manager = Arc::new(quil_execution::ExecutionEngineManager::new(
            inclusion_prover.clone(),
            stubs.key_manager.clone(),
            crdt.clone(),
            stubs.circuit_compiler.clone(),
            clock_store.clone() as Arc<dyn ClockStore>,
            hg_resolver,
            true,
        ));

        let registry = Arc::new(SharedProverRegistry::new());
        let prover_address = vec![0x01u8; 32];

        let shard_size_source = shards_store_sizes(&shards_store);

        let materializer = FrameMaterializer::new(
            exec_manager,
            registry.clone() as Arc<dyn ProverRegistry>,
            clock_store.clone() as Arc<dyn ClockStore>,
            crdt.clone(),
            hg_store.clone() as Arc<dyn quil_types::store::HypergraphStore>,
            Arc::new(quil_engine::rewards::OptRewardIssuance),
            prover_address.clone(),
            archive_mode,
        )
        .with_eviction_registry(registry.clone())
        .with_shard_size_source(shard_size_source)
        // Evictions are disabled fleet-wide by default; the harness turns the
        // mutating kick path back on so the eviction-seam test can exercise it.
        .with_evictions_enabled(true);

        Self {
            _rocks: rocks,
            hg_store,
            shards_store,
            clock_store,
            crdt,
            registry,
            materializer,
            prover_address,
            inclusion_prover,
        }
    }

    /// A materializer over this harness's state, stores and registry, wired
    /// as [`Self::new`] wires one, as a process restarted on them builds it:
    /// nothing kept in memory from before (the materialized frame, the epoch
    /// of the last registry refresh).
    pub fn restarted_materializer(&self, archive_mode: bool) -> FrameMaterializer {
        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        let exec_manager = Arc::new(quil_execution::ExecutionEngineManager::new(
            self.inclusion_prover.clone(),
            stubs.key_manager.clone(),
            self.crdt.clone(),
            stubs.circuit_compiler.clone(),
            self.clock_store.clone() as Arc<dyn ClockStore>,
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            true,
        ));
        FrameMaterializer::new(
            exec_manager,
            self.registry.clone() as Arc<dyn ProverRegistry>,
            self.clock_store.clone() as Arc<dyn ClockStore>,
            self.crdt.clone(),
            self.hg_store.clone() as Arc<dyn quil_types::store::HypergraphStore>,
            Arc::new(quil_engine::rewards::OptRewardIssuance),
            self.prover_address.clone(),
            archive_mode,
        )
        .with_eviction_registry(self.registry.clone())
        .with_shard_size_source(shards_store_sizes(&self.shards_store))
        .with_evictions_enabled(true)
    }

    /// Write `value` at the raw store key `key`, as a committed record.
    pub fn put_record(&self, key: &[u8], value: &[u8]) {
        use quil_types::store::HypergraphStore as _;
        let txn = self.hg_store.new_transaction(false).unwrap();
        txn.set(key, value).unwrap();
        txn.commit().unwrap();
    }

    /// Delete the raw store key `key`.
    pub fn delete_record(&self, key: &[u8]) {
        use quil_types::store::HypergraphStore as _;
        let txn = self.hg_store.new_transaction(false).unwrap();
        txn.delete(key).unwrap();
        txn.commit().unwrap();
    }

    /// The committed record at the raw store key `key`.
    pub fn record(&self, key: &[u8]) -> Option<Vec<u8>> {
        use quil_types::store::HypergraphStore as _;
        let txn = self.hg_store.new_transaction(false).unwrap();
        let value = txn.get(key).unwrap();
        txn.abort().unwrap();
        value
    }

    /// Leave the frame at the durable cursor unfinished, as a process does
    /// that stops after the frame's state batch landed, before the frame
    /// completed: its unfinished-execution marker names the frame. The
    /// frame's completion receipt names the same frame, in the same encoding.
    pub fn mark_unfinished_execution(&self) {
        let receipt = self
            .record(&quil_store::encoding::global_execution_checkpoint_key())
            .expect("the frame left its completion receipt");
        self.put_record(
            &quil_store::encoding::global_execution_pending_key(),
            &receipt,
        );
    }

    /// Write a vertex blob straight into the FLAT per-vertex keyspace — the
    /// path hypergraph SYNC uses — WITHOUT touching the CRDT tree. The vertex
    /// is therefore visible to `refresh_from_store` but absent from the
    /// CRDT's in-memory tree: the exact production seam.
    pub fn seed_flat_vertex(&self, addr: &[u8; 32], blob: &[u8]) {
        use quil_types::store::HypergraphStore as _;
        let shard = ShardKey {
            l1: [0; 3],
            l2: [0xFF; 32],
        };
        let mut vk = vec![0xFFu8; 32];
        vk.extend_from_slice(addr);
        let txn = self.hg_store.new_transaction(false).unwrap();
        self.hg_store
            .save_vertex_underlying_txn(txn.as_ref(), "vertex", "adds", &shard, &vk, blob)
            .unwrap();
        txn.commit().unwrap();
    }

    pub fn refresh_registry(&self) {
        self.registry
            .refresh_from_store(self.hg_store.as_ref())
            .unwrap();
    }
}

/// Deterministic shard-size source from the shards store, exactly as
/// production wires it (filter = L2 ++ prefix-byte).
fn shards_store_sizes(
    shards_store: &Arc<quil_store::RocksShardsStore>,
) -> Arc<dyn Fn() -> HashMap<Vec<u8>, u64> + Send + Sync> {
    let ss = shards_store.clone();
    Arc::new(move || {
        let mut out: HashMap<Vec<u8>, u64> = HashMap::new();
        if let Ok(shards) = ss.range_app_shards() {
            for s in shards {
                let l2_start = if s.shard_key.len() >= 3 { 3 } else { 0 };
                let mut filter = s.shard_key[l2_start..].to_vec();
                for p in &s.prefix {
                    filter.push(*p as u8);
                }
                if filter.is_empty() {
                    continue;
                }
                let has = s.size.iter().any(|&b| b != 0);
                out.insert(filter, if has { 1 } else { 0 });
            }
        }
        out
    })
}

/// Build an Active prover vertex blob whose only allocation is Active and
/// long-inactive (last_active = 100) on the given non-global filter.
fn active_inactive_prover(prover_addr: &[u8; 32], filter: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut prover = create_prover_vertex_tree(&vec![0xCDu8; 57], 0).unwrap();
    write_field(&mut prover, "prover:Prover", "Status", &[STATUS_ACTIVE]).unwrap();

    let mut alloc = create_allocation_vertex_tree(prover_addr, filter, 0).unwrap();
    write_field(
        &mut alloc,
        "allocation:ProverAllocation",
        "Status",
        &[STATUS_ACTIVE],
    )
    .unwrap();
    write_field(
        &mut alloc,
        "allocation:ProverAllocation",
        "LastActiveFrameNumber",
        &100u64.to_be_bytes(),
    )
    .unwrap();
    // Record the CURRENT epoch so `effective_status` reads Active (not
    // ExpiredEpoch) at the eviction-activation test frame. Without this the
    // epoch-aware gate (added with the ExpiredEpoch exemption) treats the
    // stale-epoch alloc as expired → not an eviction candidate, so the test
    // never reaches the kick path it exists to cover.
    write_field(
        &mut alloc,
        "allocation:ProverAllocation",
        "Epoch",
        &quil_types::consensus::epoch_for_frame(GLOBAL_EVICTION_ACTIVATION_FRAME + 100)
            .to_be_bytes(),
    )
    .unwrap();

    (vertex_tree_to_blob(&prover), vertex_tree_to_blob(&alloc))
}

/// Build an Active prover whose allocation is FRESHLY active (last_active =
/// `frame`, current epoch) on `filter` — a quorum filler so a shard clears
/// `MIN_SHARD_CONSENSUS_PROVERS` without the filler itself ever becoming an
/// eviction candidate.
fn active_recent_prover(prover_addr: &[u8; 32], filter: &[u8], frame: u64) -> (Vec<u8>, Vec<u8>) {
    let mut prover = create_prover_vertex_tree(&vec![0xCDu8; 57], 0).unwrap();
    write_field(&mut prover, "prover:Prover", "Status", &[STATUS_ACTIVE]).unwrap();

    let mut alloc = create_allocation_vertex_tree(prover_addr, filter, 0).unwrap();
    write_field(
        &mut alloc,
        "allocation:ProverAllocation",
        "Status",
        &[STATUS_ACTIVE],
    )
    .unwrap();
    write_field(
        &mut alloc,
        "allocation:ProverAllocation",
        "LastActiveFrameNumber",
        &frame.to_be_bytes(),
    )
    .unwrap();
    write_field(
        &mut alloc,
        "allocation:ProverAllocation",
        "Epoch",
        &quil_types::consensus::epoch_for_frame(frame).to_be_bytes(),
    )
    .unwrap();

    (vertex_tree_to_blob(&prover), vertex_tree_to_blob(&alloc))
}

/// The first frame of the epoch the eviction fixtures are current in, the
/// only frame of that epoch at which evictions run.
fn eviction_boundary() -> u64 {
    let epoch = quil_types::consensus::epoch_for_frame(GLOBAL_EVICTION_ACTIVATION_FRAME + 100);
    let frame = quil_types::consensus::epoch_start_frame(epoch);
    assert!(
        frame >= GLOBAL_EVICTION_ACTIVATION_FRAME,
        "the fixtures' epoch starts after the eviction activation"
    );
    frame
}

fn frame_at(n: u64) -> GlobalFrame {
    GlobalFrame {
        header: Some(GlobalFrameHeader {
            frame_number: n,
            output: vec![n as u8; 516],
            ..Default::default()
        }),
        requests: Vec::new(),
    }
}

/// Materialize `frame` as a node already synced to its PARENT.
///
/// The materializer enforces an in-order invariant: it refuses to apply a frame
/// that sits ahead of its cursor (`frame_number > last + 1`), because building
/// on state we don't hold forks the prover root. These harnesses jump straight
/// to a high frame number, so seed the cursor to `N-1` first — exactly what
/// production does via `seed_cursor` at startup / after a state jump.
fn materialize_synced(
    m: &FrameMaterializer,
    frame: &GlobalFrame,
) -> quil_types::error::Result<quil_engine::frame_materializer::MaterializeResult> {
    let n = frame.header.as_ref().map(|h| h.frame_number).unwrap_or(0);
    m.seed_cursor(n.saturating_sub(1));
    m.materialize(frame)
}

/// End-to-end: an inactive prover present only in the flat keyspace (the
/// sync seam) is kicked when the materializer materializes a frame past the
/// eviction activation — exercising find_eviction_candidates (registry) →
/// evict (flat-store fallback) → commit → refresh, the full wiring that
/// repeatedly broke and that mock-registry tests can't reach.
#[test]
fn materialize_evicts_inactive_prover_present_only_in_flat_store() {
    let h = MaterializeHarness::new(true, Arc::new(NoopInclusionProver));

    let prover_addr = [0x55u8; 32];
    let filter = vec![0x33u8; 64];
    let (prover_blob, alloc_blob) = active_inactive_prover(&prover_addr, &filter);
    // Flat-keyspace only (CRDT tree never sees them) — the sync seam.
    h.seed_flat_vertex(&prover_addr, &prover_blob);
    h.seed_flat_vertex(&[0xA5u8; 32], &alloc_blob);

    let frame = eviction_boundary();
    // Seed MIN_SHARD_CONSENSUS_PROVERS fresh-active fillers, so evicting the
    // target leaves the shard at its floor (eviction never takes a shard
    // below MIN_SHARD_CONSENSUS_PROVERS effectively-active allocations).
    for i in 0..quil_types::consensus::MIN_SHARD_CONSENSUS_PROVERS as u8 {
        let faddr = [0xB0u8 + i; 32];
        let (fp, fa) = active_recent_prover(&faddr, &filter, frame);
        h.seed_flat_vertex(&faddr, &fp);
        h.seed_flat_vertex(&[0xC0u8 + i; 32], &fa);
    }
    h.refresh_registry();

    // Sanity: the registry (from the flat store) sees the candidate.
    let halts: HashMap<Vec<u8>, u64> = HashMap::new();
    let pre = h.registry.find_eviction_candidates(frame, 360, &halts);
    assert!(
        pre.iter().any(|a| a.prover_address == prover_addr.to_vec()),
        "registry must see the inactive prover as a candidate pre-materialize"
    );

    // Materialize a frame past activation — the materializer's eviction step
    // runs, reads the vertex via the flat-store fallback, kicks it, commits,
    // and refreshes the registry.
    materialize_synced(&h.materializer, &frame_at(frame)).expect("materialize");

    // The kicked allocation must no longer be an eviction candidate (its
    // Status=4 is no longer read as active on refresh).
    let post = h.registry.find_eviction_candidates(frame, 360, &halts);
    assert!(
        !post
            .iter()
            .any(|a| a.prover_address == prover_addr.to_vec()),
        "after materialize the allocation must be kicked and gone from the candidate set \
         (this is the store-vs-CRDT seam that had no end-to-end coverage)"
    );
}

// =====================================================================
// Two-node eviction convergence (the prover-root-mismatch class)
// =====================================================================

/// Seed one idle (long-inactive, current-epoch, effectively-Active) prover +
/// its allocation on `filter` into a harness's flat keyspace, keyed by distinct
/// prover/alloc address bytes. Returns the prover address.
fn seed_idle_prover(
    h: &MaterializeHarness,
    prover_byte: u8,
    alloc_byte: u8,
    filter: &[u8],
) -> Vec<u8> {
    let paddr = [prover_byte; 32];
    let (pb, ab) = active_inactive_prover(&paddr, filter);
    h.seed_flat_vertex(&paddr, &pb);
    h.seed_flat_vertex(&[alloc_byte; 32], &ab);
    paddr.to_vec()
}

/// The global intrinsic (prover) shard root — the `prover_tree_commitment`
/// two archives must agree on.
fn prover_root(h: &MaterializeHarness) -> Vec<u8> {
    let shard = ShardKey {
        l1: [0u8; 3],
        l2: [0xFFu8; 32],
    };
    h.crdt.compute_shard_root("vertex", "adds", &shard)
}

/// TWO independent nodes with the SAME committed prover/allocation state but
/// DIFFERENT per-node coverage-halt maps must produce the IDENTICAL prover root
/// after eviction. This is the invariant behind the archive "prover root
/// MISMATCH" reports: eviction used to consult each node's local
/// `coverage_halt_durations` (a per-node streak counter), so two archives with
/// different coverage streaks evicted different provers → divergent roots. The
/// fix makes the decision census-authoritative (committed-state per-shard quorum
/// exemption); the per-node coverage map is now observability-only.
#[test]
fn two_nodes_with_divergent_coverage_evict_identically() {
    let node_a = MaterializeHarness::new(true, Arc::new(NoopInclusionProver));
    let node_b = MaterializeHarness::new(true, Arc::new(NoopInclusionProver));

    // Above-quorum shard X: one idle prover and MIN fresh ones → the idle one
    // is evictable (the shard CAN run consensus and is progressing, two thirds
    // of its members fresh, so its idle prover is genuinely inactive, and the
    // floor keeps MIN members).
    let filter_x = vec![0x33u8; 64];
    // Under-quorum shard Y: 2 idle provers → exempt on BOTH via the census
    // (2 < MIN_SHARD_CONSENSUS_PROVERS), regardless of any coverage-halt entry.
    let filter_y = vec![0x44u8; 64];

    let frame = eviction_boundary();
    // Seed BOTH nodes with byte-identical committed state.
    let seed_node = |node: &MaterializeHarness| -> Vec<Vec<u8>> {
        let xs = vec![seed_idle_prover(node, 0x10, 0x90, &filter_x)];
        for i in 0..quil_types::consensus::MIN_SHARD_CONSENSUS_PROVERS as u8 {
            let faddr = [0xB0u8 + i; 32];
            let (fp, fa) = active_recent_prover(&faddr, &filter_x, frame);
            node.seed_flat_vertex(&faddr, &fp);
            node.seed_flat_vertex(&[0xC0u8 + i; 32], &fa);
        }
        // Under-quorum shard Y: exactly 2 provers.
        seed_idle_prover(node, 0x50, 0xD0, &filter_y);
        seed_idle_prover(node, 0x51, 0xD1, &filter_y);
        node.refresh_registry();
        xs
    };
    let x_addrs = seed_node(&node_a);
    let _ = seed_node(&node_b);

    // Registry-level determinism: two independently-built registries on the same
    // committed state produce the identical census-driven candidate set — the
    // idle shard-X allocation (shard-Y is exempt: 2 < quorum, and stalled).
    // This is the input the materializer decision consumes (census-only,
    // coverage-map-free).
    let cand_a = node_a
        .registry
        .find_eviction_candidates(frame, 360, &HashMap::new());
    let cand_b = node_b
        .registry
        .find_eviction_candidates(frame, 360, &HashMap::new());
    assert_eq!(
        cand_a, cand_b,
        "independent nodes must agree on the candidate set"
    );
    assert_eq!(
        cand_a.len(),
        1,
        "only shard X's idle prover is a candidate; shard-Y is exempt"
    );
    assert_eq!(
        cand_a[0].prover_address, x_addrs[0],
        "the idle shard-X prover goes"
    );
    assert_eq!(cand_a[0].confirmation_filter, filter_x);

    // DIVERGENT per-node coverage state — the crux. Node A saw no halts; node B's
    // coverage monitor recorded a FULL halt on the under-quorum shard Y (u64::MAX,
    // as it does for any shard below the halt threshold) PLUS a partial halt on X
    // whose duration EXCEEDS the current inactivity window (which, under the old
    // map-driven decision, would have zeroed X's inactivity and made node B evict
    // NOTHING while node A evicted all of shard X → divergent roots). A realistic
    // divergence: two archives with different local streak history.
    node_a
        .materializer
        .set_coverage_halt_durations(HashMap::new());
    let mut b_halts: HashMap<Vec<u8>, u64> = HashMap::new();
    b_halts.insert(filter_y.clone(), u64::MAX); // Y fully halted per B
    b_halts.insert(filter_x.clone(), u64::MAX); // X "halted" per B — worst case
    node_b.materializer.set_coverage_halt_durations(b_halts);

    // End-to-end: materialize the SAME frame on both nodes. The decision is now
    // census-only, so each node's coverage map does NOT affect it — node B's
    // full-halt-on-everything map must NOT stop it from evicting shard X. Assert
    // the resulting prover roots are byte-identical.
    materialize_synced(&node_a.materializer, &frame_at(frame)).expect("materialize A");
    materialize_synced(&node_b.materializer, &frame_at(frame)).expect("materialize B");

    let root_a = prover_root(&node_a);
    let root_b = prover_root(&node_b);
    assert!(
        !root_a.is_empty(),
        "eviction must have mutated the prover tree"
    );
    assert_eq!(
        root_a, root_b,
        "two archives with divergent coverage state must converge to the same prover root"
    );

    // Both nodes kicked the idle shard-X prover (shard X is now at its floor) and
    // spared the under-quorum shard-Y provers (never candidates).
    for node in [&node_a, &node_b] {
        let post = node
            .registry
            .find_eviction_candidates(frame, 360, &HashMap::new());
        assert!(
            post.is_empty(),
            "post-eviction: shard X at its floor, shard-Y exempt → no remaining candidates"
        );
    }
}

/// Evictions run at their epoch's first frame only. A node that boots (or
/// retries a failed registry refresh) later in the epoch refreshes its
/// registry but kicks nothing: the absence it reads there is not what the
/// nodes that ran the pass at the boundary read, so a kick there would split
/// the prover root.
#[test]
fn an_eviction_pass_runs_only_at_its_epochs_first_frame() {
    let h = MaterializeHarness::new(true, Arc::new(NoopInclusionProver));
    let filter = vec![0x36u8; 64];
    let frame = eviction_boundary() + 30;
    let idle = seed_idle_prover(&h, 0x12, 0x92, &filter);
    for i in 0..quil_types::consensus::MIN_SHARD_CONSENSUS_PROVERS as u8 {
        let faddr = [0xB0u8 + i; 32];
        let (fp, fa) = active_recent_prover(&faddr, &filter, frame);
        h.seed_flat_vertex(&faddr, &fp);
        h.seed_flat_vertex(&[0xC0u8 + i; 32], &fa);
    }
    h.refresh_registry();
    let candidate = || {
        h.registry
            .find_eviction_candidates(frame, 360, &HashMap::new())
            .iter()
            .any(|a| a.prover_address == idle)
    };
    assert!(candidate(), "the idle allocation is a candidate");
    // A fresh materializer: the first frame after a boot, 30 frames into the
    // epoch.
    materialize_synced(&h.materializer, &frame_at(frame)).expect("materialize");
    assert!(
        candidate(),
        "DIVERGES: a pass 30 frames into its epoch (after a boot) kicked an allocation"
    );
}

// =====================================================================
// Seniority penalties (#976): inert until their epoch
// =====================================================================

/// Seed prover 0x57 (seniority 10_000), whose confirmed leave departs at the
/// first frame of `epoch` and leaves its shard with three provers: a
/// halt-risk departure that the epoch's boundary pass charges, from the
/// penalty epoch, leaving a seniority of 2_800.
fn seed_departure(node: &MaterializeHarness, epoch: u64) {
    let departure = quil_types::consensus::epoch_start_frame(epoch);
    let filter = vec![0x35u8; 64];
    let paddr = [0x57u8; 32];
    let mut prover = create_prover_vertex_tree(&[0xCDu8; 57], 0).unwrap();
    write_field(&mut prover, "prover:Prover", "Status", &[STATUS_ACTIVE]).unwrap();
    write_field(
        &mut prover,
        "prover:Prover",
        "Seniority",
        &10_000u64.to_be_bytes(),
    )
    .unwrap();
    let cls = "allocation:ProverAllocation";
    let mut alloc = create_allocation_vertex_tree(&paddr, &filter, 0).unwrap();
    write_field(&mut alloc, cls, "Status", &[3u8]).unwrap();
    let leave = quil_types::consensus::epoch_start_frame(epoch - 2) + 10;
    let confirm = quil_types::consensus::epoch_start_frame(epoch - 1) + 5;
    write_field(&mut alloc, cls, "LeaveFrameNumber", &leave.to_be_bytes()).unwrap();
    write_field(
        &mut alloc,
        cls,
        "LeaveConfirmFrameNumber",
        &confirm.to_be_bytes(),
    )
    .unwrap();
    write_field(&mut alloc, cls, "Epoch", &(epoch - 2).to_be_bytes()).unwrap();
    node.seed_flat_vertex(&paddr, &vertex_tree_to_blob(&prover));
    node.seed_flat_vertex(&[0xA7u8; 32], &vertex_tree_to_blob(&alloc));
    for i in 0..3u8 {
        let faddr = [0xB0u8 + i; 32];
        let (fp, fa) = active_recent_prover(&faddr, &filter, departure);
        node.seed_flat_vertex(&faddr, &fp);
        node.seed_flat_vertex(&[0xC0u8 + i; 32], &fa);
    }
    node.refresh_registry();
}

/// Nodes with byte-identical committed state, in which a confirmed leave
/// departs at an epoch boundary and leaves its shard with three provers.
/// Before the penalty epoch nothing is written: an archive (which also runs
/// the inactivity eviction pass) and a regular node reach the same prover
/// root with the epoch unset or not yet reached. Once it is reached, the same
/// frame charges the penalty, the root moves, and both node kinds still
/// agree.
#[test]
fn seniority_penalties_leave_the_prover_root_unchanged_before_their_epoch() {
    let epoch = 940u64;
    let departure = quil_types::consensus::epoch_start_frame(epoch);
    assert!(departure > GLOBAL_EVICTION_ACTIVATION_FRAME);
    let seed = |node: &MaterializeHarness| seed_departure(node, epoch);
    let root_after = |archive: bool, penalty_epoch: Option<u64>| -> (Vec<u8>, u64) {
        let node = MaterializeHarness::new(archive, Arc::new(NoopInclusionProver));
        seed(&node);
        quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(penalty_epoch);
        let result = materialize_synced(&node.materializer, &frame_at(departure));
        quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
        result.expect("materialize");
        let seniority = node
            .registry
            .get_prover_info(&[0x57u8; 32])
            .unwrap()
            .unwrap()
            .seniority;
        (prover_root(&node), seniority)
    };
    let (baseline, seniority) = root_after(false, None);
    assert_eq!(seniority, 10_000);
    assert_eq!(
        root_after(true, None),
        (baseline.clone(), 10_000),
        "epoch unset"
    );
    assert_eq!(
        root_after(true, Some(epoch + 1)),
        (baseline.clone(), 10_000),
        "epoch not reached"
    );
    assert_eq!(
        root_after(false, Some(epoch + 1)),
        (baseline.clone(), 10_000),
        "epoch not reached, regular node"
    );
    let (charged_root, charged) = root_after(true, Some(epoch));
    assert_eq!(
        charged, 2_800,
        "the penalty is persisted and read back by the refresh"
    );
    assert_ne!(
        charged_root, baseline,
        "the penalty changes the prover root once its epoch is reached"
    );
    assert_eq!(
        root_after(false, Some(epoch)),
        (charged_root, 2_800),
        "a regular node reaches the archive's root"
    );
}

// =====================================================================
// The epoch's registry pass: at its boundary, once (restart, failure, reset)
// =====================================================================

/// The epoch of the departure fixture ([`seed_departure`]).
const DEPARTURE_EPOCH: u64 = 940;

/// The departing prover's seniority, as the registry reads it.
fn departing_seniority(node: &MaterializeHarness) -> u64 {
    node.registry
        .get_prover_info(&[0x57u8; 32])
        .unwrap()
        .unwrap()
        .seniority
}

/// [`active_recent_prover`] whose allocation missed `missed` consecutive
/// frames of its committee (`AbsentFrameCount`), as GLOBAL execution counts.
fn absent_prover(
    prover_addr: &[u8; 32],
    filter: &[u8],
    frame: u64,
    missed: u64,
) -> (Vec<u8>, Vec<u8>) {
    let (prover, alloc) = active_recent_prover(prover_addr, filter, frame);
    let mut alloc = rebuild_vertex_tree_from_blob(&alloc);
    write_field(
        &mut alloc,
        "allocation:ProverAllocation",
        "AbsentFrameCount",
        &missed.to_be_bytes(),
    )
    .unwrap();
    (prover, vertex_tree_to_blob(&alloc))
}

/// A process that stopped after its boundary frame's state batch landed,
/// before the frame's registry pass, runs that pass at startup on the state
/// the frame committed: the pass runs at no other frame. It runs once: the
/// node reaches the prover root and the charge of a node that ran the
/// boundary without stopping, at the boundary and at the next frame.
#[test]
fn a_restart_after_the_boundary_commit_runs_the_boundary_pass_once() {
    let boundary = quil_types::consensus::epoch_start_frame(DEPARTURE_EPOCH);
    let state_of = |node: &MaterializeHarness| (prover_root(node), departing_seniority(node));
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(
        DEPARTURE_EPOCH,
    ));

    let uninterrupted = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    seed_departure(&uninterrupted, DEPARTURE_EPOCH);
    materialize_synced(&uninterrupted.materializer, &frame_at(boundary)).expect("boundary");
    let at_boundary = state_of(&uninterrupted);
    assert_eq!(
        at_boundary.1, 2_800,
        "the boundary pass charges the departure"
    );
    uninterrupted
        .materializer
        .materialize(&frame_at(boundary + 1))
        .expect("next frame");
    let at_next = state_of(&uninterrupted);

    // The boundary frame's state batch lands without its pass (penalties
    // off while it executes), and the frame stays unfinished: the process
    // stopped between the two.
    let stopped = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    seed_departure(&stopped, DEPARTURE_EPOCH);
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    materialize_synced(&stopped.materializer, &frame_at(boundary)).expect("state batch");
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(
        DEPARTURE_EPOCH,
    ));
    stopped.mark_unfinished_execution();
    assert_eq!(departing_seniority(&stopped), 10_000, "nothing charged");

    let restarted = stopped.restarted_materializer(false);
    assert_eq!(
        restarted
            .recover_unfinished_execution()
            .expect("startup recovery"),
        Some(UnfinishedExecution::Applied(boundary))
    );
    assert_eq!(
        state_of(&stopped),
        at_boundary,
        "DIVERGES: startup left the boundary pass of a frame whose state batch landed unrun"
    );
    restarted
        .materialize(&frame_at(boundary + 1))
        .expect("next frame");
    let next = state_of(&stopped);
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    assert_eq!(
        next, at_next,
        "DIVERGES: the boundary pass ran again after its startup run"
    );
}

/// A boundary pass marker damaged before the boundary is replaced by the
/// boundary frame's own state batch, which opens the epoch's pass with no
/// stage done: the pass runs, and records its stage.
#[test]
fn a_damaged_marker_before_the_boundary_is_replaced_and_the_pass_runs() {
    let boundary = quil_types::consensus::epoch_start_frame(DEPARTURE_EPOCH);
    let node = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    seed_departure(&node, DEPARTURE_EPOCH);
    node.put_record(
        &quil_store::encoding::global_boundary_pass_key(),
        &[0xEE; 3],
    );
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(
        DEPARTURE_EPOCH,
    ));
    let result = materialize_synced(&node.materializer, &frame_at(boundary));
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    if let Err(error) = result {
        panic!("DIVERGES: a marker damaged before the boundary held it: {error}");
    }
    assert_eq!(departing_seniority(&node), 2_800, "the pass ran");
    let mut recorded = DEPARTURE_EPOCH.to_be_bytes().to_vec();
    recorded.push(BOUNDARY_PASS_PENALTIES);
    assert_eq!(
        node.record(&quil_store::encoding::global_boundary_pass_key()),
        Some(recorded)
    );
}

/// A boundary pass held by a local fault (here its marker damaged after the
/// boundary frame's state batch landed) fails its frame after its tries,
/// with nothing applied, and no later frame executes in its place. The held
/// frame is retried in place, each failed retry waiting longer; once the
/// fault clears, the pass runs once and the node reaches the root of a node
/// that ran the boundary without a fault.
#[test]
fn a_held_boundary_pass_recovers_in_place_once_its_fault_clears() {
    let boundary = quil_types::consensus::epoch_start_frame(DEPARTURE_EPOCH);
    let marker = quil_store::encoding::global_boundary_pass_key();
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(
        DEPARTURE_EPOCH,
    ));
    let uninterrupted = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    seed_departure(&uninterrupted, DEPARTURE_EPOCH);
    materialize_synced(&uninterrupted.materializer, &frame_at(boundary)).expect("boundary");
    let at_boundary = (
        prover_root(&uninterrupted),
        departing_seniority(&uninterrupted),
    );

    // The boundary frame's state batch landed (penalties off while it ran),
    // the process stopped, and the marker was damaged since.
    let held = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    seed_departure(&held, DEPARTURE_EPOCH);
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    materialize_synced(&held.materializer, &frame_at(boundary)).expect("state batch");
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(
        DEPARTURE_EPOCH,
    ));
    held.mark_unfinished_execution();
    held.put_record(&marker, &[0xEE; 3]);
    let restarted = held.restarted_materializer(false);
    let started = std::time::Instant::now();
    match restarted.recover_unfinished_execution() {
        Ok(outcome) => {
            panic!("DIVERGES: startup completed a frame whose boundary pass could not run: {outcome:?}")
        }
        Err(error) => assert!(
            error
                .to_string()
                .contains("malformed epoch boundary pass marker"),
            "{error}"
        ),
    }
    // Five tries, the wait between them doubling from 250 ms.
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(3_750),
        "not tried again on its boundary state"
    );
    assert_eq!(departing_seniority(&held), 10_000, "nothing applied");
    assert!(held
        .record(&quil_store::encoding::global_execution_pending_key())
        .is_some());
    match restarted.materialize(&frame_at(boundary + 1)) {
        Err(error) if error.to_string().contains("recovery before retry") => {}
        other => panic!(
            "DIVERGES: a frame after a held boundary pass executed: {:?}",
            other.map(|_| ())
        ),
    }
    // The first retry waits; once its wait passed it runs, fails while the
    // fault lasts, and doubles the wait.
    let HeldBoundary::Retry(first) = restarted.retry_held_boundary_pass() else {
        panic!("DIVERGES: a held frame is not retried in place");
    };
    std::thread::sleep(first);
    let wait = match restarted.retry_held_boundary_pass() {
        HeldBoundary::Retry(wait) => wait,
        other => panic!("DIVERGES: a held frame was not retried while its fault lasts: {other:?}"),
    };
    assert!(wait >= std::time::Duration::from_secs(2));
    held.delete_record(&marker);
    std::thread::sleep(wait);
    let retried = restarted.retry_held_boundary_pass();
    let recovered = (prover_root(&held), departing_seniority(&held));
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    assert!(
        matches!(&retried, HeldBoundary::Recovered(r) if r.frame == boundary),
        "DIVERGES: the held frame did not recover in place once its fault cleared: {retried:?}"
    );
    assert_eq!(
        recovered, at_boundary,
        "DIVERGES: the pass recovered in place does not reach the uninterrupted root"
    );
    assert_eq!(restarted.retry_held_boundary_pass(), HeldBoundary::NotHeld);
}

/// A held boundary pass whose in-place retry finds mutations another
/// component staged (a commit in progress) waits for them as for any local
/// fault, instead of stopping the node: they are not the pass's own. Once
/// they are gone, the retry recovers the frame to the uninterrupted root.
#[test]
fn a_held_boundary_pass_waits_out_mutations_another_component_staged() {
    let boundary = quil_types::consensus::epoch_start_frame(DEPARTURE_EPOCH);
    let marker = quil_store::encoding::global_boundary_pass_key();
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(
        DEPARTURE_EPOCH,
    ));
    let uninterrupted = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    seed_departure(&uninterrupted, DEPARTURE_EPOCH);
    materialize_synced(&uninterrupted.materializer, &frame_at(boundary)).expect("boundary");
    let at_boundary = (
        prover_root(&uninterrupted),
        departing_seniority(&uninterrupted),
    );

    // Held at startup, as in the test above; then the fault clears while
    // another component has a write staged.
    let held = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    seed_departure(&held, DEPARTURE_EPOCH);
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    materialize_synced(&held.materializer, &frame_at(boundary)).expect("state batch");
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(
        DEPARTURE_EPOCH,
    ));
    held.mark_unfinished_execution();
    held.put_record(&marker, &[0xEE; 3]);
    let restarted = held.restarted_materializer(false);
    assert!(
        restarted.recover_unfinished_execution().is_err(),
        "DIVERGES: startup completed a frame whose boundary pass could not run"
    );
    held.delete_record(&marker);
    let other = quil_execution::hypergraph_state::HypergraphState::new(held.crdt.clone());
    let va = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
    let blob = vertex_tree_to_blob(&create_prover_vertex_tree(&[0xEEu8; 57], 0).unwrap());
    other
        .set(
            &quil_execution::domains::GLOBAL,
            &[0x99u8; 32],
            &va,
            boundary,
            blob,
        )
        .unwrap();
    other.commit().unwrap();
    assert!(held.crdt.has_staged_mutations());

    let HeldBoundary::Retry(first) = restarted.retry_held_boundary_pass() else {
        panic!("a held frame waits before its first retry");
    };
    std::thread::sleep(first);
    let wait = match restarted.retry_held_boundary_pass() {
        HeldBoundary::Retry(wait) => wait,
        other => panic!(
            "STAGED_EXIT: a held frame stopped the node over mutations it did not stage: {other:?}"
        ),
    };
    held.crdt.discard_staged_mutations().unwrap();
    std::thread::sleep(wait);
    let retried = restarted.retry_held_boundary_pass();
    let recovered = (prover_root(&held), departing_seniority(&held));
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    assert!(
        matches!(&retried, HeldBoundary::Recovered(r) if r.frame == boundary),
        "the held frame recovers once the staged mutations are gone: {retried:?}"
    );
    assert_eq!(recovered, at_boundary);
}

/// The durable GLOBAL cursor of `node`'s store.
fn durable_cursor(node: &MaterializeHarness) -> Option<u64> {
    node.record(&quil_store::encoding::global_materialized_cursor_key())
        .map(|bytes| u64::from_be_bytes(bytes.as_slice().try_into().unwrap()))
}

/// A prover-tree reconcile that converges while a boundary frame is held
/// adopts nothing: its cursor would pass the frame the unfinished-execution
/// marker names, and the held frame could then never recover. Once the
/// fault clears, the frame recovers in place to the uninterrupted root, and
/// the next reconcile adopts its head.
#[test]
fn a_reconcile_waits_out_a_held_boundary_frame_then_resumes() {
    let boundary = quil_types::consensus::epoch_start_frame(DEPARTURE_EPOCH);
    let marker = quil_store::encoding::global_boundary_pass_key();
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(
        DEPARTURE_EPOCH,
    ));
    let uninterrupted = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    seed_departure(&uninterrupted, DEPARTURE_EPOCH);
    materialize_synced(&uninterrupted.materializer, &frame_at(boundary)).expect("boundary");
    let at_boundary = (
        prover_root(&uninterrupted),
        departing_seniority(&uninterrupted),
    );

    // Held at startup, as in the tests above.
    let held = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    seed_departure(&held, DEPARTURE_EPOCH);
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    materialize_synced(&held.materializer, &frame_at(boundary)).expect("state batch");
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(
        DEPARTURE_EPOCH,
    ));
    held.mark_unfinished_execution();
    held.put_record(&marker, &[0xEE; 3]);
    let restarted = held.restarted_materializer(false);
    assert!(
        restarted.recover_unfinished_execution().is_err(),
        "SETUP: the boundary pass must hold its frame"
    );

    // A reconcile converges to a later head meanwhile.
    let head = boundary + 5;
    let adopted = restarted.adopt_reconciled_head(head, [&[]; 4]);
    held.delete_record(&marker);
    let HeldBoundary::Retry(first) = restarted.retry_held_boundary_pass() else {
        panic!("SETUP: a held frame waits before its first retry");
    };
    std::thread::sleep(first);
    let retried = restarted.retry_held_boundary_pass();
    let recovered = (prover_root(&held), departing_seniority(&held));
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    assert!(
        matches!(&retried, HeldBoundary::Recovered(r) if r.frame == boundary),
        "PAST_HOLD: the held frame no longer recovers after a reconcile adopted {adopted:?}: {retried:?}"
    );
    assert_eq!(
        adopted.unwrap(),
        ReconciledHead::Held(boundary),
        "PAST_HOLD: a reconcile adopted its head while the boundary frame was held"
    );
    assert_eq!(recovered, at_boundary);

    // The hold ended: the next reconcile adopts its head.
    let adopted = restarted.adopt_reconciled_head(head, [&[]; 4]).unwrap();
    assert_eq!(
        adopted,
        ReconciledHead::Adopted {
            from: boundary,
            to: head
        },
        "NO_RESUME: the reconcile after the hold did not adopt its head"
    );
    assert_eq!(durable_cursor(&held), Some(head));
    assert_eq!(restarted.last_materialized_frame(), head);
}

/// A reconcile adopts nothing while the unfinished-execution marker of an
/// earlier process stands, before startup resolved it: here no frame is
/// held in this process, and only the marker names the frame. Once startup
/// resolved it, the reconcile adopts its head.
#[test]
fn a_reconcile_adopts_nothing_while_an_unfinished_execution_stands() {
    let boundary = quil_types::consensus::epoch_start_frame(DEPARTURE_EPOCH);
    let node = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    materialize_synced(&node.materializer, &frame_at(boundary)).expect("state batch");
    node.mark_unfinished_execution();
    let restarted = node.restarted_materializer(false);
    assert_eq!(restarted.boundary_held_frame(), None, "SETUP: nothing held");
    let head = boundary + 5;
    assert_eq!(
        restarted.adopt_reconciled_head(head, [&[]; 4]).unwrap(),
        ReconciledHead::Held(boundary),
        "PAST_UNFINISHED: a reconcile adopted its head while an unfinished execution stood"
    );
    assert_eq!(durable_cursor(&node), Some(boundary));
    assert_eq!(
        restarted.recover_unfinished_execution().unwrap(),
        Some(UnfinishedExecution::Applied(boundary))
    );
    assert_eq!(
        restarted.adopt_reconciled_head(head, [&[]; 4]).unwrap(),
        ReconciledHead::Adopted {
            from: boundary,
            to: head
        }
    );
    assert_eq!(durable_cursor(&node), Some(head));
}

/// A reconcile marks the boundary pass of its synced head's epoch done in
/// the batch that moves the cursor: the synced state holds that pass, and a
/// marker left from this node's own run (here an earlier epoch's) would
/// describe a state the store no longer has.
#[test]
fn a_reconcile_marks_the_boundary_pass_of_its_synced_epoch_done() {
    let boundary = quil_types::consensus::epoch_start_frame(DEPARTURE_EPOCH);
    let node = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    let marker = quil_store::encoding::global_boundary_pass_key();
    node.put_record(
        &marker,
        &boundary_pass_marker(DEPARTURE_EPOCH - 1, BOUNDARY_PASS_PENALTIES),
    );
    let head = boundary + 5;
    assert_eq!(
        node.materializer
            .adopt_reconciled_head(head, [&[]; 4])
            .unwrap(),
        ReconciledHead::Adopted { from: 0, to: head }
    );
    assert_eq!(
        node.record(&marker),
        Some(boundary_pass_marker(
            DEPARTURE_EPOCH,
            BOUNDARY_PASS_PENALTIES | BOUNDARY_PASS_EVICTIONS
        )),
        "STALE_MARKER: the reconcile left the boundary pass marker of a state the store no longer has"
    );
    assert_eq!(durable_cursor(&node), Some(head));
}

/// A reconcile records the synced root at the cursor it leaves, where the
/// vote gate and the next frame's check read it: at the head it moved an
/// archive behind up to, and at a head the cursor had already reached, over
/// the root this node diverged to there.
#[test]
fn a_reconcile_records_the_synced_root_at_its_cursor() {
    let boundary = quil_types::consensus::epoch_start_frame(DEPARTURE_EPOCH);
    let node = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    materialize_synced(&node.materializer, &frame_at(boundary)).expect("executed");
    let own = node.crdt.prover_root_at(boundary);
    let sync = |address: u8| {
        let state = quil_execution::hypergraph_state::HypergraphState::new(node.crdt.clone());
        let va = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
        let blob = vertex_tree_to_blob(&create_prover_vertex_tree(&[address; 57], 0).unwrap());
        state
            .set(
                &quil_execution::domains::GLOBAL,
                &[address; 32],
                &va,
                boundary,
                blob,
            )
            .unwrap();
        state.commit().unwrap();
        node.crdt.commit(boundary).unwrap();
        prover_root(&node)
    };

    let head = boundary + 5;
    let synced = sync(0x71);
    node.materializer
        .adopt_reconciled_head(head, [&[]; 4])
        .unwrap();
    assert_eq!(
        (
            node.crdt.prover_root_at(boundary),
            node.crdt.prover_root_at(head)
        ),
        (own, Some(synced.clone())),
        "ROOT_NOT_AT_CURSOR: the synced root was not recorded at the head the reconcile adopted"
    );

    let again = sync(0x72);
    assert_ne!(again, synced, "SETUP: another state");
    assert_eq!(
        node.materializer
            .adopt_reconciled_head(head, [&[]; 4])
            .unwrap(),
        ReconciledHead::Adopted {
            from: head,
            to: head
        }
    );
    assert_eq!(
        node.crdt.prover_root_at(head),
        Some(again),
        "STALE_ROOT: a reconcile at a head already reached left the root of before it"
    );
}

/// An archive's boundary pass has two stages, penalties then evictions, each
/// recorded when it lands. A process that stopped after the penalty stage
/// landed (a regular node runs only that stage) runs the eviction stage at
/// startup as an archive, and reaches the root of an archive that ran both
/// without stopping.
#[test]
fn a_restart_between_the_boundary_stages_runs_the_missing_stage() {
    let boundary = quil_types::consensus::epoch_start_frame(DEPARTURE_EPOCH);
    let filter = vec![0x39u8; 64];
    let seed = |node: &MaterializeHarness| {
        seed_departure(node, DEPARTURE_EPOCH);
        // An allocation inactive since frame 100, renewed for this epoch.
        let idle = [0x49u8; 32];
        let (pb, ab) = active_recent_prover(&idle, &filter, boundary);
        let mut alloc = rebuild_vertex_tree_from_blob(&ab);
        write_field(
            &mut alloc,
            "allocation:ProverAllocation",
            "LastActiveFrameNumber",
            &100u64.to_be_bytes(),
        )
        .unwrap();
        node.seed_flat_vertex(&idle, &pb);
        node.seed_flat_vertex(&[0xA9u8; 32], &vertex_tree_to_blob(&alloc));
        for i in 0..quil_types::consensus::MIN_SHARD_CONSENSUS_PROVERS as u8 {
            let faddr = [0xD0u8 + i; 32];
            let (fp, fa) = active_recent_prover(&faddr, &filter, boundary);
            node.seed_flat_vertex(&faddr, &fp);
            node.seed_flat_vertex(&[0xE0u8 + i; 32], &fa);
        }
        node.refresh_registry();
    };
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(
        DEPARTURE_EPOCH,
    ));
    let both = MaterializeHarness::new(true, Arc::new(NoopInclusionProver));
    seed(&both);
    materialize_synced(&both.materializer, &frame_at(boundary)).expect("boundary");
    let expected = prover_root(&both);

    let stopped = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
    seed(&stopped);
    materialize_synced(&stopped.materializer, &frame_at(boundary)).expect("penalty stage");
    assert_ne!(
        prover_root(&stopped),
        expected,
        "DIVERGES: the eviction stage did not run after the penalty stage landed in its pass"
    );
    stopped.mark_unfinished_execution();
    let restarted = stopped.restarted_materializer(true);
    let recovered = restarted
        .recover_unfinished_execution()
        .expect("startup recovery");
    let root = prover_root(&stopped);
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    assert_eq!(recovered, Some(UnfinishedExecution::Applied(boundary)));
    assert_eq!(
        root, expected,
        "DIVERGES: startup after the penalty stage landed did not run the missing eviction stage"
    );
}
/// A prover-tree reset executed inside an epoch re-arms the registry
/// refresh, which reads the state at the reset frame: that refresh is
/// read-only. A pass there would evict, on the absence counted since the
/// boundary, an allocation the boundary pass kept and a node that synced
/// across the reset keeps.
#[test]
fn a_reset_inside_an_epoch_runs_no_registry_pass() {
    let boundary = quil_types::consensus::epoch_start_frame(DEPARTURE_EPOCH);
    let reset = boundary + 30;
    std::env::set_var("QUIL_PROVER_RESET_V3_FRAME", reset.to_string());
    assert_eq!(
        quil_execution::global_intrinsic::materialize::quil_prover_reset_v3_frame(),
        reset,
        "the reset frame is read once, after it is set"
    );
    let filter = vec![0x38u8; 64];
    let absent = [0x47u8; 32];
    let root_after_reset_frame = |executes_reset: bool| -> Vec<u8> {
        let node = MaterializeHarness::new(false, Arc::new(NoopInclusionProver));
        for i in 0..5u8 {
            let faddr = [0xB0u8 + i; 32];
            let (fp, fa) = active_recent_prover(&faddr, &filter, boundary);
            node.seed_flat_vertex(&faddr, &fp);
            node.seed_flat_vertex(&[0xC0u8 + i; 32], &fa);
        }
        let seed_absent = |missed: u64| {
            let (pb, ab) = absent_prover(&absent, &filter, boundary, missed);
            node.seed_flat_vertex(&absent, &pb);
            node.seed_flat_vertex(&[0xA8u8; 32], &ab);
        };
        // One frame short of the eviction count at the boundary: kept.
        seed_absent(quil_types::consensus::ABSENCE_EVICTION_FRAMES - 1);
        node.refresh_registry();
        // The reset ran before (its marker is set): here it only refreshes.
        node.put_record(PROVER_RESET_V3_MARKER_KEY, &[1]);
        let materializer = node.restarted_materializer(false);
        let materializer = if executes_reset {
            materializer.with_global_maintenance(GlobalMaintenance::new(
                1,
                String::new(),
                Vec::new(),
            ))
        } else {
            materializer
        };
        materialize_synced(&materializer, &frame_at(boundary)).expect("boundary");
        // GLOBAL execution counted the frames since the boundary as missed.
        seed_absent(quil_types::consensus::ABSENCE_EVICTION_FRAMES + 29);
        materialize_synced(&materializer, &frame_at(reset)).expect("reset frame");
        prover_root(&node)
    };
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(
        DEPARTURE_EPOCH,
    ));
    let synced_across = root_after_reset_frame(false);
    let executed = root_after_reset_frame(true);
    quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
    assert_eq!(
        executed, synced_across,
        "DIVERGES: a reset inside the epoch ran a registry pass that evicted an allocation the boundary pass kept"
    );
}

// =====================================================================
// Shard split: real materialize + authorization (real RocksShardsStore)
// =====================================================================

/// Permissive key manager so the test drives the AUTHORIZATION + grid-write
/// paths without real BLS signing (the BLS path is covered by quil-execution
/// verify tests). Only `validate_signature` matters here.
struct AcceptAllKeyManager;
impl quil_types::crypto::KeyManager for AcceptAllKeyManager {
    fn validate_signature(
        &self,
        _key_type: quil_types::crypto::KeyType,
        _public_key: &[u8],
        _message: &[u8],
        _signature: &[u8],
        _domain: &[u8],
    ) -> quil_types::error::Result<bool> {
        Ok(true)
    }
}

/// Build a GlobalIntrinsic wired with a real RocksShardsStore + registry,
/// plus a HypergraphState, returning everything needed to drive
/// `invoke_step` for a ShardSplit.
fn split_fixture() -> (
    quil_execution::global_intrinsic::intrinsic::GlobalIntrinsic,
    quil_execution::hypergraph_state::HypergraphState,
    Arc<quil_store::RocksShardsStore>,
    Arc<quil_execution::prover_registry::SharedProverRegistry>,
    Arc<quil_store::RocksHypergraphStore>,
) {
    let rocks = quil_store::RocksDb::open_in_memory().unwrap();
    let db = rocks.inner();
    let hg_store = Arc::new(quil_store::RocksHypergraphStore::new(db.clone()));
    let shards_store = Arc::new(quil_store::RocksShardsStore::new(db.clone()));
    let kvdb: Arc<dyn quil_types::store::KvDb> = Arc::new(rocks);

    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        hg_store.clone() as Arc<dyn quil_types::store::HypergraphStore>,
        Arc::new(NoopInclusionProver),
    ));
    let state = quil_execution::hypergraph_state::HypergraphState::new(crdt.clone());
    let registry = Arc::new(quil_execution::prover_registry::SharedProverRegistry::new());

    let gi = quil_execution::global_intrinsic::intrinsic::GlobalIntrinsic::new_with_stores(
        Arc::new(AcceptAllKeyManager),
        None,
        None,
        Some(shards_store.clone() as Arc<dyn quil_types::store::ShardsStore>),
        Some(kvdb),
    )
    .with_frame_header_deps(
        registry.clone() as Arc<dyn ProverRegistry>,
        Arc::new(quil_engine::rewards::OptRewardIssuance),
    )
    // The active-global-prover gate reads COMMITTED state, and skips itself
    // entirely when the hypergraph slot is empty (followers trust the finalized
    // frame's QC instead). Without this the authorization check below is vacuous
    // and a non-global proposer is accepted.
    .with_kick_verify_deps(
        Arc::new(quil_crypto::FalconKeyConstructor),
        crdt.clone(),
        Arc::new(NoopInclusionProver),
    );

    (gi, state, shards_store, registry, hg_store)
}

/// Seed a global prover (empty-filter Active allocation) into the flat
/// keyspace (for the registry / authorization) AND its prover vertex into
/// the HypergraphState (for the BLS pubkey extraction in verify).
fn seed_global_prover(
    state: &quil_execution::hypergraph_state::HypergraphState,
    hg_store: &Arc<quil_store::RocksHypergraphStore>,
    registry: &Arc<quil_execution::prover_registry::SharedProverRegistry>,
    pubkey: &[u8],
    alloc_flat_byte: u8,
    filter: &[u8],
) -> [u8; 32] {
    use quil_types::store::HypergraphStore as _;
    // Prover address is poseidon(pubkey); verify_addressed_bls binds the sig
    // address to it, so we store the prover there and sign with it.
    let prover_addr =
        quil_execution::global_intrinsic::materialize::prover_address_from_pubkey(pubkey).unwrap();

    let mut prover = create_prover_vertex_tree(pubkey, 0).unwrap();
    write_field(&mut prover, "prover:Prover", "Status", &[STATUS_ACTIVE]).unwrap();
    let prover_blob = vertex_tree_to_blob(&prover);

    let mut alloc = create_allocation_vertex_tree(&prover_addr, filter, 0).unwrap();
    write_field(
        &mut alloc,
        "allocation:ProverAllocation",
        "Status",
        &[STATUS_ACTIVE],
    )
    .unwrap();
    let alloc_blob = vertex_tree_to_blob(&alloc);

    let shard = ShardKey {
        l1: [0; 3],
        l2: [0xFF; 32],
    };
    let txn = hg_store.new_transaction(false).unwrap();
    let mut vkp = vec![0xFFu8; 32];
    vkp.extend_from_slice(&prover_addr);
    hg_store
        .save_vertex_underlying_txn(txn.as_ref(), "vertex", "adds", &shard, &vkp, &prover_blob)
        .unwrap();
    // The gate looks the allocation up at `allocation_address(pubkey, <empty>)`,
    // not at an arbitrary flat key: `verify_shard_op_signer_is_active_global`
    // reads the signer's PublicKey out of the prover tree and derives the
    // GLOBAL-filter allocation address from it. Seeding elsewhere makes a global
    // prover unfindable; deriving it from this prover's own filter is what makes
    // the non-global case miss (and so be rejected).
    let alloc_addr =
        quil_execution::global_intrinsic::materialize::allocation_address(pubkey, filter).unwrap();
    let _ = alloc_flat_byte;
    let mut vka = vec![0xFFu8; 32];
    vka.extend_from_slice(&alloc_addr);
    hg_store
        .save_vertex_underlying_txn(txn.as_ref(), "vertex", "adds", &shard, &vka, &alloc_blob)
        .unwrap();
    txn.commit().unwrap();
    registry.refresh_from_store(hg_store.as_ref()).unwrap();

    // Prover vertex into the state changeset so verify's `state.get` finds
    // the pubkey at (GLOBAL, prover_addr).
    let va = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
    state
        .set(
            &quil_execution::domains::GLOBAL,
            &prover_addr[..],
            &va,
            1,
            prover_blob,
        )
        .unwrap();
    prover_addr
}

fn shard_split_bytes(shard_address: &[u8], proposer: &[u8; 32]) -> Vec<u8> {
    use quil_execution::global_intrinsic::addressed_signature::AddressedSignature;
    use quil_execution::global_intrinsic::prover_ops::ShardSplit;
    let c0 = {
        let mut c = shard_address.to_vec();
        c.push(0x00);
        c
    };
    let c1 = {
        let mut c = shard_address.to_vec();
        c.push(0x80);
        c
    };
    ShardSplit {
        shard_address: shard_address.to_vec(),
        proposed_shards: vec![c0, c1],
        frame_number: 1,
        public_key_signature_bls48581: Some(AddressedSignature {
            signature: vec![0u8; 666],
            address: proposer.to_vec(),
        }),
    }
    .to_canonical_bytes()
    .unwrap()
}

fn shard_merge_bytes(parent: &[u8], children: &[Vec<u8>], proposer: &[u8; 32]) -> Vec<u8> {
    use quil_execution::global_intrinsic::addressed_signature::AddressedSignature;
    use quil_execution::global_intrinsic::prover_ops::ShardMerge;
    ShardMerge {
        shard_addresses: children.to_vec(),
        parent_address: parent.to_vec(),
        frame_number: 1,
        public_key_signature_bls48581: Some(AddressedSignature {
            signature: vec![0u8; 666],
            address: proposer.to_vec(),
        }),
    }
    .to_canonical_bytes()
    .unwrap()
}

/// The intrinsic stages metadata with its message. Only the enclosing frame
/// commit publishes the grid, state and cursor; abort then clears the message
/// changeset so later frames cannot restage an earlier pending change.
fn commit_fixture_frame(state: &quil_execution::hypergraph_state::HypergraphState, frame: u64) {
    state.commit().unwrap();
    let cursor = quil_store::encoding::global_materialized_cursor_key();
    state
        .crdt()
        .commit_with_global_cursor(frame, &cursor)
        .unwrap();
    state.abort();
    assert_eq!(state.crdt().read_frame_cursor(&cursor).unwrap(), frame);
}

#[test]
fn shard_split_by_global_prover_registers_enumerable_child_and_rejects_non_global() {
    let quil = quil_execution::domains::QUIL_TOKEN;
    // A depth-1 QUIL shard filter (33 bytes).
    let mut shard_address = quil.to_vec();
    shard_address.push(0x05);

    // --- Global proposer: split is STAGED at proposal time, applied at E+2. ---
    {
        let (gi, state, shards_store, registry, hg_store) = split_fixture();
        // Empty filter ⇒ global prover ⇒ authorized to propose splits.
        let proposer =
            seed_global_prover(&state, &hg_store, &registry, &vec![0xCDu8; 57], 0x88, &[]);
        let bytes = shard_split_bytes(&shard_address, &proposer);
        // Propose in epoch 0 (frame 1).
        gi.invoke_step(1, &bytes, &state)
            .expect("global proposer split must be accepted");
        assert!(
            shards_store.all_pending_shard_changes().unwrap().is_empty(),
            "an uncommitted proposal cannot publish pending metadata"
        );
        commit_fixture_frame(&state, 1);

        let count_children = |store: &dyn quil_types::store::ShardsStore| -> usize {
            store
                .range_app_shards()
                .unwrap()
                .iter()
                .filter(|s| s.shard_key.len() == 35 && s.shard_key[3..35] == quil[..])
                .count()
        };

        // Epoch-aligned: the topology flip is DEFERRED to E+2. The children are
        // not yet enumerable, but a pending change is staged for epoch 2.
        assert_eq!(
            count_children(shards_store.as_ref()),
            0,
            "split must be staged, not immediate"
        );
        let pending = shards_store.all_pending_shard_changes().unwrap();
        assert_eq!(pending.len(), 1, "one pending split recorded");
        assert_eq!(
            pending[0].effective_epoch, 2,
            "frame 1 (epoch 0) → effective epoch 2"
        );
        assert!(
            pending[0].affects_shard(&shard_address),
            "pending change targets the parent"
        );

        // Applying within epoch 1 does nothing (E+2 not reached).
        gi.apply_due_shard_changes(720, &state)
            .expect("apply at epoch 1"); // frame 720 = epoch 1
        commit_fixture_frame(&state, 720);
        assert_eq!(
            count_children(shards_store.as_ref()),
            0,
            "not applied before E+2"
        );

        // Crossing into epoch 2 flips the topology: both children become enumerable.
        gi.apply_due_shard_changes(1440, &state)
            .expect("apply at epoch 2"); // frame 1440 = epoch 2
        assert_eq!(
            count_children(shards_store.as_ref()),
            0,
            "topology waits for the frame commit"
        );
        commit_fixture_frame(&state, 1440);
        let shards = shards_store.range_app_shards().unwrap();
        let children: Vec<_> = shards
            .iter()
            .filter(|s| s.shard_key.len() == 35 && s.shard_key[3..35] == quil[..])
            .collect();
        assert_eq!(
            children.len(),
            2,
            "at E+2 both child sub-shards must be registered under a 35-byte L1||L2 key"
        );
        assert!(children.iter().any(|s| s.prefix == vec![0x05, 0x00]));
        assert!(children.iter().any(|s| s.prefix == vec![0x05, 0x80]));
        // The pending change is consumed once applied (idempotent).
        assert!(shards_store.all_pending_shard_changes().unwrap().is_empty());
        gi.apply_due_shard_changes(1440, &state)
            .expect("re-apply is a no-op");
    }

    // --- Non-global proposer: split is rejected (authorization). ---
    {
        let (gi, state, shards_store, registry, hg_store) = split_fixture();
        // Non-empty filter ⇒ NOT a global prover ⇒ unauthorized. Distinct
        // pubkey so it has a distinct address.
        let proposer = seed_global_prover(
            &state,
            &hg_store,
            &registry,
            &vec![0xEEu8; 57],
            0xAA,
            &vec![0x33u8; 64],
        );
        let bytes = shard_split_bytes(&shard_address, &proposer);
        let res = gi.invoke_step(1, &bytes, &state);
        let err =
            res.expect_err("a non-global proposer must be rejected (proposer_is_active_global)");
        // Pin the REASON, not just the rejection: without this the test passes
        // just as well when the op is refused for an unrelated reason (a bad
        // signature, a missing prover vertex), which is how the authorization
        // dimension went silently inert once the gate moved to committed state.
        let msg = err.to_string();
        assert!(
            msg.contains("not an active global prover"),
            "expected the active-global-prover gate to reject, got: {msg}"
        );
        assert!(
            shards_store.range_app_shards().unwrap().is_empty(),
            "rejected split must not write any shard"
        );
    }
}

/// Join-freeze: once a split is staged on shard S, joins targeting S
/// (or its pending children) are rejected until the change settles at E+2.
#[test]
fn pending_split_freezes_joins_to_affected_shard_until_e2() {
    use quil_execution::global_intrinsic::{ProverJoin, SignatureWithPop};

    let quil = quil_execution::domains::QUIL_TOKEN;
    let mut shard_address = quil.to_vec();
    shard_address.push(0x05); // the shard being split

    let (gi, state, shards_store, registry, hg_store) = split_fixture();
    let proposer = seed_global_prover(&state, &hg_store, &registry, &vec![0xCDu8; 57], 0x88, &[]);
    // Stage a split in epoch 0 (frame 1) → effective epoch 2.
    gi.invoke_step(1, &shard_split_bytes(&shard_address, &proposer), &state)
        .expect("split staged");
    assert!(shards_store.all_pending_shard_changes().unwrap().is_empty());
    commit_fixture_frame(&state, 1);
    assert_eq!(shards_store.all_pending_shard_changes().unwrap().len(), 1);

    // Minimal join op — the freeze gate runs BEFORE signature/VDF verification,
    // so a real pubkey + target filter is all that's needed to exercise it.
    let join_to = |filter: Vec<u8>, frame: u64| -> Vec<u8> {
        ProverJoin {
            filters: vec![filter],
            frame_number: frame,
            public_key_signature_bls48581: Some(SignatureWithPop {
                signature: vec![0u8; 666],
                public_key: Some(vec![0xABu8; 897]),
                pop_signature: vec![0u8; 666],
            }),
            delegate_address: vec![],
            merge_targets: vec![],
            proof: vec![],
        }
        .to_canonical_bytes()
        .unwrap()
    };
    let is_frozen = |res: &quil_types::error::Result<()>| -> bool {
        matches!(res, Err(e) if format!("{e:?}").contains("frozen"))
    };

    // A join to the parent shard is frozen.
    assert!(
        is_frozen(&gi.invoke_step(2, &join_to(shard_address.clone(), 2), &state)),
        "join to the splitting shard must be frozen"
    );
    // A join to a pending CHILD is frozen too (the child doesn't exist yet).
    let mut child = shard_address.clone();
    child.push(0x00);
    assert!(
        is_frozen(&gi.invoke_step(2, &join_to(child, 2), &state)),
        "join to a pending child must be frozen"
    );

    // A join to an unrelated shard is NOT frozen (fails later, but not on the freeze).
    let mut other = quil.to_vec();
    other.push(0x09);
    assert!(
        !is_frozen(&gi.invoke_step(2, &join_to(other, 2), &state)),
        "join to an unrelated shard must not be frozen"
    );

    // Once the split applies at E+2, the freeze lifts.
    gi.apply_due_shard_changes(1440, &state)
        .expect("apply at epoch 2"); // frame 1440 = epoch 2
    commit_fixture_frame(&state, 1440);
    assert!(shards_store.all_pending_shard_changes().unwrap().is_empty());
    assert!(
        !is_frozen(&gi.invoke_step(1441, &join_to(shard_address, 1441), &state)),
        "freeze must lift after the E+2 apply"
    );
}

/// Seed an ACTIVE data-shard prover whose allocation lives at the CANONICAL
/// `allocation_address(pubkey, filter)` — in `hg_store` (so the registry
/// enumerates it) AND in the `state` changeset (so reassignment's `state.get`
/// finds it) — plus its prover→allocation hyperedge. Returns the prover
/// address + canonical allocation address.
fn seed_data_prover(
    state: &quil_execution::hypergraph_state::HypergraphState,
    hg_store: &Arc<quil_store::RocksHypergraphStore>,
    registry: &Arc<quil_execution::prover_registry::SharedProverRegistry>,
    pubkey: &[u8],
    filter: &[u8],
) -> ([u8; 32], [u8; 32]) {
    use quil_execution::global_intrinsic::materialize::{
        allocation_address, build_prover_allocation_hyperedge_blob, create_allocation_vertex_tree,
        prover_address_from_pubkey,
    };
    use quil_types::store::HypergraphStore as _;

    let prover_addr = prover_address_from_pubkey(pubkey).unwrap();
    let alloc_addr = allocation_address(pubkey, filter).unwrap();

    let mut prover = create_prover_vertex_tree(pubkey, 0).unwrap();
    write_field(&mut prover, "prover:Prover", "Status", &[STATUS_ACTIVE]).unwrap();
    let prover_blob = vertex_tree_to_blob(&prover);

    let mut alloc = create_allocation_vertex_tree(&prover_addr, filter, 0).unwrap();
    write_field(
        &mut alloc,
        "allocation:ProverAllocation",
        "Status",
        &[STATUS_ACTIVE],
    )
    .unwrap();
    let alloc_blob = vertex_tree_to_blob(&alloc);

    // Into hg_store (registry source), keyed by canonical addresses.
    let shard = ShardKey {
        l1: [0; 3],
        l2: [0xFF; 32],
    };
    let txn = hg_store.new_transaction(false).unwrap();
    let mut vkp = vec![0xFFu8; 32];
    vkp.extend_from_slice(&prover_addr);
    hg_store
        .save_vertex_underlying_txn(txn.as_ref(), "vertex", "adds", &shard, &vkp, &prover_blob)
        .unwrap();
    let mut vka = vec![0xFFu8; 32];
    vka.extend_from_slice(&alloc_addr);
    hg_store
        .save_vertex_underlying_txn(txn.as_ref(), "vertex", "adds", &shard, &vka, &alloc_blob)
        .unwrap();
    txn.commit().unwrap();
    registry.refresh_from_store(hg_store.as_ref()).unwrap();

    // Into the state changeset so `rekey_allocation`'s `state.get` finds it.
    let va = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
    let ha = quil_execution::hypergraph_state::hyperedge_adds_discriminator().unwrap();
    state
        .set(
            &quil_execution::domains::GLOBAL,
            &prover_addr[..],
            &va,
            1,
            prover_blob,
        )
        .unwrap();
    state
        .set(
            &quil_execution::domains::GLOBAL,
            &alloc_addr[..],
            &va,
            1,
            alloc_blob,
        )
        .unwrap();
    let he = build_prover_allocation_hyperedge_blob(&prover_addr, &[(alloc_addr, &alloc)]).unwrap();
    state
        .set(
            &quil_execution::domains::GLOBAL,
            &prover_addr[..],
            &ha,
            1,
            he,
        )
        .unwrap();

    (prover_addr, alloc_addr)
}

/// Deterministic reassignment: when a shard splits, each active prover
/// on the parent is moved to exactly one child (by the address-bucketing rule)
/// at the E+2 boundary — its allocation re-keys to the child address with the
/// ConfirmationFilter rewritten, and the prover's hyperedge follows.
#[test]
fn split_at_e2_reassigns_active_prover_to_deterministic_child() {
    use quil_execution::global_intrinsic::materialize::allocation_address;
    use quil_execution::global_intrinsic::reassignment::assign_child_index;

    let quil = quil_execution::domains::QUIL_TOKEN;
    let mut parent = quil.to_vec();
    parent.push(0x05);

    let (gi, state, _shards_store, registry, hg_store) = split_fixture();
    // Global proposer (empty filter) authorizes the split.
    let proposer = seed_global_prover(&state, &hg_store, &registry, &vec![0xCDu8; 57], 0x88, &[]);
    // An active data-shard prover allocated to the parent shard.
    let (data_addr, parent_alloc_addr) =
        seed_data_prover(&state, &hg_store, &registry, &vec![0x7Au8; 57], &parent);

    // Sanity: the registry sees the data prover on the parent shard.
    assert_eq!(
        registry.get_active_provers(&parent, 0).unwrap().len(),
        1,
        "data prover must be active on the parent shard"
    );

    // Stage the split (epoch 0 → effective epoch 2).
    gi.invoke_step(1, &shard_split_bytes(&parent, &proposer), &state)
        .expect("split staged");

    // Apply at E+2 → reassignment runs.
    gi.apply_due_shard_changes(1440, &state)
        .expect("apply at epoch 2");

    // The prover must land on the child selected by the deterministic rule.
    let children = vec![
        {
            let mut c = parent.clone();
            c.push(0x00);
            c
        },
        {
            let mut c = parent.clone();
            c.push(0x80);
            c
        },
    ];
    let idx = assign_child_index(&data_addr, children.len());
    let child_filter = &children[idx];
    let child_alloc_addr = allocation_address(&vec![0x7Au8; 57], child_filter).unwrap();

    let va = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
    let ha = quil_execution::hypergraph_state::hyperedge_adds_discriminator().unwrap();

    // (1) The child allocation exists with the rewritten ConfirmationFilter.
    let child_blob = state
        .get(&quil_execution::domains::GLOBAL, &child_alloc_addr[..], &va)
        .unwrap()
        .expect("child allocation must exist after reassignment");
    let child_tree = rebuild_vertex_tree_from_blob(&child_blob);
    assert_eq!(
        read_field(
            &child_tree,
            "allocation:ProverAllocation",
            "ConfirmationFilter"
        )
        .unwrap(),
        *child_filter,
        "reassigned allocation carries the child filter"
    );
    // Status carried verbatim (still Active).
    assert_eq!(
        read_field(&child_tree, "allocation:ProverAllocation", "Status")
            .and_then(|b| b.first().copied()),
        Some(STATUS_ACTIVE),
        "Status carries verbatim across the re-key"
    );

    // (2) The prover's hyperedge now references the child allocation, not parent.
    let he_blob = state
        .get(&quil_execution::domains::GLOBAL, &data_addr[..], &ha)
        .unwrap()
        .expect("hyperedge present");
    let mut he = quil_tries::VectorCommitmentTree::new();
    he.root = quil_tries::deserialize_go_tree(&he_blob).unwrap();
    let atom_key = |addr: &[u8; 32]| {
        let mut k = vec![0xFFu8; 32];
        k.extend_from_slice(addr);
        k
    };
    let keys: Vec<Vec<u8>> = he.leaves().into_iter().map(|(k, _)| k).collect();
    assert!(
        keys.contains(&atom_key(&child_alloc_addr)),
        "hyperedge points at child"
    );
    // The 0x80 child (the non-colliding case) fully re-keys: parent atom gone.
    if child_alloc_addr != parent_alloc_addr {
        assert!(
            !keys.contains(&atom_key(&parent_alloc_addr)),
            "old parent atom removed"
        );
    }
}

/// An epoch's splits are logged with the seats each prover gained and the
/// release its allocation records.
#[test]
fn an_applied_split_logs_the_seats_its_provers_gained() {
    let mut parent = quil_execution::domains::QUIL_TOKEN.to_vec();
    parent.push(0x05);
    let (gi, state, _shards_store, registry, hg_store) = split_fixture();
    let proposer = seed_global_prover(&state, &hg_store, &registry, &[0xCDu8; 57], 0x88, &[]);
    let provers = [0x7Au8, 0x6B]
        .map(|key| seed_data_prover(&state, &hg_store, &registry, &[key; 57], &parent).0);
    gi.invoke_step(1, &shard_split_bytes(&parent, &proposer), &state)
        .expect("split staged");

    #[derive(Clone, Default)]
    struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        gi.apply_due_shard_changes(1440, &state).unwrap();
    });
    let log = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    let told: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("shard splits applied this epoch"))
        .collect();
    assert_eq!(told.len(), 1, "SEATS-LOGGED: one line for the epoch: {log}");
    assert!(told[0].contains("epoch=2 splits=1 seats=2 provers=2 most_seats=1"));
    for prover in provers {
        let seat = format!("{} 1 seats (release not recorded)", hex::encode(prover));
        assert!(told[0].contains(&seat), "{}", told[0]);
    }
}

/// Merge reassignment: when children merge back into a parent, every
/// active prover on any child moves to the parent at E+2. Exercises BOTH the
/// re-key path (0x80 child → distinct parent address) and the in-place path
/// (0x00 child → SAME address as parent via poseidon trailing-zero collision).
#[test]
fn merge_at_e2_reassigns_active_provers_to_parent() {
    use quil_execution::global_intrinsic::materialize::allocation_address;

    // Merge materialize requires a 32-byte parent (merge-to-root), so use the
    // bare QUIL address as the parent and its depth-1 children.
    let parent = quil_execution::domains::QUIL_TOKEN.to_vec();
    let child0 = {
        let mut c = parent.clone();
        c.push(0x00);
        c
    }; // collides w/ parent addr
    let child1 = {
        let mut c = parent.clone();
        c.push(0x80);
        c
    }; // re-keys

    let (gi, state, _shards_store, registry, hg_store) = split_fixture();
    let proposer = seed_global_prover(&state, &hg_store, &registry, &vec![0xCDu8; 57], 0x88, &[]);

    // Prover A active on child1 (re-key case); prover B active on child0 (in-place case).
    let a_pk = vec![0x7Au8; 57];
    let b_pk = vec![0x6Bu8; 57];
    let (a_addr, a_child_alloc) = seed_data_prover(&state, &hg_store, &registry, &a_pk, &child1);
    let (_b_addr, b_child_alloc) = seed_data_prover(&state, &hg_store, &registry, &b_pk, &child0);

    assert_eq!(
        registry.get_active_provers(&child1, 0).unwrap().len(),
        1,
        "A on child1"
    );
    assert_eq!(
        registry.get_active_provers(&child0, 0).unwrap().len(),
        1,
        "B on child0"
    );

    // Stage the merge (epoch 0 → effective epoch 2) and apply at E+2.
    gi.invoke_step(
        1,
        &shard_merge_bytes(&parent, &[child0.clone(), child1.clone()], &proposer),
        &state,
    )
    .expect("merge staged");
    assert!(_shards_store
        .all_pending_shard_changes()
        .unwrap()
        .is_empty());
    commit_fixture_frame(&state, 1);
    assert_eq!(
        _shards_store.all_pending_shard_changes().unwrap().len(),
        1,
        "one pending merge"
    );
    gi.apply_due_shard_changes(1440, &state)
        .expect("apply merge at epoch 2");
    assert_eq!(
        _shards_store.all_pending_shard_changes().unwrap().len(),
        1,
        "staging the merge cannot consume durable metadata before commit"
    );
    commit_fixture_frame(&state, 1440);
    assert!(_shards_store
        .all_pending_shard_changes()
        .unwrap()
        .is_empty());

    let va = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
    let assert_on_parent = |pk: &[u8]| {
        let parent_alloc = allocation_address(pk, &parent).unwrap();
        let blob = state
            .get(&quil_execution::domains::GLOBAL, &parent_alloc[..], &va)
            .unwrap()
            .expect("allocation must exist at parent address after merge");
        let tree = rebuild_vertex_tree_from_blob(&blob);
        assert_eq!(
            read_field(&tree, "allocation:ProverAllocation", "ConfirmationFilter").unwrap(),
            parent,
            "ConfirmationFilter rewritten to parent"
        );
    };
    // A: re-key — child1 address differs from parent address.
    assert_ne!(a_child_alloc, allocation_address(&a_pk, &parent).unwrap());
    assert_on_parent(&a_pk);
    // B: in-place — child0 address equals parent address (trailing-zero collision).
    assert_eq!(b_child_alloc, allocation_address(&b_pk, &parent).unwrap());
    assert_on_parent(&b_pk);

    // A's hyperedge now references the parent allocation, not the child1 one.
    let ha = quil_execution::hypergraph_state::hyperedge_adds_discriminator().unwrap();
    let he_blob = state
        .get(&quil_execution::domains::GLOBAL, &a_addr[..], &ha)
        .unwrap()
        .expect("A hyperedge present");
    let mut he = quil_tries::VectorCommitmentTree::new();
    he.root = quil_tries::deserialize_go_tree(&he_blob).unwrap();
    let atom_key = |addr: &[u8; 32]| {
        let mut k = vec![0xFFu8; 32];
        k.extend_from_slice(addr);
        k
    };
    let keys: Vec<Vec<u8>> = he.leaves().into_iter().map(|(k, _)| k).collect();
    assert!(
        keys.contains(&atom_key(&allocation_address(&a_pk, &parent).unwrap())),
        "A hyperedge points at parent allocation"
    );
    assert!(
        !keys.contains(&atom_key(&a_child_alloc)),
        "A old child1 atom removed"
    );
}

// ---- invoke_join admission guards ----

fn build_join_op(pubkey: &[u8], filter: &[u8], frame: u64) -> Vec<u8> {
    use quil_execution::global_intrinsic::{ProverJoin, SignatureWithPop};
    ProverJoin {
        filters: vec![filter.to_vec()],
        frame_number: frame,
        public_key_signature_bls48581: Some(SignatureWithPop {
            signature: vec![0u8; 666],
            public_key: Some(pubkey.to_vec()),
            pop_signature: vec![0u8; 666],
        }),
        delegate_address: vec![],
        merge_targets: vec![],
        proof: vec![],
    }
    .to_canonical_bytes()
    .unwrap()
}

/// A prover whose vertex carries `KickFrameNumber > 0` cannot rejoin — the
/// kicked-rejoin guard rejects the join before any allocation is written.
#[test]
fn invoke_join_rejects_previously_kicked_prover() {
    use quil_execution::global_intrinsic::materialize::prover_address_from_pubkey;
    let quil = quil_execution::domains::QUIL_TOKEN;
    let (gi, state, _ss, _reg, _hg) = split_fixture();
    let pubkey = vec![0xABu8; 897];
    let prover_addr = prover_address_from_pubkey(&pubkey).unwrap();

    // Seed a KICKED prover vertex at its canonical address.
    let mut prover = create_prover_vertex_tree(&pubkey, 0).unwrap();
    write_field(
        &mut prover,
        "prover:Prover",
        "KickFrameNumber",
        &500u64.to_be_bytes(),
    )
    .unwrap();
    let va = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
    state
        .set(
            &quil_execution::domains::GLOBAL,
            &prover_addr[..],
            &va,
            1,
            vertex_tree_to_blob(&prover),
        )
        .unwrap();

    let res = gi.invoke_step(2, &build_join_op(&pubkey, &quil.to_vec(), 2), &state);
    assert!(
        matches!(&res, Err(e) if format!("{e:?}").contains("kicked")),
        "expected previously-kicked rejection, got {res:?}"
    );
}

/// A prover with an Active allocation still inside the 720-frame window cannot
/// re-join the same filter; once the window elapses the guard lets it through.
#[test]
fn invoke_join_rejects_rejoin_while_allocation_still_active() {
    use quil_execution::global_intrinsic::materialize::{
        allocation_address, prover_address_from_pubkey,
    };
    let quil = quil_execution::domains::QUIL_TOKEN;
    let (gi, state, _ss, _reg, _hg) = split_fixture();
    let pubkey = vec![0xACu8; 897];
    let prover_addr = prover_address_from_pubkey(&pubkey).unwrap();
    let filter = quil.to_vec();
    let va = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();

    // Prover vertex (not kicked) + an Active allocation joined at frame 10.
    let prover = create_prover_vertex_tree(&pubkey, 0).unwrap();
    state
        .set(
            &quil_execution::domains::GLOBAL,
            &prover_addr[..],
            &va,
            1,
            vertex_tree_to_blob(&prover),
        )
        .unwrap();
    let mut alloc = create_allocation_vertex_tree(&prover_addr, &filter, 10).unwrap();
    write_field(
        &mut alloc,
        "allocation:ProverAllocation",
        "Status",
        &[STATUS_ACTIVE],
    )
    .unwrap();
    let alloc_addr = allocation_address(&pubkey, &filter).unwrap();
    state
        .set(
            &quil_execution::domains::GLOBAL,
            &alloc_addr[..],
            &va,
            1,
            vertex_tree_to_blob(&alloc),
        )
        .unwrap();

    // Within the 720-frame window (frame 100 < 10 + 720) → rejected.
    let blocked = gi.invoke_step(100, &build_join_op(&pubkey, &filter, 100), &state);
    assert!(
        matches!(&blocked, Err(e) if format!("{e:?}").contains("still active")),
        "expected still-active rejection, got {blocked:?}"
    );
    // After the window (frame 800 >= 10 + 720) the still-active guard no longer
    // fires (the join may fail later for other reasons, but NOT on this guard).
    let after = gi.invoke_step(800, &build_join_op(&pubkey, &filter, 800), &state);
    assert!(
        !matches!(&after, Err(e) if format!("{e:?}").contains("still active")),
        "still-active guard must not fire past the 720-frame window, got {after:?}"
    );
}

/// A rejoin preserves the prover's existing seniority via `max(existing,
/// computed)`: re-joining with no merge targets (computed seniority 0) must
/// NOT reset an accumulated seniority of 100.
#[test]
fn invoke_join_preserves_existing_seniority_via_max() {
    use quil_execution::global_intrinsic::materialize::prover_address_from_pubkey;
    let quil = quil_execution::domains::QUIL_TOKEN;
    let (gi, state, _ss, _reg, _hg) = split_fixture();
    let pubkey = vec![0xADu8; 897];
    let prover_addr = prover_address_from_pubkey(&pubkey).unwrap();
    let va = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();

    // Existing prover with seniority 100 (not kicked, no active allocation).
    let prover = create_prover_vertex_tree(&pubkey, 100).unwrap();
    state
        .set(
            &quil_execution::domains::GLOBAL,
            &prover_addr[..],
            &va,
            1,
            vertex_tree_to_blob(&prover),
        )
        .unwrap();

    let res = gi.invoke_step(2, &build_join_op(&pubkey, &quil.to_vec(), 2), &state);
    assert!(res.is_ok(), "rejoin should succeed: {res:?}");

    // max(existing 100, computed 0) = 100 → seniority preserved, not reset to 0.
    let blob = state
        .get(&quil_execution::domains::GLOBAL, &prover_addr[..], &va)
        .unwrap()
        .unwrap();
    let tree = rebuild_vertex_tree_from_blob(&blob);
    assert_eq!(
        read_field(&tree, "prover:Prover", "Seniority").unwrap(),
        100u64.to_be_bytes().to_vec(),
        "rejoin must preserve seniority via max()"
    );
}
