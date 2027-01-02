use std::sync::Arc;

use anyhow::Context as _;
use tracing::{info, warn};

use super::storage::StorageHandles;

pub(crate) struct EngineHandles {
    pub inclusion_prover: Arc<dyn quil_types::crypto::InclusionProver>,
    pub crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    pub exec_manager: Arc<quil_execution::ExecutionEngineManager>,
}

/// `proof_worker` is the node-wide token verifier client (a clone shares
/// its single admission slot); `None` leaves the manager without the
/// token suite, which then fails every frame carrying a confidential token
/// operation.
pub(crate) fn init_engines(
    storage: &StorageHandles,
    network: u8,
    archive_mode: bool,
    #[cfg(feature = "native-proof")] proof_worker: Option<
        &quil_lattice_ct::confidential::relation::backend::worker_client::WorkerVerifier,
    >,
) -> anyhow::Result<EngineHandles> {
    // ---------------------------------------------------------------
    // 3. Create execution engines with full crypto verification
    // ---------------------------------------------------------------
    let inclusion_prover: Arc<dyn quil_types::crypto::InclusionProver> =
        Arc::new(quil_tries::ShaInclusionProver);
    let key_manager: Arc<dyn quil_types::crypto::KeyManager> =
        Arc::new(quil_crypto::DefaultKeyManager::new());
    // CRDT backed by RocksDB for real persistence
    let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
        storage.hg_store.clone() as Arc<dyn quil_types::store::HypergraphStore>,
        inclusion_prover.clone(),
    ));
    crdt.name_commit_lock_global();
    // Commit global-consensus state into the JMT forest. Install the
    // persistent forest when the DB is migrated OR brand-new/fresh (a new
    // forest-native node builds on the persistent forest from genesis instead of
    // the ephemeral in-memory default). A store with un-migrated legacy state
    // (committed frames, no forest) is skipped — it must run `--migrate-db`.
    crate::forest_migration::ensure_conversion_finished(&storage.hg_store)?;
    // A failed read stops this start, for the next to read again: taken for a
    // fresh store, a legacy one would get an empty forest over its state.
    let latest_frame = storage
        .clock_store
        .latest_frame_number()
        .context("the latest GLOBAL frame number could not be read: restart the node; if it repeats, check its disk")?;
    let store_is_fresh = latest_frame.is_none_or(|n| n == 0);
    if let (true, Some(frame)) = (archive_mode && !store_is_fresh, latest_frame) {
        ensure_state_not_lost(&storage.hg_store, frame)?;
    }
    // Mainnet (network 0) uses the fixed 64-way QUIL grid (migration/state-root
    // legacy); testnet/devnet treats QUIL like every other app — a single shard
    // that splits dynamically.
    if quil_forest_migrate::install_forest_boot(
        crdt.as_ref(),
        storage.hg_store.as_ref(),
        store_is_fresh,
        network == 0,
    ) {
        tracing::info!("Phase-3 JMT forest installed on global CRDT — state commits to the forest");
    }
    // The mainnet build's reset of the GLOBAL prover tree (and its prover-tree
    // sync) cleared phase trees but kept their head markers. This build's
    // commit reads every untouched phase's root strictly and refuses such a
    // marker ("persisted phase head has no root"), so the first GLOBAL frame
    // after the upgrade could not commit. Drop markers that name no root on a
    // tree holding no key: the state this build's reset leaves. A tree whose
    // nodes were lost leaves the same marker.
    if crdt.forest_is_persistent() {
        drop_orphaned_prover_heads(&crdt, archive_mode);
    }
    // Archives keep two epochs of GLOBAL state. Application histories stay
    // intact because an idle shard's recovery checkpoint may be older.
    // Regular nodes keep their existing retention policy; frames are separate.
    let retention = if archive_mode
        && (network != 0
            || latest_frame.unwrap_or(0) < quil_types::consensus::MAINNET_COMMITTEE_HANDOFF_FRAME)
    {
        // This rollout is for post-cutover mainnet archives. Earlier history
        // and other networks can still need the legacy GLOBAL committee view.
        None
    } else {
        quil_hypergraph::RetentionPolicy::from_env(archive_mode)
    };
    if let (true, Some(policy)) = (crdt.forest_is_persistent(), retention) {
        tracing::info!(
            ?policy,
            "retained-version pruning enabled on the global CRDT"
        );
        quil_hypergraph::spawn_retention_pruner(&crdt, policy, "master".into());
    }
    crate::clock_retention::apply_snapshot_pin_limit(&crdt, "master");
    crate::clock_retention::spawn_staged_cleanup(&storage.db_arc.inner(), "master".into());
    crate::clock_retention::spawn_candidate_pruner(&storage.clock_store, "master".into());
    // Seed the forest Merkle-sum size index ONCE (marker-gated), BEFORE the first
    // `rebucket_app` — which fires immediately below in `refresh_crdt_shard_prefixes`
    // whenever a split landed while this node was down (the post-split grid loaded
    // from the shards store TRANSITIONS the app's prefix set → re-partition). With a
    // cold index that boot rebucket cold-walks the whole app tree (121M leaves) — the
    // multi-hour boot stall that wedged the fleet at the epoch-1084 split. The index
    // is maintained at write time thereafter (`quil_forest::batch_size_sums`), so this
    // is the ONLY full walk this DB ever does; subsequent boots skip it via the marker.
    let layouts = read_shard_layouts(storage.shards_store.as_ref())?;
    {
        let mut seed_apps: Vec<[u8; 32]> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for s in &layouts {
            if s.shard_key.len() == 35 {
                let mut l2 = [0u8; 32];
                l2.copy_from_slice(&s.shard_key[3..35]);
                if seen.insert(l2) {
                    seed_apps.push(l2);
                }
            }
        }
        let t = std::time::Instant::now();
        match crdt.warm_size_index(&seed_apps) {
            Ok(true) => info!(
                apps = seed_apps.len(),
                ms = t.elapsed().as_millis() as u64,
                "size-index backfill complete (one-time; kept warm by write-time maintenance)"
            ),
            Ok(false) => {} // already seeded (marker present) — silent
            Err(e) => tracing::warn!(error = %e, "warm_size_index (size-index backfill) failed"),
        }
    }
    // Set the unified-tree gate BEFORE the first rebucket below. `refresh_crdt_shard_prefixes`
    // rebuckets any app whose loaded (post-split) grid differs from the in-memory default, and
    // `forest_app_buckets` falls back to the O(all-leaves) `scan_app_buckets` while `unified_tree()`
    // is false. That flag is otherwise only set later in `boot_consolidate_and_gate`, so a
    // post-split boot would cold-scan the whole app tree here — defeating the seed above and
    // re-wedging the archive. An already-consolidated, past-cutover node activates unified now so
    // this rebucket uses the O(depth) seeded forest index. (A non-consolidated node stays legacy
    // here and is gated normally by `boot_consolidate_and_gate`.)
    if std::env::var("QUIL_DISABLE_UNIFIED").is_err() {
        crate::unified_consolidation::pre_gate_unified_if_consolidated(
            &storage.hg_store,
            storage.clock_store.as_ref(),
            crdt.as_ref(),
        );
    }
    // Feed the CRDT each app's REAL shard-prefix set from the shards store so
    // `commit_inner` aggregates the actual (possibly non-uniform, dynamically
    // split) shard set — not just the uniform QUIL default from
    // `install_forest_boot`. Empty store (pre-genesis) → the QUIL default stands.
    // Re-run each frame by the poller so a mid-run split (applied at an epoch
    // boundary) is picked up deterministically on every node. With the size index
    // now seeded (above) AND unified pre-gated, a post-split re-partition here is
    // O(shards×depth), not a walk.
    let populated = apply_shard_layouts(crdt.as_ref(), &layouts).map_err(layouts_not_loaded)?;
    if populated > 0 {
        info!(
            apps = populated,
            "populated CRDT shard-prefix sets from shards store"
        );
    }
    // Pre-create the lazy tree for the global prover shard so the
    // first commit materializes its root. Without this, migrated
    // stores skip the shard and the sync server returns None for the
    // tree blob.
    crdt.ensure_all_phase_trees(&quil_types::store::ShardKey {
        l1: [0u8; 3],
        l2: [0xffu8; 32],
    });
    info!("global prover shard primed in CRDT phase_sets");

    // Same prime for every app shard the local shards-store knows
    // about. Without this, the QUIL-token shard's lazy trees never
    // get inserted into `phase_sets` (no in-process mutation happens
    // on a freshly migrated store), so `phase_set_metadata_at_path`
    // returns `None` for every prefix and `GetAppShards` reports
    // `size=0` + zero commitments to remote pollers. Their lifecycle
    // then drops every candidate in `build_proposal_descriptors` and
    // no `ProposeJoin` ever fires. All four phase sets are primed
    // because remote callers verify commitments across all phases,
    // not just vertex_adds.
    // Hoisted out of the prime block below so the size-index backfill (run
    // after the unified-tree flag is set) can reuse the same app list.
    let mut committed_apps: Vec<[u8; 32]> = Vec::new();
    {
        let mut primed_keys: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let mut primed_count = 0usize;
        for s in &layouts {
            if s.shard_key.len() != 35 {
                continue;
            }
            if !primed_keys.insert(s.shard_key.clone()) {
                continue;
            }
            let mut l1 = [0u8; 3];
            l1.copy_from_slice(&s.shard_key[..3]);
            let mut l2 = [0u8; 32];
            l2.copy_from_slice(&s.shard_key[3..35]);
            crdt.ensure_all_phase_trees(&quil_types::store::ShardKey { l1, l2 });
            committed_apps.push(l2);
            primed_count += 1;
        }
        info!(
            shards = primed_count,
            "app shards primed in CRDT phase_sets"
        );
    }
    // NOTE: the per-sub-shard live-size baseline (`warm_sizes`) is seeded below,
    // AFTER the unified-tree flag is set and AFTER the size-index backfill — so
    // that if `warm_sizes` has to recompute buckets from the forest (a shard-set
    // change since the persisted cache, e.g. a split landed just before a
    // restart), the Merkle-sum size index it reads is already warm and the
    // recompute is O(shards×depth), not a cold O(all-leaves) walk.

    // UNIFIED_APP_TREE cutover: run the one-time split→app-tree consolidation (a
    // no-op after the first boot, via a persisted marker) and set the CRDT's
    // unified-tree flag from the head frame. The per-frame flip at exactly
    // `UNIFIED_TREE_CUTOVER_FRAME` is handled by `gate_unified_at_frame` on the
    // commit paths; this boot call gets a node that starts up already past the
    // cutover into unified mode immediately.
    // DEV: `QUIL_DISABLE_UNIFIED=1` skips the boot consolidation entirely (used to
    // A/B a fully-inert baseline — pair with a high cutover so the per-frame flip
    // never fires either).
    if std::env::var("QUIL_DISABLE_UNIFIED").is_err() {
        crate::unified_consolidation::retry_boot_step(
            "application tree consolidation",
            &std::thread::sleep,
            || {
                crate::unified_consolidation::boot_consolidate_and_gate(
                    &storage.hg_store,
                    storage.shards_store.as_ref(),
                    storage.clock_store.as_ref(),
                    crdt.as_ref(),
                )
            },
        )?;
    }
    // Seed the per-sub-shard live-size buckets from the committed baseline ONCE,
    // before any frame is processed — the world-size denominator + per-sub-shard
    // reward `state_size` are Σ of these live buckets, and migrated coins never
    // passed through `add_vertex`, so without this they'd be omitted. Steady-state
    // growth is then tracked incrementally. Runs AFTER the size-index backfill so
    // any forest recompute here reads a warm index (see the note above).
    load_application_sizes(crdt.as_ref(), &committed_apps)?;
    // From the exact state-size epoch sizes count every committed leaf
    // exactly. `warm_sizes` keeps the rule on a store already switched; a
    // node resuming at or past the epoch without it rebuilds here, before it
    // executes a frame (GLOBAL execution checks again before each frame).
    let next_frame = crdt
        .read_frame_cursor(&quil_store::encoding::global_materialized_cursor_key())
        .map(|cursor| cursor.saturating_add(1));
    match next_frame {
        Ok(frame) if quil_types::consensus::exact_state_size_active(frame) => {
            match crdt.activate_exact_sizes(&committed_apps) {
                Ok(Some(rebuild)) => info!(
                    frame,
                    apps = rebuild.apps,
                    shards = rebuild.shards,
                    ms = rebuild.elapsed.as_millis() as u64,
                    "exact state sizes: rebuilt every application's sizes from the committed leaf sizes at boot"
                ),
                Ok(None) => {}
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        frame,
                        "exact state sizes: boot rebuild failed; GLOBAL execution retries it before the frame runs"
                    );
                }
            }
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(
                error = %e,
                "exact state sizes: could not read the GLOBAL cursor at boot; GLOBAL execution checks before each frame"
            );
        }
    }
    warn_applications_without_sizes(crdt.as_ref());
    // Eagerly run one commit at startup so the per-shard tree blob
    // lands at `[0x2F, vertex, adds, {l1=[0;3], l2=[0xff;32]}]`
    // before any sync probe arrives. Without an eager commit the
    // tree blob isn't written until the first finalized frame is
    // materialized, leaving an interval (sometimes several minutes
    // on the seed nodes) where non-archive peers receive
    // "no tree data available" and fall into perpetual fresh-sync
    // retries.
    match crdt.commit(0) {
        Ok(commits) => {
            let global_shard = quil_types::store::ShardKey {
                l1: [0u8; 3],
                l2: [0xffu8; 32],
            };
            let root_hex = commits
                .get(&global_shard)
                .and_then(|p| p.first())
                .map(|r| hex::encode(r))
                .unwrap_or_else(|| "<no root>".into());
            info!(
                shards = commits.len(),
                global_prover_root = %root_hex,
                "primed hypergraph tree blobs at startup",
            );
        }
        Err(e) => warn!(error = %e, "startup hypergraph commit failed"),
    }
    // ExecutionEngineManager::new takes the crypto + store provider set
    // as mandatory inputs. The decaf448 bulletproof/decaf providers are
    // retired (the confidential-value path is now lattice-CT); the circuit
    // compiler isn't wired to a real impl yet, so it stays a noop stub.
    let circuit_compiler: Arc<dyn quil_types::execution::CircuitCompiler> =
        Arc::new(quil_execution::testing::NoopCircuitCompiler);
    let clock_store_for_exec: Arc<dyn quil_types::store::ClockStore> = storage.clock_store.clone();
    // Hypergraph engine requires a config resolver: it reads each deployed
    // application's committed metadata vertex (unknown domains still resolve
    // to nothing, so their writes are rejected).
    // Write keys resolve from each deployed application's committed metadata.
    let hypergraph_resolver: Arc<
        dyn quil_execution::hypergraph_intrinsic::HypergraphConfigResolver,
    > = Arc::new(
        quil_execution::hypergraph_intrinsic::CrdtHypergraphConfigResolver::new(crdt.clone()),
    );
    // Wire the shard stores so the global intrinsic's shard split/merge ops
    // actually record `PendingShardChange` and apply the topology flip at E+2.
    // Without these, proposed splits validate + "succeed" but never take effect,
    // so overcrowded shards stay overcrowded and provers re-propose every frame.
    let exec_manager = quil_execution::ExecutionEngineManager::new_with_shards(
        inclusion_prover.clone(),
        key_manager.clone(),
        crdt.clone(),
        circuit_compiler,
        clock_store_for_exec,
        hypergraph_resolver,
        true,
        Some(storage.shards_store.clone()),
        Some(storage.db_arc.clone() as Arc<dyn quil_types::store::KvDb>),
    )
    .with_pricing_network(network);
    #[cfg(feature = "native-proof")]
    let exec_manager =
        crate::proof_worker::install_token_worker(exec_manager, network, proof_worker)?;
    let exec_manager = Arc::new(exec_manager);
    info!("execution engines initialized with BLS48-581 + Ed448 signature verification");

    Ok(EngineHandles {
        inclusion_prover,
        crdt,
        exec_manager,
    })
}

pub(crate) fn bootstrap_genesis(
    network: u8,
    config: &quil_config::Config,
    storage: &StorageHandles,
    engines: &EngineHandles,
    bls_pubkey: &[u8],
) -> anyhow::Result<()> {
    // 3b. Genesis bootstrap (mainnet + testnet/devnet). Idempotent:
    // skips if the genesis frame already exists.
    let clock_store_dyn: &dyn quil_types::store::ClockStore = storage.clock_store.as_ref();
    if network == 0 {
        info!("bootstrapping mainnet genesis frame");
        match quil_engine::genesis::initialize_genesis_state(
            clock_store_dyn,
            storage.shards_store.as_ref() as &dyn quil_types::store::ShardsStore,
            &engines.crdt,
            engines.inclusion_prover.as_ref(),
        ) {
            Ok((frame, _qc)) => {
                let fn_ = frame.header.as_ref().map(|h| h.frame_number).unwrap_or(0);
                info!(frame_number = fn_, "mainnet genesis ready");
            }
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "failed to initialize mainnet genesis: {}",
                    e
                ));
            }
        }
    }
    if network != 0 {
        info!(
            network = network,
            "bootstrapping testnet/devnet genesis frame"
        );
        let genesis_seed = &config.engine.genesis_seed;
        match quil_engine::genesis::initialize_testnet_genesis_state(
            network,
            genesis_seed,
            bls_pubkey,
            0, // difficulty=0 triggers DEFAULT_TESTNET_DIFFICULTY
            clock_store_dyn,
            storage.shards_store.as_ref() as &dyn quil_types::store::ShardsStore,
            &engines.crdt,
            engines.inclusion_prover.as_ref(),
        ) {
            Ok((frame, _qc)) => {
                let fn_ = frame.header.as_ref().map(|h| h.frame_number).unwrap_or(0);
                info!(frame_number = fn_, "testnet genesis ready");
            }
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "failed to initialize testnet genesis: {}",
                    e
                ));
            }
        }
    }
    Ok(())
}

/// Feed the CRDT each app's REAL shard-prefix set from the shards store, so
/// `commit_inner` aggregates the actual (possibly non-uniform, dynamically
/// split) shard set rather than the uniform QUIL default. Groups `ShardInfo`
/// rows by app address (`shard_key[3..35]`); `set_app_shard_prefixes` resolves
/// the QUIL-vs-split-marker prefix overload via canonical bit-paths. Returns the
/// number of apps populated (0 = empty store ⇒ the QUIL default stands), or an
/// error when the rows do not read or an application keeps its earlier layout
/// because its sizes could not be rebuilt; the next call retries. Called
/// at engine init AND every frame by the poller, so a mid-run split (applied at
/// an epoch boundary, written to the shards store there) is reflected in the
/// committed state root deterministically on every node — no restart needed.
pub(crate) fn refresh_crdt_shard_prefixes(
    crdt: &quil_hypergraph::HypergraphCrdt,
    shards_store: &dyn quil_types::store::ShardsStore,
) -> quil_types::error::Result<usize> {
    apply_shard_layouts(crdt, &shards_store.range_app_shards()?)
}

/// Drop the GLOBAL prover tree's head markers that name no root, with one line
/// for each: how its tree came to hold nothing, and what the operator does.
fn drop_orphaned_prover_heads(crdt: &quil_hypergraph::HypergraphCrdt, archive_mode: bool) {
    const PROVER_TREE: [u8; 32] = [0xff; 32];
    /// The hyperedge adds, whose root no GLOBAL header commits.
    const UNCOMMITTED_PHASE: usize = 2;
    let dropped = match crdt.drop_orphaned_phase_heads(&PROVER_TREE) {
        Ok(dropped) => dropped,
        Err(error) => {
            tracing::error!(%error, "could not check the GLOBAL prover tree's head markers");
            return;
        }
    };
    for (phase, version) in dropped {
        let cause = crdt.orphaned_phase_cause(&PROVER_TREE, phase);
        let action = match cause {
            quil_hypergraph::OrphanedPhaseCause::Emptied => "No action needed: if it was lost, the node pulls it again from archives once a GLOBAL frame shows that it differs".to_owned(),
            // An archive pulls the tree only after a frame shows a difference;
            // a regular node pulls all of it in every sync.
            _ if phase == UNCOMMITTED_PHASE && archive_mode => format!(
                "Check the disk and the RAM. No GLOBAL frame shows that this phase differs, so the node does not pull it again by itself: {}",
                damaged_master_next_step()
            ),
            _ if phase == UNCOMMITTED_PHASE => "Check the disk and the RAM. The node pulls this phase again from archives with its next prover tree sync".to_owned(),
            _ => format!(
                "Check the disk and the RAM. The node pulls the tree again from archives once a GLOBAL frame shows that it differs; if its prover root stays different: {}",
                damaged_master_next_step()
            ),
        };
        warn!(
            phase,
            version,
            "dropped a head marker without a tree on the GLOBAL prover tree: {cause}. {action}"
        );
    }
}

/// The application shard rows, for a start.
fn read_shard_layouts(
    shards_store: &dyn quil_types::store::ShardsStore,
) -> anyhow::Result<Vec<quil_types::store::ShardInfo>> {
    shards_store.range_app_shards().map_err(layouts_not_loaded)
}

/// Why a start ends without the application shard layouts. The per-shard sizes
/// and roots under the GLOBAL roots follow them: with none, or an earlier one,
/// it would restore sizes stored for another layout and commit roots no peer
/// computes.
fn layouts_not_loaded(error: quil_types::error::QuilError) -> anyhow::Error {
    let next_step = damaged_master_next_step();
    tracing::error!(
        %error,
        "application shard layouts not loaded; the node stops, its stored sizes are unchanged. Check the disk, its free space and earlier store errors, then start the node again. If it stops here again, its store is damaged: {next_step}"
    );
    anyhow::anyhow!("load application shard layouts: {error}")
}

/// An archive that holds GLOBAL frames holds the state they left: in the
/// forest, or, before `--migrate-db`, in rows. With neither, it would execute
/// and answer from an empty state, so it does not start until its store is
/// restored. A fresh store has no frame past genesis, and one that adopts a
/// state has its genesis in the forest.
fn ensure_state_not_lost(
    hg: &quil_store::RocksHypergraphStore,
    latest_frame: u64,
) -> anyhow::Result<()> {
    if hg.has_forest_data() {
        return Ok(());
    }
    // The GLOBAL prover shard comes back from other archives; no application
    // does.
    let holds_applications = hg
        .state_shard_keys()
        .context("the master store's hypergraph could not be read: restart the node; if it repeats, check its disk")?
        .iter()
        .any(|shard| shard.l2 != [0xff; 32]);
    let next_step = damaged_master_next_step();
    if holds_applications {
        warn!(
            latest_frame,
            "the master store holds GLOBAL frames and application state but no state forest: stop the node and run --migrate-db on the store. If it was migrated before, its forest is lost: {next_step}"
        );
        return Ok(());
    }
    tracing::error!(
        latest_frame,
        "the master store holds GLOBAL frames but no application state: its hypergraph and state forest are missing. The node stops and leaves the store unchanged; it starts again once the state is back. {next_step}"
    );
    anyhow::bail!("the master store holds GLOBAL frames to {latest_frame} but no application state")
}

/// What to do about a master store that no restart reads.
pub(crate) fn damaged_master_next_step() -> String {
    quil_forest::storage_health::damaged_state_next_step(Some(quil_forest::StoreRole::Master))
}

/// The rows of [`refresh_crdt_shard_prefixes`], applied: every application's
/// layout that can be, then the first failure.
fn apply_shard_layouts(
    crdt: &quil_hypergraph::HypergraphCrdt,
    rows: &[quil_types::store::ShardInfo],
) -> quil_types::error::Result<usize> {
    let mut by_app: std::collections::HashMap<[u8; 32], Vec<Vec<u32>>> =
        std::collections::HashMap::new();
    for row in rows {
        if row.shard_key.len() >= 35 {
            let mut l2 = [0u8; 32];
            l2.copy_from_slice(&row.shard_key[3..35]);
            by_app.entry(l2).or_default().push(row.prefix.clone());
        }
    }
    let app_count = by_app.len();
    let mut failed = None;
    for (app, prefixes) in by_app {
        // A `true` return means the app's registered shard set just TRANSITIONED
        // (a split/merge landed this frame) — re-partition its size buckets so the
        // pre-split data (stranded in the now-removed parent bucket) is re-attributed
        // to the new leaves. Without this a freshly-created deep-split leaf reads
        // size 0 and provers churn, proposing to "leave" the data-bearing child.
        // Deterministic: every node sees the change at the same frame (the shards
        // store is written at the E+2 flip on all nodes) and rescans identical
        // committed state.
        // NOTE: this only fires where `app_prefixes` actually TRANSITIONS — which
        // today means nodes that run `apply_due_shard_changes` into their local
        // shards_store (archives, via the FrameMaterializer). Regular nodes don't
        // apply splits locally (no materializer), so their shards_store stays
        // single-shard and this stays inert on them until that gap is closed —
        // see the size-bucket note in shard_data_migration_design.
        let t = std::time::Instant::now();
        match crdt.refresh_app_shard_prefixes(app, prefixes) {
            Ok(true) => info!(app = %hex::encode(app), ms = t.elapsed().as_millis() as u64,
                "shard set changed (split/merge) — re-partitioned size buckets"),
            Ok(false) => {}
            Err(e) => {
                failed.get_or_insert_with(|| {
                    quil_types::error::QuilError::ExecutionUnavailable(format!(
                        "application {} keeps its earlier layout, its sizes were not rebuilt: {e}",
                        hex::encode(app)
                    ))
                });
            }
        }
    }
    failed.map_or(Ok(app_count), Err)
}

/// Re-prime + eagerly commit the app-shard phase trees AFTER genesis bootstrap.
///
/// `init_engines` primes the CRDT from the shards store, but it runs BEFORE
/// `bootstrap_genesis` — so any shard that genesis itself creates (e.g. the
/// seeded QUIL shard under `QUIL_SEED_SHARD_DATA`, or the genesis-registered QUIL
/// token sub-shards) is invisible at prime time (`range_app_shards()` is still
/// empty → the earlier priming logged `shards:0`). The consequence is a
/// CONSENSUS-BREAKING non-determinism: the seeded shard's committed vertex-adds
/// root only materializes into the forest lazily during early-frame processing,
/// so `compute_shard_root` returns ZERO at one moment and the real root moments
/// later. The leader reads the stale-zero root at propose time while verifiers
/// read the materialized non-zero root — every proposal is nullified and the
/// app-shard CW churns views (leaking a 1MiB journal buffer per view).
///
/// Running the SAME prefix-population + phase-tree prime + eager `commit(0)` a
/// second time here — now that genesis has registered the shard — makes
/// `compute_shard_root` return the committed root deterministically from frame 1
/// (mat=0) on every node, so leader and verifier agree. Idempotent: on stores
/// with no genesis-created shards it's a cheap no-op (mirrors `init_engines`).
pub(crate) fn reprime_after_genesis(
    crdt: &quil_hypergraph::HypergraphCrdt,
    shards_store: &dyn quil_types::store::ShardsStore,
) -> anyhow::Result<()> {
    // 1. Re-feed the (now-populated) shard-prefix sets so `commit_inner`
    //    aggregates the seeded/registered sub-shards.
    let layouts = read_shard_layouts(shards_store)?;
    let apps = apply_shard_layouts(crdt, &layouts).map_err(layouts_not_loaded)?;
    // 2. Ensure the lazy phase trees exist for every registered app shard so the
    //    eager commit below materializes their roots (all 4 phases — remote
    //    verifiers check commitments across every phase, not just vertex_adds).
    let mut committed_apps: Vec<[u8; 32]> = Vec::new();
    let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    for s in layouts {
        if s.shard_key.len() != 35 || !seen.insert(s.shard_key.clone()) {
            continue;
        }
        let mut l1 = [0u8; 3];
        l1.copy_from_slice(&s.shard_key[..3]);
        let mut l2 = [0u8; 32];
        l2.copy_from_slice(&s.shard_key[3..35]);
        crdt.ensure_all_phase_trees(&quil_types::store::ShardKey { l1, l2 });
        committed_apps.push(l2);
    }
    // 3. Seed the per-sub-shard live-size baseline for the genesis-created shards
    //    (the seeded coins never passed through `add_vertex`, so the reward
    //    `state_size` denominator would omit them without this).
    if !committed_apps.is_empty() {
        load_application_sizes(crdt, &committed_apps)?;
    }
    // 4. Eager commit so the seeded shard's committed phase roots are stable +
    //    non-zero BEFORE the first frame is proposed/verified.
    match crdt.commit(0) {
        Ok(commits) => info!(
            apps,
            shards = commits.len(),
            "reprimed app-shard phase trees after genesis (deterministic seeded roots)"
        ),
        Err(e) => warn!(error = %e, "reprime_after_genesis: eager commit failed"),
    }
    Ok(())
}

/// Load the application sizes before any frame is processed. The GLOBAL roots
/// carry them, so a master without them must not start: it would compute other
/// roots than its peers. The stored sizes stay as they were.
fn load_application_sizes(
    crdt: &quil_hypergraph::HypergraphCrdt,
    apps: &[[u8; 32]],
) -> anyhow::Result<()> {
    crdt.warm_sizes(apps).map_err(|error| {
        let next_step = damaged_master_next_step();
        tracing::error!(
            %error,
            "application sizes not loaded; the node stops, its stored sizes are unchanged. Check the disk, its free space and earlier store errors, then start the node again. If it stops here again, its store is damaged: {next_step}"
        );
        anyhow::anyhow!("load application sizes: {error}")
    })
}

/// The most applications one [`warn_applications_without_sizes`] line names.
const NAMED_APPLICATIONS: usize = 32;

/// Compare the loaded sizes with the committed tree and log one line: a warning
/// naming each application the sizes leave out, or that they leave out none.
/// Changes no size: a node correcting its own sizes would change its GLOBAL
/// roots at a frame of its own.
fn warn_applications_without_sizes(crdt: &quil_hypergraph::HypergraphCrdt) {
    let started = std::time::Instant::now();
    let missing = match crdt.applications_missing_from_sizes() {
        Ok(missing) if missing.is_empty() => {
            // Off the unified tree nothing was compared.
            if crdt.unified_tree() {
                info!(
                    check_ms = started.elapsed().as_millis() as u64,
                    "application sizes cover every application the committed tree holds"
                );
            }
            return;
        }
        Ok(missing) => missing,
        Err(error) => {
            warn!(
                %error,
                "application sizes not compared with the committed tree; the start goes on. Check the disk and earlier store errors"
            );
            return;
        }
    };
    let named: Vec<String> = missing
        .iter()
        .take(NAMED_APPLICATIONS)
        .map(|(app, leaves, size)| format!("{} ({leaves} leaves, {size} bytes)", hex::encode(app)))
        .collect();
    let next_step = damaged_master_next_step();
    warn!(
        missing = missing.len(),
        applications = %named.join(", "),
        check_ms = started.elapsed().as_millis() as u64,
        "stored application sizes leave out applications the committed tree holds: this node's world size, rewards and GLOBAL roots differ from other nodes' and no restart corrects them. {next_step}"
    );
}
