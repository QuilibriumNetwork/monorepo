//! On-boot, one-time UNIFIED_APP_TREE consolidation + the cutover-frame gate
//! (replacing the manual `--migrate-db` cutover with an automatic startup
//! step).
//!
//! Two decoupled concerns:
//!  1. **Consolidation** — rebuild every SPLIT app's per-sub-shard trees into its
//!     single app tree. Expensive (O(state)) but purely local and idempotent, so
//!     it runs UNCONDITIONALLY on the first boot of a cutover-aware binary (a
//!     persisted marker makes it a no-op after). Running it early — long before
//!     the chain reaches the cutover — guarantees the app trees are ready, so the
//!     commitment flip is always safe.
//!  2. **The commitment flip** — switching to unified roots must be network-atomic
//!     at [`unified_tree_cutover_frame`], exactly like `KICK_AMNESTY_FRAME`, or
//!     nodes fork. So the CRDT flag is a pure function of the head frame: set at
//!     boot from the current head, and flipped per frame by [`gate_unified_at_frame`].

use std::sync::Arc;
use std::time::Duration;

use quil_execution::global_intrinsic::materialize::unified_tree_cutover_frame;
use quil_hypergraph::HypergraphCrdt;
use quil_types::error::QuilError;
use quil_types::store::{ClockStore, PendingShardChange, ShardInfo, ShardsStore};
use tracing::{info, warn};

/// Marker key in the hypergraph RocksDB recording that the one-time
/// split→app-tree consolidation has completed. Its presence makes the boot
/// consolidation a no-op.
///
/// VERSIONED: bump the suffix whenever the consolidation LOGIC changes so every
/// node re-runs the fold exactly once (idempotent — content-addressed JMT). v1→v2:
/// v1 enumerated apps only from the alt-shard index ∪ recent-commit
/// window, which MISSED QUIL (historical, prover-only recent writes) → its unified
/// app tree was left EMPTY and splits could never see data. v2 also enumerates the
/// GRID (`range_app_shards`), folding QUIL in. Nodes stamped v1 must re-run, so the
/// check keys on v2 and the stale v1 key is ignored.
const MARKER_KEY: &[u8] = b"\x00__quil_unified_consolidated_v2__";

/// Whether the one-time consolidation has already run on this store.
pub fn is_consolidated(hg: &quil_store::RocksHypergraphStore) -> bool {
    hg.raw_db().get(MARKER_KEY).ok().flatten().is_some()
}

/// Marker recording that the one-time BOOT cutover reset (grid → genesis +
/// prover-tree wipe/rebuild + unified flip) has run. Distinct from the
/// consolidation marker so the reset is applied exactly once even on a DB that
/// was only consolidated.
const BOOT_RESET_MARKER_KEY: &[u8] = quil_engine::frame_maintenance::BOOT_RESET_MARKER_KEY;

/// Whether the one-time boot cutover reset has already been applied — the
/// frame-gated reset paths check this so they never re-apply on top of it.
pub fn boot_reset_applied(hg: &quil_store::RocksHypergraphStore) -> bool {
    hg.raw_db()
        .get(BOOT_RESET_MARKER_KEY)
        .ok()
        .flatten()
        .is_some()
}

/// Marker recording that the SECOND coordinated grid reset (grid-reset v2, mainnet
/// frame 740_000) has run on this node. DISTINCT from the v1 boot-reset marker so
/// the v1 `boot_reset_applied` guard does not suppress v2, and so the v2 prover
/// wipe runs exactly once (re-running would delete provers that re-joined after).
const GRID_RESET_V2_MARKER_KEY: &[u8] = quil_engine::frame_maintenance::GRID_RESET_V2_MARKER_KEY;

/// Whether the grid-reset v2 prover wipe has already run on this node.
pub fn grid_reset_v2_applied(hg: &quil_store::RocksHypergraphStore) -> bool {
    hg.raw_db()
        .get(GRID_RESET_V2_MARKER_KEY)
        .ok()
        .flatten()
        .is_some()
}

/// Record that grid-reset v2 has run (called after a successful v2 prover wipe).
pub fn mark_grid_reset_v2_applied(hg: &quil_store::RocksHypergraphStore) {
    if let Err(e) = hg.raw_db().put(GRID_RESET_V2_MARKER_KEY, [1u8]) {
        warn!(error = %e, "grid-reset v2: marker write FAILED — may re-run if the frame re-materializes");
    }
}

/// Marker for prover-reset v3 (mainnet frame 747_000) — the complete tree
/// wipe+reseed paired with the per-node worker-filter reset. DISTINCT from v1/v2
/// so their guards don't suppress it and the v3 wipe runs exactly once.
const PROVER_RESET_V3_MARKER_KEY: &[u8] =
    quil_engine::frame_maintenance::PROVER_RESET_V3_MARKER_KEY;

/// Whether the prover-reset v3 wipe has already run on this node.
pub fn prover_reset_v3_applied(hg: &quil_store::RocksHypergraphStore) -> bool {
    hg.raw_db()
        .get(PROVER_RESET_V3_MARKER_KEY)
        .ok()
        .flatten()
        .is_some()
}

/// Record that prover-reset v3 has run (after a successful v3 prover wipe).
pub fn mark_prover_reset_v3_applied(hg: &quil_store::RocksHypergraphStore) {
    if let Err(e) = hg.raw_db().put(PROVER_RESET_V3_MARKER_KEY, [1u8]) {
        warn!(error = %e, "prover-reset v3: marker write FAILED — may re-run if the frame re-materializes");
    }
}

/// Marker for the prover-reset v3 WORKER-filter reset. Separate from the tree-wipe
/// marker: the tree wipe is consensus state (hg store, on materializers), while the
/// worker reset is LOCAL runtime state (worker store, on every node with workers) —
/// they run on different paths, so each needs its own once-guard.
// Retained worker-reset migration marker, separate from consensus tree reset.
#[allow(dead_code)]
const WORKER_RESET_V3_MARKER_KEY: &[u8] = b"\x00__quil_worker_reset_v3__";

/// Whether the prover-reset v3 worker-filter reset has already run on this node.
// Retained migration query; current startup does not run this reset.
#[allow(dead_code)]
pub fn worker_reset_v3_applied(hg: &quil_store::RocksHypergraphStore) -> bool {
    hg.raw_db()
        .get(WORKER_RESET_V3_MARKER_KEY)
        .ok()
        .flatten()
        .is_some()
}

/// Record that the prover-reset v3 worker-filter reset has run.
// Retained migration marker writer; current startup does not run this reset.
#[allow(dead_code)]
pub fn mark_worker_reset_v3_applied(hg: &quil_store::RocksHypergraphStore) {
    if let Err(e) = hg.raw_db().put(WORKER_RESET_V3_MARKER_KEY, [1u8]) {
        warn!(error = %e, "worker-reset v3: marker write FAILED — may re-run if the frame re-materializes");
    }
}

/// Marker for prover-reset v4 (mainnet frame 755_000) — the re-baseline after the
/// boot-clobber (`normalize_quil_token_grid`) was removed. DISTINCT from v2/v3 so
/// their guards don't suppress it and the v4 wipe runs exactly once.
const PROVER_RESET_V4_MARKER_KEY: &[u8] =
    quil_engine::frame_maintenance::PROVER_RESET_V4_MARKER_KEY;

/// Whether the prover-reset v4 wipe has already run on this node.
pub fn prover_reset_v4_applied(hg: &quil_store::RocksHypergraphStore) -> bool {
    hg.raw_db()
        .get(PROVER_RESET_V4_MARKER_KEY)
        .ok()
        .flatten()
        .is_some()
}

/// Record that prover-reset v4 has run (after a successful v4 prover wipe).
pub fn mark_prover_reset_v4_applied(hg: &quil_store::RocksHypergraphStore) {
    if let Err(e) = hg.raw_db().put(PROVER_RESET_V4_MARKER_KEY, [1u8]) {
        warn!(error = %e, "prover-reset v4: marker write FAILED — may re-run if the frame re-materializes");
    }
}

/// Prover-reset v5 marker (759_000): clears the byte-suffix allocations the
/// old-binary fleet re-joined with post-v4 and re-baselines to sentinel now that
/// every seeder is sentinel. DISTINCT from v2/v3/v4 so their guards don't
/// suppress it and the v5 wipe runs exactly once.
const PROVER_RESET_V5_MARKER_KEY: &[u8] =
    quil_engine::frame_maintenance::PROVER_RESET_V5_MARKER_KEY;

/// Whether the prover-reset v5 wipe has already run on this node.
pub fn prover_reset_v5_applied(hg: &quil_store::RocksHypergraphStore) -> bool {
    hg.raw_db()
        .get(PROVER_RESET_V5_MARKER_KEY)
        .ok()
        .flatten()
        .is_some()
}

/// Record that prover-reset v5 has run (after a successful v5 prover wipe).
pub fn mark_prover_reset_v5_applied(hg: &quil_store::RocksHypergraphStore) {
    if let Err(e) = hg.raw_db().put(PROVER_RESET_V5_MARKER_KEY, [1u8]) {
        warn!(error = %e, "prover-reset v5: marker write FAILED — may re-run if the frame re-materializes");
    }
}

/// The prover-tree reset due at `frame` on a node that executes GLOBAL frames
/// itself, before it executes that frame, as the archive materializer resets
/// before it materializes it. The reset is a deterministic pure function of
/// (reset frame, genesis committee), so every node rebuilds the identical
/// prover tree from empty: the forest JMT is put-only, so a wipe can't
/// propagate through incremental sync. Running it here converges the node
/// immediately instead of via the slow mismatch-recovery full re-pull. The
/// marker makes it run once.
pub(crate) fn reset_prover_tree_due_at(
    crdt: &Arc<HypergraphCrdt>,
    hg: &Arc<quil_store::RocksHypergraphStore>,
    network: u8,
    genesis_seed: &str,
    frame: u64,
) {
    use quil_execution::global_intrinsic::materialize as at;
    let v1 = frame == at::unified_tree_cutover_frame() && !boot_reset_applied(hg);
    let v2 = frame == at::quil_grid_reset_v2_frame() && !grid_reset_v2_applied(hg);
    let v3 = frame == at::quil_prover_reset_v3_frame() && !prover_reset_v3_applied(hg);
    let v4 = frame == at::quil_prover_reset_v4_frame() && !prover_reset_v4_applied(hg);
    let v5 = frame == at::quil_prover_reset_v5_frame() && !prover_reset_v5_applied(hg);
    if !(v1 || v2 || v3 || v4 || v5) {
        return;
    }
    match quil_engine::genesis::reset_prover_tree_to_genesis(
        crdt,
        hg,
        frame,
        network,
        genesis_seed,
        &[],
    ) {
        Ok(n) => {
            info!(
                seeded = n,
                frame, v2, v3, v4, v5, "regular at-reset prover-tree reset complete"
            );
            if v5 {
                mark_prover_reset_v5_applied(hg);
            } else if v4 {
                mark_prover_reset_v4_applied(hg);
            } else if v3 {
                mark_prover_reset_v3_applied(hg);
            } else if v2 {
                mark_grid_reset_v2_applied(hg);
            }
        }
        Err(e) => warn!(error = %e, frame, "regular at-reset prover-tree reset FAILED"),
    }
}

/// Whether a boot step's marker is set. An error is not "unset": the step
/// would run a second time over state that has moved on since.
fn marker_set(hg: &quil_store::RocksHypergraphStore, key: &[u8]) -> anyhow::Result<bool> {
    let marker = hg
        .raw_db()
        .get(key)
        .map_err(|e| anyhow::anyhow!("read a boot step's marker: {e}"))?;
    Ok(marker.is_some())
}

/// The stored head, 0 while no frame is stored. An error is not 0: the node
/// would boot as one that has not reached the cutover.
fn head_frame(clock_store: &dyn ClockStore) -> anyhow::Result<u64> {
    match clock_store.get_latest_global_clock_frame() {
        Ok(frame) => Ok(frame.header.map_or(0, |header| header.frame_number)),
        Err(QuilError::NotFound(_)) => Ok(0),
        Err(e) => anyhow::bail!("read the stored head: {e}"),
    }
}

/// Run `step` of the boot until it succeeds, waiting between tries as GLOBAL
/// execution does for its shard layouts
/// ([`quil_engine::frame_materializer::layout_retry_wait`]). A brief store
/// fault costs a wait; the last error of a lasting one refuses the start.
/// Every step leaves its work undone when it fails, so a retry, now or at the
/// next start, does all of it.
pub fn retry_boot_step<T>(
    name: &str,
    sleep: &dyn Fn(Duration),
    mut step: impl FnMut() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let started = std::time::Instant::now();
    for tries in 1.. {
        let error = match step() {
            Ok(done) => {
                if tries > 1 {
                    info!(
                        step = name,
                        tries,
                        waited_s = started.elapsed().as_secs(),
                        "boot step succeeded after failures; the start goes on"
                    );
                }
                return Ok(done);
            }
            Err(error) => error,
        };
        let Some(wait) = quil_engine::frame_materializer::layout_retry_wait(tries) else {
            let next_step = crate::master_node::engines::damaged_master_next_step();
            tracing::error!(
                step = name, tries, %error, scope = "this node",
                action = %format!("check the disk, its free space and earlier store errors, then start the node again: the step runs again from its beginning. If it fails here again, the store is damaged: {next_step}"),
                "boot step failed at every try; the node does not start"
            );
            return Err(error.context(format!("boot step \"{name}\" failed {tries} times")));
        };
        warn!(
            step = name, tries, wait_s = wait.as_secs(), %error, scope = "this node",
            action = "none while it recovers",
            "boot step failed; the start waits and tries it again"
        );
        sleep(wait);
    }
    unreachable!("the schedule of tries ends")
}

/// The reset of the QUIL shard grid to the network's genesis one. All reads
/// come first and all writes are one batch, so a failure leaves the grid as it
/// was, never a mix of both.
struct QuilGridReset {
    old_rows: Vec<ShardInfo>,
    pending: Vec<PendingShardChange>,
    grid_key: Vec<u8>,
    /// Canonical SENTINEL prefixes (never the legacy byte-suffix `[i]`): a
    /// fresh boot must seed the same format the split-reset commits, or a node
    /// that boots past the reset frame (and never re-materializes it) would
    /// re-seed a byte-suffix grid and re-open the encoding divergence.
    genesis_prefixes: Vec<Vec<u32>>,
}

impl QuilGridReset {
    fn read(shards_store: &dyn ShardsStore, network: u8) -> anyhow::Result<Self> {
        let quil = quil_execution::domains::QUIL_TOKEN;
        let l1 = quil_hypergraph::addressing::get_bloom_filter_indices(&quil, 256, 3);
        let grid_key = [l1.as_slice(), quil.as_slice()].concat();
        let mut old_rows = shards_store
            .range_app_shards()
            .map_err(|e| anyhow::anyhow!("read the shard rows: {e}"))?;
        old_rows.retain(|row| row.shard_key == grid_key);
        let mut pending = shards_store
            .all_pending_shard_changes()
            .map_err(|e| anyhow::anyhow!("read the pending shard changes: {e}"))?;
        pending.retain(|change| change.parent.starts_with(&quil));
        Ok(Self {
            old_rows,
            pending,
            grid_key,
            genesis_prefixes: quil_forest::genesis_grid_prefixes(network),
        })
    }

    fn write(
        &self,
        shards_store: &dyn ShardsStore,
        shards_db: &dyn quil_types::store::KvDb,
    ) -> anyhow::Result<()> {
        let written = || -> quil_types::error::Result<()> {
            let txn = shards_db.new_batch(false)?;
            for row in &self.old_rows {
                shards_store.delete_app_shard(txn.as_ref(), &row.shard_key, &row.prefix)?;
            }
            for prefix in &self.genesis_prefixes {
                shards_store.put_app_shard(
                    txn.as_ref(),
                    &ShardInfo {
                        shard_key: self.grid_key.clone(),
                        prefix: prefix.clone(),
                        size: Vec::new(),
                        data_shards: 0,
                        commitment: Vec::new(),
                    },
                )?;
            }
            for change in &self.pending {
                shards_store.delete_pending_shard_change(
                    txn.as_ref(),
                    &change.parent,
                    change.effective_epoch,
                )?;
            }
            txn.commit()
        };
        written().map_err(|e| anyhow::anyhow!("write the genesis shard grid: {e}"))
    }
}

/// Reseed the LOCAL QUIL grid to the sentinel genesis ON BOOT if this node is
/// past the v5 frame but never ran v5 (state-jumped / synced past 759_000). The
/// prover tree is consensus state and arrives via sync (so it's the wiped
/// post-v5 state), but the GRID is LOCAL and does NOT sync — a state-jumping
/// node keeps its stale pre-v5 grid, so `fetch_shard_sizes_from_archive` can't
/// build sentinel descriptors and the lifecycle's `ProposeJoin` gate never opens
/// (the observed post-v5 "no joins land" — the 64-way grid is present on
/// materializing archives but the fleet never refills it). Grid-only + marker-
/// idempotent: after this runs once the frame-gated v5 path also no-ops.
/// Returns whether it ran. An error leaves the old grid and no marker, unless
/// only the marker failed; the next try writes the same grid either way.
pub fn boot_apply_v5_grid_reset(
    hg: &quil_store::RocksHypergraphStore,
    shards_store: &dyn ShardsStore,
    shards_db: &dyn quil_types::store::KvDb,
    clock_store: &dyn ClockStore,
    network: u8,
) -> anyhow::Result<bool> {
    if marker_set(hg, PROVER_RESET_V5_MARKER_KEY)? {
        return Ok(false);
    }
    let head = head_frame(clock_store)?;
    let v5 = quil_execution::global_intrinsic::materialize::quil_prover_reset_v5_frame();
    if head < v5 {
        // Not yet past v5 — the frame-gated reset (materialize/recv path) owns it.
        return Ok(false);
    }
    info!(
        head, v5, network,
        "BOOT v5 grid reset: past v5 without the marker (state-jumped) — reseeding local grid to sentinel genesis"
    );
    let grid = QuilGridReset::read(shards_store, network)?;
    grid.write(shards_store, shards_db)?;
    hg.raw_db()
        .put(PROVER_RESET_V5_MARKER_KEY, [1u8])
        .map_err(|e| anyhow::anyhow!("write the v5 grid reset marker: {e}"))?;
    info!(
        removed_rows = grid.old_rows.len(),
        genesis_shards = grid.genesis_prefixes.len(),
        "BOOT v5 grid reset: QUIL grid reseeded to sentinel genesis"
    );
    Ok(true)
}

/// Apply the ENTIRE unified-tree cutover ONCE, ON BOOT — not gated on reaching a
/// frame number. Idempotent via [`BOOT_RESET_MARKER_KEY`]. Runs BEFORE consensus
/// starts, so the node comes up already in the reset state. Deterministic across
/// nodes: every step is a pure function of committed state + the network's genesis
/// (the reseed uses the fixed cutover frame, not the local head), so all upgraded
/// nodes converge on the identical grid + prover tree regardless of their head.
///
/// Steps (mirrors the flag-day sequence, minus the frame gate):
///  1. consolidate split apps' per-sub-shard trees → their single app.l2 tree;
///  2. reset the QUIL shard grid to the network genesis topology (64-way mainnet,
///     single testnet), dropping cascade rows + pending QUIL changes;
///  3. wipe + rebuild the global prover tree from the genesis committee;
///  4. flip the CRDT to unified-tree commitments.
///
/// Returns whether it ran. An error comes before step 3: the grid and the
/// prover tree are the old ones and the marker is unset. The app trees step 1
/// may have built are the ones the next try builds, so its result is that of a
/// run without the fault.
pub fn boot_apply_cutover_reset(
    hg: &Arc<quil_store::RocksHypergraphStore>,
    crdt: &Arc<HypergraphCrdt>,
    shards_store: &dyn ShardsStore,
    shards_db: &dyn quil_types::store::KvDb,
    clock_store: &dyn ClockStore,
    network: u8,
    genesis_seed: &str,
) -> anyhow::Result<bool> {
    if marker_set(hg, BOOT_RESET_MARKER_KEY)? {
        crdt.set_unified_tree(true);
        return Ok(false);
    }
    let head = head_frame(clock_store)?;
    let grid = QuilGridReset::read(shards_store, network)?;
    // Deterministic reseed/commit frame — the cutover constant, identical on
    // every node (NOT the local head, which varies).
    let reset_frame = unified_tree_cutover_frame();
    info!(
        head,
        reset_frame,
        network,
        "BOOT cutover reset: applying the full flag-day reset now (not frame-gated)…"
    );

    // 1. Consolidate (idempotent).
    let apps = quil_forest_migrate::run_unified_consolidation_in_place(
        hg.as_ref(),
        shards_store,
        0,
        head,
    )?;
    info!(apps, "boot cutover reset: consolidation complete");

    // 2. QUIL grid → network genesis topology.
    grid.write(shards_store, shards_db)?;
    info!(
        removed_rows = grid.old_rows.len(),
        genesis_shards = grid.genesis_prefixes.len(),
        "boot cutover reset: QUIL grid rebuilt to genesis"
    );

    // 3. Prover tree: wipe + rebuild from the genesis committee.
    match quil_engine::genesis::reset_prover_tree_to_genesis(
        crdt,
        hg.as_ref(),
        reset_frame,
        network,
        genesis_seed,
        &[],
    ) {
        Ok(seeded) => info!(
            seeded,
            "boot cutover reset: prover tree wiped + rebuilt from genesis committee"
        ),
        Err(e) => warn!(error = %e, "boot cutover reset: prover-tree reset FAILED"),
    }

    // 4. Flip to unified commitments + persist the marker.
    crdt.set_unified_tree(true);
    if let Err(e) = hg.raw_db().put(BOOT_RESET_MARKER_KEY, [1u8]) {
        warn!(error = %e, "boot cutover reset: marker write FAILED — will re-run next boot");
    }
    info!("BOOT cutover reset: complete — node is now in unified/genesis-reset state");
    Ok(true)
}

/// Set the unified-tree flag at boot WITHOUT running consolidation — safe to call
/// BEFORE the first `rebucket_app` (which fires in `refresh_crdt_shard_prefixes`
/// when a split landed while the node was down). If consolidation has ALREADY run
/// (persisted marker) and the chain is at/after the cutover, activate unified mode
/// now so that boot re-partition uses the O(depth) forest size index (seeded moments
/// earlier by `warm_size_index`) instead of `forest_app_buckets`'s O(all-leaves)
/// `scan_app_buckets` fallback — the fallback fires precisely when `unified_tree()`
/// is still false, which it is until `boot_consolidate_and_gate` runs LATER. A
/// not-yet-consolidated node stays legacy here and is gated normally below.
/// Returns whether unified mode was activated.
pub fn pre_gate_unified_if_consolidated(
    hg: &Arc<quil_store::RocksHypergraphStore>,
    clock_store: &dyn ClockStore,
    crdt: &HypergraphCrdt,
) -> bool {
    if !is_consolidated(hg) {
        return false;
    }
    let head = clock_store
        .get_latest_global_clock_frame()
        .ok()
        .and_then(|f| f.header.as_ref().map(|h| h.frame_number))
        .unwrap_or(0);
    let active = head >= unified_tree_cutover_frame();
    if active {
        crdt.set_unified_tree(true);
        info!(
            head,
            cutover = unified_tree_cutover_frame(),
            "unified-tree gate pre-set at boot (already consolidated) — boot re-partition uses the \
             forest size index, not the full-leaf scan"
        );
    }
    active
}

/// Run the one-time consolidation if it hasn't run (idempotent via the persisted
/// marker), then set the CRDT's unified-tree flag from the current head frame.
/// Returns whether unified mode is active after this call. Call once at boot,
/// after the forest is installed and the CRDT's shard-prefix sets are populated.
///
/// A consolidation that fails before the cutover leaves the node legacy, as it
/// must be there. At or past it that is an error, with neither the marker nor
/// the gate changed: legacy commitments are roots no peer computes.
pub fn boot_consolidate_and_gate(
    hg: &Arc<quil_store::RocksHypergraphStore>,
    shards_store: &dyn ShardsStore,
    clock_store: &dyn ClockStore,
    crdt: &HypergraphCrdt,
) -> anyhow::Result<bool> {
    let head = head_frame(clock_store)?;

    if !marker_set(hg, MARKER_KEY)? {
        info!(
            head,
            cutover = unified_tree_cutover_frame(),
            "running one-time unified-app-tree consolidation (split apps → single app tree)…"
        );
        match quil_forest_migrate::run_unified_consolidation_in_place(
            hg.as_ref(),
            shards_store,
            0,
            head,
        ) {
            Ok(n) => match hg.raw_db().put(MARKER_KEY, [1u8]) {
                Ok(()) => info!(
                    apps = n,
                    "unified consolidation complete — marker persisted"
                ),
                Err(e) => warn!(
                    error = %e,
                    "unified consolidation done but marker write FAILED — will re-run next boot"
                ),
            },
            Err(e) if head >= unified_tree_cutover_frame() => {
                return Err(e.context("unified consolidation past the cutover"));
            }
            Err(e) => {
                warn!(error = %e, "unified consolidation FAILED — staying legacy this boot");
                crdt.set_unified_tree(false);
                return Ok(false);
            }
        }
    }

    let active = head >= unified_tree_cutover_frame();
    crdt.set_unified_tree(active);
    info!(
        head,
        cutover = unified_tree_cutover_frame(),
        active,
        "unified-tree gate set at boot"
    );
    Ok(active)
}

/// Per-frame flip: once the chain reaches [`unified_tree_cutover_frame`], activate
/// unified mode. Safe to call every frame before commit — a no-op once active,
/// and consolidation is guaranteed to have run at boot. Deterministic across
/// nodes (pure function of the frame number), so the commitment switches at
/// exactly the same height everywhere. Mirror hook exists inline in the engine's
/// materializer for the primary commit path.
pub fn gate_unified_at_frame(
    crdt: &HypergraphCrdt,
    hg: &Arc<quil_store::RocksHypergraphStore>,
    shards_store: &dyn ShardsStore,
    frame_number: u64,
) {
    if frame_number >= unified_tree_cutover_frame() && !crdt.unified_tree() {
        // (B/#2) Consolidate AT the cutover frame (not just boot) so any split in
        // the [boot, cutover) window is folded into the app.l2 tree from current
        // committed vertices. On this (master/poller) CRDT the global prover shard
        // is single, so this is typically a no-op — but it keeps the flip correct
        // for ANY split app the CRDT might hold. Defer the flip if it fails.
        match quil_forest_migrate::run_unified_consolidation_in_place(
            hg.as_ref(),
            shards_store,
            0,
            frame_number,
        ) {
            Ok(_) => {
                crdt.set_unified_tree(true);
                info!(
                    frame = frame_number,
                    "unified app-tree commitment ACTIVATED at cutover"
                );
            }
            Err(e) => {
                warn!(error = %e, frame = frame_number,
                    "cutover consolidation FAILED — deferring flip this frame");
            }
        }
    }
}

#[cfg(test)]
#[path = "unified_consolidation_tests.rs"]
pub(crate) mod tests;
