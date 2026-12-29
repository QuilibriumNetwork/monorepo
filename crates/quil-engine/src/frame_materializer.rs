//! Frame materializer — applies finalized global frames to local state.
//!
//! When a global frame is finalized (via 2-chain HotStuff), the
//! materializer:
//! 1. Commits the hypergraph at the frame number
//! 2. Verifies the prover tree root against the frame's commitment
//! 3. Triggers HyperSync on mismatch
//! 4. Processes all frame requests through the execution manager
//! 5. Applies state transitions to the prover registry
//! 6. Evicts inactive provers (archive mode only)
//! 7. Persists alt shard updates
//! 8. Publishes snapshot for worker sync

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use num_traits::ToPrimitive;
use tracing::{debug, error, info, warn};

use quil_types::consensus::ProverRegistry;
use quil_types::error::{QuilError, Result};
use quil_types::store::{ClockStore, HypergraphStore};

use crate::bounded_warn::Report;
use crate::current_frame::CurrentFrame;
use crate::frame_stages::{FrameStages, Stage};
use crate::rewards::fee_multiplier_for_cost;

#[path = "frame_materializer_branch.rs"]
mod execution_branch;
pub use execution_branch::{
    CanonicalAttempt, MaterializerBranch, MaterializerBranchLimits, MaterializerMetadataUsage,
    TentativeFrameResult,
};
#[path = "frame_materializer_checkpoint.rs"]
mod execution_checkpoint;
pub use execution_checkpoint::{GlobalExecutionCheckpoint, ReconciledHead, UnfinishedExecution};
#[path = "frame_materializer_finalized_proofs.rs"]
mod finalized_proofs;
pub use finalized_proofs::PROOF_WAIT_POLL;
#[path = "frame_materializer_fork_refusals.rs"]
mod fork_refusals;
pub use fork_refusals::{
    DeclaredState, DueForkTarget, CONTESTED_FORK_TARGET_AGE, FORK_TARGET_AGE, LONE_FORK_TARGET_AGE,
};
#[path = "frame_materializer_reconcile_wait.rs"]
mod reconcile_wait;
pub use reconcile_wait::{FIRST_RECONCILE_WAIT, LONGEST_RECONCILE_WAIT, RECONCILE_WAIT_POLL};
/// How far below the latest stored frame a frame's parent state is still
/// compared with its header.
const PROVER_ROOT_CHECK_MARGIN: u64 = 4;
#[path = "frame_materializer_selected_parent.rs"]
mod selected_parent;
pub use selected_parent::{
    GlobalFinalizationAttempt, GlobalParentExecutor, GlobalParentLimits, MAX_GLOBAL_FRAME_BYTES,
};
pub(crate) use selected_parent::{ParentStateDifference, PublicationWait, RoutedBundles};

/// Concrete prover registry handle exposing the `evict_inactive_provers`
/// helper that the trait can't carry (the trait has no `HypergraphState`
/// parameter). Wired separately via `with_eviction_registry`.
type ConcreteProverRegistry = quil_execution::prover_registry::SharedProverRegistry;

/// Megabytes of prover-shard rows an archive keeps across GLOBAL frames by
/// default ([`quil_hypergraph::committed_rows`]). Mainnet's (2026-11-29)
/// participants' seats, allocations and provers take some tens.
const COMMITTED_ROWS_DEFAULT_MB: usize = 512;

/// The duties of a canonical execution whose failure it survives, as
/// [`crate::bounded_warn`] reports them.
const REQUEST_OUTCOMES: &str = "record of a GLOBAL frame's request outcomes";
const ADMISSION_REFRESH: &str = "shard admission refresh after a GLOBAL commit";
const LAYOUT_REFRESH: &str = "shard layout refresh after a GLOBAL commit";
const EXACT_SIZES: &str = "exact state sizes a GLOBAL frame needs before it executes";
const REGISTRY_REFRESH: &str = "prover registry refresh (eviction waits for it)";
const ALT_SHARD_UPDATES: &str = "record of alt shard updates";
const SEALED_ROOTS: &str = "index of the shard states a GLOBAL frame sealed";
const PROVER_SNAPSHOT: &str = "prover root snapshot for sync clients";

/// What [`keep_committed_prover_rows`] did with a CRDT.
#[derive(Debug, PartialEq, Eq)]
enum RowsSetup {
    /// Nothing, silently: the CRDT keeps rows already, or it is an execution
    /// branch's, whose forest has no database and which reads its durable
    /// CRDT's rows, when that keeps any. A branch is made per proposal,
    /// vote and attempt; only the durable CRDT's materializer reports.
    Skipped,
    /// `QUIL_COMMITTED_ROWS_MB=0`.
    Disabled,
    Kept,
    /// Its database does not watch them.
    Unwatched,
}

/// Both in-place catch-up and proposal retries need every changed address,
/// even when one retention pass deletes more keys than the full-key journal holds.
fn archive_registry_rows_since(
    hypergraph: &quil_hypergraph::HypergraphCrdt,
    database: u64,
    sequence: u64,
) -> Option<Vec<Vec<u8>>> {
    let (prefixes, width) = quil_store::encoding::prover_registry_row_watch();
    hypergraph.watched_rows_since_for(database, sequence, &prefixes, width)
}

/// Keep the prover shard's committed rows across GLOBAL frames, so a frame
/// reads the seats, allocations and provers the previous frame's commit
/// wrote without a store read each, and the registry catch-up after a
/// commit takes them as written. `QUIL_COMMITTED_ROWS_MB` bounds them; 0
/// keeps none.
fn keep_committed_prover_rows(hypergraph: &quil_hypergraph::HypergraphCrdt) -> RowsSetup {
    if hypergraph.committed_row_stats().is_some() || !hypergraph.has_forest_database() {
        return RowsSetup::Skipped;
    }
    let max_mb = std::env::var("QUIL_COMMITTED_ROWS_MB")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(COMMITTED_ROWS_DEFAULT_MB);
    if max_mb == 0 {
        info!("QUIL_COMMITTED_ROWS_MB=0: every prover-shard row is read from the store");
        return RowsSetup::Disabled;
    }
    let kept = hypergraph.enable_committed_rows(
        Arc::new(quil_store::encoding::prover_registry_row_of_key),
        max_mb << 20,
    );
    if !kept {
        warn!(
            "prover-shard rows are read from the store: the store's database does not watch them"
        );
        return RowsSetup::Unwatched;
    }
    // The switch of the sequenced ingest's timing (archive_sync) also names,
    // by its stack, a writer that drops them.
    if std::env::var("QUIL_MAT_STAGE_TIMING").is_ok() {
        quil_forest::trace_uncaptured_watched_writes(true);
    }
    RowsSetup::Kept
}

/// The parts of a GLOBAL frame's CRDT commits: phase trees of the prover shard
/// and of the others, level-1 buckets, records and sizes, the write,
/// publication. `prover_shard_ms` is `root_read_ms`, `tree_insert_ms` with
/// `tree_read_ms` inside it, `size_sums_ms`, `node_puts_ms`, `vertex_save_ms`
/// and `prover_unnamed_ms`.
pub(crate) fn commit_parts(parts: &quil_hypergraph::CommitTiming) -> String {
    let ms = |d: std::time::Duration| d.as_millis() as u64;
    let (slowest_shard, slowest_shard_ms) = parts
        .slowest_shard
        .as_ref()
        .map_or(("none", 0), |(shard, took)| (shard.as_str(), ms(*took)));
    let prover = &parts.prover_parts;
    let tree = &prover.tree;
    format!(
        "commits={} commit_ms={} lock_wait_ms={} setup_ms={} prover_shard_ms={} prover_deltas={} \
         prover_leaves={:?} root_read_ms={} tree_insert_ms={} tree_read_ms={} tree_reads={} \
         size_sums_ms={} size_sum_reads={} size_sum_fallbacks={} value_seeks={} node_puts_ms={} \
         vertex_save_ms={} prover_unnamed_ms={} other_shards_ms={} other_shards={} \
         other_deltas={} slowest_shard={slowest_shard} slowest_shard_ms={slowest_shard_ms} \
         buckets_ms={} records_ms={} write_ms={} after_ms={}",
        parts.commits,
        ms(parts.total()),
        ms(parts.lock_wait),
        ms(parts.setup),
        ms(parts.prover_shard),
        parts.prover_deltas,
        prover_leaf_kinds(&prover.leaves),
        ms(prover.root_reads),
        ms(tree.insert),
        ms(tree.node_read),
        tree.node_reads,
        ms(tree.size_sums),
        tree.size_sum_reads,
        tree.size_sum_fallbacks,
        tree.value_seeks,
        ms(tree.node_puts),
        ms(prover.vertex_saves),
        ms(parts.prover_unnamed()),
        ms(parts.other_shards),
        parts.other_shard_count,
        parts.other_deltas,
        ms(parts.buckets),
        ms(parts.records),
        ms(parts.write),
        ms(parts.after),
    )
}

/// The changed prover-shard leaves by kind of record, most first.
fn prover_leaf_kinds(
    leaves: &std::collections::BTreeMap<quil_hypergraph::ProverLeaf, usize>,
) -> String {
    use quil_hypergraph::ProverLeaf;
    let mut kinds = std::collections::BTreeMap::<&str, usize>::new();
    for (leaf, count) in leaves {
        let kind = match leaf {
            ProverLeaf::Record(hash) => {
                quil_execution::global_schema::class_for_type_hash(hash).unwrap_or("other")
            }
            ProverLeaf::Untyped => "other",
            ProverLeaf::Removal => "removal",
            ProverLeaf::Hyperedge => "hyperedge",
        };
        *kinds.entry(kind).or_default() += count;
    }
    let mut kinds: Vec<_> = kinds.into_iter().collect();
    kinds.sort_by_key(|&(_, count)| std::cmp::Reverse(count));
    let kinds: Vec<_> = kinds
        .iter()
        .map(|(kind, count)| format!("{kind} {count}"))
        .collect();
    kinds.join(", ")
}

/// Writers [`log_rows_emptied_by`] logged, and when.
static ROWS_EMPTIED_LOGGED: std::sync::Mutex<Vec<(String, std::time::Instant)>> =
    std::sync::Mutex::new(Vec::new());

/// What the kept prover-shard rows did between two frames' lines.
#[derive(Default)]
struct CommittedRowCycle {
    cleared: u64,
    emptied: u64,
    raced: u64,
    unaccounted: u64,
    moved: u64,
    published: u64,
    unpublished: u64,
}

impl CommittedRowCycle {
    fn between(
        last: &quil_hypergraph::CommittedRowStats,
        now: &quil_hypergraph::CommittedRowStats,
    ) -> Self {
        Self {
            cleared: now.cleared.saturating_sub(last.cleared),
            emptied: now.emptied.saturating_sub(last.emptied),
            raced: now.raced.saturating_sub(last.raced),
            unaccounted: now.unaccounted.saturating_sub(last.unaccounted),
            moved: now.moved.saturating_sub(last.moved),
            published: now.published.saturating_sub(last.published),
            unpublished: now.unpublished.saturating_sub(last.unpublished),
        }
    }
}

/// The stack of a write outside the CRDT's commits that dropped the kept
/// prover-shard rows, once per writer every ten minutes.
fn log_rows_emptied_by(frame_number: u64, write: &quil_forest::UncapturedWatchedWrite) {
    let stack = write.workspace_frames(12);
    if stack.is_empty() {
        return;
    }
    let writer = write.writer();
    let now = std::time::Instant::now();
    {
        let mut logged = ROWS_EMPTIED_LOGGED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        logged.retain(|(_, at)| now.duration_since(*at) < std::time::Duration::from_secs(600));
        if logged.iter().any(|(seen, _)| *seen == writer) {
            return;
        }
        logged.push((writer.clone(), now));
    }
    info!(
        frame = frame_number,
        writer = %writer,
        sequence = write.sequence,
        keys = ?write.keys,
        stack = %stack.join(" <- "),
        "MAT stage: kept prover-shard rows dropped by a write outside the CRDT's commits (stack innermost first)"
    );
}

/// An eviction candidate in the pass log: the first 8 bytes of the prover
/// address, the full shard filter and the inactive frames counted against it.
fn describe_eviction(candidate: &quil_execution::prover_registry::EvictionCandidate) -> String {
    format!(
        "{}:{}:{}",
        hex::encode(&candidate.prover_address[..candidate.prover_address.len().min(8)]),
        hex::encode(&candidate.confirmation_filter),
        candidate.effective_inactive
    )
}

/// A halt-risk leave penalty in the pass log: the first 8 bytes of the
/// prover address, the full shard filter, the seniority charged, the leave's
/// proposal frame and the provers its shard kept.
fn describe_penalty(penalty: &quil_execution::prover_registry::SeniorityPenalty) -> String {
    format!(
        "{}:{}:{}:{}:{}",
        hex::encode(&penalty.prover_address[..penalty.prover_address.len().min(8)]),
        hex::encode(&penalty.confirmation_filter),
        penalty.amount,
        penalty.leave_frame,
        penalty.remaining,
    )
}

/// Preserve local failures before deduplicating prevalidated frame headers.
/// In particular, a later successful duplicate cannot erase a failed read.
fn finish_frame_header_validation(
    results: Vec<(Vec<u8>, Result<()>)>,
) -> Result<std::collections::HashMap<Vec<u8>, bool>> {
    let mut validated = std::collections::HashMap::new();
    for (bytes, result) in results {
        let accepted = match result {
            Ok(()) => true,
            Err(e) if e.is_execution_unavailable() => return Err(e),
            Err(_) => false,
        };
        validated.insert(bytes, accepted);
    }
    Ok(validated)
}

/// When the last warning of a shard frame header no certificate can vouch for
/// was logged, and the refusals quieted since.
static UNPACKABLE_HEADER_WARNED: std::sync::Mutex<Option<(std::time::Instant, u64)>> =
    std::sync::Mutex::new(None);

/// At most one such warning per interval; the next one counts the quieted.
const UNPACKABLE_HEADER_WARN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);

/// Whether a refusal at `now` is due a warning, with the refusals quieted
/// since the last one; otherwise this refusal is counted as quieted.
fn unpackable_header_warning_due(
    last: &mut Option<(std::time::Instant, u64)>,
    now: std::time::Instant,
) -> Option<u64> {
    match *last {
        Some((at, quieted)) if now.duration_since(at) < UNPACKABLE_HEADER_WARN_INTERVAL => {
            *last = Some((at, quieted + 1));
            None
        }
        previous => {
            *last = Some((now, 0));
            Some(previous.map_or(0, |(_, quieted)| quieted))
        }
    }
}

/// Warn, at most once per interval, when executing GLOBAL frame
/// `frame_number`, proposed by `prover`, refused a shard frame header before
/// its certificate: its anchor lies outside the frame's lockstep window, or
/// its fields do not reproduce its output. The frame skips the header and
/// goes on.
fn note_unpackable_header(frame_number: u64, prover: &[u8], error: &QuilError) {
    use quil_execution::global_intrinsic::{frame_header, prover_shard_update};
    if !frame_header::anchor_outside_window(error)
        && !prover_shard_update::output_not_reproduced(error)
    {
        return;
    }
    let due = unpackable_header_warning_due(
        &mut UNPACKABLE_HEADER_WARNED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
        std::time::Instant::now(),
    );
    if let Some(quieted) = due {
        warn!(
            frame = frame_number,
            prover = %hex::encode(&prover[..prover.len().min(8)]),
            quieted,
            error = %error,
            "GLOBAL frame carries a shard frame header anchored outside its lockstep window \
             or with fields that do not reproduce its output; skipped it, the frame goes on. \
             Report this line with the frame's prover"
        );
    }
}

/// A prover state a refused GLOBAL proposal declared: the root, and the frame
/// whose state it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForkTarget {
    pub root: Vec<u8>,
    pub frame: u64,
}

impl ForkTarget {
    /// The state `header` declares: a GLOBAL header commits the state before
    /// its own frame, that of the frame below.
    pub fn declared_by(header: &quil_types::proto::global::GlobalFrameHeader) -> Self {
        Self {
            root: header.prover_tree_commitment.clone(),
            frame: header.frame_number.saturating_sub(1),
        }
    }
}

/// Frame materializer state. Tracks which frames have been materialized
/// to ensure idempotency, and manages prover root synchronization.
pub struct FrameMaterializer {
    /// Serialize complete frame operations, including pre-commit maintenance.
    frame_execution: std::sync::Mutex<()>,
    /// Only the owning branch constructor enables this checked, nonpublishing
    /// path. The owner closes captured storage on every failed frame attempt.
    tentative_execution: bool,
    /// Cancelled when the node shuts down: a finalized frame's message
    /// refused by a busy proof worker then stops waiting
    /// ([`Self::wait_for_proof_worker`]).
    shutdown: tokio_util::sync::CancellationToken,
    /// What its executions are for, as execution timing logs them. In
    /// place unless the branch constructor's caller names another role.
    execution_role: crate::execution_summary::ExecutionRole,
    /// What this thread had staged, and how many bundles were refused, as
    /// the last tentative execution reached each bundle, and after its last
    /// one ([`Self::bundle_writes`]).
    bundle_marks: std::sync::Mutex<Vec<(quil_hypergraph::StagedWrites, usize)>>,
    /// Immutable policy; receives this materializer's providers on every call.
    global_maintenance: Option<crate::frame_maintenance::GlobalMaintenance>,
    /// Execution manager for processing frame requests.
    execution_manager: Arc<quil_execution::ExecutionEngineManager>,
    /// Prover registry for state transitions and eviction.
    prover_registry: Arc<dyn ProverRegistry>,
    /// Clock store for frame data (also stores per-frame materialization outcomes).
    clock_store: Arc<dyn ClockStore>,
    /// Hypergraph CRDT for commit and snapshot operations.
    hypergraph: Arc<quil_hypergraph::HypergraphCrdt>,
    /// Hypergraph store for alt-shard commit persistence.
    hypergraph_store: Arc<dyn HypergraphStore>,
    /// Reward issuance calculator.
    _reward_issuance: Arc<dyn quil_types::consensus::RewardIssuance>,
    /// Coverage monitor for halt duration computation. Keyed by
    /// raw filter bytes — matches `CoverageMonitor::check`'s return
    /// type so no hex round-trip is needed when the caller wires
    /// the two together.
    coverage_halt_durations: Arc<std::sync::Mutex<std::collections::HashMap<Vec<u8>, u64>>>,

    /// Last materialized frame number (idempotency guard).
    last_materialized_frame: Arc<AtomicU64>,
    /// Signal channel into the single serial global-materializer worker: a
    /// `(frame, target)` message tells the worker to catch up `[last+1..=target]`
    /// in order from stored records. Fed by BOTH the CW-consensus finalize path
    /// AND the archive poller — the poller thereby becomes a pure fetcher (it
    /// persists frame records and signals here) instead of a SECOND state writer
    /// that races the shared prover-registry committee cache. `None` until the
    /// worker is wired (non-archive / pre-init); a `None` sender means the poller
    /// falls back to its own inline processing (poller-only nodes).
    catchup_tx: std::sync::Mutex<
        Option<tokio::sync::mpsc::UnboundedSender<(quil_types::proto::global::GlobalFrame, u64)>>,
    >,
    /// The last completed frame could not refresh the shard layouts: the next
    /// frame or capture must first ([`Self::settle_owed_layouts`]).
    layouts_owed: AtomicBool,
    /// The last execution was refused for its layouts, before it staged
    /// anything ([`Self::held_in_place`]).
    layouts_refused: AtomicBool,
    /// Whether the last execution in place was refused for a partly pulled
    /// prover tree, with nothing staged.
    prover_tree_refused: AtomicBool,
    /// The tries of [`Self::retry_owed_layouts`] on the current state.
    layout_hold: std::sync::Mutex<LayoutHold>,
    /// Whether the local prover root matches the network.
    prover_root_synced: AtomicBool,
    /// Serialize diagnostic publishers with canonical execution adoption.
    prover_status: std::sync::Mutex<()>,
    /// Whether a prover-root MISMATCH has been positively DETECTED and not since
    /// cleared by a match. Distinct from `!prover_root_synced`, which is also
    /// true on a fresh node that simply hasn't verified any root yet — using
    /// that for recovery would make a healthy fresh archive sync spuriously.
    /// Only the mismatch branch of `verify_prover_root` sets this; a match (or a
    /// successful reconcile) clears it. The archive recovery loop gates on THIS.
    prover_root_mismatch: AtomicBool,
    /// The auxiliary prover-tree roots differ from a finalized header's
    /// ([`Self::verify_refused_aux_roots`]). Apart from
    /// `prover_root_mismatch`, which a phase-0 match clears.
    prover_aux_mismatch: AtomicBool,
    /// Frame number at which prover root was last verified.
    prover_root_verified_frame: AtomicU64,
    /// The prover states refused proposals declared. While GLOBAL finalizes
    /// nothing, the archive reconcile pins its sync to one of them, not to the
    /// latest finalized header's root: a forked OUTLIER's finalized root can
    /// be a lineage no peer holds, so it must converge to the proposers'.
    fork_refusals: std::sync::Mutex<fork_refusals::ForkRefusals>,
    /// The wait of a frame whose header refutes the prover tree here.
    reconcile_wait: std::sync::Mutex<reconcile_wait::ReconcileWait>,
    /// The highest GLOBAL frame noted as finalized ([`Self::note_finalized`]).
    noted_finalized: AtomicU64,
    /// Whether a prover sync is currently in progress.
    prover_sync_in_progress: AtomicBool,

    /// This node's prover address.
    prover_address: Vec<u8>,
    /// Whether this node is in archive mode.
    archive_mode: bool,

    /// Eviction grace period in frames.
    eviction_grace_frames: u64,

    /// Master kill-switch for the state-MUTATING eviction step. When `false`
    /// (the default) the materializer still computes + logs the would-be
    /// eviction set every frame (so the explorer `/provers/eviction-risk`
    /// view and the ramp logs keep working) but NEVER marks Status=4 /
    /// KickFrameNumber — no prover is actually evicted. Eviction is
    /// consensus-state-mutating, so this must be uniform across the fleet;
    /// it defaults off everywhere (all production wiring goes through `new`)
    /// and is only flipped on by tests that exercise the kick path.
    evictions_enabled: bool,

    /// Epoch of the last inline registry refresh. The expensive
    /// `refresh_from_store` full-scan + `find_eviction_candidates` census now run
    /// INLINE only once per epoch boundary (allocations are epoch-stable, so
    /// per-frame freshness buys nothing — the recv-loop + archive poller keep the
    /// shared registry epoch-fresh for consensus on the same cadence). `u64::MAX`
    /// = "no refresh yet", so the first frame after boot, a failed refresh or a
    /// reset refreshes. This re-arms the read-only refresh only: the epoch's
    /// state-mutating pass (seniority penalties, evictions) runs at the epoch's
    /// first frame and nowhere else (see `epoch_boundary_pass_due`).
    last_eviction_pass_epoch: AtomicU64,

    /// The frame a local fault holds at its epoch boundary pass (`u64::MAX`:
    /// none), the in-place retries of it so far, and what the retries keep
    /// ([`Self::retry_held_boundary_pass`]).
    held_boundary_frame: AtomicU64,
    held_boundary_retries: AtomicU64,
    held_boundary: std::sync::Mutex<HeldBoundaryState>,

    /// MAINNET-ONLY 2.1.0.25 frozen-era recovery (see `FROZEN_ERA_RECOVERY_*`).
    /// When true, frames in `[FROZEN_ERA_RECOVERY_START..FROZEN_ERA_RECOVERY_CUTOFF)`
    /// are materialized as a deterministic no-op. Set only for `network == 0`;
    /// off on localnet/testnet (and in tests), so those take the normal path.
    frozen_era_recovery_enabled: bool,

    /// At-cutover consolidation hook `Fn(frame) -> ok`. Run on THIS
    /// materializer's CRDT store at the cutover frame BEFORE flipping to unified,
    /// to fold every split app's per-sub-shard trees into its app.l2 tree from
    /// current committed vertices — so a split/commit in the `[boot, cutover)`
    /// window is reflected (boot-only consolidation goes stale). Built by the node
    /// (archive hg + shards store → `run_unified_consolidation_in_place`). `None`
    /// (tests) flips without consolidating.
    unified_cutover_consolidate: Option<Arc<dyn Fn(u64) -> bool + Send + Sync>>,
    /// At-cutover PROVER-TREE reset hook `Fn(frame) -> ok`. Runs on the archive's
    /// CRDT + store at the cutover frame alongside the unified flip: wipes the
    /// global prover shard (vertex + hyperedge trees + blob keyspace) and rebuilds
    /// it from the genesis committee (`reset_prover_tree_to_genesis`), so provers
    /// stranded on alias sub-shards are cleared and re-join onto the reset grid.
    /// Built by the node (archive hg + rocks store + network genesis committee).
    /// `None` (tests / non-archives) leaves the prover tree untouched.
    prover_tree_reset: Option<Arc<dyn Fn(u64) -> bool + Send + Sync>>,
    /// Concrete `SharedProverRegistry` reference for the mutating
    /// `evict_inactive_provers` path. When set, archive
    /// nodes apply Status=4 + KickFrameNumber to evicted allocation
    /// vertices via `HypergraphState`. When `None`, eviction
    /// falls back to the trait method which only finds candidates
    /// (matching Go's `EvictInactiveProvers` read+write semantics).
    eviction_registry: Option<Arc<ConcreteProverRegistry>>,

    /// Shared node-level current-frame tracker. The materializer
    /// calls `current_frame.materialize(N)` after `process_state_transition`
    /// completes so every consumer of "what frame are we on" sees
    /// the new value as soon as state has been applied.
    current_frame: Option<Arc<CurrentFrame>>,

    /// Publish committed shard topology to ingress before announcing progress.
    /// This is a local cache refresh; failures retry on the next frame.
    shard_admission_refresh: Option<Arc<dyn Fn(u64) -> Result<()> + Send + Sync>>,

    /// Frame prover + BLS constructor used to BATCH-verify a frame's
    /// shard-`FrameHeader` aggregate signatures before the per-bundle
    /// loop. Must be the SAME `frame_prover` Arc installed into the
    /// execution manager's global intrinsic, so the preverified set the
    /// batch records is the one the per-bundle `verify_frame_header_signature`
    /// reads. When unset (or the Arc isn't shared) every header just falls
    /// back to individual BLS verification — slower, never wrong.
    frame_prover: Option<Arc<dyn quil_types::crypto::FrameProver>>,
    bls: Option<Arc<dyn quil_types::crypto::BlsConstructor>>,

    /// Deterministic per-shard data-size source, keyed by
    /// `confirmation_filter` (= L2(32) ++ prefix-byte) → size in bytes.
    /// Used to exclude EMPTY shards (no data) from the eviction halt gate:
    /// a shard with ≤ halt_threshold active provers but zero data has
    /// nothing to protect, so it must not suppress eviction. MUST be a
    /// consensus-deterministic source (the committed shards store, NOT a
    /// per-node size cache) so every archive computes the same eviction
    /// set — otherwise nodes diverge once eviction activates. `None`
    /// falls back to the legacy size-blind behavior.
    shard_size_source:
        Option<Arc<dyn Fn() -> std::collections::HashMap<Vec<u8>, u64> + Send + Sync>>,
    /// Atomic publications, failed attempts, slow captures and full registry
    /// reads since start, for the catch-up progress line.
    execution_counters: crate::global_catch_up::ExecutionCounters,
    /// Registry catch-ups failed in a row, to bound their warnings.
    registry_catch_up_failures: AtomicU64,
    /// The last finalized frame whose execution failed for want of an older
    /// GLOBAL frame's record, and that older frame.
    missing_record: std::sync::Mutex<Option<(u64, u64)>>,
    /// The proof verdicts a finalized frame waits for before it executes.
    finalized_proofs: finalized_proofs::FinalizedProofs,
    /// What an archive remembers of the seals it settled, shared with the
    /// branches captured from this materializer.
    seal_notes: Arc<crate::sealed_shards::SealNotes>,
}

/// Frame at and after which inactive-prover eviction actually mutates
/// state. Before this frame the materializer computes the would-be
/// eviction set (visible via the explorer `/provers/eviction-risk`
/// endpoint and logged) but does NOT evict — a deliberate ramp so the
/// targets can be reviewed before any prover is kicked. Eviction is
/// consensus-state-mutating, so every archive shares this constant.
pub const GLOBAL_EVICTION_ACTIVATION_FRAME: u64 = 674_570;

/// Tries of one epoch boundary pass step before the frame fails: the pass
/// must run on its boundary frame's state, so it is never deferred.
const BOUNDARY_PASS_ATTEMPTS: u32 = 5;
/// Wait after the first failed try, doubled after each further one (3.75 s
/// over the [`BOUNDARY_PASS_ATTEMPTS`] tries).
const BOUNDARY_PASS_BACKOFF: std::time::Duration = std::time::Duration::from_millis(250);
/// Wait before the first in-place retry of a frame held at its boundary
/// pass ([`FrameMaterializer::retry_held_boundary_pass`]), doubled after
/// each retry that fails, up to [`BOUNDARY_PASS_HOLD_MAX_WAIT`].
pub const BOUNDARY_PASS_HOLD_FIRST_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
/// The longest wait between in-place retries of a held boundary pass.
pub const BOUNDARY_PASS_HOLD_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// The wait after failed try `tries` (from 1) of a read of the shard layouts,
/// on the schedule of a held boundary pass; `None` once the try after its
/// longest wait has failed too: the fault is not a brief one.
pub fn layout_retry_wait(tries: u32) -> Option<std::time::Duration> {
    let after = |tries: u32| {
        BOUNDARY_PASS_HOLD_FIRST_WAIT
            .saturating_mul(1u32 << tries.saturating_sub(1).min(6))
            .min(BOUNDARY_PASS_HOLD_MAX_WAIT)
    };
    (tries < 2 || after(tries - 1) < BOUNDARY_PASS_HOLD_MAX_WAIT).then(|| after(tries))
}

/// Wait before a finalized frame's message, refused a busy proof worker,
/// is tried again in place ([`FrameMaterializer::wait_for_proof_worker`]),
/// doubled after each refusal, up to [`PROOF_WORKER_BUSY_MAX_WAIT`].
pub const PROOF_WORKER_BUSY_FIRST_WAIT: std::time::Duration = std::time::Duration::from_millis(100);
/// The longest wait between in-place tries of a message refused a busy
/// proof worker.
pub const PROOF_WORKER_BUSY_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// After its first warning, a frame's busy waits warn again at most this
/// often, with the frame's refusals so far.
pub const PROOF_WORKER_BUSY_WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(60);
/// A frame whose busy waits, over all its messages, last this long logs one
/// `error!`: the proof worker's default wall
/// timeout (`proofWorker.wallTimeoutSecs`, 1800 s), by which every
/// verification that held a slot when the wait began has ended or been
/// killed. Refusals past it mean slots taken again and again (other node
/// processes' work, or too few slots for this one's), not one slow proof.
pub const PROOF_WORKER_BUSY_ESCALATE_AFTER: std::time::Duration =
    std::time::Duration::from_secs(30 * 60);
/// How often a busy wait's sleep checks for the node's shutdown.
const PROOF_WORKER_BUSY_SHUTDOWN_POLL: std::time::Duration = std::time::Duration::from_millis(50);
/// What an operator checks once a finalized frame has waited
/// [`PROOF_WORKER_BUSY_ESCALATE_AFTER`] for the proof worker.
const PROOF_WORKER_BUSY_STUCK_RUNBOOK: &str = "GLOBAL execution of this frame waits on the proof \
    worker. latest_refusal names the admission and its holder: for a local slot, this process's \
    own verifications (raise proofWorker.maxConcurrent or find the slow proof); for a node-wide \
    slot, the node's other processes (check their verification load); for memory, the host's \
    free memory";
/// What an operator checks while a finalized frame waits for the proof
/// worker.
const PROOF_WORKER_BUSY_RUNBOOK: &str = "none while it recovers: the frame waits in place for a \
    proof worker slot. If it persists, check the node's worker processes (local slot: this \
    process's verifications; node-wide slot: other node processes) and the host's memory and \
    CPU";
/// What an operator checks while a finalized frame's message is retried
/// after its verification timed out.
const PROOF_WORKER_TIMEOUT_RUNBOOK: &str = "none while it recovers: the frame retries in place, \
    the next verification with the whole proofWorker.wallTimeoutSecs. If it persists, check this \
    node's CPU and memory load and the proof worker's verification lines";
/// What an operator checks once a finalized frame's verifications have
/// timed out for [`PROOF_WORKER_BUSY_ESCALATE_AFTER`].
const PROOF_WORKER_TIMEOUT_STUCK_RUNBOOK: &str = "GLOBAL execution of this frame waits on a \
    proof verification that overruns proofWorker.wallTimeoutSecs on every try: check this \
    node's CPU and memory load; on a host that is not loaded, raise proofWorker.wallTimeoutSecs";
/// What an operator does about a boundary pass held by a local fault.
/// Never to remove a damaged marker: the pass would run again on a state it
/// may already have changed, and evict more than the network did (evictions
/// are capped per pass).
const BOUNDARY_PASS_RUNBOOK: &str = concat!(
    "fix the store fault the error names; GLOBAL execution retries in place. A malformed \
     boundary pass marker does not clear: stop the node and restore its store from another \
     archive: ",
    quil_forest::restore_keeps!()
);

/// What [`FrameMaterializer::retry_held_boundary_pass`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldBoundary {
    /// No frame is held at its boundary pass in this process.
    NotHeld,
    /// The held frame's pass ran, or a pull of the prover tree brings it
    /// ([`UnfinishedExecution::PartlyPulled`]): this frame's hold ended.
    Recovered(RecoveredBoundary),
    /// Not retried yet, or the fault remains: retry after this wait.
    Retry(std::time::Duration),
    /// The pass's own writes are staged in this process after their flush
    /// failed: only a restart recovers the frame.
    Restart,
}

/// A frame held at its epoch boundary pass that recovered in place, with the
/// bundles its execution consumed and the seat parts it applied, which the
/// failed execution call could not return: the caller's mempool learns them
/// as for a frame that completed. Empty when the hold began at startup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveredBoundary {
    pub frame: u64,
    /// As [`MaterializeResult::finalized_bundles`].
    pub finalized_bundles: Vec<Vec<u8>>,
    /// As [`MaterializeResult::skipped_bundles`].
    pub skipped_bundles: Vec<Vec<u8>>,
    /// As [`MaterializeResult::seat_parts`].
    pub seat_parts: Vec<quil_types::execution::SeatPartChange>,
}

/// What an operator does about shard layouts that do not load.
const LAYOUT_RUNBOOK: &str = "check this node's disk, its free space and earlier store errors. A \
    restart loads the layouts again; if it stops there too, the store is damaged and its log \
    names the recovery";

/// What [`FrameMaterializer::retry_owed_layouts`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwedLayouts {
    /// The layouts are the current state's: execution goes on.
    Settled,
    /// Not tried yet, or the fault remains: retry after this wait.
    Retry(std::time::Duration),
    /// The try after the longest wait failed too: stop the node, with this
    /// text.
    GaveUp(String),
}

/// The tries, since the last completed frame, to load what the next one
/// executes on.
#[derive(Debug, Default)]
struct LayoutHold {
    /// The last completed frame.
    frame: Option<u64>,
    tries: u32,
    /// No try before this instant, however often a new frame signal asks.
    next_try: Option<std::time::Instant>,
    /// Why the last one failed.
    error: String,
}

/// What a frame held at its epoch boundary pass keeps for its in-place
/// retries.
#[derive(Debug, Default)]
struct HeldBoundaryState {
    /// No retry before this instant: the backoff, however often a new frame
    /// signal asks.
    next_try: Option<std::time::Instant>,
    /// A failed flush of the pass's own writes left them staged.
    own_writes_staged: bool,
    /// What the held frame's execution consumed and applied.
    recovered: RecoveredBoundary,
}

// ── 2.1.0.25 frozen-era recovery (flag-day) ──────────────────────────────────
// The archive fleet's materializers wedged at the fork (frame 669975): a fresh
// `--migrate-db` never seeded the durable materialized cursor, so it sat at 0 and
// the in-order materializer asked for frame 1 — which migrated archives no longer
// hold — and silently stalled (`break Ok`). With the forest frozen at the fork
// state, every leader proved on that state, so EVERY frame header from 669976 up
// commits the frozen 669975 prover root. Re-materializing those frames by
// EXECUTING their requests would evolve the forest and diverge from the committed
// roots (prover-root mismatch → reconcile storm).
//
// Recovery: treat every request in `[FROZEN_ERA_RECOVERY_START ..
// FROZEN_ERA_RECOVERY_CUTOFF)` as a deterministic no-op FAILURE — write one
// `Failed` outcome per request, apply NO execution / reward / prune / eviction —
// so the forest (and prover root) stays exactly at the committed frozen root, the
// near-head prover-root check passes, and the cursor rolls forward out of the
// wedge. Live execution resumes uniformly at/above the cutoff across the
// coordinated fleet restart; provers re-join above it. The lower bound keeps
// localnet/testnet (which never reach these heights) on the normal path.
pub const FROZEN_ERA_RECOVERY_START: u64 = 669_976;
pub const FROZEN_ERA_RECOVERY_CUTOFF: u64 = 677_000;

/// Results from materializing a frame.
#[derive(Debug)]
pub struct MaterializeResult {
    /// Number of requests successfully processed.
    pub processed: usize,
    /// Number of requests skipped (errors).
    pub skipped: usize,
    /// Whether the prover root matched.
    pub prover_root_matched: bool,
    /// The local prover root after materialization.
    pub local_prover_root: Vec<u8>,
    /// Canonical bytes of every bundle in the finalized frame that execution
    /// processed. The caller feeds these to `MessageCollector::mark_finalized`
    /// so the consumed messages leave the mempool and aren't re-proposed, and
    /// the shard frames they carried count as carried.
    pub finalized_bundles: Vec<Vec<u8>>,
    /// Canonical bytes of the frame's other well-formed bundles, those
    /// execution skipped. Consumed too (`MessageCollector::mark_skipped`), but
    /// the shard frames they claim are not carried: a GLOBAL leader can pack a
    /// header no key signed claiming any number, and recorded as carried it
    /// would make every collector drop the genuine frame of that number.
    pub skipped_bundles: Vec<Vec<u8>>,
    /// The storage seat parts execution applied, as it reports them: never
    /// read from the bundles, whose refused steps applied nothing. The
    /// caller feeds them to `MessageCollector::mark_applied`.
    pub seat_parts: Vec<quil_types::execution::SeatPartChange>,
    /// The prover lifecycle filters the frame's bundles carried.
    pub prover_ops: crate::prover_op_tally::ProverOpTally,
    /// Its storage epoch proofs by outcome; `None` for a proposal's or a
    /// vote's execution, which nothing logs.
    pub(crate) proof_outcomes: Option<crate::proof_outcome_tally::ProofOutcomeTally>,
    /// A publication's execution, recorded once its batch commits; every
    /// other execution is recorded before this result returns.
    pub(crate) execution: Option<crate::execution_summary::PendingExecution>,
}

/// The value of [`quil_store::encoding::global_world_size_key`].
fn world_size_record(frame: u64, size: u64) -> Vec<u8> {
    [frame.to_be_bytes(), size.to_be_bytes()].concat()
}

/// `(frame, size)` of a [`world_size_record`]; `None` when malformed.
fn read_world_size_record(value: &[u8]) -> Option<(u64, u64)> {
    let (frame, size) = value.split_first_chunk::<8>()?;
    Some((
        u64::from_be_bytes(*frame),
        u64::from_be_bytes(size.try_into().ok()?),
    ))
}

impl FrameMaterializer {
    pub fn new(
        execution_manager: Arc<quil_execution::ExecutionEngineManager>,
        prover_registry: Arc<dyn ProverRegistry>,
        clock_store: Arc<dyn ClockStore>,
        hypergraph: Arc<quil_hypergraph::HypergraphCrdt>,
        hypergraph_store: Arc<dyn HypergraphStore>,
        reward_issuance: Arc<dyn quil_types::consensus::RewardIssuance>,
        prover_address: Vec<u8>,
        archive_mode: bool,
    ) -> Self {
        // The registry catch-up around in-place frames lists the prover rows
        // written since its last scan from this journal; started here, writes
        // between startup and the first frame need no full read. A branch's
        // forest has no database of its own, so this is a no-op there.
        if archive_mode {
            if let Some(point) = hypergraph.current_capture_point() {
                let _ = archive_registry_rows_since(&hypergraph, point.database, point.sequence);
            }
            let _ = keep_committed_prover_rows(&hypergraph);
        } else {
            hypergraph.enable_watched_journal();
        }
        Self {
            frame_execution: std::sync::Mutex::new(()),
            tentative_execution: false,
            shutdown: tokio_util::sync::CancellationToken::new(),
            execution_role: crate::execution_summary::ExecutionRole::InPlace,
            bundle_marks: Default::default(),
            global_maintenance: None,
            execution_manager,
            prover_registry,
            clock_store,
            hypergraph,
            hypergraph_store,
            _reward_issuance: reward_issuance,
            coverage_halt_durations: Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            last_materialized_frame: Default::default(),
            catchup_tx: std::sync::Mutex::new(None),
            layouts_owed: AtomicBool::new(false),
            layouts_refused: AtomicBool::new(false),
            prover_tree_refused: AtomicBool::new(false),
            layout_hold: std::sync::Mutex::new(LayoutHold::default()),
            prover_root_synced: AtomicBool::new(false),
            prover_status: std::sync::Mutex::new(()),
            prover_root_mismatch: AtomicBool::new(false),
            prover_aux_mismatch: AtomicBool::new(false),
            prover_root_verified_frame: AtomicU64::new(0),
            fork_refusals: Default::default(),
            reconcile_wait: Default::default(),
            noted_finalized: AtomicU64::new(0),
            prover_sync_in_progress: AtomicBool::new(false),
            prover_address,
            archive_mode,
            eviction_grace_frames: 360,
            evictions_enabled: false,
            last_eviction_pass_epoch: AtomicU64::new(u64::MAX),
            held_boundary_frame: AtomicU64::new(u64::MAX),
            held_boundary_retries: AtomicU64::new(0),
            held_boundary: std::sync::Mutex::new(HeldBoundaryState::default()),
            frozen_era_recovery_enabled: false,
            unified_cutover_consolidate: None,
            prover_tree_reset: None,
            eviction_registry: None,
            current_frame: None,
            shard_admission_refresh: None,
            frame_prover: None,
            bls: None,
            shard_size_source: None,
            execution_counters: Default::default(),
            registry_catch_up_failures: AtomicU64::new(0),
            missing_record: Default::default(),
            finalized_proofs: Default::default(),
            seal_notes: Default::default(),
        }
    }

    /// Wire a deterministic per-shard data-size source (filter → bytes)
    /// so empty shards are excluded from the eviction halt gate. Must be
    /// backed by consensus-deterministic committed state (the shards
    /// store), NOT a per-node cache. See `shard_size_source`.
    pub fn with_shard_size_source(
        mut self,
        source: Arc<dyn Fn() -> std::collections::HashMap<Vec<u8>, u64> + Send + Sync>,
    ) -> Self {
        self.shard_size_source = Some(source);
        self
    }

    /// Wire the shared frame prover + BLS constructor so the materializer
    /// batch-verifies each frame's shard-`FrameHeader` BLS signatures up
    /// front (one multi-pairing + one final exponentiation instead of N).
    /// Pass the SAME `frame_prover` Arc installed into the execution
    /// manager's global intrinsic.
    pub fn with_bls_batch_verify(
        mut self,
        frame_prover: Arc<dyn quil_types::crypto::FrameProver>,
        bls: Arc<dyn quil_types::crypto::BlsConstructor>,
    ) -> Self {
        self.frame_prover = Some(frame_prover);
        self.bls = Some(bls);
        self
    }

    /// Wire the shared `CurrentFrame` so the materializer can
    /// advertise post-materialize frame advancement to every
    /// other consumer that reads the current frame (RPC handlers,
    /// shard-info provider, lifecycle, peer-info publisher).
    pub fn with_current_frame(mut self, current_frame: Arc<CurrentFrame>) -> Self {
        self.current_frame = Some(current_frame);
        self
    }

    /// The node's shutdown: once cancelled, a finalized frame's message
    /// refused by a busy proof worker stops waiting and its frame fails, for
    /// the next start to execute.
    pub fn with_shutdown(mut self, shutdown: tokio_util::sync::CancellationToken) -> Self {
        self.shutdown = shutdown;
        self
    }

    pub fn with_shard_admission_refresh(
        mut self,
        refresh: Arc<dyn Fn(u64) -> Result<()> + Send + Sync>,
    ) -> Self {
        if let Err(error) = refresh(0) {
            warn!(%error, "initial shard admission refresh failed; will retry after commit");
        }
        self.shard_admission_refresh = Some(refresh);
        self
    }

    /// Enable the state-MUTATING eviction step (mark Status=4 + KickFrameNumber).
    /// Off by default (see `evictions_enabled`) — evictions are currently
    /// disabled fleet-wide; only tests that exercise the kick path flip this on.
    pub fn with_frozen_era_recovery(mut self, enabled: bool) -> Self {
        self.frozen_era_recovery_enabled = enabled;
        self
    }

    pub fn with_evictions_enabled(mut self, enabled: bool) -> Self {
        self.evictions_enabled = enabled;
        self
    }

    /// Wire the concrete prover registry for mutating eviction. Without
    /// this, the materializer can only mark candidates via the
    /// read-only trait method and leaves prover/allocation vertices
    /// unchanged — diverging from Go's `EvictInactiveProvers`.
    pub fn with_eviction_registry(mut self, registry: Arc<ConcreteProverRegistry>) -> Self {
        self.eviction_registry = Some(registry);
        self
    }

    /// Wire the at-cutover consolidation hook (see `unified_cutover_consolidate`).
    pub fn with_unified_cutover_consolidate(
        mut self,
        hook: Arc<dyn Fn(u64) -> bool + Send + Sync>,
    ) -> Self {
        self.unified_cutover_consolidate = Some(hook);
        self.global_maintenance = None;
        self
    }

    /// Wire the at-cutover prover-tree reset hook (see `prover_tree_reset`).
    pub fn with_prover_tree_reset(mut self, hook: Arc<dyn Fn(u64) -> bool + Send + Sync>) -> Self {
        self.prover_tree_reset = Some(hook);
        self.global_maintenance = None;
        self
    }

    /// Bind immutable maintenance configuration, with no captured database
    /// handles. Replaces the older opaque callbacks.
    pub fn with_global_maintenance(
        mut self,
        policy: crate::frame_maintenance::GlobalMaintenance,
    ) -> Self {
        self.global_maintenance = Some(policy);
        self.unified_cutover_consolidate = None;
        self.prover_tree_reset = None;
        self
    }

    /// Materialize a finalized global frame — apply all its transactions
    /// to local state.
    pub fn materialize(
        &self,
        frame: &quil_types::proto::global::GlobalFrame,
    ) -> Result<MaterializeResult> {
        let result = self.materialize_in_place(frame);
        if let (Err(error), Some(header)) = (&result, &frame.header) {
            note_registry_unreadable("execution", header.frame_number, error);
            self.note_missing_record(header.frame_number, error);
            self.mark_missing_record(header.frame_number);
        }
        result
    }

    /// Remember the record `error` says frame `number` failed for.
    fn note_missing_record(&self, number: u64, error: &QuilError) {
        if let Some(missing) = error.missing_global_record_frame() {
            *self.missing_record.lock().unwrap() = Some((number, missing));
        }
    }

    /// The finalized frame that waits to execute for want of an older GLOBAL
    /// frame's record, and that older frame, while this node still cannot read
    /// it: it lacks the record, or holds one that does not decode. Every retry
    /// fails until it can, and nothing but the failure says that the record is
    /// needed: a message may anchor far below the cursor.
    pub fn awaited_record(&self) -> Option<(u64, u64)> {
        let (number, missing) = (*self.missing_record.lock().unwrap())?;
        (number > self.last_materialized_frame()
            && missing < number
            && self.clock_store.get_global_clock_frame(missing).is_err())
        .then_some((number, missing))
    }

    /// Whether frame `number` failed for want of a record. It may need more
    /// of them, so it is attempted atomically first, even in a catch-up: a
    /// failure in place leaves staged mutations that only a restart discards.
    pub fn attempts_atomically_first(&self, number: u64) -> bool {
        self.missing_record
            .lock()
            .unwrap()
            .is_some_and(|(failed, _)| failed == number)
    }

    fn materialize_in_place(
        &self,
        frame: &quil_types::proto::global::GlobalFrame,
    ) -> Result<MaterializeResult> {
        self.layouts_refused.store(false, Ordering::SeqCst);
        self.prover_tree_refused.store(false, Ordering::SeqCst);
        let _execution = self.frame_execution.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("materializer frame lock poisoned".into())
        })?;
        let header = frame
            .header
            .as_ref()
            .ok_or_else(|| QuilError::InvalidArgument("frame has no header".into()))?;
        let frame_number = header.frame_number;
        let _named = self.name_frame_lock("execution in place", frame_number);
        #[cfg(test)]
        tests::observe_frame_lock(
            if self.tentative_execution {
                "tentative execution in place"
            } else {
                "execution in place"
            },
            _named.is_some(),
        );
        quil_types::consensus::note_frame_time_head(frame_number);

        // 1. Idempotency check
        self.ensure_no_pending_execution()?;
        let last = self.last_materialized_frame.load(Ordering::SeqCst);
        if frame_number <= last {
            self.verify_execution_replay(frame, last)?;
            debug!(
                frame = frame_number,
                last, "frame already materialized, skipping"
            );
            return Ok(MaterializeResult {
                processed: 0,
                skipped: 0,
                prover_root_matched: true,
                local_prover_root: Vec::new(),
                finalized_bundles: Vec::new(),
                skipped_bundles: Vec::new(),
                seat_parts: Vec::new(),
                prover_ops: Default::default(),
                proof_outcomes: None,
                execution: None,
            });
        }

        // IN-ORDER INVARIANT: a frame can only be applied when we already hold the
        // roots it builds on — i.e. its parent (N-1) is materialized. Refuse to
        // apply on top of a GAP (`frame_number > last + 1`): materializing ahead
        // of the cursor would build on state we are NOT synced to and fork the
        // prover root (a permanent hole — see the crash-hole warnings in this
        // file and archive_sync). The caller must first catch up `[last+1..N]` in
        // order from stored records (see the global-materializer consumer). This
        // is self-healing: once the gap is filled, N is re-delivered and applied.
        if frame_number > last + 1 {
            debug!(
                frame = frame_number,
                last, "refusing to materialize ahead of the cursor (gap) — catch-up required"
            );
            return Ok(MaterializeResult {
                processed: 0,
                skipped: 0,
                prover_root_matched: true,
                local_prover_root: Vec::new(),
                finalized_bundles: Vec::new(),
                skipped_bundles: Vec::new(),
                seat_parts: Vec::new(),
                prover_ops: Default::default(),
                proof_outcomes: None,
                execution: None,
            });
        }

        // Whatever calls this: held by its header alone, the frame would
        // execute as one without requests. Refused before anything is staged.
        if quil_store::lacks_its_requests(frame) {
            return Err(QuilError::ExecutionUnavailable(format!(
                "GLOBAL frame {frame_number} is held without the requests its header commits to"
            )));
        }

        self.ensure_whole_prover_tree()?;
        let mut stages = FrameStages::start(frame_number, self.execution_role);
        self.prepare_layouts(frame_number)?;

        // Time the full materialization (verify + apply + commit) — records on
        // every real exit path (success or `?`-error) below the idempotency
        // skip. RAII so we don't have to thread the record call through each
        // return point.
        struct MatTimer(std::time::Instant);
        impl Drop for MatTimer {
            fn drop(&mut self) {
                crate::metrics::record_materialize_duration(self.0.elapsed().as_secs_f64());
            }
        }
        let _materialize_timer = MatTimer(std::time::Instant::now());

        // Serialize this ENTIRE materialize (pre-apply verify + apply +
        // commit + root capture) against the prover-tree sync and any other
        // forest writer. Nothing may advance the forest mid-materialize, so the
        // verify below reads a stable N-1 forest and cannot fork the prover root.
        let rows_before = self.hypergraph.committed_row_stats();
        stages.enter(Stage::CheckpointStart);
        let execution_checkpoint = self.begin_execution_checkpoint(frame)?;
        if self.global_maintenance.is_none() && !self.tentative_execution {
            stages.enter(Stage::Maintenance);
            self.apply_legacy_maintenance(frame_number);
        }
        stages.enter(Stage::ForestLock);
        let forest_guard = self.hypergraph.lock_forest_writes();
        // Again under the guard: a pull may have written its first chunk
        // since, and writes none while the guard is held.
        if let Err(refused) = self.ensure_whole_prover_tree() {
            self.withdraw_execution_checkpoint(execution_checkpoint.as_ref())
                .inspect_err(|_| {
                    // The marker that stands holds the pulls back, and only a
                    // restart recovers it: this frame is not held in place.
                    self.prover_tree_refused.store(false, Ordering::SeqCst);
                })?;
            return Err(refused);
        }
        stages.enter(Stage::Maintenance);
        if self.tentative_execution {
            let parent = self.hypergraph.current_forest_phase_root(&[0xff; 32], 0)?;
            if header.prover_tree_commitment.as_slice() != parent {
                return Err(QuilError::ExecutionUnavailable(
                    "tentative parent prover root mismatch".into(),
                ));
            }
        }
        self.apply_bound_maintenance(&forest_guard, frame_number)?;
        // Execute with the prover rows written since the registry's last scan,
        // as a capture would (forest, then registry, as the eviction refresh).
        if !self.tentative_execution {
            self.catch_up_registry(frame_number);
        }
        // Signature cache entries are pure byte-input results, but every exit
        // (including an unavailable branch) must release this frame's cache.
        struct ClearPreverified<'a>(Option<&'a Arc<dyn quil_types::crypto::FrameProver>>);
        impl Drop for ClearPreverified<'_> {
            fn drop(&mut self) {
                if let Some(prover) = self.0 {
                    prover.clear_bls_preverified();
                }
            }
        }
        let _preverified = ClearPreverified(self.frame_prover.as_ref());

        // ── 2.1.0.25 frozen-era recovery (see FROZEN_ERA_RECOVERY_* doc) ──
        // Deterministic no-op for the frozen era: fail every request WITHOUT
        // executing (no process_message → no reward/prune/eviction/state change),
        // so the forest stays exactly at the frozen root the frame headers
        // committed. Then advance the cursor so the materializer rolls out of the
        // wedge. Held under the forest guard + timed like a normal materialize.
        if self.frozen_era_recovery_enabled
            && (FROZEN_ERA_RECOVERY_START..FROZEN_ERA_RECOVERY_CUTOFF).contains(&frame_number)
        {
            use quil_types::store::{RequestOutcome, RequestStatus};
            let outcomes: Vec<RequestOutcome> = frame
                .requests
                .iter()
                .map(|_| RequestOutcome {
                    status: RequestStatus::Failed,
                    error: "frozen-era recovery: request bypassed (pre-cutoff no-op)".into(),
                })
                .collect();
            if !outcomes.is_empty() {
                let stored = self
                    .clock_store
                    .put_global_clock_frame_outcomes(frame_number, &outcomes);
                self.settle_duty(REQUEST_OUTCOMES, frame_number, stored)?;
            }
            // Flag-day progress signal: log the range boundaries + every 1000th
            // frame so operators can watch the no-op roll through the frozen era
            // (there is otherwise no per-frame materialize log on this path).
            if frame_number == FROZEN_ERA_RECOVERY_START
                || frame_number == FROZEN_ERA_RECOVERY_CUTOFF - 1
                || frame_number % 1000 == 0
            {
                info!(
                    frame = frame_number,
                    requests = outcomes.len(),
                    "frozen-era recovery: no-op-materialized frame (all requests failed, forest frozen)"
                );
            }
            // Record the (frozen) prover root for this frame so the produce-side
            // STRICT GATE (`leader_provider::compute_prover_root` → `prover_root_at`)
            // can resume producing once catch-up reaches head: the no-op leaves the
            // forest at the committed frozen root, so that IS the correct
            // end-of-frame-N root. Without this the recovered fleet would decline
            // every proposal (parent never "materialized") and stay halted.
            {
                let global_shard = quil_types::store::ShardKey {
                    l1: [0u8; 3],
                    l2: [0xffu8; 32],
                };
                let frozen_root =
                    self.hypergraph
                        .compute_shard_root("vertex", "adds", &global_shard);
                self.hypergraph
                    .record_prover_root(frame_number, frozen_root);
            }
            stages.enter(Stage::Commit);
            // Advance the durable cursor. No CRDT mutation was staged (no
            // execution), so this only moves the cursor — the forest is untouched.
            if let Err(e) = self
                .execution_manager
                .commit_frame_with_global_cursor(frame_number)
            {
                error!(frame = frame_number, error = %e, "frozen-era: cursor advance failed");
                return Err(e);
            }
            self.finish_execution_checkpoint(execution_checkpoint)?;
            if let Some(cf) = &self.current_frame {
                cf.materialize(frame_number);
            }
            self.last_materialized_frame
                .store(frame_number, Ordering::SeqCst);
            let local_prover_root = if self.tentative_execution {
                self.hypergraph
                    .current_forest_phase_root(&[0xff; 32], 0)?
                    .to_vec()
            } else {
                Vec::new()
            };
            stages.completed();
            return Ok(MaterializeResult {
                processed: 0,
                skipped: outcomes.len(),
                prover_root_matched: true,
                local_prover_root,
                finalized_bundles: Vec::new(),
                skipped_bundles: Vec::new(),
                seat_parts: Vec::new(),
                prover_ops: Default::default(),
                proof_outcomes: None,
                execution: None,
            });
        }

        stages.enter(Stage::ParentRoot);
        // 2. Compute local prover root and verify against frame.
        //
        // Read the LIVE forest root (state through the PARENT frame N-1, which
        // is already materialized) — the SAME `compute_shard_root` value the
        // leader binds into `header.prover_tree_commitment` at proposal time.
        // This makes the check a REAL cross-check: a node whose N-1 state
        // diverges gets a mismatch → prover sync. (The prior
        // `compute_local_prover_root(frame_number)` here went through
        // `commit(N)`, which returns an EMPTY global-shard root at this point —
        // nothing is staged for frame N yet — so `verify_prover_root` always
        // hit its empty-root tolerance and never actually verified anything.)
        // Read-only: it neither commits nor publishes — the real state commit +
        // snapshot publish happen in the post-apply call at step 8.
        //
        // CATCH-UP GATE. Only cross-check at/near the LIVE head. During a large
        // record-only backfill gap the startup re-materialize replays frames far
        // below the record head; the cross-check there is meaningless (the forest
        // is mid-replay) and actively harmful — its mismatch fires the reconcile,
        // which pins the prover shard to the HEAD root NO straggler peer holds,
        // shoving the shard AHEAD of the cursor (→ epoch-skew skips + diverging
        // state) and adding a per-frame network round-trip that never converges:
        // the ~20s/frame "restarting history" crawl. Below the head we skip the
        // check (treat as matched) so the local replay runs at full speed and the
        // shard tracks the cursor, letting it reach the head cleanly. At/near the
        // head the check runs normally and can reconcile a genuine divergence.
        let prover_root_matched = if self.tentative_execution {
            true
        } else {
            if self.near_record_head(frame_number) {
                // The header's `prover_tree_commitment` is the PARENT (N-1)
                // prover-shard root — the deterministic post-materialize-(N-1) value
                // the leader binds in via `prover_root_at(N-1)`. Compare our OWN
                // recorded N-1 root, which every node reproduces identically. This is
                // NOT a live forest read: a live read races the async materializer /
                // prover-sync forward to N (or beyond) and forks the check against the
                // header's N-1 commitment — the prover-root-mismatch storm. Fall back
                // to a live read only before N-1 has been recorded (fresh node).
                let local_root = self
                    .hypergraph
                    .prover_root_at(frame_number.saturating_sub(1))
                    .unwrap_or_else(|| self.read_local_prover_root());
                self.verify_prover_root(
                    frame_number,
                    &header.prover_tree_commitment,
                    &local_root,
                    &header.prover,
                ) && self.verify_refused_aux_roots(header)?
            } else {
                true
            }
        };

        // 3. Process frame requests through execution manager.
        //
        // Each `MessageBundle` is re-serialized to **canonical bytes**
        // (Quilibrium's custom big-endian framing with type prefix
        // `0x0312`) — NOT prost protobuf wire bytes. This matches Go's
        // `frame_materializer.go:172` which calls
        // `req.ToCanonicalBytes()` on every bundle. The execution
        // engines decode canonical bytes via
        // `CanonicalMessageBundle::from_canonical_bytes`; feeding them
        // prost bytes silently fails the type-prefix check and skips
        // every message.
        //
        // Per-bundle fee follows Go: baseline = GetBaselineFee(
        //   difficulty, world_size, costBasis, 8e9) / costBasis. When
        // costBasis is zero (the typical case for global ops, which
        // `global_engine_cost` always returns 0 for) the baseline is
        // also zero — matching Go's
        // `frame_materializer.go:202-213` short-circuit.
        // Price from the network size certified on this frame's header (the
        // leader's recorded size at N-1, checked by every voter). Frames produced
        // before the field existed carry zero and keep the local size they were
        // originally executed with.
        let world_size: u64 = if header.world_state_size != 0 {
            header.world_state_size
        } else {
            self.hypergraph.total_size().to_u64().ok_or_else(|| {
                quil_types::error::QuilError::ExecutionUnavailable(
                    "world size exceeds fee pricing range".into(),
                )
            })?
        };
        let pricing_network = self.execution_manager.pricing_network();
        let difficulty: u64 = header.difficulty as u64;
        // What a deploy's creation floor is a quarter of, at this frame's
        // pricing snapshot.
        let pomw_basis = Some(quil_execution::pricing::frame_pomw_basis(
            difficulty, world_size,
        )?);
        let global_addr = vec![0xFFu8; 32];
        // Uncovered-shard global execution gate (new consensus rule,
        // activates at FRAME_2_1_GLOBAL_UNCOVERED_SHARD_TX). Below the
        // fork, every bundle routes to the global engine (0xff), which
        // executes prover/shard-admin ops and skips everything else —
        // app-shard data txs are owned by their shard's own consensus.
        let uncovered_shard_tx_active = frame_number
            >= quil_execution::token_intrinsic::constants::global_uncovered_shard_tx_frame(
                pricing_network,
            );
        let mut processed = 0usize;
        let mut skipped = 0usize;
        // Proof-bound QUIL fees of the token operations this frame executed in
        // the global venue (reward mints, uncovered-shard transfers); paid to
        // the frame's prover after the loop.
        let mut global_fee_total: u128 = 0;
        // Canonical bytes of every well-formed bundle in this frame, fed to
        // the collector by the caller so consumed messages leave the
        // mempool: those execution processed, whose shard frames count as
        // carried, and those it skipped, whose claims count for nothing.
        let mut finalized_bundles: Vec<Vec<u8>> = Vec::with_capacity(frame.requests.len());
        let mut seat_parts: Vec<quil_types::execution::SeatPartChange> = Vec::new();
        let mut skipped_bundles: Vec<Vec<u8>> = Vec::new();
        // Per-bundle materialization outcome, ONE per `frame.requests` entry in
        // order (so the explorer can align it to each request). Every path
        // through the loop below pushes exactly one. Persisted after the loop.
        use quil_types::store::{RequestOutcome, RequestStatus};
        let mut outcomes: Vec<RequestOutcome> = Vec::with_capacity(frame.requests.len());

        stages.enter(Stage::HeaderChecks);
        // Batch-verify this frame's shard-`FrameHeader` BLS aggregate
        // signatures up front — one multi-pairing + one final
        // exponentiation for all N, instead of one pairing-verify per
        // proof. On success the frame prover records them so each
        // per-bundle `validate_message` → `verify_frame_header_signature`
        // below skips the redundant BLS pairing; on any failure nothing is
        // recorded and per-bundle
        // verification runs unchanged. Requires the materializer's
        // `frame_prover` to be the SAME Arc installed into the execution
        // manager's global intrinsic (otherwise it's a no-op, never wrong).
        if let (Some(fp), Some(bls)) = (self.frame_prover.as_ref(), self.bls.as_ref()) {
            let headers: Vec<&quil_types::proto::global::FrameHeader> = frame
                .requests
                .iter()
                .flat_map(|b| b.requests.iter())
                .filter_map(|r| match r.request.as_ref() {
                    Some(quil_types::proto::global::message_request::Request::Shard(fh)) => {
                        Some(fh)
                    }
                    _ => None,
                })
                .collect();
            if !headers.is_empty() {
                let batched = fp.verify_frame_header_signatures_batch(&headers, bls.as_ref());
                debug!(
                    frame = frame_number,
                    headers = headers.len(),
                    batched,
                    "shard-frame BLS batch pre-verify"
                );
            }
        }

        // Parallel crypto pre-pass for shard-`FrameHeader` bundles. Validate the FrameHeader
        // bundles across cores up front and cache the verdict; the
        // sequential loop below reuses it instead of re-verifying (BLS is
        // already short-circuited by the batch pre-pass).
        //
        // The verdict is that of the state before the frame. Validation reads
        // the prover registry cache, which is frozen for the frame, and also
        // the shard's handoff records (session, tip, seal), which
        // `process_message` writes in the loop below: a header whose session
        // an earlier item of this frame authorizes is refused here, and would
        // be accepted in sequence. So how many bundles are validated here is
        // part of consensus: all of them when the frame carries two or more,
        // while a lone one is validated in the loop.
        // No `process_message` has run yet, so the concurrent
        // `validate_message` calls take only shared RwLock reads.
        let fh_validation: std::collections::HashMap<Vec<u8>, bool> = {
            let fh_bytes: Vec<Vec<u8>> = frame
                .requests
                .iter()
                .filter(|b| {
                    b.requests.iter().any(|r| {
                        matches!(
                            r.request,
                            Some(quil_types::proto::global::message_request::Request::Shard(
                                _
                            ))
                        )
                    })
                })
                .filter_map(|b| {
                    crate::consensus_wire::proto_message_bundle_to_canonical_bytes_at(
                        b,
                        Some(frame_number),
                    )
                    .ok()
                })
                .collect();
            if fh_bytes.len() >= 2 {
                let threads = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4)
                    .min(fh_bytes.len());
                let chunk = fh_bytes.len().div_ceil(threads);
                let out = std::sync::Mutex::new(Vec::<(Vec<u8>, Result<()>)>::with_capacity(
                    fh_bytes.len(),
                ));
                std::thread::scope(|s| {
                    for (part, c) in fh_bytes.chunks(chunk).enumerate() {
                        let out = &out;
                        let em = &self.execution_manager;
                        // FrameHeaders route to the global engine (0xff).
                        let addr = global_addr.clone();
                        std::thread::Builder::new()
                            .name(format!("frame-hdr-{part}"))
                            .spawn_scoped(s, move || {
                                let mut local = Vec::with_capacity(c.len());
                                for bytes in c {
                                    let result = em.validate_message(frame_number, &addr, bytes);
                                    local.push((bytes.clone(), result));
                                }
                                let mut g = out.lock().unwrap();
                                g.extend(local);
                            })
                            .expect("spawn a frame header validation thread");
                    }
                });
                let results = out.into_inner().unwrap();
                for (_, result) in &results {
                    if let Err(error) = result {
                        note_unpackable_header(frame_number, &header.prover, error);
                    }
                }
                finish_frame_header_validation(results)?
            } else {
                std::collections::HashMap::new()
            }
        };

        stages.enter(Stage::ProofPreverify);
        // Concurrent proof pre-verification for confidential token bundles
        // on the global route; the sequential loop below reuses the verdicts.
        // What this frame's commit refuses from GLOBAL state alone is left
        // out: the venue refuses it before the proof.
        self.execution_manager
            .preverify_global_bundles(frame_number, &self.routed_global_bundles(frame)?);
        stages.enter(Stage::Messages);
        // Where message execution goes: per message type (messages,
        // validate and process time, slowest) and the execution sections the
        // intrinsics mark, for overrun warnings and the interval summary.
        // The epoch-boundary lifecycle wave spent 90-190 ms per message here
        // against ~30 ms validating.
        let execution_started = std::time::Instant::now();
        let archive_reads = self
            .archive_mode
            .then(|| quil_execution::archive_frame::ArchiveFrame::begin(frame_number));
        let sections = quil_execution::step_timing::collect_for_archive(self.archive_mode);
        let reads = crate::execution_summary::ReadsMark::begin(self.execution_role);
        let mut prover_ops = crate::prover_op_tally::ProverOpTally::default();
        // Only a frame's own execution logs it, in place below or once its
        // publication commits, so only that one decodes the proofs.
        let mut proof_outcomes = (!self.tentative_execution
            || self.execution_role == crate::execution_summary::ExecutionRole::Publication)
            .then(crate::proof_outcome_tally::ProofOutcomeTally::default);
        let mut execution_tally = crate::execution_summary::ExecutionTally::default();
        let mut record_execution = |raw: &[u8], validate_us: u64, process_us: u64| {
            execution_tally.record(
                crate::execution_summary::bundle_kind(raw),
                validate_us,
                process_us,
            );
        };
        let mark_writes = |refused: usize| {
            if self.tentative_execution {
                self.bundle_marks
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((quil_hypergraph::staged_writes_on_this_thread(), refused));
            }
        };
        // Only a leader's trial of its own proposal has one; it can refuse a
        // message for what it costs, which no other execution does.
        let trial = self.hypergraph.trial_limit();
        // The frame's waits for a refusing proof worker, logged per frame;
        // dropped as the message loop ends, by a return too, it logs their
        // end.
        let mut proof_worker_waits = FrameBusyWait::new(frame_number);
        for bundle in &frame.requests {
            proof_worker_waits.next_message();
            mark_writes(skipped);
            if let Some(Err(stopped)) = trial.map(|trial| trial.begin_message()) {
                skipped += 1;
                outcomes.push(RequestOutcome {
                    status: RequestStatus::Skipped,
                    error: stopped.to_string(),
                });
                continue;
            }
            // Per-bundle routing address. Default: the global engine
            // (0xff). At/after the fork, a DATA op (token transfer /
            // hypergraph / compute op) that targets an UNCOVERED shard
            // (one that cannot produce its own frames) is executed here
            // at the global level — routed to its intrinsic engine by its
            // own domain, with fees charged — so a new/coverage-lost
            // shard isn't a dead zone where only prover ops can be
            // processed. Covered shards + prover/deploy/Shard ops keep
            // the global path (the covered shard's own consensus, or the
            // global engine, owns them). Coverage is read from the
            // (consensus-deterministic) prover registry, so all nodes
            // agree on the venue for every bundle.
            let route_addr =
                self.materialization_route(bundle, uncovered_shard_tx_active, frame_number)?;
            // Re-encode the proto bundle as canonical bytes.
            // The frame's number decides which presence encodings its body
            // may carry, on every node and after any restart alike.
            let bundle_bytes =
                match crate::consensus_wire::proto_message_bundle_to_canonical_bytes_at(
                    bundle,
                    Some(frame_number),
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        info!(
                            frame = frame_number,
                            error = %e,
                            "skipping bundle that failed canonical encoding"
                        );
                        skipped += 1;
                        outcomes.push(RequestOutcome {
                            status: RequestStatus::Skipped,
                            error: format!("canonical encode failed: {e}"),
                        });
                        continue;
                    }
                };
            if bundle_bytes.len() < 4 {
                info!(
                    frame = frame_number,
                    "skipping bundle: encoded payload < 4 bytes (no type prefix)"
                );
                skipped += 1;
                outcomes.push(RequestOutcome {
                    status: RequestStatus::Skipped,
                    error: "encoded payload < 4 bytes (no type prefix)".into(),
                });
                continue;
            }
            let request_type = u32::from_be_bytes([
                bundle_bytes[0],
                bundle_bytes[1],
                bundle_bytes[2],
                bundle_bytes[3],
            ]);

            // Keep cost failures and checked arithmetic aligned with app
            // materialization and the frame processor. Never price an error as zero.
            let fee_multiplier =
                match self
                    .execution_manager
                    .get_cost(&bundle_bytes)
                    .and_then(|cost| {
                        fee_multiplier_for_cost(pricing_network, difficulty, world_size, &cost, 1)
                    }) {
                    Ok(fee) => fee,
                    Err(e) if e.is_execution_unavailable() => return Err(e),
                    Err(e) => {
                        skipped += 1;
                        prover_ops.record(&bundle_bytes, false);
                        let error = format!("invalid fee cost: {e}");
                        if let Some(tally) = proof_outcomes.as_mut() {
                            tally.record(
                                bundle,
                                crate::proof_outcome_tally::Outcome::Refused(&error),
                            );
                        }
                        outcomes.push(RequestOutcome {
                            status: RequestStatus::Skipped,
                            error,
                        });
                        skipped_bundles.push(bundle_bytes);
                        continue;
                    }
                };

            // Signature verification gate.
            //
            // `validate_message` runs the per-op verifier (BLS sig,
            // PoP, merge-target sigs for joins; addressed-sig for
            // confirms/leaves/etc.); `process_message` only
            // structurally invokes `invoke_step`. Without this gate
            // an attacker can forge any prover-admin signature and
            // the materializer would write the bogus state into the
            // hypergraph CRDT.
            //
            // Mirrors Go's `ExecutionEngineManager.ValidateMessage`
            // gate before `ProcessMessage` at
            // `execution/engine_manager.go:processFrameMessages`.
            // Use the parallel pre-pass verdict for FrameHeader bundles;
            // validate everything else here (sequentially, against the
            // mid-loop CRDT state those ops legitimately depend on).
            // `None` = valid; `Some(reason)` = rejected (with the reason).
            let validate_started = std::time::Instant::now();
            let reject_reason: Option<String> = match fh_validation.get(&bundle_bytes) {
                Some(&ok) => {
                    if !ok {
                        info!(
                            frame = frame_number,
                            request_type = format!("0x{:08x}", request_type),
                            "skipping message that failed signature validation (parallel pre-pass)"
                        );
                        Some("signature validation failed".into())
                    } else {
                        None
                    }
                }
                None => match self.wait_for_proof_worker(&mut proof_worker_waits, || {
                    self.execution_manager.validate_message(
                        frame_number,
                        &route_addr,
                        &bundle_bytes,
                    )
                }) {
                    Ok(()) => None,
                    Err(e) => {
                        if e.is_execution_unavailable() {
                            return Err(e);
                        }
                        note_unpackable_header(frame_number, &header.prover, &e);
                        info!(
                            frame = frame_number,
                            request_type = format!("0x{:08x}", request_type),
                            error = %e,
                            "skipping message that failed signature validation"
                        );
                        quil_execution::global_intrinsic::intrinsic::note_packed_drain_anchor_refusal(
                            frame_number,
                            &header.prover,
                            &e,
                        );
                        Some(format!("{e}"))
                    }
                },
            };
            let validate_us = validate_started.elapsed().as_micros() as u64;
            if let Some(reason) = reject_reason {
                record_execution(&bundle_bytes, validate_us, 0);
                prover_ops.record(&bundle_bytes, false);
                if let Some(tally) = proof_outcomes.as_mut() {
                    tally.record(
                        bundle,
                        crate::proof_outcome_tally::Outcome::Refused(&reason),
                    );
                }
                skipped += 1;
                outcomes.push(RequestOutcome {
                    status: RequestStatus::Rejected,
                    error: reason,
                });
                skipped_bundles.push(bundle_bytes);
                continue;
            }
            let process_started = std::time::Instant::now();
            let admitted = trial.map_or(Ok(()), |trial| trial.check());
            let result = admitted.and_then(|()| {
                self.wait_for_proof_worker(&mut proof_worker_waits, || {
                    self.execution_manager.process_message_with_context(
                        quil_types::execution::FrameExecutionContext {
                            frame_number,
                            finalized_global_frame: frame_number.checked_sub(1),
                            // The global venue is not a sub-shard of any application.
                            shard: quil_types::execution::ShardPath::WHOLE,
                            venue: Some(quil_types::execution::Venue::Global),
                            pomw_basis,
                        },
                        &fee_multiplier,
                        &route_addr,
                        &bundle_bytes,
                    )
                })
            });
            record_execution(
                &bundle_bytes,
                validate_us,
                process_started.elapsed().as_micros() as u64,
            );
            prover_ops.record(&bundle_bytes, result.is_ok());
            match result {
                Ok(result) => {
                    if let Some(trial) = trial {
                        trial.keep();
                    }
                    processed += 1;
                    if let Some(tally) = proof_outcomes.as_mut() {
                        tally.record(
                            bundle,
                            crate::proof_outcome_tally::Outcome::Executed {
                                seat_parts: result.seat_parts.len(),
                            },
                        );
                    }
                    seat_parts.extend(result.seat_parts);
                    let fees = self
                        .execution_manager
                        .message_token_fees(&route_addr, &bundle_bytes);
                    global_fee_total =
                        global_fee_total.saturating_add(if self.tentative_execution {
                            fees?
                        } else {
                            fees.unwrap_or(0)
                        });
                    outcomes.push(RequestOutcome {
                        status: RequestStatus::Succeeded,
                        error: String::new(),
                    });
                    finalized_bundles.push(bundle_bytes);
                }
                Err(e) => {
                    if e.is_execution_unavailable() {
                        return Err(e);
                    }
                    // The trial that stopped a message reports it itself.
                    if !e.is_trial_stopped() {
                        info!(
                            frame = frame_number,
                            request_type = format!("0x{:08x}", request_type),
                            error = %e,
                            "skipping message that failed processing"
                        );
                    }
                    skipped += 1;
                    let error = format!("{e}");
                    if let Some(tally) = proof_outcomes.as_mut() {
                        tally.record(bundle, crate::proof_outcome_tally::Outcome::Refused(&error));
                    }
                    outcomes.push(RequestOutcome {
                        status: RequestStatus::Failed,
                        error,
                    });
                    skipped_bundles.push(bundle_bytes);
                }
            }
        }
        // Before the frame's commit and registry pass, which are no wait.
        drop(proof_worker_waits);
        mark_writes(skipped);
        if let Some(trial) = trial {
            trial.finish();
        }
        drop(archive_reads);
        let (sections, activity) = sections.finish_with_activity();
        let executed = execution_started.elapsed();
        stages.enter(Stage::Outcomes);
        let reads = reads.finish();
        if executed >= crate::stage_clock::SLOW_EXECUTION {
            crate::stage_clock::note_slow("GLOBAL message execution", executed);
        }
        // Recorded once this execution's effects commit: below for one in
        // place, after its batch for a publication. Abandoned before that,
        // it counts only as abandoned.
        let mut summary = execution_tally.summarize(
            executed,
            crate::execution_summary::execution_budget(frame_number),
            sections,
        );
        summary.activity = activity;
        summary.reads = reads;
        let execution = crate::execution_summary::PendingExecution::new(
            frame_number,
            self.execution_role,
            summary,
        );
        // Persist the per-bundle outcomes for this frame (best-effort on the
        // canonical path; required for a complete tentative delta). Aligned by index to
        // `frame.requests`. Read back by the explorer to show which requests
        // actually took effect vs. were rejected/failed.
        if !outcomes.is_empty() {
            let stored = self
                .clock_store
                .put_global_clock_frame_outcomes(frame_number, &outcomes);
            self.settle_duty(REQUEST_OUTCOMES, frame_number, stored)?;
        }

        // Drop the per-frame batch-preverified set so it never leaks into
        // the next frame's verification.
        drop(_preverified);

        // 5. Flush CRDT phase trees to the backing store + rebuild
        // the prover-registry cache. The global engine's per-bundle
        // `state.commit()` already pushed changes into the CRDT's
        // in-memory phase trees, but `refresh_from_store` reads from
        // the on-disk backing store. `commit_frame` flushes the
        // in-memory trees to RocksDB so the next `refresh_from_store`
        // sees fresh `LastActiveFrameNumber` values. Without this,
        // eviction (step 6) runs against a stale cache and evicts
        // provers that are actually still active (shard proof arrived
        // this frame but the cache never saw it). Mirrors Go's
        // `ProcessStateTransition(st, frameNumber)` at
        // `frame_materializer.go:257`.
        // A failed CRDT commit must NOT be swallowed: if we advance
        // `last_materialized_frame` (below) past a frame whose CRDT mutations
        // never persisted, the durable clock cursor outruns the on-disk CRDT
        // state, and the next frame materializes on top of a hole → permanent
        // prover-root divergence from the committee. Propagate so the caller
        // (the materializer driver) stops rather than corrupting state; a
        // restart re-materializes this frame cleanly.
        // Atomically stage the durable GLOBAL materialization cursor
        // (= frame_number) into THIS commit's batch. The cursor rides the
        // same `db.write` as the frame's reward-balance / prover / shard
        // mutations, so on any crash the durable cursor equals the CRDT
        // frontier exactly. Startup then re-materializes only the
        // un-committed tail `[cursor+1..=head]` — never a frame already
        // reflected in the CRDT — which is the sole safe window given
        // `apply_reward` is additive with no per-frame idempotency
        // (re-running a committed frame would double-mint).
        // Apply any epoch-aligned shard topology changes (split/merge) due at this
        // frame ONCE per global frame, BEFORE the commit — so a staged split flips
        // at its E+2 boundary even on frames carrying no app-shard FrameHeader. The
        // in-`invoke_frame_header` call only fires when a header is materialized,
        // which stalls in the field (header flow to the global chain pauses), so
        // the flip was never triggered at the due frame. Its reassignment writes
        // ride the same `commit_frame_with_global_cursor` batch below.
        stages.enter(Stage::ShardChanges);
        // Global-venue fees → the global frame's prover. Deterministic (every
        // node executes the same bundles) and guarded per frame, so it rides
        // the same commit batch as the frame's other reward mutations.
        if global_fee_total > 0 {
            match self.execution_manager.credit_global_frame_fees(
                frame_number,
                &header.prover,
                global_fee_total,
            ) {
                Ok(credited) => info!(
                    frame = frame_number,
                    fee_total = global_fee_total,
                    credited,
                    "global frame fees credited to the frame prover"
                ),
                Err(e) => {
                    error!(frame = frame_number, error = %e, "global frame fee credit failed — aborting materialize");
                    return Err(e);
                }
            }
        }
        if let Err(e) = self
            .execution_manager
            .apply_global_due_shard_changes(frame_number)
        {
            error!(frame = frame_number, error = %e, "apply_due_shard_changes failed — aborting materialize");
            return Err(e);
        }
        stages.enter(Stage::Commit);
        // The epoch boundary pass starts with no stage done: its marker lands
        // in this frame's state batch, with the cursor, so a restart before
        // the pass finds every stage owed, and a damaged earlier marker is
        // replaced.
        if self.epoch_boundary_pass_due(frame_number) {
            let state =
                quil_execution::hypergraph_state::HypergraphState::new(self.hypergraph.clone());
            quil_execution::prover_registry::open_boundary_pass(
                &state,
                quil_types::consensus::epoch_for_frame(frame_number),
            );
            state.commit()?;
        }
        if let Err(e) = self
            .execution_manager
            .commit_frame_with_global_cursor(frame_number)
        {
            error!(frame = frame_number, error = %e, "CRDT commit_frame failed — aborting materialize");
            return Err(e);
        }
        stages.enter(Stage::LayoutRefresh);
        // Quote the actual pricing inputs only when this frame's routing rule
        // permits global QUIL execution. Covered applications require their
        // own executor's snapshot, not the archive's world size.
        let quote_eligible = if uncovered_shard_tx_active {
            let eligible = self
                .prover_registry
                .get_active_provers(&quil_execution::domains::QUIL_TOKEN, frame_number)
                .map(|provers| {
                    quil_execution::token_intrinsic::constants::shard_is_globally_executed(
                        pricing_network,
                        provers.len() as u64,
                    )
                });
            if self.tentative_execution {
                eligible?
            } else {
                eligible.unwrap_or(false)
            }
        } else {
            false
        };
        let quote = if quote_eligible {
            Some(quil_execution::pricing::GlobalQuilFeeSnapshot {
                frame_number,
                difficulty,
                world_state_bytes: world_size,
            })
        } else {
            None
        };
        self.execution_manager
            .publish_global_quil_fee_snapshot(quote);
        self.execution_manager.publish_global_venue_fee_snapshot(
            quil_execution::pricing::GlobalQuilFeeSnapshot {
                frame_number,
                difficulty,
                world_state_bytes: world_size,
            },
        );

        // The split/merge is now durable. Install its admission set before
        // workers learn the new global height and submit their first child
        // headers. The remote shard-size task must not overwrite this cache.
        if let Some(refresh) = &self.shard_admission_refresh {
            let refreshed = refresh(frame_number);
            crate::bounded_warn::note_retry(
                ADMISSION_REFRESH,
                frame_number,
                refreshed.as_ref().err(),
            );
        }

        // Advertise materialized progress only after state and the durable
        // cursor committed. This monotonic tracker cannot roll back on failure.
        if let Some(cf) = &self.current_frame {
            cf.materialize(frame_number);
        }
        // A split/merge that flipped the grid this frame (at the E+2 boundary) must
        // re-attribute the CRDT's per-app prefixes + size buckets to the new leaves.
        // Without this the serial materializer leaves the CRDT on the PRE-split
        // partition (only boot / the inline-fallback poller refreshed), so
        // `sub_meta_for` — GetAppShards size + the reward basis — can't resolve the
        // new deep-split sub-shards and reports size 0 for them (the parent bucket
        // lingers on a now-merged shallow prefix), starving joins + rewards.
        // No-op (just a grid read + compare) when nothing changed. This frame has
        // committed, so a failure is owed before the next one executes.
        let refreshed = self.execution_manager.try_refresh_shard_prefixes();
        self.layouts_owed
            .store(refreshed.is_err(), Ordering::SeqCst);
        let prefix_changes = self
            .settle_duty(LAYOUT_REFRESH, frame_number, refreshed)?
            .unwrap_or(0);
        if prefix_changes > 0 {
            info!(
                frame = frame_number,
                apps = prefix_changes,
                "MAT stage: shard grid changed — re-partitioned CRDT prefixes + size buckets"
            );
        }
        stages.enter(Stage::EpochPass);
        // The epoch census and penalties need the registry as of this commit.
        // Archives can usually bring it current from just the changed rows.
        //
        // The epoch's state-mutating pass (seniority penalties, evictions) runs
        // only at the epoch's first frame, on that frame's committed state. A
        // refresh at a later frame (after a boot, a failed refresh or a reset)
        // stays read-only: a pass there would read more absence than the
        // boundary did and decide differently from the nodes that ran it at
        // the boundary (a prover-root split).
        let cur_eviction_epoch = quil_types::consensus::epoch_for_frame(frame_number);
        let at_epoch_boundary =
            frame_number == quil_types::consensus::epoch_start_frame(cur_eviction_epoch);
        let boundary_pass_due = self.epoch_boundary_pass_due(frame_number);
        let mut run_eviction_pass = at_epoch_boundary
            || self.last_eviction_pass_epoch.load(Ordering::SeqCst) != cur_eviction_epoch;
        if run_eviction_pass {
            if let Some(eviction_reg) = self.eviction_registry.as_ref() {
                if boundary_pass_due {
                    // The pass needs this frame's state: retried on it, and
                    // held on a fault.
                    let refreshed = self.boundary_refresh(frame_number, eviction_reg);
                    self.keep_held_bundles(
                        frame_number,
                        refreshed,
                        &finalized_bundles,
                        &skipped_bundles,
                        &seat_parts,
                    )?;
                } else {
                    let refreshed =
                        self.refresh_epoch_registry(frame_number, eviction_reg, "census");
                    match self.settle_duty(REGISTRY_REFRESH, frame_number, refreshed)? {
                        Some(()) => self
                            .last_eviction_pass_epoch
                            .store(cur_eviction_epoch, Ordering::SeqCst),
                        // The state/cursor batch is already committed. Retain the
                        // prior cache, retry its refresh on the next frame and
                        // never evict from an incomplete or stale census.
                        None => run_eviction_pass = false,
                    }
                }
            }
        }

        // Seniority penalties (#976), before inactivity eviction so a
        // departure is counted against the census it left. Unlike eviction,
        // every node that executes GLOBAL frames applies them, from the
        // registry it just refreshed from committed state, so regular nodes
        // reach the archives' prover root instead of resyncing to it. A no-op
        // until the penalty epoch, and at every frame but the epoch's first.
        if run_eviction_pass && at_epoch_boundary {
            if let Some(eviction_reg) = self.eviction_registry.as_ref() {
                let penalties = self.apply_seniority_penalties(frame_number, eviction_reg);
                self.keep_held_bundles(
                    frame_number,
                    penalties,
                    &finalized_bundles,
                    &skipped_bundles,
                    &seat_parts,
                )?;
            }
        }

        // 6. Evict inactive provers (archive mode only, no active halt).
        //
        // Route through the *mutating* helper so prover and
        // allocation vertices actually get marked Status=4 +
        // KickFrameNumber. The trait method only finds candidates;
        // calling it leaves the registry unchanged across nodes,
        // causing split-brain shard summaries. Mirrors Go's
        // `EvictInactiveProvers(..., evictionState)` at
        // `frame_materializer.go:285`.
        if self.archive_mode && run_eviction_pass {
            if let Some(eviction_reg) = self.eviction_registry.as_ref() {
                // Build the size-aware effective halt map. The coverage
                // monitor stamps `u64::MAX` on every shard with
                // `active_count <= halt_threshold` REGARDLESS of data size,
                // which means a handful of empty (no-data) under-subscribed
                // shards perpetually suppress eviction across the whole
                // network. Drop those: a shard with zero committed data has
                // nothing to protect, so its low coverage must not gate
                // eviction. Sizes come from a consensus-deterministic source
                // (the shards store) so every archive computes the same set.
                let mut effective_halt = self.coverage_halt_durations.lock().unwrap().clone();
                let raw_max_count = effective_halt.values().filter(|&&d| d == u64::MAX).count();
                let mut sizes_loaded = 0usize;
                let mut sizes_was_empty = true;
                if let Some(sizes_fn) = self.shard_size_source.as_ref() {
                    let sizes = sizes_fn();
                    sizes_loaded = sizes.len();
                    sizes_was_empty = sizes.is_empty();
                    // Only apply the size filter once sizes are actually
                    // loaded — an empty map means "unknown", in which case
                    // we keep the conservative size-blind behavior rather
                    // than treating every shard as empty.
                    if !sizes.is_empty() {
                        effective_halt.retain(|filter, dur| {
                            // Keep non-halt streak entries untouched; only
                            // re-evaluate full-halt (u64::MAX) entries.
                            if *dur != u64::MAX {
                                return true;
                            }
                            sizes.get(filter).copied().unwrap_or(0) > 0
                        });
                    }
                }

                // Diagnostic: which shards (if any) still hold a full halt
                // after the size filter — these are what suppress eviction.
                let surviving: Vec<String> = effective_halt
                    .iter()
                    .filter(|(_, &d)| d == u64::MAX)
                    .map(|(f, _)| hex::encode(f))
                    .collect();
                // Observability ONLY: the per-node coverage-halt view. This is
                // NO LONGER a global suppression gate. Gating all eviction on
                // this per-node map (`coverage_halt_durations`, a local streak
                // counter) made two archives with different streaks evict
                // different provers → divergent prover roots (the
                // prover-root-mismatch class). The eviction DECISION is now
                // census-authoritative: `find_eviction_candidates`'s per-shard
                // consensus-quorum exemption (a shard below
                // MIN_SHARD_CONSENSUS_PROVERS active provers, computed from
                // committed registry state) deterministically protects provers
                // on shards that can't run consensus — which subsumes the
                // "don't evict while under-covered" intent, per-shard and
                // node-independent. Its stall exemption likewise spares every
                // member of a shard on which fewer than two thirds of the
                // active allocations were credited within the grace window
                // (no frame certified, so inactivity cannot tell who votes).
                // The `u64::MAX` coverage entries only ever
                // occur for under-quorum shards, which the census already
                // exempts, so dropping them from the decision changes no
                // outcome except the divergence.
                if !surviving.is_empty() {
                    let sample: Vec<&String> = surviving.iter().take(10).collect();
                    info!(
                        frame = frame_number,
                        raw_max = raw_max_count,
                        surviving_max = surviving.len(),
                        sizes_loaded,
                        sizes_was_empty,
                        coverage_halted = ?sample,
                        "coverage-halt view (observability only; eviction decision is census-based)"
                    );
                }
                {
                    // Census-only decision input: an EMPTY halt map, so the
                    // decision depends solely on committed state + the per-shard
                    // quorum census (deterministic across nodes). The per-node
                    // `effective_halt` is retained above for the log only.
                    let decision_halt: std::collections::HashMap<Vec<u8>, u64> =
                        std::collections::HashMap::new();
                    // Compute the would-be eviction set (stale allocations,
                    // read only) so it's observable (logs + explorer
                    // `/provers/eviction-risk`) even before eviction
                    // actually activates.
                    let scan = eviction_reg.scan_eviction_candidates(
                        frame_number,
                        self.eviction_grace_frames,
                        &decision_halt,
                    );
                    // Unconditional: one line per pass, even with no
                    // candidate, so a mainnet review sees what each pass
                    // selects and what the floor and the stall exemption
                    // spare before eviction is enabled. `kicks` lists what
                    // this pass kicks (or would kick, while `enabled` is
                    // false); `stalled` lists the exempt stalled shards as
                    // filter:active/fresh.
                    let enabled = self.evictions_active(frame_number);
                    let kicks = scan
                        .candidates
                        .iter()
                        .take(quil_execution::prover_registry::EVICTION_MAX_PER_PASS)
                        .map(describe_eviction)
                        .collect::<Vec<_>>()
                        .join(",");
                    let stalled = scan
                        .stalled
                        .iter()
                        .map(|(filter, active, fresh)| {
                            format!("{}:{active}/{fresh}", hex::encode(filter))
                        })
                        .collect::<Vec<_>>()
                        .join(",");
                    info!(
                        frame = frame_number,
                        epoch = cur_eviction_epoch,
                        enabled,
                        candidates = scan.candidates.len(),
                        shards = scan.shards,
                        active = scan.active,
                        stale = scan.stale,
                        spared_floor = scan.spared_floor,
                        spared_stalled = scan.spared_stalled,
                        stalled_shards = scan.stalled.len(),
                        %kicks,
                        %stalled,
                        "eviction candidate scan (census-based)"
                    );
                    if enabled && at_epoch_boundary {
                        let evicted = self.evict_at_epoch_boundary(frame_number, eviction_reg);
                        self.keep_held_bundles(
                            frame_number,
                            evicted,
                            &finalized_bundles,
                            &skipped_bundles,
                            &seat_parts,
                        )?;
                    } else if !scan.candidates.is_empty() {
                        // Identified but not evicted: name the gate that holds.
                        // Runs once per eviction pass, like the scan line above.
                        if !self.evictions_enabled {
                            info!(
                                frame = frame_number,
                                count = scan.candidates.len(),
                                "eviction candidates identified — evictions disabled on this node, not evicting"
                            );
                        } else if enabled {
                            let next_pass_frame =
                                quil_types::consensus::epoch_start_frame(cur_eviction_epoch + 1);
                            info!(
                                frame = frame_number,
                                count = scan.candidates.len(),
                                next_pass_frame,
                                "eviction candidates identified — evictions run only at an epoch's first frame, not evicting here"
                            );
                        } else {
                            info!(
                                frame = frame_number,
                                count = scan.candidates.len(),
                                activation_frame = GLOBAL_EVICTION_ACTIVATION_FRAME,
                                "eviction candidates identified — activation frame not reached, not evicting yet"
                            );
                        }
                    }
                }
            } else {
                // Without a concrete-typed `eviction_registry`, the
                // materializer can't construct a `HypergraphState` to
                // mutate prover/allocation vertices. Production wires the
                // registry via `with_eviction_registry`.
                debug!(
                    frame = frame_number,
                    "skipping eviction — no concrete registry wired"
                );
            }
        }

        // 7-9. Everything after the registry pass, shared with the recovery
        // of an unfinished execution.
        let post_root =
            self.complete_frame(frame_number, Some(frame), Some(&mut stages), || {
                self.finish_execution_checkpoint(execution_checkpoint)
            })?;

        // Prover-shard reads the kept rows answered (`row_hits`) or left to
        // the store (`row_misses`) since this frame began, on any thread;
        // `row_bypassed` read the store too, for a row an execution branch or
        // its ancestor wrote that no commit of theirs vouches for.
        // `rows_emptied` counts the times a watched write no commit of this
        // CRDT made dropped them (`rows_emptied_by` names the last writer).
        // `rows_emptied_in_commit` counts unfinished commits that dropped rows.
        let rows = self.hypergraph.committed_row_stats();
        let (row_bypassed, rows_emptied_in_commit) = match (rows_before, rows) {
            (Some(before), Some(after)) => (
                after.bypassed.saturating_sub(before.bypassed),
                after
                    .emptied_in_commit
                    .saturating_sub(before.emptied_in_commit),
            ),
            _ => (0, 0),
        };
        let (row_hits, row_misses, rows_emptied) = match (rows_before, rows) {
            (Some(before), Some(after)) => (
                after.hits.saturating_sub(before.hits),
                after.misses.saturating_sub(before.misses),
                after.emptied.saturating_sub(before.emptied),
            ),
            _ => (0, 0, 0),
        };
        // Since the previous published frame's line, so its publication and
        // whatever ran between the two frames are counted too: the times
        // every row was dropped (`rows_cleared`), and why. `cycle_emptied`
        // by a watched write no commit of this CRDT made, a branch
        // publication's among them (named in `rows_emptied_by`); `raced`
        // for a sampled answer a store read saw a later write against;
        // `unaccounted` for a commit's watched writes the rows could not
        // place; `moved` for a publication whose write found the store past
        // its branch's view. Of the branch publications, `published` gave
        // the rows the rows their commits wrote, and `unpublished` none.
        // A proposal's line leaves them to the next committed frame's: a
        // publication executes on a branch too, so its role says.
        let cycle = self
            .execution_role
            .committed()
            .then(|| self.hypergraph.committed_row_report())
            .flatten()
            .map(|(last, now)| CommittedRowCycle::between(&last, &now))
            .unwrap_or_default();
        let emptied_by = (rows_emptied > 0 || cycle.emptied > 0)
            .then(|| self.hypergraph.committed_rows_emptied_by())
            .flatten();
        info!(
            frame = frame_number,
            processed,
            skipped,
            prover_root_matched,
            row_hits,
            row_misses,
            row_bypassed,
            rows_kept = rows.map_or(0, |rows| rows.rows),
            rows_emptied,
            rows_emptied_in_commit,
            rows_emptied_by = emptied_by
                .as_ref()
                .map(|write| write.writer())
                .unwrap_or_default(),
            rows_cleared = cycle.cleared,
            cycle_emptied = cycle.emptied,
            cycle_raced = cycle.raced,
            cycle_unaccounted = cycle.unaccounted,
            cycle_moved = cycle.moved,
            cycle_published = cycle.published,
            cycle_unpublished = cycle.unpublished,
            "frame materialized"
        );
        // Its stack is recorded only under the switch.
        if let Some(write) = &emptied_by {
            log_rows_emptied_by(frame_number, write);
        }
        // A branch executes a frame once per proposal, vote and finalization;
        // its publication logs the tally that counts.
        if !self.tentative_execution {
            prover_ops.log(frame_number);
            if let Some(tally) = &proof_outcomes {
                tally.log(frame_number);
            }
        }
        let execution = match self.execution_role {
            crate::execution_summary::ExecutionRole::Publication => Some(execution),
            _ => {
                execution.completed();
                None
            }
        };
        stages.completed();

        Ok(MaterializeResult {
            processed,
            skipped,
            prover_root_matched,
            local_prover_root: post_root,
            finalized_bundles,
            skipped_bundles,
            seat_parts,
            prover_ops,
            proof_outcomes,
            execution,
        })
    }

    /// Complete `frame_number` once its state batch and registry pass landed:
    /// its alt shard records (`frame` holds them), the next height's commit
    /// with its sync snapshot, the end of its unfinished-execution marker
    /// (`settle`), the cursor, the epoch's penalty lines, and the prover root
    /// and world size the next frame is proposed and voted over. Every path
    /// that completes a frame on this state runs this, so a step added here
    /// reaches [`Self::materialize`] and
    /// [`Self::recover_unfinished_execution`] alike; an atomic publication
    /// adopts what a branch recorded here. Returns the post-state prover
    /// root. `stages` takes each step's time.
    fn complete_frame(
        &self,
        frame_number: u64,
        frame: Option<&quil_types::proto::global::GlobalFrame>,
        mut stages: Option<&mut FrameStages>,
        settle: impl FnOnce() -> Result<()>,
    ) -> Result<Vec<u8>> {
        let mut enter = |stage| {
            if let Some(stages) = stages.as_deref_mut() {
                stages.enter(stage);
            }
        };
        enter(Stage::AltShards);
        if let Some(frame) = frame {
            let persisted = self.persist_alt_shard_updates(frame_number, frame);
            self.settle_duty(ALT_SHARD_UPDATES, frame_number, persisted)?;
        }
        enter(Stage::RootCommit);

        // Nothing after this commit changes a size, so the size read here is
        // the one recorded below.
        let world_size = self.stage_world_size(frame_number);
        let post_root = if self.tentative_execution {
            self.hypergraph.commit(frame_number + 1)?;
            self.hypergraph
                .current_forest_phase_root(&[0xff; 32], 0)?
                .to_vec()
        } else {
            self.compute_local_prover_root(frame_number + 1)
        };
        enter(Stage::SealedRoots);

        // Before `settle`: a crash until then completes the frame again.
        let indexed = self.index_sealed_roots(frame_number, frame);
        self.settle_duty(SEALED_ROOTS, frame_number, indexed)?;

        enter(Stage::CheckpointEnd);
        settle()?;
        enter(Stage::RootRecord);

        self.last_materialized_frame
            .fetch_max(frame_number, Ordering::SeqCst);
        if !self.tentative_execution {
            // One aggregated line per epoch for the seniority penalties
            // (#976) of the epoch before, not one per prover or frame.
            quil_execution::seniority_penalty_log::end_frame(frame_number);
        }

        // Record this frame's deterministic post-state prover root the moment
        // its state is complete (the forest reflects exactly `frame_number`),
        // so the leader can bind `prover_root_at(N)` as frame N+1's PARENT
        // commitment and every follower can cross-check its own N-1 root,
        // neither reading the live forest, which a concurrent path can race
        // forward. Single source of truth, network-identical.
        let recorded = if self.tentative_execution {
            post_root.clone()
        } else {
            self.read_local_prover_root()
        };
        self.hypergraph
            .record_frame_end(frame_number, recorded, world_size);
        enter(Stage::RegistryCatchUp);

        // Take in the rows this frame wrote, so the next capture (a proposal,
        // a vote or an atomic attempt) copies the registry instead of reading
        // every prover row again (~10 s on a mainnet archive).
        if !self.tentative_execution {
            self.catch_up_registry(frame_number);
        }
        enter(Stage::Report);
        Ok(post_root)
    }

    /// Compute the local prover tree root for a given frame number,
    /// and publish it to the snapshot manager so sync clients with
    /// `expected_root = prover_root` can lock in the matching
    /// generation.
    ///
    /// The prover root is the vertex-adds root of the global intrinsic
    /// shard (L1 key = [0, 0, 0]). Mirrors Go's `proofs.go::Commit`
    /// which calls `publishSnapshot(proverRoot, frame_number)` after
    /// each successful commit (`hypergraph/proofs.go:225`). Without
    /// this publish step, sync clients pinned to a prover root will
    /// always be rejected by the (newly-enforced) `expected_root`
    /// check.
    /// Read-only global prover shard root (vertex-adds, `L1=[0;3]`,
    /// `L2=[0xff;32]`) from the LIVE forest — the state through the last
    /// committed (parent) frame. Byte-identical to the leader's
    /// `GlobalLeaderProvider::compute_prover_root`, so comparing it to the
    /// header's `prover_tree_commitment` is a genuine cross-check. Does NOT
    /// commit or publish a snapshot (that is [`compute_local_prover_root`]'s
    /// job on the post-apply path); use this only for the pre-apply verify.
    pub fn read_local_prover_root(&self) -> Vec<u8> {
        use quil_types::store::ShardKey;
        let global_shard = ShardKey {
            l1: [0u8; 3],
            l2: [0xffu8; 32],
        };
        let root = self
            .hypergraph
            .compute_shard_root("vertex", "adds", &global_shard);
        if root.len() == 32 || root.len() >= 64 {
            root
        } else {
            Vec::new()
        }
    }

    pub fn compute_local_prover_root(&self, frame_number: u64) -> Vec<u8> {
        use quil_types::store::ShardKey;

        match self.hypergraph.commit(frame_number) {
            Ok(commits) => {
                // Find the global prover shard. Mirrors Go's
                // `ensureGenesisProvers` (`global_consensus_engine.go:751`):
                // L1=[0;3], L2=[0xff;32]. The earlier port used L2=[0;32]
                // which doesn't match any committed shard — the lookup
                // always returned None, the snapshot registry stayed
                // empty, and the sync server replied "no tree data
                // available" to every fresh-sync probe.
                let global_shard = ShardKey {
                    l1: [0u8; 3],
                    l2: [0xffu8; 32],
                };
                if let Some(phase_roots) = commits.get(&global_shard) {
                    if let Some(root) = phase_roots.first() {
                        // A real prover root is a 32-byte JMT root (hash
                        // forest) or a ≥64-byte KZG commitment (legacy/tests);
                        // the 64-byte all-zero placeholder never appears here
                        // (the global vertex_adds tree is always present).
                        if root.len() == 32 || root.len() >= 64 {
                            // Publish to the snapshot generation registry,
                            // binding a real point-in-time DB snapshot so a
                            // follower that pins to this root gets
                            // root-consistent reads (not the moved-on live
                            // store) and `acquire_snapshot` succeeds. We are
                            // inside the commit barrier here, right after
                            // Commit produced `root`, so the snapshot is
                            // captured against exactly the state it reflects.
                            let published = self
                                .hypergraph
                                .publish_snapshot_capturing(root.clone(), frame_number);
                            crate::bounded_warn::note_retry(
                                PROVER_SNAPSHOT,
                                frame_number,
                                published.as_ref().err(),
                            );
                            return root.clone();
                        }
                    }
                }
                Vec::new()
            }
            Err(e) => {
                debug!(
                    frame = frame_number,
                    error = %e,
                    "failed to compute local prover root"
                );
                Vec::new()
            }
        }
    }

    /// Verify the local prover root against the frame's commitment.
    ///
    /// Returns true if they match or if verification is not possible
    /// (empty roots). On mismatch, triggers async prover HyperSync.
    pub fn verify_prover_root(
        &self,
        frame_number: u64,
        expected: &[u8],
        local: &[u8],
        _proposer: &[u8],
    ) -> bool {
        let _status = self.prover_status.lock().unwrap();
        // Skip verification if either root is empty
        if expected.is_empty() || local.is_empty() {
            return true;
        }

        let condition: crate::bounded_warn::Key = ("prover-root-mismatch", Vec::new(), 0, 0);
        if local == expected {
            debug!(frame = frame_number, "prover root verified");
            if let Some(Report::Recovered { attempts, duration }) =
                crate::bounded_warn::succeeded(&condition, frame_number)
            {
                info!(
                    frame = frame_number,
                    mismatches = attempts,
                    mismatched_secs = duration.as_secs(),
                    "prover root matches the network's again"
                );
            }
            self.prover_root_synced.store(true, Ordering::Relaxed);
            self.prover_root_mismatch.store(false, Ordering::Relaxed);
            self.prover_root_verified_frame
                .store(frame_number, Ordering::Relaxed);
            true
        } else {
            if let Some(Report::Failing { attempts, duration }) =
                crate::bounded_warn::failed(&condition, frame_number)
            {
                warn!(
                    frame = frame_number,
                    expected = hex::encode(expected),
                    local = hex::encode(local),
                    mismatches = attempts,
                    mismatched_secs = duration.as_secs(),
                    "prover root MISMATCH — triggering sync"
                );
            }
            self.prover_root_synced.store(false, Ordering::Relaxed);
            self.prover_root_mismatch.store(true, Ordering::Relaxed);
            self.prover_root_verified_frame.store(0, Ordering::Relaxed);
            // Trigger async prover HyperSync
            self.trigger_prover_hypersync();
            false
        }
    }

    /// Mark the prover root as synced (or not) — called by the archive recovery
    /// path (`is_prover_root_synced()` is the read side, defined below) after a
    /// reconcile sync converges the local root to the network's, so the next
    /// materialized frame doesn't immediately re-trigger recovery before
    /// `verify_prover_root` runs again.
    pub fn set_prover_root_synced(&self, synced: bool, frame_number: u64) {
        let _status = self.prover_status.lock().unwrap();
        self.prover_root_synced.store(synced, Ordering::Relaxed);
        if synced {
            self.prover_root_mismatch.store(false, Ordering::Relaxed);
            self.prover_aux_mismatch.store(false, Ordering::Relaxed);
            self.prover_root_verified_frame
                .store(frame_number, Ordering::Relaxed);
            // The adoption recorded the root it adopted at that frame.
            let adopted = self.hypergraph.prover_root_at(frame_number);
            self.fork_refusals
                .lock()
                .unwrap()
                .settle(&adopted.unwrap_or_default());
        }
    }

    /// Whether the auxiliary prover-tree roots a finalized `header` commits
    /// match this node's: [`Self::verify_prover_root`] compares phase 0 alone.
    /// A difference is a mismatch the header proves, from a frame whose
    /// proposal this node refused for the state it declares until they match
    /// again (a finalized frame ends that refusal), and on a tree this node
    /// did not execute itself: a pull leaves it, and a restart forgets the
    /// refusals. Called before the frame executes.
    fn verify_refused_aux_roots(
        &self,
        header: &quil_types::proto::global::GlobalFrameHeader,
    ) -> Result<bool> {
        let refused = self
            .fork_refusals
            .lock()
            .unwrap()
            .refused(header.frame_number, &header.prover_tree_commitment);
        let suspect = refused || self.prover_aux_mismatch.load(Ordering::Relaxed);
        for (index, committed) in header.prover_tree_aux_roots.iter().enumerate() {
            // The hyperedge-adds phase is committed by no header.
            if index == 1 || index > 2 || committed.len() != 32 {
                continue;
            }
            let phase = index + 1;
            let local = self
                .hypergraph
                .current_forest_phase_root(&[0xff; 32], phase)?;
            let filled = |root: &[u8]| !quil_hypergraph::HypergraphCrdt::is_empty_phase_root(root);
            if *committed == local || (!filled(committed) && !filled(&local)) {
                continue;
            }
            if !suspect && !self.tree_lacks_receipt()? {
                return Ok(true);
            }
            let _status = self.prover_status.lock().unwrap();
            if let Some(attempts) =
                crate::bounded_warn::due("finalized auxiliary prover root differs", &[], &[])
            {
                warn!(
                    attempts,
                    frame = header.frame_number,
                    phase,
                    expected = hex::encode(committed),
                    local = hex::encode(local),
                    "an auxiliary prover-tree root differs from the finalized header's — \
                     triggering sync"
                );
            }
            self.prover_root_synced.store(false, Ordering::Relaxed);
            self.prover_aux_mismatch.store(true, Ordering::Relaxed);
            self.prover_root_verified_frame.store(0, Ordering::Relaxed);
            return Ok(false);
        }
        self.prover_aux_mismatch.store(false, Ordering::Relaxed);
        Ok(true)
    }

    /// A GLOBAL proposal declared another prover state than this node's, and
    /// the global vote seam refused it, or declared the same one. During the
    /// halt a fork causes NO frame finalizes, so the materializer never runs
    /// `verify_prover_root`, and only what the proposers declare can heal the
    /// fork. One leader's declaration proves nothing, so this sets no
    /// mismatch: see [`Self::due_fork_target`].
    /// The seam also calls it on a partly pulled tree, which no proposal can be
    /// checked against: the state the notarized frame over the cursor declares,
    /// or enough leaders do, is then what the repair is pinned to when no
    /// finalized header over the cursor arrives.
    pub fn note_declared_state(&self, declared: DeclaredState) {
        self.note_declared_state_at(declared, std::time::Instant::now());
    }

    /// [`Self::note_declared_state`] at `now`.
    pub fn note_declared_state_at(&self, declared: DeclaredState, now: std::time::Instant) {
        // This node's own proposals say nothing of what others hold, and one
        // that agrees counts only against a refused one.
        if declared
            .leader
            .is_some_and(|leader| leader[..] == self.prover_address[..])
            || (declared.agrees && self.fork_refusals.lock().unwrap().is_empty())
        {
            return;
        }
        let frame = declared.state.frame.saturating_add(1);
        let leader = declared.leader_name();
        let finalized = self.highest_finalized();
        let first = self.fork_refusals.lock().unwrap().record(
            declared,
            finalized,
            self.last_materialized_frame(),
            now,
        );
        // One line a frame number.
        if first {
            info!(
                frame,
                leader,
                contested = false,
                age_secs = 0,
                left_secs = LONE_FORK_TARGET_AGE.as_secs(),
                pull_after_secs = FORK_TARGET_AGE.as_secs(),
                lone_pull_after_secs = LONE_FORK_TARGET_AGE.as_secs(),
                contested_pull_after_secs = CONTESTED_FORK_TARGET_AGE.as_secs(),
                highest_finalized = finalized,
                "a refused GLOBAL proposal's prover root is held back: it is pulled only if \
                 no GLOBAL frame finalizes at its number for that long, longer where one leader \
                 alone declares it, and longest where another declared this node's"
            );
        }
    }

    /// Note GLOBAL frame `number` as finalized: a refused proposal's prover
    /// state up to it is no longer a target.
    pub fn note_finalized(&self, number: u64) {
        self.noted_finalized.fetch_max(number, Ordering::AcqRel);
    }

    /// The highest finalized GLOBAL frame this node knows: noted, executed or
    /// stored.
    fn highest_finalized(&self) -> u64 {
        let stored = self
            .clock_store
            .get_latest_global_clock_frame_header()
            .map_or(0, |header| header.frame_number);
        self.noted_finalized
            .load(Ordering::Acquire)
            .max(self.last_materialized_frame())
            .max(stored)
    }

    /// The DECLARED state the archive reconcile should converge to at `now`:
    /// that of a proposal refused at a frame number above every finalized
    /// one, [`FORK_TARGET_AGE`] after the first refusal there where enough
    /// leaders declared it, and later where fewer did. On a partly pulled tree
    /// fewer name only the state whose pull left it so
    /// ([`Self::note_whole_tree_pull`]).
    pub fn due_fork_target(&self, now: std::time::Instant) -> Option<DueForkTarget> {
        if self.fork_refusals.lock().unwrap().is_empty() {
            return None;
        }
        let finalized = self.highest_finalized();
        self.fork_refusals_on_this_tree().due(finalized, now)
    }

    /// The refusals, told whether the prover tree is partly pulled; one whose
    /// listing cannot be read counts as such.
    fn fork_refusals_on_this_tree(&self) -> std::sync::MutexGuard<'_, fork_refusals::ForkRefusals> {
        let partly_pulled = self.prover_tree_unfinished().unwrap_or(true);
        let mut refusals = self.fork_refusals.lock().unwrap();
        refusals.note_tree(partly_pulled);
        refusals
    }

    /// The pull loop is about to pull the state `pinned` into a whole prover
    /// tree; `None` if it names no frame. Should that pull stop partway, the
    /// state may be pulled again on the word it was due on.
    pub fn note_whole_tree_pull(&self, pinned: Option<ForkTarget>) {
        self.fork_refusals
            .lock()
            .unwrap()
            .note_whole_tree_pull(pinned);
    }

    /// The state [`Self::due_fork_target`] names now.
    pub fn fork_target(&self) -> Option<ForkTarget> {
        self.due_fork_target(std::time::Instant::now())
            .map(|due| due.target)
    }

    /// `due` is the state the pull loop chose at `now`: the other states due
    /// have their turn before it is chosen again.
    pub fn note_fork_pull(&self, due: &DueForkTarget, now: std::time::Instant) {
        self.fork_refusals
            .lock()
            .unwrap()
            .note_pull(due.target.clone(), now);
    }

    /// Whether, by `now`, a declared state became due that this did not
    /// report yet: the pull loop then need not wait for its period. Also logs
    /// the waits for a state too few leaders declare, which can last an
    /// hour, at their start and at intervals.
    pub fn take_fork_target_wake(&self, now: std::time::Instant) -> bool {
        if self.fork_refusals.lock().unwrap().is_empty() {
            return false;
        }
        let finalized = self.highest_finalized();
        let (waits, wake) = {
            let mut refusals = self.fork_refusals_on_this_tree();
            (
                refusals.waits_to_log(finalized, now),
                refusals.take_wake(finalized, now),
            )
        };
        for wait in waits {
            info!(
                frame = wait.frame,
                leader = fork_refusals::leader_name(wait.leader),
                root = hex::encode(&wait.root),
                contested = wait.contested,
                declarers = wait.declarers,
                waited_secs = wait.waited.as_secs(),
                left_secs = wait.left.as_secs(),
                highest_finalized = finalized,
                scope = "this node or that leader",
                action = "none while GLOBAL frames finalize; in a halt, compare this archive's \
                          prover root with other archives'",
                "waiting to pull the prover root too few leaders declare: it is pulled after \
                 left_secs if no GLOBAL frame finalizes at its number, sooner if more leaders \
                 declare it, later if another leader declares this node's (contested)"
            );
        }
        wake
    }

    /// Whether a finalized frame's header proved a prover-root mismatch not
    /// yet reconciled. The archive recovery loop gates its peer prover-tree
    /// sync on this and on [`Self::due_fork_target`] (NOT on
    /// `!is_prover_root_synced()`, which is also true on a fresh,
    /// never-verified node → would sync spuriously). See `prover_root_mismatch`.
    pub fn prover_root_mismatch_detected(&self) -> bool {
        self.prover_root_mismatch.load(Ordering::Relaxed)
            || self.prover_aux_mismatch.load(Ordering::Relaxed)
    }

    /// Trigger an asynchronous prover HyperSync to reconcile state.
    /// Runs in the background; updates prover_root_synced on completion.
    fn trigger_prover_hypersync(&self) {
        if !self
            .prover_sync_in_progress
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            debug!("prover sync already in progress, skipping");
            return;
        }

        // The actual reconcile runs in the archive-prover-tree-sync loop
        // (master_node/archive_sync.rs), which polls `is_prover_root_synced()`
        // and, when false, pulls the prover shard from a peer pinned to the QC'd
        // `prover_tree_commitment`. Workers reconcile via their own syncer loop
        // (worker_node.rs). This flag is the signal both consume.
        info!("prover root mismatch flagged — sync loop will reconcile");

        // The reconcile is owned by those loops (which clear the flag on
        // convergence), so release the in-progress latch immediately; it only
        // dedups concurrent calls WITHIN this materializer.
        self.prover_sync_in_progress.store(false, Ordering::SeqCst);
    }

    /// Check if there's an active coverage halt on any shard.
    // Tested aggregate query; production checks per-shard halt durations.
    #[allow(dead_code)]
    fn has_active_coverage_halt(&self) -> bool {
        let durations = self.coverage_halt_durations.lock().unwrap();
        durations.values().any(|&d| d == u64::MAX)
    }

    /// The address GLOBAL frame `frame_number` executes `bundle` at
    /// ([`shard_is_uncovered`]). An unreadable registry fails the frame: a
    /// guessed count would execute the bundle elsewhere than every other
    /// archive does.
    fn materialization_route(
        &self,
        bundle: &quil_types::proto::global::MessageBundle,
        uncovered_active: bool,
        frame_number: u64,
    ) -> Result<Vec<u8>> {
        bundle_global_route(bundle, uncovered_active, |domain| {
            shard_is_uncovered(
                &*self.prover_registry,
                self.execution_manager.pricing_network(),
                domain,
                frame_number,
            )
        })
    }

    /// `frame`'s bundles as its execution routes them, `(address, canonical
    /// bytes)`, as the pre-verification ahead of its execution sees them.
    pub(crate) fn routed_global_bundles(
        &self,
        frame: &quil_types::proto::global::GlobalFrame,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let frame_number = frame.header.as_ref().map_or(0, |h| h.frame_number);
        let uncovered_shard_tx_active = frame_number
            >= quil_execution::token_intrinsic::constants::global_uncovered_shard_tx_frame(
                self.execution_manager.pricing_network(),
            );
        let mut routed = Vec::new();
        for bundle in &frame.requests {
            let address =
                self.materialization_route(bundle, uncovered_shard_tx_active, frame_number)?;
            if let Ok(bytes) = crate::consensus_wire::proto_message_bundle_to_canonical_bytes_at(
                bundle,
                Some(frame_number),
            ) {
                routed.push((address, bytes));
            }
        }
        Ok(routed)
    }

    /// Update coverage halt durations. Called by the coverage
    /// monitor; keys are raw filter bytes (matching the monitor's
    /// `check()` return type).
    pub fn set_coverage_halt_durations(&self, durations: std::collections::HashMap<Vec<u8>, u64>) {
        *self.coverage_halt_durations.lock().unwrap() = durations;
    }

    fn refresh_epoch_registry(
        &self,
        frame: u64,
        registry: &ConcreteProverRegistry,
        pass: &str,
    ) -> Result<()> {
        let store = self.hypergraph_store.as_ref();
        if !self.archive_mode {
            return registry.refresh_from_store(store);
        }
        let started = std::time::Instant::now();
        let outcome = registry.refresh_archive_epoch(store, |database, sequence| {
            archive_registry_rows_since(&self.hypergraph, database, sequence)
        })?;
        use quil_execution::prover_registry::RegistryCatchUp;
        let rows = match outcome {
            RegistryCatchUp::Current => Some(0),
            RegistryCatchUp::Updated { rows } => Some(rows),
            _ => None,
        };
        info!(
            frame,
            pass,
            registry_refresh_ms = started.elapsed().as_millis() as u64,
            registry_mode = if rows.is_some() {
                "incremental"
            } else {
                "full"
            },
            registry_changed_rows = rows,
            "archive epoch registry refresh"
        );
        Ok(())
    }

    /// Refresh the shard layouts the last completed frame could not, before
    /// anything executes on its state: sizes and rewards on the old layout
    /// differ from other nodes'. An error refuses that execution with nothing
    /// staged. The caller holds the frame lock.
    fn settle_owed_layouts(&self) -> Result<()> {
        if !self.layouts_owed.load(Ordering::SeqCst) {
            return Ok(());
        }
        let refreshed = self.execution_manager.try_refresh_shard_prefixes();
        crate::bounded_warn::note_retry(
            LAYOUT_REFRESH,
            self.last_materialized_frame.load(Ordering::SeqCst),
            refreshed.as_ref().err(),
        );
        refreshed?;
        self.layouts_owed.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Load what frame `frame_number` executes on, before it stages anything:
    /// the shard layouts, and from the exact state-size epoch the sizes counted
    /// from the committed leaves, rebuilt at the epoch's first frame (a no-op
    /// otherwise). Both read the shard rows, so a brief read fault refuses the
    /// frame, which [`Self::retry_owed_layouts`] then waits out.
    fn prepare_layouts(&self, frame_number: u64) -> Result<()> {
        self.settle_owed_layouts()
            .and_then(|()| {
                let prepared = self
                    .execution_manager
                    .prepare_exact_state_sizes(frame_number);
                crate::bounded_warn::note_retry(EXACT_SIZES, frame_number, prepared.as_ref().err());
                prepared
            })
            .inspect_err(|error| {
                self.layout_hold(self.last_materialized_frame()).error = error.to_string();
                self.layouts_owed.store(true, Ordering::SeqCst);
                self.layouts_refused.store(true, Ordering::SeqCst);
            })
    }

    /// The hold on the state of completed frame `frame`, begun anew when
    /// execution has moved on since the last one.
    fn layout_hold(&self, frame: u64) -> std::sync::MutexGuard<'_, LayoutHold> {
        let mut hold = self.layout_hold.lock().unwrap_or_else(|e| e.into_inner());
        if hold.frame != Some(frame) {
            *hold = LayoutHold {
                frame: Some(frame),
                ..LayoutHold::default()
            };
        }
        hold
    }

    /// Load, in place, the shard layouts that a failed read left behind the
    /// last completed frame, before anything executes on its state. The first
    /// try runs at once and each further one waits as
    /// [`Self::retry_held_boundary_pass`] does ([`layout_retry_wait`]),
    /// however often this is called. A brief fault is waited out; when the try
    /// after the longest wait fails too, it gives up and the node stops: with
    /// no layouts it can execute nothing. A frame refused again after the
    /// layouts loaded counts on. Nothing is staged at any point.
    pub fn retry_owed_layouts(&self) -> OwedLayouts {
        if !self.layouts_owed.load(Ordering::SeqCst) {
            return OwedLayouts::Settled;
        }
        let frame = self.last_materialized_frame();
        {
            let hold = self.layout_hold(frame);
            if hold.tries > 0 && layout_retry_wait(hold.tries).is_none() {
                return Self::layouts_given_up(&hold);
            }
            let now = std::time::Instant::now();
            if let Some(wait) = hold
                .next_try
                .and_then(|at| at.checked_duration_since(now))
                .filter(|wait| !wait.is_zero())
            {
                return OwedLayouts::Retry(wait);
            }
        }
        let settled = {
            let execution = self.frame_execution.lock().map_err(|_| {
                QuilError::ExecutionUnavailable("materializer frame lock poisoned".into())
            });
            execution.and_then(|_execution| self.settle_owed_layouts())
        };
        let mut hold = self.layout_hold(frame);
        hold.tries += 1;
        let tries = hold.tries;
        let wait = layout_retry_wait(tries);
        hold.next_try = wait.map(|wait| std::time::Instant::now() + wait);
        let Err(error) = settled else {
            return OwedLayouts::Settled;
        };
        hold.error = error.to_string();
        let Some(wait) = wait else {
            return Self::layouts_given_up(&hold);
        };
        if wait < BOUNDARY_PASS_HOLD_MAX_WAIT {
            warn!(frame, tries, wait_s = wait.as_secs(), %error, scope = "this node",
                action = "none while it recovers",
                "shard layouts still not loaded; GLOBAL execution waits and retries in place");
        } else {
            warn!(frame, tries, wait_s = wait.as_secs(), %error, scope = "this node",
                action = LAYOUT_RUNBOOK,
                "shard layouts not loaded for longer than a brief fault; the node stops if the next try fails");
        }
        OwedLayouts::Retry(wait)
    }

    fn layouts_given_up(hold: &LayoutHold) -> OwedLayouts {
        OwedLayouts::GaveUp(format!(
            "shard layouts after GLOBAL frame {} not loaded in {} tries, the last after a wait of \
             {} s; nothing executed on the earlier ones and nothing is staged: {}. Next: {}",
            hold.frame.unwrap_or_default(),
            hold.tries,
            BOUNDARY_PASS_HOLD_MAX_WAIT.as_secs(),
            hold.error,
            LAYOUT_RUNBOOK
        ))
    }

    /// Whether the frame that just failed waits, for a local fault, for a
    /// retry in this process: at its epoch boundary pass, or before it staged
    /// anything, for its shard layouts or a whole prover tree. Any other
    /// failure leaves the frame's mutations staged, which only a restart drops.
    pub fn held_in_place(&self) -> bool {
        self.boundary_held_frame().is_some()
            || self.layouts_refused.load(Ordering::SeqCst)
            || self.prover_tree_refused.load(Ordering::SeqCst)
    }

    /// Settles a step whose failure the canonical path survives: a tentative
    /// execution returns the error, since its delta must be complete; the
    /// canonical one notes the outcome as `duty`'s and goes on, with `None`
    /// for a failure.
    fn settle_duty<T>(
        &self,
        duty: &'static str,
        frame_number: u64,
        outcome: Result<T>,
    ) -> Result<Option<T>> {
        if self.tentative_execution {
            return outcome.map(Some);
        }
        crate::bounded_warn::note_retry(duty, frame_number, outcome.as_ref().err());
        Ok(outcome.ok())
    }

    /// Flush the CRDT writes a stage of the epoch boundary pass committed
    /// (kicks, penalties, its stage marker) to the store. `commit_frame`
    /// already ran this frame, before the pass, so they are only staged in
    /// the CRDT. Commit the frame again: a commit writes each shard with
    /// staged writes, also when this frame number has a recorded root, which
    /// is deleted first. A failure is returned, never swallowed: the frame
    /// must not complete, clearing its unfinished-execution marker, while the
    /// pass exists only in memory.
    fn flush_boundary_pass(&self, frame_number: u64) -> Result<()> {
        let global_addr = quil_execution::global_schema::GLOBAL_INTRINSIC_ADDRESS;
        self.hypergraph
            .invalidate_domain_shard_commit(frame_number, &global_addr)?;
        self.execution_manager.commit_frame(frame_number)
    }

    /// Whether evictions mutate state at `frame_number` (enabled on this
    /// node and past their activation frame), at its epoch's first frame.
    fn evictions_active(&self, frame_number: u64) -> bool {
        self.evictions_enabled && frame_number >= GLOBAL_EVICTION_ACTIVATION_FRAME
    }

    /// Whether `frame_number` is an epoch's first frame at which this node
    /// runs a state-mutating registry pass: seniority penalties (every node
    /// that executes GLOBAL frames, from their epoch) or evictions (archives
    /// with evictions active). Only then does a local fault hold execution
    /// here instead of deferring: the pass cannot run later in the epoch.
    fn epoch_boundary_pass_due(&self, frame_number: u64) -> bool {
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        self.eviction_registry.is_some()
            && frame_number == quil_types::consensus::epoch_start_frame(epoch)
            && (quil_types::consensus::seniority_penalties_at(epoch)
                || (self.archive_mode && self.evictions_active(frame_number)))
    }

    /// Whether `error`, from a step of the epoch boundary pass, is a local
    /// fault, which a later try may clear. Only the pass's named refusals
    /// ([`QuilError::StateRefused`]: an allocation vertex missing, a vertex
    /// field it cannot write) are refusals the committed state alone yields,
    /// the same on every node that holds it; every other error, whatever its
    /// kind (a store, I/O, a lock, a damaged local record), is local.
    fn boundary_fault_is_local(error: &QuilError) -> bool {
        !error.is_state_refused()
    }

    /// This process's record of the frame held at its boundary pass.
    fn held_boundary_state(&self) -> std::sync::MutexGuard<'_, HeldBoundaryState> {
        self.held_boundary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `outcome` of a step of the epoch boundary pass inside the execution
    /// of `frame_number`, which consumed `finalized` and `skipped` and applied
    /// `seat_parts`: on a hold, they are kept for the frame's in-place
    /// recovery.
    fn keep_held_bundles<T>(
        &self,
        frame_number: u64,
        outcome: Result<T>,
        finalized: &[Vec<u8>],
        skipped: &[Vec<u8>],
        seat_parts: &[quil_types::execution::SeatPartChange],
    ) -> Result<T> {
        if outcome.is_err() && self.held_boundary_frame.load(Ordering::SeqCst) == frame_number {
            let mut held = self.held_boundary_state();
            held.recovered.finalized_bundles = finalized.to_vec();
            held.recovered.skipped_bundles = skipped.to_vec();
            held.recovered.seat_parts = seat_parts.to_vec();
        }
        outcome
    }

    /// Flush the writes of a step of the epoch boundary pass
    /// ([`Self::flush_boundary_pass`]), tried as [`Self::boundary_attempts`]
    /// tries it. A hold on it leaves the writes staged in this process.
    fn flush_boundary_step(&self, frame_number: u64, step: &str) -> Result<()> {
        let flushed = self.boundary_attempts(frame_number, step, || {
            self.flush_boundary_pass(frame_number)
        });
        if flushed.is_err() && self.held_boundary_frame.load(Ordering::SeqCst) == frame_number {
            self.held_boundary_state().own_writes_staged = true;
        }
        flushed
    }

    /// Run `attempt`, one step of the epoch boundary pass at `frame_number`,
    /// on the same committed boundary state: the frame lock is held, so
    /// nothing else executes meanwhile. A local fault is tried again,
    /// [`BOUNDARY_PASS_ATTEMPTS`] times in all; then the frame fails and is
    /// held (its unfinished-execution marker stays), and
    /// [`Self::retry_held_boundary_pass`] retries it in place. A refusal of
    /// the state itself is returned at once: every node computes it alike,
    /// and the caller records it. A tentative attempt fails at once: its
    /// owner discards it and runs the frame again.
    fn boundary_attempts<T>(
        &self,
        frame_number: u64,
        step: &str,
        mut attempt: impl FnMut() -> Result<T>,
    ) -> Result<T> {
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        let mut failures = 0u32;
        loop {
            match attempt() {
                Ok(value) => {
                    if failures > 0 {
                        info!(
                            frame = frame_number,
                            epoch,
                            step,
                            failures,
                            "epoch boundary pass recovered on its boundary state"
                        );
                    }
                    return Ok(value);
                }
                Err(error)
                    if self.tentative_execution || !Self::boundary_fault_is_local(&error) =>
                {
                    return Err(error)
                }
                Err(error) => {
                    failures += 1;
                    if failures >= BOUNDARY_PASS_ATTEMPTS {
                        // A new hold waits before its first in-place retry;
                        // a retry that fails sets its own wait.
                        if self
                            .held_boundary_frame
                            .swap(frame_number, Ordering::SeqCst)
                            != frame_number
                        {
                            *self.held_boundary_state() = HeldBoundaryState {
                                next_try: Some(
                                    std::time::Instant::now() + BOUNDARY_PASS_HOLD_FIRST_WAIT,
                                ),
                                ..HeldBoundaryState::default()
                            };
                        }
                        error!(frame = frame_number, epoch, step, failures, %error, scope = "this node",
                            action = BOUNDARY_PASS_RUNBOOK,
                            "epoch boundary pass failed; GLOBAL execution holds this frame and retries it in place rather than diverge from the network");
                        return Err(error);
                    }
                    warn!(frame = frame_number, epoch, step, failures, %error, scope = "this node",
                        action = "none while a retry can succeed",
                        "epoch boundary pass failed; retrying on the same boundary state");
                    std::thread::sleep(BOUNDARY_PASS_BACKOFF * (1u32 << (failures - 1)));
                }
            }
        }
    }

    /// Run stage `stage` of the epoch boundary pass at `frame_number` once,
    /// on the boundary state: `decide` stages the stage's writes in the given
    /// state, which commits them to the CRDT with the stage's marker bit, and
    /// the writes are then flushed to the store. A stage the marker records
    /// as done for this epoch (by a run before a restart) runs no more; a
    /// recorded eviction stage implies the penalty stage before it. A stage
    /// that decides nothing is recorded too. A stage the committed state
    /// itself refuses (alike on every node) is recorded done with nothing
    /// applied, and the frame goes on, in a branch as in place (a branch
    /// records it in its own state only); a local fault holds the frame
    /// ([`Self::boundary_attempts`]).
    fn boundary_stage<T: Default>(
        &self,
        frame_number: u64,
        stage: u8,
        step: &str,
        mut decide: impl FnMut(&quil_execution::hypergraph_state::HypergraphState) -> Result<T>,
    ) -> Result<T> {
        use quil_execution::hypergraph_state::HypergraphState;
        use quil_execution::prover_registry::{
            boundary_pass_stages, boundary_stage_done, boundary_stage_refused, note_boundary_pass,
        };
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        let decided = self.boundary_attempts(frame_number, step, || {
            let state = HypergraphState::new(self.hypergraph.clone());
            if boundary_stage_done(boundary_pass_stages(&state, epoch)?, stage) {
                return Ok(None);
            }
            let value = decide(&state)?;
            // Its writes and its marker reach the CRDT together or not at all.
            note_boundary_pass(&state, epoch, stage)?;
            #[cfg(test)]
            tests::before_boundary_stage_commit()?;
            state.commit()?;
            Ok(Some(value))
        });
        let value = match decided {
            Ok(Some(value)) => value,
            Ok(None) => return Ok(T::default()),
            Err(error) if !Self::boundary_fault_is_local(&error) => {
                self.boundary_attempts(frame_number, step, || {
                    let state = HypergraphState::new(self.hypergraph.clone());
                    note_boundary_pass(&state, epoch, stage | boundary_stage_refused(stage))?;
                    state.commit()
                })?;
                // A branch executes the frame once per proposal and vote: its
                // line counts only for the execution that commits.
                if self.execution_role.committed() {
                    warn!(frame = frame_number, epoch, step, %error, scope = "every node holding this state",
                        action = "report it with this line: the stage's rule fails on this state",
                        "epoch boundary pass stage refused by the committed state; recorded as done with nothing applied, as on every node");
                }
                T::default()
            }
            Err(error) => return Err(error),
        };
        self.flush_boundary_step(frame_number, step)?;
        Ok(value)
    }

    /// The registry refresh that opens the epoch boundary pass at
    /// `frame_number`, on its committed state. No refresh error is a refusal
    /// of the state ([`QuilError::StateRefused`] names only the stages'
    /// refusals): every one is a local fault, which holds the frame.
    fn boundary_refresh(
        &self,
        frame_number: u64,
        eviction_reg: &ConcreteProverRegistry,
    ) -> Result<()> {
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        self.boundary_attempts(frame_number, "registry refresh", || {
            self.refresh_epoch_registry(frame_number, eviction_reg, "census")
        })?;
        // Ends a refresh failure an earlier frame left open.
        self.settle_duty(REGISTRY_REFRESH, frame_number, Ok(()))?;
        self.last_eviction_pass_epoch.store(epoch, Ordering::SeqCst);
        Ok(())
    }

    /// Refresh the registry from the store after a boundary stage wrote, so
    /// the next stage and the frames after read its writes. A fault holds
    /// the frame, as at [`Self::boundary_refresh`].
    fn refresh_after_boundary_stage(
        &self,
        frame_number: u64,
        eviction_reg: &ConcreteProverRegistry,
        step: &str,
    ) -> Result<()> {
        self.boundary_attempts(frame_number, step, || {
            self.refresh_epoch_registry(frame_number, eviction_reg, step)
        })
    }

    /// Apply the seniority penalties (#976) due at this epoch's first frame
    /// (halt-risk departures, absence evictions) as a stage of the boundary
    /// pass ([`Self::boundary_stage`]); absence charges happen in GLOBAL
    /// execution itself. Before `MAINNET_SENIORITY_PENALTY_EPOCH` it neither
    /// reads nor writes state and logs nothing. The pass is logged and its
    /// charges reach the registry cache once, after it landed.
    fn apply_seniority_penalties(
        &self,
        frame_number: u64,
        eviction_reg: &ConcreteProverRegistry,
    ) -> Result<()> {
        use quil_execution::prover_registry::BOUNDARY_PASS_PENALTIES;
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        if !quil_types::consensus::seniority_penalties_at(epoch) {
            return Ok(());
        }
        let pass = self.boundary_stage(
            frame_number,
            BOUNDARY_PASS_PENALTIES,
            "seniority penalties",
            |state| {
                eviction_reg.decide_seniority_penalties(
                    frame_number,
                    state,
                    Some(self.hypergraph_store.as_ref()),
                )
            },
        )?;
        if !pass.is_empty() {
            eviction_reg.note_seniority_penalties(frame_number, &pass)?;
            self.refresh_after_boundary_stage(frame_number, eviction_reg, "seniority penalties")?;
        }
        // Per-prover detail at debug only: the charges reach the operator in
        // the aggregated per-epoch lines (`seniority_penalty_log`).
        if tracing::enabled!(tracing::Level::DEBUG) {
            let penalties = pass
                .penalties
                .iter()
                .map(describe_penalty)
                .collect::<Vec<_>>()
                .join(",");
            let evicted = pass
                .evicted
                .iter()
                .map(describe_eviction)
                .collect::<Vec<_>>()
                .join(",");
            debug!(frame = frame_number, epoch, departures = pass.departures.len(),
                halt_risk_leaves = pass.penalties.len(), absence_evictions = pass.evicted.len(),
                %penalties, %evicted,
                "seniority penalty pass (penalties as prover:filter:charged:leave_frame:remaining, \
                 evictions as prover:filter:missed committee frames)");
        }
        Ok(())
    }

    /// Kick the inactive allocations the census selects at this epoch's
    /// first frame (Status=4 + KickFrameNumber on each allocation) as a stage
    /// of the boundary pass ([`Self::boundary_stage`]): once, as an eviction
    /// stage already recorded for this epoch kicks nothing again. Each try
    /// decides into its own state; the kicks reach the registry cache once,
    /// after the stage landed, so a retried try selects what the first did.
    fn evict_at_epoch_boundary(
        &self,
        frame_number: u64,
        eviction_reg: &ConcreteProverRegistry,
    ) -> Result<()> {
        use quil_execution::prover_registry::BOUNDARY_PASS_EVICTIONS;
        // Census-only decision input (see the scan in `materialize`).
        let decision_halt: std::collections::HashMap<Vec<u8>, u64> =
            std::collections::HashMap::new();
        let evicted = self.boundary_stage(
            frame_number,
            BOUNDARY_PASS_EVICTIONS,
            "evictions",
            |state| {
                eviction_reg.evict_inactive_provers(
                    frame_number,
                    self.eviction_grace_frames,
                    &decision_halt,
                    state,
                    // Flat-keyspace fallback for vertices the CRDT
                    // tree lacks (e.g. populated via hypergraph sync).
                    Some(self.hypergraph_store.as_ref()),
                )
            },
        )?;
        if evicted.is_empty() {
            return Ok(());
        }
        eviction_reg.note_evictions(frame_number, &evicted)?;
        self.refresh_after_boundary_stage(frame_number, eviction_reg, "evictions")?;
        // Persistence probe: after the flush+refresh the
        // just-kicked allocations must no longer be eviction
        // candidates — their vertex is now Status=4, which
        // the registry no longer reads as active. If any
        // still appear, the kick did not reach the backing
        // store (or was reverted by a later sync) — surface it.
        let recheck = eviction_reg.find_eviction_candidates(
            frame_number,
            self.eviction_grace_frames,
            &decision_halt,
        );
        let still_present = recheck
            .iter()
            .filter(|a| evicted.iter().any(|e| e.same_allocation(a)))
            .count();
        let provers = evicted
            .iter()
            .map(|e| e.prover_address.as_slice())
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let allocations = evicted
            .iter()
            .map(describe_eviction)
            .collect::<Vec<_>>()
            .join(",");
        info!(
            frame = frame_number,
            count = evicted.len(),
            provers,
            still_candidates = still_present,
            %allocations,
            "evicted inactive allocations (still_candidates>0 ⇒ kick did not persist)"
        );
        Ok(())
    }

    /// At startup, before anything executes: run the epoch boundary pass of
    /// `frame_number`, a boundary frame whose state batch landed before the
    /// process stopped, on that committed state. Its stages the boundary-pass
    /// marker records as done are skipped, so this runs what the stopped
    /// process had not finished (the whole pass, or what followed a stage
    /// that landed). A local fault keeps GLOBAL execution held
    /// ([`Self::retry_held_boundary_pass`]).
    fn boundary_pass_after_restart(&self, frame_number: u64) -> Result<()> {
        if !self.epoch_boundary_pass_due(frame_number) {
            return Ok(());
        }
        let Some(eviction_reg) = self.eviction_registry.as_ref() else {
            return Ok(());
        };
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        self.boundary_refresh(frame_number, eviction_reg)?;
        self.apply_seniority_penalties(frame_number, eviction_reg)?;
        if self.archive_mode && self.evictions_active(frame_number) {
            self.evict_at_epoch_boundary(frame_number, eviction_reg)?;
        }
        warn!(
            frame = frame_number,
            epoch,
            "ran the epoch boundary pass at startup: the process stopped after the boundary \
             frame committed, before its pass finished"
        );
        Ok(())
    }

    /// Retry, in place, the frame a local fault holds at its epoch boundary
    /// pass ([`Self::boundary_attempts`]): resolve its unfinished execution
    /// ([`Self::recover_unfinished_execution`]), which runs the pass's
    /// missing stages on that frame's state, or none on a partly pulled
    /// prover tree. No retry runs before its wait
    /// has passed, however often this is called: the first waits
    /// [`BOUNDARY_PASS_HOLD_FIRST_WAIT`], and each retry that fails warns
    /// with the frame and the error and doubles the wait, up to
    /// [`BOUNDARY_PASS_HOLD_MAX_WAIT`]; it never stops retrying while the
    /// fault lasts. Mutations staged by another component (a commit in
    /// progress) are waited out the same way. The pass's own writes, staged
    /// after their flush failed, can only be recovered by a restart, which
    /// runs the pass at startup.
    pub fn retry_held_boundary_pass(&self) -> HeldBoundary {
        let frame = self.held_boundary_frame.load(Ordering::SeqCst);
        if frame == u64::MAX {
            return HeldBoundary::NotHeld;
        }
        {
            let held = self.held_boundary_state();
            let now = std::time::Instant::now();
            if let Some(wait) = held
                .next_try
                .and_then(|at| at.checked_duration_since(now))
                .filter(|wait| !wait.is_zero())
            {
                return HeldBoundary::Retry(wait);
            }
            if held.own_writes_staged && self.hypergraph.has_staged_mutations() {
                error!(frame, scope = "this node",
                    action = "restart the node: the pass then runs at startup on this frame's state",
                    "epoch boundary pass held with its own writes staged in this process after their flush failed; only a restart recovers it");
                return HeldBoundary::Restart;
            }
        }
        match self.recover_unfinished_execution() {
            Ok(outcome) => {
                let retries = self.held_boundary_retries.swap(0, Ordering::SeqCst);
                self.held_boundary_frame.store(u64::MAX, Ordering::SeqCst);
                let held = std::mem::take(&mut *self.held_boundary_state());
                if !matches!(outcome, Some(UnfinishedExecution::PartlyPulled(_))) {
                    info!(
                        frame,
                        retries, "epoch boundary pass recovered in place; GLOBAL execution resumes"
                    );
                }
                HeldBoundary::Recovered(RecoveredBoundary {
                    frame,
                    ..held.recovered
                })
            }
            Err(error) => {
                let retries = self.held_boundary_retries.fetch_add(1, Ordering::SeqCst) + 1;
                let wait = BOUNDARY_PASS_HOLD_FIRST_WAIT
                    .saturating_mul(1u32 << retries.min(6))
                    .min(BOUNDARY_PASS_HOLD_MAX_WAIT);
                self.held_boundary_state().next_try = Some(std::time::Instant::now() + wait);
                warn!(frame, retries, wait_s = wait.as_secs(), %error, scope = "this node",
                    action = BOUNDARY_PASS_RUNBOOK,
                    "epoch boundary pass still held; GLOBAL execution retries it in place");
                HeldBoundary::Retry(wait)
            }
        }
    }

    /// Run `attempt`, one message's validation or execution of finalized
    /// frame `frame`, again in place while the proof worker refuses it busy
    /// or its verification times out: both are transient (a timeout caches
    /// no verdict, and the next try gets the whole wall timeout), and the
    /// engines keep none of a refused message's writes, so the frame's staged
    /// execution goes on rather than stop the node
    /// ([`wait_out_busy_proof_worker`]), its lines counted over the frame's
    /// messages in `waits`. Tentative execution returns the refusal: its
    /// caller retries the whole attempt and then runs the frame in place.
    fn wait_for_proof_worker<T>(
        &self,
        waits: &mut FrameBusyWait,
        mut attempt: impl FnMut() -> Result<T>,
    ) -> Result<T> {
        if self.tentative_execution {
            return attempt();
        }
        wait_out_busy_proof_worker(waits, &self.shutdown, &SystemBusyClock, attempt)
    }

    /// The frame held at its epoch boundary pass in this process, if any
    /// ([`Self::retry_held_boundary_pass`]).
    pub fn boundary_held_frame(&self) -> Option<u64> {
        Some(self.held_boundary_frame.load(Ordering::SeqCst)).filter(|frame| *frame != u64::MAX)
    }

    /// On an archive, index the states of the shard sessions this frame sealed
    /// and of those sealed before, as far as it has applied them
    /// ([`crate::sealed_shards`]). A session sealed at its base never ran, and
    /// its successors start from an earlier seal. A seal whose records cannot
    /// be read is reported and left out; the others are settled.
    fn index_sealed_roots(
        &self,
        frame_number: u64,
        frame: Option<&quil_types::proto::global::GlobalFrame>,
    ) -> Result<()> {
        use quil_execution::global_intrinsic::handoff;
        use quil_types::proto::global::message_request::Request as MsgReq;

        if !self.archive_mode || !self.execution_role.committed() {
            return Ok(());
        }
        let state = quil_execution::hypergraph_state::HypergraphState::new(self.hypergraph.clone());
        let (mut sealed, mut unread) = (Vec::new(), Vec::new());
        let bundles = frame.iter().flat_map(|frame| &frame.requests);
        for request in bundles.flat_map(|bundle| &bundle.requests) {
            let Some(MsgReq::CommitteeHandoff(bytes)) = &request.request else {
                continue;
            };
            // Execution refuses one that does not decode.
            let Ok(carried) = handoff::SealSubmission::from_canonical_bytes(bytes) else {
                continue;
            };
            let source = match handoff::recorded_seal_source(&state, &carried.submission) {
                Ok(Some(source)) => source,
                Ok(None) => continue,
                Err(error) => {
                    let session = hex::encode(carried.submission.seal.session);
                    unread.push(format!("{session}: {error}"));
                    continue;
                }
            };
            let checkpoint = &carried.submission.seal.checkpoint;
            if checkpoint.frame == source.base_frame {
                continue;
            }
            sealed.push(quil_hypergraph::SealedShard {
                filter: source.filter,
                generation: source.generation,
                sealed_frame: checkpoint.frame,
                recorded_at: frame_number,
                roots: checkpoint.state_roots,
            });
        }
        if !unread.is_empty() {
            warn!(
                frame = frame_number,
                failed = unread.len(),
                sessions = %crate::sealed_shards::named(unread.into_iter()),
                "seals this GLOBAL frame carried could not be read and their states are not \
                 indexed; a successor that starts late may need another archive for them; check \
                 this archive's store"
            );
        }
        crate::sealed_shards::settle(&self.seal_notes, &self.hypergraph, frame_number, sealed)
    }

    /// Extract AltShardUpdate messages from the frame and persist each
    /// to the hypergraph store under its poseidon-hashed BLS public key
    /// (the shard address). Mirrors Go's `persistAltShardUpdates` at
    /// `node/consensus/global/frame_materializer.go:348-432`.
    ///
    /// Called before materialization so the commits are visible to
    /// subsequent state reads within the same frame.
    fn persist_alt_shard_updates(
        &self,
        frame_number: u64,
        frame: &quil_types::proto::global::GlobalFrame,
    ) -> Result<()> {
        use quil_types::proto::global::message_request::Request as MsgReq;

        let mut updates: Vec<&quil_types::proto::global::AltShardUpdate> = Vec::new();
        for bundle in &frame.requests {
            for req in &bundle.requests {
                if let Some(MsgReq::AltShardUpdate(u)) = &req.request {
                    updates.push(u);
                }
            }
        }

        if updates.is_empty() {
            return Ok(());
        }

        let mut commits = Vec::with_capacity(updates.len());
        for update in &updates {
            if update.public_key.is_empty() {
                if let Some(attempts) = crate::bounded_warn::due(
                    "alt shard update with empty public key, skipping",
                    &[],
                    &[],
                ) {
                    warn!(attempts, "alt shard update with empty public key, skipping");
                }
                continue;
            }

            match quil_crypto::poseidon::hash_bytes_to_32(&update.public_key) {
                Ok(addr) => commits.push((addr, *update)),
                Err(e) => {
                    if let Some(attempts) =
                        crate::bounded_warn::due("failed to hash alt shard public key", &[], &[])
                    {
                        warn!(attempts, error = %e, "failed to hash alt shard public key");
                    }
                }
            }
        }

        // A frame's body is the leader's, and a certified one must execute:
        // an error here refused the frame's atomic publication and every vote
        // and proposal over it until it fell back to the in-place path, which
        // logs the error, keeps the frame and writes none of its updates. Write
        // none of them here too, so builds with and without this check hold the
        // same alt shard records. No root covers them.
        let unstorable = commits
            .iter()
            .filter(|(_, update)| !alt_shard_roots_storable(update))
            .count();
        if unstorable > 0 {
            if UNSTORABLE_ALT_SHARD_FRAME.fetch_max(frame_number, Ordering::Relaxed) < frame_number
            {
                warn!(
                    frame = frame_number,
                    updates = commits.len(),
                    unstorable,
                    scope = "the frame's leader",
                    action = "none on this node; report it if frames keep carrying them",
                    "GLOBAL frame carries alt shard updates with roots no commit can hold; \
                     writing none of its updates"
                );
            }
            return Ok(());
        }

        let txn = self.hypergraph_store.new_transaction(false)?;

        for (shard_address, update) in &commits {
            if let Err(e) = self.hypergraph_store.set_alt_shard_commit(
                txn.as_ref(),
                frame_number,
                shard_address,
                &update.vertex_adds_root,
                &update.vertex_removes_root,
                &update.hyperedge_adds_root,
                &update.hyperedge_removes_root,
            ) {
                // Go aborts + returns on error; we do the same so the
                // frame materialization surfaces the failure.
                let _ = txn.abort();
                return Err(QuilError::Internal(format!(
                    "persist alt shard updates: {e}"
                )));
            }

            debug!(
                frame_number,
                shard_address = hex::encode(shard_address),
                "persisted alt shard update"
            );
        }

        txn.commit()?;

        info!(
            frame_number,
            count = updates.len(),
            "persisted alt shard updates"
        );
        Ok(())
    }

    // Compatibility for callers with opaque callbacks. These callbacks cannot
    // be inherited by tentative materializers. Run only after replay/gap checks.
    fn apply_legacy_maintenance(&self, frame_number: u64) {
        // UNIFIED_APP_TREE cutover: flip to the unified commitment at exactly the
        // cutover frame, BEFORE this frame's state commits. Deterministic across
        // nodes (pure fn of `frame_number`), so every node switches at the same
        // height. Consolidate AT the cutover frame first — folding every
        // split app's per-sub-shard trees into its app.l2 tree from current
        // committed vertices — so a split/commit in the [boot, cutover) window is
        // reflected (a boot-only app tree goes stale). If it fails, defer the flip.
        if frame_number
            >= quil_execution::global_intrinsic::materialize::unified_tree_cutover_frame()
            && !self.hypergraph.unified_tree()
        {
            let ok = self
                .unified_cutover_consolidate
                .as_ref()
                .map(|h| h(frame_number))
                .unwrap_or(true);
            // Prover-tree reset rides the same flag day: wipe the global prover
            // shard + rebuild from the genesis committee, so provers stranded on
            // alias sub-shards are cleared and re-join. Committed here (before this
            // frame materializes), so the reset lands in the cutover frame's
            // recorded prover root and propagates to syncing nodes. `None` (tests /
            // non-archives) is a no-op.
            let reset_ok = self
                .prover_tree_reset
                .as_ref()
                .map(|h| h(frame_number))
                .unwrap_or(true);
            if ok && reset_ok {
                self.hypergraph.set_unified_tree(true);
                info!(
                    frame = frame_number,
                    "unified app-tree commitment ACTIVATED at cutover"
                );
            } else {
                error!(
                    frame = frame_number,
                    consolidate_ok = ok,
                    reset_ok,
                    "unified cutover step FAILED — deferring flip this frame"
                );
            }
        }

        // Grid-reset v2 (mainnet 740_000): a SECOND coordinated flag day clearing
        // the corrupt overlapping-shard grid the pre-fix split machinery produced.
        // It runs INDEPENDENTLY of the unified flip (already active above), so it
        // needs its own block. The QUIL grid itself is reset by the execution engine
        // (`maybe_apply_split_reset`, which also fires at this frame); the prover
        // side (wipe + rebuild from the genesis committee) rides HERE because the
        // put-only forest can't propagate a wipe through sync. The hook self-gates
        // on the v2 marker (exactly-once); `None` (regulars use the recv path) no-ops.
        if frame_number == quil_execution::global_intrinsic::materialize::quil_grid_reset_v2_frame()
        {
            let reset_ok = self
                .prover_tree_reset
                .as_ref()
                .map(|h| h(frame_number))
                .unwrap_or(true);
            if reset_ok {
                info!(
                    frame = frame_number,
                    "grid-reset v2: prover-tree wiped + rebuilt (grid reset via execution engine)"
                );
            } else {
                error!(
                    frame = frame_number,
                    "grid-reset v2: prover-tree reset FAILED"
                );
            }
        }

        // Prover-reset v3 (mainnet 747_000): re-run the complete tree wipe+reseed.
        // Pairs with the delete-free reassignment (vacated slots retire to Historic)
        // and the per-node worker-filter reset (worker allocator) so provers re-join
        // onto the clean genesis grid and the overlap cascade cannot re-form. Same
        // hook, self-gated on the v3 marker; the grid is reset by the execution
        // engine's `maybe_apply_split_reset`, which also fires at this frame.
        if frame_number
            == quil_execution::global_intrinsic::materialize::quil_prover_reset_v3_frame()
        {
            let reset_ok = self
                .prover_tree_reset
                .as_ref()
                .map(|h| h(frame_number))
                .unwrap_or(true);
            if reset_ok {
                info!(
                    frame = frame_number,
                    "prover-reset v3: prover-tree wiped + rebuilt"
                );
            } else {
                error!(
                    frame = frame_number,
                    "prover-reset v3: prover-tree reset FAILED"
                );
            }
        }

        // Prover-reset v4 (mainnet 755_000): re-baseline once more after removing
        // the boot-time grid clobber (`normalize_quil_token_grid`) that was reverting
        // each archive's local grid to 64-way while allocations stayed split. Same
        // hook + self-gated on the v4/v5 markers. v5 (759_000) clears the
        // byte-suffix allocations the old-binary fleet re-joined with post-v4.
        if frame_number
            == quil_execution::global_intrinsic::materialize::quil_prover_reset_v4_frame()
            || frame_number
                == quil_execution::global_intrinsic::materialize::quil_prover_reset_v5_frame()
        {
            let reset_ok = self
                .prover_tree_reset
                .as_ref()
                .map(|h| h(frame_number))
                .unwrap_or(true);
            if reset_ok {
                info!(
                    frame = frame_number,
                    "prover-reset v4/v5: prover-tree wiped + rebuilt"
                );
            } else {
                error!(
                    frame = frame_number,
                    "prover-reset v4/v5: prover-tree reset FAILED"
                );
            }
        }
    }

    fn apply_bound_maintenance(
        &self,
        guard: &quil_hypergraph::ForestWriteGuard<'_>,
        frame: u64,
    ) -> Result<()> {
        use quil_execution::global_intrinsic::materialize as m;
        let Some(policy) = &self.global_maintenance else {
            if self.tentative_execution
                && ((frame >= m::unified_tree_cutover_frame() && !self.hypergraph.unified_tree())
                    || [
                        m::quil_grid_reset_v2_frame(),
                        m::quil_prover_reset_v3_frame(),
                        m::quil_prover_reset_v4_frame(),
                        m::quil_prover_reset_v5_frame(),
                    ]
                    .contains(&frame))
            {
                return Err(QuilError::ExecutionUnavailable(
                    "tentative maintenance requires a bound policy".into(),
                ));
            }
            return Ok(());
        };
        let consolidate =
            frame >= m::unified_tree_cutover_frame() && !self.hypergraph.unified_tree();
        let reset = consolidate
            || [
                m::quil_grid_reset_v2_frame(),
                m::quil_prover_reset_v3_frame(),
                m::quil_prover_reset_v4_frame(),
                m::quil_prover_reset_v5_frame(),
            ]
            .contains(&frame);
        if !reset {
            return Ok(());
        }
        let registry = self
            .prover_registry
            .as_any()
            .and_then(|value| value.downcast_ref::<ConcreteProverRegistry>())
            .ok_or_else(|| {
                QuilError::ExecutionUnavailable(
                    "bound reset requires a refreshable prover registry".into(),
                )
            })?;
        if self
            .eviction_registry
            .as_ref()
            .is_some_and(|eviction| !registry.shares_cache_with(eviction))
        {
            return Err(QuilError::ExecutionUnavailable(
                "bound reset has inconsistent registry caches".into(),
            ));
        }
        if consolidate {
            let shards = self.execution_manager.shards_store().ok_or_else(|| {
                QuilError::ExecutionUnavailable(
                    "consolidation requires bound shard metadata".into(),
                )
            })?;
            policy.consolidate(
                &self.hypergraph,
                self.hypergraph_store.as_ref(),
                shards.as_ref(),
                guard,
                frame,
            )?;
        }
        policy.reset(
            &self.hypergraph,
            self.hypergraph_store.as_ref(),
            guard,
            frame,
        )?;
        // Reset changes allocations even inside an already-refreshed epoch.
        // Routing this frame and reconstructing a child must see the same set.
        // Refresh even if a durable reset marker makes the reset itself a no-op:
        // a prior attempt may have failed between writing that marker and here.
        registry.refresh_from_store(self.hypergraph_store.as_ref())?;
        self.last_eviction_pass_epoch
            .store(u64::MAX, Ordering::SeqCst);
        if consolidate {
            self.hypergraph.set_unified_tree(true);
        }
        Ok(())
    }

    /// Whether the local prover root is currently synced with the network.
    pub fn is_prover_root_synced(&self) -> bool {
        self.prover_root_synced.load(Ordering::Relaxed)
    }

    /// The frame number at which the prover root was last verified.
    pub fn prover_root_verified_frame(&self) -> u64 {
        self.prover_root_verified_frame.load(Ordering::Relaxed)
    }

    /// The last materialized frame number.
    pub fn last_materialized_frame(&self) -> u64 {
        self.last_materialized_frame.load(Ordering::SeqCst)
    }

    /// Whether an atomic capture now would copy the canonical prover registry
    /// rather than read every prover row through the branch again (~10 s on
    /// a mainnet archive): no prover row was written since the registry's
    /// last scan, catch-up or publication.
    pub fn capture_would_seed(&self) -> bool {
        let Some(registry) = self
            .prover_registry
            .as_any()
            .and_then(|r| r.downcast_ref::<ConcreteProverRegistry>())
        else {
            return false;
        };
        self.hypergraph
            .current_capture_point()
            .is_some_and(|point| registry.seeds(&point))
    }

    /// Canonical atomic execution work since start.
    pub fn execution_counts(&self) -> crate::global_catch_up::ExecutionCounts {
        self.execution_counters.counts()
    }

    /// Bring the canonical registry up to the prover rows in the store, before
    /// an in-place frame executes and after it commits. It was otherwise
    /// refreshed only at epoch boundaries and by atomic publications, while
    /// the committee counts execution reads (the GLOBAL venue route below
    /// three active provers, the leave-confirm halt check) change within an
    /// epoch with confirms, leaves, pauses and kicks; and a capture after an
    /// in-place frame read every prover row again. Only the rows written
    /// since the registry's last scan are read. A failure leaves the registry
    /// as it was, as before this step existed.
    fn catch_up_registry(&self, frame_number: u64) {
        let Some(registry) = self
            .prover_registry
            .as_any()
            .and_then(|r| r.downcast_ref::<ConcreteProverRegistry>())
        else {
            return;
        };
        // Rows of another store cannot be listed; reading them all for every
        // frame would cost more than the staleness this removes.
        if self.hypergraph_store.backing_store_identity()
            != self.hypergraph.backing_store_identity()
        {
            return;
        }
        // The rows this CRDT's last commit wrote, while no other write has
        // landed since, are the store's: they need no read.
        let committed = |point: &quil_types::store::ScanPoint,
                         phase: &str,
                         address: &[u8; 32],
                         max_bytes: usize| {
            self.hypergraph
                .committed_registry_row(point, phase, address, max_bytes)
        };
        let caught_up = registry.catch_up_knowing(
            self.hypergraph_store.as_ref(),
            |database, sequence| {
                if self.archive_mode {
                    archive_registry_rows_since(&self.hypergraph, database, sequence)
                } else {
                    self.hypergraph.watched_writes_since(database, sequence)
                }
            },
            Some(&committed),
        );
        match caught_up {
            Ok(outcome) => {
                if outcome == quil_execution::prover_registry::RegistryCatchUp::Refreshed {
                    self.execution_counters.registry_read();
                }
                let failures = self.registry_catch_up_failures.swap(0, Ordering::Relaxed);
                if failures > 0 {
                    info!(
                        frame = frame_number,
                        failures, "prover registry catch-up recovered"
                    );
                }
            }
            // The first failure, then one line per 100 in a row.
            Err(error) => {
                let failures = self
                    .registry_catch_up_failures
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                if failures % 100 == 1 {
                    warn!(
                        frame = frame_number,
                        failures,
                        %error,
                        "prover registry catch-up around in-place GLOBAL execution failed; executing with the registry as last read"
                    );
                }
            }
        }
    }

    /// Re-seed `prover_root_by_frame[last_materialized]` from the LIVE forest root.
    ///
    /// The per-frame prover-root map is IN-MEMORY and lost on restart. The boot
    /// re-materialize records it for frames it re-runs, but when the durable cursor
    /// is already AT head (no CRDT gap) nothing re-runs — leaving
    /// `prover_root_at(cursor)` unrecorded, so the produce-side STRICT GATE
    /// (`compute_prover_root` → `prover_root_at(N-1)`) can never build `cursor+1`
    /// (the "parent N-1 not materialized" wedge at the head after a restart). The
    /// forest reflects state through `last_materialized`, so `compute_shard_root`
    /// IS that frame's recorded root — seed it. Call once at startup after seeding
    /// the cursor. No-op at genesis, and while the cursor's frame is
    /// unfinished: its forest may lack the frame's registry pass, and the
    /// recovery that completes the frame records its root.
    pub fn record_current_prover_root(&self) {
        let frame = self.last_materialized_frame.load(Ordering::SeqCst);
        if frame == 0 {
            return;
        }
        let _forest_guard = self.hypergraph.lock_forest_writes();
        match self.unfinished_execution_frame() {
            Ok(unfinished) if unfinished != Some(frame) => {}
            unfinished => {
                warn!(
                    frame,
                    ?unfinished,
                    scope = "this node",
                    action = "none if its recovery is logged next; else see the recovery error",
                    "prover root of the cursor's frame not recorded: its execution is unfinished"
                );
                return;
            }
        }
        let global_shard = quil_types::store::ShardKey {
            l1: [0u8; 3],
            l2: [0xffu8; 32],
        };
        let root = self
            .hypergraph
            .compute_shard_root("vertex", "adds", &global_shard);
        let size = self.recorded_world_size(frame);
        self.hypergraph.record_frame_end(frame, root, size);
    }

    /// Stage the world size at the end of `frame` for the commit that
    /// completes it, and return it. `None` before the follow executed tip
    /// frame, from which a published frame's own headers move their shards
    /// before the next frame executes.
    fn stage_world_size(&self, frame: u64) -> Option<u64> {
        if !crate::global_finalization::settles_when_published(frame) {
            return None;
        }
        let size = self.hypergraph.live_world_size();
        self.hypergraph.stage_record(
            quil_store::encoding::global_world_size_key(),
            world_size_record(frame, size),
        );
        Some(size)
    }

    /// The world size at the end of the cursor's frame `frame` from its
    /// record ([`Self::stage_world_size`]); the live size may already hold
    /// what `frame`'s own headers moved. A store has no record of `frame`
    /// where an older build completed it, or where a reconcile moved the
    /// cursor there: the live size then becomes the record, so a later
    /// restart declares the same one. `None` before the follow executed tip
    /// frame: the live size, as ever.
    fn recorded_world_size(&self, frame: u64) -> Option<u64> {
        if !crate::global_finalization::settles_when_published(frame) {
            return None;
        }
        let key = quil_store::encoding::global_world_size_key();
        let read = || -> Result<Option<Vec<u8>>> {
            let txn = self.hypergraph_store.new_transaction(true)?;
            let value = txn.get(&key);
            txn.abort()?;
            value
        };
        let (held, error) = match read() {
            Ok(value) => (value.as_deref().and_then(read_world_size_record), None),
            Err(error) => (None, Some(error)),
        };
        if let Some((_, size)) = held.filter(|(at, _)| *at == frame) {
            return Some(size);
        }
        let live = self.hypergraph.live_world_size();
        let write = || -> Result<()> {
            let txn = self.hypergraph_store.new_transaction(false)?;
            txn.set(&key, &world_size_record(frame, live))?;
            txn.commit()
        };
        let error = error.or_else(|| write().err());
        warn!(
            frame,
            recorded_at = held.map(|(at, _)| at),
            world_size = live,
            error = error.map(tracing::field::display),
            scope = "this node",
            action = "none, unless a 'declares another world size' warning follows",
            "world size at the end of the cursor's frame has no record here (first start of a build \
             that records it, or a reconciled prover tree): taking the live one"
        );
        Some(live)
    }

    /// Whether [`Self::frozen_era_skip`] skips `frame_number`, which then
    /// needs no record.
    pub fn skips_frozen_era(&self, frame_number: u64) -> bool {
        self.frozen_era_recovery_enabled
            && (FROZEN_ERA_RECOVERY_START..FROZEN_ERA_RECOVERY_CUTOFF).contains(&frame_number)
    }

    /// Advance the cursor past a MISSING frozen-era frame record (flag-day
    /// recovery). Every frame in `[FROZEN_ERA_RECOVERY_START..CUTOFF)` is a no-op
    /// that changes NO state, so a missing/unreadable record is harmless: skipping
    /// it (advance cursor + record the frozen root, exactly like the no-op branch,
    /// minus the per-request outcomes we don't have) yields the identical forest.
    /// The in-order "no-hole" invariant does not apply because nothing is applied.
    /// Used when a copied/partial archive lacks a frozen-era frame that no peer can
    /// supply. Errors (leaving the caller to halt) if recovery is disabled or the
    /// frame is outside the frozen range — a real hole there. Idempotent.
    pub fn frozen_era_skip(&self, frame_number: u64) -> Result<()> {
        let _execution = self.frame_execution.lock().map_err(|_| {
            QuilError::ExecutionUnavailable("materializer frame lock poisoned".into())
        })?;
        let _named = self.name_frame_lock("frozen-era skip", frame_number);
        self.ensure_no_pending_execution()?;
        if !self.skips_frozen_era(frame_number) {
            return Err(QuilError::InvalidArgument(format!(
                "frozen_era_skip({frame_number}): outside recovery range or disabled"
            )));
        }
        if frame_number <= self.last_materialized_frame.load(Ordering::SeqCst) {
            return Ok(());
        }
        let _forest_guard = self.hypergraph.lock_forest_writes();
        let global_shard = quil_types::store::ShardKey {
            l1: [0u8; 3],
            l2: [0xffu8; 32],
        };
        let frozen_root = self
            .hypergraph
            .compute_shard_root("vertex", "adds", &global_shard);
        self.hypergraph
            .record_prover_root(frame_number, frozen_root);
        self.execution_manager
            .commit_frame_with_global_cursor(frame_number)?;
        if let Some(cf) = &self.current_frame {
            cf.materialize(frame_number);
        }
        self.last_materialized_frame
            .store(frame_number, Ordering::SeqCst);
        warn!(
            frame = frame_number,
            "frozen-era recovery: SKIPPED missing frame record (no-op, cursor advanced)"
        );
        Ok(())
    }

    /// Wire the single serial global-materializer worker's signal sender (see
    /// [`catchup_tx`](Self::catchup_tx)). Called once when the worker is spawned.
    pub fn set_catchup_sender(
        &self,
        tx: tokio::sync::mpsc::UnboundedSender<(quil_types::proto::global::GlobalFrame, u64)>,
    ) {
        *self.catchup_tx.lock().unwrap() = Some(tx);
    }

    /// Signal the serial materializer to catch up `[last+1..=frame_number]` from
    /// stored records. Returns `false` if no worker is wired (poller-only node) —
    /// the caller then falls back to inline processing. The `frame` is a target
    /// hint; the worker reads authoritative records from the store.
    pub fn enqueue_catchup(
        &self,
        frame: quil_types::proto::global::GlobalFrame,
        frame_number: u64,
    ) -> bool {
        match self.catchup_tx.lock().unwrap().as_ref() {
            Some(tx) => tx.send((frame, frame_number)).is_ok(),
            None => false,
        }
    }

    /// Seed the in-memory `last_materialized_frame` cursor from the durable
    /// GLOBAL materialization cursor at startup (before wiring the live
    /// finalized feed). The ctor hardcodes 0; without this seed a restart
    /// would re-materialize the entire chain from frame 1 — double-minting
    /// every already-committed reward.
    ///
    /// After seeding to `m`, the caller re-materializes `[m+1..=head]` from
    /// the clock records; the idempotency gate (`frame_number <= last`) then
    /// guarantees no frame at or below the durable cursor is ever re-run.
    /// Monotonic: never lowers an already-higher in-memory cursor.
    ///
    /// The shared `CurrentFrame` advertises the seeded cursor too: unseeded,
    /// a restarted node reported "executed 0" until it executed another frame.
    pub fn seed_cursor(&self, m: u64) {
        let _execution = self
            .frame_execution
            .lock()
            .expect("materializer frame lock poisoned");
        let _named = self.name_frame_lock("cursor seed", m);
        self.last_materialized_frame.fetch_max(m, Ordering::SeqCst);
        if let Some(cf) = &self.current_frame {
            cf.materialize(m);
        }
    }

    /// Name `holder` as holding this materializer's frame lock at GLOBAL
    /// frame `frame` until the returned guard drops, for the lines that wait
    /// behind it. Taken after the lock, so it drops before the lock does.
    /// None for a tentative branch's materializer: its lock is its own, not
    /// the canonical one those lines wait behind, and it runs inside atomic
    /// publication or a lease, which are named already.
    pub(crate) fn name_frame_lock(
        &self,
        holder: &'static str,
        frame: u64,
    ) -> Option<quil_types::global_execution::Holding> {
        (!self.tentative_execution).then(|| {
            quil_types::global_execution::hold(
                quil_types::global_execution::Hold::FrameLock,
                holder,
                frame,
            )
        })
    }
}

/// Extract the target shard domain (the 32-byte app address = the
/// shard's identity, post the `app_address == domain` fix) from a request
/// bundle, for the uncovered-shard global execution path. Returns the
/// domain of the first DATA operation that targets an existing shard
/// (token transfer / pending / mint, hypergraph vertex+hyperedge ops,
/// compute code deploy/execute). Returns `None` for prover-lifecycle ops,
/// intrinsic deploys/updates (which create or own their own domains), and
/// the `Shard` op — all of which take the global (`0xff`) path.
/// For a bundle that DEPLOYS a new intrinsic shard (TokenDeploy /
/// ComputeDeploy / HypergraphDeploy), return the BASE intrinsic domain the
/// execution manager routes to the owning engine (token / compute /
/// hypergraph). That engine's deploy step DERIVES the new shard's domain
/// from the deploy config (the config commit) and writes its metadata
/// vertex into the global CRDT — the only way a brand-new shard comes into
/// existence. A deploy's target domain never pre-exists, so it can never be
/// a "covered" shard and the uncovered-check is meaningless for it: deploys
/// must ALWAYS execute under their intrinsic engine here.
///
/// Updates (TokenUpdate / ComputeUpdate / HypergraphUpdate) are deliberately
/// NOT routed here. They carry no domain field, and every engine's update
/// path (engines.rs) uses the routing `address` as the target domain to load
/// the prior config from — so an update is inherently scoped to its deployed
/// shard's own frame (where the frame's app_address IS the target). There is
/// no per-op target for the global frame to route an update by; this is a
/// message-format constraint, identical in Go.
fn bundle_deploy_base_domain(bundle: &quil_types::proto::global::MessageBundle) -> Option<Vec<u8>> {
    use quil_types::proto::global::message_request::Request;
    for req in &bundle.requests {
        let Some(r) = &req.request else { continue };
        match r {
            Request::TokenDeploy(_) => {
                return Some(
                    quil_execution::token_intrinsic::constants::token_base_domain().to_vec(),
                );
            }
            Request::ComputeDeploy(_) => {
                return Some(quil_execution::domains::COMPUTE.to_vec());
            }
            Request::HypergraphDeploy(_) => {
                return Some(
                    quil_execution::hypergraph_intrinsic::hypergraph_base_domain().to_vec(),
                );
            }
            _ => continue,
        }
    }
    None
}

/// The venue GLOBAL frame `frame_number` executes collected message `raw`
/// in, routed as materialization routes it (uncovered shards by
/// `registry`'s active provers); `None` when `raw` does not decode, an error
/// when the registry cannot be read.
pub(crate) fn global_message_route(
    raw: &[u8],
    frame_number: u64,
    pricing_network: u8,
    registry: &dyn ProverRegistry,
) -> Result<Option<Vec<u8>>> {
    let Ok(bundle) = crate::consensus_wire::decode_message_bundle_at(raw, Some(frame_number))
    else {
        return Ok(None);
    };
    decoded_global_route(&bundle, frame_number, pricing_network, registry).map(Some)
}

/// [`global_message_route`] of a decoded message.
pub(crate) fn decoded_global_route(
    bundle: &quil_types::proto::global::MessageBundle,
    frame_number: u64,
    pricing_network: u8,
    registry: &dyn ProverRegistry,
) -> Result<Vec<u8>> {
    let uncovered_active = frame_number
        >= quil_execution::token_intrinsic::constants::global_uncovered_shard_tx_frame(
            pricing_network,
        );
    bundle_global_route(bundle, uncovered_active, |domain| {
        shard_is_uncovered(registry, pricing_network, domain, frame_number)
    })
}

/// A shard is "uncovered" when it has too few active provers to produce its
/// own frames, so GLOBAL executes its operations instead: exactly then, so no
/// bundle executes in both venues. Read from the prover registry
/// (consensus-deterministic), so all nodes agree on the venue for a given
/// bundle at a given frame.
fn shard_is_uncovered(
    registry: &dyn ProverRegistry,
    pricing_network: u8,
    domain: &[u8],
    frame_number: u64,
) -> Result<bool> {
    let active = registry.get_active_provers(domain, frame_number)?;
    Ok(
        quil_execution::token_intrinsic::constants::shard_is_globally_executed(
            pricing_network,
            active.len() as u64,
        ),
    )
}

/// One line per this many failures on an unreadable prover registry.
const REGISTRY_UNREADABLE_REPEAT: u64 = 100;

/// `step` of GLOBAL frame `frame_number` failed with `error`. When that is
/// the prover registry, which nothing but a restart repairs, say so at the
/// first failure of this process and at every
/// [`REGISTRY_UNREADABLE_REPEAT`]th.
pub(crate) fn note_registry_unreadable(step: &'static str, frame_number: u64, error: &QuilError) {
    static FAILURES: AtomicU64 = AtomicU64::new(0);
    if !error.is_prover_registry_unreadable() {
        return;
    }
    let failures = FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
    if failures == 1 || failures.is_multiple_of(REGISTRY_UNREADABLE_REPEAT) {
        tracing::error!(
            frame = frame_number,
            step,
            failures,
            scope = "this node; the frame or message is not at fault and waits",
            "prover registry unreadable; restart this node"
        );
    }
}

fn bundle_global_route(
    bundle: &quil_types::proto::global::MessageBundle,
    uncovered_active: bool,
    is_uncovered: impl FnOnce(&[u8]) -> Result<bool>,
) -> Result<Vec<u8>> {
    // A reward authorization mutates GLOBAL only, regardless of token-app
    // coverage. Mixed bundles cannot inherit this special routing rule.
    if let Some(domain) = bundle_token_reward_domain(bundle) {
        return Ok(domain);
    }
    if uncovered_active {
        if let Some(base) = bundle_deploy_base_domain(bundle) {
            return Ok(base);
        }
        if let Some(domain) = bundle_target_domain(bundle) {
            if is_uncovered(&domain)? {
                return Ok(domain);
            }
        }
    }
    Ok(quil_execution::domains::GLOBAL.to_vec())
}

pub(crate) fn bundle_token_reward_domain(
    bundle: &quil_types::proto::global::MessageBundle,
) -> Option<Vec<u8>> {
    use quil_types::proto::global::message_request::Request;
    if bundle.requests.is_empty() {
        return None;
    }
    for req in &bundle.requests {
        let Some(Request::TokenOperation(token)) = &req.request else {
            return None;
        };
        // Only the QUIL reward mint (QCT3MT) takes the global reward route;
        // custom-token issuance shares the prefix but is application state.
        if token.canonical_bytes.get(..4) != Some(0x0513u32.to_be_bytes().as_slice())
            || token.canonical_bytes.get(4..12) != Some(b"QCT3MT\0\x02".as_slice())
            || quil_execution::token_intrinsic::wire::domain(&token.canonical_bytes).ok()
                != Some(quil_execution::domains::QUIL_TOKEN)
        {
            return None;
        }
    }
    Some(quil_execution::domains::QUIL_TOKEN.to_vec())
}

fn bundle_target_domain(bundle: &quil_types::proto::global::MessageBundle) -> Option<Vec<u8>> {
    use quil_types::proto::global::message_request::Request;
    for req in &bundle.requests {
        let Some(r) = &req.request else { continue };
        if let Request::TokenOperation(t) = r {
            if let Ok(domain) = quil_execution::token_intrinsic::wire::domain(&t.canonical_bytes) {
                return Some(domain.to_vec());
            }
            continue;
        }
        let domain: &[u8] = match r {
            Request::VertexAdd(v) => &v.domain,
            Request::VertexRemove(v) => &v.domain,
            Request::HyperedgeAdd(h) => &h.domain,
            Request::HyperedgeRemove(h) => &h.domain,
            Request::CodeDeploy(c) => &c.domain,
            Request::CodeExecute(c) => &c.domain,
            _ => continue,
        };
        if domain.len() == 32 {
            return Some(domain.to_vec());
        }
    }
    None
}

/// The newest frame warned about for unstorable alt shard roots: a frame
/// executes once per proposal, vote and publication, and warns once.
static UNSTORABLE_ALT_SHARD_FRAME: AtomicU64 = AtomicU64::new(0);

/// Whether a commit can hold all four of the update's roots.
fn alt_shard_roots_storable(update: &quil_types::proto::global::AltShardUpdate) -> bool {
    use quil_execution::global_intrinsic::alt_shard_update_materialize::is_storable_alt_shard_root;
    [
        &update.vertex_adds_root,
        &update.vertex_removes_root,
        &update.hyperedge_adds_root,
        &update.hyperedge_removes_root,
    ]
    .into_iter()
    .all(|root| is_storable_alt_shard_root(root))
}

/// Time for [`wait_out_busy_proof_worker`]: the system's in a node, a
/// simulated one in tests.
trait BusyWaitClock {
    fn now(&self) -> std::time::Instant;
    /// Sleep all of `nap`.
    fn nap(&self, nap: std::time::Duration);
    /// Sleep `wait`, ending within [`PROOF_WORKER_BUSY_SHUTDOWN_POLL`] of
    /// `shutdown`'s cancellation.
    fn sleep(&self, wait: std::time::Duration, shutdown: &tokio_util::sync::CancellationToken) {
        let until = self.now() + wait;
        while !shutdown.is_cancelled() {
            let left = until.saturating_duration_since(self.now());
            if left.is_zero() {
                return;
            }
            self.nap(left.min(PROOF_WORKER_BUSY_SHUTDOWN_POLL));
        }
    }
}

struct SystemBusyClock;

impl BusyWaitClock for SystemBusyClock {
    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }

    fn nap(&self, nap: std::time::Duration) {
        std::thread::sleep(nap);
    }
}

/// A proof-worker refusal a finalized frame's message waits out in place,
/// and an app-shard frame waits out on the retry timer
/// (`app_engine::ProofWait`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransientRefusal {
    /// No free slot within the admission wait.
    Busy,
    /// The verification overran its deadline and its child was killed.
    Timeout,
}

impl TransientRefusal {
    pub(crate) fn of(error: &QuilError) -> Option<Self> {
        use quil_execution::token_intrinsic::{is_proof_worker_busy, is_proof_worker_timeout};
        if is_proof_worker_busy(error) {
            Some(Self::Busy)
        } else if is_proof_worker_timeout(error) {
            Some(Self::Timeout)
        } else {
            None
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Timeout => "timeout",
        }
    }

    /// The refusal's error text, which [`Self::of`] reads back.
    pub(crate) fn error_text(self) -> &'static str {
        match self {
            Self::Busy => quil_execution::token_intrinsic::PROOF_WORKER_BUSY,
            Self::Timeout => quil_execution::token_intrinsic::PROOF_WORKER_TIMEOUT,
        }
    }

    fn runbook(self) -> &'static str {
        match self {
            Self::Busy => PROOF_WORKER_BUSY_RUNBOOK,
            Self::Timeout => PROOF_WORKER_TIMEOUT_RUNBOOK,
        }
    }

    fn stuck_runbook(self) -> &'static str {
        match self {
            Self::Busy => PROOF_WORKER_BUSY_STUCK_RUNBOOK,
            Self::Timeout => PROOF_WORKER_TIMEOUT_STUCK_RUNBOOK,
        }
    }
}

/// A finalized frame's waits for a refusing proof worker, over all its
/// messages ([`wait_out_busy_proof_worker`]): their warnings, their one
/// `error!` and their end line count per frame, so a frame of many refused
/// messages logs as one wait. Dropped as the frame's message loop ends, it
/// logs the end of the waits unless a line has already ended them.
struct FrameBusyWait {
    frame: u64,
    /// Refusals over the frame's messages.
    refusals: u32,
    /// The frame's messages refused at least once, at their validation,
    /// their execution or both.
    messages: u32,
    /// Of those, the ones that then failed otherwise and were skipped.
    skipped: u32,
    /// The message now executing is counted in `messages`.
    message_refused: bool,
    /// Time the frame's finished waits took, each from its first refused
    /// try to the start of the try the proof worker did not refuse.
    waited: std::time::Duration,
    warned: Option<std::time::Instant>,
    escalated: bool,
    /// A line has ended the frame's waits: at shutdown, or at an execution
    /// that stops the frame.
    ended: bool,
}

impl FrameBusyWait {
    fn new(frame: u64) -> Self {
        Self {
            frame,
            refusals: 0,
            messages: 0,
            skipped: 0,
            message_refused: false,
            waited: std::time::Duration::ZERO,
            warned: None,
            escalated: false,
            ended: false,
        }
    }

    /// The frame goes on to its next message, whose validation and execution
    /// count as one.
    fn next_message(&mut self) {
        self.message_refused = false;
    }
}

impl Drop for FrameBusyWait {
    fn drop(&mut self) {
        if self.messages == 0 || self.ended {
            return;
        }
        info!(
            frame = self.frame,
            refusals = self.refusals,
            messages = self.messages,
            skipped = self.skipped,
            waited_ms = self.waited.as_millis() as u64,
            "proof worker no longer refuses the finalized frame's messages; their execution \
             went on past the refusals (skipped: those that then failed otherwise)"
        );
    }
}

/// Run `attempt`, one message's validation or execution of finalized frame
/// `waits.frame`, again while the proof worker refuses it busy or its
/// verification times out ([`TransientRefusal`]), the wait between tries
/// growing from [`PROOF_WORKER_BUSY_FIRST_WAIT`] to
/// [`PROOF_WORKER_BUSY_MAX_WAIT`]. Per frame, over its messages' waits: it
/// warns at the first refusal, with its kind and, for a busy one, the
/// admission that refused and what held it, then at most every
/// [`PROOF_WORKER_BUSY_WARN_EVERY`] with the refusals so far; logs one
/// `error!` once they have waited [`PROOF_WORKER_BUSY_ESCALATE_AFTER`]; and
/// `waits` ends them with one line. While it waits, the thread's probe names
/// the wait. Once `shutdown` is cancelled it stops waiting and returns the
/// refusal.
fn wait_out_busy_proof_worker<T>(
    waits: &mut FrameBusyWait,
    shutdown: &tokio_util::sync::CancellationToken,
    clock: &impl BusyWaitClock,
    mut attempt: impl FnMut() -> Result<T>,
) -> Result<T> {
    use quil_lattice_ct::confidential::relation::backend::worker_client::last_refusal;
    let frame = waits.frame;
    let started = clock.now();
    // This wait's refusals, which set the time between its tries.
    let mut tries = 0u32;
    // Names the wait to the stall watch, whose blocked-task lines would
    // otherwise give no cause.
    let mut _named = None;
    loop {
        let tried = clock.now();
        let result = attempt();
        let refusal = result.as_ref().err().and_then(TransientRefusal::of);
        let (refusal, error) = match (refusal, result) {
            (Some(refusal), Err(error)) => (refusal, error),
            (_, result) => {
                // Nothing for a wait with no refusal: its one try started it.
                waits.waited += tried.saturating_duration_since(started);
                // Refused in this wait or, before its execution, at its
                // validation.
                if waits.message_refused {
                    match &result {
                        Ok(_) => {}
                        Err(error) if error.is_execution_unavailable() => {
                            waits.ended = true;
                            warn!(
                                frame,
                                refusals = waits.refusals,
                                messages = waits.messages,
                                waited_ms = waits.waited.as_millis() as u64,
                                %error,
                                scope = "this node",
                                action = "see the frame's failure line",
                                "proof worker no longer refuses the finalized frame's message, \
                                 but its execution is unavailable; the frame stops"
                            );
                        }
                        Err(_) => waits.skipped += 1,
                    }
                }
                return result;
            }
        };
        if !waits.message_refused {
            waits.message_refused = true;
            waits.messages += 1;
        }
        if tries == 0 {
            _named = Some(quil_types::thread_probe::detail(format_args!(
                "proof worker {}, frame {frame}",
                refusal.label()
            )));
        }
        tries += 1;
        waits.refusals += 1;
        let refusals = waits.refusals;
        let now = clock.now();
        let waited = waits.waited + now.saturating_duration_since(started);
        let waited_ms = waited.as_millis() as u64;
        if shutdown.is_cancelled() {
            waits.ended = true;
            warn!(
                frame,
                refusals,
                waited_ms,
                refusal = refusal.label(),
                %error,
                scope = "this node",
                action = "none: the next start executes the frame",
                "proof worker refused a finalized frame's message while the node shuts down; \
                 stopped waiting, the frame is not executed in this process"
            );
            return Err(error);
        }
        let wait = PROOF_WORKER_BUSY_FIRST_WAIT
            .saturating_mul(1u32 << (tries - 1).min(6))
            .min(PROOF_WORKER_BUSY_MAX_WAIT);
        // The process's latest refusal: this message's, unless another
        // verification was refused since.
        let latest_refusal =
            || last_refusal().map_or_else(|| "unknown".to_string(), |refusal| refusal.to_string());
        let since_warned = waits.warned.map(|at| now.saturating_duration_since(at));
        if !waits.escalated && waited >= PROOF_WORKER_BUSY_ESCALATE_AFTER {
            waits.escalated = true;
            waits.warned = Some(now);
            error!(
                frame,
                refusals,
                messages = waits.messages,
                waited_s = waited.as_secs(),
                threshold_s = PROOF_WORKER_BUSY_ESCALATE_AFTER.as_secs(),
                refusal = refusal.label(),
                %error,
                latest_refusal = %latest_refusal(),
                scope = "this node",
                action = refusal.stuck_runbook(),
                "proof worker has refused a finalized frame's messages past the stuck \
                 threshold; GLOBAL execution still waits in place"
            );
        } else if since_warned.is_none_or(|since| since >= PROOF_WORKER_BUSY_WARN_EVERY) {
            waits.warned = Some(now);
            warn!(
                frame,
                refusals,
                messages = waits.messages,
                wait_ms = wait.as_millis() as u64,
                waited_ms,
                refusal = refusal.label(),
                %error,
                latest_refusal = %latest_refusal(),
                scope = "this node",
                action = refusal.runbook(),
                "proof worker refused a finalized frame's message; retrying in place"
            );
        }
        clock.sleep(wait, shutdown);
    }
}

#[cfg(test)]
#[path = "frame_materializer_sealed_root_tests.rs"]
mod sealed_root_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// What `act` logs on this thread, at info and above.
    pub(crate) fn logged(act: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, act);
        let text = lines.0.lock().unwrap().clone();
        String::from_utf8(text).unwrap()
    }

    /// The commit-parts line names every part of the prover shard's time,
    /// which add up to it, and its changed leaves by kind, most first.
    #[test]
    fn the_commit_line_names_the_prover_shards_parts_and_leaves() {
        use quil_execution::global_schema::{TYPE_HASH_ALLOCATION, TYPE_HASH_PROVER};
        use quil_hypergraph::ProverLeaf;
        let ms = std::time::Duration::from_millis;
        let parts = quil_hypergraph::CommitTiming {
            commits: 1,
            prover_shard: ms(100),
            prover_deltas: 19,
            prover_parts: quil_hypergraph::ProverShardTiming {
                root_reads: ms(1),
                tree: quil_forest::TreeCommitTiming {
                    insert: ms(50),
                    node_read: ms(30),
                    node_reads: 1_200,
                    size_sums: ms(10),
                    size_sum_reads: 90,
                    size_sum_fallbacks: 4,
                    value_seeks: 7,
                    node_puts: ms(20),
                },
                vertex_saves: ms(5),
                leaves: std::collections::BTreeMap::from([
                    (ProverLeaf::Record(TYPE_HASH_PROVER), 2),
                    (ProverLeaf::Record(TYPE_HASH_ALLOCATION), 9),
                    (ProverLeaf::Record([3; 32]), 3),
                    (ProverLeaf::Untyped, 4),
                    (ProverLeaf::Removal, 1),
                ]),
            },
            ..Default::default()
        };
        let log = commit_parts(&parts);
        for field in [
            "prover_shard_ms=100 ",
            "prover_leaves=\"allocation:ProverAllocation 9, other 7, prover:Prover 2, removal 1\"",
            "root_read_ms=1 ",
            "tree_insert_ms=50 ",
            "tree_read_ms=30 ",
            "tree_reads=1200 ",
            "size_sums_ms=10 ",
            "size_sum_reads=90 ",
            "size_sum_fallbacks=4 ",
            "value_seeks=7 ",
            "node_puts_ms=20 ",
            "vertex_save_ms=5 ",
            "prover_unnamed_ms=14 ",
        ] {
            assert!(
                log.contains(field),
                "commit_line_field: no {field} in {log}"
            );
        }
    }

    /// Simulated time: a sleep only moves the clock on.
    struct SimulatedClock {
        start: std::time::Instant,
        elapsed: std::cell::Cell<std::time::Duration>,
    }

    impl SimulatedClock {
        fn new() -> Self {
            Self {
                start: std::time::Instant::now(),
                elapsed: Default::default(),
            }
        }
    }

    impl BusyWaitClock for SimulatedClock {
        fn now(&self) -> std::time::Instant {
            self.start + self.elapsed.get()
        }

        fn nap(&self, nap: std::time::Duration) {
            self.elapsed.set(self.elapsed.get() + nap);
        }
    }

    fn busy() -> QuilError {
        QuilError::ExecutionUnavailable(quil_execution::token_intrinsic::PROOF_WORKER_BUSY.into())
    }

    /// Wait out, in one frame, `refusals` busy refusals of each of
    /// `messages` messages on simulated time, each then succeeding: what
    /// that logs, and the simulated time it took.
    fn busy_frame(messages: usize, refusals: usize) -> (String, std::time::Duration) {
        let clock = SimulatedClock::new();
        let log = logged(|| {
            let mut waits = FrameBusyWait::new(7);
            for _ in 0..messages {
                waits.next_message();
                let mut left = refusals;
                wait_out_busy_proof_worker(
                    &mut waits,
                    &tokio_util::sync::CancellationToken::new(),
                    &clock,
                    || match left {
                        0 => Ok(()),
                        _ => {
                            left -= 1;
                            Err(busy())
                        }
                    },
                )
                .unwrap();
                assert_eq!(left, 0);
            }
        });
        (log, clock.elapsed.get())
    }

    /// Wait out `refusals` busy refusals of one message on simulated time,
    /// then succeed: what that logs, and the simulated time it took.
    fn busy_wait(refusals: usize) -> (String, std::time::Duration) {
        busy_frame(1, refusals)
    }

    /// The line that ends a frame's busy waits.
    const BUSY_WAIT_END: &str = "went on past the refusals";

    fn lines_with<'a>(log: &'a str, level: &str, text: &str) -> Vec<&'a str> {
        log.lines()
            .filter(|line| line.contains(level) && line.contains(text))
            .collect()
    }

    /// A long busy wait warns at its first refusal, then at most once a
    /// minute with the refusals so far, not once per refusal; one line
    /// ends it.
    #[test]
    fn a_busy_wait_warns_first_then_at_most_once_a_minute() {
        let (log, waited) = busy_wait(300);
        assert!(waited < PROOF_WORKER_BUSY_ESCALATE_AFTER, "{waited:?}");
        let warns = lines_with(&log, "WARN", "retrying in place");
        let bound = 1 + waited.as_secs() / PROOF_WORKER_BUSY_WARN_EVERY.as_secs();
        assert!(
            (2..=bound as usize).contains(&warns.len()),
            "busy_warn_unbounded: {} warns for 300 refusals over {waited:?}, at most {bound}",
            warns.len()
        );
        assert!(warns[0].contains("refusals=1 "), "{}", warns[0]);
        assert!(!warns[1].contains("refusals=2 "), "{}", warns[1]);
        assert_eq!(lines_with(&log, "INFO", BUSY_WAIT_END).len(), 1, "{log}");
        assert!(lines_with(&log, "ERROR", "").is_empty(), "{log}");
    }

    /// A frame's busy waits log per frame, not per message: many briefly
    /// refused messages warn once and end with one line, and messages that
    /// each wait under [`PROOF_WORKER_BUSY_ESCALATE_AFTER`] but together
    /// past it log the one error.
    #[test]
    fn a_frames_busy_waits_log_per_frame_not_per_message() {
        let (log, waited) = busy_frame(20, 1);
        assert!(waited < PROOF_WORKER_BUSY_WARN_EVERY, "{waited:?}");
        let warns = lines_with(&log, "WARN", "retrying in place");
        assert_eq!(
            warns.len(),
            1,
            "busy_warn_per_message: {} warns for 20 messages refused once each\n{log}",
            warns.len()
        );
        let ends = lines_with(&log, "INFO", BUSY_WAIT_END);
        assert_eq!(ends.len(), 1, "{log}");
        assert!(ends[0].contains("refusals=20 "), "{}", ends[0]);
        assert!(ends[0].contains("messages=20 "), "{}", ends[0]);

        let (log, waited) = busy_frame(10, 100);
        let (_, one) = busy_wait(100);
        assert!(one < PROOF_WORKER_BUSY_ESCALATE_AFTER, "{one:?}");
        assert!(waited > PROOF_WORKER_BUSY_ESCALATE_AFTER, "{waited:?}");
        let errors = lines_with(&log, "ERROR", "stuck threshold");
        assert_eq!(
            errors.len(),
            1,
            "busy_error_per_message: {} errors for 10 messages waiting {one:?} each\n{log}",
            errors.len()
        );
        let bound = 1 + waited.as_secs() / PROOF_WORKER_BUSY_WARN_EVERY.as_secs();
        assert!(
            lines_with(&log, "WARN", "retrying in place").len() <= bound as usize,
            "{log}"
        );
        assert_eq!(lines_with(&log, "INFO", BUSY_WAIT_END).len(), 1, "{log}");
    }

    /// While a busy wait sleeps, the thread's probe names it and its frame,
    /// so a stall watch's blocked-task line gives the cause; the name goes
    /// with the wait.
    #[test]
    fn a_busy_wait_names_itself_to_the_thread_probe() {
        struct NamingClock {
            inner: SimulatedClock,
            probe: Arc<quil_types::thread_probe::ThreadProbe>,
            named: std::cell::RefCell<Vec<String>>,
        }
        impl BusyWaitClock for NamingClock {
            fn now(&self) -> std::time::Instant {
                self.inner.now()
            }
            fn nap(&self, nap: std::time::Duration) {
                self.inner.nap(nap);
            }
            fn sleep(
                &self,
                wait: std::time::Duration,
                shutdown: &tokio_util::sync::CancellationToken,
            ) {
                self.named.borrow_mut().push(self.probe.detail());
                self.inner.sleep(wait, shutdown);
            }
        }
        let probe = quil_types::thread_probe::ThreadProbe::new();
        let _installed = quil_types::thread_probe::install(probe.clone());
        let clock = NamingClock {
            inner: SimulatedClock::new(),
            probe: probe.clone(),
            named: Default::default(),
        };
        let mut left = 3;
        let mut waits = FrameBusyWait::new(7);
        wait_out_busy_proof_worker(
            &mut waits,
            &tokio_util::sync::CancellationToken::new(),
            &clock,
            || match left {
                0 => Ok(()),
                _ => {
                    left -= 1;
                    Err(busy())
                }
            },
        )
        .unwrap();
        let named = clock.named.into_inner();
        assert_eq!(named.len(), 3, "{named:?}");
        assert!(
            named
                .iter()
                .all(|name| name == "proof worker busy, frame 7"),
            "busy_wait_unnamed: the probe named the wait {named:?}"
        );
        assert_eq!(probe.detail(), "");
    }

    /// A busy wait past [`PROOF_WORKER_BUSY_ESCALATE_AFTER`] logs one
    /// error naming the refusing admission and what to check, however long
    /// it then lasts.
    #[test]
    fn a_long_busy_wait_logs_one_error_past_the_stuck_threshold() {
        let (log, waited) = busy_wait(1000);
        assert!(waited > 2 * PROOF_WORKER_BUSY_ESCALATE_AFTER, "{waited:?}");
        let errors = lines_with(&log, "ERROR", "stuck threshold");
        assert_eq!(
            errors.len(),
            1,
            "busy_not_escalated: {} errors over {waited:?}",
            errors.len()
        );
        let waited_s: u64 = errors[0]
            .split("waited_s=")
            .nth(1)
            .and_then(|rest| rest.split(' ').next())
            .and_then(|value| value.parse().ok())
            .expect("waited_s");
        let threshold = PROOF_WORKER_BUSY_ESCALATE_AFTER.as_secs();
        assert!(
            (threshold..threshold + 10).contains(&waited_s),
            "{}",
            errors[0]
        );
        assert!(errors[0].contains("latest_refusal="), "{}", errors[0]);
        assert!(
            errors[0].contains("proofWorker.maxConcurrent"),
            "{}",
            errors[0]
        );
        let bound = 1 + waited.as_secs() / PROOF_WORKER_BUSY_WARN_EVERY.as_secs();
        assert!(
            lines_with(&log, "WARN", "retrying in place").len() <= bound as usize,
            "{log}"
        );
    }

    /// A verification that timed out on a finalized frame's message is
    /// retried in place, not returned to stop the node: the timeout caches
    /// no verdict and the engines keep none of the message's writes. The
    /// wait warns with the timeout's runbook, and a wait past the stuck
    /// threshold names the wall timeout to check.
    #[test]
    fn a_timed_out_verification_is_retried_in_place() {
        use quil_lattice_ct::confidential::relation::backend::{
            worker_client::ClientError, worker_process::WorkerError,
        };
        // As `TokenPolicy` reports a killed verification.
        let timeout = || {
            QuilError::ExecutionUnavailable(format!(
                "token proof worker: {:?}",
                ClientError::Process(WorkerError::Timeout)
            ))
        };
        let wait = |timeouts: usize| {
            let clock = SimulatedClock::new();
            let mut left = timeouts;
            let mut result = None;
            let log = logged(|| {
                result = Some(wait_out_busy_proof_worker(
                    &mut FrameBusyWait::new(7),
                    &tokio_util::sync::CancellationToken::new(),
                    &clock,
                    || match left {
                        0 => Ok(()),
                        _ => {
                            left -= 1;
                            Err(timeout())
                        }
                    },
                ));
            });
            (result.unwrap(), left, log)
        };
        let (result, left, log) = wait(1);
        assert!(
            result.is_ok() && left == 0,
            "timeout_stops_frame: a timed-out verification of a finalized frame's message \
             returned {result:?} with {left} timeouts left instead of being retried in place"
        );
        let warns = lines_with(&log, "WARN", "retrying in place");
        assert_eq!(warns.len(), 1, "{log}");
        assert!(
            warns[0].contains("refusal=\"timeout\"") || warns[0].contains("refusal=timeout"),
            "{}",
            warns[0]
        );
        assert!(warns[0].contains("wallTimeoutSecs"), "{}", warns[0]);
        assert_eq!(lines_with(&log, "INFO", BUSY_WAIT_END).len(), 1, "{log}");
        let (result, _, log) = wait(1000);
        assert!(result.is_ok(), "{result:?}");
        let errors = lines_with(&log, "ERROR", "stuck threshold");
        assert_eq!(errors.len(), 1, "{log}");
        assert!(
            errors[0].contains("raise proofWorker.wallTimeoutSecs"),
            "{}",
            errors[0]
        );
    }

    /// A busy wait's sleep ends at the node's shutdown, not at its wait.
    #[test]
    fn a_busy_wait_sleep_ends_at_shutdown() {
        let shutdown = tokio_util::sync::CancellationToken::new();
        shutdown.cancel();
        let clock = SimulatedClock::new();
        clock.sleep(std::time::Duration::from_secs(3), &shutdown);
        println!("REACH busy wait sleep");
        let slept = clock.elapsed.get();
        assert!(
            slept.is_zero(),
            "busy_sleep_ignored_shutdown: slept {slept:?}"
        );
    }

    /// Time a proof worker spends on a message it admits is no wait for it:
    /// it is not in the end line's wait, nor does it bring a frame's briefly
    /// refused messages to the stuck threshold.
    #[test]
    fn an_admitted_try_is_not_counted_as_busy_wait() {
        let clock = SimulatedClock::new();
        let log = logged(|| {
            let mut waits = FrameBusyWait::new(7);
            for _ in 0..3 {
                waits.next_message();
                let mut refused = false;
                wait_out_busy_proof_worker(
                    &mut waits,
                    &tokio_util::sync::CancellationToken::new(),
                    &clock,
                    || {
                        if !std::mem::replace(&mut refused, true) {
                            return Err(busy());
                        }
                        clock.nap(PROOF_WORKER_BUSY_ESCALATE_AFTER);
                        Ok(())
                    },
                )
                .unwrap();
            }
        });
        println!("REACH admitted try");
        let ends = lines_with(&log, "INFO", BUSY_WAIT_END);
        let waited = format!(
            " waited_ms={}",
            3 * PROOF_WORKER_BUSY_FIRST_WAIT.as_millis()
        );
        assert!(
            ends.len() == 1 && ends[0].trim_end().ends_with(&waited),
            "busy_wait_counts_admitted_try: no{waited} in {ends:?}"
        );
        assert!(lines_with(&log, "ERROR", "").is_empty(), "{log}");
    }

    /// A shutdown partway through a busy wait's sleep ends it within the
    /// poll interval, not at the sleep's end.
    #[test]
    fn a_busy_wait_sleep_ends_soon_after_a_shutdown_mid_sleep() {
        /// Simulated time in which the node shuts down at `at`.
        struct ShutdownClock {
            inner: SimulatedClock,
            at: std::time::Duration,
            shutdown: tokio_util::sync::CancellationToken,
        }
        impl BusyWaitClock for ShutdownClock {
            fn now(&self) -> std::time::Instant {
                self.inner.now()
            }
            fn nap(&self, nap: std::time::Duration) {
                self.inner.nap(nap);
                if self.inner.elapsed.get() >= self.at {
                    self.shutdown.cancel();
                }
            }
        }
        let shutdown = tokio_util::sync::CancellationToken::new();
        let clock = ShutdownClock {
            inner: SimulatedClock::new(),
            // Within a nap, not at its end.
            at: PROOF_WORKER_BUSY_SHUTDOWN_POLL * 13 / 2,
            shutdown: shutdown.clone(),
        };
        clock.sleep(std::time::Duration::from_secs(30), &shutdown);
        assert!(
            shutdown.is_cancelled(),
            "the sleep ended before the shutdown"
        );
        let late = clock.inner.elapsed.get() - clock.at;
        println!("REACH busy wait shutdown mid-sleep");
        assert!(
            late <= PROOF_WORKER_BUSY_SHUTDOWN_POLL,
            "busy_sleep_missed_shutdown_mid_sleep: returned {late:?} after the shutdown, \
             polling every {PROOF_WORKER_BUSY_SHUTDOWN_POLL:?}"
        );
    }

    /// Only a materializer over the durable CRDT sets up or reports the kept
    /// prover-shard rows: a branch's, made per proposal, vote and attempt,
    /// does neither, whether its durable CRDT keeps rows or not.
    #[test]
    fn only_the_durable_crdt_sets_up_the_kept_rows() {
        let limits = quil_hypergraph::ExecutionForkLimits {
            overlay: quil_forest::OverlayLimits {
                max_delta_bytes: 1 << 20,
                max_delta_entries: 1_000,
                max_record_bytes: 1 << 20,
                max_read_bytes: 1 << 20,
                max_read_operations: 1_000,
                max_cursors: 8,
            },
            max_metadata_entries: 1_000,
            max_metadata_bytes: 1 << 20,
        };
        let record_store = |overlay: Arc<quil_forest::ExecutionOverlay>| {
            Ok(Arc::new(quil_store::OverlayHypergraphStore::new(overlay))
                as Arc<dyn HypergraphStore>)
        };
        let durable = |db: &quil_store::RocksDb| {
            let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
            let crdt = quil_hypergraph::HypergraphCrdt::new(
                store,
                Arc::new(quil_types::crypto::NoopInclusionProver),
            );
            crdt.set_forest(quil_forest::Forest::with_namespace(
                db.inner(),
                quil_store::FOREST_NAMESPACE,
            ));
            crdt.set_app_shard_prefixes([0xff; 32], vec![vec![]]);
            crdt.warm_sizes(&[[0xff; 32]]).unwrap();
            crdt
        };
        let branch_of = |crdt: &quil_hypergraph::HypergraphCrdt| {
            crdt.lock_execution_capture()
                .unwrap()
                .fork(limits, record_store)
                .unwrap()
        };

        // A durable CRDT keeping none: its branches skip, and report nothing.
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let plain = durable(&db);
        let branch = branch_of(&plain);
        assert!(!branch.crdt.has_forest_database());
        assert_eq!(keep_committed_prover_rows(&branch.crdt), RowsSetup::Skipped);
        assert!(branch.crdt.committed_row_stats().is_none());
        branch.overlay.close();

        // The durable CRDT keeps them, once; its branches read them.
        assert!(plain.has_forest_database());
        assert_eq!(keep_committed_prover_rows(&plain), RowsSetup::Kept);
        assert_eq!(keep_committed_prover_rows(&plain), RowsSetup::Skipped);
        let branch = branch_of(&plain);
        assert_eq!(keep_committed_prover_rows(&branch.crdt), RowsSetup::Skipped);
        assert!(branch.crdt.committed_row_stats().is_some());
        branch.overlay.close();

        // A CRDT with no database at all.
        let memory = quil_hypergraph::HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        );
        memory.set_forest(quil_forest::Forest::in_memory());
        assert_eq!(keep_committed_prover_rows(&memory), RowsSetup::Skipped);
    }

    /// A fault a test injects into each boundary stage try on this thread,
    /// once the try decided, before its commit.
    pub(super) type StageCommitFault = Box<dyn FnMut() -> Result<()>>;

    thread_local! {
        static STAGE_COMMIT_FAULT: std::cell::RefCell<Option<StageCommitFault>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Inject `fault` into each boundary stage try on this thread, or none.
    pub(super) fn set_stage_commit_fault(fault: Option<StageCommitFault>) {
        STAGE_COMMIT_FAULT.with(|slot| *slot.borrow_mut() = fault);
    }

    /// Run the fault a test injected before a boundary stage try's commit.
    pub(super) fn before_boundary_stage_commit() -> Result<()> {
        STAGE_COMMIT_FAULT.with(|fault| fault.borrow_mut().as_mut().map_or(Ok(()), |fault| fault()))
    }

    /// At a frame-lock site on this thread: where, whether it named itself,
    /// and what GLOBAL execution read as held there.
    #[derive(Debug)]
    pub(crate) struct FrameLockSeen {
        pub at: &'static str,
        pub named: bool,
        pub held: String,
    }

    thread_local! {
        static FRAME_LOCK_SEEN: std::cell::RefCell<Option<Vec<FrameLockSeen>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Record each frame-lock site `act` passes on this thread.
    pub(crate) fn frame_lock_sites<T>(act: impl FnOnce() -> T) -> (T, Vec<FrameLockSeen>) {
        FRAME_LOCK_SEEN.with(|seen| *seen.borrow_mut() = Some(Vec::new()));
        let result = act();
        let seen = FRAME_LOCK_SEEN.with(|seen| seen.borrow_mut().take().unwrap_or_default());
        (result, seen)
    }

    /// Note a frame-lock site, when [`frame_lock_sites`] records this thread.
    pub(crate) fn observe_frame_lock(at: &'static str, named: bool) {
        FRAME_LOCK_SEEN.with(|seen| {
            if let Some(seen) = seen.borrow_mut().as_mut() {
                seen.push(FrameLockSeen {
                    at,
                    named,
                    held: quil_types::global_execution::describe(),
                });
            }
        });
    }

    /// Each root is checked, and each length a commit holds passes.
    #[test]
    fn an_alt_shard_update_is_storable_only_with_all_four_roots_storable() {
        let good = quil_types::proto::global::AltShardUpdate {
            vertex_adds_root: vec![1; 64],
            vertex_removes_root: vec![2; 74],
            hyperedge_adds_root: vec![3; 64],
            hyperedge_removes_root: vec![4; 74],
            ..Default::default()
        };
        assert!(alt_shard_roots_storable(&good));
        for bad in 0..4 {
            let mut update = good.clone();
            *[
                &mut update.vertex_adds_root,
                &mut update.vertex_removes_root,
                &mut update.hyperedge_adds_root,
                &mut update.hyperedge_removes_root,
            ][bad] = vec![0; 1];
            assert!(!alt_shard_roots_storable(&update), "root {bad}");
        }
    }

    #[test]
    fn replacement_carrier_global_reward_route_is_independent_of_app_coverage() {
        use quil_types::proto::{
            global::{message_request::Request, MessageBundle, MessageRequest},
            token::TokenOperation,
        };
        let operation = |prefix: u32, version: &[u8; 8], domain: &[u8; 32]| {
            let mut bytes = vec![0; 76];
            bytes[..4].copy_from_slice(&prefix.to_be_bytes());
            bytes[4..12].copy_from_slice(version);
            bytes[44..76].copy_from_slice(domain);
            MessageRequest {
                request: Some(Request::TokenOperation(TokenOperation {
                    canonical_bytes: bytes,
                })),
                ..Default::default()
            }
        };
        let app = quil_execution::domains::QUIL_TOKEN;
        let mint = operation(0x0513, b"QCT3MT\0\x02", &app);
        let mut bundle = MessageBundle {
            requests: vec![mint.clone(), mint],
            ..Default::default()
        };
        for active in [false, true] {
            assert_eq!(
                bundle_global_route(&bundle, active, |_| panic!(
                    "reward route must not depend on coverage"
                ))
                .unwrap(),
                app.to_vec()
            );
        }
        bundle
            .requests
            .push(operation(0x0512, b"QCT3TX\0\x02", &app));
        assert_eq!(bundle_token_reward_domain(&bundle), None);
        assert_eq!(
            bundle_global_route(&bundle, true, |_| Ok(false)).unwrap(),
            quil_execution::domains::GLOBAL.to_vec()
        );
        assert_eq!(
            bundle_global_route(&bundle, true, |_| Ok(true)).unwrap(),
            app.to_vec()
        );
        bundle.requests = vec![operation(0x0513, b"QCT3MT\0\x02", &[7; 32])];
        assert_eq!(bundle_token_reward_domain(&bundle), None);
        bundle.requests = vec![operation(0x0517, b"QCT3MC\0\x02", &app)];
        assert_eq!(bundle_token_reward_domain(&bundle), None);
        assert_eq!(
            bundle_global_route(&bundle, false, |_| Ok(true)).unwrap(),
            quil_execution::domains::GLOBAL.to_vec()
        );
        assert_eq!(
            bundle_global_route(&bundle, true, |_| Ok(false)).unwrap(),
            quil_execution::domains::GLOBAL.to_vec()
        );
        assert_eq!(
            bundle_global_route(&bundle, true, |_| Ok(true)).unwrap(),
            app.to_vec()
        );
        // A venue that needs a count nobody can read is no venue.
        let unread = || Err(QuilError::prover_registry_unreadable());
        assert!(bundle_global_route(&bundle, true, |_| unread()).is_err());
        assert!(bundle_global_route(&bundle, false, |_| unread()).is_ok());
        bundle.requests.clear();
        assert_eq!(bundle_token_reward_domain(&bundle), None);
    }

    #[test]
    fn replacement_carrier_routes_by_embedded_application() {
        use quil_types::proto::{
            global::{message_request::Request, MessageBundle, MessageRequest},
            token::TokenOperation,
        };
        for (prefix, version) in [
            (0x0512u32, b"QCT3TX\0\x02"),
            (0x0513, b"QCT3CM\0\x02"),
            (0x0514, b"QCT3PE\0\x02"),
            (0x0515, b"QCT3PC\0\x02"),
        ] {
            let mut bytes = vec![0; 76];
            bytes[..4].copy_from_slice(&prefix.to_be_bytes());
            bytes[4..12].copy_from_slice(version);
            bytes[44..76].copy_from_slice(&quil_execution::domains::QUIL_TOKEN);
            let bundle = |bytes| MessageBundle {
                requests: vec![MessageRequest {
                    request: Some(Request::TokenOperation(TokenOperation {
                        canonical_bytes: bytes,
                    })),
                    ..Default::default()
                }],
                ..Default::default()
            };
            assert_eq!(
                bundle_target_domain(&bundle(bytes.clone())),
                Some(quil_execution::domains::QUIL_TOKEN.to_vec())
            );
            assert_eq!(bundle_token_reward_domain(&bundle(bytes.clone())), None);
            bytes[4] ^= 1;
            assert_eq!(bundle_target_domain(&bundle(bytes)), None);
        }
    }

    #[test]
    fn parallel_header_validation_does_not_hide_failed_reads_behind_duplicates() {
        let result = finish_frame_header_validation(vec![
            (vec![1], Err(QuilError::Store("read unavailable".into()))),
            (vec![1], Ok(())),
        ]);
        assert!(matches!(result, Err(QuilError::Store(_))));
        let result = finish_frame_header_validation(vec![
            (vec![1], Ok(())),
            (
                vec![1],
                Err(QuilError::ExecutionUnavailable("backend stopped".into())),
            ),
        ]);
        assert!(matches!(result, Err(QuilError::ExecutionUnavailable(_))));
        let result = finish_frame_header_validation(vec![
            (vec![1], Ok(())),
            (vec![2], Err(QuilError::InvalidSignature("invalid".into()))),
        ])
        .unwrap();
        assert_eq!(result.get(&vec![1]), Some(&true));
        assert_eq!(result.get(&vec![2]), Some(&false));
    }

    // Structural routing fixture only; no authorization or proof is admitted.
    fn test_token_carrier(domain: &[u8]) -> quil_types::proto::token::TokenOperation {
        let mut canonical_bytes = 0x0512u32.to_be_bytes().to_vec();
        canonical_bytes.extend_from_slice(b"QCT3TX\0\x02");
        canonical_bytes.extend_from_slice(&[0; 32]);
        canonical_bytes.extend_from_slice(domain);
        quil_types::proto::token::TokenOperation { canonical_bytes }
    }

    #[test]
    fn bundle_target_domain_extracts_data_op_domains() {
        use quil_types::proto::global as pb;
        let mk = |req: pb::message_request::Request| pb::MessageBundle {
            requests: vec![pb::MessageRequest {
                timestamp: 0,
                request: Some(req),
            }],
            timestamp: 0,
        };
        let dom = vec![0x42u8; 32];

        // Token transfer → its domain.
        let tx = pb::message_request::Request::TokenOperation(test_token_carrier(&dom));
        assert_eq!(bundle_target_domain(&mk(tx)), Some(dom.clone()));

        // Hypergraph vertex add → its domain.
        let va =
            pb::message_request::Request::VertexAdd(quil_types::proto::hypergraph::VertexAdd {
                domain: dom.clone(),
                ..Default::default()
            });
        assert_eq!(bundle_target_domain(&mk(va)), Some(dom.clone()));

        // Prover op (Pause) → None (global path).
        let pause = pb::message_request::Request::Pause(pb::ProverPause {
            filter: vec![0xAAu8; 32],
            frame_number: 1,
            public_key_signature_bls48581: None,
        });
        assert_eq!(bundle_target_domain(&mk(pause)), None);

        // Non-32-byte domain → None (defensive).
        let bad = pb::message_request::Request::TokenOperation(test_token_carrier(&[1; 16]));
        assert_eq!(bundle_target_domain(&mk(bad)), None);
    }

    #[test]
    fn bundle_deploy_base_domain_routes_each_deploy_to_its_intrinsic() {
        use quil_types::proto::global as pb;
        let mk = |req: pb::message_request::Request| pb::MessageBundle {
            requests: vec![pb::MessageRequest {
                timestamp: 0,
                request: Some(req),
            }],
            timestamp: 0,
        };

        // TokenDeploy → token base domain (→ manager → token engine, which
        // derives the new shard's domain from the deploy config).
        let td = pb::message_request::Request::TokenDeploy(
            quil_types::proto::token::TokenDeploy::default(),
        );
        assert_eq!(
            bundle_deploy_base_domain(&mk(td)),
            Some(quil_execution::token_intrinsic::constants::token_base_domain().to_vec()),
        );

        // ComputeDeploy → compute domain (0xcc*32).
        let cd = pb::message_request::Request::ComputeDeploy(
            quil_types::proto::compute::ComputeDeploy::default(),
        );
        assert_eq!(
            bundle_deploy_base_domain(&mk(cd)),
            Some(quil_execution::domains::COMPUTE.to_vec()),
        );

        // HypergraphDeploy → hypergraph base domain.
        let hd = pb::message_request::Request::HypergraphDeploy(
            quil_types::proto::hypergraph::HypergraphDeploy::default(),
        );
        assert_eq!(
            bundle_deploy_base_domain(&mk(hd)),
            Some(quil_execution::hypergraph_intrinsic::hypergraph_base_domain().to_vec()),
        );

        // An UPDATE is NOT a deploy → None: it carries no domain field and
        // the engine uses the routing address as its target, so it stays
        // scoped to its deployed shard's own frame.
        let tu = pb::message_request::Request::TokenUpdate(
            quil_types::proto::token::TokenUpdate::default(),
        );
        assert_eq!(bundle_deploy_base_domain(&mk(tu)), None);

        // A plain data op (transfer) → None: handled by the uncovered-shard
        // data-op path (bundle_target_domain), not the deploy path.
        let tx = pb::message_request::Request::TokenOperation(test_token_carrier(&[0x42; 32]));
        assert_eq!(bundle_deploy_base_domain(&mk(tx)), None);
    }

    #[test]
    fn frozen_skip_does_not_publish_materialized_progress_on_commit_failure() {
        let store = Arc::new(quil_hypergraph::testing::MemStore::new());
        let prover = Arc::new(quil_types::crypto::NoopInclusionProver);
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            prover.clone(),
        ));
        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        let manager = Arc::new(quil_execution::ExecutionEngineManager::new(
            prover,
            stubs.key_manager,
            crdt.clone(),
            stubs.circuit_compiler,
            stubs.clock_store.clone(),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            true,
        ));
        let current = CurrentFrame::new();
        let frame = FROZEN_ERA_RECOVERY_START;
        current.materialize(frame - 1);
        let materializer = FrameMaterializer::new(
            manager,
            Arc::new(quil_execution::prover_registry::SharedProverRegistry::new()),
            stubs.clock_store,
            crdt,
            store.clone(),
            Arc::new(crate::rewards::OptRewardIssuance),
            vec![1; 32],
            true,
        )
        .with_current_frame(current.clone())
        .with_frozen_era_recovery(true);
        store.fail_commit_setup(true, false);
        assert!(materializer.frozen_era_skip(frame).is_err());
        assert_eq!(current.materialized(), frame - 1);
        assert_eq!(materializer.last_materialized_frame(), 0);
        store.fail_commit_setup(false, false);
        materializer.frozen_era_skip(frame).unwrap();
        assert_eq!(current.materialized(), frame);
        assert_eq!(materializer.last_materialized_frame(), frame);
    }

    /// A registry refresh that failed at an earlier frame ends at the
    /// boundary pass's refresh.
    #[test]
    fn a_failed_registry_refresh_ends_at_the_boundary_refresh() {
        let db = quil_store::RocksDb::open_in_memory().unwrap().inner();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db));
        let (materializer, registry) = boundary_pass_materializer_over(store.clone());
        let boundary = quil_types::consensus::epoch_start_frame(940);
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install();
        store.fail_snapshot_for_test(true);
        let failed = materializer.refresh_epoch_registry(boundary - 1, &registry, "census");
        assert!(materializer
            .settle_duty(REGISTRY_REFRESH, boundary - 1, failed)
            .unwrap()
            .is_none());
        store.fail_snapshot_for_test(false);
        materializer.boundary_refresh(boundary, &registry).unwrap();
        let failed = logs.lines_with(&format!("{REGISTRY_REFRESH} failed; retrying"));
        assert_eq!(failed.len(), 1, "ONE-LINE: {failed:?}");
        let ended = logs.lines_with(&format!("{REGISTRY_REFRESH} succeeded after failures"));
        assert_eq!(ended.len(), 1, "NO-END: {failed:?}");
    }

    /// A prover root that stays apart from the network's warns once, not at
    /// each frame.
    #[test]
    fn a_prover_root_that_stays_apart_is_one_line() {
        let store = Arc::new(quil_hypergraph::testing::MemStore::new());
        let prover = Arc::new(quil_types::crypto::NoopInclusionProver);
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            prover.clone(),
        ));
        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        let manager = Arc::new(quil_execution::ExecutionEngineManager::new(
            prover,
            stubs.key_manager,
            crdt.clone(),
            stubs.circuit_compiler,
            stubs.clock_store.clone(),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            true,
        ));
        let materializer = FrameMaterializer::new(
            manager,
            Arc::new(quil_execution::prover_registry::SharedProverRegistry::new()),
            stubs.clock_store,
            crdt,
            store,
            Arc::new(crate::rewards::OptRewardIssuance),
            vec![1; 32],
            true,
        );
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install();
        for frame in 1..=5 {
            assert!(!materializer.verify_prover_root(frame, &[1; 32], &[2; 32], &[]));
            assert!(materializer.prover_root_mismatch_detected());
        }
        let warned = logs.lines_with("prover root MISMATCH");
        assert_eq!(warned.len(), 1, "UNBOUNDED-WARN prover root: {warned:?}");
        assert!(materializer.verify_prover_root(6, &[1; 32], &[1; 32], &[]));
        let ended = logs.lines_with("prover root matches the network's again");
        assert_eq!(ended.len(), 1, "ROOT-MISMATCH-END: {ended:?}");
        assert!(ended[0].contains("mismatches=5"), "{ended:?}");
    }

    #[test]
    fn shard_admission_refresh_requires_successful_global_commit() {
        let store = Arc::new(quil_hypergraph::testing::MemStore::new());
        let prover = Arc::new(quil_types::crypto::NoopInclusionProver);
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            prover.clone(),
        ));
        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        let manager = Arc::new(quil_execution::ExecutionEngineManager::new(
            prover,
            stubs.key_manager,
            crdt.clone(),
            stubs.circuit_compiler,
            stubs.clock_store.clone(),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            true,
        ));
        let current = CurrentFrame::new();
        let calls = Arc::new(AtomicU64::new(0));
        let materializer = FrameMaterializer::new(
            manager,
            Arc::new(quil_execution::prover_registry::SharedProverRegistry::new()),
            stubs.clock_store,
            crdt,
            store.clone(),
            Arc::new(crate::rewards::OptRewardIssuance),
            vec![1; 32],
            true,
        )
        .with_current_frame(current.clone())
        .with_shard_admission_refresh({
            let calls = calls.clone();
            let current = current.clone();
            Arc::new(move |_frame| {
                assert_eq!(
                    current.materialized(),
                    0,
                    "admission publishes before progress"
                );
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        });
        let frame = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: 1,
                difficulty: 200000,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(calls.load(Ordering::SeqCst), 1, "startup refresh");
        store.fail_commit_setup(true, false);
        assert!(materializer.materialize(&frame).is_err());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "no publication on commit failure"
        );
        store.fail_commit_setup(false, false);
        materializer.materialize(&frame).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(current.materialized(), 1);
        materializer.materialize(&frame).unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "no second publication on replay"
        );
    }

    #[test]
    fn materializer_registry_refresh_uses_overlay_and_retries_a_failed_epoch() {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = Arc::new(quil_store::RocksClockStore::new(db.inner()));
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let prover = Arc::new(quil_types::crypto::NoopInclusionProver);
        let hg = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            prover.clone(),
        ));
        hg.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        hg.set_unified_tree(true);
        hg.warm_sizes(&[]).unwrap();
        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        let source = quil_execution::ExecutionEngineManager::new(
            prover,
            stubs.key_manager,
            hg.clone(),
            stubs.circuit_compiler,
            clock.clone(),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            true,
        );
        let sequence = db.inner().latest_sequence_number();
        let branch = source
            .capture_execution_branch(quil_execution::ExecutionBranchLimits {
                state: quil_hypergraph::ExecutionForkLimits {
                    overlay: quil_forest::OverlayLimits {
                        max_delta_bytes: 16 << 20,
                        max_delta_entries: 100_000,
                        max_record_bytes: 2 << 20,
                        max_read_bytes: 128 << 20,
                        max_read_operations: 2_000_000,
                        max_cursors: 128,
                    },
                    max_metadata_entries: 10_000,
                    max_metadata_bytes: 4 << 20,
                },
                registry: quil_execution::RegistryLimits {
                    max_vertices: 10_000,
                    max_record_bytes: 2 << 20,
                    max_input_bytes: 16 << 20,
                    max_cache_entries: 100_000,
                    max_cache_bytes: 16 << 20,
                },
                max_summary_rebuilds: 1000,
            })
            .unwrap();
        let manager = branch.manager().clone();
        let hg = manager.crdt();
        let clock = branch.clock_store().clone();
        let store = branch.hypergraph_store().clone();
        let registry = Arc::new(branch.registry().clone());
        let shard = quil_types::store::ShardKey {
            l1: [0; 3],
            l2: [0xff; 32],
        };
        let txn = store.new_transaction(false).unwrap();
        store
            .save_root(
                txn.as_ref(),
                "vertex",
                "adds",
                &shard,
                b"invalid legacy registry blob",
            )
            .unwrap();
        txn.commit().unwrap();
        let materializer = FrameMaterializer::new(
            manager,
            registry.clone(),
            clock.clone(),
            hg.clone(),
            store,
            Arc::new(crate::rewards::OptRewardIssuance),
            vec![1; 32],
            true,
        )
        .with_eviction_registry(registry.clone());
        let frame = |number| quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: number,
                difficulty: 200_000,
                output: vec![number as u8; 516],
                ..Default::default()
            }),
            requests: vec![quil_types::proto::global::MessageBundle::default()],
        };
        materializer.materialize(&frame(1)).unwrap();
        assert_eq!(materializer.last_materialized_frame(), 1);
        assert_eq!(
            materializer.last_eviction_pass_epoch.load(Ordering::SeqCst),
            u64::MAX,
            "failed registry read must not suppress the next refresh in this epoch"
        );
        assert_eq!(registry.distinct_provers(), 0);

        let tree = quil_execution::global_intrinsic::materialize::create_prover_vertex_tree(
            &[0xcd; 57],
            0,
        )
        .unwrap();
        hg.add_vertex(
            &quil_hypergraph::addressing::Location {
                app_address: shard.l2,
                data_address: [7; 32],
            },
            &quil_execution::prover_registry::vertex_tree_to_blob(&tree),
        )
        .unwrap();
        materializer.materialize(&frame(2)).unwrap();
        assert_eq!(materializer.last_materialized_frame(), 2);
        assert_eq!(
            materializer.last_eviction_pass_epoch.load(Ordering::SeqCst),
            quil_types::consensus::epoch_for_frame(2)
        );
        assert!(
            registry.get_prover_info(&[7; 32]).unwrap().is_some(),
            "registry reads the committed branch instead of the empty primary store"
        );
        use quil_types::store::ClockStore;
        for number in [1, 2] {
            assert_eq!(
                clock.get_global_clock_frame_outcomes(number).unwrap().len(),
                1
            );
            assert!(db
                .inner()
                .get(quil_store::encoding::clock_global_frame_outcomes_key(
                    number
                ))
                .unwrap()
                .is_none());
        }
        assert_eq!(db.inner().latest_sequence_number(), sequence);
        drop(branch);
        assert!(clock.new_transaction(false).is_err());
    }

    #[test]
    fn materialize_result_defaults() {
        let r = MaterializeResult {
            processed: 5,
            skipped: 1,
            prover_root_matched: true,
            local_prover_root: vec![0xAA; 64],
            finalized_bundles: Vec::new(),
            skipped_bundles: Vec::new(),
            seat_parts: Vec::new(),
            prover_ops: Default::default(),
            proof_outcomes: None,
            execution: None,
        };
        assert_eq!(r.processed, 5);
        assert_eq!(r.skipped, 1);
        assert!(r.prover_root_matched);
    }

    /// Test verify_prover_root logic using raw atomics (avoids
    /// constructing the full FrameMaterializer with all its deps).
    #[test]
    fn verify_prover_root_empty_passes() {
        let synced = AtomicBool::new(false);
        let verified = AtomicU64::new(0);
        let mismatch = AtomicBool::new(false);

        // Empty expected → pass
        assert!(verify_root_logic(
            1,
            &[],
            &[0xAA; 64],
            &synced,
            &verified,
            &mismatch
        ));
        // Empty local → pass
        assert!(verify_root_logic(
            1,
            &[0xAA; 64],
            &[],
            &synced,
            &verified,
            &mismatch
        ));
        // Neither branch should flag a mismatch on an unverifiable (empty) root.
        assert!(!mismatch.load(Ordering::Relaxed));
    }

    #[test]
    fn verify_prover_root_match() {
        let synced = AtomicBool::new(false);
        let verified = AtomicU64::new(0);
        let mismatch = AtomicBool::new(false);
        let root = vec![0xBBu8; 64];
        assert!(verify_root_logic(
            42, &root, &root, &synced, &verified, &mismatch
        ));
        assert!(synced.load(Ordering::Relaxed));
        assert!(!mismatch.load(Ordering::Relaxed));
        assert_eq!(verified.load(Ordering::Relaxed), 42);
    }

    #[test]
    fn verify_prover_root_mismatch() {
        let synced = AtomicBool::new(true);
        let verified = AtomicU64::new(99);
        let mismatch = AtomicBool::new(false);
        let expected = vec![0xAAu8; 64];
        let local = vec![0xBBu8; 64];
        assert!(!verify_root_logic(
            10, &expected, &local, &synced, &verified, &mismatch
        ));
        assert!(!synced.load(Ordering::Relaxed));
        assert!(
            mismatch.load(Ordering::Relaxed),
            "a mismatch must set the recovery flag"
        );
        assert_eq!(verified.load(Ordering::Relaxed), 0);
    }

    /// The recovery flag must distinguish a FRESH archive (never verified) from a
    /// DIVERGED one (verified, mismatched) — the archive sync loop gates peer
    /// reconciliation on `prover_root_mismatch_detected()`, NOT `!synced`, so a
    /// fresh node (synced=false but mismatch=false) does NOT sync spuriously,
    /// while a diverged node does; a subsequent match clears the flag.
    #[test]
    fn prover_root_mismatch_flag_state_machine() {
        let synced = AtomicBool::new(false);
        let verified = AtomicU64::new(0);
        let mismatch = AtomicBool::new(false);

        // Fresh: no verification has run. Not synced, but NOT a detected
        // mismatch → recovery must not fire.
        assert!(!synced.load(Ordering::Relaxed));
        assert!(
            !mismatch.load(Ordering::Relaxed),
            "fresh node is not a detected mismatch"
        );

        // Divergence detected → flag set.
        let expected = vec![0x11u8; 64];
        let local = vec![0x22u8; 64];
        assert!(!verify_root_logic(
            500, &expected, &local, &synced, &verified, &mismatch
        ));
        assert!(
            mismatch.load(Ordering::Relaxed),
            "divergence sets the recovery flag"
        );

        // Reconcile then match → flag cleared, recovery stops.
        assert!(verify_root_logic(
            501, &expected, &expected, &synced, &verified, &mismatch
        ));
        assert!(
            !mismatch.load(Ordering::Relaxed),
            "a match clears the recovery flag"
        );
        assert!(synced.load(Ordering::Relaxed));
        assert_eq!(verified.load(Ordering::Relaxed), 501);
    }

    #[test]
    fn has_active_coverage_halt_detects_max() {
        let durations: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        assert!(!durations.values().any(|&d| d == u64::MAX));

        let mut durations = std::collections::HashMap::new();
        durations.insert("0102".to_string(), 100u64);
        assert!(!durations.values().any(|&d| d == u64::MAX));

        let mut durations = std::collections::HashMap::new();
        durations.insert("0102".to_string(), u64::MAX);
        assert!(durations.values().any(|&d| d == u64::MAX));
    }

    /// Extracted verify logic for unit testing without full FrameMaterializer.
    fn verify_root_logic(
        frame: u64,
        expected: &[u8],
        local: &[u8],
        synced: &AtomicBool,
        verified_frame: &AtomicU64,
        mismatch: &AtomicBool,
    ) -> bool {
        if expected.is_empty() || local.is_empty() {
            return true;
        }
        if local == expected {
            synced.store(true, Ordering::Relaxed);
            mismatch.store(false, Ordering::Relaxed);
            verified_frame.store(frame, Ordering::Relaxed);
            true
        } else {
            synced.store(false, Ordering::Relaxed);
            mismatch.store(true, Ordering::Relaxed);
            verified_frame.store(0, Ordering::Relaxed);
            false
        }
    }

    // =====================================================================
    // Tier-2 parity fixes
    // =====================================================================

    /// Verifies the bytes the materializer would feed to
    /// `process_message` are canonical-bytes (type prefix `0x0312`),
    /// NOT prost protobuf wire bytes. The two encodings diverge at the
    /// first byte: prost starts with a varint field tag, canonical
    /// starts with the big-endian `0x00 0x00 0x03 0x12` type prefix.
    #[test]
    fn materializer_feeds_canonical_bytes_to_engine() {
        use crate::consensus_wire::proto_message_bundle_to_canonical_bytes;
        use quil_execution::message_envelope::{CanonicalMessageBundle, TYPE_MESSAGE_BUNDLE};
        use quil_types::proto::global as pb;

        // Build a proto bundle with one ProverPause request — chosen
        // because its proto→canonical converter is wired.
        let pb_pause = pb::ProverPause {
            filter: vec![0xAAu8; 32],
            frame_number: 42,
            public_key_signature_bls48581: Some(
                quil_types::proto::keys::Bls48581AddressedSignature {
                    signature: vec![0xBBu8; 74],
                    address: vec![0xCCu8; 32],
                },
            ),
        };
        let proto_bundle = pb::MessageBundle {
            requests: vec![pb::MessageRequest {
                timestamp: 0,
                request: Some(pb::message_request::Request::Pause(pb_pause)),
            }],
            timestamp: 1234567890,
        };

        let canonical = proto_message_bundle_to_canonical_bytes(&proto_bundle).unwrap();

        // Canonical bytes start with 0x00 0x00 0x03 0x12 (TYPE_MESSAGE_BUNDLE).
        assert_eq!(&canonical[..4], &TYPE_MESSAGE_BUNDLE.to_be_bytes());

        // Round-trip: decoding the canonical bytes recovers the bundle.
        let decoded = CanonicalMessageBundle::from_canonical_bytes(&canonical).unwrap();
        assert_eq!(decoded.requests.len(), 1);
        assert_eq!(decoded.timestamp, 1234567890);

        // And the encoding is materially different from prost: the prost
        // encoding of an empty MessageBundle is just a few bytes of varint
        // fields and starts with a different leading byte.
        use prost::Message;
        let prost_bytes = proto_bundle.encode_to_vec();
        assert_ne!(
            &canonical[..4],
            &prost_bytes.get(..4).unwrap_or(&[]).to_vec()[..]
        );
    }

    /// Verify that the integral per-cost price covers the baseline without
    /// charging an unnecessary additional whole unit; zero cost remains free.
    /// Exercise the same checked pricing helper used by materialization.
    #[test]
    fn materializer_uses_baseline_fee_per_message() {
        use crate::rewards::{get_baseline_fee, QUIL_TOKEN_UNITS};
        use num_bigint::BigInt;
        use num_traits::Zero;

        // Case 1: cost_basis = 0 → fee = 0 (matches Go short-circuit)
        let cost_basis_zero = BigInt::zero();
        let fee_zero = crate::rewards::fee_multiplier_for_cost(
            quil_execution::pricing::MAINNET_NETWORK,
            50_000,
            0,
            &cost_basis_zero,
            1,
        )
        .unwrap();
        assert!(fee_zero.is_zero());

        // Case 2: cost_basis = 1024, difficulty = 50000, world = 1<<30
        // This fixture requires rounding up the per-unit price.
        let difficulty = 50_000u64;
        let world_size = 1u64 << 30;
        let cost_u64 = 1024u64;
        let cost_basis = BigInt::from(cost_u64);
        let baseline = get_baseline_fee(difficulty, world_size, cost_u64, QUIL_TOKEN_UNITS);
        let expected_fee = crate::rewards::fee_multiplier_for_cost(
            quil_execution::pricing::MAINNET_NETWORK,
            difficulty,
            world_size,
            &cost_basis,
            1,
        )
        .unwrap();
        assert_eq!(expected_fee, BigInt::from(14));
        assert!(&expected_fee * &cost_basis >= baseline);
        assert!((&expected_fee - BigInt::from(1)) * &cost_basis < baseline);

        // The fee must be at least 1 — get_baseline_fee guarantees
        // result >= total_added (here 1024), divided by cost_basis (1024)
        // gives at least 1.
        assert!(
            expected_fee >= BigInt::from(1u64),
            "expected fee >= 1, got {}",
            expected_fee,
        );
        // And it must not equal the "wrong" placeholder value of 1
        // unless the formula coincidentally produces 1. For this
        // input, it should be strictly greater than 1.
        // (POMW basis at world=1GB, difficulty=50000 yields a non-trivial fee.)
        assert!(
            expected_fee > BigInt::from(0u64),
            "fee must be positive for non-zero cost basis"
        );

        // Sanity: QUIL_TOKEN_UNITS matches Go's 8_000_000_000.
        assert_eq!(QUIL_TOKEN_UNITS, 8_000_000_000u64);
    }

    /// A materializer over an in-memory store with a prover registry for its
    /// epoch boundary pass, and the store, for failure injection.
    fn boundary_pass_materializer() -> (FrameMaterializer, Arc<quil_hypergraph::testing::MemStore>)
    {
        let store = Arc::new(quil_hypergraph::testing::MemStore::new());
        let (materializer, _) = boundary_pass_materializer_over(store.clone());
        (materializer, store)
    }

    /// An archive's materializer over `store`, and the registry its epoch
    /// boundary pass reads.
    pub(super) fn boundary_pass_materializer_over(
        store: Arc<dyn HypergraphStore>,
    ) -> (FrameMaterializer, Arc<ConcreteProverRegistry>) {
        let prover = Arc::new(quil_types::crypto::NoopInclusionProver);
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            store.clone(),
            prover.clone(),
        ));
        let stubs = quil_execution::testing::NoopExecutionCrypto::new();
        let manager = Arc::new(quil_execution::ExecutionEngineManager::new(
            prover,
            stubs.key_manager,
            crdt.clone(),
            stubs.circuit_compiler,
            stubs.clock_store.clone(),
            Arc::new(quil_execution::testing::NoopHypergraphConfigResolver),
            true,
        ));
        let registry = Arc::new(ConcreteProverRegistry::new());
        let materializer = FrameMaterializer::new(
            manager,
            registry.clone(),
            stubs.clock_store,
            crdt,
            store,
            Arc::new(crate::rewards::OptRewardIssuance),
            vec![1; 32],
            true,
        )
        .with_eviction_registry(registry.clone());
        (materializer, registry)
    }

    /// The boundary pass marker's stage bits for `epoch`, as committed to
    /// `materializer`'s CRDT.
    fn boundary_stages(materializer: &FrameMaterializer, epoch: u64) -> u8 {
        let state =
            quil_execution::hypergraph_state::HypergraphState::new(materializer.hypergraph.clone());
        quil_execution::prover_registry::boundary_pass_stages(&state, epoch).unwrap()
    }

    /// A boundary stage is recorded done even when it decides nothing, so a
    /// restart never decides it again on later state; a recorded eviction
    /// stage implies the penalty stage that runs before it; and a stage the
    /// committed state itself refuses, alike on every node, is recorded done
    /// with nothing applied at once, instead of holding the frame.
    #[test]
    fn boundary_stages_are_recorded_done_when_empty_or_refused() {
        use quil_execution::prover_registry::{
            BOUNDARY_PASS_EVICTIONS, BOUNDARY_PASS_PENALTIES, BOUNDARY_PASS_PENALTIES_REFUSED,
        };
        use quil_types::consensus::epoch_start_frame;
        let (materializer, _store) = boundary_pass_materializer();
        let mut decisions = 0u32;
        let empty: Vec<u8> = materializer
            .boundary_stage(
                epoch_start_frame(940),
                BOUNDARY_PASS_PENALTIES,
                "test",
                |_| {
                    decisions += 1;
                    Ok(Vec::new())
                },
            )
            .unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            boundary_stages(&materializer, 940),
            BOUNDARY_PASS_PENALTIES,
            "DIVERGES: a stage that decided nothing left no record; a restart decides it again"
        );
        let again: Vec<u8> = materializer
            .boundary_stage(
                epoch_start_frame(940),
                BOUNDARY_PASS_PENALTIES,
                "test",
                |_| {
                    decisions += 1;
                    Ok(vec![1])
                },
            )
            .unwrap();
        assert!(
            again.is_empty(),
            "DIVERGES: a stage recorded done when empty or refused was offered again"
        );
        assert_eq!(decisions, 1, "DIVERGES: a recorded stage ran again");

        let _: Vec<u8> = materializer
            .boundary_stage(
                epoch_start_frame(941),
                BOUNDARY_PASS_EVICTIONS,
                "test",
                |_| Ok(Vec::new()),
            )
            .unwrap();
        let mut after_evictions = false;
        let _: Vec<u8> = materializer
            .boundary_stage(
                epoch_start_frame(941),
                BOUNDARY_PASS_PENALTIES,
                "test",
                |_| {
                    after_evictions = true;
                    Ok(Vec::new())
                },
            )
            .unwrap();
        assert!(
            !after_evictions,
            "DIVERGES: the penalty stage ran after the eviction stage it precedes had landed"
        );

        let mut tries = 0u32;
        let refused: Vec<u8> = materializer
            .boundary_stage(
                epoch_start_frame(942),
                BOUNDARY_PASS_PENALTIES,
                "test",
                |_| {
                    tries += 1;
                    Err(QuilError::StateRefused("injected refusal".into()))
                },
            )
            .expect("DIVERGES: a stage the committed state refuses held its frame");
        assert!(refused.is_empty());
        assert_eq!(tries, 1, "a refusal of the state is not tried again");
        assert_eq!(
            boundary_stages(&materializer, 942),
            BOUNDARY_PASS_PENALTIES | BOUNDARY_PASS_PENALTIES_REFUSED
        );
        assert_eq!(
            materializer.held_boundary_frame.load(Ordering::SeqCst),
            u64::MAX,
            "nothing held"
        );
    }

    /// A local fault at a boundary pass step is tried again on the same
    /// state, and a fault that clears within the tries lets the frame go on;
    /// one that outlasts them fails the frame and holds it for its in-place
    /// retry.
    #[test]
    fn a_local_fault_at_the_boundary_pass_is_retried_then_held() {
        let (materializer, _store) = boundary_pass_materializer();
        let frame = quil_types::consensus::epoch_start_frame(940);
        let mut tries = 0u32;
        let cleared = materializer.boundary_attempts(frame, "test", || {
            tries += 1;
            if tries < BOUNDARY_PASS_ATTEMPTS {
                Err(QuilError::Store("injected local fault".into()))
            } else {
                Ok(tries)
            }
        });
        assert_eq!(cleared.unwrap(), BOUNDARY_PASS_ATTEMPTS);
        assert_eq!(
            materializer.held_boundary_frame.load(Ordering::SeqCst),
            u64::MAX
        );
        let mut tries = 0u32;
        let held = materializer.boundary_attempts(frame, "test", || -> Result<()> {
            tries += 1;
            Err(QuilError::Store("injected local fault".into()))
        });
        assert!(held.is_err());
        assert_eq!(tries, BOUNDARY_PASS_ATTEMPTS);
        assert_eq!(
            materializer.held_boundary_frame.load(Ordering::SeqCst),
            frame,
            "DIVERGES: a held frame was not recorded for its in-place retry"
        );
    }

    /// A boundary stage's flush that fails is returned, never swallowed: the
    /// frame must not complete, clearing its unfinished-execution marker,
    /// while the pass exists only in memory. A stage whose flush fails holds
    /// its frame with its writes staged here, and once its wait passed the
    /// in-place retry asks for the restart that recovers them.
    #[test]
    fn a_failed_boundary_flush_fails_its_frame() {
        use quil_execution::prover_registry::{
            note_boundary_pass, open_boundary_pass, BOUNDARY_PASS_PENALTIES,
        };
        let (materializer, store) = boundary_pass_materializer();
        let frame = quil_types::consensus::epoch_start_frame(940);
        let state =
            quil_execution::hypergraph_state::HypergraphState::new(materializer.hypergraph.clone());
        note_boundary_pass(&state, 940, BOUNDARY_PASS_PENALTIES).unwrap();
        state.commit().unwrap();
        store.fail_commit_setup(true, false);
        assert!(
            materializer.flush_boundary_pass(frame).is_err(),
            "DIVERGES: a failed flush of the boundary pass was swallowed"
        );
        store.fail_commit_setup(false, false);
        materializer.flush_boundary_pass(frame).unwrap();

        let frame = quil_types::consensus::epoch_start_frame(941);
        let state =
            quil_execution::hypergraph_state::HypergraphState::new(materializer.hypergraph.clone());
        open_boundary_pass(&state, 941);
        state.commit().unwrap();
        store.fail_commit_setup(true, false);
        let staged =
            materializer.boundary_stage(frame, BOUNDARY_PASS_PENALTIES, "test", |_| Ok(vec![1u8]));
        assert!(
            staged.is_err(),
            "DIVERGES: a boundary stage completed while its flush failed: {staged:?}"
        );
        assert_eq!(materializer.boundary_held_frame(), Some(frame));
        assert!(materializer.hypergraph.has_staged_mutations());
        let HeldBoundary::Retry(wait) = materializer.retry_held_boundary_pass() else {
            panic!("a held frame waits before its first retry");
        };
        std::thread::sleep(wait);
        assert_eq!(
            materializer.retry_held_boundary_pass(),
            HeldBoundary::Restart,
            "only a restart recovers the stage's own staged writes"
        );
        store.fail_commit_setup(false, false);
    }

    /// A store fault inside a boundary stage's decision (here the flat-store
    /// read of a departing allocation the CRDT lacks) is a local fault,
    /// whatever error kind carries it: the stage holds its frame with
    /// nothing recorded, and never records a refusal that the nodes whose
    /// store reads succeed do not record. Once the fault clears, the stage
    /// decides and charges as on every node.
    #[test]
    fn a_store_fault_inside_a_boundary_decision_holds_its_frame() {
        use quil_execution::global_intrinsic::materialize::{
            create_allocation_vertex_tree, create_prover_vertex_tree,
        };
        use quil_execution::global_schema::write_field;
        use quil_execution::prover_registry::{vertex_tree_to_blob, BOUNDARY_PASS_PENALTIES};
        use quil_types::consensus::epoch_start_frame;
        let epoch = 940u64;
        let boundary = epoch_start_frame(epoch);
        let (materializer, _store) = boundary_pass_materializer();
        // Prover 0x57 (seniority 10_000), whose confirmed leave departs at
        // the boundary, in the flat keyspace only.
        let filter = vec![0x35u8; 64];
        let paddr = [0x57u8; 32];
        let mut prover = create_prover_vertex_tree(&[0xCDu8; 57], 0).unwrap();
        write_field(&mut prover, "prover:Prover", "Status", &[1]).unwrap();
        write_field(
            &mut prover,
            "prover:Prover",
            "Seniority",
            &10_000u64.to_be_bytes(),
        )
        .unwrap();
        let cls = "allocation:ProverAllocation";
        let mut alloc = create_allocation_vertex_tree(&paddr, &filter, 0).unwrap();
        write_field(&mut alloc, cls, "Status", &[3]).unwrap();
        let leave = epoch_start_frame(epoch - 2) + 10;
        let confirm = epoch_start_frame(epoch - 1) + 5;
        write_field(&mut alloc, cls, "LeaveFrameNumber", &leave.to_be_bytes()).unwrap();
        write_field(
            &mut alloc,
            cls,
            "LeaveConfirmFrameNumber",
            &confirm.to_be_bytes(),
        )
        .unwrap();
        write_field(&mut alloc, cls, "Epoch", &(epoch - 2).to_be_bytes()).unwrap();
        let shard = quil_types::store::ShardKey {
            l1: [0; 3],
            l2: [0xFF; 32],
        };
        // The registry reads both from a store of its own; the decision reads
        // them from `flat`, whose reads fail on demand.
        let rocks = quil_store::RocksDb::open_in_memory().unwrap();
        let registry_store = quil_store::RocksHypergraphStore::new(rocks.inner());
        let flat = quil_hypergraph::testing::MemStore::new();
        let registry_txn = registry_store.new_transaction(false).unwrap();
        let flat_txn = flat.new_transaction(false).unwrap();
        for (addr, blob) in [
            (paddr, vertex_tree_to_blob(&prover)),
            ([0xA7u8; 32], vertex_tree_to_blob(&alloc)),
        ] {
            let mut vk = vec![0xFFu8; 32];
            vk.extend_from_slice(&addr);
            registry_store
                .save_vertex_underlying_txn(
                    registry_txn.as_ref(),
                    "vertex",
                    "adds",
                    &shard,
                    &vk,
                    &blob,
                )
                .unwrap();
            flat.save_vertex_underlying(flat_txn.as_ref(), "vertex", "adds", &shard, &vk, &blob)
                .unwrap();
        }
        registry_txn.commit().unwrap();
        flat_txn.commit().unwrap();
        let registry = quil_execution::prover_registry::SharedProverRegistry::new();
        registry.refresh_from_store(&registry_store).unwrap();
        let stage = || {
            materializer.boundary_stage(
                boundary,
                BOUNDARY_PASS_PENALTIES,
                "seniority penalties",
                |state| {
                    registry.decide_seniority_penalties(
                        boundary,
                        state,
                        Some(&flat as &dyn HypergraphStore),
                    )
                },
            )
        };
        quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(epoch));
        flat.fail_vertex_reads(Some("adds"));
        let held = stage();
        flat.fail_vertex_reads(None);
        let recorded = boundary_stages(&materializer, epoch);
        let retried = stage();
        quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
        if let Ok(pass) = held {
            panic!(
                "DIVERGES: a store fault inside the boundary decision was recorded as the state's refusal: {pass:?}"
            );
        }
        assert_eq!(
            recorded, 0,
            "DIVERGES: a stage held by a store fault was recorded"
        );
        assert_eq!(materializer.boundary_held_frame(), Some(boundary));
        let pass = retried.expect("the stage runs once its fault cleared");
        assert_eq!(
            (pass.departures.len(), pass.penalties.len()),
            (1, 1),
            "the decision reads the departing allocation from the flat store"
        );
        assert_eq!(
            boundary_stages(&materializer, epoch),
            BOUNDARY_PASS_PENALTIES
        );
    }

    /// A frame held at its epoch boundary pass inside its own execution
    /// keeps the bundles that execution consumed, and its in-place recovery
    /// hands them back, so the caller takes them out of the mempool as for a
    /// frame that completed. No retry runs before its wait has passed,
    /// however often one is asked for. (This store keeps no execution
    /// checkpoint, so the recovery has nothing to run again.)
    #[test]
    fn a_held_boundary_frame_waits_out_its_backoff_and_hands_back_its_bundles() {
        let (materializer, _store) = boundary_pass_materializer();
        let epoch = 940u64;
        let boundary = quil_types::consensus::epoch_start_frame(epoch);
        let bundle = quil_types::proto::global::MessageBundle::default();
        let consumed = crate::consensus_wire::proto_message_bundle_to_canonical_bytes_at(
            &bundle,
            Some(boundary),
        )
        .unwrap();
        let frame = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: boundary,
                difficulty: 200_000,
                ..Default::default()
            }),
            requests: vec![bundle],
        };
        materializer.seed_cursor(boundary - 1);
        // The registry refresh that opens the pass cannot read this store,
        // which takes no snapshots: a local fault that lasts.
        quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(epoch));
        let executed = materializer.materialize(&frame);
        quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
        assert!(
            executed.is_err(),
            "SETUP: the boundary pass must hold its frame"
        );
        assert_eq!(
            materializer.boundary_held_frame(),
            Some(boundary),
            "SETUP: held"
        );
        let early = materializer.retry_held_boundary_pass();
        let HeldBoundary::Retry(wait) = early else {
            panic!("BACKOFF_IGNORED: a held frame was retried before its wait passed: {early:?}");
        };
        assert!(wait <= BOUNDARY_PASS_HOLD_FIRST_WAIT);
        std::thread::sleep(wait);
        let recovered = match materializer.retry_held_boundary_pass() {
            HeldBoundary::Recovered(recovered) => recovered,
            other => panic!("the held frame recovers once its wait passed: {other:?}"),
        };
        let mut handed = recovered.finalized_bundles.clone();
        handed.extend(recovered.skipped_bundles.iter().cloned());
        assert_eq!(recovered.frame, boundary);
        assert_eq!(
            handed,
            vec![consumed],
            "BUNDLES_LOST: the held frame's consumed bundles were not handed back"
        );
        assert_eq!(materializer.boundary_held_frame(), None);
    }

    /// A prover-tree reconcile adopts nothing while a frame is held at its
    /// epoch boundary pass in this process: neither the cursor nor the
    /// root moves past it. Once the hold ends, the next reconcile adopts its
    /// head. (This store keeps no execution checkpoint, so only the
    /// process's own hold names the frame.)
    #[test]
    fn a_reconcile_adopts_nothing_while_a_boundary_frame_is_held() {
        let (materializer, store) = boundary_pass_materializer();
        let epoch = 940u64;
        let boundary = quil_types::consensus::epoch_start_frame(epoch);
        let frame = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: boundary,
                difficulty: 200_000,
                ..Default::default()
            }),
            requests: Vec::new(),
        };
        let cursor = || {
            let txn = store.new_transaction(false).unwrap();
            let cursor = txn
                .get(&quil_store::encoding::global_materialized_cursor_key())
                .unwrap();
            txn.abort().unwrap();
            cursor
        };
        materializer.seed_cursor(boundary - 1);
        quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(epoch));
        let executed = materializer.materialize(&frame);
        quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
        assert!(
            executed.is_err(),
            "SETUP: the boundary pass must hold its frame"
        );
        assert_eq!(
            materializer.boundary_held_frame(),
            Some(boundary),
            "SETUP: held"
        );
        let (durable, in_memory) = (cursor(), materializer.last_materialized_frame());
        let head = boundary + 5;
        let adopted = materializer.adopt_reconciled_head(head, [&[]; 4]).unwrap();
        assert_eq!(
            (adopted, cursor(), materializer.last_materialized_frame()),
            (ReconciledHead::Held(boundary), durable, in_memory),
            "PAST_HOLD: a reconcile moved the cursor past the frame held at its boundary pass"
        );
        let HeldBoundary::Retry(wait) = materializer.retry_held_boundary_pass() else {
            panic!("SETUP: a held frame waits before its first retry");
        };
        std::thread::sleep(wait);
        assert!(matches!(
            materializer.retry_held_boundary_pass(),
            HeldBoundary::Recovered(_)
        ));
        let adopted = materializer.adopt_reconciled_head(head, [&[]; 4]).unwrap();
        assert!(
            matches!(adopted, ReconciledHead::Adopted { to, .. } if to == head),
            "NO_RESUME: the reconcile after the hold did not adopt its head: {adopted:?}"
        );
        assert_eq!(cursor(), Some(head.to_be_bytes().to_vec()));
        assert_eq!(materializer.last_materialized_frame(), head);
    }

    /// A hold keeps the seat parts its frame applied, for the mempool to
    /// learn once the frame recovered.
    #[test]
    fn a_held_boundary_frame_hands_back_the_seat_parts_it_applied() {
        use quil_types::execution::{SeatPartChange, SeatPartKind};
        let (materializer, _store) = boundary_pass_materializer();
        let boundary = quil_types::consensus::epoch_start_frame(940);
        let parts = vec![SeatPartChange {
            member: [7; 32],
            shard: vec![1; 35],
            kind: SeatPartKind::Sealed,
            epoch: 940,
            frame: boundary,
        }];
        let held = materializer.boundary_attempts(boundary, "test", || -> Result<()> {
            Err(QuilError::Store("injected local fault".into()))
        });
        assert!(materializer
            .keep_held_bundles(boundary, held, &[], &[], &parts)
            .is_err());
        std::thread::sleep(BOUNDARY_PASS_HOLD_FIRST_WAIT);
        let HeldBoundary::Recovered(recovered) = materializer.retry_held_boundary_pass() else {
            panic!("the held frame recovers once its wait passed");
        };
        assert_eq!(
            recovered.seat_parts, parts,
            "SEATS_LOST: the held frame's applied seat parts were not handed back"
        );
    }

    /// A stage the committed state itself refuses through one of the pass's
    /// named refusals is recorded refused, with nothing applied, and its
    /// frame goes on: every node holding that state computes the same. Here
    /// a departing allocation, or its prover, holds keys under the field the
    /// pass writes there, so the field cannot be written.
    #[test]
    fn a_field_the_pass_cannot_write_is_recorded_refused_and_the_frame_goes_on() {
        use quil_execution::global_intrinsic::materialize::{
            create_allocation_vertex_tree, create_prover_vertex_tree,
        };
        use quil_execution::global_schema::{field_key, write_field};
        use quil_execution::prover_registry::{
            vertex_tree_to_blob, BOUNDARY_PASS_PENALTIES, BOUNDARY_PASS_PENALTIES_REFUSED,
        };
        use quil_types::consensus::epoch_start_frame;
        let epoch = 940u64;
        let boundary = epoch_start_frame(epoch);
        let cls = "allocation:ProverAllocation";
        // Two keys one byte longer than the field's own and under it: the
        // field's key ends inside the prefix of the branch they share.
        let unwritable = |tree: &mut quil_tries::VectorCommitmentTree, class: &str, field: &str| {
            let key = field_key(class, field).unwrap();
            for tail in [0x00u8, 0x04] {
                let mut under = key.clone();
                under.push(tail);
                tree.insert(&under, &[1], &[], &num_bigint::BigInt::from(1u64))
                    .unwrap();
            }
        };
        for damaged in ["allocation", "prover"] {
            let (materializer, _store) = boundary_pass_materializer();
            // Prover 0x57, whose confirmed leave departs at the boundary.
            let filter = vec![0x35u8; 64];
            let paddr = [0x57u8; 32];
            let mut prover = create_prover_vertex_tree(&[0xCDu8; 57], 0).unwrap();
            write_field(&mut prover, "prover:Prover", "Status", &[1]).unwrap();
            write_field(
                &mut prover,
                "prover:Prover",
                "Seniority",
                &10_000u64.to_be_bytes(),
            )
            .unwrap();
            let mut alloc = create_allocation_vertex_tree(&paddr, &filter, 0).unwrap();
            write_field(&mut alloc, cls, "Status", &[3]).unwrap();
            let leave = epoch_start_frame(epoch - 2) + 10;
            let confirm = epoch_start_frame(epoch - 1) + 5;
            write_field(&mut alloc, cls, "LeaveFrameNumber", &leave.to_be_bytes()).unwrap();
            write_field(
                &mut alloc,
                cls,
                "LeaveConfirmFrameNumber",
                &confirm.to_be_bytes(),
            )
            .unwrap();
            write_field(&mut alloc, cls, "Epoch", &(epoch - 2).to_be_bytes()).unwrap();
            if damaged == "prover" {
                unwritable(&mut prover, "prover:Prover", "Seniority");
            } else {
                unwritable(&mut alloc, cls, "LeavePenaltyFrameNumber");
            }
            let shard = quil_types::store::ShardKey {
                l1: [0; 3],
                l2: [0xFF; 32],
            };
            let rocks = quil_store::RocksDb::open_in_memory().unwrap();
            let store = quil_store::RocksHypergraphStore::new(rocks.inner());
            let txn = store.new_transaction(false).unwrap();
            for (addr, blob) in [
                (paddr, vertex_tree_to_blob(&prover)),
                ([0xA7u8; 32], vertex_tree_to_blob(&alloc)),
            ] {
                let mut vk = vec![0xFFu8; 32];
                vk.extend_from_slice(&addr);
                store
                    .save_vertex_underlying_txn(txn.as_ref(), "vertex", "adds", &shard, &vk, &blob)
                    .unwrap();
            }
            txn.commit().unwrap();
            let registry = quil_execution::prover_registry::SharedProverRegistry::new();
            registry.refresh_from_store(&store).unwrap();
            quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(Some(
                epoch,
            ));
            let pass = materializer.boundary_stage(
                boundary,
                BOUNDARY_PASS_PENALTIES,
                "seniority penalties",
                |state| {
                    registry.decide_seniority_penalties(
                        boundary,
                        state,
                        Some(&store as &dyn HypergraphStore),
                    )
                },
            );
            quil_types::consensus::set_seniority_penalty_and_succession_epoch_for_thread(None);
            let pass = pass.unwrap_or_else(|error| {
                panic!("DIVERGES: a named refusal (the {damaged} vertex) held its frame: {error}")
            });
            assert!(pass.is_empty(), "nothing applied");
            assert_eq!(
                boundary_stages(&materializer, epoch),
                BOUNDARY_PASS_PENALTIES | BOUNDARY_PASS_PENALTIES_REFUSED,
                "the refusal is recorded (the {damaged} vertex)"
            );
            assert_eq!(
                materializer.boundary_held_frame(),
                None,
                "the frame goes on"
            );
        }
    }

    /// An eviction stage try that fails once it decided (its commit, here)
    /// is tried again on the same boundary state, and the retry kicks what
    /// an uninterrupted node kicks: the kicks reach the registry cache only
    /// once the stage landed, never from a try. Were a try to take its kicks
    /// into the cache, the retry would select the rest and land another set.
    #[test]
    fn a_retried_eviction_stage_kicks_what_an_uninterrupted_one_kicks() {
        use quil_execution::global_intrinsic::materialize::{
            create_allocation_vertex_tree, create_prover_vertex_tree, STATUS_KICKED,
        };
        use quil_execution::global_schema::{read_field, write_field};
        use quil_execution::prover_registry::{
            rebuild_vertex_tree_from_blob, vertex_tree_to_blob, BOUNDARY_PASS_EVICTIONS,
        };
        let frame = quil_types::consensus::EVICTION_INACTIVITY_START_FRAME + 900;
        let epoch = quil_types::consensus::epoch_for_frame(frame);
        let grace = 500u64;
        let cls = "allocation:ProverAllocation";
        let address = |tag: u8, hi: u8, lo: u8| {
            let mut address = [tag; 32];
            address[30] = hi;
            address[31] = lo;
            address
        };
        // 20 provers whose allocations on two filters are stale, and 40
        // fresh members of both: 40 candidates, of which the per-pass cap
        // kicks 25.
        let filters = [vec![0x61u8; 64], vec![0x62u8; 64]];
        let mut vertices: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        let mut stale: Vec<[u8; 32]> = Vec::new();
        for (tag, count, last_active) in [(0x11u8, 20u8, 100u64), (0x5A, 40, frame)] {
            for i in 0..count {
                let paddr = address(tag, 0, i);
                let mut prover = create_prover_vertex_tree(&[0xCDu8; 57], 0).unwrap();
                write_field(&mut prover, "prover:Prover", "Status", &[1]).unwrap();
                write_field(
                    &mut prover,
                    "prover:Prover",
                    "KickFrameNumber",
                    &0u64.to_be_bytes(),
                )
                .unwrap();
                vertices.push((paddr, vertex_tree_to_blob(&prover)));
                for (k, filter) in (1u8..).zip(&filters) {
                    let aaddr = address(tag, k, i);
                    let mut alloc = create_allocation_vertex_tree(&paddr, filter, 0).unwrap();
                    write_field(&mut alloc, cls, "Status", &[1]).unwrap();
                    write_field(
                        &mut alloc,
                        cls,
                        "LastActiveFrameNumber",
                        &last_active.to_be_bytes(),
                    )
                    .unwrap();
                    write_field(&mut alloc, cls, "Epoch", &epoch.to_be_bytes()).unwrap();
                    vertices.push((aaddr, vertex_tree_to_blob(&alloc)));
                    if tag == 0x11 {
                        stale.push(aaddr);
                    }
                }
            }
        }
        let shard = quil_types::store::ShardKey {
            l1: [0; 3],
            l2: [0xFF; 32],
        };
        // A node: its materializer and the registry its eviction stage
        // decides on, refreshed from a store of its own; the stage reads the
        // vertices from the materializer's store.
        let node = || {
            let (mut materializer, store) = boundary_pass_materializer();
            materializer.eviction_grace_frames = grace;
            let rocks = quil_store::RocksDb::open_in_memory().unwrap();
            let registry_store = quil_store::RocksHypergraphStore::new(rocks.inner());
            let registry_txn = registry_store.new_transaction(false).unwrap();
            let flat_txn = store.new_transaction(false).unwrap();
            for (addr, blob) in &vertices {
                let mut vk = vec![0xFFu8; 32];
                vk.extend_from_slice(addr);
                registry_store
                    .save_vertex_underlying_txn(
                        registry_txn.as_ref(),
                        "vertex",
                        "adds",
                        &shard,
                        &vk,
                        blob,
                    )
                    .unwrap();
                store
                    .save_vertex_underlying(flat_txn.as_ref(), "vertex", "adds", &shard, &vk, blob)
                    .unwrap();
            }
            registry_txn.commit().unwrap();
            flat_txn.commit().unwrap();
            let registry = materializer.eviction_registry.clone().unwrap();
            registry.refresh_from_store(&registry_store).unwrap();
            (materializer, registry)
        };
        let candidates = move |registry: &Arc<ConcreteProverRegistry>| {
            registry
                .find_eviction_candidates(frame, grace, &std::collections::HashMap::new())
                .len()
        };
        // The stale allocations the committed state holds kicked.
        let kicked = |materializer: &FrameMaterializer| {
            let state = quil_execution::hypergraph_state::HypergraphState::new(
                materializer.hypergraph.clone(),
            );
            let va_disc = quil_execution::hypergraph_state::vertex_adds_discriminator().unwrap();
            stale
                .iter()
                .filter(|addr| {
                    state
                        .get(&quil_execution::domains::GLOBAL, &addr[..], &va_disc)
                        .unwrap()
                        .and_then(|blob| {
                            read_field(&rebuild_vertex_tree_from_blob(&blob), cls, "Status")
                        })
                        .is_some_and(|status| status == [STATUS_KICKED])
                })
                .copied()
                .collect::<Vec<_>>()
        };

        // The refresh after the stage cannot read these stores (they take no
        // snapshots), so each node holds its frame there; the stage and its
        // note in the cache came before it.
        let (uninterrupted, registry) = node();
        assert_eq!(candidates(&registry), 40, "SETUP: 40 candidates");
        let _ = uninterrupted.evict_at_epoch_boundary(frame, &registry);
        let expected = kicked(&uninterrupted);
        assert_eq!(expected.len(), 25, "SETUP: the cap kicks 25");

        let (materializer, registry) = node();
        // At each try's commit, the candidates the cache still lists; the
        // first try's commit fails.
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let fault: StageCommitFault = {
            let (registry, seen) = (registry.clone(), seen.clone());
            Box::new(move || {
                seen.borrow_mut().push(candidates(&registry));
                if seen.borrow().len() == 1 {
                    return Err(QuilError::Store("injected boundary commit fault".into()));
                }
                Ok(())
            })
        };
        set_stage_commit_fault(Some(fault));
        let _ = materializer.evict_at_epoch_boundary(frame, &registry);
        set_stage_commit_fault(None);
        assert_eq!(
            kicked(&materializer),
            expected,
            "DIVERGES: a retried eviction stage kicked another set than an uninterrupted one"
        );
        assert_eq!(
            *seen.borrow(),
            vec![40, 40],
            "DIVERGES: an eviction try took its kicks into the registry cache before its stage landed"
        );
        assert_ne!(
            boundary_stages(&materializer, epoch) & BOUNDARY_PASS_EVICTIONS,
            0
        );
        assert_eq!(
            candidates(&registry),
            15,
            "the kicks reach the registry cache once the stage landed"
        );
    }
}
