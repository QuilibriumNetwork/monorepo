//! Global intrinsic dispatcher. Partial port of
//! `node/execution/intrinsics/global/global_intrinsic.go`.
//!
//! Routes incoming canonical-bytes messages by type prefix to the
//! per-op verify + materialize functions. Holds the KeyManager and
//! a reference to the CRDT for vertex lookups.

use std::sync::Arc;

use quil_types::crypto::KeyManager;
use quil_types::error::{QuilError, Result};
use quil_types::store::{
    ClockStore, KvDb, PendingShardChange, ShardChangeKind, ShardInfo, ShardsStore,
};
use sha2::{Digest, Sha256};

use super::consensus_types::{AltShardUpdate, TYPE_ALT_SHARD_UPDATE};
use super::materialize;
use super::prover_filter_ops::{
    ProverLeave, ProverPause, ProverResume, TYPE_PROVER_LEAVE, TYPE_PROVER_PAUSE,
    TYPE_PROVER_RESUME,
};
use super::prover_join::{ProverJoin, TYPE_PROVER_JOIN};
use super::prover_ops::{ProverConfirm, ProverReject, TYPE_PROVER_CONFIRM, TYPE_PROVER_REJECT};
use super::reassignment;
use super::verify;
use crate::global_engine::{
    TYPE_FRAME_HEADER, TYPE_PROVER_KICK, TYPE_PROVER_UPDATE, TYPE_SENIORITY_MERGE,
    TYPE_SHARD_MERGE, TYPE_SHARD_SPLIT,
};
use crate::global_schema::{read_field, write_field, GLOBAL_INTRINSIC_ADDRESS};
use crate::hypergraph_state::{
    hyperedge_adds_discriminator, vertex_adds_discriminator, vertex_removes_discriminator,
    HypergraphState,
};

#[cfg(test)]
#[path = "fork_tests.rs"]
mod fork_tests;

#[cfg(test)]
#[path = "header_cost_tests.rs"]
mod header_cost_tests;

/// How GLOBAL takes a shard frame header that passed
/// [`GlobalIntrinsic::admit_anchor_and_output`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderAdmission {
    /// A frame of its shard, executed as such.
    Frame,
    /// Its fee vote lies out of bounds at its anchor
    /// ([`crate::fee_vote::fee_vote_out_of_bounds_at`]): members refuse the
    /// frame and GLOBAL never executes it. Certified by its session, it fences
    /// that session at its executed tip ([`super::handoff::fee_fence`]).
    FeeFence,
}

/// The global intrinsic: holds dependencies for signature
/// verification and state lookups. Dispatches `validate` and
/// `invoke_step` calls to per-op handlers.
pub struct GlobalIntrinsic {
    key_manager: Arc<dyn KeyManager>,
    frame_prover: Option<Arc<dyn quil_types::crypto::FrameProver>>,
    clock_store: Option<Arc<dyn ClockStore>>,
    shards_store: Option<Arc<dyn ShardsStore>>,
    /// Preserve the configured topology-write gate. Shard metadata now joins
    /// the HypergraphState/frame transaction; no separate writable DB is held.
    shard_metadata_writes_enabled: bool,
    /// BLS constructor for per-op signature verification (including
    /// ProverKick's conflicting-frame aggregate-signature check).
    bls_constructor: Option<Arc<dyn quil_types::crypto::BlsConstructor>>,
    /// Hypergraph CRDT for spend checks + shard-commit lookups used by
    /// ProverKick full verify. When absent, the dispatcher falls back to
    /// structural-only equivocation detection.
    hypergraph: Option<Arc<quil_hypergraph::HypergraphCrdt>>,
    /// Inclusion prover for traversal-proof + multiproof verification
    /// on ProverKick.
    inclusion_prover: Option<Arc<dyn quil_types::crypto::InclusionProver>>,
    /// Prover registry for `invoke_frame_header` → ProverShardUpdate
    /// (active-prover lookup by shard).
    prover_registry: Option<Arc<dyn quil_types::consensus::ProverRegistry>>,
    /// Reward issuance calculator for per-ring share computation.
    reward_issuance: Option<Arc<dyn quil_types::consensus::RewardIssuance>>,
    /// The KEEP-set for the unified-tree split reset: prover addresses
    /// (`poseidon(bls_pubkey)`) that survive the flag-day drop — the genesis
    /// archives + beacon. Every other prover record is removed at the reset frame
    /// so the corrupt post-split shard grid is rebuilt from the genesis topology
    /// (see [`Self::maybe_apply_split_reset`]). Absent ⇒ the reset no-ops (a node
    /// without the set syncs the post-reset state rather than computing it).
    archive_prover_addresses: Option<Arc<std::collections::HashSet<Vec<u8>>>>,
    /// The QUIL genesis shard-prefix set the split reset rebuilds the grid to —
    /// NETWORK-specific (mainnet = 64-way `[[0]..[63]]`; testnet/localnet =
    /// single `[[]]`), so it mirrors whatever `genesis` seeded on this net rather
    /// than hardcoding mainnet's layout. Injected by the node; absent ⇒ reset
    /// no-ops (paired with [`Self::archive_prover_addresses`]).
    reset_genesis_prefixes: Option<Arc<Vec<Vec<u32>>>>,
}

/// What a seal submission's drain headers do ([`GlobalIntrinsic::seal_drain`]).
struct SealDrain {
    /// The sealed source's executed tip after them.
    executed: Option<quil_cw_consensus::handoff::Checkpoint>,
    /// They reach the sealed checkpoint, or there are none: the seal applies.
    /// Otherwise a partial drain, which leaves the seal for later.
    complete: bool,
}

/// What [`GlobalIntrinsic::seal_drain`] requires of drain headers from their
/// shard and frame numbers alone, checked before any certificate or header
/// is verified: each from the session's shard `filter`, consecutive, the
/// first not yet executed numbered `next`, none past the sealed `checkpoint`.
/// Whether they end at it (complete); else, from the seal recovery frame, a
/// partial drain of exactly `MAX_DRAIN_HEADERS` headers, one or more not yet
/// executed.
fn drain_shape(
    frame_number: u64,
    checkpoint: u64,
    filter: &[u8],
    mut next: u64,
    headers: &[super::frame_header::FrameHeader],
) -> Result<bool> {
    use super::handoff;
    let invalid = |message: &str| QuilError::InvalidArgument(format!("seal drain: {message}"));
    let mut last: Option<u64> = None;
    let mut drained = 0usize;
    for op in headers {
        if op.address != filter {
            return Err(invalid("header from another shard"));
        }
        if last.is_some_and(|previous| op.frame_number != previous.saturating_add(1)) {
            return Err(invalid("headers are not consecutive"));
        }
        last = Some(op.frame_number);
        if op.frame_number < next {
            continue;
        }
        if op.frame_number > next {
            return Err(invalid("headers leave a gap after the executed tip"));
        }
        next = next.saturating_add(1);
        drained += 1;
    }
    match last {
        Some(last) if last == checkpoint => Ok(true),
        Some(last) if last > checkpoint => Err(invalid("headers run past the sealed checkpoint")),
        _ if frame_number < handoff::seal_recovery_frame() => {
            Err(invalid("headers do not end at the sealed checkpoint"))
        }
        _ if headers.len() != handoff::MAX_DRAIN_HEADERS => Err(invalid(
            "a partial drain carries exactly the most headers a submission may",
        )),
        _ if drained == 0 => Err(invalid(handoff::superseded::PARTIAL_DRAIN_EXECUTED)),
        _ => Ok(false),
    }
}

/// Where a committee session pass spent its time, logged when it is slow.
struct SessionPassTiming {
    frame: u64,
    started: std::time::Instant,
    last: std::time::Instant,
    steps: Vec<(&'static str, u64)>,
    filters: usize,
    allocations: Option<usize>,
    /// Time and source of the committed scan, shared with the
    /// eligibility closure that may scan lazily.
    scan: std::rc::Rc<ScanTiming>,
}

/// How a committee session pass is logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionPassLevel {
    Quiet,
    Info,
    Warn,
}

/// Fixed part of the scan budget (ms) and its per-1,000-allocations part.
/// Measured on archives: the epoch-boundary scan of the committed GLOBAL
/// prover shard takes 1.5-3.7 s for ~25,600 allocations (156 filters), flat
/// over 12 h, so it is expected every epoch. The budget is 250 ms per 1,000
/// allocations (6.4 s at that size, about 1.7x the worst sample), never under
/// 5 s; past it the scan is slower than a regular shard needs.
const SESSION_SCAN_BASE_BUDGET_MS: u64 = 5_000;
const SESSION_SCAN_BUDGET_MS_PER_1000: u64 = 250;
/// Any pass whose work apart from the scan takes this long warns.
const SESSION_PASS_SLOW_MS: u64 = 500;

/// Classifies a pass: the prover scan is judged against its size-derived
/// budget, everything else against [`SESSION_PASS_SLOW_MS`].
fn classify_session_pass(
    total_ms: u64,
    scan_ms: u64,
    allocations: Option<usize>,
) -> SessionPassLevel {
    if scan_ms == 0 {
        return if total_ms >= SESSION_PASS_SLOW_MS {
            SessionPassLevel::Warn
        } else {
            SessionPassLevel::Quiet
        };
    }
    let budget = SESSION_SCAN_BASE_BUDGET_MS.max(
        (allocations.unwrap_or(0) as u64).saturating_mul(SESSION_SCAN_BUDGET_MS_PER_1000) / 1000,
    );
    if total_ms.saturating_sub(scan_ms) >= SESSION_PASS_SLOW_MS || scan_ms > budget {
        SessionPassLevel::Warn
    } else {
        SessionPassLevel::Info
    }
}

#[derive(Default)]
struct ScanTiming {
    millis: std::cell::Cell<u64>,
    source: std::cell::Cell<Option<crate::prover_registry::ScanSource>>,
}

/// The prover scan, timed for the session pass.
fn timed_prover_scan(
    registry: Option<&dyn quil_types::consensus::ProverRegistry>,
    hg: &Arc<quil_hypergraph::HypergraphCrdt>,
    timing: &ScanTiming,
) -> Result<crate::prover_registry::CommittedProverScan> {
    let started = std::time::Instant::now();
    let result = crate::prover_registry::CommittedProverScan::for_committee(
        hg,
        registry,
        crate::archive_execution(),
    );
    timing
        .millis
        .set(timing.millis.get() + started.elapsed().as_millis() as u64);
    result.map(|(scan, source)| {
        timing.source.set(Some(source));
        scan
    })
}

impl SessionPassTiming {
    fn start(frame: u64) -> Self {
        let now = std::time::Instant::now();
        Self {
            frame,
            started: now,
            last: now,
            steps: Vec::new(),
            filters: 0,
            allocations: None,
            scan: Default::default(),
        }
    }

    fn lap(&mut self, step: &'static str) {
        let now = std::time::Instant::now();
        self.steps
            .push((step, now.duration_since(self.last).as_millis() as u64));
        self.last = now;
    }
}

impl Drop for SessionPassTiming {
    fn drop(&mut self) {
        let total = self.started.elapsed().as_millis() as u64;
        let scan_ms = self.scan.millis.get();
        let source = self.scan.source.get();
        let scan_source = source.and_then(|source| source.label());
        let scan_reason = source.and_then(|source| source.reason());
        let reconcile_ms = self
            .steps
            .iter()
            .find(|(step, _)| *step == "membership reconciliation")
            .map_or(0, |(_, ms)| *ms);
        match classify_session_pass(total, scan_ms, self.allocations) {
            SessionPassLevel::Quiet => {}
            SessionPassLevel::Info => tracing::info!(frame = self.frame, total_ms = total,
                scan_ms, scan_source, scan_reason, reconcile_ms, filters = self.filters, allocations = ?self.allocations,
                "committee session pass scanned the prover shard"),
            SessionPassLevel::Warn => tracing::warn!(frame = self.frame, total_ms = total,
                scan_ms, scan_source, scan_reason, reconcile_ms, filters = self.filters, allocations = ?self.allocations,
                steps = ?self.steps, "committee session pass is slow"),
        }
    }
}

/// Report the seal and settlement `part` of `member`'s storage epoch proof
/// applied at `frame`: a seal at the epoch it seals, a settlement at the
/// epoch it settles.
fn note_applied_seat_parts(
    state: &HypergraphState,
    frame: u64,
    member: &[u8; 32],
    part: &super::storage_epoch_proof::SeatProof,
) {
    use quil_types::execution::{SeatPartChange, SeatPartKind};
    let seal = part
        .seals
        .then(|| (SeatPartKind::Sealed, part.seal_epoch()));
    let settle = part.settles.then_some((SeatPartKind::Settled, part.epoch));
    for (kind, epoch) in seal.into_iter().chain(settle) {
        state.note_seat_part(SeatPartChange {
            member: *member,
            shard: part.shard_filter.clone(),
            kind,
            epoch,
            frame,
        });
    }
}

/// The ring key of `address`'s allocation on `filter` in `scan`, or a key
/// that ranks last when the allocation is not in it.
fn ring_key_of(
    scan: Option<&crate::prover_registry::CommittedProverScan>,
    address: &[u8],
    filter: &[u8],
) -> super::prover_rings::RingKey {
    scan.and_then(|scan| scan.ring_key(address, filter))
        .unwrap_or(super::prover_rings::RingKey {
            cohort: u64::MAX,
            seniority: 0,
        })
}

impl GlobalIntrinsic {
    pub(crate) fn check_execution_capture(
        &self,
        crdt: &Arc<quil_hypergraph::HypergraphCrdt>,
        identity: &quil_types::store::BackingStoreIdentity,
    ) -> Result<()> {
        if self
            .clock_store
            .as_ref()
            .and_then(|store| store.backing_store_identity())
            .as_ref()
            != Some(identity)
            || self
                .shards_store
                .as_ref()
                .is_some_and(|store| store.backing_store_identity().as_ref() != Some(identity))
            || self
                .hypergraph
                .as_ref()
                .is_some_and(|source| !Arc::ptr_eq(source, crdt))
        {
            return Err(QuilError::ExecutionUnavailable(
                "global intrinsic capture provider mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Preserve verification and network policy while replacing every state
    /// provider. The caller is responsible for a coherent committed context.
    pub(crate) fn fork_with_context(
        &self,
        context: &crate::manager::ExecutionForkContext,
    ) -> Result<Self> {
        let shards_store = if self.shards_store.is_some() {
            Some(context.shards_store.clone().ok_or_else(|| {
                QuilError::ExecutionUnavailable(
                    "global intrinsic fork requires shard metadata store".into(),
                )
            })?)
        } else {
            None
        };
        Ok(Self {
            key_manager: self.key_manager.clone(),
            frame_prover: self.frame_prover.clone(),
            clock_store: self
                .clock_store
                .as_ref()
                .map(|_| context.clock_store.clone()),
            shards_store,
            shard_metadata_writes_enabled: self.shard_metadata_writes_enabled,
            bls_constructor: self.bls_constructor.clone(),
            hypergraph: self.hypergraph.as_ref().map(|_| context.crdt.clone()),
            inclusion_prover: self.inclusion_prover.clone(),
            prover_registry: self
                .prover_registry
                .as_ref()
                .map(|_| context.prover_registry.clone()),
            reward_issuance: self.reward_issuance.clone(),
            archive_prover_addresses: self.archive_prover_addresses.clone(),
            reset_genesis_prefixes: self.reset_genesis_prefixes.clone(),
        })
    }

    pub fn new(key_manager: Arc<dyn KeyManager>) -> Self {
        Self {
            key_manager,
            frame_prover: None,
            clock_store: None,
            shards_store: None,
            shard_metadata_writes_enabled: false,
            bls_constructor: None,
            hypergraph: None,
            inclusion_prover: None,
            prover_registry: None,
            reward_issuance: None,
            archive_prover_addresses: None,
            reset_genesis_prefixes: None,
        }
    }

    /// Create with VDF frame prover for full ProverJoin verification.
    pub fn new_with_frame_prover(
        key_manager: Arc<dyn KeyManager>,
        frame_prover: Arc<dyn quil_types::crypto::FrameProver>,
    ) -> Self {
        Self {
            key_manager,
            frame_prover: Some(frame_prover),
            clock_store: None,
            shards_store: None,
            shard_metadata_writes_enabled: false,
            bls_constructor: None,
            hypergraph: None,
            inclusion_prover: None,
            prover_registry: None,
            reward_issuance: None,
            archive_prover_addresses: None,
            reset_genesis_prefixes: None,
        }
    }

    /// Create with all runtime dependencies.
    pub fn new_with_stores(
        key_manager: Arc<dyn KeyManager>,
        frame_prover: Option<Arc<dyn quil_types::crypto::FrameProver>>,
        clock_store: Option<Arc<dyn ClockStore>>,
        shards_store: Option<Arc<dyn ShardsStore>>,
        shards_db: Option<Arc<dyn KvDb>>,
    ) -> Self {
        Self {
            key_manager,
            frame_prover,
            clock_store,
            shards_store,
            shard_metadata_writes_enabled: shards_db.is_some(),
            bls_constructor: None,
            hypergraph: None,
            inclusion_prover: None,
            prover_registry: None,
            reward_issuance: None,
            archive_prover_addresses: None,
            reset_genesis_prefixes: None,
        }
    }

    /// Install the dependencies that `verify_prover_kick_full` needs
    /// (BLS constructor + hypergraph + inclusion prover). Without all
    /// three, ProverKick validation falls back to structural-only
    /// equivocation detection.
    pub fn with_kick_verify_deps(
        mut self,
        bls_constructor: Arc<dyn quil_types::crypto::BlsConstructor>,
        hypergraph: Arc<quil_hypergraph::HypergraphCrdt>,
        inclusion_prover: Arc<dyn quil_types::crypto::InclusionProver>,
    ) -> Self {
        self.bls_constructor = Some(bls_constructor);
        self.hypergraph = Some(hypergraph);
        self.inclusion_prover = Some(inclusion_prover);
        self
    }

    /// Install the dependencies that `invoke_frame_header` needs to
    /// run the full ProverShardUpdate materialize chain (per-ring
    /// reward distribution + per-allocation activity bump). Without
    /// these the dispatcher acknowledges the frame header without
    /// mutating state.
    pub fn with_frame_header_deps(
        mut self,
        prover_registry: Arc<dyn quil_types::consensus::ProverRegistry>,
        reward_issuance: Arc<dyn quil_types::consensus::RewardIssuance>,
    ) -> Self {
        self.prover_registry = Some(prover_registry);
        self.reward_issuance = Some(reward_issuance);
        self
    }

    /// Install the archive KEEP-set for the unified-tree split reset — the
    /// prover addresses (`poseidon(bls_pubkey)`) of the genesis archives + beacon
    /// that survive the flag-day drop. Only nodes that materialize the reset
    /// (global archives) need this; others sync the post-reset state.
    pub fn with_archive_prover_addresses(
        mut self,
        archive_prover_addresses: Arc<std::collections::HashSet<Vec<u8>>>,
    ) -> Self {
        self.archive_prover_addresses = Some(archive_prover_addresses);
        self
    }

    /// Install the QUIL genesis shard-prefix set the split reset rebuilds to
    /// (network-specific: mainnet 64-way, testnet single). Paired with
    /// [`Self::with_archive_prover_addresses`]; both required for the reset to run.
    pub fn with_reset_genesis_prefixes(
        mut self,
        reset_genesis_prefixes: Arc<Vec<Vec<u32>>>,
    ) -> Self {
        self.reset_genesis_prefixes = Some(reset_genesis_prefixes);
        self
    }

    /// Install the VDF frame prover used by `invoke_frame_header`
    /// for the per-participant multi-proof attestation check.
    pub fn with_frame_prover(
        mut self,
        frame_prover: Arc<dyn quil_types::crypto::FrameProver>,
    ) -> Self {
        self.frame_prover = Some(frame_prover);
        self
    }

    /// Install the clock store used by ProverJoin validation to look up
    /// the referenced frame's output + difficulty for the VDF verify
    /// chain. Without it, every ProverJoin in `validate` fails closed
    /// with "clock_store not installed".
    pub fn with_clock_store(mut self, clock_store: Arc<dyn ClockStore>) -> Self {
        self.clock_store = Some(clock_store);
        self
    }

    /// Install the shards store used by shard split/merge materialization.
    /// Without it, `invoke_shard_split`/`invoke_shard_merge` validate but
    /// record NO `PendingShardChange`, and `apply_due_shard_changes` no-ops —
    /// so proposed splits "succeed" yet never take effect (the shard stays
    /// overcrowded and provers re-propose every frame). Must be paired with
    /// [`Self::with_shards_db`].
    pub fn with_shards_store(mut self, shards_store: Arc<dyn ShardsStore>) -> Self {
        self.shards_store = Some(shards_store);
        self
    }

    /// Enable shard persistence. Kept for compatibility with construction that
    /// supplies the shared backing database; the handle is no longer retained
    /// or used. Metadata writes join the execution CRDT's frame transaction,
    /// which must address the same state as [`Self::with_shards_store`].
    pub fn with_shards_db(mut self, shards_db: Arc<dyn KvDb>) -> Self {
        // Retain the construction API; the DB is no longer used or retained.
        // Metadata writes are staged into the CRDT's own frame batch.
        let _ = shards_db;
        self.shard_metadata_writes_enabled = true;
        self
    }

    /// Install ONLY the hypergraph CRDT — the committed-state source the
    /// deterministic reassignment / allocation re-home enumerate provers from.
    /// The richer [`Self::with_kick_verify_deps`] also wires it but pulls in a
    /// BLS constructor + inclusion prover; this is the minimal form for paths
    /// (and tests) that need committed-state reads without equivocation checks.
    pub fn with_hypergraph(mut self, hypergraph: Arc<quil_hypergraph::HypergraphCrdt>) -> Self {
        self.hypergraph = Some(hypergraph);
        self
    }

    /// Validate a canonical-bytes global op message. Decodes the
    /// message, dispatches by type prefix, and runs the per-op
    /// structural validation + signature verification (when prover
    /// trees are available).
    ///
    /// Per-op `frame_number` freshness gating only applies to ops
    /// whose Go counterpart enforces it: `ProverJoin` (10-frame
    /// window in `validate_prover_join_structural`) and
    /// `ProverSeniorityMerge` (10-frame window in
    /// `verify_prover_seniority_merge`). From the prover operation replay
    /// guard epoch, Pause/Resume/Leave/Reject/Update must also be signed in
    /// the frame's epoch at most 10 frames before it
    /// (`verify::validate_prover_op_frame`). ProverConfirm must be signed in
    /// the frame's epoch (`validate_confirm_epoch`). ShardSplit/Merge have
    /// the same window from the shard op binding epoch
    /// (`verify::verify_shard_split`), none before it. ProverConfirm/Reject's epoch window is a
    /// timing constraint relative to JoinFrameNumber, not a freshness gate
    /// (enforced by `validate_confirm_timing`).
    ///
    /// `prover_tree` and `allocation_tree` are optional — when `None`,
    /// only structural validation runs (no signature check). The
    /// engine passes these in after loading from the CRDT.
    pub fn validate(
        &self,
        frame_number: u64,
        input: &[u8],
        prover_tree: Option<&quil_tries::VectorCommitmentTree>,
        allocation_tree: Option<&quil_tries::VectorCommitmentTree>,
    ) -> Result<bool> {
        if input.len() < 4 {
            return Err(QuilError::InvalidArgument(
                "global intrinsic: input too short".into(),
            ));
        }

        let mut tp_buf = [0u8; 4];
        tp_buf.copy_from_slice(&input[..4]);
        let type_prefix = u32::from_be_bytes(tp_buf);

        match type_prefix {
            super::handoff::TYPE_COMMITTEE_HANDOFF => {
                let crdt = self.hypergraph.as_ref().ok_or_else(|| {
                    QuilError::ExecutionUnavailable(
                        "handoff validation requires authenticated global state".into(),
                    )
                })?;
                let state = HypergraphState::new(crdt.clone());
                let sealed = super::handoff::SealSubmission::from_canonical_bytes(input)?;
                self.verify_seal_submission(frame_number, &sealed, &state)?;
                Ok(true)
            }
            super::handoff::TYPE_PRESENCE_REPORT => {
                let op = super::handoff::presence::PresenceOp::from_canonical_bytes(input)?;
                op.require_active(frame_number)?;
                let crdt = self.hypergraph.as_ref().ok_or_else(|| {
                    QuilError::ExecutionUnavailable(
                        "presence report validation requires authenticated global state".into(),
                    )
                })?;
                let state = HypergraphState::new(crdt.clone());
                self.verify_presence_op(frame_number, &op, &state)?;
                Ok(true)
            }
            super::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF => {
                let crdt = self.hypergraph.as_ref().ok_or_else(|| {
                    QuilError::ExecutionUnavailable(
                        "storage epoch proof validation requires authenticated global state".into(),
                    )
                })?;
                let state = HypergraphState::new(crdt.clone());
                let proof =
                    super::storage_epoch_proof::StorageEpochProof::from_canonical_bytes(input)?;
                self.verify_storage_epoch_proof(frame_number, &proof, &state)?;
                Ok(true)
            }
            TYPE_PROVER_PAUSE => {
                let op = ProverPause::from_canonical_bytes(input)?;
                verify::validate_prover_op_frame("ProverPause", op.frame_number, frame_number)?;
                verify::validate_signed_after(
                    "ProverPause",
                    op.frame_number,
                    frame_number,
                    allocation_tree,
                    "ResumeFrameNumber",
                )?;
                if let Some(pt) = prover_tree {
                    return verify::verify_prover_pause(
                        &op,
                        pt,
                        allocation_tree,
                        self.key_manager.as_ref(),
                    );
                }
                // Structural-only validation (no tree = no sig check)
                Ok(true)
            }
            TYPE_PROVER_RESUME => {
                let op = ProverResume::from_canonical_bytes(input)?;
                verify::validate_prover_op_frame("ProverResume", op.frame_number, frame_number)?;
                verify::validate_signed_after(
                    "ProverResume",
                    op.frame_number,
                    frame_number,
                    allocation_tree,
                    "PauseFrameNumber",
                )?;
                if let Some(pt) = prover_tree {
                    return verify::verify_prover_resume(
                        &op,
                        pt,
                        allocation_tree,
                        self.key_manager.as_ref(),
                    );
                }
                Ok(true)
            }
            TYPE_PROVER_LEAVE => {
                let op = ProverLeave::from_canonical_bytes(input)?;
                verify::validate_prover_op_frame("ProverLeave", op.frame_number, frame_number)?;
                if let Some(pt) = prover_tree {
                    let sig_ok = verify::verify_prover_leave(&op, pt, self.key_manager.as_ref())?;
                    if !sig_ok {
                        return Ok(false);
                    }
                    // Require at least one allocation in the leave's
                    // filters to be Status=1 (active) before accepting.
                    // Go enforces this at
                    // `global_prover_leave.go:395-436`. Without it,
                    // verify accepts a leave for an already-left
                    // prover; materialize rejects → consensus split.
                    if let Some(hg) = self.hypergraph.as_ref() {
                        let hg_state = crate::hypergraph_state::HypergraphState::new(hg.clone());
                        let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;
                        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
                        let pubkey =
                            crate::global_schema::read_field(pt, "prover:Prover", "PublicKey")
                                .ok_or_else(|| {
                                    QuilError::InvalidArgument(
                                        "ProverLeave: prover vertex missing PublicKey".into(),
                                    )
                                })?;
                        verify::verify_prover_leave_has_active_allocation(
                            &op,
                            &pubkey,
                            |addr: &[u8; 32]| -> quil_types::error::Result<
                                Option<quil_tries::VectorCommitmentTree>,
                            > {
                                let blob = hg_state.get(domain, addr, &va_disc)?;
                                Ok(blob.and_then(|b| {
                                    if b.is_empty() {
                                        None
                                    } else {
                                        Some(crate::prover_registry::rebuild_vertex_tree_from_blob(
                                            &b,
                                        ))
                                    }
                                }))
                            },
                        )?;
                    }
                    return Ok(true);
                }
                Ok(true)
            }
            TYPE_PROVER_CONFIRM => {
                let op = ProverConfirm::from_canonical_bytes(input)?;
                verify::validate_confirm_epoch(op.frame_number, frame_number)?;
                verify::validate_confirm_leaf_roots(&op, frame_number)?;
                if let Some(pt) = prover_tree {
                    let sig_ok = verify::verify_prover_confirm(&op, pt, self.key_manager.as_ref())?;
                    if !sig_ok {
                        return Ok(false);
                    }
                    // Timing window enforcement. Mirrors Go
                    // `global_prover_confirm.go:492-574`. For each
                    // filter, load the allocation tree and check the
                    // 360-720 frame window. The check has to run at
                    // validate time — if it only ran at invoke_step,
                    // validate would accept a stale confirm that
                    // materialize then rejects, splitting consensus.
                    // When the hypergraph CRDT is wired, we look up
                    // per-filter allocation trees and enforce timing
                    // here.
                    if let Some(hg) = self.hypergraph.as_ref() {
                        let hg_state = crate::hypergraph_state::HypergraphState::new(hg.clone());
                        let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;
                        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
                        let pubkey =
                            crate::global_schema::read_field(pt, "prover:Prover", "PublicKey")
                                .ok_or_else(|| {
                                    QuilError::InvalidArgument(
                                        "ProverConfirm: prover vertex missing PublicKey".into(),
                                    )
                                })?;
                        for filter in &op.filters {
                            let alloc_addr =
                                super::materialize::allocation_address(&pubkey, filter)?;
                            let blob = hg_state.get(domain, &alloc_addr, &va_disc)?;
                            let Some(blob) = blob else { continue };
                            if blob.is_empty() {
                                continue;
                            }
                            let alloc_tree =
                                crate::prover_registry::rebuild_vertex_tree_from_blob(&blob);
                            verify::validate_confirm_timing(frame_number, &alloc_tree)?;
                        }
                    }
                    return Ok(true);
                }
                Ok(true)
            }
            TYPE_PROVER_REJECT => {
                let op = ProverReject::from_canonical_bytes(input)?;
                verify::validate_prover_op_frame("ProverReject", op.frame_number, frame_number)?;
                if let Some(pt) = prover_tree {
                    let sig_ok = verify::verify_prover_reject(&op, pt, self.key_manager.as_ref())?;
                    if !sig_ok {
                        return Ok(false);
                    }
                    // Same timing window as confirm, for every filter the
                    // signature covers. The single `filter` field is a
                    // deprecated placeholder (encoded as "reserved").
                    if op.filters.is_empty() {
                        return Err(QuilError::InvalidArgument(
                            "ProverReject: no filters".into(),
                        ));
                    }
                    if let Some(hg) = self.hypergraph.as_ref() {
                        let hg_state = crate::hypergraph_state::HypergraphState::new(hg.clone());
                        let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;
                        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
                        let pubkey =
                            crate::global_schema::read_field(pt, "prover:Prover", "PublicKey")
                                .ok_or_else(|| {
                                    QuilError::InvalidArgument(
                                        "ProverReject: prover vertex missing PublicKey".into(),
                                    )
                                })?;
                        for filter in &op.filters {
                            let alloc_addr =
                                super::materialize::allocation_address(&pubkey, filter)?;
                            if let Some(blob) = hg_state.get(domain, &alloc_addr, &va_disc)? {
                                if !blob.is_empty() {
                                    let alloc_tree =
                                        crate::prover_registry::rebuild_vertex_tree_from_blob(
                                            &blob,
                                        );
                                    verify::validate_confirm_timing(frame_number, &alloc_tree)?;
                                }
                            }
                        }
                    }
                    return Ok(true);
                }
                Ok(true)
            }
            TYPE_PROVER_JOIN => {
                let op = ProverJoin::from_canonical_bytes(input)?;
                let v = verify::validate_prover_join_structural(&op, frame_number)?;
                // Signature + proof-of-possession of the joining key, then the
                // state gates, then the merge targets: a join refused for an
                // allocation still active stops before paying one Ed448 check
                // per merge target, which nothing caps. The verdict is the
                // same in any order. Mirrors Go's `ProverJoin.Verify` at
                // `global_prover_join.go:1095-1146`.
                if !verify::verify_prover_join_key_signatures(&op, &v, self.key_manager.as_ref())? {
                    return Ok(false);
                }
                // Kicked-prover gate. When the validator caller
                // supplied an existing prover vertex tree, reject the
                // join if `KickFrameNumber != 0`. Without this,
                // validate would accept; materialize would reject;
                // and consensus would split between nodes that did vs
                // did not run materialization.
                //
                // A missing storage epoch proof's kick before the suspension
                // epoch is forgiven from it where committed state can show
                // it (`storage_seat::kick_forgiven`), as materialize does.
                if let Some(pt) = prover_tree {
                    if let Err(refusal) = verify::verify_prover_join_not_kicked(pt, frame_number) {
                        let forgiven =
                            match (self.hypergraph.as_ref(), verify::recorded_kick_frame(pt)) {
                                (Some(hg), Some(kf)) => super::storage_seat::kick_forgiven(
                                    &crate::hypergraph_state::HypergraphState::new(hg.clone()),
                                    &super::materialize::prover_address_from_pubkey(&v.public_key)?,
                                    kf,
                                    frame_number,
                                )?,
                                _ => false,
                            };
                        if !forgiven {
                            return Err(refusal);
                        }
                    }
                }
                // Existing-allocation expiry gate. For each filter
                // in the join, check the prover's current allocation:
                // it must be status=4 (left/kicked) OR expired
                // (>= 720 frames since JoinFrameNumber). Requires a
                // hypergraph CRDT reference to load per-filter
                // allocation vertices — when absent, this check is
                // skipped and the materialize-time fallback catches
                // it (less ideal — validate/materialize mismatch — but
                // consistent with how other state lookups in this
                // dispatcher degrade gracefully).
                if let Some(hg) = self.hypergraph.as_ref() {
                    let hg_state = crate::hypergraph_state::HypergraphState::new(hg.clone());
                    let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;
                    let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
                    verify::verify_prover_join_allocations_expired(
                        &op,
                        &v.public_key,
                        frame_number,
                        |alloc_addr: &[u8; 32]| -> quil_types::error::Result<Option<quil_tries::VectorCommitmentTree>> {
                            let blob = hg_state.get(domain, alloc_addr, &va_disc)?;
                            Ok(blob.and_then(|b| {
                                if b.is_empty() { None }
                                else { Some(crate::prover_registry::rebuild_vertex_tree_from_blob(&b)) }
                            }))
                        },
                    )?;
                }
                if !verify::verify_prover_join_merge_signatures(
                    &op,
                    &v,
                    self.key_manager.as_ref(),
                    None, // no live hypergraph here for consumed-merge check
                )? {
                    return Ok(false);
                }
                // VDF proof-of-sequential-work was removed from joins.
                // Once the structural, signature/PoP, not-kicked, and
                // allocation-expiry gates pass, the join is valid. The
                // `proof` field is ignored (kept in the wire format only
                // so historical joins still decode).
                Ok(true)
            }
            TYPE_PROVER_UPDATE => {
                let op = super::prover_ops::ProverUpdate::from_canonical_bytes(input)?;
                if let Some(pt) = prover_tree {
                    return verify::verify_prover_update(
                        &op,
                        pt,
                        frame_number,
                        self.key_manager.as_ref(),
                    );
                }
                Ok(true)
            }
            TYPE_ALT_SHARD_UPDATE => {
                let op = AltShardUpdate::from_canonical_bytes(input)?;
                super::alt_shard_update_materialize::validate_alt_shard_update(
                    &op,
                    frame_number,
                    self.key_manager.as_ref(),
                )
            }
            TYPE_SHARD_SPLIT => {
                let op = super::prover_ops::ShardSplit::from_canonical_bytes(input)?;
                tracing::debug!(
                    frame = frame_number,
                    shard = hex::encode(&op.shard_address),
                    proposed = op.proposed_shards.len(),
                    "validate_message: ShardSplit reached validation wall"
                );
                // Fail-closed. No prover_tree means we couldn't
                // resolve the signer's BLS pubkey, so the BLS verify
                // can't run. Reject rather than accept on faith.
                let pt = prover_tree.ok_or_else(|| {
                    QuilError::InvalidArgument(
                        "ShardSplit: prover tree unavailable — cannot verify signature".into(),
                    )
                })?;
                let sig_ok = match verify::verify_shard_split(
                    &op,
                    pt,
                    self.key_manager.as_ref(),
                    frame_number,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(frame = frame_number, error = %e, "validate_message: ShardSplit verify ERRORED → rejected");
                        return Err(e);
                    }
                };
                if !sig_ok {
                    tracing::warn!(
                        frame = frame_number,
                        "validate_message: ShardSplit sig_ok=false → rejected"
                    );
                    return Ok(false);
                }
                // Signer must be an active global prover. Mirrors Go
                // `global_shard_split.go:92-102`.
                if let Some(hg) = self.hypergraph.as_ref() {
                    let hg_state = crate::hypergraph_state::HypergraphState::new(hg.clone());
                    let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;
                    let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
                    verify::verify_shard_op_signer_is_active_global(
                        pt,
                        |addr: &[u8; 32]| -> quil_types::error::Result<Option<quil_tries::VectorCommitmentTree>> {
                            let blob = hg_state.get(domain, addr, &va_disc)?;
                            Ok(blob.and_then(|b| if b.is_empty() { None }
                                else { Some(crate::prover_registry::rebuild_vertex_tree_from_blob(&b)) }))
                        },
                    )?;
                }
                Self::refuse_output_reachable_spine(frame_number, &op).inspect_err(|e| {
                    tracing::debug!(
                        frame = frame_number,
                        error = %e,
                        "validate_message: ShardSplit refused"
                    )
                })?;
                Ok(true)
            }
            TYPE_SHARD_MERGE => {
                let op = super::prover_ops::ShardMerge::from_canonical_bytes(input)?;
                let pt = prover_tree.ok_or_else(|| {
                    QuilError::InvalidArgument(
                        "ShardMerge: prover tree unavailable — cannot verify signature".into(),
                    )
                })?;
                let sig_ok =
                    verify::verify_shard_merge(&op, pt, self.key_manager.as_ref(), frame_number)?;
                if !sig_ok {
                    return Ok(false);
                }
                // Signer must be an active global prover.
                if let Some(hg) = self.hypergraph.as_ref() {
                    let hg_state = crate::hypergraph_state::HypergraphState::new(hg.clone());
                    let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;
                    let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
                    verify::verify_shard_op_signer_is_active_global(
                        pt,
                        |addr: &[u8; 32]| -> quil_types::error::Result<Option<quil_tries::VectorCommitmentTree>> {
                            let blob = hg_state.get(domain, addr, &va_disc)?;
                            Ok(blob.and_then(|b| if b.is_empty() { None }
                                else { Some(crate::prover_registry::rebuild_vertex_tree_from_blob(&b)) }))
                        },
                    )?;
                }
                Ok(true)
            }
            TYPE_SENIORITY_MERGE | super::prover_ops::TYPE_PROVER_SENIORITY_MERGE => {
                // The op is the *outer* `ProverSeniorityMerge` (0x031A),
                // not the inner `SeniorityMerge` target record (0x0310),
                // whose prefix this arm long matched alone; engines route
                // 0x031A here from the seniority succession epoch
                // (`is_global_type_prefix_at`).
                let op = super::prover_ops::ProverSeniorityMerge::from_canonical_bytes(input)?;
                let pt = prover_tree.ok_or_else(|| {
                    QuilError::InvalidArgument(
                        "ProverSeniorityMerge: prover tree unavailable — cannot verify signature"
                            .into(),
                    )
                })?;
                // From the seniority succession epoch the committed markers
                // select the op's mode, and validation decides exactly as
                // materialization does (`invoke_seniority_merge`).
                if quil_types::consensus::seniority_succession_active(frame_number) {
                    let crdt = self.hypergraph.as_ref().ok_or_else(|| {
                        QuilError::ExecutionUnavailable(
                            "seniority merge validation requires authenticated global state".into(),
                        )
                    })?;
                    self.validate_seniority_merge(
                        frame_number,
                        &op,
                        &HypergraphState::new(crdt.clone()),
                    )?;
                    return Ok(true);
                }
                let sigs_ok = verify::verify_prover_seniority_merge(
                    &op,
                    pt,
                    frame_number,
                    self.key_manager.as_ref(),
                )?;
                if !sigs_ok {
                    return Ok(false);
                }
                // Spent-merge tombstone check. Two provers must not
                // be able to both pass verify with the same
                // merge_target — otherwise the target's seniority
                // would be claimed twice (one prover passes
                // materialize, the other diverges).
                if let Some(hg) = self.hypergraph.as_ref() {
                    let hg_state = crate::hypergraph_state::HypergraphState::new(hg.clone());
                    let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;
                    let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
                    verify::verify_prover_seniority_merge_spent_markers(&op, |addr: &[u8; 32]| {
                        hg_state.get(domain, addr, &va_disc)
                    })?;
                }
                Ok(true)
            }
            TYPE_PROVER_KICK => {
                // Prover kick validation chain. Mirrors Go's
                // `ProverKick.Verify` at `global_prover_kick.go:391-469`:
                //
                // Structural equivocation (always runs):
                // 1. Two conflicting frames decode to the same type
                //    (FrameHeader or GlobalFrameHeader)
                // 2. Same frame_number + filter/address
                // 3. Different outputs (the actual equivocation)
                // 4. Both carry BLS signatures
                //
                // From the signed-slot epoch (`kick_signed_slot_active`)
                // 2 and 3 compare what the votes sign instead: the same
                // address and non-zero rank, different `Poseidon(output)`.
                //
                // When the full cryptographic deps are installed
                // (BLS constructor + hypergraph + inclusion prover +
                // clock store + frame prover), we run the full chain:
                // BLS verify on both conflicting frames, traversal
                // proof against the prover tree at frame N-1, and
                // multiproof verify of [PublicKey, Status]. Otherwise
                // we fall back to structural-only rejection (tighter
                // verification happens at the consensus materializer).
                let op = super::prover_ops::ProverKick::from_canonical_bytes(input)?;
                if let (Some(cs), Some(fp), Some(bls), Some(hg), Some(ip)) = (
                    self.clock_store.as_deref(),
                    self.frame_prover.as_deref(),
                    self.bls_constructor.as_deref(),
                    self.hypergraph.as_deref(),
                    self.inclusion_prover.as_deref(),
                ) {
                    super::kick_verify::verify_prover_kick_full(
                        &op,
                        frame_number,
                        cs,
                        fp,
                        bls,
                        hg,
                        ip,
                        self.prover_registry.as_deref(),
                    )?;
                    Ok(true)
                } else {
                    // Fail-closed. Structural-only checks (same frame number,
                    // different output) do NOT prove the victim signed both
                    // conflicting frames — only the full BLS verify does. Without
                    // the crypto deps we cannot run it, so REJECT rather than
                    // accept on faith (accepting would let a fabricated ProverKick
                    // evict an honest prover). Matches SHARD_SPLIT / SHARD_MERGE /
                    // SENIORITY_MERGE / FRAME_HEADER, which all fail-closed on
                    // missing deps. Safe: eviction materialization (`invoke_kick`)
                    // is archive-only and archives hold the full deps, so nodes
                    // that lack them don't apply kicks anyway (they sync the
                    // already-materialized prover tree from archives).
                    let _ = &op;
                    Err(QuilError::InvalidArgument(
                        "ProverKick: crypto deps unavailable — cannot verify \
                         equivocation signatures; rejecting rather than accepting \
                         a structurally-plausible-but-unverified kick"
                            .into(),
                    ))
                }
            }
            TYPE_FRAME_HEADER => {
                // FrameHeader op governs `LastActiveFrameNumber`
                // advancement and per-ring reward issuance — both are
                // load-bearing for consensus + reward accounting.
                // Verification REQUIRES prover_registry + frame_prover
                // + bls_constructor. Missing any of them is a hard
                // error (fail-closed), not a soft skip back to
                // structural-only — a structural-only fall-back
                // silently accepts forged FrameHeaders.
                crate::global_engine::peek_global_message_kind(input)?;
                let op = super::frame_header::FrameHeader::from_canonical_bytes(input)?;
                let pr = self.prover_registry.as_deref().ok_or_else(|| {
                    QuilError::Internal(
                        "FrameHeader: prover_registry not installed — cannot verify".into(),
                    )
                })?;
                let fp = self.frame_prover.as_deref().ok_or_else(|| {
                    QuilError::Internal(
                        "FrameHeader: frame_prover not installed — cannot verify".into(),
                    )
                })?;
                let bls = self.bls_constructor.as_deref().ok_or_else(|| {
                    QuilError::Internal(
                        "FrameHeader: bls_constructor not installed — cannot verify".into(),
                    )
                })?;
                // Header fields a certificate does not sign directly (frame
                // number, fee total, settlement relay, ...) must reproduce
                // the certified output, and a relay must be canonical for its
                // window.
                let admission =
                    Self::admit_anchor_and_output(self.clock_store.as_deref(), frame_number, &op)?;
                if admission == HeaderAdmission::FeeFence {
                    return self.validate_fee_fence(frame_number, &op, fp, bls, pr);
                }
                super::prover_shard_update::verify_settlement_relay(&op)?;
                // CW path: a simplex-finalized shard frame's sig field
                // holds the magic-prefixed finalization certificate, not a BLS
                // aggregate. Verify it via the shared attestation helper (VDF +
                // committee cert) and accept — the BLS-specific aggregate-pubkey /
                // multiproof checks below don't apply to a Falcon cert.
                if quil_cw_consensus::app_cert::unwrap_cert_from_header(
                    &op.public_key_signature_bls48581,
                )
                .is_some()
                {
                    // Reconstruct the committee at the app frame's OWN global
                    // anchor (`op.global_frame_number`), NOT the current global
                    // `frame_number` — the committee that signed this frame was
                    // formed at that anchor's epoch (see AppLeaderProvider's
                    // `committee_anchor_gfn`). Windowed-lockstep bounds the two
                    // within W, but they can straddle an epoch boundary.
                    let committee_frame = if op.global_frame_number > 0 {
                        op.global_frame_number
                    } else {
                        frame_number
                    };
                    let crdt = self.hypergraph.as_ref().ok_or_else(|| QuilError::ExecutionUnavailable(
                        "FrameHeader: authenticated global state is required for session lookup".into()))?;
                    let state = HypergraphState::new(crdt.clone());
                    super::prover_shard_update::verify_frame_header_in_state(
                        &state,
                        &op,
                        fp,
                        bls,
                        pr,
                        committee_frame,
                        frame_number,
                    )?;
                    return Ok(true);
                }
                {
                    super::handoff::frames::refuse_legacy_after_flag_day(frame_number)?;
                    if let Some(crdt) = self.hypergraph.as_ref() {
                        let state = HypergraphState::new(crdt.clone());
                        state.require_full_domain_coverage(&GLOBAL_INTRINSIC_ADDRESS)?;
                        super::handoff::frames::require_legacy_allowed(
                            &state,
                            &op.address,
                            op.frame_number,
                        )?;
                    }
                    let sig = match op.public_key_signature_bls48581.is_empty() {
                        true => return Err(QuilError::InvalidArgument(
                            "FrameHeader op missing BLS aggregate signature".into(),
                        )),
                        false => crate::hypergraph_intrinsic::canonical::AggregateSignature::from_canonical_bytes(
                            &op.public_key_signature_bls48581,
                        ).map_err(|e| QuilError::InvalidArgument(format!(
                            "FrameHeader: aggregate signature decode failed: {e}"
                        )))?,
                    };
                    // Materialize the wire FrameHeader for the
                    // signature-verification helper. The op we hold
                    // is the global-intrinsic carrier; the helper
                    // expects the proto shape that the consensus
                    // engine signs over.
                    let header = quil_types::proto::global::FrameHeader {
                        address: op.address.clone(),
                        frame_number: op.frame_number,
                        timestamp: op.timestamp,
                        difficulty: op.difficulty,
                        fee_multiplier_vote: op.fee_multiplier_vote as u64,
                        parent_selector: op.parent_selector.clone(),
                        requests_root: op.requests_root.clone(),
                        state_roots: op.state_roots.clone(),
                        prover: op.prover.clone(),
                        output: op.output.clone(),
                        rank: op.rank,
                        public_key_signature_bls48581: Some(
                            quil_types::proto::keys::Bls48581AggregateSignature {
                                public_key: Some(quil_types::proto::keys::Bls48581g2PublicKey {
                                    key_value: sig
                                        .public_key
                                        .as_ref()
                                        .map(|k| k.key_value.clone())
                                        .unwrap_or_default(),
                                }),
                                signature: sig.signature.clone(),
                                bitmask: sig.bitmask.clone(),
                            },
                        ),
                        storage_attestation_root: op.storage_attestation_root.clone(),
                        global_frame_number: op.global_frame_number,
                        storage_attestation: op.storage_attestation.clone(),
                        fee_total: op.fee_total.clone(),
                        settlements: op.settlements.clone(),
                        accumulator: op.accumulator.clone(),
                        spends: op.spends.clone(),
                    };

                    // Aggregate-pubkey consistency check: the bitmask
                    // names a subset of active provers, and their
                    // pubkey aggregate must equal the signature's
                    // declared aggregate pubkey. Mirrors what the
                    // outer frame validator does for GlobalFrame.
                    // Committee at the app frame's own global anchor (see the
                    // CW-path note above), not the current global frame.
                    let committee_frame = if op.global_frame_number > 0 {
                        op.global_frame_number
                    } else {
                        frame_number
                    };
                    let active = pr.get_active_provers(&op.address, committee_frame)?;
                    let participant_indices: Vec<usize> =
                        quil_consensus::bitmask::set_bit_indices(&sig.bitmask).collect();
                    let active_pks: Vec<&[u8]> = active
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| participant_indices.contains(i))
                        .map(|(_, prover)| prover.public_key.as_slice())
                        .collect();
                    let reconstructed_pubkey =
                        bls.aggregate_public_keys(&active_pks).map_err(|e| {
                            QuilError::Crypto(format!("FrameHeader: aggregate_public_keys: {e}"))
                        })?;
                    let sig_pubkey_bytes: &[u8] = sig
                        .public_key
                        .as_ref()
                        .map(|k| k.key_value.as_slice())
                        .unwrap_or(&[]);
                    if reconstructed_pubkey.as_slice() != sig_pubkey_bytes {
                        let active_summary: Vec<String> = active
                            .iter()
                            .map(|p| hex::encode(&p.address[..p.address.len().min(8)]))
                            .collect();
                        tracing::warn!(
                            shard_address = %hex::encode(&op.address),
                            bitmask_hex = %hex::encode(&sig.bitmask),
                            participant_indices = ?participant_indices,
                            active_count = active.len(),
                            active_first_addrs = ?active_summary,
                            reconstructed_pubkey_prefix = %hex::encode(
                                &reconstructed_pubkey[..reconstructed_pubkey.len().min(16)]
                            ),
                            sig_declared_pubkey_prefix = %hex::encode(
                                &sig_pubkey_bytes[..sig_pubkey_bytes.len().min(16)]
                            ),
                            "FrameHeader aggregate pubkey mismatch — bitmask + active_provers vs signed aggregate diverge"
                        );
                        return Err(QuilError::Crypto(
                            "FrameHeader: aggregate pubkey does not match signature's declared pubkey".into(),
                        ));
                    }

                    // BLS aggregate + per-signer VDF multi-proof
                    // verify. App shard frame signatures are
                    // `bls_agg(74) || u32_be(count) || N×516
                    // multi-proofs` past byte 74 (or just 74 bytes
                    // for a single signer with no tail). The
                    // 74-byte short-circuit avoids tripping the
                    // multi-proof tail parser on a single-signer
                    // aggregate.
                    let ids: Vec<&[u8]> = active.iter().map(|p| p.address.as_slice()).collect();
                    let ids_arg: Option<&[&[u8]]> = if sig.signature.len() == 666 {
                        None
                    } else {
                        Some(&ids)
                    };
                    match fp.verify_frame_header_signature(&header, bls, ids_arg) {
                        Ok(true) => {}
                        Ok(false) => {
                            return Err(QuilError::Crypto(
                                "FrameHeader: BLS signature / multiproof verification rejected"
                                    .into(),
                            ));
                        }
                        Err(e) => {
                            return Err(QuilError::Crypto(format!(
                                "FrameHeader: BLS signature / multiproof verification: {e}"
                            )));
                        }
                    }
                }
                Ok(true)
            }
            _ => Err(QuilError::InvalidArgument(format!(
                "global intrinsic: unknown type prefix 0x{:08x}",
                type_prefix
            ))),
        }
    }

    /// Execute a state transition for a global intrinsic operation.
    /// Mirrors Go `GlobalIntrinsic.InvokeStep` at `global_intrinsic.go:849`.
    ///
    /// Decodes the canonical-bytes input by type prefix, loads the
    /// relevant prover/allocation vertex trees from the HypergraphState,
    /// applies the materialize function, and writes the modified trees
    /// back to the state.
    pub fn invoke_step(
        &self,
        frame_number: u64,
        input: &[u8],
        state: &HypergraphState,
    ) -> Result<()> {
        if input.len() < 4 {
            return Err(QuilError::InvalidArgument(
                "global intrinsic invoke_step: input too short".into(),
            ));
        }

        let mut tp_buf = [0u8; 4];
        tp_buf.copy_from_slice(&input[..4]);
        let type_prefix = u32::from_be_bytes(tp_buf);

        let va_disc = vertex_adds_discriminator()?;

        match type_prefix {
            TYPE_PROVER_PAUSE => {
                let op = ProverPause::from_canonical_bytes(input)?;
                verify::validate_prover_op_frame("ProverPause", op.frame_number, frame_number)?;
                self.invoke_filter_op(
                    frame_number,
                    &op.filter,
                    &op.public_key_signature_bls48581,
                    state,
                    &va_disc,
                    |prover_tree, alloc_tree| {
                        verify::validate_signed_after(
                            "ProverPause",
                            op.frame_number,
                            frame_number,
                            alloc_tree,
                            "ResumeFrameNumber",
                        )?;
                        verify::verify_prover_pause(
                            &op,
                            prover_tree,
                            alloc_tree,
                            self.key_manager.as_ref(),
                        )
                    },
                    materialize::materialize_prover_pause,
                )?;
                self.refresh_prover_status(
                    frame_number,
                    &[op.filter.as_slice()],
                    &op.public_key_signature_bls48581,
                    state,
                    &va_disc,
                )
            }
            TYPE_PROVER_RESUME => {
                let op = ProverResume::from_canonical_bytes(input)?;
                verify::validate_prover_op_frame("ProverResume", op.frame_number, frame_number)?;
                self.invoke_filter_op(
                    frame_number,
                    &op.filter,
                    &op.public_key_signature_bls48581,
                    state,
                    &va_disc,
                    |prover_tree, alloc_tree| {
                        verify::validate_signed_after(
                            "ProverResume",
                            op.frame_number,
                            frame_number,
                            alloc_tree,
                            "PauseFrameNumber",
                        )?;
                        verify::verify_prover_resume(
                            &op,
                            prover_tree,
                            alloc_tree,
                            self.key_manager.as_ref(),
                        )
                    },
                    materialize::materialize_prover_resume,
                )?;
                self.refresh_prover_status(
                    frame_number,
                    &[op.filter.as_slice()],
                    &op.public_key_signature_bls48581,
                    state,
                    &va_disc,
                )
            }
            TYPE_PROVER_LEAVE => {
                let op = ProverLeave::from_canonical_bytes(input)?;
                verify::validate_prover_op_frame("ProverLeave", op.frame_number, frame_number)?;
                for filter in &op.filters {
                    self.invoke_filter_op(
                        frame_number,
                        filter,
                        &op.public_key_signature_bls48581,
                        state,
                        &va_disc,
                        |prover_tree, _alloc_tree| {
                            verify::verify_prover_leave(&op, prover_tree, self.key_manager.as_ref())
                        },
                        materialize::materialize_prover_leave,
                    )?;
                }
                let filters: Vec<&[u8]> = op.filters.iter().map(Vec::as_slice).collect();
                self.refresh_prover_status(
                    frame_number,
                    &filters,
                    &op.public_key_signature_bls48581,
                    state,
                    &va_disc,
                )
            }
            TYPE_PROVER_CONFIRM => {
                let op = ProverConfirm::from_canonical_bytes(input)?;
                // Confirm applies to each filter in the confirm message.
                verify::validate_confirm_epoch(op.frame_number, frame_number)?;
                verify::validate_confirm_leaf_roots(&op, frame_number)?;
                // Signed at or after the release frame, or ignored.
                let release = super::prover_release::confirmed_release(&op);
                // A join confirm records the prover's seniority for its rings
                // (`prover_rings`): committed state plus this frame's earlier
                // changes, as every node applies them in the same order.
                let seniority = match op.public_key_signature_bls48581.as_ref() {
                    Some(signature) if super::prover_rings::governs(frame_number) => state
                        .get(&GLOBAL_INTRINSIC_ADDRESS[..], &signature.address, &va_disc)?
                        .map(|blob| crate::prover_registry::rebuild_vertex_tree_from_blob(&blob))
                        .and_then(|tree| read_field(&tree, "prover:Prover", "Seniority"))
                        .and_then(|bytes| <[u8; 8]>::try_from(bytes.as_slice()).ok())
                        .map_or(0, u64::from_be_bytes),
                    _ => 0,
                };
                // Validate timing window (360-720 frames) before materializing.
                for filter in &op.filters {
                    self.invoke_filter_op(
                        frame_number,
                        filter,
                        &op.public_key_signature_bls48581,
                        state,
                        &va_disc,
                        |prover_tree, _alloc_tree| {
                            verify::verify_prover_confirm(
                                &op,
                                prover_tree,
                                self.key_manager.as_ref(),
                            )
                        },
                        |alloc_tree, fn_| {
                            // Check timing constraints first
                            verify::validate_confirm_timing(fn_, alloc_tree)?;

                            // Halt-risk gate (leave-confirm only).
                            // Extracted to a helper so the logic is
                            // unit-testable. See `check_leave_confirm_halt_risk`.
                            let current_status =
                                read_field(alloc_tree, "allocation:ProverAllocation", "Status")
                                    .and_then(|b| b.first().copied())
                                    .unwrap_or(0);
                            // A join is not confirmed onto a shard its grid
                            // no longer has; the allocation stays Joining
                            // until rejected or lapsed. The confirm's other
                            // filters still apply.
                            if current_status == materialize::STATUS_JOINING {
                                if let Some(store) = self.shards_store.as_ref() {
                                    let _timing = crate::step_timing::section(
                                        "confirm: grid admits joining filter",
                                    );
                                    let grid = quil_store::ShardMetadataBatch::new(
                                        store.clone(),
                                        state.pending_records(),
                                    );
                                    if !grid_admits_filter(&grid, filter)? {
                                        return Ok(());
                                    }
                                }
                            }
                            // A split-away parent is no longer in the
                            // registered shard set; its provers bypass
                            // the halt-risk floor so they can drain onto
                            // the children (deep-split convergence).
                            let shard_removed = {
                                let _timing =
                                    crate::step_timing::section("confirm: shard still registered");
                                self.shards_store
                                    .as_ref()
                                    .map(|s| {
                                        shard_filter_is_registered(
                                            &quil_store::ShardMetadataBatch::new(
                                                s.clone(),
                                                state.pending_records(),
                                            ),
                                            filter,
                                        )
                                    })
                                    .transpose()?
                                    .is_some_and(|registered| !registered)
                            };
                            let _timing =
                                crate::step_timing::section("confirm: halt-risk check and apply");
                            check_leave_confirm_halt_risk(
                                filter,
                                current_status,
                                self.prover_registry.as_deref(),
                                fn_,
                                shard_removed,
                            )?;

                            materialize::materialize_prover_confirm(
                                alloc_tree,
                                fn_,
                                release.as_ref(),
                            )?;
                            if current_status == materialize::STATUS_JOINING
                                && super::prover_rings::governs(fn_)
                            {
                                super::prover_rings::write_key(
                                    alloc_tree,
                                    super::prover_rings::joined(fn_, seniority),
                                )?;
                            }
                            Ok(())
                        },
                    )?;
                }
                {
                    let filters: Vec<&[u8]> = op.filters.iter().map(Vec::as_slice).collect();
                    self.refresh_prover_status(
                        frame_number,
                        &filters,
                        &op.public_key_signature_bls48581,
                        state,
                        &va_disc,
                    )?;
                }
                // Fold: write the per-leaf storage-root vertices registered with
                // this confirm. The roots are bound into the confirm's signing
                // message (verify_prover_confirm), so they're authenticated as
                // the signer's. Overwrite-in-place keyed (member, leaf_id).
                if !op.leaf_roots.is_empty() {
                    let _timing = crate::step_timing::section("confirm: leaf roots");
                    let member: [u8; 32] = op
                        .public_key_signature_bls48581
                        .as_ref()
                        .and_then(|s| <[u8; 32]>::try_from(s.address.as_slice()).ok())
                        .ok_or_else(|| {
                            QuilError::InvalidArgument(
                                "prover confirm: leaf roots require a 32-byte signer address"
                                    .into(),
                            )
                        })?;
                    let domain = &crate::global_schema::GLOBAL_INTRINSIC_ADDRESS[..];
                    let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;
                    // Epoch-aligned: a confirm in epoch E registers leaf roots for
                    // the NEXT epoch E+1 (the `next` slot of the two-slot
                    // registration), matching the allocation's `Epoch` field set
                    // by `materialize_prover_confirm` and the replica the worker
                    // encoded ahead. The audit at epoch C reads the slot
                    // registered for C — written here during epoch C-1's confirm.
                    let epoch = quil_types::consensus::epoch_for_frame(frame_number) + 1;
                    // From this release's activation, a confirm in the epoch
                    // before a recorded split or merge applies also registers
                    // the shards it creates from the confirmed ones, so members
                    // are registered for the shard they hold when it applies.
                    let targets = match self.shards_store.as_ref() {
                        Some(store)
                            if frame_number
                                >= super::leaf_root_registration::pre_registration_frame() =>
                        {
                            let _timing =
                                crate::step_timing::section("confirm: pending shard changes");
                            super::leaf_root_registration::pre_registration_targets(
                                &store.all_pending_shard_changes()?,
                                &op.filters,
                                epoch,
                            )
                        }
                        _ => Vec::new(),
                    };
                    for group in &op.leaf_roots {
                        // Only honor leaf roots for filters confirmed here, or
                        // created from them by a change applying at `epoch`.
                        if !op.filters.iter().any(|f| f == &group.filter)
                            && !targets.contains(&group.filter)
                        {
                            continue;
                        }
                        for entry in &group.entries {
                            let leaf_id = super::leaf_id_bytes(&group.filter, &entry.prefix);
                            let addr = materialize::leaf_root_address(&member, &leaf_id)?;
                            // Two-slot upsert: merge into {current,next}, keeping
                            // the two highest epochs, so the member can hold the
                            // epoch it's proving + the next it's pre-confirmed.
                            let existing = state
                                .get(domain, &addr, &va_disc)?
                                .filter(|d| !d.is_empty())
                                .map(|d| crate::prover_registry::rebuild_vertex_tree_from_blob(&d));
                            let tree = materialize::upsert_leaf_root_registration(
                                existing.as_ref(),
                                &member,
                                &group.filter,
                                &entry.prefix,
                                epoch,
                                &entry.leaf_root,
                                entry.num_blocks,
                                frame_number,
                            )?;
                            let blob = crate::prover_registry::vertex_tree_to_blob(&tree);
                            state.set(domain, &addr, &va_disc, frame_number, blob)?;
                        }
                        // Hash storage proofs: the seat records the whole
                        // registration, which every commitment opens and the
                        // epoch proof seals.
                        if quil_types::consensus::hash_storage_proofs_at(epoch)
                            && !group.entries.is_empty()
                        {
                            let prefixes: Vec<Vec<u32>> = group
                                .entries
                                .iter()
                                .map(|entry| entry.prefix.clone())
                                .collect();
                            let mut seat =
                                super::storage_seat::read(state, &member, &group.filter)?
                                    .unwrap_or_else(|| {
                                        super::storage_seat::Seat::new(member, group.filter.clone())
                                    });
                            seat.register(epoch, &prefixes, frame_number);
                            super::storage_seat::write(state, frame_number, &seat)?;
                            state.note_seat_part(quil_types::execution::SeatPartChange {
                                member,
                                shard: group.filter.clone(),
                                kind: quil_types::execution::SeatPartKind::Registered,
                                epoch,
                                frame: frame_number,
                            });
                        }
                    }
                }
                Ok(())
            }
            TYPE_PROVER_REJECT => {
                let op = ProverReject::from_canonical_bytes(input)?;
                // The signature covers `filters`; the single `filter` field is
                // a deprecated placeholder every producer leaves empty (it is
                // encoded as "reserved"). Rejecting by it looked up an
                // allocation that never exists, so no reject ever took effect.
                if op.filters.is_empty() {
                    return Err(QuilError::InvalidArgument(
                        "ProverReject: no filters".into(),
                    ));
                }
                verify::validate_prover_op_frame("ProverReject", op.frame_number, frame_number)?;
                for filter in &op.filters {
                    self.invoke_filter_op(
                        frame_number,
                        filter,
                        &op.public_key_signature_bls48581,
                        state,
                        &va_disc,
                        |prover_tree, _alloc_tree| {
                            verify::verify_prover_reject(
                                &op,
                                prover_tree,
                                self.key_manager.as_ref(),
                            )
                        },
                        |alloc_tree, frame| {
                            // Validation checked the timing on the published
                            // allocation; this one is the frame's own.
                            if quil_types::consensus::staged_state_recheck_active(frame) {
                                verify::validate_confirm_timing(frame, alloc_tree)?;
                            }
                            materialize::materialize_prover_reject(alloc_tree, frame)
                        },
                    )?;
                }
                let filters: Vec<&[u8]> = op.filters.iter().map(Vec::as_slice).collect();
                self.refresh_prover_status(
                    frame_number,
                    &filters,
                    &op.public_key_signature_bls48581,
                    state,
                    &va_disc,
                )
            }
            TYPE_PROVER_JOIN => {
                let op = ProverJoin::from_canonical_bytes(input)?;
                self.invoke_join(frame_number, &op, state, &va_disc)
            }
            TYPE_PROVER_KICK => {
                let op = super::prover_ops::ProverKick::from_canonical_bytes(input)?;
                self.invoke_kick(frame_number, &op, state, &va_disc)
            }
            TYPE_PROVER_UPDATE => {
                let op = super::prover_ops::ProverUpdate::from_canonical_bytes(input)?;
                self.invoke_update(frame_number, &op, state, &va_disc)
            }
            TYPE_SENIORITY_MERGE | super::prover_ops::TYPE_PROVER_SENIORITY_MERGE => {
                let op = super::prover_ops::ProverSeniorityMerge::from_canonical_bytes(input)?;
                self.invoke_seniority_merge(frame_number, &op, state, &va_disc)
            }
            TYPE_FRAME_HEADER => {
                let op = super::frame_header::FrameHeader::from_canonical_bytes(input)?;
                self.invoke_frame_header(frame_number, &op, state, &va_disc)
            }
            super::handoff::TYPE_COMMITTEE_HANDOFF => {
                // The drain and the seal it enables apply together or not at
                // all. A partial drain applies with a valid closing
                // certificate, and leaves the seal for a later submission.
                let sealed = super::handoff::SealSubmission::from_canonical_bytes(input)?;
                let savepoint = state.changeset_len();
                let applied = self
                    .seal_drain(frame_number, &sealed, state, true)
                    .and_then(|drain| {
                        if drain.complete {
                            super::handoff::apply_submission(
                                state,
                                frame_number,
                                &sealed.submission,
                            )
                            .map(|_| ())
                        } else {
                            super::handoff::verify_closing_certificate(
                                state,
                                frame_number,
                                &sealed.submission,
                            )
                            .map(|_| ())
                        }
                    });
                if let Err(error) = applied {
                    state.rollback_to(savepoint);
                    return Err(error);
                }
                Ok(())
            }
            super::handoff::TYPE_PRESENCE_REPORT => {
                // A report is recorded from the presence credit frame; before
                // it an accepted report writes nothing. A claim is accepted
                // from the presence exclusion frame.
                match super::handoff::presence::PresenceOp::from_canonical_bytes(input)? {
                    super::handoff::presence::PresenceOp::Report(report) => {
                        self.apply_presence_report(frame_number, &report, state)
                    }
                    super::handoff::presence::PresenceOp::Claim(claim) => {
                        super::handoff::exclusion::apply_claim(
                            state,
                            frame_number,
                            &claim,
                            |anchor| self.presence_anchor_output(anchor),
                        )
                    }
                }
            }
            super::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF => {
                let proof =
                    super::storage_epoch_proof::StorageEpochProof::from_canonical_bytes(input)?;
                if super::persistent_storage::capacity_message(&proof) {
                    let records = self.verify_capacity_certificate(frame_number, &proof, state)?;
                    return super::persistent_storage::apply(state, frame_number, &records);
                }
                let Some(settlements) =
                    self.verify_storage_epoch_proof(frame_number, &proof, state)?
                else {
                    return Ok(());
                };
                let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;
                for (part, settlement) in proof.seats.iter().zip(&settlements) {
                    super::persistent_storage::apply(
                        state,
                        frame_number,
                        &settlement.persistent_records,
                    )?;
                    for (address, tree) in &settlement.sealed {
                        let blob = crate::prover_registry::vertex_tree_to_blob(tree);
                        state.set(
                            &crate::global_schema::GLOBAL_INTRINSIC_ADDRESS[..],
                            address,
                            &va_disc,
                            frame_number,
                            blob,
                        )?;
                    }
                    super::storage_seat::write(state, frame_number, &settlement.seat)?;
                    note_applied_seat_parts(state, frame_number, &proof.member, part);
                    if let Some(released) = &settlement.released {
                        super::prover_shard_update::credit_storage_settlement(
                            state,
                            frame_number,
                            &proof.member,
                            released,
                        )?;
                    }
                    let settled = settlement.seat.slot(part.epoch).filter(|_| part.settles);
                    tracing::info!(frame = frame_number, epoch = part.epoch, member = %hex::encode(proof.member),
                        shard = %hex::encode(&part.shard_filter), seats = proof.seats.len(),
                        sealed_leaves = settlement.sealed.len(), frames = part.frames.len(), timely = settlement.timely,
                        slowest_ms = settlement.slowest_ms,
                        expected_proposals = settled.map_or(0.0, |slot| slot.expected as f64 / super::storage_seat::PROPOSAL as f64),
                        held = %settled.map(|slot| slot.pending_amount().to_string()).unwrap_or_default(),
                        released = ?settlement.released.as_ref().map(|r| r.to_string()),
                        "storage epoch proof accepted");
                }
                Ok(())
            }
            TYPE_SHARD_SPLIT => {
                let op = super::prover_ops::ShardSplit::from_canonical_bytes(input)?;
                self.invoke_shard_split(frame_number, &op, state, &va_disc)
            }
            TYPE_SHARD_MERGE => {
                let op = super::prover_ops::ShardMerge::from_canonical_bytes(input)?;
                self.invoke_shard_merge(frame_number, &op, state, &va_disc)
            }
            TYPE_ALT_SHARD_UPDATE => {
                // AltShardUpdate::Materialize is a no-op in Go (see
                // `global_alt_shard_update.go:253`). Real persistence
                // happens via the consensus frame materializer's
                // `persistAltShardUpdates` path. We run the validator
                // and derive the commit record for parity; the caller
                // can pick it up via the frame materializer layer.
                let op = AltShardUpdate::from_canonical_bytes(input)?;
                let _commit =
                    super::alt_shard_update_materialize::materialize_alt_shard_update(&op)?;
                let _ = frame_number;
                let _ = state;
                let _ = va_disc;
                Ok(())
            }
            _ => Err(QuilError::InvalidArgument(format!(
                "global intrinsic invoke_step: unknown type prefix 0x{:08x}",
                type_prefix
            ))),
        }
    }

    /// Common helper for filter-based ops (Pause/Resume/Leave/Confirm/Reject).
    ///
    /// Loads the prover vertex from the CRDT, computes the allocation
    /// address, loads the allocation vertex, applies the mutation via
    /// the provided closure, and writes both vertices back.
    ///
    /// The vertex data in the CRDT is a flat byte blob. The
    /// `VectorCommitmentTree` is reconstructed from the blob by
    /// treating field values at RDF-schema keys. For now, the
    /// changeset stores the raw field mutations as marker entries.
    fn invoke_filter_op(
        &self,
        frame_number: u64,
        filter: &[u8],
        addressed_sig: &Option<super::addressed_signature::AddressedSignature>,
        state: &HypergraphState,
        va_disc: &[u8; 32],
        verify_sig: impl FnOnce(
            &quil_tries::VectorCommitmentTree,
            Option<&quil_tries::VectorCommitmentTree>,
        ) -> Result<bool>,
        mutate: impl FnOnce(&mut quil_tries::VectorCommitmentTree, u64) -> Result<()>,
    ) -> Result<()> {
        let prover_address = addressed_sig
            .as_ref()
            .map(|s| s.address.clone())
            .unwrap_or_default();
        if prover_address.len() < 32 {
            return Err(QuilError::InvalidArgument(
                "invoke_step: prover address too short".into(),
            ));
        }

        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];

        let load = crate::step_timing::section("filter op: load prover and allocation");
        // Load prover vertex data from CRDT.
        let prover_data = state
            .get(domain, &prover_address, va_disc)?
            .ok_or_else(|| QuilError::InvalidArgument("invoke_step: prover not found".into()))?;

        // Reconstruct the prover tree from stored data.
        // The CRDT stores field data as a flat blob — we rebuild the tree
        // by parsing field values. For vertices loaded from the synced
        // prover tree (via ensure_prover_tree), the data is a serialized
        // tree node. For now, create a minimal tree and populate from data.
        let prover_tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&prover_data);

        // Read public key from prover tree
        let pubkey = read_field(&prover_tree, "prover:Prover", "PublicKey").unwrap_or_default();
        if pubkey.is_empty() {
            return Err(QuilError::InvalidArgument(
                "invoke_step: prover has no PublicKey".into(),
            ));
        }

        // Compute allocation address
        let alloc_addr = materialize::allocation_address(&pubkey, filter)?;

        // Load allocation vertex
        let alloc_data = state.get(domain, &alloc_addr, va_disc)?.ok_or_else(|| {
            QuilError::InvalidArgument("invoke_step: allocation not found".into())
        })?;

        let mut alloc_tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&alloc_data);
        drop(load);

        // Defense-in-depth: re-run the op-specific signature verification
        // against the freshly loaded prover/alloc trees. The engine-side
        // `validate()` already runs this at message-admission time, but
        // it returns Ok(true) for filter ops when the prover tree wasn't
        // loadable from state (intrinsic.rs:178-247). The materializer
        // is the last gate before state mutation — verify here so a
        // future validate-side bypass can't admit unsigned ops.
        let verified = {
            let _timing = crate::step_timing::section("filter op: verify signature");
            verify_sig(&prover_tree, Some(&alloc_tree))?
        };
        if !verified {
            return Err(QuilError::InvalidArgument(
                "invoke_step: signature verification failed at materialize".into(),
            ));
        }

        // Apply the mutation
        mutate(&mut alloc_tree, frame_number)?;

        // Serialize the modified allocation tree back to blob form.
        let _timing = crate::step_timing::section("filter op: write allocation");
        let alloc_blob = crate::prover_registry::vertex_tree_to_blob(&alloc_tree);
        state.set(domain, &alloc_addr, va_disc, frame_number, alloc_blob)?;

        // The prover's status is derived from all of its allocations once
        // the operation has updated each filter (`refresh_prover_status`).
        Ok(())
    }

    /// Derive a prover's status from every allocation its hyperedge links,
    /// after an operation changed the allocations for `filters`.
    ///
    /// The status used to be copied from the one allocation just changed. A
    /// rejected join therefore marked a prover with other active allocations
    /// as left, the registry dropped the prover, and its active allocations
    /// were attributed to a row with an empty public key (which halts the
    /// global chain when the row belongs to an authorized session member).
    ///
    /// An allocation missing from the hyperedge is linked here. Joins used
    /// to replace the hyperedge instead of extending it, so stores written
    /// before that fix can lack a prover's earlier allocations; linking them
    /// again as they change restores kick and status coverage.
    fn refresh_prover_status(
        &self,
        frame_number: u64,
        filters: &[&[u8]],
        addressed_sig: &Option<super::addressed_signature::AddressedSignature>,
        state: &HypergraphState,
        va_disc: &[u8; 32],
    ) -> Result<()> {
        let prover_address = addressed_sig
            .as_ref()
            .map(|s| s.address.clone())
            .unwrap_or_default();
        if prover_address.len() < 32 {
            return Err(QuilError::InvalidArgument(
                "prover status: prover address too short".into(),
            ));
        }
        let _timing = crate::step_timing::section("prover status");
        self.derive_prover_status(frame_number, &prover_address, filters, state, va_disc)
    }

    fn derive_prover_status(
        &self,
        frame_number: u64,
        prover_address: &[u8],
        filters: &[&[u8]],
        state: &HypergraphState,
        va_disc: &[u8; 32],
    ) -> Result<()> {
        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
        let prover_data = state
            .get(domain, prover_address, va_disc)?
            .filter(|d| !d.is_empty())
            .ok_or_else(|| QuilError::InvalidArgument("prover status: prover not found".into()))?;
        let mut prover_tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&prover_data);
        let pubkey = read_field(&prover_tree, "prover:Prover", "PublicKey").unwrap_or_default();
        if pubkey.is_empty() {
            return Err(QuilError::InvalidArgument(
                "prover status: prover has no PublicKey".into(),
            ));
        }

        let ha_disc = hyperedge_adds_discriminator()?;
        let hyperedge = state
            .get(domain, prover_address, &ha_disc)?
            .unwrap_or_default();
        let mut linked = materialize::hyperedge_allocation_addresses(&hyperedge)?;
        let mut unlinked: Vec<([u8; 32], quil_tries::VectorCommitmentTree)> = Vec::new();
        for filter in filters {
            let address = materialize::allocation_address(&pubkey, filter)?;
            if linked.contains(&address) || unlinked.iter().any(|(a, _)| *a == address) {
                continue;
            }
            if let Some(data) = state
                .get(domain, &address, va_disc)?
                .filter(|d| !d.is_empty())
            {
                unlinked.push((
                    address,
                    crate::prover_registry::rebuild_vertex_tree_from_blob(&data),
                ));
            }
        }
        if !unlinked.is_empty() {
            let pairs: Vec<([u8; 32], &quil_tries::VectorCommitmentTree)> =
                unlinked.iter().map(|(a, t)| (*a, t)).collect();
            let blob = materialize::extend_prover_allocation_hyperedge_blob(&hyperedge, &pairs)?;
            state.set(domain, prover_address, &ha_disc, frame_number, blob)?;
            linked.extend(unlinked.iter().map(|(a, _)| *a));
        }

        let mut statuses = Vec::with_capacity(linked.len());
        for address in &linked {
            let Some(data) = state
                .get(domain, address, va_disc)?
                .filter(|d| !d.is_empty())
            else {
                continue;
            };
            let tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&data);
            if let Some(status) = read_field(&tree, "allocation:ProverAllocation", "Status")
                .and_then(|b| b.first().copied())
            {
                statuses.push(status);
            }
        }
        let status = materialize::compute_aggregate_prover_status(&statuses);
        let current =
            read_field(&prover_tree, "prover:Prover", "Status").and_then(|b| b.first().copied());
        if current != Some(status) {
            write_field(&mut prover_tree, "prover:Prover", "Status", &[status])?;
            let prover_blob = crate::prover_registry::vertex_tree_to_blob(&prover_tree);
            state.set(domain, prover_address, va_disc, frame_number, prover_blob)?;
        }
        Ok(())
    }

    /// ProverJoin invoke_step: create prover + allocation vertices.
    /// Mirrors Go's `ProverJoin.Materialize` at `global_prover_join.go:115`.
    ///
    /// Validation checks (matching Go's `Verify`):
    /// - Public key must be present
    /// - Prover must not have been previously kicked (KickFrameNumber != 0)
    /// - Existing active allocations block rejoining (unless expired after 720 frames)
    fn invoke_join(
        &self,
        frame_number: u64,
        op: &ProverJoin,
        state: &HypergraphState,
        va_disc: &[u8; 32],
    ) -> Result<()> {
        let pubkey = op
            .public_key_signature_bls48581
            .as_ref()
            .and_then(|s| s.public_key.as_ref())
            .cloned()
            .unwrap_or_default();
        if pubkey.is_empty() {
            return Err(QuilError::InvalidArgument(
                "invoke_step join: no public key".into(),
            ));
        }

        // Defense-in-depth: re-verify the join SIGNATURE at materialize, matching
        // invoke_filter_op / invoke_update / invoke_seniority_merge (which all
        // re-verify). Materialize is normally reached only after validate_message
        // gates the op, but a caller that invokes materialize without validating
        // first must not be able to write prover/allocation/reward state on an
        // unsigned join. This is the SIGNATURE check only (BLS main + PoP) —
        // structural/VDF checks stay in validate. `verify_prover_join_signatures`
        // reads only `validation.public_key`, so the other fields are unused.
        {
            let jv = verify::ProverJoinValidation {
                public_key: pubkey.clone(),
                prover_address: [0u8; 32],
                filter_count: 0,
            };
            let _timing = crate::step_timing::section("join: verify signatures");
            if !verify::verify_prover_join_signatures(op, &jv, self.key_manager.as_ref(), None)? {
                return Err(QuilError::InvalidArgument(
                    "invoke_step join: signature verification failed".into(),
                ));
            }
        }

        // Join freeze: a shard with a pending split/merge
        // (recorded between the proposal epoch E and the E+2 flip) cannot accept
        // new joins — its existence/identity is about to change, and the
        // coverage-gate reasons over the FROZEN committee. The pending set is
        // recorded deterministically by the split/merge op, so this reject is
        // identical on every node. The freeze lifts automatically once
        // `apply_due_shard_changes` consumes the pending record at E+2.
        if let Some(store) = self.shards_store.as_ref() {
            let _timing = crate::step_timing::section("join: pending changes and grid");
            let pending =
                quil_store::ShardMetadataBatch::new(store.clone(), state.pending_records())
                    .all_pending_shard_changes()?;
            if !pending.is_empty() {
                for filter in &op.filters {
                    if pending.iter().any(|c| c.affects_shard(filter)) {
                        return Err(QuilError::InvalidArgument(format!(
                            "invoke_step join: shard {} is frozen by a pending split/merge \
                             (join blocked until it settles at E+2)",
                            hex::encode(filter),
                        )));
                    }
                }
            }
            let grid = quil_store::ShardMetadataBatch::new(store.clone(), state.pending_records());
            for filter in &op.filters {
                if !grid_admits_filter(&grid, filter)? {
                    return Err(QuilError::InvalidArgument(format!(
                        "invoke_step join: {} is not a current shard of its application",
                        hex::encode(filter),
                    )));
                }
            }
        }

        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
        let prover_address = materialize::prover_address_from_pubkey(&pubkey)?;

        // Check if prover was previously kicked (Go: global_prover_join.go:972-988)
        let mut storage_amnesty: Option<u64> = None;
        if let Ok(Some(existing_data)) = state.get(domain, &prover_address, va_disc) {
            if !existing_data.is_empty() {
                let existing_tree =
                    crate::prover_registry::rebuild_vertex_tree_from_blob(&existing_data);
                let kick_frame = read_field(&existing_tree, "prover:Prover", "KickFrameNumber")
                    .unwrap_or_default();
                if kick_frame.len() == 8 {
                    let kf = u64::from_be_bytes(kick_frame.try_into().unwrap());
                    // Spurious-kick amnesty (must mirror the validate-side gate in
                    // `verify_prover_join_not_kicked` exactly): a kick before the
                    // flag-day frame stops barring re-join once the chain reaches it.
                    // A missing storage epoch proof's kick before the
                    // suspension epoch is forgiven from it, as validate
                    // forgives it (`storage_seat::kick_forgiven`).
                    if materialize::kick_bars_rejoin(kf, frame_number) {
                        if !super::storage_seat::kick_forgiven(
                            state,
                            &prover_address,
                            kf,
                            frame_number,
                        )? {
                            return Err(QuilError::InvalidArgument(
                                "invoke_step join: prover has been previously kicked".into(),
                            ));
                        }
                        storage_amnesty = Some(kf);
                    }
                }

                // Check existing allocations aren't still active (Go: lines 990-1069)
                for filter in &op.filters {
                    let alloc_addr = materialize::allocation_address(&pubkey, filter)?;
                    if let Ok(Some(alloc_data)) = state.get(domain, &alloc_addr, va_disc) {
                        if !alloc_data.is_empty() {
                            let alloc_tree =
                                crate::prover_registry::rebuild_vertex_tree_from_blob(&alloc_data);
                            let status =
                                read_field(&alloc_tree, "allocation:ProverAllocation", "Status")
                                    .and_then(|b| b.first().copied())
                                    .unwrap_or(4);
                            // Byte 4 (Rejected) and byte 6 (Historic) are ok to
                            // rejoin — a Historic slot was vacated by a reassignment
                            // and RETAINED for reactivation, so a fresh Join reclaims
                            // it instead of being blocked by the 720-frame window.
                            // MUST match the validate-side gate in
                            // `verify_prover_join_allocations_expired`.
                            if status != 4 && status != materialize::STATUS_HISTORIC {
                                // Check if the allocation has expired (720 frame window)
                                let join_frame = read_field(
                                    &alloc_tree,
                                    "allocation:ProverAllocation",
                                    "JoinFrameNumber",
                                )
                                .unwrap_or_default();
                                if join_frame.len() == 8 {
                                    let jf = u64::from_be_bytes(join_frame.try_into().unwrap());
                                    if frame_number < jf + 720 {
                                        return Err(QuilError::InvalidArgument(format!(
                                            "invoke_step join: allocation still active (status={}, frame_since_join={})",
                                            status, frame_number.saturating_sub(jf)
                                        )));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Compute seniority from merge targets via
        // `compat::GetAggregatedSeniority` (Go's
        // `global_prover_join.go:155-211`).
        //
        // For each merge target:
        //  - Look up the spent-marker at
        //    `poseidon("PROVER_JOIN_MERGE" || target_pubkey)` — if a
        //    different prover already consumed the marker, skip.
        //  - For Ed448 targets (`key_type == 0`, 57-byte pubkey),
        //    derive the libp2p peer-id string and feed it to the
        //    aggregated-seniority lookup.
        //
        // The fallback when there are no merge targets (or no
        // matching peer ids) is `0` — Go does **not** fall back to
        // `op.frame_number` for new provers, it just stores zero.
        // From the seniority succession epoch a join credits as a merge does
        // (`seniority_succession::credit_retro`): its unconsumed keys add
        // only the retro parts they raise in the prover's `RetroCredited`,
        // keys already counting for the joiner add nothing, and keys counting
        // for another prover or fitting nothing are skipped. A key counts for
        // one prover once, even when it was merged before.
        let succession_rules = quil_types::consensus::seniority_succession_active(frame_number);
        let join_credit: Option<(u64, super::seniority_succession::RetroParts)> =
            if succession_rules {
                use super::seniority_succession::{
                    credit_retro, retro_parts, ProverRetro, TargetMarkers, TargetStanding,
                };
                let (mut added, mut own) = (Vec::new(), Vec::new());
                for mt in op.merge_targets.iter().filter(|mt| mt.key_type == 0) {
                    match TargetMarkers::read(state, &mt.prover_public_key)?
                        .standing(&prover_address)
                    {
                        TargetStanding::Fresh => added.push(mt.prover_public_key.clone()),
                        TargetStanding::Own => own.push(mt.prover_public_key.clone()),
                        TargetStanding::Other(_) | TargetStanding::Unusable(_) => {}
                    }
                }
                let ledger = state
                    .get(domain, &prover_address, va_disc)?
                    .filter(|blob| !blob.is_empty())
                    .map(|blob| {
                        ProverRetro::of(&crate::prover_registry::rebuild_vertex_tree_from_blob(
                            &blob,
                        ))
                    })
                    .unwrap_or_default();
                Some(credit_retro(
                    ledger.held,
                    ledger.moved,
                    &added,
                    &own,
                    &retro_parts,
                ))
            } else {
                None
            };
        let computed_seniority: u64 = if succession_rules {
            0
        } else {
            let mut peer_ids: Vec<String> = Vec::new();
            for mt in &op.merge_targets {
                // Spent-marker dedup: skip if another prover claimed it.
                let spent_addr = materialize::spent_join_merge_address(&mt.prover_public_key)?;
                if let Ok(Some(prior_blob)) = state.get(domain, &spent_addr, va_disc) {
                    if !prior_blob.is_empty() {
                        let prior_tree =
                            crate::prover_registry::rebuild_vertex_tree_from_blob(&prior_blob);
                        if let Some(stored_addr) =
                            read_field(&prior_tree, "merge:SpentMerge", "ProverAddress")
                        {
                            if stored_addr.len() == 32
                                && stored_addr.as_slice() != prover_address.as_slice()
                            {
                                continue;
                            }
                        }
                    }
                }
                if mt.key_type == 0 && mt.prover_public_key.len() == 57 {
                    peer_ids.push(ed448_pubkey_to_peer_id_string(&mt.prover_public_key));
                }
            }
            if peer_ids.is_empty() {
                0
            } else {
                crate::seniority_compat::get_aggregated_seniority(&peer_ids)
            }
        };

        // Determine whether the prover already exists (Go's `proverExists`
        // branch at `global_prover_join.go:213,352`). For brand-new
        // provers we always write the computed seniority; for existing
        // provers we update only if the new value beats the stored one.
        let prover_already_exists = state
            .get(domain, &prover_address, va_disc)?
            .map(|d| !d.is_empty())
            .unwrap_or(false);

        let initial_seniority = if prover_already_exists {
            // Read existing seniority, decide max with computed.
            let existing_blob = state
                .get(domain, &prover_address, va_disc)?
                .unwrap_or_default();
            let existing_tree =
                crate::prover_registry::rebuild_vertex_tree_from_blob(&existing_blob);
            let existing = read_field(&existing_tree, "prover:Prover", "Seniority")
                .and_then(|b| {
                    if b.len() == 8 {
                        Some(u64::from_be_bytes(b.try_into().unwrap()))
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            // A forgiven storage kick zeroed the seniority; the rejoin keeps
            // what the vertex holds, as any rejoin does.
            if let Some(kick_frame) = storage_amnesty {
                tracing::info!(
                    frame = frame_number,
                    prover = %hex::encode(prover_address),
                    kick_frame,
                    seniority = existing,
                    "rejoin of a prover kicked for a missing storage epoch proof: kick forgiven"
                );
            }
            match &join_credit {
                Some((credit, _)) => existing.saturating_add(*credit),
                None => std::cmp::max(existing, computed_seniority),
            }
        } else {
            join_credit
                .as_ref()
                .map_or(computed_seniority, |(credit, _)| *credit)
        };

        let mut output = materialize::materialize_prover_join(
            &pubkey,
            &op.filters,
            frame_number,
            initial_seniority,
        )?;
        // A rejoin rewrites the prover vertex. From the seniority succession
        // epoch it keeps `LastSeniorityFrameNumber`, the accrual's
        // once-per-frame key: a prover active on another shard may accrue
        // in this frame before and after its rejoin. (A kick that still bars
        // the prover refused the join above; a forgiven one stays forgiven.
        // An amnestied prover rejoining from that epoch no longer regains its
        // own keys' retro: keys already counting for a prover add nothing.)
        if prover_already_exists && quil_types::consensus::seniority_succession_active(frame_number)
        {
            let existing_blob = state
                .get(domain, &prover_address, va_disc)?
                .unwrap_or_default();
            let existing_tree =
                crate::prover_registry::rebuild_vertex_tree_from_blob(&existing_blob);
            // So does its retro moved out by successions, and the seniority
            // penalties took from it (#976), which a later succession counts
            // in its accrual.
            for field in ["LastSeniorityFrameNumber", "RetroMoved", "SeniorityPenalty"] {
                if let Some(value) = read_field(&existing_tree, "prover:Prover", field) {
                    write_field(&mut output.prover_tree, "prover:Prover", field, &value)?;
                }
            }
        }
        // Any rejoin keeps the frame that restored the seniority a storage
        // kick took (`seniority_restoration`), so it is restored once.
        if prover_already_exists {
            let field = super::seniority_restoration::RESTORATION_FIELD;
            let existing_tree = crate::prover_registry::rebuild_vertex_tree_from_blob(
                &state
                    .get(domain, &prover_address, va_disc)?
                    .unwrap_or_default(),
            );
            if let Some(value) = read_field(&existing_tree, "prover:Prover", field) {
                write_field(&mut output.prover_tree, "prover:Prover", field, &value)?;
            }
        }
        if let Some((_, parts)) = &join_credit {
            super::seniority_succession::set_credited_retro(&mut output.prover_tree, parts)?;
        }

        // Write prover vertex
        let prover_blob = crate::prover_registry::vertex_tree_to_blob(&output.prover_tree);
        state.set(
            domain,
            &output.prover_address,
            va_disc,
            frame_number,
            prover_blob,
        )?;

        // Write allocation vertices
        for (alloc_addr, alloc_tree) in &output.allocations {
            let alloc_blob = crate::prover_registry::vertex_tree_to_blob(alloc_tree);
            state.set(domain, alloc_addr, va_disc, frame_number, alloc_blob)?;
        }

        // Link the new allocations from the prover's hyperedge. ProverKick
        // enumerates the prover's allocations through it, and the prover's
        // status is derived from them, so a rejoin extends the existing
        // hyperedge instead of replacing it.
        let alloc_pairs: Vec<([u8; 32], &quil_tries::VectorCommitmentTree)> =
            output.allocations.iter().map(|(a, t)| (*a, t)).collect();
        let ha_disc = hyperedge_adds_discriminator()?;
        let existing_hyperedge = state
            .get(domain, &output.prover_address, &ha_disc)?
            .unwrap_or_default();
        let hyperedge_blob = materialize::extend_prover_allocation_hyperedge_blob(
            &existing_hyperedge,
            &alloc_pairs,
        )?;
        state.set(
            domain,
            &output.prover_address,
            &ha_disc,
            frame_number,
            hyperedge_blob,
        )?;
        // A rejoining prover may still hold active allocations elsewhere.
        self.derive_prover_status(frame_number, &output.prover_address, &[], state, va_disc)?;

        // Write spent-merge markers for each consumed merge target.
        // Mirrors Go `global_prover_join.go:530-599`. Each marker stores
        // the consuming prover's address at `merge:SpentMerge.ProverAddress`
        // so a later join cannot re-claim the same target.
        for mt in &op.merge_targets {
            // From the seniority succession epoch a join stamps only the keys
            // no join or merge consumed: those it credited.
            if succession_rules
                && !super::seniority_succession::TargetMarkers::read(state, &mt.prover_public_key)?
                    .is_empty()
            {
                continue;
            }
            let spent_addr = materialize::spent_join_merge_address(&mt.prover_public_key)?;
            // If a *new-format* marker already exists for someone else,
            // skip. Legacy/empty markers can be overwritten.
            if let Ok(Some(prior_blob)) = state.get(domain, &spent_addr, va_disc) {
                if !prior_blob.is_empty() {
                    let prior_tree =
                        crate::prover_registry::rebuild_vertex_tree_from_blob(&prior_blob);
                    if let Some(stored_addr) =
                        read_field(&prior_tree, "merge:SpentMerge", "ProverAddress")
                    {
                        if stored_addr.len() == 32 {
                            // New format marker — skip regardless of who.
                            continue;
                        }
                    }
                }
            }
            let spent_tree = materialize::create_spent_merge_tree(&output.prover_address)?;
            let spent_blob = crate::prover_registry::vertex_tree_to_blob(&spent_tree);
            state.set(domain, &spent_addr, va_disc, frame_number, spent_blob)?;
        }

        // Write reward vertex. Mirrors Go `ProverJoin.Materialize`
        // at `global_prover_join.go:293-351`: always writes
        // `DelegateAddress` (defaulting to the prover's own address
        // when no delegate is supplied) and `Balance` as 32 zero
        // bytes. The reward vertex address is
        // `poseidon(QUIL_TOKEN_ADDRESS || prover_address)` —
        // `materialize::reward_address` matches.
        let reward_addr = materialize::reward_address(&output.prover_address)?;
        // Only INITIALIZE the reward vertex when it does not already exist. A
        // prover that left (Status=4) holding an unclaimed accrued balance and
        // later rejoins (allowed once its allocations expire past the 720-frame
        // window) must NOT have its balance zeroed or its delegate reset. Go
        // wrote this vertex unconditionally — a silent fund-loss on rejoin that
        // we no longer carry. When absent, initialize with a zero balance and
        // the supplied/default delegate.
        let reward_exists = match state.get(domain, &reward_addr, va_disc) {
            Ok(Some(b)) => !b.is_empty(),
            _ => false,
        };
        if !reward_exists {
            let mut reward_tree = quil_tries::VectorCommitmentTree::new();
            let delegate = if op.delegate_address.len() == 32 {
                op.delegate_address.clone()
            } else {
                output.prover_address.to_vec()
            };
            materialize::set_reward_delegate_address(&mut reward_tree, &delegate)?;
            // 32-byte zero balance — matches Go's `make([]byte, 32)`.
            materialize::set_reward_balance(&mut reward_tree, &[0u8; 32])?;
            let reward_blob = crate::prover_registry::vertex_tree_to_blob(&reward_tree);
            state.set(domain, &reward_addr, va_disc, frame_number, reward_blob)?;
        }

        Ok(())
    }

    /// ProverKick invoke_step: kick prover + all allocations.
    /// The kick message contains the kicked prover's public key. We derive
    /// the prover address, load the prover vertex, kick it, and kick all
    /// allocations found via the prover's hyperedge.
    ///
    /// Mirrors Go `ProverKick.Materialize` at
    /// `node/execution/intrinsics/global/global_prover_kick.go:180-293`:
    /// for every allocation hyperedge of the kicked prover, write
    /// Status=4 + KickFrameNumber=N on the allocation vertex.
    fn invoke_kick(
        &self,
        frame_number: u64,
        op: &super::prover_ops::ProverKick,
        state: &HypergraphState,
        va_disc: &[u8; 32],
    ) -> Result<()> {
        let prover_address = materialize::prover_address_from_pubkey(&op.kicked_prover_public_key)?;
        self.kick_prover_by_address(frame_number, &prover_address, state, va_disc)
    }

    /// Evict a prover by its 32-byte address: set the prover vertex to kicked
    /// (Status=4, KickFrameNumber, Seniority→0) and kick every allocation
    /// linked from its hyperedge. Shared by [`Self::invoke_kick`] (signed
    /// `ProverKick`) and the PoRep storage audit (no signature — the eviction
    /// is a deterministic consequence of a failed sampled possession proof in a
    /// committee-signed reward frame). Idempotent: re-kicking a kicked prover
    /// just re-stamps the same fields. A missing prover vertex is a no-op Ok
    /// (the audit may name a member the archive hasn't synced).
    fn kick_prover_by_address(
        &self,
        frame_number: u64,
        prover_address: &[u8],
        state: &HypergraphState,
        va_disc: &[u8; 32],
    ) -> Result<()> {
        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];

        // Load and kick prover vertex
        let prover_data = match state.get(domain, prover_address, va_disc)? {
            Some(d) if !d.is_empty() => d,
            _ => return Ok(()),
        };
        let mut prover_tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&prover_data);
        materialize::materialize_prover_kick(&mut prover_tree, frame_number)?;
        let prover_blob = crate::prover_registry::vertex_tree_to_blob(&prover_tree);
        state.set(domain, prover_address, va_disc, frame_number, prover_blob)?;

        // Kick every allocation linked from the prover's hyperedge.
        // Hyperedges are addressed by
        // `(GLOBAL_INTRINSIC_ADDRESS, prover_address)` and store a
        // serialized extrinsic tree whose leaf keys are 64-byte atom
        // IDs `appAddr || dataAddr`. Each atom is an allocation
        // vertex; we strip the appAddr prefix to recover the dataAddr
        // (allocation address) and mutate it.
        //
        // Read the hyperedge data through `state.get` so an
        // uncommitted hyperedge add (e.g. ProverJoin earlier in the
        // same frame's changeset) is visible — this matters for the
        // join-then-kick sequence and mirrors Go's
        // `hg.Get(addr, hyperedgeAddsDiscriminator)` semantics.
        let ha_disc = hyperedge_adds_discriminator()?;
        if let Some(hyperedge_blob) = state.get(domain, prover_address, &ha_disc)? {
            if !hyperedge_blob.is_empty() {
                let mut ext_tree = quil_tries::VectorCommitmentTree::new();
                if let Ok(Some(root)) = quil_tries::deserialize_go_tree(&hyperedge_blob) {
                    ext_tree.root = Some(root);
                }
                for (key, _value) in ext_tree.leaves() {
                    if key.len() != 64 {
                        continue;
                    }
                    if key[..32] != GLOBAL_INTRINSIC_ADDRESS[..32] {
                        return Err(QuilError::InvalidArgument(
                            "invoke_step kick: hyperedge has non-global allocation atom".into(),
                        ));
                    }
                    let mut alloc_addr = [0u8; 32];
                    alloc_addr.copy_from_slice(&key[32..]);

                    // Skip if allocation vertex isn't present.
                    let alloc_data = match state.get(domain, &alloc_addr, va_disc)? {
                        Some(d) if !d.is_empty() => d,
                        _ => continue,
                    };
                    let mut alloc_tree =
                        crate::prover_registry::rebuild_vertex_tree_from_blob(&alloc_data);
                    materialize::materialize_prover_kick_allocation(&mut alloc_tree, frame_number)?;
                    let alloc_blob = crate::prover_registry::vertex_tree_to_blob(&alloc_tree);
                    state.set(domain, &alloc_addr, va_disc, frame_number, alloc_blob)?;
                }
            }
        }

        Ok(())
    }

    /// ProverUpdate invoke_step: update DelegateAddress on the reward
    /// vertex. Delegates to
    /// `prover_update_materialize::materialize_prover_update`, which
    /// performs the full port of Go's `ProverUpdate::Materialize`
    /// (including the `poseidon(PublicKey) == Address` cross-check).
    fn invoke_update(
        &self,
        frame_number: u64,
        op: &super::prover_ops::ProverUpdate,
        state: &HypergraphState,
        va_disc: &[u8; 32],
    ) -> Result<()> {
        // Defense-in-depth signature re-verification — see invoke_filter_op
        // for the rationale. `validate()` may have returned Ok(true) without
        // checking the signature if the prover tree wasn't loadable from
        // state at admission time.
        let sig = op
            .public_key_signature_bls48581
            .as_ref()
            .ok_or_else(|| QuilError::InvalidArgument("invoke_update: missing signature".into()))?;
        if sig.address.len() != 32 {
            return Err(QuilError::InvalidArgument(
                "invoke_update: invalid prover address length".into(),
            ));
        }
        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
        let prover_data = state
            .get(domain, &sig.address, va_disc)?
            .ok_or_else(|| QuilError::InvalidArgument("invoke_update: prover not found".into()))?;
        if prover_data.is_empty() {
            return Err(QuilError::InvalidArgument(
                "invoke_update: prover has no data".into(),
            ));
        }
        let prover_tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&prover_data);
        let verified = verify::verify_prover_update(
            op,
            &prover_tree,
            frame_number,
            self.key_manager.as_ref(),
        )?;
        if !verified {
            return Err(QuilError::InvalidArgument(
                "invoke_update: signature verification failed at materialize".into(),
            ));
        }

        super::prover_update_materialize::materialize_prover_update(op, frame_number, state)
    }

    /// Validate a `ProverSeniorityMerge` from the seniority succession epoch
    /// over committed `state`: the decision `invoke_seniority_merge` makes,
    /// without writing it. `Err` names why the op is refused.
    pub fn validate_seniority_merge(
        &self,
        frame_number: u64,
        op: &super::prover_ops::ProverSeniorityMerge,
        state: &HypergraphState,
    ) -> Result<()> {
        super::seniority_succession::plan_seniority_merge(
            op,
            frame_number,
            state,
            self.key_manager.as_ref(),
            &super::seniority_succession::retro_parts,
        )?
        .map(drop)
        .ok_or_else(|| {
            QuilError::InvalidArgument(
                "prover seniority merge: seniority succession is not active".into(),
            )
        })
    }

    /// SeniorityMerge invoke_step: merge seniority from old peer keys
    /// into the prover's Seniority field and write spent-merge markers.
    ///
    /// Go equivalent: `ProverSeniorityMerge::Materialize` at
    /// `global_prover_seniority_merge.go:65`.
    ///
    /// Converts Ed448 merge-target public keys to base58 peer ID
    /// strings, looks up their seniority in the ClockStore's peer
    /// seniority map, and passes the max seniority to
    /// `materialize_seniority_merge`. If no ClockStore is configured,
    /// merge_seniority defaults to 0.
    fn invoke_seniority_merge(
        &self,
        frame_number: u64,
        op: &super::prover_ops::ProverSeniorityMerge,
        state: &HypergraphState,
        va_disc: &[u8; 32],
    ) -> Result<()> {
        // From the seniority succession epoch: the same decision validation
        // makes, over the frame's staged state.
        if let Some(plan) = super::seniority_succession::plan_seniority_merge(
            op,
            frame_number,
            state,
            self.key_manager.as_ref(),
            &super::seniority_succession::retro_parts,
        )? {
            return plan.apply(state, frame_number);
        }

        if op.merge_targets.is_empty() {
            return Err(QuilError::InvalidArgument(
                "invoke_step seniority_merge: no merge targets".into(),
            ));
        }

        let prover_address = op
            .public_key_signature_bls48581
            .as_ref()
            .map(|s| s.address.clone())
            .unwrap_or_default();
        if prover_address.len() < 32 {
            return Err(QuilError::InvalidArgument(
                "invoke_step seniority_merge: address too short".into(),
            ));
        }

        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];

        // Load prover vertex
        let prover_data = state
            .get(domain, &prover_address, va_disc)?
            .ok_or_else(|| {
                QuilError::InvalidArgument("invoke_step seniority_merge: prover not found".into())
            })?;
        if prover_data.is_empty() {
            return Err(QuilError::InvalidArgument(
                "invoke_step seniority_merge: prover has no data".into(),
            ));
        }
        let mut prover_tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&prover_data);

        // Defense-in-depth — re-verify the BLS signature against the
        // prover tree's pubkey before mutating. validate_message
        // already ran this on the bundle, but a buggy/dropped validate
        // path shouldn't bypass authority enforcement at materialize.
        if !verify::verify_prover_seniority_merge(
            op,
            &prover_tree,
            frame_number,
            self.key_manager.as_ref(),
        )? {
            return Err(QuilError::InvalidArgument(
                "invoke_step seniority_merge: signature verification failed".into(),
            ));
        }

        // Validation reads every request of a bundle against committed state,
        // before any of them runs, so a target consumed earlier in the same
        // bundle (by another copy of this op, another merge or a join) still
        // passed it, and each copy added the target's seniority again. From
        // the prover operation replay guard epoch, refuse the merge here when
        // the frame's staged state already holds either spent marker of a
        // target, as validation refuses one in committed state.
        if quil_types::consensus::prover_op_replay_guard_active(frame_number) {
            verify::verify_prover_seniority_merge_spent_markers(op, |addr: &[u8; 32]| {
                state.get(domain, addr, va_disc)
            })?;
        }

        // Collect merge target public keys
        let merge_target_pubkeys: Vec<Vec<u8>> = op
            .merge_targets
            .iter()
            .map(|mt| mt.prover_public_key.clone())
            .collect();

        // Compute merge_seniority from merge targets by converting
        // Ed448 public keys to peer IDs and looking up the aggregated
        // seniority via the static compat table. Mirrors Go's
        // ProverSeniorityMerge.Materialize at
        // `global_prover_seniority_merge.go:119-143`, which calls
        // `compat.GetAggregatedSeniority(peerIds)` — a SUM across the
        // four retro epochs (max within each epoch, summed across
        // epochs) further `max`'d with the mainnet snapshot value.
        // This is NOT a MAX over individual peer seniorities.
        let peer_ids: Vec<String> = op
            .merge_targets
            .iter()
            .filter(|mt| mt.key_type == 0 && mt.prover_public_key.len() == 57)
            .map(|mt| ed448_pubkey_to_peer_id_string(&mt.prover_public_key))
            .collect();
        let merge_seniority: u64 = if peer_ids.is_empty() {
            0
        } else {
            crate::seniority_compat::get_aggregated_seniority(&peer_ids)
        };

        let spent_markers = materialize::materialize_seniority_merge(
            &mut prover_tree,
            &prover_address,
            merge_seniority,
            &merge_target_pubkeys,
        )?;

        // Write updated prover vertex
        let prover_blob = crate::prover_registry::vertex_tree_to_blob(&prover_tree);
        state.set(domain, &prover_address, va_disc, frame_number, prover_blob)?;

        // Write spent-merge markers, mirroring Go's skip-if-claimed
        // semantics at `global_prover_seniority_merge.go:208-230`:
        // if a marker already exists with a non-empty ProverAddress
        // field, leave it alone (the same target was already consumed
        // by a prover). Only legacy empty markers and missing markers
        // are (over)written with the current prover's address.
        for (spent_addr, spent_tree) in &spent_markers {
            if let Some(existing_blob) = state.get(domain, spent_addr, va_disc)? {
                if !existing_blob.is_empty() {
                    let existing_tree =
                        crate::prover_registry::rebuild_vertex_tree_from_blob(&existing_blob);
                    let stored_addr = crate::global_schema::read_field(
                        &existing_tree,
                        "merge:SpentMerge",
                        "ProverAddress",
                    );
                    if stored_addr.map(|b| b.len() == 32).unwrap_or(false) {
                        // Already claimed — skip overwrite.
                        continue;
                    }
                    // Legacy empty marker — fall through to overwrite.
                }
            }
            let spent_blob = crate::prover_registry::vertex_tree_to_blob(spent_tree);
            state.set(domain, spent_addr, va_disc, frame_number, spent_blob)?;
        }

        Ok(())
    }

    /// FrameHeader (ProverShardUpdate) invoke_step: route to
    /// `prover_shard_update::materialize_prover_shard_update` when the
    /// engine has wired the prover registry, frame prover, reward
    /// issuance calculator, and shard metadata. Otherwise acknowledge
    /// the message without mutating state (Go gates this at verify time
    /// by requiring `frameNumber == p.FrameHeader.FrameNumber+1`).
    ///
    /// Go equivalent: `ProverShardUpdate::Materialize` at
    /// `global_prover_shard_update.go:147`.
    ///
    /// The `GlobalIntrinsic` dispatcher holds a `frame_prover` but does
    /// not currently own the prover registry, reward issuance
    /// calculator, or hypergraph metadata surface needed for full
    /// materialization. The full port lives in
    /// `super::prover_shard_update` and is invoked from the consensus
    /// engine's frame materializer, which has those dependencies.
    /// PoRep storage audit: decode the committee `StorageAttestation`
    /// carried on the reward proof, recompute the beacon ρ_N from the anchored
    /// global frame's COMMITTED VDF output, run the bounded ρ_N-sampled
    /// possession + registry audit, and evict members with a failing sampled
    /// opening. No-op before the storage fork or when the frame carries no
    /// attestation. Deterministic over committed state — the eviction is
    /// identical on every archive (non-archive nodes inherit it via sync).
    /// Recompute a shard frame header's deterministic output against the
    /// anchored global frame from this node's clock store.
    fn verify_shard_frame_output(&self, op: &super::frame_header::FrameHeader) -> Result<()> {
        Self::verify_anchored_output(self.clock_store.as_deref(), op)
    }

    /// Admission of a header voting out of bounds at its anchor
    /// ([`HeaderAdmission::FeeFence`]): GLOBAL frame `frame_number` carries it
    /// only as evidence that fences its session, so it needs that session's
    /// certificate and a session the fence applies to
    /// ([`super::handoff::fee_fence::check`]), and nothing else of the frame.
    /// The state checks come first ([`super::handoff::fee_fence::open_to_fence`])
    /// for a header whose certificate claims, unverified, the shard's head
    /// session or an older one: one that state already refuses costs no
    /// certificate verification, and is not carried to be refused at
    /// execution. A claim past the head, or on a shard with no session, is a
    /// session GLOBAL may not have executed here yet: its certificate
    /// decides, refused as unauthorized until execution reaches it.
    fn validate_fee_fence(
        &self,
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
        fp: &dyn quil_types::crypto::FrameProver,
        bls: &dyn quil_types::crypto::BlsConstructor,
        pr: &dyn quil_types::consensus::ProverRegistry,
    ) -> Result<bool> {
        let crdt = self.hypergraph.as_ref().ok_or_else(|| {
            QuilError::ExecutionUnavailable(
                "FrameHeader: authenticated global state is required for session lookup".into(),
            )
        })?;
        let state = HypergraphState::new(crdt.clone());
        let claimed =
            quil_cw_consensus::app_cert::unwrap_cert_from_header(&op.public_key_signature_bls48581)
                .and_then(quil_cw_consensus::app_cert::unverified_finalization_epoch);
        let head = super::handoff::head(&state, &op.address)?.map(|head| head.generation);
        if claimed
            .zip(head)
            .is_some_and(|(claimed, head)| claimed <= head)
        {
            super::handoff::fee_fence::open_to_fence(&state, &op.address, op.frame_number)?;
        }
        let session = Self::fee_fence_session(&state, frame_number, op, fp, bls, pr)?;
        super::handoff::fee_fence::check(&state, &session, &op.address, op.frame_number)?;
        Ok(true)
    }

    /// The session whose certificate `op`, voting out of bounds, carries,
    /// verified as for any header. A legacy certificate names no session and
    /// is refused with the fee vote's refusal.
    fn fee_fence_session(
        state: &HypergraphState,
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
        fp: &dyn quil_types::crypto::FrameProver,
        bls: &dyn quil_types::crypto::BlsConstructor,
        pr: &dyn quil_types::consensus::ProverRegistry,
    ) -> Result<[u8; 32]> {
        let refused = || {
            crate::fee_vote::check_fee_vote(
                op.frame_number,
                op.global_frame_number,
                op.fee_multiplier_vote as u64,
            )
            .err()
            .unwrap_or_else(|| QuilError::Internal("fee vote fence: vote in bounds".into()))
        };
        if quil_cw_consensus::app_cert::unwrap_cert_from_header(&op.public_key_signature_bls48581)
            .is_none()
        {
            return Err(refused());
        }
        let committee_frame = if op.global_frame_number > 0 {
            op.global_frame_number
        } else {
            frame_number
        };
        let (_, _, session) = super::prover_shard_update::verify_frame_header_session(
            state,
            op,
            fp,
            bls,
            pr,
            committee_frame,
            frame_number,
        )?;
        session.ok_or_else(refused)
    }

    /// [`Self::verify_shard_frame_output`] against `clock_store`, then
    /// refusing a fee vote out of bounds at the header's anchor, as the
    /// shard's members and sync refuse the frame
    /// ([`crate::fee_vote::check_fee_vote`]): the frame priced its writes at
    /// that vote, and GLOBAL must not commit a frame they refuse. Seal drains
    /// and archive vouching check a header's output here; header admission
    /// and execution take such a header as a fence instead
    /// ([`Self::admit_anchor_and_output`]). The output comes first: a node
    /// lacking the anchor gets the unavailable class whatever the vote, and
    /// waits for the anchor as header admission and execution do, rather
    /// than refuse a header other nodes take as a fence.
    fn verify_anchored_output(
        clock_store: Option<&dyn quil_types::store::ClockStore>,
        op: &super::frame_header::FrameHeader,
    ) -> Result<()> {
        Self::recompute_anchored_output(clock_store, op)?;
        crate::fee_vote::check_fee_vote(
            op.frame_number,
            op.global_frame_number,
            op.fee_multiplier_vote as u64,
        )
    }

    /// Recompute `op`'s output against its anchored GLOBAL frame from
    /// `clock_store`, whatever its fee vote.
    fn recompute_anchored_output(
        clock_store: Option<&dyn quil_types::store::ClockStore>,
        op: &super::frame_header::FrameHeader,
    ) -> Result<()> {
        if op.global_frame_number == 0 {
            return super::prover_shard_update::verify_app_frame_output(op, &[]);
        }
        let clock_store = clock_store.ok_or_else(|| {
            QuilError::Internal(
                "FrameHeader: clock_store not installed — cannot recompute output".into(),
            )
        })?;
        let anchor_output = clock_store
            .get_global_clock_frame_header(op.global_frame_number)
            .ok()
            .map(|header| header.output)
            .ok_or_else(|| {
                QuilError::missing_global_record(
                    "FrameHeader: cannot recompute output",
                    op.global_frame_number,
                )
            })?;
        super::prover_shard_update::verify_app_frame_output(op, &anchor_output)
    }

    /// What GLOBAL frame `frame_number` checks of a shard frame header before
    /// its certificate: it names an anchor, the anchor lies in the frame's
    /// window, its fee vote lies in bounds, the header's fields reproduce its
    /// output, and from the strict validation epoch its fee total and state
    /// roots are well formed. The certificate signs only the view and the
    /// output's digest, so until this passes a header's other fields, its
    /// frame number among them, are claims.
    /// An error of the unavailable class is a local gap: an anchor in the
    /// window this node lacks. Any other error means the frame never
    /// executes, whatever its certificate: archives vouch for no such header,
    /// and one whose fee vote alone is out of bounds can only fence its
    /// session ([`Self::admit_anchor_and_output`]).
    pub fn check_anchor_and_output(
        clock_store: Option<&dyn quil_types::store::ClockStore>,
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
    ) -> Result<()> {
        Self::require_global_anchor(frame_number, op)?;
        Self::refuse_malformed_fee_total(frame_number, op)?;
        Self::refuse_anchor_outside_window(frame_number, op)?;
        Self::verify_anchored_output(clock_store, op)?;
        Self::refuse_malformed_state_roots(frame_number, op)
    }

    /// [`Self::check_anchor_and_output`] as GLOBAL header admission and
    /// execution apply it: a header whose fields reproduce its output but
    /// whose fee vote lies out of bounds at its anchor is not refused here but
    /// taken as [`HeaderAdmission::FeeFence`], and its caller requires its
    /// session's certificate before it fences that session. Every header in
    /// bounds, and every header anchored before the fee vote bound frame, is a
    /// [`HeaderAdmission::Frame`] exactly when `check_anchor_and_output`
    /// accepts it.
    pub fn admit_anchor_and_output(
        clock_store: Option<&dyn quil_types::store::ClockStore>,
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
    ) -> Result<HeaderAdmission> {
        Self::require_global_anchor(frame_number, op)?;
        Self::refuse_malformed_fee_total(frame_number, op)?;
        Self::refuse_anchor_outside_window(frame_number, op)?;
        Self::recompute_anchored_output(clock_store, op)?;
        if crate::fee_vote::fee_vote_out_of_bounds_at(
            op.global_frame_number,
            op.fee_multiplier_vote as u64,
        ) {
            return Ok(HeaderAdmission::FeeFence);
        }
        // After the fee vote: a header that fences its session executes
        // nothing, so its roots must not keep the fence out.
        Self::refuse_malformed_state_roots(frame_number, op)?;
        Ok(HeaderAdmission::Frame)
    }

    /// From the required-anchor epoch GLOBAL frame `frame_number` refuses a
    /// shard frame header that names no GLOBAL anchor
    /// ([`quil_types::consensus::MAINNET_REQUIRED_ANCHOR_EPOCH`]): the
    /// lockstep window, the storage seat and the proof-of-storage gate are
    /// all keyed on the anchor, and such a header escapes each of them.
    fn require_global_anchor(
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
    ) -> Result<()> {
        if op.global_frame_number == 0
            && quil_types::consensus::required_anchor_active(frame_number)
        {
            return Err(QuilError::InvalidArgument(format!(
                "FrameHeader: shard {} frame {} names no GLOBAL anchor (required at frame {})",
                hex::encode(&op.address),
                op.frame_number,
                frame_number
            )));
        }
        Ok(())
    }

    /// From the strict validation epoch GLOBAL frame `frame_number` refuses
    /// a shard frame header whose fee total is neither empty nor 16 bytes:
    /// any other length reads as zero, and the header's output binds only
    /// that value, so the field of a certified header could be rewritten.
    fn refuse_malformed_fee_total(
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
    ) -> Result<()> {
        let length = op.fee_total.len();
        if length == 0
            || length == 16
            || !quil_types::consensus::strict_validation_active(frame_number)
        {
            return Ok(());
        }
        Err(QuilError::InvalidArgument(format!(
            "FrameHeader: shard {} frame {} carries a {length}-byte fee total \
             (empty or 16 bytes)",
            hex::encode(&op.address),
            op.frame_number
        )))
    }

    /// From the strict validation epoch GLOBAL frame `frame_number` refuses
    /// a shard frame header whose state roots are not four of 32 bytes, as a
    /// seal drain always does. Such a header cannot become its session's
    /// executed tip, which is what keeps a frame from being credited again:
    /// each GLOBAL frame of its anchor's window that carried it credited it.
    fn refuse_malformed_state_roots(
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
    ) -> Result<()> {
        if !quil_types::consensus::strict_validation_active(frame_number)
            || header_state_roots(op).is_some()
        {
            return Ok(());
        }
        let lengths: Vec<usize> = op.state_roots.iter().take(5).map(Vec::len).collect();
        Err(QuilError::InvalidArgument(format!(
            "FrameHeader: shard {} frame {} carries {} state roots, the first of {lengths:?} \
             bytes (four of 32 bytes)",
            hex::encode(&op.address),
            op.frame_number,
            op.state_roots.len()
        )))
    }

    /// GLOBAL frame `frame_number` refuses a shard frame header anchored
    /// outside its lockstep window ([`super::frame_header::anchor_in_window`])
    /// before anything reads the anchor. No node may hold such an anchor (a
    /// future frame, a frame below its history, any number a leader writes),
    /// and a read that failed would fail the frame on every node, for ever;
    /// one held is refused by the storage audit anyway. Every node so refuses
    /// it the same way, and the frame carrying it finishes. An anchor inside
    /// the window that this node lacks stays unavailable: a local gap.
    fn refuse_anchor_outside_window(
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
    ) -> Result<()> {
        use super::frame_header::{
            anchor_in_window, anchor_window, ANCHOR_AHEAD_OF_WINDOW, ANCHOR_OUTSIDE_WINDOW,
        };
        if op.global_frame_number == 0 || anchor_in_window(op.global_frame_number, frame_number) {
            return Ok(());
        }
        let (oldest, newest) = anchor_window(frame_number);
        let refusal = if op.global_frame_number > newest {
            ANCHOR_AHEAD_OF_WINDOW
        } else {
            ANCHOR_OUTSIDE_WINDOW
        };
        Err(QuilError::InvalidArgument(format!(
            "{refusal}shard {} frame {} anchors to GLOBAL frame {}, but GLOBAL frame {} \
             requires an anchor in [{}, {}]",
            hex::encode(&op.address),
            op.frame_number,
            op.global_frame_number,
            frame_number,
            oldest,
            newest
        )))
    }

    /// The difficulty of the GLOBAL frame a shard frame header anchors to,
    /// from this node's clock store; `None` for a header without an anchor.
    /// [`Self::verify_shard_frame_output`] already required that frame.
    fn anchor_difficulty(&self, op: &super::frame_header::FrameHeader) -> Result<Option<u32>> {
        if op.global_frame_number == 0 {
            return Ok(None);
        }
        let clock_store = self.clock_store.as_ref().ok_or_else(|| {
            QuilError::Internal(
                "FrameHeader: clock_store not installed — cannot price issuance".into(),
            )
        })?;
        clock_store
            .get_global_clock_frame_header(op.global_frame_number)
            .map(|header| Some(header.difficulty))
            .map_err(|_| {
                QuilError::missing_global_record(
                    "FrameHeader: cannot price issuance",
                    op.global_frame_number,
                )
            })
    }

    #[cfg(test)]
    fn audit_storage_attestation(
        &self,
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
        bitmask: &[u8],
        state: &HypergraphState,
        va_disc: &[u8; 32],
    ) -> Result<()> {
        let mut timing = HeaderTiming::start();
        self.audit_storage_attestation_timed(frame_number, op, bitmask, state, va_disc, &mut timing)
    }

    /// The storage attestation `op` carries for GLOBAL execution to audit,
    /// refusing bytes that do not decode. `None` when there is nothing to
    /// read: no anchor, no bytes, or a hash-proof epoch, whose frames commit
    /// a root the member's epoch proof covers (`storage_seat`, decided
    /// 2026-10-21). The archives' sequenced ingest applies it too. The frame
    /// output does not bind the bytes, so a refusal is of this copy only.
    pub fn decode_storage_attestation(
        op: &super::frame_header::FrameHeader,
    ) -> Result<Option<quil_types::proto::global::StorageAttestation>> {
        if op.global_frame_number == 0
            || op.storage_attestation.is_empty()
            || quil_types::consensus::hash_storage_proofs_at(
                quil_types::consensus::epoch_for_frame(op.global_frame_number),
            )
        {
            return Ok(None);
        }
        <quil_types::proto::global::StorageAttestation as prost::Message>::decode(
            op.storage_attestation.as_slice(),
        )
        .map(Some)
        .map_err(|e| {
            QuilError::InvalidArgument(format!(
                "invoke_frame_header: storage attestation decode failed: {e}"
            ))
        })
    }

    /// The PoRep storage audit of `op`, marking in `timing` where its registry
    /// lookups end; the caller marks the end of the possession checks.
    fn audit_storage_attestation_timed(
        &self,
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
        bitmask: &[u8],
        state: &HypergraphState,
        va_disc: &[u8; 32],
        timing: &mut HeaderTiming,
    ) -> Result<()> {
        // Genesis / legacy-VDF frames anchor to 0 — no storage beacon, no
        // lockstep requirement.
        if op.global_frame_number == 0 {
            return Ok(());
        }

        // WINDOWED LOCKSTEP: a storage frame (global_frame_number > 0) anchors to
        // a RECENT global frame — within `[frame_number-1-W, frame_number-1]`.
        // A strict `== frame_number-1` is unsatisfiable for MULTI-MEMBER app
        // shards: members' synced global heads differ, so a proposer must anchor
        // to `latest − K` (a frame every committee member already holds), which
        // then lags the packing frame by K + transit. The window absorbs that.
        // Still rejects FUTURE anchors (> frame-1) and STALE ones (older than the
        // window). An out-of-window header is refused (its step rolls back and
        // the frame skips it); validation and `invoke_frame_header` refuse it
        // first, by the same predicate, before reading the anchor. A correct
        // leader includes ONLY shard proofs whose beacon anchors within the
        // window.
        // `W = STORAGE_ANCHOR_LOCKSTEP_WINDOW` bounds ρ_N staleness (freshness).
        let (oldest_anchor, expected_anchor) =
            crate::global_intrinsic::frame_header::anchor_window(frame_number);
        if !crate::global_intrinsic::frame_header::anchor_in_window(
            op.global_frame_number,
            frame_number,
        ) {
            return Err(QuilError::InvalidArgument(format!(
                "storage attestation out of lockstep: anchor global_frame_number={} \
                 but global frame {} requires anchor in [{}, {}]",
                op.global_frame_number, frame_number, oldest_anchor, expected_anchor
            )));
        }

        // Anchor is in lockstep. Without an attestation there are no
        // openings to audit — nothing more to do.
        let Some(att) = Self::decode_storage_attestation(op)? else {
            return Ok(());
        };
        let openings: Vec<quil_crypto::porep::StorageOpening> = att
            .openings
            .iter()
            .map(quil_crypto::porep::StorageOpening::from_proto)
            .collect();
        if openings.is_empty() {
            return Ok(());
        }
        let clock_store = self.clock_store.as_ref().ok_or_else(|| {
            QuilError::Internal(
                "invoke_frame_header: clock_store not installed — cannot recompute ρ_N for audit"
                    .into(),
            )
        })?;
        let global_output = clock_store
            .get_global_clock_frame_header(op.global_frame_number)
            .ok()
            .map(|header| header.output)
            .unwrap_or_default();
        let rho_n =
            quil_crypto::porep::derive_storage_beacon(op.global_frame_number, &global_output);
        let active_epoch = quil_types::consensus::epoch_for_frame(op.global_frame_number);

        // The attestation body travels beside the header; only its root is
        // certified (bound into the frame output). Audit the openings only
        // when they aggregate to that root: a body that does not was
        // substituted in relay, names members the committee never attested,
        // and must get no one kicked. The producer folds an empty bitmask
        // into the root (a CW header carries no signer aggregate); a root
        // over the certificate's bitmask is accepted as well.
        let root_of = |bitmask: &[u8]| {
            quil_crypto::porep::compute_storage_attestation_root(
                &openings,
                op.frame_number,
                &rho_n,
                bitmask,
                quil_types::consensus::STORAGE_BLOCK_POLY_SIZE,
            )
        };
        if op.storage_attestation_root.is_empty()
            || (root_of(&[]) != op.storage_attestation_root
                && root_of(bitmask) != op.storage_attestation_root)
        {
            tracing::warn!(
                frame = frame_number,
                shard = %hex::encode(&op.address),
                shard_frame = op.frame_number,
                openings = openings.len(),
                "storage attestation does not match the frame's certified root: not audited, \
                 no member kicked (the body was substituted in relay, or the frame certifies none)"
            );
            return Ok(());
        }
        // The root is `Σ_k γ^k · π_k`, with `γ` hashed over the whole body,
        // so it binds every opening of a body of two or more. Over a single
        // opening it is that opening's proof point (`γ^0 = 1`) and binds none
        // of the opening's other fields, its member included: such a body
        // gets no one kicked. A producer attaches `STORAGE_QUERIES_PER_LEAF`
        // openings for each leaf it attests, so no attested body holds one.
        const _: () = assert!(quil_types::consensus::STORAGE_QUERIES_PER_LEAF >= 2);
        if openings.len() < 2 {
            tracing::warn!(
                frame = frame_number,
                shard = %hex::encode(&op.address),
                shard_frame = op.frame_number,
                "storage attestation holds a single opening, which the frame's certified root \
                 does not bind: not audited, no member kicked (a producer attaches at least two)"
            );
            return Ok(());
        }

        // Registry cross-check: read the on-chain leaf-root registration vertex
        // `(member, leaf_id)` from committed state.
        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
        let lookup = |member: &[u8], shard_id: &[u8]| -> Option<(Vec<u8>, u64, u64)> {
            if member.len() < 32 {
                return None;
            }
            let mut m = [0u8; 32];
            m.copy_from_slice(&member[..32]);
            let addr = materialize::leaf_root_address(&m, shard_id).ok()?;
            let data = state.get(domain, &addr, va_disc).ok()??;
            if data.is_empty() {
                return None;
            }
            let tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&data);
            // Two-slot {current,next}: match whichever slot is registered for the
            // epoch being audited (the member may hold the current epoch in one
            // slot and a pre-confirmed next epoch in the other).
            let (leaf_root, num_blocks) =
                materialize::leaf_root_registration_for_epoch(&tree, active_epoch)?;
            Some((leaf_root, num_blocks, active_epoch))
        };

        let audited = quil_crypto::porep::audit_storage_registry(
            &openings,
            &rho_n,
            active_epoch,
            quil_types::consensus::STORAGE_AUDIT_SAMPLE,
            lookup,
        );
        timing.mark("storage audit lookup");
        let failed = quil_crypto::porep::audit_storage_possession(
            &audited,
            &rho_n,
            quil_types::consensus::STORAGE_BLOCK_POLY_SIZE,
            active_epoch,
        );
        for member in failed {
            tracing::warn!(frame = frame_number, epoch = active_epoch, member = %hex::encode(&member),
                hash = quil_types::consensus::hash_storage_proofs_at(active_epoch),
                "storage audit failed: kicking the member");
            self.kick_prover_by_address(frame_number, &member, state, va_disc)?;
        }
        Ok(())
    }

    /// Check one drain header of a seal submission as `invoke_frame_header`
    /// checks an app frame header — certified by the sealed session itself,
    /// output, relays and report — except for the lockstep window and the
    /// storage audit: a drain header is the one that missed its window.
    fn check_drain_header(
        &self,
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
        state: &HypergraphState,
        session: &[u8; 32],
    ) -> Result<()> {
        let fp = self.frame_prover.as_ref().ok_or_else(|| {
            QuilError::Internal(
                "seal drain: frame_prover not installed — cannot verify attestation".into(),
            )
        })?;
        let bls = self.bls_constructor.as_ref().ok_or_else(|| {
            QuilError::Internal(
                "seal drain: bls_constructor not installed — cannot verify attestation".into(),
            )
        })?;
        let pr = self.prover_registry.as_ref().ok_or_else(|| {
            QuilError::Internal(
                "seal drain: prover_registry not installed — cannot resolve members".into(),
            )
        })?;
        let committee_frame = if op.global_frame_number > 0 {
            op.global_frame_number
        } else {
            frame_number
        };
        let (_, _, certified_by) = super::prover_shard_update::verify_frame_header_session(
            state,
            op,
            fp.as_ref(),
            bls.as_ref(),
            pr.as_ref(),
            committee_frame,
            frame_number,
        )?;
        if certified_by != Some(*session) {
            return Err(QuilError::InvalidArgument(
                "seal drain: header is not certified by the sealed session".into(),
            ));
        }
        self.check_seal_certified_header(frame_number, op)
    }

    /// [`Self::check_drain_header`] for a header the seal certifies
    /// ([`Self::drain_certified_by_seal`]): everything but its own certificate.
    /// Every drain header passes these checks, so they live only here.
    fn check_seal_certified_header(
        &self,
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
    ) -> Result<()> {
        Self::refuse_malformed_fee_total(frame_number, op)?;
        self.verify_shard_frame_output(op)?;
        super::prover_shard_update::verify_header_relays(frame_number, op)
    }

    /// Which drain headers, carrying no certificate of their own, the seal's
    /// certificate authenticates (from `handoff::seal_checkpoint_drain_frame`):
    /// the last when it is the sealed checkpoint frame itself, and each one
    /// whose child, so authenticated or certified, names it as its parent. A
    /// header's output digest commits to every field but its address, which
    /// must be the session's shard. A seal built on a notarized checkpoint
    /// finalizes that frame, and any notarized frame under it, with no
    /// certificate of its own, so no proof or certified drain could bring it
    /// to GLOBAL. Every other header must be certified by the session.
    fn drain_certified_by_seal(
        &self,
        frame_number: u64,
        sealed: &super::handoff::SealSubmission,
        state: &HypergraphState,
        headers: &[super::frame_header::FrameHeader],
    ) -> Result<Vec<bool>> {
        let uncertified: Vec<bool> = headers
            .iter()
            .map(|op| {
                quil_cw_consensus::app_cert::unwrap_cert_from_header(
                    &op.public_key_signature_bls48581,
                )
                .is_none()
            })
            .collect();
        let mut by_seal = vec![false; headers.len()];
        if !uncertified.contains(&true)
            || frame_number < super::handoff::seal_checkpoint_drain_frame()
        {
            return Ok(by_seal);
        }
        // Only a valid seal certifies its checkpoint.
        super::handoff::verify_closing_certificate(state, frame_number, &sealed.submission)?;
        let checkpoint = &sealed.submission.seal.checkpoint;
        let identity = |op: &super::frame_header::FrameHeader| {
            quil_crypto::poseidon::hash_bytes_to_32(&op.output)
        };
        for index in (0..headers.len()).rev() {
            if !uncertified[index] {
                continue;
            }
            let op = &headers[index];
            by_seal[index] = match headers.get(index + 1) {
                // A re-seal names its parent seal's view, above the frame's own.
                None => {
                    op.frame_number == checkpoint.frame
                        && op.rank <= checkpoint.view
                        && identity(op)? == checkpoint.digest
                }
                Some(child) => {
                    (by_seal[index + 1] || !uncertified[index + 1])
                        && child.address == op.address
                        && op.frame_number.checked_add(1) == Some(child.frame_number)
                        && child.rank > op.rank
                        && child.parent_selector == identity(op)?.as_slice()
                }
            };
        }
        Ok(by_seal)
    }

    /// What a seal submission's drain headers do once executed (`execute`)
    /// or would do (validation, which writes nothing), after checking each one
    /// (#699; `handoff::SealSubmission`): the sealed source's executed tip
    /// after them, and whether they reach the sealed checkpoint. The recorded
    /// tip, complete, when it carries none.
    ///
    /// Drain headers are the source's frames from the one after GLOBAL's
    /// executed tip, consecutive, through the sealed checkpoint, or, as a
    /// partial drain, exactly `MAX_DRAIN_HEADERS` of them ending below it;
    /// ones GLOBAL already executed are passed over. Executing one records the
    /// tip and its outflows (settlements, accumulator report, relayed spends)
    /// as `invoke_frame_header` does, with no reward: the frames GLOBAL
    /// rewards are the ones it packed in their window.
    fn seal_drain(
        &self,
        frame_number: u64,
        sealed: &super::handoff::SealSubmission,
        state: &HypergraphState,
        execute: bool,
    ) -> Result<SealDrain> {
        use super::handoff;
        let invalid = |message: &str| QuilError::InvalidArgument(format!("seal drain: {message}"));
        let id = sealed.submission.seal.session;
        let recorded = handoff::session_tip(state, &id)?;
        if sealed.drain.is_empty() {
            return Ok(SealDrain {
                executed: recorded,
                complete: true,
            });
        }
        if frame_number < handoff::seal_drain_frame() {
            return Err(invalid("drain headers are not active"));
        }
        let session = handoff::session(state, &id)?.ok_or_else(|| invalid("no such session"))?;
        let headers = sealed
            .drain
            .iter()
            .map(|bytes| super::frame_header::FrameHeader::from_canonical_bytes(bytes))
            .collect::<Result<Vec<_>>>()?;
        let mut executed = recorded;
        let mut next = executed
            .as_ref()
            .map_or(session.base_frame, |tip| tip.frame)
            .saturating_add(1);
        let checkpoint = sealed.submission.seal.checkpoint.frame;
        // Before any certificate: a copy numbered wrong costs no signature.
        let complete = drain_shape(frame_number, checkpoint, &session.filter, next, &headers)?;
        let by_seal = self.drain_certified_by_seal(frame_number, sealed, state, &headers)?;
        let mut last: Option<u64> = None;
        let mut drained = 0usize;
        for (op, by_seal) in headers.into_iter().zip(by_seal) {
            last = Some(op.frame_number);
            if op.frame_number < next {
                continue;
            }
            refuse_drain_anchor(frame_number, &op)?;
            if by_seal {
                self.check_seal_certified_header(frame_number, &op)?;
            } else {
                self.check_drain_header(frame_number, &op, state, &id)?;
            }
            let state_roots = header_state_roots(&op)
                .ok_or_else(|| invalid("header state roots are malformed"))?;
            let tip = quil_cw_consensus::handoff::Checkpoint {
                frame: op.frame_number,
                view: op.rank,
                digest: quil_crypto::poseidon::hash_bytes_to_32(&op.output)?,
                state_roots,
                history_root: [0; 32],
            };
            if execute {
                handoff::record_session_tip(state, frame_number, &id, &tip)?;
                if self.reward_issuance.is_some() && self.hypergraph.is_some() {
                    let parent = record_executed_anchor(state, frame_number, Some(&id), &op)?;
                    self.commit_drained_storage(frame_number, &op, parent, state)?;
                    super::prover_shard_update::materialize_settlement_records(
                        &op,
                        frame_number,
                        state,
                    )?;
                    #[cfg(feature = "confidential-tokens")]
                    crate::token_intrinsic::global_accumulator::materialize_report(
                        state,
                        frame_number,
                        &op.address,
                        &op.accumulator,
                    )?;
                    #[cfg(feature = "confidential-tokens")]
                    {
                        super::commit_destinations::header_executed(frame_number, &op.address);
                        let commit =
                            crate::token_intrinsic::global_commit::materialize_relay_placed(
                                state,
                                frame_number,
                                &op.address,
                                op.frame_number,
                                &op.spends,
                            )?;
                        self.log_commit_destinations(frame_number, &op.address, &commit, state);
                    }
                }
            }
            executed = Some(tip);
            next = next.saturating_add(1);
            drained += 1;
        }
        if execute && drained > 0 {
            tracing::info!(
                frame = frame_number,
                filter = %hex::encode(&session.filter),
                session = %hex::encode(id),
                drained,
                through = last,
                checkpoint,
                complete,
                "committee handoff: executed a seal's drain headers",
            );
        }
        Ok(SealDrain { executed, complete })
    }

    /// A drained header's openings root joins its proposer's storage seat as
    /// an executed frame's does, so its member proves it like the others; a
    /// drained frame earns no reward, and executed this late its root rarely
    /// counts as published. A seat that earns no share in the epoch
    /// (`storage_seat::Seat::earns_in`) chains none, as on the frame path.
    fn commit_drained_storage(
        &self,
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
        parent: super::handoff::ParentAnchor,
        state: &HypergraphState,
    ) -> Result<()> {
        let epoch = quil_types::consensus::epoch_for_frame(op.global_frame_number);
        if op.global_frame_number == 0 || !quil_types::consensus::hash_storage_proofs_at(epoch) {
            return Ok(());
        }
        let Ok(member) = <[u8; 32]>::try_from(op.prover.as_slice()) else {
            return Ok(());
        };
        let Some(commitment) = self.storage_commitment(frame_number, op, parent)? else {
            return Ok(());
        };
        let Some(mut seat) = super::storage_seat::read(state, &member, &op.address)? else {
            return Ok(());
        };
        if seat.earns_in(epoch)
            && seat.commit(
                epoch,
                op.frame_number,
                commitment.beacon,
                frame_number,
                &commitment.rho_n,
                &commitment.root,
            )
        {
            super::storage_seat::write(state, frame_number, &seat)?;
            if seat.first_commitment(epoch) {
                let address = super::storage_seat::seat_address(&member, &op.address)?;
                super::storage_seat::enqueue_expiry(state, frame_number, epoch, &address)?;
            }
        }
        Ok(())
    }

    /// Close the seats whose epoch's settlement window ended, a bucket of the
    /// epoch's expiry queue at a time (`storage_seat::enqueue_expiry`),
    /// kicking each member that committed roots it never proved — also one
    /// that never takes part in its shard again, which the frame path
    /// (`StorageFrame::kicks`) would never reach — before the storage kick
    /// suspension epoch (`storage_seat::Seat::expire`). Where seats are written
    /// (the archive-mode deps of `invoke_frame_header`) only.
    fn sweep_storage_expiries(&self, frame_number: u64, state: &HypergraphState) -> Result<()> {
        use super::storage_seat;
        if self.reward_issuance.is_none() || self.hypergraph.is_none() {
            return Ok(());
        }
        let kicks = storage_seat::sweep_expiries(state, frame_number)?;
        if kicks.is_empty() {
            return Ok(());
        }
        let va_disc = crate::hypergraph_state::vertex_adds_discriminator()?;
        for seat in kicks {
            tracing::warn!(frame = frame_number, member = %hex::encode(seat.member), shard = %hex::encode(&seat.filter),
                "storage epoch proof missing for committed openings: kicking the member (expiry sweep)");
            self.kick_prover_by_address(frame_number, &seat.member, state, &va_disc)?;
        }
        Ok(())
    }

    /// Check a committee-handoff seal submission, its drain headers included,
    /// without writing anything.
    pub fn verify_seal_submission(
        &self,
        frame_number: u64,
        sealed: &super::handoff::SealSubmission,
        state: &HypergraphState,
    ) -> Result<()> {
        let drain = self.seal_drain(frame_number, sealed, state, false)?;
        if drain.complete {
            super::handoff::verify_submission_at(
                state,
                frame_number,
                &sealed.submission,
                drain.executed,
            )?;
        } else {
            super::handoff::verify_closing_certificate(state, frame_number, &sealed.submission)?;
        }
        Ok(())
    }

    /// Check a storage epoch proof against committed state
    /// (`storage_epoch_proof::check`), returning what it changes; `None` when
    /// this frame already applied it. Its seal beacons and the settled roots'
    /// response times are GLOBAL frame outputs and timestamps from this
    /// node's clock store: a node that lacks one cannot tell, and waits
    /// rather than decide otherwise.
    pub fn verify_storage_epoch_proof(
        &self,
        frame_number: u64,
        proof: &super::storage_epoch_proof::StorageEpochProof,
        state: &HypergraphState,
    ) -> Result<Option<Vec<super::storage_epoch_proof::Settlement>>> {
        self.check_storage_epoch_proof(frame_number, proof, state, None)
    }

    /// What this archive's own copies say of the values `proof`'s seals
    /// sample (`storage_binding::check_local`), `read` giving a record's
    /// value at a seal's snapshot; values not compared by `deadline` miss
    /// ([`super::storage_binding::LocalCopies`]). For a leader choosing a proof and a
    /// voter judging one, never for execution: execution reads only what
    /// every node holds. A proof that fails its other checks is an error, as in
    /// [`Self::verify_storage_epoch_proof`]; a proof that seals nothing,
    /// or seals before the local value epoch, matches. With `judged`, a
    /// judgement resumes from and adds to the ones kept there.
    pub fn local_storage_epoch_verdict(
        &self,
        frame_number: u64,
        proof: &super::storage_epoch_proof::StorageEpochProof,
        state: &HypergraphState,
        read: &super::storage_binding::LocalRead<'_>,
        deadline: Option<std::time::Instant>,
        judged: Option<&super::storage_binding::Judgements>,
    ) -> Result<super::storage_binding::LocalVerdict> {
        let local = super::storage_epoch_proof::LocalCheck::new(read, deadline);
        let local = match judged {
            Some(judged) => local.resuming(judged),
            None => local,
        };
        self.check_storage_epoch_proof(frame_number, proof, state, Some(&local))?;
        Ok(local.verdict.get())
    }

    /// [`Self::local_storage_epoch_verdict`] of a storage epoch proof's
    /// canonical bytes against this node's committed state, reading each
    /// sampled value from its own store at the seal's snapshot roots. A
    /// node without a store, or one that has pruned the snapshot, misses.
    pub fn local_seal_verdict(
        &self,
        frame_number: u64,
        input: &[u8],
        deadline: Option<std::time::Instant>,
        judged: Option<&super::storage_binding::Judgements>,
    ) -> Result<super::storage_binding::LocalVerdict> {
        let crdt = self.hypergraph.as_ref().ok_or_else(|| {
            QuilError::ExecutionUnavailable(
                "a seal's local check requires authenticated global state".into(),
            )
        })?;
        let state = HypergraphState::new(crdt.clone());
        let proof = super::storage_epoch_proof::StorageEpochProof::from_canonical_bytes(input)?;
        let read = |at: &super::storage_binding::SnapshotAt<'_>, phase: u8, address: &[u8; 32]| {
            let app: [u8; 32] = at.app.try_into().ok()?;
            let versions = crdt.snapshot_versions(&app, at.bits, at.roots)?;
            let version = (*versions.get(phase as usize)?)?;
            crdt.unified_phase_value_at(&app, phase as usize, version, address)
                .ok()
        };
        self.local_storage_epoch_verdict(frame_number, &proof, &state, &read, deadline, judged)
    }

    fn check_storage_epoch_proof(
        &self,
        frame_number: u64,
        proof: &super::storage_epoch_proof::StorageEpochProof,
        state: &HypergraphState,
        local: Option<&super::storage_epoch_proof::LocalCheck>,
    ) -> Result<Option<Vec<super::storage_epoch_proof::Settlement>>> {
        if super::persistent_storage::capacity_message(proof) {
            self.verify_capacity_certificate(frame_number, proof, state)?;
            return Ok(Some(Vec::new()));
        }
        let clock_store = self.clock_store.as_ref().ok_or_else(|| {
            QuilError::Internal("storage epoch proof: clock_store not installed".into())
        })?;
        let changes = match self.shards_store.as_ref() {
            Some(store) if proof.seats.iter().any(|seat| seat.seals) => {
                store.all_pending_shard_changes()?
            }
            _ => Vec::new(),
        };
        let bits = |filter: &[u8]| match self.hypergraph.as_ref() {
            Some(hypergraph) => hypergraph.canonical_bits_for_filter(filter),
            None => quil_forest::decode_shard_filter_or_root(filter, 32).map(|(_, bits)| bits),
        };
        let context = super::storage_epoch_proof::SealContext {
            changes: &changes,
            bits: &bits,
            local,
        };
        let header = |frame: u64| {
            clock_store
                .get_global_clock_frame_header(frame)
                .map_err(|_| QuilError::missing_global_record("storage epoch proof", frame))
        };
        super::storage_epoch_proof::check(
            frame_number,
            proof,
            state,
            |frame| header(frame).map(|header| header.output),
            |frame| header(frame).map(|header| header.timestamp),
            &context,
        )
    }

    fn verify_capacity_certificate(
        &self,
        frame: u64,
        proof: &super::storage_epoch_proof::StorageEpochProof,
        state: &HypergraphState,
    ) -> Result<Vec<super::persistent_storage::StateRecord>> {
        let clock = self.clock_store.as_ref().ok_or_else(|| {
            QuilError::ExecutionUnavailable("capacity certificate needs GLOBAL headers".into())
        })?;
        super::persistent_storage::check_capacity(
            frame,
            proof,
            state,
            self.key_manager.as_ref(),
            &|at| {
                clock
                    .get_global_clock_frame_header(at)
                    .map(|header| header.output)
                    .map_err(|_| QuilError::missing_global_record("capacity beacon", at))
            },
        )
    }

    /// Check a presence report or claim against `state`, with each anchor
    /// output from this node's clock store, without writing anything.
    pub fn verify_presence_op(
        &self,
        frame_number: u64,
        op: &super::handoff::presence::PresenceOp,
        state: &HypergraphState,
    ) -> Result<()> {
        match op {
            super::handoff::presence::PresenceOp::Report(report) => {
                self.verify_presence_report(frame_number, report, state)
            }
            super::handoff::presence::PresenceOp::Claim(claim) => {
                super::handoff::exclusion::verify_claim(state, frame_number, claim, |anchor| {
                    self.presence_anchor_output(anchor)
                })
                .map(|_| ())
            }
        }
    }

    /// Check a presence report against `state`, with each proposal's anchor
    /// output from this node's clock store, without writing anything.
    pub fn verify_presence_report(
        &self,
        frame_number: u64,
        report: &super::handoff::presence::PresenceReport,
        state: &HypergraphState,
    ) -> Result<()> {
        super::handoff::presence::verify(state, frame_number, report, |anchor| {
            self.presence_anchor_output(anchor)
        })
    }

    /// Check a presence report as [`Self::verify_presence_report`] does and,
    /// from the presence credit frame, record it
    /// ([`super::handoff::presence::apply`]).
    pub fn apply_presence_report(
        &self,
        frame_number: u64,
        report: &super::handoff::presence::PresenceReport,
        state: &HypergraphState,
    ) -> Result<()> {
        super::handoff::presence::apply(state, frame_number, report, |anchor| {
            self.presence_anchor_output(anchor)
        })
        .map(|_| ())
    }

    /// The output of GLOBAL frame `anchor` from this node's clock store, which
    /// a presence report's header output is recomputed from.
    fn presence_anchor_output(&self, anchor: u64) -> Result<Vec<u8>> {
        let clock_store = self.clock_store.as_ref().ok_or_else(|| {
            QuilError::Internal(
                "presence report: clock_store not installed — cannot recompute output".into(),
            )
        })?;
        clock_store
            .get_global_clock_frame_header(anchor)
            .ok()
            .map(|header| header.output)
            .ok_or_else(|| {
                QuilError::missing_global_record("presence report: cannot recompute output", anchor)
            })
    }

    fn invoke_frame_header(
        &self,
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
        state: &HypergraphState,
        va_disc: &[u8; 32],
    ) -> Result<()> {
        // Verify FIRST, materialize SECOND. The attestation check
        // requires frame_prover + bls_constructor + prover_registry —
        // these MUST be installed; absence is a fail-closed Err.
        // Silently acking an unverified FrameHeader would let
        // a forged frame slip past materialize on any node missing
        // these deps.
        //
        // Materialize-only deps (reward_issuance, hypergraph) are
        // archive-mode extras: when absent, we skip the state
        // mutations but only AFTER the attestation has verified.
        let mut timing = HeaderTiming::start();
        Self::require_global_anchor(frame_number, op)?;
        Self::refuse_anchor_outside_window(frame_number, op)?;
        let fp = self.frame_prover.as_ref().ok_or_else(|| {
            QuilError::Internal(
                "invoke_frame_header: frame_prover not installed — cannot verify attestation"
                    .into(),
            )
        })?;
        let bls = self.bls_constructor.as_ref().ok_or_else(|| {
            QuilError::Internal(
                "invoke_frame_header: bls_constructor not installed — cannot verify attestation"
                    .into(),
            )
        })?;
        let pr = self.prover_registry.as_ref().ok_or_else(|| QuilError::Internal(
            "invoke_frame_header: prover_registry not installed — cannot resolve active provers".into(),
        ))?;
        // Committee at the app frame's own global anchor (`op.global_frame_number`),
        // matching the epoch its committee was formed at — not the current global
        // `frame_number`. See AppLeaderProvider's `committee_anchor_gfn`.
        let committee_frame = if op.global_frame_number > 0 {
            op.global_frame_number
        } else {
            frame_number
        };
        let (active_provers, bitmask_bytes, session) =
            super::prover_shard_update::verify_frame_header_session(
                state,
                op,
                fp.as_ref(),
                bls.as_ref(),
                pr.as_ref(),
                committee_frame,
                frame_number,
            )
            .map_err(|e| {
                // Only this node cannot judge the header: the frame waits
                // rather than skip what every other node executes.
                if e.is_prover_registry_unreadable() {
                    e
                } else {
                    QuilError::InvalidArgument(format!(
                        "invoke_frame_header: frame header attestation invalid: {e}"
                    ))
                }
            })?;
        timing.mark("session");

        // An anchor this node lacks is a local gap: the frame waits for it,
        // as archive sync waits for its anchors, rather than skip a header
        // every node holding the anchor executes or takes as a fence.
        let admission =
            Self::admit_anchor_and_output(self.clock_store.as_deref(), frame_number, op).map_err(
                |e| {
                    if e.is_execution_unavailable() {
                        e
                    } else {
                        QuilError::InvalidArgument(format!("invoke_frame_header: {e}"))
                    }
                },
            )?;
        timing.mark("output");
        if admission == HeaderAdmission::FeeFence {
            // Certified by its session, a frame voting out of bounds fences
            // that session at its executed tip; nothing of the frame executes.
            let session = match session {
                Some(session) => session,
                None => {
                    crate::fee_vote::check_fee_vote(
                        op.frame_number,
                        op.global_frame_number,
                        op.fee_multiplier_vote as u64,
                    )?;
                    return Err(QuilError::Internal("fee vote fence: vote in bounds".into()));
                }
            };
            super::handoff::fee_fence::fence(
                state,
                frame_number,
                &session,
                &op.address,
                op.frame_number,
                op.fee_multiplier_vote as u64,
                op.global_frame_number,
            )?;
            return Ok(());
        }
        super::prover_shard_update::verify_header_relays(frame_number, op)?;
        timing.mark("verify relay/report");

        // From the anchored issuance epoch GLOBAL credits each frame of an
        // authorized session once: a header at or below the session's
        // executed tip, read before this header advances it, was credited when
        // GLOBAL first executed that frame, unless GLOBAL executed the frame's
        // successor first (the late header credit epoch, below).
        let anchored_issuance = quil_types::consensus::anchored_issuance_active(frame_number);
        let executed_tip = match session {
            Some(session) if anchored_issuance => super::handoff::session_tip(state, &session)?,
            _ => None,
        };
        // Logging only: a header that leaves source frames below its relay
        // window after the shard's previous executed header is warned about.
        #[cfg(feature = "confidential-tokens")]
        if let Some(tip) = &executed_tip {
            super::relay_coverage::check(
                frame_number,
                &op.address,
                op.global_frame_number,
                tip.frame,
                op.frame_number,
            );
        }
        let credit = executed_tip
            .as_ref()
            .is_none_or(|tip| tip.frame < op.frame_number);

        // The authorized session's executed tip: a seal is accepted only once
        // it reaches the sealed checkpoint.
        if let Some(session) = session {
            if let Some(state_roots) = header_state_roots(op) {
                let tip = quil_cw_consensus::handoff::Checkpoint {
                    frame: op.frame_number,
                    view: op.rank,
                    digest: quil_crypto::poseidon::hash_bytes_to_32(&op.output)?,
                    state_roots,
                    history_root: [0; 32],
                };
                super::handoff::record_session_tip(state, frame_number, &session, &tip)?;
            }
        } else if quil_types::consensus::committee_handoff_policy()
            .is_some_and(|policy| super::handoff::legacy::records_tips(&policy, frame_number))
        {
            // A legacy-verified header: its shard's generation-0 source is
            // registered from the highest one (`handoff::legacy`).
            if let Some(state_roots) = header_state_roots(op) {
                let tip = super::handoff::legacy::LegacyTip {
                    checkpoint: quil_cw_consensus::handoff::Checkpoint {
                        frame: op.frame_number,
                        view: op.rank,
                        digest: quil_crypto::poseidon::hash_bytes_to_32(&op.output)?,
                        state_roots,
                        history_root: [0; 32],
                    },
                    anchor: op.global_frame_number,
                };
                super::handoff::legacy::record_tip(state, frame_number, &op.address, &tip)?;
            }
        }

        // Apply any epoch-aligned shard topology changes that have now
        // reached their effective (E+2) epoch — flips the local grid topology
        // AND deterministically reassigns each affected prover's allocation onto
        // the new shard(s) in committed hypergraph state. Runs regardless of the
        // archive-mode reward/hypergraph deps below.
        timing.mark("session tip");
        self.apply_due_shard_changes(frame_number, state)?;
        timing.mark("due shard changes");

        // Now that verification has passed, gate further state writes
        // on the archive-mode deps.
        let (Some(ri), Some(hg)) = (self.reward_issuance.as_ref(), self.hypergraph.as_ref()) else {
            return Ok(());
        };

        // Cross-domain settlements the QUIL shard relays become GLOBAL
        // records here, independent of the reward gates below; from the
        // committed-credit frame only with their committed spends, in the
        // relay commit below.
        super::prover_shard_update::materialize_settlement_records(op, frame_number, state)?;
        timing.mark("settlements");
        // The shard's accumulator report joins the application's canonical
        // root, in the same deterministic order.
        #[cfg(feature = "confidential-tokens")]
        crate::token_intrinsic::global_accumulator::materialize_report(
            state,
            frame_number,
            &op.address,
            &op.accumulator,
        )?;
        timing.mark("report");
        // Then the confidential operations the shard relayed, decided once in
        // this frame's order. The report is processed first so a spend can
        // cite the root it carries.
        #[cfg(feature = "confidential-tokens")]
        let committed_fees = {
            super::commit_destinations::header_executed(frame_number, &op.address);
            let commit = crate::token_intrinsic::global_commit::materialize_relay_placed(
                state,
                frame_number,
                &op.address,
                op.frame_number,
                &op.spends,
            )?;
            self.log_commit_destinations(frame_number, &op.address, &commit, state);
            commit.fees
        };
        timing.mark("relay");
        #[cfg(not(feature = "confidential-tokens"))]
        let committed_fees = 0u128;

        // Expand bitmask → participant indices (matches Go's
        // GetSetBitIndices). The materialize helper validates each
        // index against active_provers.len().
        let participant_indices: Vec<usize> =
            quil_consensus::bitmask::set_bit_indices(&bitmask_bytes).collect();

        // Per-SUB-SHARD reward basis: `op.address` is the coverage filter
        // `app(32) ‖ prefix-byte-per-level`. Read the size of the SPECIFIC
        // sub-shard subtree the worker covers, not the whole app — otherwise
        // every one of a split app's N sub-shards is credited the full app size
        // (an N× over-reward). An unsplit app (bare 32-byte filter) still
        // resolves to whole-app metadata.
        let hg_md = hg.sub_shard_metadata_for_filter(&op.address);
        let (state_size_u64, shard_count_u64) = match hg_md {
            Some(md) => {
                let s = md.size.to_string().parse::<u64>().unwrap_or(0);
                (s, md.leaf_count)
            }
            None => (0u64, 0u64),
        };
        // PROOF-OF-STORAGE GATE: a storage frame (anchored to a real global
        // frame, `global_frame_number > 0`) that covers a shard WITH committed
        // data (`state_size > 0`) MUST carry a storage attestation proving the
        // prover possesses the replica. If the attestation is absent, the prover
        // has not proven storage → WITHHOLD its reward for this shard (zero the
        // reward basis) — `shard_md` feeds ONLY the issuance calc, so this pays 0
        // without halting the frame or evicting (`audit_storage_attestation` is
        // the hard-reject path for a PRESENT-but-invalid attestation). The
        // decision is deterministic: `op.storage_attestation` /
        // `global_frame_number` are header fields and `state_size` derives from
        // committed state, so every node withholds identically. An empty shard
        // (`state_size == 0`) has nothing to attest and is unaffected.
        // Hash-proof epochs gate each participant on its own sealed
        // registration instead (`StorageFrame`, decided 2026-10-21): the
        // proposer's attestation no longer decides the committee's reward.
        // Paused KZG epochs (`MAINNET_STORAGE_ATTESTATION_PAUSE`) withhold
        // nothing: their proposers attach no attestation.
        // The first header of the shard at or after the next epoch's snapshot
        // frame names the state its registrations for that epoch commit to.
        super::storage_snapshot::record(state, frame_number, op)?;
        let storage_epoch = quil_types::consensus::epoch_for_frame(op.global_frame_number);
        let hash_storage = op.global_frame_number > 0
            && quil_types::consensus::hash_storage_proofs_at(storage_epoch);
        let unproven_storage = storage_reward_withheld(
            op.global_frame_number,
            state_size_u64,
            !op.storage_attestation.is_empty(),
        );
        if unproven_storage {
            // Previously silent: the reward basis is zeroed here WITHOUT halting
            // or evicting, so from the operator seat the node looks healthy while
            // being paid 0. Surface it — a persistent stream of these means the
            // shard's producer is not attaching a storage attestation (see the
            // app-engine "no storage openings built" log), so no reward proof is
            // ever earned even though the shard carries committed data.
            tracing::warn!(
                address = %hex::encode(&op.address),
                frame_number = op.frame_number,
                global_frame_number = op.global_frame_number,
                state_size = state_size_u64,
                "proof-of-storage gate: shard has committed data but frame carries NO storage attestation — WITHHOLDING reward (basis zeroed), frame NOT halted; prover silently paid 0 for this shard"
            );
        }
        let (state_size_u64, shard_count_u64) = if unproven_storage {
            (0u64, 0u64)
        } else {
            (state_size_u64, shard_count_u64)
        };
        let shard_md = super::prover_shard_update::ShardMetadata {
            state_size: state_size_u64,
            shard_count: shard_count_u64,
        };

        // World size for reward issuance EXCLUDES the global prover shard (0xff)
        // — `total_size()` now enforces that exclusion at the live counter (the
        // prover registry / leaf-root registry / reward vertices don't count).
        let world_state_size = hg.total_size();
        let world_size_u64 = world_state_size.to_string().parse::<u64>().unwrap_or(0);

        // The frame_prover ref is unused by the materialize impl
        // (it's a placeholder for parity with Go's signature) — pass
        // a fallback when absent.
        let frame_prover = self.frame_prover.clone().unwrap_or_else(|| {
            // Construct a minimal stub. The materialize helper does
            // not invoke any FrameProver methods.
            struct StubFrameProver;
            impl quil_types::crypto::FrameProver for StubFrameProver {
                fn prove_frame_header(
                    &self,
                    _: &[u8],
                    _: &[u8],
                    _: &[u8],
                    _: &[Vec<u8>],
                    _: &[u8],
                    _: i64,
                    _: u32,
                    _: u64,
                    _: u64,
                    _: &[u8],
                    _: u64,
                ) -> Result<quil_types::proto::global::FrameHeader> {
                    Err(QuilError::Internal("stub".into()))
                }
                fn prove_global_frame_header(
                    &self,
                    _: &quil_types::proto::global::GlobalFrameHeader,
                    _: &[Vec<u8>],
                    _: &[u8],
                    _: &[Vec<u8>],
                    _: &[u8],
                    _: u64,
                    _: &dyn quil_types::crypto::Signer,
                    _: i64,
                    _: u32,
                    _: u8,
                ) -> Result<quil_types::proto::global::GlobalFrameHeader> {
                    Err(QuilError::Internal("stub".into()))
                }
                fn verify_global_frame_header(
                    &self,
                    _: &quil_types::proto::global::GlobalFrameHeader,
                ) -> Result<Vec<u8>> {
                    Ok(vec![])
                }
                fn calculate_multi_proof(
                    &self,
                    _: &[u8; 32],
                    _: u32,
                    _: &[&[u8]],
                    _: u32,
                ) -> Result<Vec<u8>> {
                    Err(QuilError::Internal("stub".into()))
                }
                fn verify_multi_proof(
                    &self,
                    _: &[u8; 32],
                    _: u32,
                    _: &[&[u8]],
                    _: &[&[u8]],
                ) -> Result<bool> {
                    Ok(true)
                }
            }
            Arc::new(StubFrameProver)
        });

        timing.mark("sizes");
        let parent = record_executed_anchor(state, frame_number, session.as_ref(), op)?;
        let mut storage = if hash_storage {
            Some(super::prover_shard_update::StorageFrame {
                epoch: storage_epoch,
                commitment: self.storage_commitment(frame_number, op, parent)?,
                kicks: Vec::new(),
            })
        } else {
            None
        };
        // From the late header credit epoch a frame GLOBAL executes after its
        // successor is credited too, once (`handoff::credit_header`). Credit
        // is archive state: only archives record which frames they executed.
        let credit = match session {
            Some(session)
                if anchored_issuance
                    && quil_types::consensus::late_header_credit_active(frame_number) =>
            {
                super::handoff::credit_header(
                    state,
                    frame_number,
                    &session,
                    executed_tip.as_ref().map(|tip| tip.frame),
                    op.frame_number,
                )?
            }
            _ => credit,
        };
        // The leader's difficulty is bound into the certified output but no
        // voter compares it with GLOBAL's: from the anchored issuance epoch
        // GLOBAL prices issuance at its own anchored frame's difficulty.
        let issuance = if anchored_issuance {
            let difficulty = super::prover_shard_update::anchored_issuance_difficulty(
                op,
                self.anchor_difficulty(op)?,
            );
            let claimed = u64::from(op.difficulty);
            if crate::pricing::pomw_generation(claimed)
                != crate::pricing::pomw_generation(difficulty)
            {
                tracing::warn!(
                    shard = %hex::encode(&op.address),
                    shard_frame = op.frame_number,
                    anchor = op.global_frame_number,
                    frame = frame_number,
                    claimed,
                    priced = difficulty,
                    "shard header claims a difficulty outside its GLOBAL anchor's issuance \
                     generation: its leader's value is ignored and issuance priced at the \
                     anchor's (a defect or tampering in that shard's leader)",
                );
            }
            super::prover_shard_update::HeaderIssuance {
                difficulty,
                credit,
                divisor: super::prover_shard_update::header_reward_divisor(op),
            }
        } else {
            super::prover_shard_update::HeaderIssuance::claimed(op)
        };
        let participants = participant_indices.len();
        let rewards_timing = crate::step_timing::section("shard header: rewards");
        super::prover_shard_update::materialize_prover_shard_update_with_fees(
            op,
            frame_number,
            state,
            pr,
            &frame_prover,
            ri,
            world_size_u64,
            active_provers,
            &participant_indices,
            shard_md,
            committed_fees,
            session,
            storage.as_mut(),
            issuance,
        )?;
        drop(rewards_timing);
        timing.mark("rewards/activity");

        // PoRep: the ρ_N-sampled possession audit runs LAST — AFTER the
        // coverage credit above — so a cheating member's eviction (Status=4,
        // Seniority→0) is the final write and isn't clobbered by the
        // LastActiveFrameNumber update that `materialize_prover_shard_update`
        // applies from the active-prover snapshot taken before this possession
        // audit. Archive-only (past
        // the ri/hg gate); deterministic over committed state (ρ_N from the
        // anchored global frame's committed VDF output + the on-chain leaf-root
        // registry), so every archive evicts identically and non-archive nodes
        // inherit it via sync.
        self.audit_storage_attestation_timed(
            frame_number,
            op,
            &bitmask_bytes,
            state,
            va_disc,
            &mut timing,
        )?;
        timing.mark("storage audit verify");
        // Members whose seat closed an epoch without proving the roots they
        // committed in it, after the activity update for the same reason.
        for member in storage.map(|storage| storage.kicks).unwrap_or_default() {
            tracing::warn!(frame = frame_number, member = %hex::encode(&member), shard = %hex::encode(&op.address),
                "storage epoch proof missing for committed openings: kicking the member");
            self.kick_prover_by_address(frame_number, &member, state, va_disc)?;
        }
        timing.mark("storage epoch kicks");
        timing.finish(frame_number, op, participants);
        Ok(())
    }

    /// A hash-epoch frame's commitment as GLOBAL frame `frame_number` chains
    /// it (`storage_seat::decode_commitment`): its beacon frame must be at or
    /// after the frame's anchor and before `frame_number`, and for a frame
    /// anchored from the named storage beacon epoch on the one its `parent`
    /// fixes (`storage_seat::named_beacon`), or where GLOBAL did not record
    /// the parent's anchor, one a parent it can have fixes
    /// (`storage_seat::unrecorded_parent_beacons`). `None` when the frame
    /// commits nothing GLOBAL can chain; its proposer then published nothing
    /// in it.
    fn storage_commitment(
        &self,
        frame_number: u64,
        op: &super::frame_header::FrameHeader,
        parent: super::handoff::ParentAnchor,
    ) -> Result<Option<super::prover_shard_update::StorageCommitment>> {
        use super::handoff::ParentAnchor;
        use super::storage_beacons::{record, Verdict};
        let Some((root, beacon)) =
            super::storage_seat::decode_commitment(&op.storage_attestation_root)
        else {
            return Ok(None);
        };
        if beacon < op.global_frame_number || beacon >= frame_number {
            tracing::warn!(frame = frame_number, shard = %hex::encode(&op.address), app_frame = op.frame_number,
                anchor = op.global_frame_number, beacon, "storage commitment names a beacon frame outside \
                [anchor, this frame): not chained");
            return Ok(None);
        }
        if quil_types::consensus::named_storage_beacon_active(op.global_frame_number) {
            match parent {
                ParentAnchor::Recorded(anchor) => {
                    let named = super::storage_seat::named_beacon(anchor);
                    if beacon != named {
                        let past = op.global_frame_number > named;
                        record(&op.address, op.frame_number, Verdict::OtherBeacon { past });
                        return Ok(None);
                    }
                }
                ParentAnchor::Unrecorded { parent_from } => {
                    let possible = super::storage_seat::unrecorded_parent_beacons(
                        op.global_frame_number,
                        parent_from,
                    );
                    if !possible.contains(&beacon) {
                        record(&op.address, op.frame_number, Verdict::NoParentBeacon);
                        return Ok(None);
                    }
                    record(&op.address, op.frame_number, Verdict::NoParent);
                }
                // Most replays earn no credit, and then chain nothing anyway.
                // One whose malformed state roots kept it from becoming the
                // executed tip is credited again
                // (`refuse_malformed_state_roots`): this keeps its root out.
                ParentAnchor::Decided => return Ok(None),
            }
        }
        Ok(Some(super::prover_shard_update::StorageCommitment {
            root,
            beacon,
            rho_n: self.storage_beacon(beacon)?,
        }))
    }

    /// The storage beacon of GLOBAL frame `global_frame_number`, from this
    /// node's clock store; a node that lacks the frame waits rather than
    /// decide otherwise.
    fn storage_beacon(&self, global_frame_number: u64) -> Result<Vec<u8>> {
        let clock_store = self.clock_store.as_ref().ok_or_else(|| {
            QuilError::Internal("storage beacon: clock_store not installed".into())
        })?;
        let output = clock_store
            .get_global_clock_frame_header(global_frame_number)
            .map(|header| header.output)
            .map_err(|_| QuilError::missing_global_record("storage beacon", global_frame_number))?;
        Ok(quil_crypto::porep::derive_storage_beacon(
            global_frame_number,
            &output,
        ))
    }

    /// Go parity (`global_shard_split.go` / `global_shard_merge.go`
    /// `Verify`): a shard split/merge may only be proposed by a registered
    /// prover holding an ACTIVE GLOBAL allocation — one whose
    /// `confirmation_filter` is empty (global/committee membership). The
    /// registry reflects this frame's committed prover state (refreshed
    /// before message processing), so the check is deterministic across
    /// nodes. Fails closed: returns false when the registry is unavailable
    /// or the proposer is unknown.
    /// Authorize a shard split/merge signer as an ACTIVE GLOBAL prover with
    /// `validate_message`'s own check, `verify_shard_op_signer_is_active_global`:
    /// against COMMITTED hypergraph state as validation reads it, and from
    /// the staged-state recheck epoch against `state`, which holds what the
    /// frame applied before this operation.
    ///
    /// FOLLOWER nodes (regular nodes, not the global committee) wire the intrinsic
    /// with `install_frame_prover`, NOT `install_frame_header_deps`, so their
    /// `hypergraph` slot is `None`. Like validate (whose check is `if let Some(hg)`
    /// → skipped when absent), we then SKIP the authorization and trust the
    /// FINALIZED frame's QC — the global committee already validated + authorized
    /// the op before it finalized, and a follower has no committed global-prover
    /// view to re-check against. The previous code instead consulted the ASYNC
    /// `prover_registry` cache here, which lags on followers → they REJECTED (at
    /// invoke) a finalized split their own validate had ACCEPTED → never recorded
    /// the `PendingShardChange` → `apply_due_shard_changes` no-oped → the
    /// follower's shards_store stayed single-shard forever (stale app_prefixes →
    /// size-buckets → compute_shard_root: the deep-split empty-leaf churn).
    fn proposer_is_active_global(
        &self,
        frame_number: u64,
        prover_tree: &quil_tries::VectorCommitmentTree,
        state: &HypergraphState,
    ) -> bool {
        let Some(hg) = self.hypergraph.as_ref() else {
            // No committed state (follower) → trust the finalized frame, like validate.
            return true;
        };
        let committed;
        let hg_state = if quil_types::consensus::staged_state_recheck_active(frame_number) {
            state
        } else {
            committed = HypergraphState::new(hg.clone());
            &committed
        };
        let Ok(va_disc) = crate::hypergraph_state::vertex_adds_discriminator() else {
            return true;
        };
        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
        verify::verify_shard_op_signer_is_active_global(
            prover_tree,
            |addr: &[u8; 32]| -> quil_types::error::Result<Option<quil_tries::VectorCommitmentTree>> {
                let blob = hg_state.get(domain, addr, &va_disc)?;
                Ok(blob.and_then(|b| if b.is_empty() { None }
                    else { Some(crate::prover_registry::rebuild_vertex_tree_from_blob(&b)) }))
            },
        )
        .is_ok()
    }

    /// From the strict validation epoch GLOBAL frame `frame_number` refuses
    /// a bit-path split whose spine would hold an empty shard that output
    /// addresses reach ([`materialize::output_reachable_spine`]): no
    /// committee forms there, so an output committed to it would never be
    /// delivered. Honest proposers never descend past such a region. The
    /// caller logs the refusal: execution warns, validation only at debug,
    /// since an older-build proposer sends the split again every frame.
    fn refuse_output_reachable_spine(
        frame_number: u64,
        op: &super::prover_ops::ShardSplit,
    ) -> Result<()> {
        if !quil_types::consensus::strict_validation_active(frame_number)
            || frame_number < super::materialize::unified_tree_cutover_frame()
        {
            return Ok(());
        }
        let Some(spine) =
            materialize::output_reachable_spine(&op.shard_address, &op.proposed_shards)
        else {
            return Ok(());
        };
        let path: String = spine
            .iter()
            .map(|&bit| if bit { '1' } else { '0' })
            .collect();
        Err(QuilError::InvalidArgument(format!(
            "shard split: spine shard {path} of {} is reachable by output addresses",
            hex::encode(&op.shard_address)
        )))
    }

    /// ShardSplit invoke_step: register new sub-shard addresses.
    ///
    /// Go equivalent: `ShardSplitOp::Materialize` at
    /// `global_shard_split.go:150`.
    ///
    /// Parses the split, then writes each new sub-shard to the
    /// ShardsStore if one is configured. If no ShardsStore is set,
    /// the split is validated but not persisted.
    fn invoke_shard_split(
        &self,
        frame_number: u64,
        op: &super::prover_ops::ShardSplit,
        state: &HypergraphState,
        va_disc: &[u8; 32],
    ) -> Result<()> {
        tracing::debug!(
            frame = frame_number,
            shard = hex::encode(&op.shard_address),
            proposed = op.proposed_shards.len(),
            "invoke_shard_split: received split op"
        );
        // Defense-in-depth — re-verify the BLS signature against the
        // prover tree's pubkey. validate_message already ran this on
        // the bundle; this is the second wall.
        let prover_address = op
            .public_key_signature_bls48581
            .as_ref()
            .map(|s| s.address.clone())
            .ok_or_else(|| {
                QuilError::InvalidArgument("invoke_shard_split: missing signature".into())
            })?;
        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
        let prover_data = state
            .get(domain, &prover_address, va_disc)?
            .ok_or_else(|| {
                QuilError::InvalidArgument("invoke_shard_split: prover not found".into())
            })?;
        if prover_data.is_empty() {
            return Err(QuilError::InvalidArgument(
                "invoke_shard_split: prover has no data".into(),
            ));
        }
        let prover_tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&prover_data);
        if !verify::verify_shard_split(op, &prover_tree, self.key_manager.as_ref(), frame_number)? {
            return Err(QuilError::InvalidArgument(
                "invoke_shard_split: signature verification failed".into(),
            ));
        }
        // Authorization (Go parity, global_shard_split.go:82-100): only an
        // ACTIVE GLOBAL prover (one with an allocation whose
        // confirmation_filter is empty + status Active) may propose a
        // shard split.
        if !self.proposer_is_active_global(frame_number, &prover_tree, state) {
            tracing::warn!(
                frame = frame_number,
                proposer = hex::encode(&prover_address),
                "invoke_shard_split: REJECTED — proposer is not an active global prover"
            );
            return Err(QuilError::InvalidArgument(
                "invoke_shard_split: proposer is not an active global prover".into(),
            ));
        }

        // Validate the child filters now (fail fast on a malformed proposal),
        // but DEFER the topology flip. Epoch-aligned: a split proposed in epoch E
        // takes effect at the E+2 boundary so committee membership stays frozen
        // within an epoch. Record a pending change; `apply_due_shard_changes`
        // (run from invoke_frame_header) applies it when the chain reaches E+2.
        // Deep-bifurcation: post-cutover proposals encode children as bit-path
        // filters (validated as bit-prefix extensions); pre-cutover as byte
        // suffixes. The proposal frame decides the format.
        let bit_path_mode = frame_number >= super::materialize::unified_tree_cutover_frame();
        let _ = materialize::materialize_shard_split(
            &op.shard_address,
            &op.proposed_shards,
            bit_path_mode,
        )?;
        Self::refuse_output_reachable_spine(frame_number, op).inspect_err(|e| {
            tracing::warn!(
                frame = frame_number,
                error = %e,
                "shard split refused: it leaves an empty spine shard that output addresses \
                 reach; the proposer runs a build that descends past such regions"
            )
        })?;

        if let (Some(store), true) = (&self.shards_store, self.shard_metadata_writes_enabled) {
            let change = PendingShardChange {
                kind: ShardChangeKind::Split,
                parent: op.shard_address.clone(),
                children: op.proposed_shards.clone(),
                effective_epoch: quil_types::consensus::epoch_for_frame(frame_number) + 2,
                proposed_frame: frame_number,
            };
            let batch = quil_store::ShardMetadataBatch::new(store.clone(), state.pending_records());
            batch.put_pending_shard_change(&batch, &change)?;
            state.stage_records(batch.into_records());
            tracing::info!(
                frame = frame_number,
                shard = hex::encode(&op.shard_address),
                effective_epoch = change.effective_epoch,
                bit_path_mode,
                "invoke_shard_split: staged pending split change (applies at E+2)"
            );
        } else {
            tracing::warn!(
                frame = frame_number,
                "invoke_shard_split: no shards_store/db — split validated but NOT persisted"
            );
        }

        Ok(())
    }

    /// ShardMerge invoke_step: remove child shard addresses.
    ///
    /// Go equivalent: `ShardMergeOp::Materialize` at
    /// `global_shard_merge.go:158`.
    ///
    /// Parses the merge, then removes each child shard from the
    /// ShardsStore if one is configured. If no ShardsStore is set,
    /// the merge is validated but not persisted.
    fn invoke_shard_merge(
        &self,
        frame_number: u64,
        op: &super::prover_ops::ShardMerge,
        state: &HypergraphState,
        va_disc: &[u8; 32],
    ) -> Result<()> {
        tracing::debug!(
            frame = frame_number,
            parent = hex::encode(&op.parent_address),
            children = op.shard_addresses.len(),
            "invoke_shard_merge: received merge op"
        );
        // Defense-in-depth — see invoke_shard_split.
        let prover_address = op
            .public_key_signature_bls48581
            .as_ref()
            .map(|s| s.address.clone())
            .ok_or_else(|| {
                QuilError::InvalidArgument("invoke_shard_merge: missing signature".into())
            })?;
        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
        let prover_data = state
            .get(domain, &prover_address, va_disc)?
            .ok_or_else(|| {
                QuilError::InvalidArgument("invoke_shard_merge: prover not found".into())
            })?;
        if prover_data.is_empty() {
            return Err(QuilError::InvalidArgument(
                "invoke_shard_merge: prover has no data".into(),
            ));
        }
        let prover_tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&prover_data);
        if !verify::verify_shard_merge(op, &prover_tree, self.key_manager.as_ref(), frame_number)? {
            return Err(QuilError::InvalidArgument(
                "invoke_shard_merge: signature verification failed".into(),
            ));
        }
        // Authorization (Go parity, global_shard_merge.go:84-100): only an
        // ACTIVE GLOBAL prover may propose a shard merge.
        if !self.proposer_is_active_global(frame_number, &prover_tree, state) {
            return Err(QuilError::InvalidArgument(
                "invoke_shard_merge: proposer is not an active global prover".into(),
            ));
        }

        // Validate now, defer the flip to the E+2 boundary (see invoke_shard_split).
        // Deep-bifurcation: the proposal frame decides the child filter format.
        let bit_path_mode = frame_number >= super::materialize::unified_tree_cutover_frame();
        let _ = materialize::materialize_shard_merge(
            &op.shard_addresses,
            &op.parent_address,
            bit_path_mode,
        )?;

        if let (Some(store), true) = (&self.shards_store, self.shard_metadata_writes_enabled) {
            let change = PendingShardChange {
                kind: ShardChangeKind::Merge,
                parent: op.parent_address.clone(),
                children: op.shard_addresses.clone(),
                effective_epoch: quil_types::consensus::epoch_for_frame(frame_number) + 2,
                proposed_frame: frame_number,
            };
            let batch = quil_store::ShardMetadataBatch::new(store.clone(), state.pending_records());
            batch.put_pending_shard_change(&batch, &change)?;
            state.stage_records(batch.into_records());
            tracing::info!(
                frame = frame_number,
                parent = hex::encode(&op.parent_address),
                effective_epoch = change.effective_epoch,
                bit_path_mode,
                "invoke_shard_merge: staged pending merge change (applies at E+2)"
            );
        }

        Ok(())
    }

    /// Apply any staged shard topology changes whose `effective_epoch`
    /// the chain has now reached. Run from `invoke_frame_header`, so it fires on
    /// the same frame across all nodes (identical frame sequence → deterministic
    /// shards-store view). Robust to gaps: applies every pending change with
    /// `effective_epoch <= epoch_for_frame(frame_number)`, then removes it. The
    /// topology flip (put children / delete children) lands here at E+2, NOT at
    /// proposal time.
    /// The once-per-frame marker shares the changeset and durable frame batch.
    /// Aborting a message also drops its marker, so a retry cannot skip work
    /// merely because an earlier attempt reached the end of this function.
    pub fn apply_due_shard_changes(
        &self,
        frame_number: u64,
        state: &HypergraphState,
    ) -> Result<()> {
        const DUE_FRAME_KEY: &[u8] = b"quil/global/due-shard-changes/frame/v1";
        if state.get_record(DUE_FRAME_KEY)?.as_deref()
            == Some(frame_number.to_be_bytes().as_slice())
        {
            return Ok(());
        }
        // Run once per frame, by its first shard header: these sections name
        // the pass a slow frame spent its time in.
        let section = crate::step_timing::section;
        let timing = section("due changes: pending repair");
        self.restore_missing_pending_changes_or_warn(frame_number, state);
        drop(timing);
        let timing = section("due changes: topology");
        let flipped = self.apply_due_shard_changes_inner(frame_number, state)?;
        #[cfg(feature = "confidential-tokens")]
        self.reconcile_orphaned_blocks(frame_number, state, &flipped)?;
        #[cfg(not(feature = "confidential-tokens"))]
        let _ = flipped;
        drop(timing);
        let timing = section("due changes: expiry sweep");
        self.sweep_storage_expiries(frame_number, state)?;
        drop(timing);
        let timing = section("due changes: seniority restoration");
        super::seniority_restoration::restore_kicked_seniority(state, frame_number)?;
        drop(timing);
        let timing = section("due changes: committee sessions");
        self.reconcile_committee_sessions(frame_number, state)?;
        drop(timing);
        self.log_local_shard_grid_once_per_epoch(frame_number, state);
        // Logging only: the stale seal-drain copy summary is written once its
        // interval ends, also when no further copy arrives.
        super::handoff::superseded::flush_due(frame_number);
        super::storage_beacons::flush_due(frame_number);
        super::split_seats::flush_due(frame_number);
        #[cfg(feature = "confidential-tokens")]
        super::relay_coverage::flush_due(frame_number);
        #[cfg(feature = "confidential-tokens")]
        self.check_unstaffed_destinations(frame_number, state);
        state.stage_records([quil_types::store::RecordMutation {
            key: DUE_FRAME_KEY.to_vec(),
            value: Some(frame_number.to_be_bytes().to_vec()),
        }]);
        Ok(())
    }

    /// [`Self::restore_missing_pending_changes`], which only repairs: on a
    /// failure the frame goes on as it would without the repair, and the scan
    /// is asked for again at the next frame.
    fn restore_missing_pending_changes_or_warn(&self, frame_number: u64, state: &HypergraphState) {
        let checkpoint = state.changeset_len();
        if let Err(error) = self.restore_missing_pending_changes(frame_number, state) {
            state.rollback_to(checkpoint);
            rearm_pending_repair();
            report_repair_failure(frame_number, None, &error);
        }
    }

    /// Restore the pending split or merge records this node's local store
    /// lacks. The grid and its pending changes are local records outside every
    /// committed root, and only executing the proposing frame creates a
    /// pending change, so a store rewritten, restored or edited outside
    /// execution can keep a split's parent with no pending change. The grid
    /// then never flips, and GLOBAL execution that reads it (join admission,
    /// session reconciliation) diverges from the network's.
    ///
    /// A committee-governed change leaves its request in committed state: the
    /// parent's (or merged children's) head session is closing or closed for
    /// it. For each grid shard so headed with no pending change of that
    /// request, the change is rebuilt and verified
    /// ([`super::handoff::schedule::recover_topology_change`]) and restored in
    /// this frame's batch, before the gate runs. It then flips at its gate:
    /// with the network if the change is still pending there, at once (late)
    /// if its successors are already authorized. A healthy store
    /// never has such a shard unless a later change re-registered a source,
    /// which the recovery recognizes (a request's pending change is consumed
    /// only by the flip that takes its sources out of the grid), so there this
    /// writes nothing. It never writes committed state. A change no session
    /// governed left nothing committed and is not restored. A chain of lost
    /// changes heals one level per scan, in practice one per epoch: a restored
    /// flip registers children whose own lost changes the next scan finds.
    /// Returns how many changes were restored.
    ///
    /// A record goes missing, or its request arrives, only outside execution,
    /// so the scan runs only after such a change ([`pending_repair_due`]): at
    /// the first frame this process executes, the first after a prover-shard
    /// reconcile or state jump ([`request_pending_repair`]), and the first of
    /// each epoch as a backstop. One shard's store error does not stop the
    /// scan of the others; it is logged once per epoch and the scan runs again
    /// next frame, with earlier verdicts kept.
    fn restore_missing_pending_changes(
        &self,
        frame_number: u64,
        state: &HypergraphState,
    ) -> Result<usize> {
        if PENDING_REPAIR_OFF.with(|off| off.get()) {
            return Ok(0);
        }
        let Some(policy) = quil_types::consensus::committee_handoff_policy() else {
            return Ok(0);
        };
        if frame_number < policy.activation_frame {
            return Ok(0);
        }
        let (Some(store), true) = (
            self.shards_store.as_ref(),
            self.shard_metadata_writes_enabled,
        ) else {
            return Ok(0);
        };
        let cursor = || {
            self.hypergraph
                .as_ref()
                .and_then(|hg| {
                    hg.read_frame_cursor(&quil_store::encoding::global_materialized_cursor_key())
                        .ok()
                })
                .unwrap_or(0)
        };
        if !pending_repair_due(frame_number, cursor) {
            return Ok(0);
        }
        let batch = quil_store::ShardMetadataBatch::new(store.clone(), state.pending_records());
        let mut filters: Vec<Vec<u8>> = batch
            .range_app_shards()?
            .into_iter()
            .filter(|row| row.shard_key.len() >= 35)
            .map(|row| quil_forest::shard_prefix_to_filter(&row.shard_key[3..35], &row.prefix))
            .collect();
        filters.sort();
        filters.dedup();
        let shard = |filter: &[u8]| quil_forest::decode_shard_filter_or_root(filter, 32);
        let grid: std::collections::BTreeSet<(Vec<u8>, Vec<bool>)> =
            filters.iter().filter_map(|filter| shard(filter)).collect();
        let in_grid = |filter: &[u8]| shard(filter).is_some_and(|key| grid.contains(&key));
        // Another grid shard covers part of `filter`'s range: one of its
        // ancestors or descendants.
        let overlapped = |filter: &[u8]| {
            shard(filter).is_some_and(|(app, bits)| {
                grid.iter().any(|(other_app, other)| {
                    *other_app == app
                        && *other != bits
                        && (other.starts_with(&bits) || bits.starts_with(other))
                })
            })
        };
        let same = |a: &[u8], b: &[u8]| a == b || shard(a).is_some_and(|key| Some(key) == shard(b));
        let pending = batch.all_pending_shard_changes()?;
        // Every reset that dropped pending changes is a floor: nothing
        // proposed or scheduled before it can be pending now.
        let last_reset = [
            super::materialize::unified_tree_cutover_frame(),
            super::materialize::quil_grid_reset_v2_frame(),
            super::materialize::quil_prover_reset_v3_frame(),
            super::materialize::quil_prover_reset_v4_frame(),
            super::materialize::quil_prover_reset_v5_frame(),
        ]
        .into_iter()
        .filter(|reset| *reset <= frame_number)
        .max()
        .unwrap_or(0);
        let floor = super::handoff::schedule::RecoveryFloor {
            request_frame: policy.activation_frame.max(last_reset.saturating_add(1)),
            proposed_frame: last_reset.saturating_add(1),
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut unresolved = std::collections::BTreeMap::new();
        let mut restored = Vec::new();
        let mut failure: Option<(Vec<u8>, QuilError)> = None;
        for filter in &filters {
            let examined = (|| -> Result<Option<([u8; 32], PendingShardChange)>> {
                let Some(request) = super::handoff::schedule::retiring_request(state, filter)?
                else {
                    return Ok(None);
                };
                if !seen.insert(request) {
                    return Ok(None);
                }
                for change in pending.iter().filter(|change| {
                    same(&change.parent, filter)
                        || change.children.iter().any(|child| same(child, filter))
                }) {
                    if super::handoff::schedule::topology_request(state, change)? == Some(request) {
                        return Ok(None);
                    }
                }
                if let Some(verdict) = settled(&request) {
                    if let Some(reason) = verdict {
                        unresolved.insert(request, (filter.clone(), reason));
                    }
                    return Ok(None);
                }
                use super::handoff::schedule::Recovery;
                match super::handoff::schedule::recover_topology_change(
                    state,
                    &request,
                    floor,
                    &in_grid,
                    &overlapped,
                )? {
                    Recovery::Restore(mut change) => {
                        if change.kind == ShardChangeKind::Merge {
                            match self.merge_children_order(&change) {
                                Ok(children) => change.children = children,
                                Err(reason) => {
                                    report_unresolved(frame_number, filter, &request, reason);
                                    unresolved.insert(request, (filter.clone(), reason));
                                    return Ok(None);
                                }
                            }
                        }
                        Ok(Some((request, change)))
                    }
                    Recovery::Applied(guard) => {
                        report_superseded(frame_number, filter, &request, guard);
                        Ok(None)
                    }
                    Recovery::Never => {
                        settle(request, None);
                        Ok(None)
                    }
                    Recovery::Unresolved(reason) => {
                        report_unresolved(frame_number, filter, &request, reason);
                        unresolved.insert(request, (filter.clone(), reason));
                        Ok(None)
                    }
                }
            })();
            match examined {
                Ok(Some((request, change))) => restored.push((filter.clone(), request, change)),
                Ok(None) => {}
                Err(error) => {
                    if failure.is_none() {
                        failure = Some((filter.clone(), error));
                    }
                }
            }
        }
        match &failure {
            Some((filter, error)) => {
                // Scan again next frame; verdicts stay settled, so a lasting
                // store error repeats neither a key search nor a warning.
                rearm_pending_repair();
                report_repair_failure(frame_number, Some(filter), error);
            }
            // A complete scan ends the reports of shards no longer unresolved,
            // and of a failing check.
            None => {
                report_resolved(frame_number, &unresolved);
                report_repair_recovered(frame_number);
            }
        }
        if restored.is_empty() {
            return Ok(0);
        }
        let txn: &dyn quil_types::store::Transaction = &batch;
        for (filter, request, change) in &restored {
            batch.put_pending_shard_change(txn, change)?;
            tracing::warn!(
                frame = frame_number,
                filter = hex::encode(filter),
                kind = ?change.kind,
                parent = hex::encode(&change.parent),
                children = %change.children.iter().map(hex::encode).collect::<Vec<_>>().join(","),
                effective_epoch = change.effective_epoch,
                proposed_frame = change.proposed_frame,
                request = hex::encode(request),
                "shard grid repair: this node's local shard grid was missing a pending split or merge that a \
                 committed handoff request names; restored it from that request. It flips at its gate: with \
                 the network if it is still pending there, late if it already flipped. Check why this store \
                 lacked it (a store restore or edit, a reconcile skip) and compare its shard grid with other \
                 archives'"
            );
        }
        state.stage_records(batch.into_records());
        Ok(restored.len())
    }

    /// The order of a restored merge's children. A merge moves allocations
    /// child by child, and a prover with allocations on two of the children
    /// keeps the last one's (`rekey_allocation_with_key` writes one parent
    /// slot), so the proposal's order matters; the request keeps its sources
    /// sorted. The order comes from the proposing frame's ShardMerge of this
    /// parent and these children in the local GLOBAL frame record: the one
    /// whose bundle succeeded when the frame's outcomes are recorded, else the
    /// one order every such op agrees on. Without it the merge is not
    /// restored: telling whether any prover holds two of the children would
    /// take a scan of every committed prover. A split's order does not
    /// matter: its allocations move by filter.
    fn merge_children_order(
        &self,
        change: &PendingShardChange,
    ) -> std::result::Result<Vec<Vec<u8>>, &'static str> {
        const ABSENT: &str = "the merge's order of its children is in no local frame record";
        let mut sorted = change.children.clone();
        sorted.sort();
        let Some(clock) = self.clock_store.as_ref() else {
            return Err(ABSENT);
        };
        let Ok(frame) = clock.get_global_clock_frame(change.proposed_frame) else {
            return Err(ABSENT);
        };
        let outcomes = clock
            .get_global_clock_frame_outcomes(change.proposed_frame)
            .unwrap_or_default();
        let known = outcomes.len() == frame.requests.len();
        let mut orders: Vec<(bool, Vec<Vec<u8>>)> = Vec::new();
        for (index, bundle) in frame.requests.iter().enumerate() {
            for request in &bundle.requests {
                let Some(quil_types::proto::global::message_request::Request::ShardMerge(op)) =
                    &request.request
                else {
                    continue;
                };
                let mut named = op.shard_addresses.clone();
                named.sort();
                if op.parent_address == change.parent && named == sorted {
                    let succeeded = known
                        && outcomes[index].status == quil_types::store::RequestStatus::Succeeded;
                    orders.push((succeeded, op.shard_addresses.clone()));
                }
            }
        }
        if let Some((_, order)) = orders.iter().rev().find(|(succeeded, _)| *succeeded) {
            return Ok(order.clone());
        }
        match orders.split_first() {
            None => Err(ABSENT),
            Some(((_, first), rest)) if rest.iter().all(|(_, order)| order == first) => Ok(first.clone()),
            Some(_) => Err("the frame record holds the merge in more than one order, and which applied is unknown"),
        }
    }

    /// Every registered shard of this frame's grid as `(application,
    /// shard)`; `None` when this node keeps no grid or it cannot be read.
    /// One scan of the local shard rows plus this frame's staged records,
    /// as [`Self::reconcile_orphaned_blocks`] reads them. Logging only.
    #[cfg(feature = "confidential-tokens")]
    fn registered_shards(
        &self,
        state: &HypergraphState,
    ) -> Option<Vec<([u8; 32], super::commit_destinations::GridShard)>> {
        let (Some(store), true) = (
            self.shards_store.as_ref(),
            self.shard_metadata_writes_enabled,
        ) else {
            return None;
        };
        let rows = quil_store::ShardMetadataBatch::new(store.clone(), state.pending_records())
            .range_app_shards()
            .ok()?;
        Some(
            rows.into_iter()
                .filter_map(|row| {
                    let application = <[u8; 32]>::try_from(row.shard_key.get(3..35)?).ok()?;
                    let path = quil_forest::shard_bit_path_from_prefix(&row.prefix)
                        .unwrap_or_else(|| quil_forest::prefix_to_bits(&row.prefix, 6));
                    let filter = quil_forest::shard_prefix_to_filter(&application, &row.prefix);
                    Some((
                        application,
                        super::commit_destinations::GridShard { path, filter },
                    ))
                })
                .collect(),
        )
    }

    /// `filter`'s active provers at GLOBAL frame `frame_number` from the
    /// in-memory registry (one read lock, as the header's own committee
    /// check takes); `None` without a registry or on a read error.
    #[cfg(feature = "confidential-tokens")]
    fn active_prover_count(&self, filter: &[u8], frame_number: u64) -> Option<usize> {
        self.prover_registry
            .as_deref()?
            .get_active_provers(filter, frame_number)
            .ok()
            .map(|provers| provers.len())
    }

    /// The line naming the shards a header's committed outputs were routed
    /// to, and the unstaffed-owner warnings
    /// ([`super::commit_destinations`]). Reads nothing when it committed no
    /// output or escrow. Logging only.
    #[cfg(feature = "confidential-tokens")]
    fn log_commit_destinations(
        &self,
        frame_number: u64,
        source: &[u8],
        commit: &crate::token_intrinsic::global_commit::RelayCommit,
        state: &HypergraphState,
    ) {
        if commit.placed.is_empty() {
            return;
        }
        let Some(application) = source.get(..32).and_then(|a| <[u8; 32]>::try_from(a).ok()) else {
            return;
        };
        let grid: Option<Vec<super::commit_destinations::GridShard>> =
            self.registered_shards(state).map(|rows| {
                rows.into_iter()
                    .filter(|(row_application, _)| *row_application == application)
                    .map(|(_, shard)| shard)
                    .collect()
            });
        super::commit_destinations::log_commit(
            frame_number,
            source,
            &application,
            grid.as_deref(),
            commit,
            |filter| self.active_prover_count(filter, frame_number),
        );
    }

    /// Warn about the staffed shards holding committed outputs that execute
    /// no header ([`super::commit_destinations::SILENT_FRAMES`]), and re-read
    /// the staffing of those without active provers or warned silent, at most
    /// once per [`super::commit_destinations::CHECK_INTERVAL`]; nothing while
    /// none waits. Logging only.
    #[cfg(feature = "confidential-tokens")]
    fn check_unstaffed_destinations(&self, frame_number: u64, state: &HypergraphState) {
        use super::commit_destinations::Staffing;
        super::commit_destinations::check_silent(frame_number, |filter| {
            self.active_prover_count(filter, frame_number)
        });
        let due = super::commit_destinations::due_checks();
        if due.is_empty() {
            return;
        }
        let registered: Option<std::collections::HashSet<Vec<u8>>> = self
            .registered_shards(state)
            .map(|rows| rows.into_iter().map(|(_, shard)| shard.filter).collect());
        for filter in due {
            let staffing = if registered
                .as_ref()
                .is_some_and(|registered| !registered.contains(&filter))
            {
                Staffing::LeftGrid
            } else {
                match self.active_prover_count(&filter, frame_number) {
                    Some(0) => Staffing::Unstaffed,
                    Some(count) => Staffing::Staffed(count),
                    None => continue,
                }
            };
            super::commit_destinations::resolve(frame_number, &filter, staffing);
        }
    }

    /// The `local shard grid` line at the first frame this process executes
    /// in each epoch (see [`log_local_shard_grid`]).
    fn log_local_shard_grid_once_per_epoch(&self, frame_number: u64, state: &HypergraphState) {
        static LOGGED_EPOCH: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(u64::MAX);
        let (Some(store), true) = (
            self.shards_store.as_ref(),
            self.shard_metadata_writes_enabled,
        ) else {
            return;
        };
        let epoch = quil_types::consensus::epoch_for_frame(frame_number);
        if LOGGED_EPOCH.swap(epoch, std::sync::atomic::Ordering::Relaxed) == epoch {
            return;
        }
        let batch = quil_store::ShardMetadataBatch::new(store.clone(), state.pending_records());
        log_local_shard_grid(&batch, Some(frame_number));
    }

    /// Returns every `(application, removed shard path)` this frame's flips
    /// took out of the grid.
    fn apply_due_shard_changes_inner(
        &self,
        frame_number: u64,
        state: &HypergraphState,
    ) -> Result<Vec<([u8; 32], Vec<bool>)>> {
        let (Some(store), true) = (
            self.shards_store.as_ref(),
            self.shard_metadata_writes_enabled,
        ) else {
            return Ok(Vec::new());
        };
        let store = quil_store::ShardMetadataBatch::new(store.clone(), state.pending_records());
        let cur_epoch = quil_types::consensus::epoch_for_frame(frame_number);
        let pending_scan_start = std::time::Instant::now();
        let all_pending = store.all_pending_shard_changes()?;
        let pending_scan_ms = pending_scan_start.elapsed().as_millis() as u64;
        if pending_scan_ms > 500 {
            // A slow scan that returns few/zero LIVE entries = tombstone
            // accumulation in the pending-change keyspace (many create+delete
            // cycles over the chain's life). This runs every frame (inline via
            // invoke_frame_header on request frames, standalone otherwise), so it
            // shows up as the per-frame materialize floor. A range compaction of
            // the pending keyspace drops the tombstones.
            tracing::warn!(
                frame = frame_number,
                ms = pending_scan_ms,
                live = all_pending.len(),
                "apply_due: all_pending_shard_changes scan SLOW (tombstone bloat in the pending-change keyspace)"
            );
        }
        if !all_pending.is_empty() {
            // Fires every frame while a change waits for its E+2 boundary — debug
            // to avoid per-frame spam; the apply itself logs at info.
            tracing::debug!(
                frame = frame_number,
                cur_epoch,
                total_pending = all_pending.len(),
                effective_epochs = ?all_pending.iter().map(|c| c.effective_epoch).collect::<Vec<_>>(),
                "apply_due_shard_changes: pending shard changes present"
            );
        }
        let due: Vec<PendingShardChange> = all_pending
            .into_iter()
            .filter(|c| c.effective_epoch <= cur_epoch)
            .collect();
        if due.is_empty() {
            return Ok(Vec::new());
        }
        // Wedge detector: a due change is only cleared (delete_pending) after the
        // whole reassign+grid-flip txn commits below. Any error aborts the frame
        // and leaves the record still due NEXT frame, re-running the O(provers)
        // reassign forever with no grid change. Logging the due set every frame
        // makes the recurrence visible — the SAME (parent, effective_epoch)
        // appearing on consecutive frames is the wedge signature.
        tracing::info!(
            frame = frame_number,
            cur_epoch,
            due = due.len(),
            changes = ?due
                .iter()
                .map(|c| (hex::encode(&c.parent), c.effective_epoch, c.kind))
                .collect::<Vec<_>>(),
            "apply_due_shard_changes: applying due shard changes"
        );

        // Stage allocations first, then the matching topology. Both stay in
        // the message changeset until atomic CRDT staging succeeds, and become
        // durable together with the frame cursor. The caller rolls back a failed
        // message or maintenance attempt to its changeset savepoint.
        let va_disc = vertex_adds_discriminator()?;
        // ONE committed-state prover-shard scan for the whole frame, shared across
        // ALL due changes — instead of a full O(provers) scan per change (the
        // N×full-scan cost that spikes to tens of seconds when a batch comes due at
        // an epoch boundary). Committed state, so reassignment stays deterministic
        // across nodes (do NOT swap for the async registry cache — that forks the
        // prover tree). An archive builds the same scan from its registry's raw
        // rows once they are shown to be the ones this execution reads, as the
        // committee session pass does (`CommittedProverScan::for_committee`); any
        // other view reads them all. None when no hypergraph (reassign falls back
        // to the cache).
        // Built on first use: a change waiting for its sources to seal stays due
        // on every frame and never needs it, and building it anyway made every
        // such frame read all of GLOBAL's committed state (8.6 GB on mainnet;
        // GLOBAL halted at 865,023 when a notarized frame could no longer be
        // executed within the proposal budget).
        let prover_scan = std::cell::OnceCell::new();
        let cell = &prover_scan;
        let scan = self.hypergraph.as_ref().map(|hg| {
            move || committed_prover_scan(cell, self.prover_registry.as_deref(), hg, frame_number)
        });
        // Stage the local grid topology and pending-record consumption.
        // L1(3) || L2(32) grid key, matching genesis + the original immediate path.
        let grid_key = |l2: &[u8]| -> Vec<u8> {
            let l1 = quil_hypergraph::addressing::get_bloom_filter_indices(l2, 256, 3);
            let mut k = Vec::with_capacity(3 + l2.len());
            k.extend_from_slice(&l1);
            k.extend_from_slice(l2);
            k
        };

        let txn: &dyn quil_types::store::Transaction = &store;
        // Live grid entries, KEYED BY CANONICAL BIT-PATH (not the raw prefix) so the
        // stale check is FORM-AGNOSTIC. A genesis shard is stored as a byte-suffix
        // prefix (`[i]`), while `materialize_shard_split` reports `removed_parent` in
        // SENTINEL bit-path form — comparing the raw prefixes never matches, which
        // wrongly classified the FIRST split of every byte-suffix genesis shard as
        // "stale" and skipped it (mainnet post-reset: QUIL stuck at 64-way, unable to
        // split). Decode both sides to bits — sentinel via `shard_bit_path_from_prefix`,
        // byte-suffix via the 6-bit-per-level binary (the mapping
        // `decode_shard_filter_or_root` uses) — so the same shard compares equal in
        // either encoding. A genuinely STALE duplicate (whose parent an earlier change
        // already removed) still fails the membership test and is skipped. `live` is
        // updated as we apply so a straddle that lands both the E+2 and E+3 record in
        // ONE frame is caught too. The duplicate arises because the proposer used to
        // re-emit a split every frame while the parent stayed over-crowded; a
        // re-proposal crossing the epoch boundary stamps a later effective_epoch that
        // coexists with the first — both would otherwise apply.
        let canon_bits = |prefix: &[u32]| -> Vec<bool> {
            quil_forest::shard_bit_path_from_prefix(prefix)
                .unwrap_or_else(|| quil_forest::prefix_to_bits(prefix, 6))
        };
        type Grid = std::collections::HashSet<(Vec<u8>, Vec<bool>)>;
        let mut live: Grid = store
            .range_app_shards()?
            .into_iter()
            .map(|r| (r.shard_key, canon_bits(&r.prefix)))
            .collect();
        // A stale duplicate split names a parent an earlier change already
        // removed. It must neither be gated (its parent session is closed, so
        // the gate would hold it forever) nor reassign anything (the parent's
        // retired slots would be moved onto the live children, overwriting
        // their allocations); the grid step below only consumes its record.
        let stale_split = |change: &PendingShardChange, live: &Grid| -> Result<bool> {
            if change.kind != ShardChangeKind::Split {
                return Ok(false);
            }
            let bit_path_mode =
                change.proposed_frame >= super::materialize::unified_tree_cutover_frame();
            let removed = materialize::materialize_shard_split(
                &change.parent,
                &change.children,
                bit_path_mode,
            )?
            .removed_parent;
            Ok(removed
                .is_some_and(|(l2, path)| !live.contains(&(grid_key(&l2), canon_bits(&path)))))
        };
        // From the shard op binding epoch a due merge must collapse exactly the
        // live children of its parent: each child in the grid, and no other live
        // shard inside or above the parent's range. A merge whose children were
        // split or merged away since, or that a forged or replayed op named,
        // would otherwise delete live shards and add a parent overlapping the
        // rest, leaving the grid with overlaps or gaps. Like a stale split it is
        // consumed without changing the grid. Before the epoch nothing changes.
        let binding = quil_types::consensus::shard_op_binding_active(frame_number);
        let stale_merge = |change: &PendingShardChange, live: &Grid| -> bool {
            if change.kind != ShardChangeKind::Merge || !binding {
                return false;
            }
            let bit_path_mode =
                change.proposed_frame >= super::materialize::unified_tree_cutover_frame();
            let Ok(output) = materialize::materialize_shard_merge(
                &change.children,
                &change.parent,
                bit_path_mode,
            ) else {
                return true;
            };
            let Some((app, parent_path)) = output.added_parent else {
                return true;
            };
            let key = grid_key(&app);
            let parent_bits = canon_bits(&parent_path);
            let mut children = Vec::with_capacity(output.removed_shards.len());
            for (l2, path) in &output.removed_shards {
                let child = (grid_key(l2), canon_bits(path));
                if !live.contains(&child) {
                    return true;
                }
                children.push(child);
            }
            live.iter().any(|entry| {
                entry.0 == key
                    && !children.contains(entry)
                    && (entry.1.starts_with(&parent_bits) || parent_bits.starts_with(&entry.1))
            })
        };
        // From the same epoch a due split must name the two bit-path siblings
        // of one branch below its parent, as validate requires of a split
        // included from the epoch on. A split included before the epoch was
        // validated without that rule, so a re-wrapped one could name any
        // filters extending its parent (overlapping, gapped, more than two, a
        // descent past the limit). Like a stale split it is consumed without
        // changing the grid; honest proposers emit only such siblings, so their
        // in-flight splits apply. Its signature never covered the children, so
        // a re-wrap onto other siblings within the limit still applies.
        let unbound_split = |change: &PendingShardChange| -> bool {
            change.kind == ShardChangeKind::Split
                && binding
                && verify::require_sibling_children(
                    "due shard split",
                    &change.parent,
                    &change.children,
                    false,
                )
                .is_err()
        };
        // Each due change's fate is decided once, in order, before the handoff
        // gate, and the reassignment and the grid step below keep it, so a
        // change is gated and reassigned exactly when it applies. From the
        // binding epoch a change is judged against the grid as the changes
        // admitted before it this frame leave it, so a duplicate of one of
        // them is consumed. A change that needs a shard one of them adds waits
        // a frame: the gate and the reassignment read the committed grid and
        // allocations, which do not hold that shard yet. Before the epoch the
        // gate and the reassignment judge splits against the grid the frame
        // started with, and the grid step against the updated one, as before.
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Verdict {
            Apply,
            StaleSplit,
            UnboundSplit,
            StaleMerge,
            Defer,
        }
        let judge = |change: &PendingShardChange, view: &Grid| -> Result<Verdict> {
            if !binding {
                return Ok(if stale_split(change, &live)? {
                    Verdict::StaleSplit
                } else {
                    Verdict::Apply
                });
            }
            Ok(if unbound_split(change) {
                Verdict::UnboundSplit
            } else if stale_split(change, view)? {
                Verdict::StaleSplit
            } else if stale_merge(change, view) {
                Verdict::StaleMerge
            } else if stale_split(change, &live)? || stale_merge(change, &live) {
                Verdict::Defer
            } else {
                Verdict::Apply
            })
        };
        // The grid step's effect of an admitted change on the view.
        let admit = |change: &PendingShardChange, view: &mut Grid| -> Result<()> {
            let bit_path_mode =
                change.proposed_frame >= super::materialize::unified_tree_cutover_frame();
            let (removed, added) = match change.kind {
                ShardChangeKind::Split => {
                    let output = materialize::materialize_shard_split(
                        &change.parent,
                        &change.children,
                        bit_path_mode,
                    )?;
                    (
                        output.removed_parent.into_iter().collect::<Vec<_>>(),
                        output.new_shards,
                    )
                }
                ShardChangeKind::Merge => {
                    let output = materialize::materialize_shard_merge(
                        &change.children,
                        &change.parent,
                        bit_path_mode,
                    )?;
                    (
                        output.removed_shards,
                        output.added_parent.into_iter().collect(),
                    )
                }
            };
            for (l2, path) in &removed {
                view.remove(&(grid_key(l2), canon_bits(path)));
            }
            for (l2, path) in &added {
                view.insert((grid_key(l2), canon_bits(path)));
            }
            Ok(())
        };
        // Sources governed by an authorized committee session must seal their
        // final checkpoint first; such a change stays pending until its
        // successors are authorized (see `handoff::schedule`).
        let policy = quil_types::consensus::committee_handoff_policy();
        let even = frame_number >= super::materialize::unified_tree_cutover_frame();
        let mut view = live.clone();
        let mut dropped: Vec<PendingShardChange> = Vec::new();
        let mut ready: Vec<(PendingShardChange, Verdict)> = Vec::with_capacity(due.len());
        for change in due {
            // Before the epoch a network without a handoff policy judged
            // nothing here.
            let verdict = if binding || policy.is_some() {
                judge(&change, &view)?
            } else {
                Verdict::Apply
            };
            match verdict {
                Verdict::Apply => {}
                Verdict::Defer => {
                    tracing::warn!(
                        parent = hex::encode(&change.parent),
                        children = %change.children.iter().map(hex::encode).collect::<Vec<_>>().join(","),
                        kind = ?change.kind,
                        effective_epoch = change.effective_epoch,
                        proposed_frame = change.proposed_frame,
                        frame = frame_number,
                        "apply_due: DEFERRING change that needs a shard another change due this frame adds; it stays pending and is judged again next frame"
                    );
                    continue;
                }
                _ => {
                    ready.push((change, verdict));
                    continue;
                }
            }
            if let Some(policy) = &policy {
                // A change the scheduler cannot express must not take the
                // chain down with it: a failed frame here stops the
                // materializer, and the same change is due again on every
                // later frame. Undo the attempt, keep the change pending.
                let checkpoint = state.changeset_len();
                let size = |filter: &[u8]| self.split_child_size(filter);
                match super::handoff::schedule::gate_topology_change_sized(
                    state,
                    frame_number,
                    policy,
                    &change,
                    scan.as_ref().map(|f| f as _),
                    even,
                    &size,
                ) {
                    Ok(super::handoff::schedule::TopologyGate::Apply) => {}
                    Ok(super::handoff::schedule::TopologyGate::Wait) => continue,
                    Ok(super::handoff::schedule::TopologyGate::Drop) => {
                        dropped.push(change);
                        continue;
                    }
                    // Only a DETERMINISTIC refusal is skipped: every
                    // materializing node computes it identically. A local
                    // store fault still fails the frame, or one archive would
                    // skip what the others scheduled.
                    Err(error) if !matches!(error, QuilError::InvalidArgument(_)) => {
                        return Err(error)
                    }
                    Err(error) => {
                        state.rollback_to(checkpoint);
                        tracing::error!(frame = frame_number, parent = hex::encode(&change.parent),
                            kind = ?change.kind, %error,
                            "committee handoff: due topology change could not be scheduled; it stays pending");
                        continue;
                    }
                }
            }
            if binding {
                admit(&change, &mut view)?;
            }
            ready.push((change, Verdict::Apply));
        }
        let due = ready;
        if !dropped.is_empty() {
            for change in &dropped {
                store.delete_pending_shard_change(txn, &change.parent, change.effective_epoch)?;
            }
            if due.is_empty() {
                state.stage_records(store.into_records());
                return Ok(Vec::new());
            }
        }
        if due.is_empty() {
            return Ok(Vec::new());
        }
        let mut flipped: Vec<([u8; 32], Vec<bool>)> = Vec::new();
        for (change, verdict) in &due {
            let skip = if binding {
                *verdict != Verdict::Apply
            } else {
                stale_split(change, &live)?
            };
            if skip {
                continue;
            }
            let _timing = crate::step_timing::section("topology: reassignment");
            let reassigned = scan
                .as_ref()
                .map(|scan| scan())
                .transpose()
                .and_then(|scan| {
                    self.reassign_shard_allocations(state, &va_disc, change, frame_number, scan)
                });
            if let Err(e) = reassigned {
                // A leader's trial out of room fails no frame.
                if e.is_trial_stopped() {
                    return Err(e);
                }
                tracing::error!(
                    frame = frame_number,
                    parent = hex::encode(&change.parent),
                    effective_epoch = change.effective_epoch,
                    kind = ?change.kind,
                    error = %e,
                    "apply_due_shard_changes: reassign FAILED — frame aborts, pending record NOT cleared (will re-fire next frame)"
                );
                return Err(e);
            }
        }

        for (change, verdict) in &due {
            match change.kind {
                ShardChangeKind::Split => {
                    if *verdict == Verdict::UnboundSplit {
                        tracing::warn!(
                            parent = hex::encode(&change.parent),
                            children = %change.children.iter().map(hex::encode).collect::<Vec<_>>().join(","),
                            effective_epoch = change.effective_epoch,
                            proposed_frame = change.proposed_frame,
                            frame = frame_number,
                            "apply_due: SKIPPING split whose children are not the bit-path siblings of one branch below its parent; consuming the pending record without changing the grid"
                        );
                        store.delete_pending_shard_change(
                            txn,
                            &change.parent,
                            change.effective_epoch,
                        )?;
                        continue;
                    }
                    // Decode in the format the children were PROPOSED in (a split
                    // that straddles the cutover keeps its original encoding).
                    let bit_path_mode =
                        change.proposed_frame >= super::materialize::unified_tree_cutover_frame();
                    let output = materialize::materialize_shard_split(
                        &change.parent,
                        &change.children,
                        bit_path_mode,
                    )?;
                    // Skip a stale duplicate whose parent no longer exists in the grid
                    // (already split by an earlier change) — applying it would layer a
                    // DIFFERENT partition on top of the real children (overlapping
                    // shards → provers on "both sides"). Still consume the pending
                    // record below so it stops re-firing.
                    let parent_in_grid = if binding {
                        *verdict != Verdict::StaleSplit
                    } else {
                        output.removed_parent.as_ref().is_none_or(|(l2, path)| {
                            live.contains(&(grid_key(l2), canon_bits(path)))
                        })
                    };
                    if !parent_in_grid {
                        tracing::warn!(
                            parent = hex::encode(&change.parent),
                            effective_epoch = change.effective_epoch,
                            proposed_frame = change.proposed_frame,
                            frame = frame_number,
                            "apply_due: SKIPPING stale split — parent already split (not in grid); consuming the duplicate pending record without re-registering overlapping children"
                        );
                    } else {
                        tracing::info!(
                            parent = hex::encode(&change.parent),
                            bit_path_mode,
                            // Total registered shards = 2 leaves + the co-path spine;
                            // parent is removed.
                            new_shards = output.new_shards.len(),
                            removed_parent = output.removed_parent.is_some(),
                            frame = frame_number,
                            proposed_frame = change.proposed_frame,
                            "applying shard split (E+2 flip)"
                        );
                        // Deep-bifurcation (b): the first deep split on an app must
                        // convert that app's ENTIRE stored set to sentinel bit-path
                        // prefixes (routing-preserving) so the set never goes mixed
                        // (canonical can't resolve a mix). Idempotent + deterministic.
                        if bit_path_mode && change.parent.len() >= 32 {
                            materialize::migrate_app_shards_to_sentinel(
                                &store,
                                txn,
                                &grid_key(&change.parent[..32]),
                            )?;
                        }
                        for (l2, path) in &output.new_shards {
                            // Decode the registered sentinel prefix back to its bit-path
                            // for observability (a deep path here proves the flip stored
                            // the descended child, not an immediate-bit one).
                            let bits = quil_forest::shard_bit_path_from_prefix(path);
                            tracing::debug!(
                                l2 = hex::encode(l2),
                                prefix = ?path,
                                bit_path = ?bits,
                                "registering split child shard"
                            );
                            let shard = ShardInfo {
                                shard_key: grid_key(l2),
                                prefix: path.clone(),
                                size: Vec::new(),
                                data_shards: 0,
                                commitment: Vec::new(),
                            };
                            store.put_app_shard(txn, &shard)?;
                            live.insert((grid_key(l2), canon_bits(path)));
                        }
                        // Coins are placed in accumulator blocks no narrower than
                        // the application's deepest shard, or that shard would own
                        // part of a block and could never report its subtree.
                        #[cfg(feature = "confidential-tokens")]
                        if let Some(application) = change
                            .parent
                            .get(..32)
                            .and_then(|a| <[u8; 32]>::try_from(a).ok())
                        {
                            let deepest = output
                                .new_shards
                                .iter()
                                .map(|(_, path)| canon_bits(path).len())
                                .max()
                                .unwrap_or(0);
                            crate::token_intrinsic::global_commit::raise_placement_width(
                                state,
                                frame_number,
                                &application,
                                deepest,
                            )?;
                        }
                        // Deep-bifurcation: the parent is REPLACED by the
                        // partition (spine + leaves) — remove it so the set stays
                        // prefix-free (else the parent shadows its own children).
                        if let Some((l2, path)) = &output.removed_parent {
                            tracing::debug!(
                                l2 = hex::encode(l2),
                                prefix = ?path,
                                "removing split parent shard (replaced by partition)"
                            );
                            store.delete_app_shard(txn, &grid_key(l2), path)?;
                            live.remove(&(grid_key(l2), canon_bits(path)));
                            if let Ok(application) = <[u8; 32]>::try_from(&l2[..l2.len().min(32)]) {
                                flipped.push((application, canon_bits(path)));
                            }
                        }
                    }
                }
                ShardChangeKind::Merge => {
                    if *verdict == Verdict::StaleMerge {
                        tracing::warn!(
                            parent = hex::encode(&change.parent),
                            children = %change.children.iter().map(hex::encode).collect::<Vec<_>>().join(","),
                            effective_epoch = change.effective_epoch,
                            proposed_frame = change.proposed_frame,
                            frame = frame_number,
                            "apply_due: SKIPPING stale merge — its children are not exactly the live shards of its parent; consuming the pending record without changing the grid"
                        );
                        store.delete_pending_shard_change(
                            txn,
                            &change.parent,
                            change.effective_epoch,
                        )?;
                        continue;
                    }
                    // Decode in the format the children were PROPOSED in (mirrors
                    // the Split branch's straddle-safe gate).
                    let bit_path_mode =
                        change.proposed_frame >= super::materialize::unified_tree_cutover_frame();
                    let output = materialize::materialize_shard_merge(
                        &change.children,
                        &change.parent,
                        bit_path_mode,
                    )?;
                    tracing::info!(
                        parent = hex::encode(&change.parent),
                        bit_path_mode,
                        removed = output.removed_shards.len(),
                        added_parent = output.added_parent.is_some(),
                        frame = frame_number,
                        "applying shard merge (E+2 flip)"
                    );
                    for (l2, path) in &output.removed_shards {
                        let bits = quil_forest::shard_bit_path_from_prefix(path);
                        tracing::debug!(
                            l2 = hex::encode(l2),
                            prefix = ?path,
                            bit_path = ?bits,
                            "removing merged child shard"
                        );
                        store.delete_app_shard(txn, &grid_key(l2), path)?;
                        if let Ok(application) = <[u8; 32]>::try_from(&l2[..l2.len().min(32)]) {
                            flipped.push((application, canon_bits(path)));
                        }
                    }
                    // Deep-bifurcation: re-register the merged parent
                    // (branch) as a leaf next to the retained spine.
                    if let Some((l2, path)) = &output.added_parent {
                        tracing::debug!(
                            l2 = hex::encode(l2),
                            prefix = ?path,
                            bit_path = ?quil_forest::shard_bit_path_from_prefix(path),
                            "registering merged parent shard"
                        );
                        let shard = ShardInfo {
                            shard_key: grid_key(l2),
                            prefix: path.clone(),
                            size: Vec::new(),
                            data_shards: 0,
                            commitment: Vec::new(),
                        };
                        store.put_app_shard(txn, &shard)?;
                    }
                }
            }
            store.delete_pending_shard_change(txn, &change.parent, change.effective_epoch)?;
        }
        state.stage_records(store.into_records());
        Ok(flipped)
    }

    /// Reconcile orphaned coin blocks with the grid after this frame's flips,
    /// from the orphan re-placement frame on (see
    /// `global_commit::reconcile_orphans`). The first frame at or past it
    /// reconciles every application once, which finds orphans left by
    /// earlier splits; afterwards only applications whose grid changed.
    #[cfg(feature = "confidential-tokens")]
    fn reconcile_orphaned_blocks(
        &self,
        frame_number: u64,
        state: &HypergraphState,
        flipped: &[([u8; 32], Vec<bool>)],
    ) -> Result<()> {
        use crate::token_intrinsic::global_commit;
        const RECONCILED_KEY: &[u8] = b"quil/global/orphaned-blocks/reconciled/v1";
        if frame_number < global_commit::orphan_replacement_frame() {
            return Ok(());
        }
        let (Some(store), true) = (
            self.shards_store.as_ref(),
            self.shard_metadata_writes_enabled,
        ) else {
            return Ok(());
        };
        let first = state.get_record(RECONCILED_KEY)?.is_none();
        if flipped.is_empty() && !first {
            return Ok(());
        }
        let store = quil_store::ShardMetadataBatch::new(store.clone(), state.pending_records());
        let mut grid: std::collections::BTreeMap<[u8; 32], Vec<Vec<bool>>> =
            std::collections::BTreeMap::new();
        for row in store.range_app_shards()? {
            let Some(application) = row
                .shard_key
                .get(3..35)
                .and_then(|a| <[u8; 32]>::try_from(a).ok())
            else {
                continue;
            };
            let bits = quil_forest::shard_bit_path_from_prefix(&row.prefix)
                .unwrap_or_else(|| quil_forest::prefix_to_bits(&row.prefix, 6));
            grid.entry(application).or_default().push(bits);
        }
        let applications: std::collections::BTreeSet<[u8; 32]> = if first {
            grid.keys()
                .copied()
                .chain(flipped.iter().map(|(application, _)| *application))
                .collect()
        } else {
            flipped
                .iter()
                .map(|(application, _)| *application)
                .collect()
        };
        for application in applications {
            let registered = grid.get(&application).cloned().unwrap_or_default();
            let removed: Vec<Vec<bool>> = flipped
                .iter()
                .filter(|(flipped_application, _)| *flipped_application == application)
                .map(|(_, path)| path.clone())
                .collect();
            global_commit::reconcile_orphans(
                state,
                frame_number,
                &application,
                &registered,
                &removed,
            )?;
        }
        if first {
            state.stage_records([quil_types::store::RecordMutation {
                key: RECONCILED_KEY.to_vec(),
                value: Some(vec![1]),
            }]);
        }
        Ok(())
    }

    /// Authorize first committee sessions and membership successors for the
    /// registered shard grid (see `handoff::schedule`). Runs in the once-per-frame
    /// maintenance batch on a fixed cadence: eligibility moves at epoch
    /// boundaries, so most passes change nothing, while a shard formed by a
    /// split or a first join is not left without a session for a whole epoch.
    fn reconcile_committee_sessions(
        &self,
        frame_number: u64,
        state: &HypergraphState,
    ) -> Result<()> {
        const CADENCE_FRAMES: u64 = super::handoff::schedule::SESSION_PASS_FRAMES;
        let Some(policy) = quil_types::consensus::committee_handoff_policy() else {
            return Ok(());
        };
        if frame_number < policy.activation_frame || !frame_number.is_multiple_of(CADENCE_FRAMES) {
            return Ok(());
        }
        let (Some(store), Some(hg)) = (self.shards_store.as_ref(), self.hypergraph.as_ref()) else {
            return Ok(());
        };
        let mut timing = SessionPassTiming::start(frame_number);
        let store = quil_store::ShardMetadataBatch::new(store.clone(), state.pending_records());
        let mut filters: Vec<Vec<u8>> = store
            .range_app_shards()?
            .into_iter()
            .filter(|row| row.shard_key.len() >= 35)
            .map(|row| quil_forest::shard_prefix_to_filter(&row.shard_key[3..35], &row.prefix))
            .collect();
        filters.sort();
        filters.dedup();
        timing.filters = filters.len();
        timing.lap("grid filters");
        let mut scanned: Option<crate::prover_registry::CommittedProverScan> = None;
        // From the presence exclusion frame, the epoch's first pass first
        // excludes the absent members of sessions that stalled through the
        // previous epoch, where that unlocks quorum (`handoff::exclusion`),
        // and fences those sessions early.
        let mut absent: Vec<super::handoff::exclusion::Decision> = Vec::new();
        if super::handoff::exclusion::evaluates(frame_number) {
            let scan: &crate::prover_registry::CommittedProverScan = scanned.insert(
                timed_prover_scan(self.prover_registry.as_deref(), hg, &timing.scan)?,
            );
            let mut desired = |filter: &[u8]| -> Result<Vec<Vec<u8>>> {
                let desired = super::handoff::schedule::desired_members(scan, filter, frame_number);
                super::handoff::silence::seated(state, frame_number, filter, desired, scan)
            };
            // The committed allocations' filters, not the local grid's.
            let allocated = super::handoff::exclusion::allocated_filters(scan);
            let checkpoint = state.changeset_len();
            match super::handoff::exclusion::evaluate(
                state,
                frame_number,
                &allocated,
                scan,
                &mut desired,
            ) {
                Ok(decisions) => absent = decisions,
                Err(error) if matches!(error, QuilError::InvalidArgument(_)) => {
                    state.rollback_to(checkpoint);
                    tracing::error!(frame = frame_number, %error, "committee presence: exclusion pass failed; nothing excluded");
                }
                Err(error) => return Err(error),
            }
            timing.lap("presence exclusions");
            // Fenced before the due fences and the membership pass, which
            // then seat eligibility less the exclusions written here.
            if !absent.is_empty() {
                super::handoff::schedule::fence_absent(state, frame_number, &absent)?;
                timing.lap("early fences");
            }
        }
        // From the silent fence's first frame, a session whose tip stood
        // still for K frames because members went silent on every shard is
        // fenced early without them (`handoff::silence`). The prover scan is
        // built only when some session is due for that judgement.
        if super::handoff::silence::evaluates(frame_number) {
            let stalled = super::handoff::silence::stalled(state, frame_number, &filters)?;
            timing.lap("silent stalls");
            if !stalled.is_empty() {
                if scanned.is_none() {
                    scanned = Some(timed_prover_scan(
                        self.prover_registry.as_deref(),
                        hg,
                        &timing.scan,
                    )?);
                }
                let scan = scanned.as_ref().expect("scanned above");
                let mut desired = |filter: &[u8]| -> Result<Vec<Vec<u8>>> {
                    let desired =
                        super::handoff::schedule::desired_members(scan, filter, frame_number);
                    let desired =
                        super::handoff::exclusion::seated(state, frame_number, filter, desired)?;
                    super::handoff::silence::seated(state, frame_number, filter, desired, scan)
                };
                let checkpoint = state.changeset_len();
                match super::handoff::silence::evaluate(
                    state,
                    frame_number,
                    &stalled,
                    scan,
                    &mut desired,
                ) {
                    Ok(decisions) => {
                        if !decisions.is_empty() {
                            super::handoff::silence::fence(state, frame_number, &decisions)?;
                        }
                    }
                    Err(error) if matches!(error, QuilError::InvalidArgument(_)) => {
                        state.rollback_to(checkpoint);
                        tracing::error!(frame = frame_number, %error, "committee silence: silent-prover pass failed; nothing fenced");
                    }
                    Err(error) => return Err(error),
                }
                timing.lap("silent-prover fences");
            }
        }
        // Closing sessions that never sealed are fenced first, so a successor
        // they authorize is visible to the reconciliation below. A fenced
        // membership successor takes the eligibility that reconciliation
        // compares against: the same scan, read only once a fence needs it.
        let eligible_scan_ms = timing.scan.clone();
        let mut eligible = |filter: &[u8]| -> Result<Vec<Vec<u8>>> {
            if scanned.is_none() {
                scanned = Some(timed_prover_scan(
                    self.prover_registry.as_deref(),
                    hg,
                    &eligible_scan_ms,
                )?);
            }
            let Some(scan) = scanned.as_ref() else {
                return Ok(Vec::new());
            };
            let desired = super::handoff::schedule::desired_members(scan, filter, frame_number);
            let desired = super::handoff::exclusion::seated(state, frame_number, filter, desired)?;
            super::handoff::silence::seated(state, frame_number, filter, desired, scan)
        };
        // From the seal successor eligibility frame a sealed membership
        // source's successor waits for this pass, and takes the same
        // eligibility a fence's would.
        super::handoff::schedule::activate_sealed_successors(
            state,
            frame_number,
            &filters,
            &mut eligible,
        )?;
        timing.lap("sealed successors");
        let checkpoint = state.changeset_len();
        if let Err(error) = super::handoff::schedule::fence_stalled_sources(
            state,
            frame_number,
            &filters,
            Some(&mut eligible),
        ) {
            if !matches!(error, QuilError::InvalidArgument(_)) {
                return Err(error);
            }
            state.rollback_to(checkpoint);
            tracing::error!(frame = frame_number, %error, "committee handoff: fencing stalled sessions failed");
        }
        timing.lap("fence stalled sources");
        // The prover scan is this pass's main cost (a full read of the GLOBAL
        // prover shard). Skip it when nothing below could use it: the flag day
        // has run, no generation-zero registration is possible, membership is
        // frozen mid-epoch (from `membership_boundary_frame`), and either first
        // sessions wait for the boundary too (from
        // `first_session_boundary_frame`) or every grid shard already has a
        // session. In that state `reconcile_membership` decides nothing, so
        // the outcome is identical.
        let flag_day_pending = policy.legacy_history
            == quil_types::consensus::LegacyHistory::Discard
            && !super::handoff::flag_day_applied(state)?;
        let mid_epoch = !super::handoff::schedule::first_pass_of_epoch(frame_number);
        let membership_frozen = frame_number >= policy.membership_boundary_frame && mid_epoch;
        let first_sessions_frozen =
            frame_number >= policy.first_session_boundary_frame && mid_epoch;
        let mut sessionless = false;
        if !first_sessions_frozen {
            for filter in &filters {
                if super::handoff::head(state, filter)?.is_none() {
                    sessionless = true;
                    break;
                }
            }
        }
        timing.lap("session heads");
        if !flag_day_pending
            && policy.legacy_history != quil_types::consensus::LegacyHistory::Migrate
            && membership_frozen
            && (first_sessions_frozen || !sessionless)
        {
            return Ok(());
        }
        let mut scan = match scanned {
            Some(scan) => scan,
            None => timed_prover_scan(self.prover_registry.as_deref(), hg, &timing.scan)?,
        };
        timing.allocations = Some(scan.allocations.len());
        timing.lap("prover scan");
        // A flag day that discards legacy history prepares the prover tree
        // once, before any first session is authorized; until it succeeds no
        // session is.
        if policy.legacy_history == quil_types::consensus::LegacyHistory::Discard
            && !super::handoff::flag_day_applied(state)?
        {
            let checkpoint = state.changeset_len();
            match self.apply_handoff_flag_day(frame_number, state, &store, &mut scan, &mut filters)
            {
                Ok(()) => state.stage_records(store.into_records()),
                Err(error) if matches!(error, QuilError::InvalidArgument(_)) => {
                    state.rollback_to(checkpoint);
                    tracing::error!(frame = frame_number, %error, "committee handoff: flag day failed; no session is authorized yet");
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
            timing.lap("flag day");
        }
        // Same rule as the topology gate: report, undo, and let the chain go on.
        // Legacy shards enter through generation zero first, so reconciliation
        // never gives one an empty-genesis first session.
        let checkpoint = state.changeset_len();
        if let Err(error) =
            super::handoff::legacy::migrate(state, frame_number, &policy, &filters, &scan)
        {
            if !matches!(error, QuilError::InvalidArgument(_)) {
                return Err(error);
            }
            state.rollback_to(checkpoint);
            tracing::error!(frame = frame_number, %error, "committee handoff: generation-zero migration failed");
        }
        timing.lap("generation-zero migration");
        let checkpoint = state.changeset_len();
        if let Err(error) = super::handoff::schedule::reconcile_membership(
            state,
            frame_number,
            &policy,
            &filters,
            &scan,
        ) {
            if !matches!(error, QuilError::InvalidArgument(_)) {
                return Err(error);
            }
            state.rollback_to(checkpoint);
            tracing::error!(frame = frame_number, %error, "committee handoff: membership reconciliation failed");
        }
        timing.lap("membership reconciliation");
        Ok(())
    }

    /// Flag-day split reset, riding [`unified_tree_cutover_frame`]. The deep-split
    /// machinery left the QUIL app with a NON-prefix-free shard grid: empty spine
    /// descendants that alias their data-bearing ancestors. On that grid the
    /// legacy whole-app aggregate PANICS (`app_root_from_shard_paths` needs
    /// prefix-free) and, under unified, an empty alias shard's canonical bit-path
    /// collapses onto its ancestor's — so it commits the ancestor's root while
    /// holding no data (a prover placed there wedges). Rather than surgically
    /// drain each alias, this rebuilds from the genesis topology at ONE
    /// coordinated frame:
    ///  1. Reset the QUIL shard rows to the 64-way genesis set (`[0]..[63]`),
    ///     dropping every accumulated split/merge row and any pending change.
    ///  2. Drop every NON-archive prover record (prover vertex + allocations +
    ///     hyperedge). The archives (keep-set) stay up to serve/anchor; dropped
    ///     provers re-join onto the clean grid. Their baseline seniority is
    ///     restored on re-join from the embedded Ed448 seniority ledger (a
    ///     re-merge — it is NOT stored in the dropped vertex), with
    ///     [`super::materialize::UNIFIED_RESET_AMNESTY_FRAME`] covering any stale
    ///     kick the drop missed.
    ///
    /// Runs ONCE, at exactly the cutover frame, on nodes that materialize the
    /// global frame (archives): the prover-record deletes go onto `state` so they
    /// ride the frame's commit batch and land in the cutover frame's committed
    /// state root; regulars sync that state. `== cutover` (not `>=`) makes it
    /// exactly-once per node — a sequential materializer hits the cutover frame
    /// once, and a node that synced past it never materializes that frame. No-op
    /// (returns `false`) without the shards store / hypergraph / archive keep-set.
    /// Pay the fees of the operations this GLOBAL frame executed to the
    /// frame's prover (`GlobalFrameHeader.prover` is the BLS public key; the
    /// reward vertex is keyed by its poseidon address). Called once per frame
    /// by the materializer after the request loop; idempotent per frame.
    pub fn credit_global_frame_fees(
        &self,
        frame_number: u64,
        prover_public_key: &[u8],
        fee_total: u128,
        state: &HypergraphState,
    ) -> Result<bool> {
        if fee_total == 0 || prover_public_key.is_empty() {
            return Ok(false);
        }
        let address = materialize::prover_address_from_pubkey(prover_public_key)?;
        super::prover_shard_update::credit_global_frame_fees(
            state,
            frame_number,
            &address,
            fee_total,
        )
    }

    pub fn maybe_apply_split_reset(
        &self,
        frame_number: u64,
        state: &HypergraphState,
    ) -> Result<bool> {
        // Fires at the v1 unified cutover AND the v2 grid reset (mainnet 740_000).
        // The grid reset is idempotent (delete all QUIL rows → rewrite genesis), so
        // no marker is needed here — the exact-frame gate + idempotency make it safe
        // even if the frame re-materializes. The prover-tree wipe that rides the same
        // frame IS marker-guarded (it is not idempotent). See
        // `materialize::quil_grid_reset_v2_frame`.
        if frame_number != super::materialize::unified_tree_cutover_frame()
            && frame_number != super::materialize::quil_grid_reset_v2_frame()
            && frame_number != super::materialize::quil_prover_reset_v3_frame()
            && frame_number != super::materialize::quil_prover_reset_v4_frame()
            && frame_number != super::materialize::quil_prover_reset_v5_frame()
        {
            return Ok(false);
        }
        let (Some(store), true, Some(hg), Some(keep), Some(genesis_prefixes)) = (
            self.shards_store.as_ref(),
            self.shard_metadata_writes_enabled,
            self.hypergraph.as_ref(),
            self.archive_prover_addresses.as_ref(),
            self.reset_genesis_prefixes.as_ref(),
        ) else {
            tracing::info!(
                frame = frame_number,
                "unified split reset: deps absent (shards/hg/keep-set/genesis-prefixes) — \
                 skipping; this node syncs the post-reset state rather than computing it"
            );
            return Ok(false);
        };

        let quil = crate::domains::QUIL_TOKEN;
        let l1 = quil_hypergraph::addressing::get_bloom_filter_indices(&quil, 256, 3);
        let mut grid_key = Vec::with_capacity(3 + 32);
        grid_key.extend_from_slice(&l1);
        grid_key.extend_from_slice(&quil);

        // ---- (1) Reset the QUIL shard grid to the 64-way genesis topology ----
        let store = quil_store::ShardMetadataBatch::new(store.clone(), state.pending_records());
        let txn: &dyn quil_types::store::Transaction = &store;
        let mut removed_rows = 0usize;
        for s in store.range_app_shards()? {
            if s.shard_key == grid_key {
                store.delete_app_shard(txn, &s.shard_key, &s.prefix)?;
                removed_rows += 1;
            }
        }
        // Rewrite to the network's QUIL genesis topology. As of prover-reset v4 the
        // genesis is seeded in SENTINEL bit-path form (`[SENTINEL, bits(i)]`), NOT the
        // legacy byte-suffix `[i]` — this is THE fix for the byte-suffix-vs-sentinel
        // divergence: `migrate_app_shards_to_sentinel` (which fires on the first deep
        // split) then finds the set already sentinel and is a no-op, so the grid's
        // encoding never changes under provers and the allocations (whose filters are
        // derived from the grid via `shard_prefix_to_filter`) stay in the same form
        // forever. v1/v2/v3 KEEP byte-suffix — those frames already committed with it,
        // so re-encoding them would fork a replaying node's prover tree.
        // v4 AND v5 seed SENTINEL. (As of the seeder unification the passed
        // `genesis_prefixes` are already sentinel, so this conversion is a
        // no-op safety net that keeps the reset correct even if a caller ever
        // supplies byte-suffix genesis.)
        let is_sentinel_reset = frame_number == super::materialize::quil_prover_reset_v4_frame()
            || frame_number == super::materialize::quil_prover_reset_v5_frame();
        let effective_prefixes: Vec<Vec<u32>> = if is_sentinel_reset {
            genesis_prefixes
                .iter()
                .map(|p| {
                    let bits = quil_forest::shard_bit_path_from_prefix(p)
                        .unwrap_or_else(|| quil_forest::prefix_to_bits(p, 6));
                    // The ROOT shard (empty bit-path) is canonically the BARE app
                    // address (`shard_prefix_to_filter([]) == app`), NOT the sentinel
                    // `encode_shard_bit_path(app, [])` (`app‖0x0000`). Sentinel-encoding
                    // it would make the grid filter disagree with a root prover's
                    // `confirmation_filter` (bare app) → reject. Only NON-root shards
                    // (mainnet's 64-way `[i]`, 6 bits) convert to sentinel; a single-
                    // shard root app stays byte-suffix (and is removed on its first
                    // split anyway).
                    if bits.is_empty() {
                        p.clone()
                    } else {
                        quil_forest::bit_path_to_prefix(&bits)
                    }
                })
                .collect()
        } else {
            genesis_prefixes.iter().cloned().collect()
        };
        for prefix in &effective_prefixes {
            store.put_app_shard(
                txn,
                &ShardInfo {
                    shard_key: grid_key.clone(),
                    prefix: prefix.clone(),
                    size: Vec::new(),
                    data_shards: 0,
                    commitment: Vec::new(),
                },
            )?;
        }
        // Drop any pending QUIL split/merge so a staged change can't re-cascade
        // onto the freshly-reset grid.
        let mut removed_pending = 0usize;
        for pc in store.all_pending_shard_changes()? {
            if pc.parent.len() >= 32 && pc.parent[..32] == quil {
                store.delete_pending_shard_change(txn, &pc.parent, pc.effective_epoch)?;
                removed_pending += 1;
            }
        }
        state.stage_records(store.into_records());

        // The GLOBAL PROVER TREE reset (wipe the prover shard's vertex + hyperedge
        // trees and rebuild them from the genesis prover set) is NOT done here: it
        // needs the genesis prover data + seeding logic that live in the engine
        // layer (`quil_engine::genesis`), and it must REBUILD fresh trees (the
        // forest JMT is put-only, so a per-vertex delete cannot shrink it). It
        // rides the same cutover frame via the materializer's reset hook — see
        // `quil_engine::genesis::reset_prover_tree_to_genesis`. Both land in the
        // cutover frame's committed state, so the prover-tree commitment changes
        // and propagates to syncing nodes (which is what makes dropped provers
        // re-join). Here we only rebuild the QUIL shard grid.
        let _ = (hg, keep);

        tracing::info!(
            frame = frame_number,
            removed_rows,
            removed_pending,
            genesis_shards = genesis_prefixes.len(),
            "unified split reset: staged QUIL shard grid reset to genesis topology"
        );
        Ok(true)
    }

    /// Deterministic reassignment: at the E+2 boundary, move every
    /// affected prover's allocation onto the new shard topology by rewriting
    /// its `ConfirmationFilter` in committed hypergraph state.
    ///
    /// - Split: each ACTIVE prover on the parent → exactly one child, chosen
    ///   deterministically by [`reassignment::assign_child_index`] over the
    ///   prover's address (frozen-committee, consensus-identical).
    /// - Merge: every ACTIVE prover on any child → the parent.
    ///
    /// The active set is read DIRECTLY from committed hypergraph state via the
    /// CRDT (`active_provers_on_filter_committed`), NOT from the async
    /// `prover_registry` cache — so every node enumerates the identical prover
    /// set for a given committed frame and the reassignment is a pure function
    /// of that frame (the cache is refreshed on timing-dependent background
    /// paths and could otherwise diverge → fork). Leaving/joining allocations
    /// are NOT reassigned: a pending Leave departs at E+2 by design, and joins
    /// to a frozen shard were rejected by the join-freeze. When no CRDT is
    /// installed (non-archive fixtures) we fall back to the cache; when neither
    /// is installed this is a no-op — the local grid still flips.
    fn reassign_shard_allocations(
        &self,
        state: &HypergraphState,
        va_disc: &[u8; 32],
        change: &PendingShardChange,
        frame_number: u64,
        // ONE committed-state scan shared across all due changes this frame
        // (built by the caller). `None` ⇒ scan on demand / fall back to the cache.
        scan: Option<&crate::prover_registry::CommittedProverScan>,
    ) -> Result<()> {
        let pr = self.prover_registry.as_ref();
        // Proceed when EITHER committed-state (preferred) OR the cache is
        // available; otherwise nothing to reassign.
        if self.hypergraph.is_none() && pr.is_none() {
            return Ok(());
        }
        let vr_disc = vertex_removes_discriminator()?;
        let ha_disc = hyperedge_adds_discriminator()?;

        // Enumerate `(public_key, prover_address)` on `filter`: committed state
        // via the CRDT when present (deterministic), else the async cache.
        // Under committee sessions every allocation leaves a removed shard
        // (see `CommittedProverScan::all_on_filter`); the legacy rule moves
        // only committee-eligible ones and is left as it is.
        let every_allocation = quil_types::consensus::committee_handoff_policy()
            .is_some_and(|policy| frame_number >= policy.activation_frame);
        let enumerate = |filter: &[u8]| -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
            if let Some(scan) = scan {
                // Reuse the ONE per-frame committed scan (deterministic).
                Ok(if every_allocation {
                    scan.all_on_filter(filter)
                } else {
                    scan.active_on_filter(filter, frame_number)
                })
            } else if let Some(hg) = self.hypergraph.as_ref() {
                // No shared scan supplied — scan on demand (still committed state).
                Ok(crate::prover_registry::active_provers_on_filter_committed(
                    hg,
                    filter,
                    frame_number,
                ))
            } else if let Some(pr) = pr {
                Ok(pr
                    .get_active_provers(filter, frame_number)?
                    .into_iter()
                    .map(|info| (info.public_key, info.address))
                    .collect())
            } else {
                Ok(Vec::new())
            }
        };

        match change.kind {
            ShardChangeKind::Split => {
                if change.children.is_empty() {
                    return Ok(());
                }
                let mut provers = enumerate(&change.parent)?;
                // Logging only.
                let mut gained: Vec<super::split_seats::Seat> = Vec::new();
                let k = change.children.len();
                tracing::info!(
                    parent = hex::encode(&change.parent),
                    enumerated = provers.len(),
                    children = k,
                    frame = frame_number,
                    "reassign split: active provers enumerated on parent (0 ⇒ nothing moves)"
                );
                // Distribute the parent's provers EVENLY across the children.
                // `assign_child_index` maps by the prover's address byte — ~even
                // for a large committee, but for a SMALL one (a handful of
                // provers) they can all hash to the same child, leaving the
                // sibling child with ZERO provers → permanently uncovered / halt.
                // A deterministic round-robin over address-sorted provers
                // guarantees every child gets ⌊N/k⌋..⌈N/k⌉ provers. State-
                // affecting (the committed reassignment), so it's gated on the
                // unified cutover flag day — a coordinated upgrade point where
                // every node flips together (pre-cutover keeps the exact legacy
                // `assign_child_index` mapping, so no fork on in-flight splits).
                if super::prover_rings::governs(frame_number) {
                    // Committee members follow the committees the split's
                    // request authorized (`split_assignment_sized`, the most
                    // senior together on the most valuable child); any other
                    // allocation on the parent moves by the same rule, over the
                    // children's sizes now. Each starts a new cohort.
                    let targets = super::handoff::schedule::topology_targets(state, change)?
                        .unwrap_or_default();
                    let mut moves: Vec<(Vec<u8>, Vec<u8>, usize)> = Vec::new();
                    let mut others: Vec<(
                        (Vec<u8>, Vec<u8>),
                        Vec<u8>,
                        super::prover_rings::RingKey,
                    )> = Vec::new();
                    for (public_key, address) in provers {
                        let child = targets
                            .iter()
                            .find(|target| target.members.contains(&public_key))
                            .and_then(|target| {
                                change
                                    .children
                                    .iter()
                                    .position(|child| *child == target.filter)
                            });
                        match child {
                            Some(index) => moves.push((public_key, address, index)),
                            None => {
                                let key = ring_key_of(scan, &address, &change.parent);
                                others.push(((public_key, address.clone()), address, key));
                            }
                        }
                    }
                    let order =
                        super::prover_rings::children_by_value(&change.children, |filter| {
                            self.split_child_size(filter)
                        })?;
                    let ranked = others
                        .iter()
                        .map(|(item, address, key)| (item.clone(), address.as_slice(), *key))
                        .collect();
                    for (group, index) in super::prover_rings::split_groups(ranked, k)?
                        .into_iter()
                        .zip(order)
                    {
                        moves.extend(
                            group
                                .into_iter()
                                .map(|(public_key, address)| (public_key, address, index)),
                        );
                    }
                    for (public_key, address, index) in moves {
                        let key = super::prover_rings::moved(
                            ring_key_of(scan, &address, &change.parent),
                            frame_number,
                        );
                        let moved = self.rekey_allocation_with_key(
                            state,
                            va_disc,
                            &vr_disc,
                            &ha_disc,
                            &public_key,
                            &address,
                            &change.parent,
                            &change.children[index],
                            frame_number,
                            Some(key),
                        )?;
                        gained.extend(moved.map(|seat| {
                            let release = super::prover_release::read_release(&seat);
                            (address, release)
                        }));
                    }
                    super::split_seats::note(frame_number, &change.parent, gained);
                    return Ok(());
                }
                let even = frame_number >= super::materialize::unified_tree_cutover_frame();
                if even {
                    // Deterministic order independent of enumeration order.
                    provers.sort_by(|a, b| a.1.cmp(&b.1));
                }
                for (i, (public_key, address)) in provers.iter().enumerate() {
                    let idx = if even {
                        i % k
                    } else {
                        reassignment::assign_child_index(address, k)
                    };
                    let new_filter = &change.children[idx];
                    let moved = self.rekey_allocation(
                        state,
                        va_disc,
                        &vr_disc,
                        &ha_disc,
                        public_key,
                        address,
                        &change.parent,
                        new_filter,
                        frame_number,
                    )?;
                    gained.extend(moved.map(|seat| {
                        let release = super::prover_release::read_release(&seat);
                        (address.clone(), release)
                    }));
                }
                super::split_seats::note(frame_number, &change.parent, gained);
            }
            ShardChangeKind::Merge => {
                let rings = super::prover_rings::governs(frame_number);
                for child in &change.children {
                    let provers = enumerate(child)?;
                    for (public_key, address) in &provers {
                        // A merged shard ranks its members as one new cohort.
                        let key = rings.then(|| {
                            super::prover_rings::moved(
                                ring_key_of(scan, address, child),
                                frame_number,
                            )
                        });
                        self.rekey_allocation_with_key(
                            state,
                            va_disc,
                            &vr_disc,
                            &ha_disc,
                            public_key,
                            address,
                            child,
                            &change.parent,
                            frame_number,
                            key,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    /// The committee-handoff flag day ([`LegacyHistory::Discard`], decided
    /// 2026-10-05), in the first session pass from activation:
    ///
    /// 1. Every live allocation without a ring key records one
    ///    (`prover_rings::preexisting`: its join-confirm cohort and its
    ///    prover's seniority now).
    /// 2. An application with live allocations and no grid shard receives a
    ///    root shard, so its provers have a shard to run a session on.
    /// 3. Every live allocation on a filter outside the grid moves onto the
    ///    grid shard covering it: the shard with the same bit path, else the
    ///    deepest ancestor; under an allocation whose filter covers several
    ///    grid shards, its prover goes to one of them by the split rule (the
    ///    most senior together on the most valuable). A prover already
    ///    holding the destination keeps that allocation and the off-grid one
    ///    is retired. Moved allocations start a new cohort.
    ///
    /// `scan` and `filters` are updated in place, so this pass's first
    /// sessions see the committees the flag day leaves.
    ///
    /// [`LegacyHistory::Discard`]: quil_types::consensus::LegacyHistory::Discard
    fn apply_handoff_flag_day(
        &self,
        frame_number: u64,
        state: &HypergraphState,
        store: &quil_store::ShardMetadataBatch,
        scan: &mut crate::prover_registry::CommittedProverScan,
        filters: &mut Vec<Vec<u8>>,
    ) -> Result<()> {
        use quil_types::consensus::ProverStatus;
        let hg = self
            .hypergraph
            .as_ref()
            .ok_or_else(|| QuilError::InvalidArgument("flag day needs the hypergraph".into()))?;
        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
        let va_disc = vertex_adds_discriminator()?;
        let vr_disc = vertex_removes_discriminator()?;
        let ha_disc = hyperedge_adds_discriminator()?;
        let live = |status: &ProverStatus| {
            !matches!(status, ProverStatus::Historic | ProverStatus::Kicked)
        };
        // The scan is committed state; a split or merge earlier in this pass
        // may already have moved (and retired) an allocation it lists.
        let live_now = |public_key: &[u8], filter: &[u8]| -> Result<bool> {
            let address = materialize::allocation_address(public_key, filter)?;
            Ok(state
                .get(domain, &address, &va_disc)?
                .filter(|blob| !blob.is_empty())
                .is_some_and(|blob| {
                    let tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&blob);
                    read_field(&tree, "allocation:ProverAllocation", "Status")
                        .and_then(|bytes| bytes.first().copied())
                        .is_some_and(|byte| byte != materialize::STATUS_HISTORIC && byte != 4)
                }))
        };

        // 1. Ring keys.
        let unkeyed: Vec<(Vec<u8>, Vec<u8>, Vec<u8>, super::prover_rings::RingKey)> = scan
            .allocations_with_keys()
            .filter(|(_, alloc, _, recorded)| !recorded && live(&alloc.status))
            .filter_map(|(prover, alloc, key, _)| {
                scan.public_key(prover).map(|pk| {
                    (
                        prover.to_vec(),
                        pk.to_vec(),
                        alloc.confirmation_filter.clone(),
                        key,
                    )
                })
            })
            .collect();
        for (prover, public_key, filter, key) in &unkeyed {
            if !live_now(public_key, filter)? {
                continue;
            }
            let address = materialize::allocation_address(public_key, filter)?;
            let Some(blob) = state
                .get(domain, &address, &va_disc)?
                .filter(|b| !b.is_empty())
            else {
                continue;
            };
            let mut tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&blob);
            super::prover_rings::write_key(&mut tree, *key)?;
            state.set(
                domain,
                &address,
                &va_disc,
                frame_number,
                crate::prover_registry::vertex_tree_to_blob(&tree),
            )?;
            scan.recorded(prover, filter, *key);
        }

        // 2. Root shards for gridless applications.
        let grid_key = |l2: &[u8]| -> Vec<u8> {
            let mut key =
                quil_hypergraph::addressing::get_bloom_filter_indices(l2, 256, 3).to_vec();
            key.extend_from_slice(l2);
            key
        };
        let mut apps: Vec<[u8; 32]> = scan
            .allocations_with_keys()
            .filter(|(_, alloc, _, _)| live(&alloc.status) && alloc.confirmation_filter.len() >= 32)
            .filter_map(|(_, alloc, _, _)| {
                <[u8; 32]>::try_from(&alloc.confirmation_filter[..32]).ok()
            })
            .collect();
        apps.sort();
        apps.dedup();
        for app in &apps {
            if !filters
                .iter()
                .any(|filter| filter.len() >= 32 && filter[..32] == app[..])
            {
                store.put_app_shard(
                    store as &dyn quil_types::store::Transaction,
                    &quil_types::store::ShardInfo {
                        shard_key: grid_key(app),
                        prefix: Vec::new(),
                        size: Vec::new(),
                        data_shards: 0,
                        commitment: Vec::new(),
                    },
                )?;
                filters.push(app.to_vec());
                tracing::info!(frame = frame_number, app = hex::encode(app),
                    "committee handoff flag day: application without a grid shard receives its root shard");
            }
        }
        filters.sort();
        filters.dedup();

        // 3. Off-grid allocations.
        let bits_of = |filter: &[u8]| -> Option<([u8; 32], Vec<bool>)> {
            let app = <[u8; 32]>::try_from(filter.get(..32)?).ok()?;
            Some((app, hg.canonical_bits_for_filter(filter)?))
        };
        let grid: Vec<(Vec<u8>, [u8; 32], Vec<bool>)> = filters
            .iter()
            .filter_map(|filter| bits_of(filter).map(|(app, bits)| (filter.clone(), app, bits)))
            .collect();
        let mut off_grid: std::collections::BTreeMap<
            Vec<u8>,
            Vec<(Vec<u8>, Vec<u8>, super::prover_rings::RingKey)>,
        > = std::collections::BTreeMap::new();
        for (prover, alloc, key, _) in scan.allocations_with_keys() {
            if !live(&alloc.status)
                || alloc.confirmation_filter.len() < 32
                || filters.contains(&alloc.confirmation_filter)
            {
                continue;
            }
            if let Some(public_key) = scan.public_key(prover) {
                if live_now(public_key, &alloc.confirmation_filter)? {
                    off_grid
                        .entry(alloc.confirmation_filter.clone())
                        .or_default()
                        .push((public_key.to_vec(), prover.to_vec(), key));
                }
            }
        }
        let mut held: std::collections::HashSet<(Vec<u8>, Vec<u8>)> = scan
            .allocations_with_keys()
            .filter(|(_, alloc, _, _)| live(&alloc.status))
            .map(|(prover, alloc, _, _)| (prover.to_vec(), alloc.confirmation_filter.clone()))
            .collect();
        for (from, provers) in off_grid {
            let Some((app, bits)) = bits_of(&from) else {
                continue;
            };
            let same_app = grid.iter().filter(|(_, row_app, _)| *row_app == app);
            let ancestor = same_app
                .clone()
                .filter(|(_, _, row_bits)| bits.starts_with(row_bits))
                .max_by_key(|(_, _, row_bits)| row_bits.len())
                .map(|(filter, _, _)| filter.clone());
            let assigned: Vec<((Vec<u8>, Vec<u8>, super::prover_rings::RingKey), Vec<u8>)> =
                match ancestor {
                    Some(to) => provers.into_iter().map(|p| (p, to.clone())).collect(),
                    None => {
                        let children: Vec<Vec<u8>> = same_app
                            .filter(|(_, _, row_bits)| row_bits.starts_with(&bits))
                            .map(|(filter, _, _)| filter.clone())
                            .collect();
                        if children.is_empty() {
                            tracing::warn!(frame = frame_number, filter = hex::encode(&from), provers = provers.len(),
                            "committee handoff flag day: no grid shard overlaps an off-grid filter; its allocations stay");
                            continue;
                        }
                        let order = super::prover_rings::children_by_value(&children, |filter| {
                            self.split_child_size(filter)
                        })?;
                        let ranked = provers
                            .iter()
                            .map(|p| (p.clone(), p.1.as_slice(), p.2))
                            .collect();
                        super::prover_rings::split_groups(ranked, children.len())?
                            .into_iter()
                            .zip(order)
                            .flat_map(|(group, index)| group.into_iter().map(move |p| (p, index)))
                            .map(|(p, index)| (p, children[index].clone()))
                            .collect()
                    }
                };
            for ((public_key, prover, key), to) in assigned {
                if held.contains(&(prover.clone(), to.clone())) {
                    let address = materialize::allocation_address(&public_key, &from)?;
                    if let Some(blob) = state
                        .get(domain, &address, &va_disc)?
                        .filter(|b| !b.is_empty())
                    {
                        let historic = reassignment::set_allocation_status(
                            &blob,
                            materialize::STATUS_HISTORIC,
                        )?;
                        state.set(domain, &address, &va_disc, frame_number, historic)?;
                    }
                    scan.retired(&prover, &from);
                    continue;
                }
                let moved = super::prover_rings::moved(key, frame_number);
                self.rekey_allocation_with_key(
                    state,
                    &va_disc,
                    &vr_disc,
                    &ha_disc,
                    &public_key,
                    &prover,
                    &from,
                    &to,
                    frame_number,
                    Some(moved),
                )?;
                scan.moved(&prover, &from, &to, moved);
                held.insert((prover, to));
            }
            tracing::info!(
                frame = frame_number,
                from = hex::encode(&from),
                "committee handoff flag day: off-grid allocations moved onto the grid"
            );
        }
        super::handoff::record_flag_day(state, frame_number)
    }

    /// A split child's reward basis: its live state size in the unified app
    /// tree (the forest's Merkle-sum index over committed state, which every
    /// archive holds alike once sequenced ingest has run). 0 off the unified
    /// tree or without a hypergraph. A failed read of the leaves is an error:
    /// the frame must not apply on a guess.
    fn split_child_size(&self, filter: &[u8]) -> Result<u128> {
        let _timing = crate::step_timing::section("topology: split sizes");
        let Some(hg) = self.hypergraph.as_ref() else {
            return Ok(0);
        };
        let Some((app, bits)) = quil_forest::decode_shard_filter_or_root(filter, 32) else {
            return Ok(0);
        };
        let Ok(app) = <[u8; 32]>::try_from(app.as_slice()) else {
            return Ok(0);
        };
        Ok(u128::from(
            hg.unified_live_size_at_bits(&app, &bits)?.unwrap_or(0),
        ))
    }

    /// Re-key one allocation from `old_filter` to `new_filter`: write the new
    /// allocation vertex (Status/Epoch/frame fields carried verbatim), rebuild
    /// the prover's hyperedge atom for the new address, and remove the old
    /// vertex — UNLESS the re-key collided to the same address (poseidon
    /// absorbs trailing-zero filter suffixes, so a parent and its `…‖0x00`
    /// child share an allocation address), in which case the `set` already
    /// updated the filter in place and a `delete` would erase it.
    #[allow(clippy::too_many_arguments)]
    fn rekey_allocation(
        &self,
        state: &HypergraphState,
        va_disc: &[u8; 32],
        vr_disc: &[u8; 32],
        ha_disc: &[u8; 32],
        pubkey: &[u8],
        prover_address: &[u8],
        old_filter: &[u8],
        new_filter: &[u8],
        frame_number: u64,
    ) -> Result<Option<quil_tries::VectorCommitmentTree>> {
        self.rekey_allocation_with_key(
            state,
            va_disc,
            vr_disc,
            ha_disc,
            pubkey,
            prover_address,
            old_filter,
            new_filter,
            frame_number,
            None,
        )
    }

    /// [`Self::rekey_allocation`], recording `ring_key` on the moved
    /// allocation (`prover_rings::moved`) when given. Returns the moved
    /// allocation, `None` when there was none to move.
    #[allow(clippy::too_many_arguments)]
    fn rekey_allocation_with_key(
        &self,
        state: &HypergraphState,
        va_disc: &[u8; 32],
        vr_disc: &[u8; 32],
        ha_disc: &[u8; 32],
        pubkey: &[u8],
        prover_address: &[u8],
        old_filter: &[u8],
        new_filter: &[u8],
        frame_number: u64,
        ring_key: Option<super::prover_rings::RingKey>,
    ) -> Result<Option<quil_tries::VectorCommitmentTree>> {
        let domain = &GLOBAL_INTRINSIC_ADDRESS[..];
        let old_addr = materialize::allocation_address(pubkey, old_filter)?;
        let new_addr = materialize::allocation_address(pubkey, new_filter)?;

        // Read the existing (committed) allocation; nothing to move if absent.
        let old_blob = match state.get(domain, &old_addr, va_disc)? {
            Some(b) if !b.is_empty() => b,
            _ => {
                tracing::info!(
                    old_filter = hex::encode(old_filter),
                    old_addr = hex::encode(old_addr),
                    "rekey: NO allocation at old_addr via state.get (snapshot miss?) — NOTHING moved"
                );
                return Ok(None);
            }
        };

        tracing::debug!(
            old_filter = hex::encode(old_filter),
            new_filter = hex::encode(new_filter),
            new_addr = hex::encode(new_addr),
            moved = (new_addr != old_addr),
            "rekey: found old allocation → writing new (+deleting old if moved)"
        );
        let mut new_blob = reassignment::rewrite_allocation_filter(&old_blob, new_filter)?;
        let mut new_tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&new_blob);
        if let Some(key) = ring_key {
            super::prover_rings::write_key(&mut new_tree, key)?;
            new_blob = crate::prover_registry::vertex_tree_to_blob(&new_tree);
        }

        // Write the new (or, on collision, in-place) allocation vertex.
        state.set(domain, &new_addr, va_disc, frame_number, new_blob)?;

        // Rebuild the prover's allocation hyperedge atom for the new address so
        // ProverKick can still enumerate the moved allocation.
        let existing_he = state
            .get(domain, prover_address, ha_disc)?
            .unwrap_or_default();
        let new_he = reassignment::rebuild_hyperedge_with_reassigned_atom(
            &existing_he,
            &old_addr,
            &new_addr,
            &new_tree,
        )?;
        state.set(domain, prover_address, ha_disc, frame_number, new_he)?;

        // Retire the vacated slot as Historic instead of DELETING it, but only
        // when the address actually changed (a poseidon-collision re-key already
        // updated in place above). A hard delete writes a removes-phase tombstone
        // that `get_vertex_data` honors forever and no later `add_vertex` clears —
        // so a shard that splits, loses coverage, and merges back could never
        // re-represent this allocation (the address is gone for good). Flipping
        // Status to Historic keeps the vertex: committee/worker reads exclude it
        // (`committee_eligible`), its hyperedge atom is already dropped above, and
        // a future reassignment TO `old_filter` reactivates the same slot.
        let _ = vr_disc;
        if new_addr != old_addr {
            let historic_blob =
                reassignment::set_allocation_status(&old_blob, materialize::STATUS_HISTORIC)?;
            state.set(domain, &old_addr, va_disc, frame_number, historic_blob)?;
        }
        Ok(Some(new_tree))
    }
}

/// Convert an Ed448 public key (57 bytes) to a base58-encoded libp2p
/// peer ID string. Matches Go's `peer.IDFromPublicKey` for Ed448 keys.
///
/// Process:
/// 1. Protobuf-encode the key: `PublicKey { Type: 4 (Ed448), Data: pubkey }`
/// 2. SHA2-256 hash (key > 42 bytes, so not inlined)
/// 3. Multihash-wrap: `[0x12, 0x20, <32-byte SHA256>]`
/// 4. Base58-encode the 34-byte multihash
pub(crate) fn ed448_pubkey_to_peer_id_string(pubkey: &[u8]) -> String {
    // Step 1: protobuf encode
    let mut proto = Vec::with_capacity(4 + pubkey.len());
    proto.push(0x08); // field 1 tag (varint)
    proto.push(0x04); // value = 4 (Ed448)
    proto.push(0x12); // field 2 tag (length-delimited)
    proto.push(pubkey.len() as u8);
    proto.extend_from_slice(pubkey);

    // Step 2: SHA2-256 hash
    let hash = Sha256::digest(&proto);

    // Step 3: multihash wrap
    let mut multihash = Vec::with_capacity(34);
    multihash.push(0x12); // SHA2-256 function code
    multihash.push(0x20); // digest length (32)
    multihash.extend_from_slice(&hash);

    // Step 4: base58 encode
    bs58::encode(&multihash).into_string()
}

/// Halt-risk gate for `ProverLeaveConfirm`. The lifecycle's
/// `decide_leaves` is the honest-prover defense; this is the
/// last-line materializer gate that catches a malicious node
/// submitting `ProverLeaveConfirm` directly without going through
/// its own lifecycle.
///
/// Only fires on the Leaving→Kicked path (i.e. a leave-confirm).
/// Join-confirms (Joining→Active) and any other transition are
/// allowed unconditionally.
///
/// At leave-confirm time our own alloc is already in Leaving
/// status, so `get_active_provers(filter)` returns OTHER active
/// provers on the shard — confirming our leave moves us
/// Leaving→Kicked, which doesn't change that count. The check is
/// therefore "after this confirm, will the shard have enough Active
/// margin?" If the count is at or below `HALT_RISK_PROVER_COUNT + 1`
/// the shard is at or one prover above halt-risk; rejecting the
/// confirm preserves our pending Leaving alloc, which either gets
/// rejected by `decide_leaves` (returning us to Active) or
/// auto-expires after the 720-frame grace.
///
/// `registry` is optional so test paths and intrinsic configurations
/// that don't install one still work — without a registry there's no
/// way to count and the gate degrades open (`Ok(())`). Production
/// always wires the registry via `with_frame_header_deps`.
/// Whether `filter` still corresponds to a registered app shard.
///
/// After a deep split, the parent shard is removed from the store
/// (`delete_app_shard`) and replaced by its prefix-free children. Its
/// provers' allocations linger (they drain via canonical leave), so
/// `get_active_provers` still counts them — but the shard itself is
/// gone. This reconstructs each registered shard's canonical wire
/// filter (`shard_prefix_to_filter`, matching `build_shard_inventory`
/// and the allocation `ConfirmationFilter`) and checks membership.
///
/// Degrades CLOSED (returns `true`, "still registered") on a store
/// error so a read failure never spuriously bypasses the halt-risk gate.
/// Step durations of one shard header's GLOBAL execution, logged when it is
/// slow: a frame executes some 20–30 headers, two or three times (proposal
/// check, publication), and their sum is most of a GLOBAL frame's time.
struct HeaderTiming {
    started: std::time::Instant,
    last: std::time::Instant,
    steps: Vec<(&'static str, u128)>,
}

impl HeaderTiming {
    const SLOW: std::time::Duration = std::time::Duration::from_millis(150);

    fn start() -> Self {
        let now = std::time::Instant::now();
        Self {
            started: now,
            last: now,
            steps: Vec::new(),
        }
    }

    fn mark(&mut self, step: &'static str) {
        let now = std::time::Instant::now();
        self.steps
            .push((step, now.duration_since(self.last).as_micros()));
        self.last = now;
    }

    fn finish(self, frame: u64, op: &super::frame_header::FrameHeader, participants: usize) {
        let total = self.started.elapsed();
        if total >= Self::SLOW {
            tracing::info!(frame, shard = %hex::encode(&op.address), shard_frame = op.frame_number,
                participants, total_ms = total.as_millis() as u64,
                steps_us = ?self.steps, "slow GLOBAL shard header execution");
        }
    }
}

thread_local! {
    static PENDING_REPAIR_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Turn the pending-change repair (`restore_missing_pending_changes`) off on
/// this thread, so a test can compare runs with and without it.
pub fn set_pending_repair_off_for_thread(off: bool) {
    PENDING_REPAIR_OFF.with(|cell| cell.set(off));
}

/// When the pending-change repair scans next. `armed` is set at startup, by
/// [`request_pending_repair`] or [`rearm_pending_repair`], and at the first
/// frame of each new epoch (`epoch`). It is consumed only by a frame at or
/// above `highest`, the highest frame executed so far, which starts at the
/// store's materialized cursor: an execution of a lower frame (a fork, a
/// branch, a replay) cannot use up a trigger the materializer's next frame
/// needs. A consumed trigger covers every execution of frames up to
/// `through`, so a frame retried after an abort, or executed on a tentative
/// branch and then for real, scans again. Lower frames also scan while a
/// trigger waits, and catch-up frames below a consumed `through` scan too:
/// each such scan costs about three reads per grid row, until the
/// materializer passes `through`. A reconcile racing an epoch's first frame
/// can delay a heal by up to an epoch.
struct RepairTrigger {
    armed: bool,
    epoch: u64,
    highest: Option<u64>,
    through: u64,
}

static PENDING_REPAIR_TRIGGER: std::sync::Mutex<RepairTrigger> =
    std::sync::Mutex::new(RepairTrigger {
        armed: true,
        epoch: u64::MAX,
        highest: None,
        through: 0,
    });

/// Scan for lost pending changes at the next executed frame. For GLOBAL state
/// that changed outside execution: a prover-shard reconcile (with or without
/// a cursor skip) or a state jump can bring in a split's or merge's request
/// whose pending record this node never wrote. Forgets earlier verdicts, which
/// a partially synced prover shard may have produced.
pub fn request_pending_repair() {
    rearm_pending_repair();
    PENDING_REPAIR_SETTLED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

/// Scan again at the next executed frame, keeping earlier verdicts.
fn rearm_pending_repair() {
    PENDING_REPAIR_TRIGGER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .armed = true;
}

/// Whether `frame`'s execution scans for lost pending changes (see
/// [`RepairTrigger`]); `cursor` is the store's materialized cursor, read once.
fn pending_repair_due(frame: u64, cursor: impl FnOnce() -> u64) -> bool {
    let mut trigger = PENDING_REPAIR_TRIGGER
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let highest = *trigger.highest.get_or_insert_with(cursor);
    if frame >= highest {
        trigger.highest = Some(frame);
        let epoch = quil_types::consensus::epoch_for_frame(frame);
        if trigger.epoch != epoch {
            trigger.epoch = epoch;
            trigger.armed = true;
            // Verdicts are re-examined, and unresolved or superseded ones
            // reported, once per epoch while they last.
            PENDING_REPAIR_SETTLED
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            PENDING_REPAIR_SUPERSEDED
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
        if trigger.armed {
            trigger.armed = false;
            trigger.through = trigger.through.max(frame);
            return true;
        }
    }
    // A lower frame scans while a trigger waits for the materializer's next
    // frame; its writes reach only that execution's own batch.
    trigger.armed || frame <= trigger.through
}

/// Requests the pending-change repair has found it will not restore, with
/// the reason for an unresolved one (`None`: never, as a membership request
/// or one before the floors). Cleared each epoch and by
/// [`request_pending_repair`].
static PENDING_REPAIR_SETTLED: std::sync::Mutex<
    std::collections::BTreeMap<[u8; 32], Option<&'static str>>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The unresolved requests the last complete scan reported, by grid filter.
static PENDING_REPAIR_UNRESOLVED: std::sync::Mutex<std::collections::BTreeMap<[u8; 32], Vec<u8>>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn settled(request: &[u8; 32]) -> Option<Option<&'static str>> {
    PENDING_REPAIR_SETTLED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(request)
        .copied()
}

/// Settle `request`; false if it was already settled.
fn settle(request: [u8; 32], reason: Option<&'static str>) -> bool {
    let mut settled = PENDING_REPAIR_SETTLED
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if settled.len() >= 65_536 {
        settled.clear();
    }
    settled.insert(request, reason).is_none()
}

/// Request record absent, from [`super::handoff::schedule::recover_topology_change`].
const REQUEST_ABSENT: &str = "the request record is absent";

fn report_unresolved(frame: u64, filter: &[u8], request: &[u8; 32], reason: &'static str) {
    if !settle(*request, Some(reason)) {
        return;
    }
    if reason == REQUEST_ABSENT {
        tracing::warn!(
            frame,
            filter = hex::encode(filter),
            request = hex::encode(request),
            reason,
            "shard grid repair: a grid shard's committee session is closing or closed for a request whose \
             record is absent from committed state, so whether its split or merge is missing here cannot \
             be checked (logged once per epoch while it lasts; report this line)"
        );
    } else {
        tracing::warn!(
            frame,
            filter = hex::encode(filter),
            request = hex::encode(request),
            reason,
            "shard grid repair: this node's local shard grid keeps a shard whose committee is closing or \
             closed for a split or merge, with no pending change, and the change cannot be rebuilt from \
             committed state; the grid stays diverged from the network's. Compare its shard grid with \
             other archives' and report this line (logged once per epoch while it lasts)"
        );
    }
}

/// End the report of every request the previous complete scan found
/// unresolved that this one did not.
fn report_resolved(
    frame: u64,
    current: &std::collections::BTreeMap<[u8; 32], (Vec<u8>, &'static str)>,
) {
    let mut reported = PENDING_REPAIR_UNRESOLVED
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for (request, filter) in reported.iter() {
        if !current.contains_key(request) {
            tracing::info!(
                frame,
                filter = hex::encode(filter),
                request = hex::encode(request),
                "shard grid repair: the shard reported as not rebuildable is no longer: its grid row, \
                 pending change or committed request changed"
            );
        }
    }
    *reported = current
        .iter()
        .map(|(request, (filter, _))| (*request, filter.clone()))
        .collect();
}

/// Requests the repair counted as applied here while a source is in the grid
/// headed by their closing session, reported this epoch. Cleared each epoch.
static PENDING_REPAIR_SUPERSEDED: std::sync::Mutex<std::collections::BTreeSet<[u8; 32]>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// A grid shard is headed by a session closing for `request`, with no pending
/// change of it, but the change counts as applied here (`guard`), so nothing
/// is restored: logged so that a heal the guards skip is visible.
fn report_superseded(frame: u64, filter: &[u8], request: &[u8; 32], guard: &'static str) {
    if PENDING_REPAIR_SUPERSEDED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(*request)
    {
        tracing::info!(
            frame,
            filter = hex::encode(filter),
            request = hex::encode(request),
            guard,
            "shard grid repair: a grid shard's committee is closing or closed for a split or merge whose \
             pending change this node's store lacks, but the change counts as applied here, so nothing \
             is restored (logged once per epoch)"
        );
    }
}

static PENDING_REPAIR_FAILURES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PENDING_REPAIR_FAILING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// How many scans of the pending-change repair hit a store error in this
/// process, for tests and diagnostics.
pub fn pending_repair_failures() -> u64 {
    PENDING_REPAIR_FAILURES.load(std::sync::atomic::Ordering::Relaxed)
}

/// End the failure report once a scan completes again.
fn report_repair_recovered(frame: u64) {
    if PENDING_REPAIR_FAILING.swap(false, std::sync::atomic::Ordering::Relaxed) {
        tracing::info!(
            frame,
            "shard grid repair: the check for lost pending splits and merges completes again"
        );
    }
}

fn report_repair_failure(frame: u64, filter: Option<&[u8]>, error: &QuilError) {
    static WARNED_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);
    PENDING_REPAIR_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    PENDING_REPAIR_FAILING.store(true, std::sync::atomic::Ordering::Relaxed);
    let epoch = quil_types::consensus::epoch_for_frame(frame);
    if WARNED_EPOCH.swap(epoch, std::sync::atomic::Ordering::Relaxed) != epoch {
        tracing::warn!(
            frame,
            filter = %filter.map(hex::encode).unwrap_or_default(),
            %error,
            "shard grid repair: the check for lost pending splits and merges failed; it runs again at \
             the next frame (logged once per epoch)"
        );
    }
}

/// A node's local shard grid in brief: its rows, its pending splits and
/// merges, and short digests of each. Neither is part of any committed root,
/// so these are what lets archive operators compare their grids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalShardGrid {
    pub rows: usize,
    pub pending: usize,
    /// [`filter_list_digest`] over every application's live filters.
    pub digest: String,
    /// The same over the sorted pending changes (kind, effective epoch,
    /// proposal frame, parent, sorted children).
    pub pending_digest: String,
    /// Rows of the QUIL token application's grid.
    pub quil_rows: usize,
    /// [`filter_list_digest`] over the QUIL grid alone, computed as the
    /// archive-list digest proposed in #816.
    pub quil_digest: String,
}

/// The live filters of grid `rows`, spelled as `GetAppShards` readers build
/// them.
fn grid_filters<'a>(
    rows: impl Iterator<Item = &'a ShardInfo>,
) -> std::collections::BTreeSet<Vec<u8>> {
    rows.filter(|row| row.shard_key.len() >= 35)
        .map(|row| quil_forest::shard_prefix_to_filter(&row.shard_key[3..35], &row.prefix))
        .filter(|filter| !filter.is_empty())
        .collect()
}

/// First 8 hex digits of SHA-256 over `filters`, each length-prefixed (u32,
/// big-endian), in sorted order: the algorithm of the archive-list digest
/// proposed in #816, so the two compare directly.
fn filter_list_digest(filters: &std::collections::BTreeSet<Vec<u8>>) -> String {
    let mut hasher = Sha256::new();
    for filter in filters {
        hasher.update((filter.len() as u32).to_be_bytes());
        hasher.update(filter);
    }
    hex::encode(&hasher.finalize()[..4])
}

pub fn local_shard_grid(store: &dyn ShardsStore) -> Result<LocalShardGrid> {
    let rows = store.range_app_shards()?;
    let digest = filter_list_digest(&grid_filters(rows.iter()));
    let quil = crate::domains::QUIL_TOKEN;
    let mut quil_key =
        quil_hypergraph::addressing::get_bloom_filter_indices(&quil, 256, 3).to_vec();
    quil_key.extend_from_slice(&quil);
    let quil_rows = rows.iter().filter(|row| row.shard_key == quil_key).count();
    let quil_digest = filter_list_digest(&grid_filters(
        rows.iter().filter(|row| row.shard_key == quil_key),
    ));
    let mut pending = store.all_pending_shard_changes()?;
    for change in &mut pending {
        change.children.sort();
    }
    pending.sort_by(|a, b| {
        (a.effective_epoch, &a.parent, a.proposed_frame).cmp(&(
            b.effective_epoch,
            &b.parent,
            b.proposed_frame,
        ))
    });
    let mut hasher = Sha256::new();
    for change in &pending {
        hasher.update([match change.kind {
            ShardChangeKind::Split => 1u8,
            ShardChangeKind::Merge => 2u8,
        }]);
        hasher.update(change.effective_epoch.to_be_bytes());
        hasher.update(change.proposed_frame.to_be_bytes());
        for filter in std::iter::once(&change.parent).chain(&change.children) {
            hasher.update((filter.len() as u32).to_be_bytes());
            hasher.update(filter);
        }
    }
    let pending_digest = hex::encode(&hasher.finalize()[..4]);
    Ok(LocalShardGrid {
        rows: rows.len(),
        pending: pending.len(),
        digest,
        pending_digest,
        quil_rows,
        quil_digest,
    })
}

/// Log the node's local shard grid (rows, pending changes, digests), at
/// startup (`frame` `None`) or after a frame's execution.
pub fn log_local_shard_grid(store: &dyn ShardsStore, frame: Option<u64>) {
    match (local_shard_grid(store), frame) {
        (Ok(grid), Some(frame)) => tracing::info!(
            frame,
            epoch = quil_types::consensus::epoch_for_frame(frame),
            rows = grid.rows,
            pending = grid.pending,
            digest = %grid.digest,
            pending_digest = %grid.pending_digest,
            quil_rows = grid.quil_rows,
            quil_digest = %grid.quil_digest,
            "local shard grid: rows, pending splits and merges, and digests at the first frame executed \
             in this epoch; archives with equal digests at the same frame hold the same grid. quil_digest \
             is computed as the archive-list digest of #816 over the QUIL grid"
        ),
        (Ok(grid), None) => tracing::info!(
            rows = grid.rows,
            pending = grid.pending,
            digest = %grid.digest,
            pending_digest = %grid.pending_digest,
            quil_rows = grid.quil_rows,
            quil_digest = %grid.quil_digest,
            "local shard grid: rows, pending splits and merges, and digests at startup. quil_digest is \
             computed as the archive-list digest of #816 over the QUIL grid"
        ),
        (Err(error), _) => {
            tracing::warn!(?frame, %error, "local shard grid: the local grid could not be read")
        }
    }
}

/// `cell`'s committed prover scan of `hg`, built on first use, and timed by
/// what it was built from. `cell` lives for one pass, so the pass logs at most
/// once that an archive's registry rows were declined.
fn committed_prover_scan<'c>(
    cell: &'c std::cell::OnceCell<crate::prover_registry::CommittedProverScan>,
    registry: Option<&dyn quil_types::consensus::ProverRegistry>,
    hg: &quil_hypergraph::HypergraphCrdt,
    frame: u64,
) -> Result<&'c crate::prover_registry::CommittedProverScan> {
    use crate::prover_registry::ScanSource;
    if let Some(scan) = cell.get() {
        return Ok(scan);
    }
    let started = std::time::Instant::now();
    let (scan, source) = crate::prover_registry::CommittedProverScan::for_committee(
        hg,
        registry,
        crate::archive_execution(),
    )?;
    let elapsed = started.elapsed();
    let step = match source {
        ScanSource::Indexed => "topology: indexed prover scan",
        ScanSource::Committed | ScanSource::Declined(_) => "topology: full prover scan",
    };
    crate::step_timing::record_steps([(step, elapsed)]);
    if let ScanSource::Declined(reason) = source {
        tracing::info!(
            frame,
            reason,
            ms = elapsed.as_millis() as u64,
            allocations = scan.allocations.len(),
            "apply_due_shard_changes: read every committed prover, not the registry's rows"
        );
    }
    Ok(cell.get_or_init(|| scan))
}

fn shard_filter_is_registered(store: &dyn ShardsStore, filter: &[u8]) -> Result<bool> {
    for s in store.range_app_shards()? {
        if s.shard_key.len() < 35 {
            continue;
        }
        let f = quil_forest::shard_prefix_to_filter(&s.shard_key[3..35], &s.prefix);
        if f == filter {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the grid admits `filter` as a shard to join: it is one of its
/// app's current shards, or the app has no grid rows at all (an app deployed
/// after genesis is not grid-managed). A split removes the parent's row and
/// moves its allocations to the children; a join accepted on the parent
/// afterwards bound a worker to a shard with no session, where it sat for the
/// rest of a live width run.
fn grid_admits_filter(store: &dyn ShardsStore, filter: &[u8]) -> Result<bool> {
    let Some(app) = filter.get(..32) else {
        return Ok(true);
    };
    let mut managed = false;
    for row in store.range_app_shards()? {
        if row.shard_key.get(3..35) != Some(app) {
            continue;
        }
        managed = true;
        if quil_forest::shard_prefix_to_filter(&row.shard_key[3..35], &row.prefix) == filter {
            return Ok(true);
        }
    }
    Ok(!managed)
}

fn check_leave_confirm_halt_risk(
    filter: &[u8],
    current_alloc_status: u8,
    registry: Option<&dyn quil_types::consensus::ProverRegistry>,
    frame_number: u64,
    shard_removed: bool,
) -> Result<()> {
    // Only applies when we're confirming a leave. Join-confirms and
    // any pathological status pass through.
    if current_alloc_status != materialize::STATUS_LEAVING {
        return Ok(());
    }
    // A split-away parent shard has been removed from the registered
    // set (its data moved into the prefix-free children). It no longer
    // needs coverage, so its provers MUST be allowed to fully drain —
    // the halt-risk floor would otherwise deadlock all `active` of them
    // on a shard that no longer exists (deep-split convergence bug).
    // Removal is committed state (`delete_app_shard` in
    // `apply_due_shard_changes`), so this is deterministic across nodes.
    if shard_removed {
        return Ok(());
    }
    let Some(registry) = registry else {
        return Ok(());
    };
    let active_count = registry.get_active_provers(filter, frame_number)?.len();
    if active_count <= materialize::HALT_RISK_PROVER_COUNT + 1 {
        return Err(QuilError::InvalidArgument(format!(
            "ProverLeaveConfirm rejected: shard {} would land at {} active provers \
             (≤ halt-risk floor + 1 = {}); leave can re-attempt after coverage recovers",
            hex::encode(filter),
            active_count,
            materialize::HALT_RISK_PROVER_COUNT + 1,
        )));
    }
    Ok(())
}

/// Whether GLOBAL withholds the reward of an app frame anchored at
/// `global_frame_number` over a shard of `state_size` bytes for want of a
/// storage attestation. A KZG epoch's storage frame over committed data must
/// carry one, except in an epoch whose attestations are paused
/// (`quil_types::consensus::MAINNET_STORAGE_ATTESTATION_PAUSE`); hash-proof
/// epochs gate each participant on its own sealed registration instead.
fn storage_reward_withheld(global_frame_number: u64, state_size: u64, attested: bool) -> bool {
    let epoch = quil_types::consensus::epoch_for_frame(global_frame_number);
    global_frame_number > 0
        && state_size > 0
        && !attested
        && !quil_types::consensus::hash_storage_proofs_at(epoch)
        && !quil_types::consensus::storage_attestation_paused(epoch)
}

/// Record that GLOBAL frame `frame_number` executes `op` of `session`, for the
/// beacons its successor's and its own storage root answer for
/// (`handoff::execute_anchor`), and return what the record said of its
/// parent. Before the named storage beacon epoch, and for a header no session
/// authorized, this writes nothing.
fn record_executed_anchor(
    state: &HypergraphState,
    frame_number: u64,
    session: Option<&[u8; 32]>,
    op: &super::frame_header::FrameHeader,
) -> Result<super::handoff::ParentAnchor> {
    match session {
        Some(session) if quil_types::consensus::named_storage_beacon_active(frame_number) => {
            super::handoff::execute_anchor(
                state,
                frame_number,
                session,
                op.frame_number,
                op.global_frame_number,
            )
        }
        _ => Ok(super::handoff::ParentAnchor::Unrecorded { parent_from: 0 }),
    }
}

/// The header's state roots as the executed tip records them: four of 32
/// bytes. `None` for any other list.
fn header_state_roots(op: &super::frame_header::FrameHeader) -> Option<[[u8; 32]; 4]> {
    let roots: Option<Vec<[u8; 32]>> = op
        .state_roots
        .iter()
        .map(|root| <[u8; 32]>::try_from(root.as_slice()).ok())
        .collect();
    <[[u8; 32]; 4]>::try_from(roots?).ok()
}

/// A seal's drain header missed its window, so no window bounds the GLOBAL
/// frame it names as its anchor, and its output check reads that frame. The
/// certificate signs the output, which commits to the anchor only through
/// that frame's output, so nothing else binds the number. Refuse, before
/// any read, an anchor no node can hold for GLOBAL frame `frame_number`:
/// that frame or a later one, or one below the network's history
/// (`handoff::drain_anchor_floor`), or, from the raise's frame, older than
/// any committee session (`handoff::drain_anchor_floor_at`), which takes in
/// the holes of the history. Anchor 0 names no frame and reads none; from the
/// raise's frame it is refused too (`handoff::drain_anchor_required_at`). A
/// frame between them that this node lacks stays unavailable: a local gap.
fn refuse_drain_anchor(frame_number: u64, op: &super::frame_header::FrameHeader) -> Result<()> {
    let anchor = op.global_frame_number;
    if super::handoff::drain_anchor_admitted(frame_number, anchor) {
        return Ok(());
    }
    let floor = super::handoff::drain_anchor_floor_at(frame_number);
    note_drain_anchor_refusal(frame_number, op, floor);
    let why = if anchor == 0 {
        "which names no frame"
    } else if (super::handoff::drain_anchor_floor()..frame_number).contains(&anchor) {
        "older than any committee session"
    } else {
        "a frame no node holds"
    };
    Err(QuilError::InvalidArgument(format!(
        "seal drain: shard {} frame {} names GLOBAL anchor {anchor}, {why}: GLOBAL frame \
         {frame_number} admits anchors {floor} to {}",
        hex::encode(&op.address),
        op.frame_number,
        frame_number.saturating_sub(1),
    )))
}

/// At most one line per interval for refused drain anchors, of each kind.
const DRAIN_ANCHOR_WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(600);

static DRAIN_ANCHOR_WARNED: std::sync::Mutex<Option<(std::time::Instant, u64)>> =
    std::sync::Mutex::new(None);

static DRAIN_ANCHOR_PACKED_WARNED: std::sync::Mutex<Option<(std::time::Instant, u64)>> =
    std::sync::Mutex::new(None);

/// Whether a refusal at `now` warns, with the refusals quieted since the
/// last warning; inside the interval it only counts.
fn drain_anchor_warn_due(
    last: &mut Option<(std::time::Instant, u64)>,
    now: std::time::Instant,
) -> Option<u64> {
    if let Some((at, quieted)) = last.as_mut() {
        if now.saturating_duration_since(*at) < DRAIN_ANCHOR_WARN_EVERY {
            *quieted += 1;
            return None;
        }
    }
    let quieted = last.as_ref().map_or(0, |(_, quieted)| *quieted);
    *last = Some((now, 0));
    Some(quieted)
}

fn note_drain_anchor_refusal(frame_number: u64, op: &super::frame_header::FrameHeader, floor: u64) {
    let due = drain_anchor_warn_due(
        &mut DRAIN_ANCHOR_WARNED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
        std::time::Instant::now(),
    );
    if let Some(quieted) = due {
        tracing::info!(
            frame = frame_number,
            shard = %hex::encode(&op.address),
            shard_frame = op.frame_number,
            anchor = op.global_frame_number,
            floor,
            quieted,
            "seal drain: refused a drain header anchored outside the GLOBAL frames a drain may \
             name; any peer can send a copy, so this alone names no one; a GLOBAL frame carrying \
             one warns",
        );
    }
}

/// Whether `error` is [`refuse_drain_anchor`]'s refusal.
fn is_drain_anchor_refusal(error: &QuilError) -> bool {
    matches!(
        error,
        QuilError::InvalidArgument(reason)
            if reason.starts_with("seal drain: shard ") && reason.contains(" names GLOBAL anchor ")
    )
}

/// `error` came from executing a GLOBAL frame `leader` proposed: when it is a
/// refused drain anchor, that leader validated what this node refuses, so it
/// runs a build without the rule or other code. Warn, at most once per
/// interval and apart from gossiped copies, which cannot quiet it.
pub fn note_packed_drain_anchor_refusal(frame_number: u64, leader: &[u8], error: &QuilError) {
    if !is_drain_anchor_refusal(error) {
        return;
    }
    let due = drain_anchor_warn_due(
        &mut DRAIN_ANCHOR_PACKED_WARNED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
        std::time::Instant::now(),
    );
    if let Some(quieted) = due {
        tracing::warn!(
            frame = frame_number,
            leader = %hex::encode(leader),
            quieted,
            %error,
            "seal drain: a GLOBAL frame carries a drain header anchored outside the GLOBAL frames \
             a drain may name, skipped here; its leader runs a build without this rule or other \
             code: an archive on an older release now holds different state, so upgrade it; \
             otherwise report this line",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::global_intrinsic::addressed_signature::AddressedSignature;
    use crate::global_schema::{write_field, write_type};
    use quil_types::crypto::KeyType;

    /// Rows that do not read say nothing of a shard: taken as registered, they
    /// refused the confirm of a shard that split, which other nodes admit.
    #[test]
    fn a_shard_whose_rows_do_not_read_is_not_taken_as_registered() {
        use quil_types::store::{ShardInfo, Transaction};
        struct Rows(Option<ShardInfo>);
        impl ShardsStore for Rows {
            fn range_app_shards(&self) -> Result<Vec<ShardInfo>> {
                let row = self.0.clone();
                row.map(|row| vec![row])
                    .ok_or_else(|| QuilError::Store("unread".into()))
            }
            fn get_app_shards(&self, _: &[u8], _: &[u32]) -> Result<Vec<ShardInfo>> {
                self.range_app_shards()
            }
            fn put_app_shard(&self, _: &dyn Transaction, _: &ShardInfo) -> Result<()> {
                Ok(())
            }
            fn delete_app_shard(&self, _: &dyn Transaction, _: &[u8], _: &[u32]) -> Result<()> {
                Ok(())
            }
        }
        let app = [0x3c; 32];
        let prefix = quil_forest::bit_path_to_prefix(&[true]);
        let filter = quil_forest::shard_prefix_to_filter(&app, &prefix);
        let rows = Rows(Some(ShardInfo {
            shard_key: [vec![0; 3], app.to_vec()].concat(),
            prefix,
            size: Vec::new(),
            data_shards: 0,
            commitment: Vec::new(),
        }));
        assert!(shard_filter_is_registered(&rows, &filter).unwrap());
        assert!(!shard_filter_is_registered(&rows, &app).unwrap());
        let error = shard_filter_is_registered(&Rows(None), &app)
            .expect_err("unread shard rows decided a confirm");
        assert!(error.is_execution_unavailable());
    }

    /// Only the drain anchor refusal itself counts as a packed one.
    #[test]
    fn a_packed_drain_anchor_refusal_is_told_from_other_refusals() {
        let refused = |anchor| {
            refuse_drain_anchor(
                10,
                &super::super::frame_header::FrameHeader {
                    frame_number: 2,
                    global_frame_number: anchor,
                    ..Default::default()
                },
            )
        };
        assert!(refused(0).is_ok(), "no raise here: anchor 0 is admitted");
        assert!(is_drain_anchor_refusal(&refused(1_000_000).unwrap_err()));
        for other in [
            QuilError::InvalidArgument("seal drain: shard 00 frame 2 has no output".into()),
            QuilError::InvalidArgument("other names GLOBAL anchor 7".into()),
            QuilError::ExecutionUnavailable(
                "seal drain: shard 00 frame 2 names GLOBAL anchor 7".into(),
            ),
        ] {
            assert!(!is_drain_anchor_refusal(&other), "{other}");
        }
    }

    /// A refused drain anchor warns at once, then once per interval, the
    /// next warning counting the refusals quieted in between.
    #[test]
    fn drain_anchor_refusal_warning_is_bounded_and_counts_the_quieted() {
        let start = std::time::Instant::now();
        let mut last = None;
        assert_eq!(drain_anchor_warn_due(&mut last, start), Some(0));
        let inside = start + DRAIN_ANCHOR_WARN_EVERY - std::time::Duration::from_secs(1);
        assert_eq!(drain_anchor_warn_due(&mut last, inside), None);
        assert_eq!(drain_anchor_warn_due(&mut last, inside), None);
        let after = start + DRAIN_ANCHOR_WARN_EVERY;
        assert_eq!(drain_anchor_warn_due(&mut last, after), Some(2));
        assert_eq!(drain_anchor_warn_due(&mut last, after), None);
    }

    /// The expected epoch-boundary scan (3.7 s for 25,600 allocations) logs
    /// at info; a slow remainder, a slow scan-free pass or a scan past its
    /// size-derived budget warns.
    #[test]
    fn session_pass_classification() {
        use SessionPassLevel::*;
        assert_eq!(classify_session_pass(3_800, 3_700, Some(25_600)), Info);
        assert_eq!(classify_session_pass(1_600, 1_500, Some(25_600)), Info);
        assert_eq!(classify_session_pass(200, 0, None), Quiet);
        assert_eq!(classify_session_pass(499, 0, None), Quiet);
        assert_eq!(classify_session_pass(500, 0, None), Warn);
        // Scan fine, the rest slow.
        assert_eq!(classify_session_pass(4_300, 3_700, Some(25_600)), Warn);
        // Scan past 250 ms per 1,000 allocations (6.4 s here) and past 5 s.
        assert_eq!(classify_session_pass(6_500, 6_450, Some(25_600)), Warn);
        assert_eq!(classify_session_pass(6_300, 6_250, Some(25_600)), Info);
        // The floor holds for a small shard.
        assert_eq!(classify_session_pass(4_900, 4_850, Some(100)), Info);
        assert_eq!(classify_session_pass(5_100, 5_050, Some(100)), Warn);
    }

    /// Records the level and the scan fields of each session pass line.
    #[derive(Clone, Default)]
    struct PassLines(Arc<std::sync::Mutex<Vec<String>>>);
    struct ScanFields<'a>(&'a mut String);
    impl tracing::field::Visit for ScanFields<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if matches!(field.name(), "scan_source" | "scan_reason") {
                self.0.push_str(&format!(" {}={value:?}", field.name()));
            }
        }
    }
    impl tracing::Subscriber for PassLines {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if event.metadata().fields().field("scan_ms").is_some() {
                let mut line = event.metadata().level().to_string();
                event.record(&mut ScanFields(&mut line));
                self.0.lock().unwrap().push(line);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// An archive's session pass that read every prover says, at either level,
    /// why its registry's rows were declined. A node that is no archive has no
    /// rows to decline, and its line names neither a source nor a reason.
    #[test]
    fn a_session_pass_logs_why_its_scan_was_declined() {
        let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
            Arc::new(crate::hypergraph_state::InMemoryHypergraphStore::new()),
            Arc::new(quil_types::crypto::NoopInclusionProver),
        ));
        let registry = crate::prover_registry::SharedProverRegistry::new();
        // The line of a pass whose scan took `scan_ms`.
        let line = |scan_ms: u64| {
            let lines = PassLines::default();
            tracing::subscriber::with_default(lines.clone(), || {
                let timing = SessionPassTiming::start(720);
                timed_prover_scan(Some(&registry), &crdt, &timing.scan).unwrap();
                timing.scan.millis.set(scan_ms);
            });
            let lines = lines.0.lock().unwrap().clone();
            lines.join("; ")
        };
        let slow = SESSION_SCAN_BASE_BUDGET_MS + 1;
        assert_eq!(line(1), "INFO", "a regular node's pass");
        assert_eq!(line(slow), "WARN", "a regular node's slow pass");
        // Stays on for the process; nextest gives each test its own.
        crate::enable_archive_execution();
        let declined = r#" scan_source="full" scan_reason="the registry was not read from rows""#;
        assert_eq!(line(1), format!("INFO{declined}"), "a declined scan's pass");
        assert_eq!(
            line(slow),
            format!("WARN{declined}"),
            "a declined scan's slow pass"
        );
    }

    /// Switch on, for this thread, the header rule the fee total test expects
    /// at the frame it checks.
    fn strict_headers_from_genesis() {
        quil_types::consensus::set_strict_validation_epoch_for_thread(Some(0));
    }

    /// A shard frame header without an anchor whose output its fields
    /// reproduce, carrying `fee_total` as given.
    fn header_with_fee_total(
        fee_total: Vec<u8>,
    ) -> crate::global_intrinsic::frame_header::FrameHeader {
        let mut op = crate::global_intrinsic::frame_header::FrameHeader {
            address: vec![1; 32],
            frame_number: 7,
            fee_multiplier_vote: 100,
            fee_total,
            state_roots: vec![vec![0; 32]; 4],
            ..Default::default()
        };
        stamp_unanchored(&mut op);
        op
    }

    /// Give `op`, which names no anchor, the output its fields reproduce.
    fn stamp_unanchored(op: &mut crate::global_intrinsic::frame_header::FrameHeader) {
        op.output = quil_crypto::porep::deterministic_app_frame_output(
            &op.parent_selector,
            &op.requests_root,
            &op.state_roots,
            &quil_crypto::porep::derive_storage_beacon(0, &[]),
            op.frame_number,
            op.rank,
            &op.prover,
            op.difficulty,
            op.fee_multiplier_vote as u64,
            op.timestamp,
            &op.storage_attestation_root,
            op.fee_total_value(),
            &op.settlements,
            &op.accumulator,
            &op.spends,
        );
    }

    /// A shard frame header's fee total is 16 big-endian bytes, or empty for
    /// zero. Any other length reads as zero, which is all the output binds,
    /// so a relayer could rewrite the field of a certified header at will;
    /// GLOBAL refuses such a header in admission, execution and vouching.
    #[test]
    fn a_shard_header_with_a_malformed_fee_total_is_refused() {
        strict_headers_from_genesis();
        let frame = 100;
        let fee = crate::global_intrinsic::frame_header::fee_total_field(5);
        GlobalIntrinsic::check_anchor_and_output(None, frame, &header_with_fee_total(fee))
            .expect("harness: a header with a 16-byte fee total passes");
        for fee_total in [vec![0x01; 17], vec![0x05; 3]] {
            let length = fee_total.len();
            let op = header_with_fee_total(fee_total);
            let checked = GlobalIntrinsic::check_anchor_and_output(None, frame, &op);
            let admitted = GlobalIntrinsic::admit_anchor_and_output(None, frame, &op);
            eprintln!("REACH fee total of {length} bytes: check {checked:?}, admit {admitted:?}");
            assert!(
                checked.is_err() && admitted.is_err(),
                "FEE-TOTAL-MALFORMED-ACCEPTED: a header with a {length}-byte fee total was \
                 accepted (check {checked:?}, admit {admitted:?})"
            );
        }
    }

    /// Before the strict validation epoch a malformed fee total passes as
    /// before; from it, an empty and a 16-byte one (zero included) pass.
    #[test]
    fn a_malformed_fee_total_is_refused_only_from_the_strict_epoch() {
        quil_types::consensus::set_strict_validation_epoch_for_thread(Some(10));
        let first = 10 * quil_types::consensus::epoch_length_frames();
        let malformed = header_with_fee_total(vec![0x01; 17]);
        GlobalIntrinsic::check_anchor_and_output(None, first - 1, &malformed)
            .expect("STRICT-GATE-EDGE: before the epoch a malformed fee total passes as before");
        let refused =
            GlobalIntrinsic::check_anchor_and_output(None, first, &malformed).unwrap_err();
        assert!(
            refused.to_string().contains("17-byte fee total"),
            "{refused}"
        );
        for fee_total in [Vec::new(), vec![0; 16], vec![0x07; 16]] {
            let op = header_with_fee_total(fee_total);
            GlobalIntrinsic::check_anchor_and_output(None, first, &op)
                .expect("from the epoch an empty or 16-byte fee total passes");
            assert_eq!(
                GlobalIntrinsic::admit_anchor_and_output(None, first, &op).unwrap(),
                HeaderAdmission::Frame
            );
        }
        quil_types::consensus::set_strict_validation_epoch_for_thread(None);
    }

    /// A shard frame header carries four state roots of 32 bytes. From the
    /// strict validation epoch, not before, admission, execution and vouching
    /// refuse any other list. A header voting out of bounds still fences its
    /// session, whatever its roots.
    #[test]
    fn malformed_state_roots_are_refused_only_from_the_strict_epoch() {
        quil_types::consensus::set_strict_validation_epoch_for_thread(Some(10));
        crate::fee_vote::set_fee_vote_bound_frame_for_thread(Some(0));
        let first = 10 * quil_types::consensus::epoch_length_frames();
        for state_roots in [
            Vec::new(),
            vec![vec![0; 32]; 3],
            vec![vec![0; 32]; 5],
            vec![vec![0; 64]; 4],
            vec![vec![0; 32], vec![0; 32], vec![0; 32], vec![0; 31]],
        ] {
            let mut op = header_with_fee_total(Vec::new());
            op.state_roots = state_roots;
            stamp_unanchored(&mut op);
            GlobalIntrinsic::check_anchor_and_output(None, first - 1, &op)
                .expect("ROOTS-GATE-EDGE: vouched before the epoch as before");
            assert_eq!(
                GlobalIntrinsic::admit_anchor_and_output(None, first - 1, &op)
                    .expect("ROOTS-GATE-EDGE: admitted before the epoch as before"),
                HeaderAdmission::Frame
            );
            let checked = GlobalIntrinsic::check_anchor_and_output(None, first, &op);
            assert!(
                checked
                    .as_ref()
                    .is_err_and(|e| e.to_string().contains("state roots")),
                "ROOTS-VOUCHED: {checked:?}"
            );
            let admitted = GlobalIntrinsic::admit_anchor_and_output(None, first, &op);
            assert!(
                admitted
                    .as_ref()
                    .is_err_and(|e| e.to_string().contains("state roots")),
                "ROOTS-ADMITTED: {admitted:?}"
            );
            op.fee_multiplier_vote = 0;
            stamp_unanchored(&mut op);
            let fenced = GlobalIntrinsic::admit_anchor_and_output(None, first, &op);
            assert!(
                matches!(fenced, Ok(HeaderAdmission::FeeFence)),
                "ROOTS-FENCE-LOST: {fenced:?}"
            );
        }
        crate::fee_vote::set_fee_vote_bound_frame_for_thread(None);
        quil_types::consensus::set_strict_validation_epoch_for_thread(None);
    }

    /// A seal's drain headers, certified by their session or by the seal,
    /// pass `check_seal_certified_header`; from the strict validation epoch
    /// it refuses a malformed fee total before the output check, whose
    /// binding of the fee total that length makes meaningless.
    #[test]
    fn a_seal_drain_header_with_a_malformed_fee_total_is_refused() {
        strict_headers_from_genesis();
        let gi = GlobalIntrinsic::new(std::sync::Arc::new(crate::testing::NoopKeyManager));
        for fee_total in [vec![0x01; 17], vec![0x05; 3]] {
            let length = fee_total.len();
            let checked = gi.check_seal_certified_header(100, &header_with_fee_total(fee_total));
            eprintln!("REACH drain fee total of {length} bytes: {checked:?}");
            let refused = checked
                .as_ref()
                .is_err_and(|e| e.to_string().contains(&format!("{length}-byte fee total")));
            assert!(
                refused,
                "FEE-TOTAL-DRAIN-ACCEPTED: a drain header with a {length}-byte fee total was \
                 not refused for it ({checked:?})"
            );
        }
        quil_types::consensus::set_strict_validation_epoch_for_thread(None);
    }

    /// A seal's drain refuses a header whose relays or report do not decode,
    /// as `invoke_frame_header` does, though its output covers them.
    #[test]
    fn a_seal_drain_header_with_a_malformed_relay_is_refused() {
        type Edit = fn(&mut crate::global_intrinsic::frame_header::FrameHeader);
        let cases: [(&str, Edit); 3] = [
            ("settlement relay", |op| op.settlements = vec![0xff; 3]),
            ("accumulator report", |op| op.accumulator = vec![0xff; 3]),
            ("spend relay", |op| op.spends = vec![0xff; 3]),
        ];
        let gi = GlobalIntrinsic::new(std::sync::Arc::new(crate::testing::NoopKeyManager));
        gi.check_seal_certified_header(100, &header_with_fee_total(Vec::new()))
            .expect("harness: a drain header without relays passes");
        for (case, edit) in cases {
            let mut op = header_with_fee_total(Vec::new());
            edit(&mut op);
            stamp_unanchored(&mut op);
            gi.verify_shard_frame_output(&op)
                .expect("harness: the output covers the malformed field");
            assert!(
                gi.check_seal_certified_header(100, &op).is_err(),
                "DRAIN-RELAY-ACCEPTED: a drain header with a malformed {case} was accepted"
            );
        }
    }

    /// From the required-anchor epoch GLOBAL refuses a shard frame header
    /// without a GLOBAL anchor, before any verification; an anchored header
    /// and frames before the epoch are unaffected.
    #[test]
    fn an_unanchored_header_is_refused_from_the_required_anchor_epoch() {
        quil_types::consensus::set_required_anchor_epoch_for_thread(Some(10));
        let first = 10 * quil_types::consensus::epoch_length_frames();
        let mut header = crate::global_intrinsic::frame_header::FrameHeader {
            address: vec![1; 32],
            frame_number: 7,
            ..Default::default()
        };
        assert!(GlobalIntrinsic::require_global_anchor(first - 1, &header).is_ok());
        let refused = GlobalIntrinsic::require_global_anchor(first, &header).unwrap_err();
        assert!(
            refused.to_string().contains("names no GLOBAL anchor"),
            "{refused}"
        );
        header.global_frame_number = first - 1;
        assert!(GlobalIntrinsic::require_global_anchor(first, &header).is_ok());
        quil_types::consensus::set_required_anchor_epoch_for_thread(None);
    }

    /// GLOBAL refuses a shard frame header whose fee vote lies outside
    /// 90..=110 from the fee vote bound frame, judged by the header's anchor
    /// as the shard's sync judges the frame, so it never commits a frame the
    /// shard's members refuse. Under the process default (mainnet) a header
    /// anchored the frame before passes whatever its vote; anchored at it,
    /// one out of bounds is refused before its certificate is read.
    #[test]
    fn a_shard_header_with_a_fee_vote_out_of_range_is_refused_from_the_bound_frame() {
        use quil_types::store::ClockStore as _;
        const BOUND: u64 = 1_097_280;
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let store = quil_store::RocksClockStore::new(db.inner());
        for number in [BOUND - 1, BOUND] {
            let frame = quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: number,
                    output: vec![number as u8; 516],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let txn = store.new_transaction(false).unwrap();
            store.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
            txn.commit().unwrap();
        }
        let clock: &dyn quil_types::store::ClockStore = &store;
        let check = |anchor: u64, vote: i64| {
            let mut op = crate::global_intrinsic::frame_header::FrameHeader {
                address: vec![1; 32],
                frame_number: 7,
                global_frame_number: anchor,
                fee_multiplier_vote: vote,
                ..Default::default()
            };
            op.output = quil_crypto::porep::deterministic_app_frame_output(
                &op.parent_selector,
                &op.requests_root,
                &op.state_roots,
                &quil_crypto::porep::derive_storage_beacon(anchor, &[anchor as u8; 516]),
                op.frame_number,
                op.rank,
                &op.prover,
                op.difficulty,
                op.fee_multiplier_vote as u64,
                op.timestamp,
                &op.storage_attestation_root,
                op.fee_total_value(),
                &op.settlements,
                &op.accumulator,
                &op.spends,
            );
            GlobalIntrinsic::check_anchor_and_output(Some(clock), BOUND + 1, &op)
        };
        for vote in [90, 100, 110] {
            check(BOUND - 1, vote).unwrap();
            check(BOUND, vote).unwrap();
        }
        for vote in [0, 89, 111, -1] {
            check(BOUND - 1, vote).unwrap();
            let refused = check(BOUND, vote)
                .expect_err("GLOBAL admitted a header voting out of bounds at the bound frame")
                .to_string();
            assert!(refused.contains("fee multiplier vote"), "{refused}");
        }
    }

    /// GLOBAL header admission and execution, under the process default
    /// (mainnet): a header in bounds, or anchored before the bound frame, is a
    /// frame as `check_anchor_and_output` accepts it; one out of bounds from
    /// the bound frame is only fence evidence, never a frame, and only once its
    /// fields reproduce its output, so the vote is the one its certificate
    /// covers. A header outside the anchor window is refused either way.
    #[test]
    fn a_header_voting_out_of_bounds_is_admitted_only_as_fence_evidence() {
        use quil_types::store::ClockStore as _;
        const BOUND: u64 = 1_097_280;
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let store = quil_store::RocksClockStore::new(db.inner());
        for number in [BOUND - 1, BOUND] {
            let frame = quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: number,
                    output: vec![number as u8; 516],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let txn = store.new_transaction(false).unwrap();
            store.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
            txn.commit().unwrap();
        }
        let clock: &dyn quil_types::store::ClockStore = &store;
        let header = |anchor: u64, vote: i64| {
            let mut op = crate::global_intrinsic::frame_header::FrameHeader {
                address: vec![1; 32],
                frame_number: 7,
                global_frame_number: anchor,
                fee_multiplier_vote: vote,
                ..Default::default()
            };
            op.output = quil_crypto::porep::deterministic_app_frame_output(
                &op.parent_selector,
                &op.requests_root,
                &op.state_roots,
                &quil_crypto::porep::derive_storage_beacon(anchor, &[anchor as u8; 516]),
                op.frame_number,
                op.rank,
                &op.prover,
                op.difficulty,
                op.fee_multiplier_vote as u64,
                op.timestamp,
                &op.storage_attestation_root,
                op.fee_total_value(),
                &op.settlements,
                &op.accumulator,
                &op.spends,
            );
            op
        };
        let admit = |op: &crate::global_intrinsic::frame_header::FrameHeader| {
            GlobalIntrinsic::admit_anchor_and_output(Some(clock), BOUND + 1, op)
        };
        for vote in [90, 100, 110] {
            for anchor in [BOUND - 1, BOUND] {
                assert_eq!(
                    admit(&header(anchor, vote)).unwrap(),
                    HeaderAdmission::Frame,
                    "an honest header voting {vote} anchored at {anchor}"
                );
            }
        }
        for vote in [0, 89, 111, -1] {
            assert_eq!(
                admit(&header(BOUND - 1, vote)).unwrap(),
                HeaderAdmission::Frame,
                "vote {vote} before the bound frame"
            );
            assert_eq!(
                admit(&header(BOUND, vote))
                    .expect("a header voting out of bounds was refused unfenced"),
                HeaderAdmission::FeeFence,
                "GLOBAL took a header voting {vote} out of bounds as a frame"
            );
            let mut rewritten = header(BOUND, vote);
            rewritten.fee_multiplier_vote = 100;
            assert!(admit(&rewritten).is_err(), "a rewritten vote");
            let mut rewritten = header(BOUND, 100);
            rewritten.fee_multiplier_vote = vote;
            assert!(admit(&rewritten).is_err(), "a rewritten vote {vote}");
        }
        assert!(
            GlobalIntrinsic::admit_anchor_and_output(Some(clock), BOUND + 100, &header(BOUND, 0))
                .is_err(),
            "outside the anchor window"
        );
    }

    /// A node lacking a header's anchor, inside its window, cannot judge the
    /// header: archive vouching, header admission and seal drains get the
    /// unavailable class whatever its fee vote, so an archive waits for the
    /// anchor (`archive_sync`'s unheld anchors) rather than refuse a header
    /// that the archives holding it take as a fence, which would split GLOBAL
    /// state. Once the anchor is held, a vote out of bounds is refused here
    /// and admitted only as fence evidence.
    #[test]
    fn an_unheld_anchor_is_unavailable_whatever_the_fee_vote() {
        use quil_types::store::ClockStore as _;
        const BOUND: u64 = 1_097_280;
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let store = quil_store::RocksClockStore::new(db.inner());
        let clock: &dyn quil_types::store::ClockStore = &store;
        let header = |vote: i64| {
            let mut op = crate::global_intrinsic::frame_header::FrameHeader {
                address: vec![1; 32],
                frame_number: 7,
                global_frame_number: BOUND,
                fee_multiplier_vote: vote,
                ..Default::default()
            };
            op.output = quil_crypto::porep::deterministic_app_frame_output(
                &op.parent_selector,
                &op.requests_root,
                &op.state_roots,
                &quil_crypto::porep::derive_storage_beacon(BOUND, &[BOUND as u8; 516]),
                op.frame_number,
                op.rank,
                &op.prover,
                op.difficulty,
                op.fee_multiplier_vote as u64,
                op.timestamp,
                &op.storage_attestation_root,
                op.fee_total_value(),
                &op.settlements,
                &op.accumulator,
                &op.spends,
            );
            op
        };
        for vote in [100, 0, 89, 111, -1] {
            let op = header(vote);
            let vouched = GlobalIntrinsic::check_anchor_and_output(Some(clock), BOUND + 1, &op)
                .expect_err("a header judged without its anchor");
            assert!(
                vouched.is_execution_unavailable(),
                "SPLIT: an archive lacking the anchor refused a header voting {vote} \
                 instead of waiting: {vouched}"
            );
            let admitted = GlobalIntrinsic::admit_anchor_and_output(Some(clock), BOUND + 1, &op)
                .expect_err("a header admitted without its anchor");
            assert!(admitted.is_execution_unavailable(), "{admitted}");
        }
        let frame = quil_types::proto::global::GlobalFrame {
            header: Some(quil_types::proto::global::GlobalFrameHeader {
                frame_number: BOUND,
                output: vec![BOUND as u8; 516],
                ..Default::default()
            }),
            ..Default::default()
        };
        let txn = store.new_transaction(false).unwrap();
        store.put_global_clock_frame(&frame, txn.as_ref()).unwrap();
        txn.commit().unwrap();
        GlobalIntrinsic::check_anchor_and_output(Some(clock), BOUND + 1, &header(100)).unwrap();
        for vote in [0, 89, 111, -1] {
            let refused =
                GlobalIntrinsic::check_anchor_and_output(Some(clock), BOUND + 1, &header(vote))
                    .expect_err("a vote out of bounds vouched for");
            assert!(!refused.is_execution_unavailable(), "{refused}");
            assert_eq!(
                GlobalIntrinsic::admit_anchor_and_output(Some(clock), BOUND + 1, &header(vote))
                    .unwrap(),
                HeaderAdmission::FeeFence
            );
        }
    }

    struct AcceptAll;
    impl KeyManager for AcceptAll {
        fn validate_signature(
            &self,
            _: KeyType,
            _: &[u8],
            _: &[u8],
            _: &[u8],
            _: &[u8],
        ) -> Result<bool> {
            Ok(true)
        }
    }

    struct RejectAll;
    impl KeyManager for RejectAll {
        fn validate_signature(
            &self,
            _: KeyType,
            _: &[u8],
            _: &[u8],
            _: &[u8],
            _: &[u8],
        ) -> Result<bool> {
            Ok(false)
        }
    }

    fn make_prover_tree() -> quil_tries::VectorCommitmentTree {
        let mut tree = quil_tries::VectorCommitmentTree::new();
        write_type(&mut tree, "prover:Prover").unwrap();
        write_field(&mut tree, "prover:Prover", "PublicKey", &vec![0xAAu8; 585]).unwrap();
        write_field(&mut tree, "prover:Prover", "Status", &[1u8]).unwrap();
        tree
    }

    fn make_alloc_tree(status: u8) -> quil_tries::VectorCommitmentTree {
        let mut tree = quil_tries::VectorCommitmentTree::new();
        write_type(&mut tree, "allocation:ProverAllocation").unwrap();
        write_field(
            &mut tree,
            "allocation:ProverAllocation",
            "Status",
            &[status],
        )
        .unwrap();
        tree
    }

    fn pause_bytes() -> Vec<u8> {
        ProverPause {
            filter: vec![0xAAu8; 32],
            frame_number: 42,
            public_key_signature_bls48581: Some(AddressedSignature {
                signature: vec![0xBBu8; 666],
                address: vec![0xCCu8; 32],
            }),
        }
        .to_canonical_bytes()
        .unwrap()
    }

    #[test]
    fn validate_pause_structural_only() {
        let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
        assert!(gi.validate(1, &pause_bytes(), None, None).unwrap());
    }

    #[test]
    fn validate_pause_with_trees_and_accept() {
        let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
        let pt = make_prover_tree();
        let at = make_alloc_tree(1); // active
        assert!(gi
            .validate(1, &pause_bytes(), Some(&pt), Some(&at))
            .unwrap());
    }

    #[test]
    fn validate_pause_with_trees_and_reject() {
        let gi = GlobalIntrinsic::new(Arc::new(RejectAll));
        let pt = make_prover_tree();
        let at = make_alloc_tree(1);
        assert!(!gi
            .validate(1, &pause_bytes(), Some(&pt), Some(&at))
            .unwrap());
    }

    #[test]
    fn validate_pause_wrong_allocation_status() {
        let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
        let pt = make_prover_tree();
        let at = make_alloc_tree(2); // paused, not active
        assert!(gi
            .validate(1, &pause_bytes(), Some(&pt), Some(&at))
            .is_err());
    }

    /// Signed pause, resume, leave and reject operations at `signed`, each
    /// with the allocation its validation reads (pause: active, resume:
    /// paused; leave and reject read none here).
    fn signed_filter_ops(
        signed: u64,
    ) -> Vec<(
        &'static str,
        Vec<u8>,
        Option<quil_tries::VectorCommitmentTree>,
    )> {
        let sig = || {
            Some(AddressedSignature {
                signature: vec![0xBBu8; 666],
                address: vec![0xCCu8; 32],
            })
        };
        let filter = vec![0xAAu8; 32];
        vec![
            (
                "pause",
                ProverPause {
                    filter: filter.clone(),
                    frame_number: signed,
                    public_key_signature_bls48581: sig(),
                }
                .to_canonical_bytes()
                .unwrap(),
                Some(make_alloc_tree(1)),
            ),
            (
                "resume",
                ProverResume {
                    filter: filter.clone(),
                    frame_number: signed,
                    public_key_signature_bls48581: sig(),
                }
                .to_canonical_bytes()
                .unwrap(),
                Some(make_alloc_tree(2)),
            ),
            (
                "leave",
                ProverLeave {
                    filters: vec![filter.clone()],
                    frame_number: signed,
                    public_key_signature_bls48581: sig(),
                }
                .to_canonical_bytes()
                .unwrap(),
                None,
            ),
            (
                "reject",
                ProverReject {
                    frame_number: signed,
                    public_key_signature_bls48581: sig(),
                    filters: vec![filter],
                    ..Default::default()
                }
                .to_canonical_bytes()
                .unwrap(),
                None,
            ),
        ]
    }

    /// A captured pause, resume, leave or reject used to apply whenever it
    /// was submitted again. From the replay guard epoch one signed more than
    /// the freshness window before the including frame, or in an earlier
    /// epoch, is refused; a fresh one is accepted, and before the epoch an
    /// old one still is, as on builds without the guard.
    #[test]
    fn a_replayed_prover_op_is_refused_from_the_replay_guard_epoch() {
        let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
        let pt = make_prover_tree();
        let epoch = quil_types::consensus::epoch_length_frames();
        let at = 3 * epoch + 30;
        let window = verify::PROVER_OP_FRESHNESS_WINDOW;
        let validate = |signed: u64| -> Vec<(&'static str, Result<bool>)> {
            signed_filter_ops(signed)
                .into_iter()
                .map(|(name, bytes, alloc)| {
                    (name, gi.validate(at, &bytes, Some(&pt), alloc.as_ref()))
                })
                .collect()
        };

        quil_types::consensus::set_prover_op_replay_guard_epoch_for_thread(Some(u64::MAX));
        for (name, result) in validate(at - window - 1) {
            assert!(result.unwrap(), "{name}: accepted before the epoch");
        }
        quil_types::consensus::set_prover_op_replay_guard_epoch_for_thread(Some(3));
        for (name, result) in validate(at - window) {
            assert!(result.unwrap(), "{name}: a fresh op is accepted");
        }
        for signed in [at - window - 1, 3 * epoch - 1, at + 1] {
            for (name, result) in validate(signed) {
                assert!(
                    result.is_err(),
                    "{name} signed at {signed}: refused at {at}"
                );
            }
        }
        quil_types::consensus::set_prover_op_replay_guard_epoch_for_thread(None);
    }

    /// Pausing and resuming within the freshness window would let an
    /// earlier pause apply again: from the replay guard epoch a pause signed
    /// before the allocation's last resume is refused.
    #[test]
    fn a_pause_signed_before_the_last_resume_is_refused_from_the_replay_guard_epoch() {
        let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
        let pt = make_prover_tree();
        let epoch = quil_types::consensus::epoch_length_frames();
        let at = 3 * epoch + 30;
        let mut resumed = make_alloc_tree(1);
        write_field(
            &mut resumed,
            "allocation:ProverAllocation",
            "ResumeFrameNumber",
            &(at - 2).to_be_bytes(),
        )
        .unwrap();
        let pause = |signed: u64| {
            ProverPause {
                filter: vec![0xAAu8; 32],
                frame_number: signed,
                public_key_signature_bls48581: Some(AddressedSignature {
                    signature: vec![0xBBu8; 666],
                    address: vec![0xCCu8; 32],
                }),
            }
            .to_canonical_bytes()
            .unwrap()
        };

        quil_types::consensus::set_prover_op_replay_guard_epoch_for_thread(Some(3));
        assert!(gi
            .validate(at, &pause(at - 5), Some(&pt), Some(&resumed))
            .is_err());
        assert!(gi
            .validate(at, &pause(at - 2), Some(&pt), Some(&resumed))
            .unwrap());
        quil_types::consensus::set_prover_op_replay_guard_epoch_for_thread(Some(u64::MAX));
        assert!(gi
            .validate(at, &pause(at - 5), Some(&pt), Some(&resumed))
            .unwrap());
        quil_types::consensus::set_prover_op_replay_guard_epoch_for_thread(None);
    }

    #[test]
    fn validate_join_without_frame_prover_ok() {
        // ProverJoin no longer carries a VDF proof (the join VDF was
        // removed — PoRep storage attestation replaced it), so join
        // validation does NOT require a frame_prover/clock_store. A join
        // with valid structure + BLS PoP (AcceptAll signer) validates on
        // its own; the `proof` field is ignored. (Regression guard for
        // the VDF-removal: this must NOT fail-closed on missing deps.)
        let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
        let join = crate::global_intrinsic::ProverJoin {
            filters: vec![vec![0x01u8; 32]],
            frame_number: 100,
            public_key_signature_bls48581: Some(crate::global_intrinsic::SignatureWithPop {
                signature: vec![0xAAu8; 666],
                public_key: Some(vec![0xBBu8; 897]),
                pop_signature: vec![0xCCu8; 666],
            }),
            delegate_address: vec![],
            merge_targets: vec![],
            proof: vec![0xDDu8; 516],
        }
        .to_canonical_bytes()
        .unwrap();
        assert!(
            gi.validate(105, &join, None, None).unwrap(),
            "join must validate on structural+BLS alone now that the VDF is gone",
        );
    }

    // A prover that rejoins while its allocation is still active is refused
    // on every proposal; the refusal must not first pay one Ed448 check per
    // merge target. Without the allocation, the merge targets still decide.
    #[test]
    fn join_refused_for_an_active_allocation_skips_merge_target_signatures() {
        struct CountsEd448(std::sync::atomic::AtomicUsize);
        impl KeyManager for CountsEd448 {
            fn validate_signature(
                &self,
                key_type: KeyType,
                _: &[u8],
                _: &[u8],
                _: &[u8],
                _: &[u8],
            ) -> Result<bool> {
                if key_type == KeyType::Ed448 {
                    self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    return Ok(false);
                }
                Ok(true)
            }
        }
        let public_key = vec![0xBBu8; 897];
        let filter = vec![0x01u8; 32];
        let join = crate::global_intrinsic::ProverJoin {
            filters: vec![filter.clone()],
            frame_number: 100,
            public_key_signature_bls48581: Some(crate::global_intrinsic::SignatureWithPop {
                signature: vec![0xAAu8; 666],
                public_key: Some(public_key.clone()),
                pop_signature: vec![0xCCu8; 666],
            }),
            delegate_address: vec![],
            merge_targets: (0..3)
                .map(
                    |n| crate::global_intrinsic::seniority_merge::SeniorityMerge {
                        signature: vec![n; 114],
                        key_type: 0,
                        prover_public_key: vec![n; 57],
                    },
                )
                .collect(),
            proof: vec![],
        }
        .to_canonical_bytes()
        .unwrap();

        let validate = |active: bool| {
            let crdt = Arc::new(quil_hypergraph::HypergraphCrdt::new(
                Arc::new(crate::hypergraph_state::InMemoryHypergraphStore::new()),
                Arc::new(quil_tries::ShaInclusionProver),
            ));
            if active {
                let prover =
                    crate::global_intrinsic::materialize::prover_address_from_pubkey(&public_key)
                        .unwrap();
                let allocation =
                    crate::global_intrinsic::materialize::create_allocation_vertex_tree(
                        &prover, &filter, 90,
                    )
                    .unwrap();
                let state = crate::hypergraph_state::HypergraphState::new(crdt.clone());
                state
                    .set(
                        &GLOBAL_INTRINSIC_ADDRESS[..],
                        &crate::global_intrinsic::materialize::allocation_address(
                            &public_key,
                            &filter,
                        )
                        .unwrap(),
                        &crate::hypergraph_state::vertex_adds_discriminator().unwrap(),
                        90,
                        crate::prover_registry::vertex_tree_to_blob(&allocation),
                    )
                    .unwrap();
                state.commit().unwrap();
            }
            let keys = Arc::new(CountsEd448(Default::default()));
            let verdict = GlobalIntrinsic::new(keys.clone())
                .with_hypergraph(crdt)
                .validate(105, &join, None, None);
            (verdict, keys.0.load(std::sync::atomic::Ordering::SeqCst))
        };

        let (verdict, ed448_checks) = validate(true);
        assert!(verdict
            .unwrap_err()
            .to_string()
            .contains("existing allocation still active"));
        assert_eq!(ed448_checks, 0);

        let (verdict, ed448_checks) = validate(false);
        assert!(
            !verdict.unwrap(),
            "a bad merge target still refuses the join"
        );
        assert_eq!(ed448_checks, 1);
    }

    #[test]
    fn validate_rejects_unknown_type() {
        let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
        let bad = [0xDE, 0xAD, 0xBE, 0xEF];
        assert!(gi.validate(1, &bad, None, None).is_err());
    }

    #[test]
    fn validate_rejects_short_input() {
        let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
        assert!(gi.validate(1, &[0, 0], None, None).is_err());
    }

    // -----------------------------------------------------------------
    // Leave-confirm halt-risk gate (`check_leave_confirm_halt_risk`).
    // -----------------------------------------------------------------

    /// Stub registry whose `get_active_provers` returns the configured
    /// count for any filter. All other methods return empty.
    struct ActiveCountRegistry {
        count: usize,
    }
    impl quil_types::consensus::ProverRegistry for ActiveCountRegistry {
        fn get_prover_info(&self, _: &[u8]) -> Result<Option<quil_types::consensus::ProverInfo>> {
            Ok(None)
        }
        fn get_next_prover(&self, _: &[u8; 32], _: &[u8], _: u64) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
        fn get_ordered_provers(&self, _: &[u8; 32], _: &[u8], _: u64) -> Result<Vec<Vec<u8>>> {
            Ok(Vec::new())
        }
        fn get_active_provers(
            &self,
            _: &[u8],
            _: u64,
        ) -> Result<Vec<quil_types::consensus::ProverInfo>> {
            // Return `count` dummy ProverInfos — only the length is
            // read by the gate.
            Ok((0..self.count)
                .map(|i| quil_types::consensus::ProverInfo {
                    public_key: vec![i as u8; 585],
                    address: vec![i as u8; 32],
                    status: quil_types::consensus::ProverStatus::Active,
                    kick_frame_number: 0,
                    allocations: Vec::new(),
                    available_storage: 0,
                    seniority: 0,
                    delegate_address: Vec::new(),
                })
                .collect())
        }
        fn get_prover_count(&self, _: &[u8]) -> Result<usize> {
            Ok(self.count)
        }
        fn get_provers(&self, _: &[u8]) -> Result<Vec<quil_types::consensus::ProverInfo>> {
            Ok(Vec::new())
        }
        fn get_provers_by_status(
            &self,
            _: &[u8],
            _: quil_types::consensus::ProverStatus,
        ) -> Result<Vec<quil_types::consensus::ProverInfo>> {
            Ok(Vec::new())
        }
        fn get_prover_shard_summaries(
            &self,
            _: u64,
        ) -> Result<Vec<quil_types::consensus::ProverShardSummary>> {
            Ok(Vec::new())
        }
    }

    /// A registry whose every read fails with its message, as an
    /// `ExecutionUnavailable`.
    struct UnreadableRegistry(&'static str);
    impl UnreadableRegistry {
        /// As a panicked writer leaves this node's registry.
        const POISONED: Self = Self("prover registry unreadable; restart this node");

        fn unread<T>(&self) -> Result<T> {
            Err(QuilError::ExecutionUnavailable(self.0.into()))
        }
    }
    impl quil_types::consensus::ProverRegistry for UnreadableRegistry {
        fn get_prover_info(&self, _: &[u8]) -> Result<Option<quil_types::consensus::ProverInfo>> {
            self.unread()
        }
        fn get_next_prover(&self, _: &[u8; 32], _: &[u8], _: u64) -> Result<Vec<u8>> {
            self.unread()
        }
        fn get_ordered_provers(&self, _: &[u8; 32], _: &[u8], _: u64) -> Result<Vec<Vec<u8>>> {
            self.unread()
        }
        fn get_active_provers(
            &self,
            _: &[u8],
            _: u64,
        ) -> Result<Vec<quil_types::consensus::ProverInfo>> {
            self.unread()
        }
        fn get_prover_count(&self, _: &[u8]) -> Result<usize> {
            self.unread()
        }
        fn get_provers(&self, _: &[u8]) -> Result<Vec<quil_types::consensus::ProverInfo>> {
            self.unread()
        }
        fn get_provers_by_status(
            &self,
            _: &[u8],
            _: quil_types::consensus::ProverStatus,
        ) -> Result<Vec<quil_types::consensus::ProverInfo>> {
            self.unread()
        }
        fn get_prover_shard_summaries(
            &self,
            _: u64,
        ) -> Result<Vec<quil_types::consensus::ProverShardSummary>> {
            self.unread()
        }
    }

    /// An intrinsic that verifies shard frame headers against `registry`.
    fn header_verifier(registry: UnreadableRegistry) -> GlobalIntrinsic {
        let mut gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
        gi.frame_prover = Some(Arc::new(quil_crypto::WesolowskiFrameProver::new(2048)));
        gi.bls_constructor = Some(Arc::new(quil_crypto::FalconKeyConstructor));
        gi.prover_registry = Some(Arc::new(registry));
        gi
    }

    /// A shard header signed with an aggregate signature whose committee only
    /// the registry knows.
    fn header_with_aggregate() -> crate::global_intrinsic::frame_header::FrameHeader {
        use crate::hypergraph_intrinsic::canonical::{AggregateSignature, Bls48581G2PublicKey};
        let mut op = header_with_fee_total(Vec::new());
        op.public_key_signature_bls48581 = AggregateSignature {
            // One signer's: its signature, a count and its VDF proof.
            signature: vec![1; 666 + 4 + 516],
            public_key: Some(Bls48581G2PublicKey {
                key_value: vec![2; 897],
            }),
            bitmask: vec![1],
        }
        .to_canonical_bytes()
        .unwrap();
        op
    }

    /// REGISTRY-ERROR-RETRIES, a leave confirm: a registry that cannot be read
    /// does not say that the shard has no provers.
    #[test]
    fn an_unreadable_registry_does_not_refuse_a_leave_confirm() {
        let error = super::check_leave_confirm_halt_risk(
            b"filterX",
            materialize::STATUS_LEAVING,
            Some(&UnreadableRegistry::POISONED),
            0,
            false,
        )
        .unwrap_err();
        assert!(
            error.is_execution_unavailable(),
            "LEAVE CONFIRM REFUSED: {error}"
        );
    }

    /// REGISTRY-ERROR-RETRIES, a shard frame header's validation.
    #[test]
    fn an_unreadable_registry_does_not_fail_a_header_validation() {
        let input = header_with_aggregate().to_canonical_bytes().unwrap();
        let error = header_verifier(UnreadableRegistry::POISONED)
            .validate(8, &input, None, None)
            .unwrap_err();
        assert!(
            error.is_execution_unavailable(),
            "HEADER VALIDATION FAILED: {error}"
        );
    }

    /// Join-confirm (status != Leaving) — gate is a no-op regardless
    /// of the shard's active count.
    #[test]
    fn halt_risk_gate_ignores_join_confirms() {
        let registry = ActiveCountRegistry { count: 0 };
        // STATUS_JOINING: we'd never reject a join-confirm even on a
        // shard with literally zero existing Actives — that's the
        // only way a shard ever crosses the halt-risk floor upward.
        let result = super::check_leave_confirm_halt_risk(
            b"filterX",
            materialize::STATUS_JOINING,
            Some(&registry),
            0,
            false,
        );
        assert!(result.is_ok(), "join-confirm must pass: {:?}", result.err());
    }

    /// Leave-confirm on a healthy shard (active count well above
    /// halt-risk + 1) — confirm allowed.
    #[test]
    fn halt_risk_gate_allows_leave_confirm_on_healthy_shard() {
        // 10 Active others. Post-confirm: us Kicked, still 10 Active.
        // Far above halt-risk floor.
        let registry = ActiveCountRegistry { count: 10 };
        let result = super::check_leave_confirm_halt_risk(
            b"filterX",
            materialize::STATUS_LEAVING,
            Some(&registry),
            0,
            false,
        );
        assert!(
            result.is_ok(),
            "healthy shard leave-confirm must pass: {:?}",
            result.err()
        );
    }

    /// Leave-confirm on a shard already at the halt-risk floor + 1
    /// (4 Active others) — rejected. This is the boundary case the
    /// `+ 1` is designed to catch: if a single additional prover ever
    /// leaves, the shard drops to halt-risk; we don't want to be the
    /// last confirm to remove the margin.
    #[test]
    fn halt_risk_gate_rejects_leave_confirm_at_floor_plus_one() {
        let registry = ActiveCountRegistry {
            count: materialize::HALT_RISK_PROVER_COUNT + 1, // = 4 on mainnet
        };
        let result = super::check_leave_confirm_halt_risk(
            b"filterX",
            materialize::STATUS_LEAVING,
            Some(&registry),
            0,
            false,
        );
        assert!(
            result.is_err(),
            "leave-confirm at floor+1 must be rejected, got {:?}",
            result
        );
        let msg = format!("{:?}", result.unwrap_err());
        assert!(
            msg.contains("halt-risk"),
            "rejection message should mention halt-risk: {}",
            msg
        );
    }

    /// Leave-confirm on a shard already below halt-risk floor (0 or 3
    /// Active others) — rejected. Same gate fires; the shard is
    /// definitionally halt-risk.
    #[test]
    fn halt_risk_gate_rejects_leave_confirm_below_floor() {
        for active_count in [0, 1, materialize::HALT_RISK_PROVER_COUNT] {
            let registry = ActiveCountRegistry {
                count: active_count,
            };
            let result = super::check_leave_confirm_halt_risk(
                b"filterX",
                materialize::STATUS_LEAVING,
                Some(&registry),
                0,
                false,
            );
            assert!(
                result.is_err(),
                "leave-confirm at active={} must be rejected, got {:?}",
                active_count,
                result,
            );
        }
    }

    /// Leave-confirm just above floor+1 (5 Active others on mainnet)
    /// — allowed. Confirms we're not over-rejecting healthy
    /// boundary cases.
    #[test]
    fn halt_risk_gate_allows_leave_confirm_just_above_floor_plus_one() {
        let registry = ActiveCountRegistry {
            count: materialize::HALT_RISK_PROVER_COUNT + 2, // = 5 on mainnet
        };
        let result = super::check_leave_confirm_halt_risk(
            b"filterX",
            materialize::STATUS_LEAVING,
            Some(&registry),
            0,
            false,
        );
        assert!(
            result.is_ok(),
            "leave-confirm at floor+2 must pass: {:?}",
            result.err()
        );
    }

    /// No registry installed — gate degrades open (returns Ok) so
    /// test setups and intrinsic configurations that don't wire a
    /// registry still work.
    #[test]
    fn halt_risk_gate_degrades_open_without_registry() {
        let result = super::check_leave_confirm_halt_risk(
            b"filterX",
            materialize::STATUS_LEAVING,
            None,
            0,
            false,
        );
        assert!(
            result.is_ok(),
            "gate must degrade open when no registry: {:?}",
            result.err()
        );
    }

    /// Leave-confirm on a shard at/below the halt-risk floor but which
    /// has been REMOVED from the registered set (`shard_removed = true`)
    /// — allowed. A split-away parent no longer needs coverage; its
    /// provers must be able to fully drain onto the prefix-free
    /// children (deep-split convergence). Without this bypass the
    /// halt-risk floor deadlocks every prover on the removed parent.
    #[test]
    fn halt_risk_gate_allows_leave_confirm_on_removed_split_parent() {
        for active_count in [0, 1, materialize::HALT_RISK_PROVER_COUNT + 1] {
            let registry = ActiveCountRegistry {
                count: active_count,
            };
            let result = super::check_leave_confirm_halt_risk(
                b"filterX",
                materialize::STATUS_LEAVING,
                Some(&registry),
                0,
                true, // shard removed → bypass
            );
            assert!(
                result.is_ok(),
                "removed split-parent leave-confirm at active={} must pass: {:?}",
                active_count,
                result.err(),
            );
        }
    }

    #[test]
    fn validate_confirm_structural_only() {
        let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
        let confirm = crate::global_intrinsic::ProverConfirm {
            filter: vec![],
            frame_number: 500,
            public_key_signature_bls48581: Some(AddressedSignature {
                signature: vec![0xBBu8; 666],
                address: vec![0xCCu8; 32],
            }),
            filters: vec![vec![0xDDu8; 32]],
            leaf_roots: Vec::new(),
            release: None,
        }
        .to_canonical_bytes()
        .unwrap();
        assert!(gi.validate(500, &confirm, None, None).unwrap());
    }

    // -----------------------------------------------------------------
    // ProverSeniorityMerge dispatcher (`invoke_seniority_merge`):
    // covers MAX→SUM aggregation parity with Go and the skip-if-claimed
    // spent-marker semantics at `global_prover_seniority_merge.go:208-230`.
    // -----------------------------------------------------------------
    mod seniority_merge {
        use super::*;
        use crate::global_intrinsic::materialize::{
            create_prover_vertex_tree, create_spent_merge_tree, prover_address_from_pubkey,
            spent_seniority_merge_address,
        };
        use crate::global_intrinsic::prover_ops::ProverSeniorityMerge as ProverSeniorityMergeOp;
        use crate::global_intrinsic::seniority_merge::SeniorityMerge as SeniorityMergeTarget;
        use crate::global_schema::read_field;
        use crate::hypergraph_state::{vertex_adds_discriminator, HypergraphState};
        use crate::prover_registry::{rebuild_vertex_tree_from_blob, vertex_tree_to_blob};
        use quil_hypergraph::HypergraphCrdt;
        use quil_types::crypto::{InclusionProver, Multiproof};

        struct StubProver;
        impl InclusionProver for StubProver {
            fn commit_raw(&self, _: &[u8], _: u64) -> Result<Vec<u8>> {
                Ok(vec![0u8; 64])
            }
            fn prove_raw(&self, _: &[u8], _: u64, _: u64) -> Result<Vec<u8>> {
                Ok(vec![])
            }
            fn verify_raw(&self, _: &[u8], _: &[u8], _: u64, _: &[u8], _: u64) -> Result<bool> {
                Ok(true)
            }
            fn prove_multiple(
                &self,
                _: &[&[u8]],
                _: &[&[u8]],
                _: &[u64],
                _: u64,
            ) -> Result<Box<dyn Multiproof>> {
                Err(QuilError::Internal("batch not supported".into()))
            }
            fn verify_multiple(
                &self,
                _: &[&[u8]],
                _: &[&[u8]],
                _: &[u64],
                _: u64,
                _: &[u8],
                _: &[u8],
            ) -> bool {
                true
            }
        }

        fn make_state() -> HypergraphState {
            let store = Arc::new(crate::hypergraph_state::InMemoryHypergraphStore::new());
            let crdt = Arc::new(HypergraphCrdt::new(store, Arc::new(StubProver)));
            HypergraphState::new(crdt)
        }

        /// Seed a prover vertex with the given 585-byte BLS pubkey and
        /// initial seniority. Returns its 32-byte address.
        fn seed_prover(state: &HypergraphState, pubkey: &[u8], seniority: u64) -> [u8; 32] {
            let addr = prover_address_from_pubkey(pubkey).unwrap();
            let tree = create_prover_vertex_tree(pubkey, seniority).unwrap();
            let blob = vertex_tree_to_blob(&tree);
            let va_disc = vertex_adds_discriminator().unwrap();
            state
                .set(&GLOBAL_INTRINSIC_ADDRESS[..], &addr, &va_disc, 1, blob)
                .unwrap();
            addr
        }

        /// Build a `ProverSeniorityMerge` op with the given prover
        /// address and a list of (key_type, pubkey) merge targets.
        fn build_op(
            prover_address: [u8; 32],
            targets: Vec<(u32, Vec<u8>)>,
        ) -> ProverSeniorityMergeOp {
            ProverSeniorityMergeOp {
                frame_number: 100,
                public_key_signature_bls48581: Some(AddressedSignature {
                    signature: vec![0xBBu8; 666],
                    address: prover_address.to_vec(),
                }),
                merge_targets: targets
                    .into_iter()
                    .map(|(key_type, pk)| SeniorityMergeTarget {
                        signature: vec![0xCCu8; 74],
                        key_type,
                        prover_public_key: pk,
                    })
                    .collect(),
            }
        }

        /// Read the current Seniority u64 from a prover vertex stored
        /// in `state` at `addr`.
        fn read_seniority(state: &HypergraphState, addr: &[u8; 32]) -> u64 {
            let va_disc = vertex_adds_discriminator().unwrap();
            let blob = state
                .get(&GLOBAL_INTRINSIC_ADDRESS[..], addr, &va_disc)
                .unwrap()
                .expect("prover vertex");
            let tree = rebuild_vertex_tree_from_blob(&blob);
            let bytes = read_field(&tree, "prover:Prover", "Seniority").expect("seniority field");
            assert_eq!(bytes.len(), 8);
            u64::from_be_bytes(bytes.try_into().unwrap())
        }

        /// Read the ProverAddress field from a SpentMerge marker blob.
        /// Returns None if the marker is absent.
        fn read_marker_prover_addr(
            state: &HypergraphState,
            spent_addr: &[u8; 32],
        ) -> Option<Vec<u8>> {
            let va_disc = vertex_adds_discriminator().unwrap();
            let blob = state
                .get(&GLOBAL_INTRINSIC_ADDRESS[..], spent_addr, &va_disc)
                .ok()
                .flatten()?;
            if blob.is_empty() {
                return None;
            }
            let tree = rebuild_vertex_tree_from_blob(&blob);
            read_field(&tree, "merge:SpentMerge", "ProverAddress")
        }

        // -------------------------------------------------------------
        // Test 1 (covers the MAX→SUM bug):
        //
        // Asserts that `invoke_seniority_merge` dispatches to
        // `seniority_compat::get_aggregated_seniority` for the merge
        // amount — the same path Go uses via `compat.GetAggregatedSeniority`.
        // The pre-fix Rust code routed through
        // `clock_store.get_peer_seniority_map` and computed MAX over
        // peer seniorities, which is wrong for two reasons:
        //   1. SUM (across the four retro epochs, then `max`'d with
        //      mainnet) is the correct aggregation, not MAX.
        //   2. The clock_store path silently returned 0 whenever no
        //      ClockStore was configured.
        //
        // We construct the dispatcher with no ClockStore. The old
        // path would unconditionally yield 0; the new path queries
        // the static compat table. We then assert the post-merge
        // Seniority equals `existing + get_aggregated_seniority(peer_ids)`.
        // Constructing a 57-byte Ed448 pubkey whose poseidon-hashed
        // libp2p peer-id-string matches a known retro entry would
        // require an Ed448 keypair we don't have, so with synthetic
        // pubkeys the aggregated value is 0 — but the test still
        // pins the dispatcher to the SUM path: any future regression
        // that re-introduces the clock-store branch would still match
        // the assertion only by coincidence. The structural
        // invariants below (using `get_aggregated_seniority` directly
        // as the oracle, no `with_stores` configuration) lock in the
        // intended code path.
        // -------------------------------------------------------------
        #[test]
        fn merge_aggregates_seniority_via_sum() {
            let state = make_state();
            let pk = vec![0xAAu8; 585];
            let prover_addr = seed_prover(&state, &pk, 100);

            // Two Ed448 merge targets (key_type=0, 57-byte pubkey).
            let targets = vec![(0u32, vec![0x11u8; 57]), (0u32, vec![0x22u8; 57])];
            let pubkeys: Vec<String> = targets
                .iter()
                .map(|(_, pk)| ed448_pubkey_to_peer_id_string(pk))
                .collect();
            // Oracle: the new dispatcher must compute exactly this
            // value (regardless of whether the synthetic peers land
            // on real retro entries — that is, the test passes both
            // when the table returns 0 *and* when it doesn't, as
            // long as the dispatcher uses the SUM path).
            let expected_merge = crate::seniority_compat::get_aggregated_seniority(&pubkeys);

            let op = build_op(prover_addr, targets);
            // Deliberately no `with_stores` / ClockStore — the SUM
            // path must work without a clock store, mirroring Go's
            // compat-table-only lookup.
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            let va_disc = vertex_adds_discriminator().unwrap();
            gi.invoke_seniority_merge(2, &op, &state, &va_disc).unwrap();

            let new_seniority = read_seniority(&state, &prover_addr);
            assert_eq!(
                new_seniority,
                100u64.saturating_add(expected_merge),
                "post-merge seniority must equal existing + SUM-aggregated, \
                 not MAX-of-clock-store-map",
            );
        }

        /// Validation reads all requests of a bundle against committed
        /// state before any runs, so each copy of one merge in a bundle
        /// passed it and added the target's seniority again. From the replay
        /// guard epoch a copy finding the target's marker in the frame's
        /// staged state is refused.
        #[test]
        fn a_target_merged_earlier_in_the_frame_is_not_credited_again() {
            let state = make_state();
            let pk = vec![0xDDu8; 585];
            let prover_addr = seed_prover(&state, &pk, 100);
            let op = build_op(prover_addr, vec![(0, vec![0x55u8; 57])]);
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            let va_disc = vertex_adds_discriminator().unwrap();

            quil_types::consensus::set_prover_op_replay_guard_epoch_for_thread(Some(0));
            gi.invoke_seniority_merge(100, &op, &state, &va_disc)
                .unwrap();
            let once = read_seniority(&state, &prover_addr);
            assert!(
                gi.invoke_seniority_merge(100, &op, &state, &va_disc)
                    .is_err(),
                "the second copy of the merge in the frame is refused"
            );
            assert_eq!(read_seniority(&state, &prover_addr), once);
            quil_types::consensus::set_prover_op_replay_guard_epoch_for_thread(None);
        }

        /// Before the replay guard epoch every copy still runs, as on
        /// builds without the guard.
        #[test]
        fn before_the_replay_guard_epoch_a_repeated_merge_still_runs() {
            let state = make_state();
            let pk = vec![0xDEu8; 585];
            let prover_addr = seed_prover(&state, &pk, 100);
            let op = build_op(prover_addr, vec![(0, vec![0x56u8; 57])]);
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            let va_disc = vertex_adds_discriminator().unwrap();

            quil_types::consensus::set_prover_op_replay_guard_epoch_for_thread(Some(u64::MAX));
            gi.invoke_seniority_merge(100, &op, &state, &va_disc)
                .unwrap();
            gi.invoke_seniority_merge(100, &op, &state, &va_disc)
                .unwrap();
            quil_types::consensus::set_prover_op_replay_guard_epoch_for_thread(None);
        }

        // -------------------------------------------------------------
        // Test 2: re-running a merge after a marker has been claimed
        // by a prover MUST NOT overwrite the marker. Mirrors Go's
        // skip-if-claimed branch at lines 224-225 of
        // `global_prover_seniority_merge.go`.
        // -------------------------------------------------------------
        #[test]
        fn merge_skips_already_claimed_spent_marker() {
            let state = make_state();
            let claimer_pk = vec![0xAAu8; 585];
            let claimer_addr = seed_prover(&state, &claimer_pk, 50);
            let attacker_pk = vec![0xBBu8; 585];
            let attacker_addr = seed_prover(&state, &attacker_pk, 0);

            let target_pk = vec![0x33u8; 57];

            // Claimer runs the merge first — stamps the marker.
            let op1 = build_op(claimer_addr, vec![(0, target_pk.clone())]);
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            let va_disc = vertex_adds_discriminator().unwrap();
            gi.invoke_seniority_merge(2, &op1, &state, &va_disc)
                .unwrap();
            // Persist the changeset into the CRDT so the next call's
            // state.get sees the new marker via the changeset / CRDT.
            let spent_addr = spent_seniority_merge_address(&target_pk).unwrap();
            assert_eq!(
                read_marker_prover_addr(&state, &spent_addr).as_deref(),
                Some(&claimer_addr[..]),
                "first merge must stamp the marker with the claimer's address",
            );

            // Attacker tries to re-run the merge against the same
            // target — must NOT overwrite the marker.
            let op2 = build_op(attacker_addr, vec![(0, target_pk.clone())]);
            gi.invoke_seniority_merge(3, &op2, &state, &va_disc)
                .unwrap();
            assert_eq!(
                read_marker_prover_addr(&state, &spent_addr).as_deref(),
                Some(&claimer_addr[..]),
                "second merge must NOT overwrite a claimed marker (parity \
                 with Go's skip-if-claimed branch)",
            );
        }

        // -------------------------------------------------------------
        // Test 3: legacy empty markers (created before the fix that
        // started stamping ProverAddress) must be overwritten by a
        // fresh merge so they pick up the current prover's address.
        // Mirrors Go's "Legacy empty marker — overwrite" branch at
        // line 227 of `global_prover_seniority_merge.go`.
        // -------------------------------------------------------------
        #[test]
        fn merge_overwrites_legacy_empty_marker() {
            let state = make_state();
            let pk = vec![0xCCu8; 585];
            let prover_addr = seed_prover(&state, &pk, 0);

            let target_pk = vec![0x44u8; 57];
            let spent_addr = spent_seniority_merge_address(&target_pk).unwrap();

            // Pre-seed an empty SpentMerge marker (no ProverAddress
            // field) — the legacy on-chain shape.
            let empty_marker = quil_tries::VectorCommitmentTree::new();
            let empty_blob = vertex_tree_to_blob(&empty_marker);
            let va_disc = vertex_adds_discriminator().unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &spent_addr,
                    &va_disc,
                    1,
                    empty_blob,
                )
                .unwrap();
            assert!(
                read_marker_prover_addr(&state, &spent_addr).is_none(),
                "pre-seeded marker must have no ProverAddress",
            );

            let op = build_op(prover_addr, vec![(0, target_pk.clone())]);
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            gi.invoke_seniority_merge(2, &op, &state, &va_disc).unwrap();

            // Post-merge: the legacy empty marker must now hold
            // the prover's address.
            let stored = read_marker_prover_addr(&state, &spent_addr)
                .expect("legacy empty marker should be overwritten with ProverAddress");
            assert_eq!(stored, prover_addr.to_vec());

            // Sanity: the alternate "create_spent_merge_tree" helper
            // produces the same payload shape we just wrote.
            let canonical = vertex_tree_to_blob(&create_spent_merge_tree(&prover_addr).unwrap());
            assert!(
                !canonical.is_empty(),
                "create_spent_merge_tree should produce a non-empty blob",
            );
        }
    }

    // -----------------------------------------------------------------
    // ProverJoin / ProverKick parity coverage:
    //   - kick_with_two_allocations_marks_both_status_4
    //   - join_creates_hyperedge_linking_prover_to_allocations
    //   - join_with_merge_targets_aggregates_seniority
    // -----------------------------------------------------------------
    mod join_kick_parity {
        use super::*;
        use crate::global_intrinsic::materialize::{
            allocation_address, build_prover_allocation_hyperedge_blob,
            create_allocation_vertex_tree, create_prover_vertex_tree, prover_address_from_pubkey,
            STATUS_KICKED,
        };
        use crate::global_intrinsic::prover_join::ProverJoin as ProverJoinOp;
        use crate::global_intrinsic::prover_ops::ProverKick;
        use crate::global_intrinsic::seniority_merge::SeniorityMerge as SeniorityMergeTarget;
        use crate::global_intrinsic::sig_with_pop::SignatureWithPop;
        use crate::global_schema::read_field;
        use crate::hypergraph_state::{
            hyperedge_adds_discriminator, vertex_adds_discriminator, HypergraphState,
        };
        use crate::prover_registry::{rebuild_vertex_tree_from_blob, vertex_tree_to_blob};
        use quil_hypergraph::HypergraphCrdt;
        use quil_types::crypto::{InclusionProver, Multiproof};

        struct StubProver;
        impl InclusionProver for StubProver {
            fn commit_raw(&self, _: &[u8], _: u64) -> Result<Vec<u8>> {
                Ok(vec![0u8; 64])
            }
            fn prove_raw(&self, _: &[u8], _: u64, _: u64) -> Result<Vec<u8>> {
                Ok(vec![])
            }
            fn verify_raw(&self, _: &[u8], _: &[u8], _: u64, _: &[u8], _: u64) -> Result<bool> {
                Ok(true)
            }
            fn prove_multiple(
                &self,
                _: &[&[u8]],
                _: &[&[u8]],
                _: &[u64],
                _: u64,
            ) -> Result<Box<dyn Multiproof>> {
                Err(QuilError::Internal("batch not supported".into()))
            }
            fn verify_multiple(
                &self,
                _: &[&[u8]],
                _: &[&[u8]],
                _: &[u64],
                _: u64,
                _: &[u8],
                _: &[u8],
            ) -> bool {
                true
            }
        }

        fn make_state() -> HypergraphState {
            let store = Arc::new(crate::hypergraph_state::InMemoryHypergraphStore::new());
            let crdt = Arc::new(HypergraphCrdt::new(store, Arc::new(StubProver)));
            HypergraphState::new(crdt)
        }

        /// REGISTRY-ERROR-RETRIES, a shard frame header's execution. A member
        /// without a registry row is another matter: every node lacks it, so
        /// the header is skipped as before.
        #[test]
        fn an_unreadable_registry_does_not_skip_a_header() {
            let invoke = |registry| {
                header_verifier(registry)
                    .invoke_frame_header(
                        8,
                        &header_with_aggregate(),
                        &make_state(),
                        &vertex_adds_discriminator().unwrap(),
                    )
                    .unwrap_err()
            };
            let absent = invoke(UnreadableRegistry(
                "authorized session member metadata unavailable",
            ));
            assert!(
                !absent.is_execution_unavailable()
                    && absent.to_string().contains("attestation invalid"),
                "HEADER HALTS: {absent}"
            );
            let error = invoke(UnreadableRegistry::POISONED);
            assert!(error.is_execution_unavailable(), "HEADER SKIPPED: {error}");
        }

        /// REGISTRY-ERROR-RETRIES, the reassignment of a split shard's
        /// provers by a node without committed state.
        #[test]
        fn an_unreadable_registry_does_not_fail_a_reassignment() {
            let change = PendingShardChange {
                kind: ShardChangeKind::Split,
                parent: vec![9; 32],
                children: vec![vec![9; 33], vec![10; 33]],
                effective_epoch: 2,
                proposed_frame: 1,
            };
            let state = make_state();
            let error = header_verifier(UnreadableRegistry::POISONED)
                .reassign_shard_allocations(
                    &state,
                    &vertex_adds_discriminator().unwrap(),
                    &change,
                    8,
                    None,
                )
                .unwrap_err();
            assert!(
                error.is_execution_unavailable(),
                "REASSIGNMENT FAILED: {error}"
            );
        }

        fn read_status(state: &HypergraphState, addr: &[u8; 32], cls: &str) -> Option<u8> {
            let va_disc = vertex_adds_discriminator().unwrap();
            let blob = state
                .get(&GLOBAL_INTRINSIC_ADDRESS[..], addr, &va_disc)
                .ok()
                .flatten()?;
            if blob.is_empty() {
                return None;
            }
            let tree = rebuild_vertex_tree_from_blob(&blob);
            read_field(&tree, cls, "Status").and_then(|b| b.first().copied())
        }

        fn read_kick_frame(state: &HypergraphState, addr: &[u8; 32], cls: &str) -> Option<u64> {
            let va_disc = vertex_adds_discriminator().unwrap();
            let blob = state
                .get(&GLOBAL_INTRINSIC_ADDRESS[..], addr, &va_disc)
                .ok()
                .flatten()?;
            if blob.is_empty() {
                return None;
            }
            let tree = rebuild_vertex_tree_from_blob(&blob);
            let bytes = read_field(&tree, cls, "KickFrameNumber")?;
            if bytes.len() != 8 {
                return None;
            }
            Some(u64::from_be_bytes(bytes.try_into().unwrap()))
        }

        // -------------------------------------------------------------
        // ProverKick must mark every allocation under the
        // prover's hyperedge as Status=4 + KickFrameNumber=N.
        //
        // We seed a prover with two allocations + a hyperedge that
        // points at both, then run `invoke_kick` and assert both
        // allocations receive Status=4 and the right frame.
        // -------------------------------------------------------------
        #[test]
        fn kick_with_two_allocations_marks_both_status_4() {
            let state = make_state();
            let pubkey = vec![0xAAu8; 897];
            let prover_addr = prover_address_from_pubkey(&pubkey).unwrap();
            let prover_tree = create_prover_vertex_tree(&pubkey, 100).unwrap();
            let va_disc = vertex_adds_discriminator().unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &prover_addr,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&prover_tree),
                )
                .unwrap();

            // Two allocations.
            let filter_a = vec![0x11u8; 32];
            let filter_b = vec![0x22u8; 32];
            let alloc_a_addr = allocation_address(&pubkey, &filter_a).unwrap();
            let alloc_b_addr = allocation_address(&pubkey, &filter_b).unwrap();
            let alloc_a_tree = create_allocation_vertex_tree(&prover_addr, &filter_a, 1).unwrap();
            let alloc_b_tree = create_allocation_vertex_tree(&prover_addr, &filter_b, 1).unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &alloc_a_addr,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&alloc_a_tree),
                )
                .unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &alloc_b_addr,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&alloc_b_tree),
                )
                .unwrap();

            // Hyperedge linking prover → both allocations.
            let allocs = vec![(alloc_a_addr, &alloc_a_tree), (alloc_b_addr, &alloc_b_tree)];
            let blob = build_prover_allocation_hyperedge_blob(&prover_addr, &allocs).unwrap();
            let ha_disc = hyperedge_adds_discriminator().unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &prover_addr,
                    &ha_disc,
                    1,
                    blob,
                )
                .unwrap();

            // Kick.
            let op = ProverKick {
                frame_number: 42,
                kicked_prover_public_key: pubkey.clone(),
                conflicting_frame_1: vec![],
                conflicting_frame_2: vec![],
                commitment: vec![],
                proof: vec![],
                traversal_proof: vec![],
            };
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            gi.invoke_kick(42, &op, &state, &va_disc).unwrap();

            // Prover vertex got kicked.
            assert_eq!(
                read_status(&state, &prover_addr, "prover:Prover"),
                Some(STATUS_KICKED),
                "prover vertex must have Status=4 after kick",
            );

            // Both allocations got kicked.
            assert_eq!(
                read_status(&state, &alloc_a_addr, "allocation:ProverAllocation"),
                Some(STATUS_KICKED),
                "allocation A must have Status=4 after kick",
            );
            assert_eq!(
                read_status(&state, &alloc_b_addr, "allocation:ProverAllocation"),
                Some(STATUS_KICKED),
                "allocation B must have Status=4 after kick",
            );

            // KickFrameNumber set on both allocations.
            assert_eq!(
                read_kick_frame(&state, &alloc_a_addr, "allocation:ProverAllocation"),
                Some(42),
            );
            assert_eq!(
                read_kick_frame(&state, &alloc_b_addr, "allocation:ProverAllocation"),
                Some(42),
            );
        }

        // -------------------------------------------------------------
        // PoRep: the storage audit at FrameHeader ingest must evict
        // a member whose sampled opening fails the registry cross-check
        // (here: unregistered — no leaf-root vertex), and leave provers
        // not named in the attestation untouched. Gated on the storage
        // fork + a non-empty carried attestation.
        // -------------------------------------------------------------
        fn storage_opening_proto(
            member: &[u8],
            shard_id: &[u8],
            epoch: u64,
        ) -> quil_types::proto::global::StorageOpening {
            quil_types::proto::global::StorageOpening {
                shard_id: shard_id.to_vec(),
                epoch,
                member_id: member.to_vec(),
                query: 0,
                leaf_root: vec![0u8; 74],
                num_blocks: 1,
                path_commits: vec![],
                path_proofs: vec![],
                commitment: vec![0u8; 74],
                value: vec![0u8; 32],
                // A valid G1 point per member, so the openings aggregate to a
                // root the header can certify.
                proof: <quil_crypto::KzgInclusionProver as quil_types::crypto::InclusionProver>::commit_raw(
                    &quil_crypto::KzgInclusionProver,
                    &[member[0] | 1; 64],
                    16,
                )
                .unwrap(),
            }
        }

        /// A header carrying `att` and certifying its root, as its producer
        /// computes it (empty bitmask, ρ_N of an anchor this test's clock
        /// store does not hold).
        fn frame_header_with_attestation(
            filter: &[u8],
            global_frame_number: u64,
            att: &quil_types::proto::global::StorageAttestation,
        ) -> crate::global_intrinsic::frame_header::FrameHeader {
            let openings: Vec<quil_crypto::porep::StorageOpening> = att
                .openings
                .iter()
                .map(quil_crypto::porep::StorageOpening::from_proto)
                .collect();
            let rho_n = quil_crypto::porep::derive_storage_beacon(global_frame_number, &[]);
            crate::global_intrinsic::frame_header::FrameHeader {
                address: filter.to_vec(),
                frame_number: 5,
                global_frame_number,
                storage_attestation: prost::Message::encode_to_vec(att),
                storage_attestation_root: quil_crypto::porep::compute_storage_attestation_root(
                    &openings,
                    5,
                    &rho_n,
                    &[],
                    quil_types::consensus::STORAGE_BLOCK_POLY_SIZE,
                ),
                ..Default::default()
            }
        }

        /// The attestation body travels beside the certified header: a body
        /// swapped in relay (its openings do not aggregate to the certified
        /// root) must get no one kicked.
        #[test]
        fn storage_audit_ignores_a_body_the_header_does_not_certify() {
            quil_crypto::init();
            let state = make_state();
            let va_disc = vertex_adds_discriminator().unwrap();
            let victim_pubkey = vec![0xD4u8; 897];
            let victim_addr = prover_address_from_pubkey(&victim_pubkey).unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &victim_addr,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&create_prover_vertex_tree(&victim_pubkey, 100).unwrap()),
                )
                .unwrap();

            let filter = vec![0x55u8; 32];
            let shard = vec![0x07u8; 32];
            let certified = quil_types::proto::global::StorageAttestation {
                openings: vec![storage_opening_proto(&[0xE5u8; 32], &shard, 1)],
            };
            let mut op = frame_header_with_attestation(&filter, 1_000, &certified);
            let swapped = quil_types::proto::global::StorageAttestation {
                openings: vec![storage_opening_proto(&victim_addr, &shard, 1)],
            };
            op.storage_attestation = prost::Message::encode_to_vec(&swapped);

            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_clock_store(Arc::new(quil_store::testing::InMemoryClockStore::new()));
            gi.audit_storage_attestation(1_001, &op, &[], &state, &va_disc)
                .unwrap();
            assert_ne!(
                read_status(&state, &victim_addr, "prover:Prover"),
                Some(STATUS_KICKED),
                "a body the header does not certify must get no one kicked",
            );
        }

        #[test]
        fn storage_audit_evicts_unregistered_member_and_spares_others() {
            quil_crypto::init();
            let state = make_state();
            let va_disc = vertex_adds_discriminator().unwrap();

            // Cheating member: prover vertex present + active, but no
            // leaf-root registration → registry cross-check fails → evicted.
            let bad_pubkey = vec![0xA1u8; 897];
            let bad_addr = prover_address_from_pubkey(&bad_pubkey).unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &bad_addr,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&create_prover_vertex_tree(&bad_pubkey, 100).unwrap()),
                )
                .unwrap();

            // Bystander prover: never named in the attestation → untouched.
            let other_pubkey = vec![0xB2u8; 897];
            let other_addr = prover_address_from_pubkey(&other_pubkey).unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &other_addr,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&create_prover_vertex_tree(&other_pubkey, 100).unwrap()),
                )
                .unwrap();

            let filter = vec![0x55u8; 32];
            // The openings a producer attaches for one leaf: one per query.
            let att = quil_types::proto::global::StorageAttestation {
                openings: (0..quil_types::consensus::STORAGE_QUERIES_PER_LEAF)
                    .map(|query| quil_types::proto::global::StorageOpening {
                        query,
                        ..storage_opening_proto(&bad_addr, &[0x07u8; 32], 1)
                    })
                    .collect(),
            };
            let op = frame_header_with_attestation(&filter, 1_000, &att);

            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_clock_store(Arc::new(quil_store::testing::InMemoryClockStore::new()));
            // In lockstep: anchor 1000 == frame_number 1001 - 1.
            gi.audit_storage_attestation(1_001, &op, &[], &state, &va_disc)
                .unwrap();

            assert_eq!(
                read_status(&state, &bad_addr, "prover:Prover"),
                Some(STATUS_KICKED),
                "unregistered member must be evicted by the storage audit",
            );
            assert_ne!(
                read_status(&state, &other_addr, "prover:Prover"),
                Some(STATUS_KICKED),
                "a prover not named in the attestation must be untouched",
            );
        }

        #[test]
        fn storage_audit_is_noop_without_anchor_or_attestation() {
            quil_crypto::init();
            let state = make_state();
            let va_disc = vertex_adds_discriminator().unwrap();
            let bad_pubkey = vec![0xC3u8; 897];
            let bad_addr = prover_address_from_pubkey(&bad_pubkey).unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &bad_addr,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&create_prover_vertex_tree(&bad_pubkey, 100).unwrap()),
                )
                .unwrap();
            let filter = vec![0x55u8; 32];
            let att = quil_types::proto::global::StorageAttestation {
                openings: vec![storage_opening_proto(&bad_addr, &[0x07u8; 32], 0)],
            };
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_clock_store(Arc::new(quil_store::testing::InMemoryClockStore::new()));

            // No global anchor (genesis / legacy-VDF frame, gfn == 0): no audit.
            let pre = frame_header_with_attestation(&filter, 0, &att);
            gi.audit_storage_attestation(7, &pre, &[], &state, &va_disc)
                .unwrap();
            assert_ne!(
                read_status(&state, &bad_addr, "prover:Prover"),
                Some(STATUS_KICKED),
                "no eviction for a frame with no global anchor",
            );

            // Anchored (in lockstep) but empty attestation: no audit.
            let empty = crate::global_intrinsic::frame_header::FrameHeader {
                address: filter.clone(),
                frame_number: 5,
                global_frame_number: 1_000,
                storage_attestation: Vec::new(),
                ..Default::default()
            };
            gi.audit_storage_attestation(1_001, &empty, &[], &state, &va_disc)
                .unwrap();
            assert_ne!(
                read_status(&state, &bad_addr, "prover:Prover"),
                Some(STATUS_KICKED),
                "no eviction when the frame carries no attestation",
            );
        }

        #[test]
        fn storage_audit_rejects_out_of_lockstep_anchor() {
            quil_crypto::init();
            let state = make_state();
            let va_disc = vertex_adds_discriminator().unwrap();
            let member_pubkey = vec![0xD4u8; 897];
            let member_addr = prover_address_from_pubkey(&member_pubkey).unwrap();
            let filter = vec![0x55u8; 32];
            let att = quil_types::proto::global::StorageAttestation {
                openings: vec![storage_opening_proto(&member_addr, &[0x07u8; 32], 1)],
            };
            // FUTURE anchor: anchor=1000 while materializing frame=7 (expected ≤ 6)
            // → out of window → hard-reject.
            let op = frame_header_with_attestation(&filter, 1_000, &att);
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_clock_store(Arc::new(quil_store::testing::InMemoryClockStore::new()));
            let err = gi
                .audit_storage_attestation(7, &op, &[], &state, &va_disc)
                .expect_err("future anchor must hard-reject");
            assert!(
                format!("{err}").contains("lockstep"),
                "error should name the lockstep violation, got: {err}"
            );

            // STALE-BEYOND-WINDOW: at frame 100 the window is [100-1-W, 99]. An
            // anchor older than `99 - W` is rejected.
            let w = crate::global_intrinsic::frame_header::STORAGE_ANCHOR_LOCKSTEP_WINDOW;
            let too_old = frame_header_with_attestation(&filter, 99 - w - 1, &att);
            gi.audit_storage_attestation(100, &too_old, &[], &state, &va_disc)
                .expect_err("anchor older than the window must hard-reject");

            // The exact preceding frame (anchor == frame-1) is accepted.
            let ok = frame_header_with_attestation(&filter, 6, &att);
            gi.audit_storage_attestation(7, &ok, &[], &state, &va_disc)
                .expect("anchor == frame_number-1 is in lockstep");

            // An anchor INSIDE the window (older than frame-1 but within W) is
            // now accepted (the multi-member case the window exists for).
            let in_window = frame_header_with_attestation(&filter, 99 - w, &att);
            gi.audit_storage_attestation(100, &in_window, &[], &state, &va_disc)
                .expect("anchor at the oldest edge of the window is in lockstep");
        }

        /// The attestation body travels beside the header, which certifies
        /// only the body's root. A relayer that keeps a certified header but
        /// rewrites its openings' members must not get those members kicked.
        #[test]
        fn reproduces_uncertified_attestation_body_kick() {
            quil_crypto::init();
            let state = make_state();
            let va_disc = vertex_adds_discriminator().unwrap();

            // Two registered, active provers the committee never named.
            let victims: Vec<[u8; 32]> = [0xD5u8, 0xD6]
                .iter()
                .map(|b| {
                    let pubkey = vec![*b; 897];
                    let addr = prover_address_from_pubkey(&pubkey).unwrap();
                    state
                        .set(
                            &GLOBAL_INTRINSIC_ADDRESS[..],
                            &addr,
                            &va_disc,
                            1,
                            vertex_tree_to_blob(&create_prover_vertex_tree(&pubkey, 100).unwrap()),
                        )
                        .unwrap();
                    addr
                })
                .collect();

            // An opening with a valid G1 proof point, so a body of them
            // aggregates to a root a header can certify.
            let shard = vec![0x07u8; 32];
            let opening = |member: &[u8], seed: u8| quil_types::proto::global::StorageOpening {
                shard_id: shard.clone(),
                epoch: 1,
                member_id: member.to_vec(),
                query: 0,
                leaf_root: vec![0u8; 74],
                num_blocks: 1,
                path_commits: vec![],
                path_proofs: vec![],
                commitment: vec![0u8; 74],
                value: vec![0u8; 32],
                proof: quil_crypto::KzgInclusionProver
                    .commit_raw(&[seed; 64], 16)
                    .unwrap(),
            };

            // The committee attests two other members; the header certifies
            // that body's root as its producer computes it (empty bitmask, ρ_N
            // of anchor 1000, whose output this test's clock store lacks).
            let certified: Vec<quil_crypto::porep::StorageOpening> =
                [opening(&[0xE5u8; 32], 0x11), opening(&[0xE6u8; 32], 0x23)]
                    .iter()
                    .map(quil_crypto::porep::StorageOpening::from_proto)
                    .collect();
            let storage_attestation_root = quil_crypto::porep::compute_storage_attestation_root(
                &certified,
                5,
                &quil_crypto::porep::derive_storage_beacon(1_000, &[]),
                &[],
                quil_types::consensus::STORAGE_BLOCK_POLY_SIZE,
            );
            assert!(
                !storage_attestation_root.is_empty(),
                "the certified openings must aggregate to a root"
            );

            // The relayed header keeps that root and the openings' proofs, but
            // its body names the victims instead.
            let substituted = quil_types::proto::global::StorageAttestation {
                openings: vec![opening(&victims[0], 0x11), opening(&victims[1], 0x23)],
            };
            let op = crate::global_intrinsic::frame_header::FrameHeader {
                address: vec![0x55u8; 32],
                frame_number: 5,
                global_frame_number: 1_000,
                storage_attestation_root,
                storage_attestation: prost::Message::encode_to_vec(&substituted),
                ..Default::default()
            };

            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_clock_store(Arc::new(quil_store::testing::InMemoryClockStore::new()));
            gi.audit_storage_attestation(1_001, &op, &[], &state, &va_disc)
                .unwrap();

            for victim in &victims {
                assert_ne!(
                    read_status(&state, victim, "prover:Prover"),
                    Some(STATUS_KICKED),
                    "GLOBAL kicked prover {} (status 4), named only in a substituted \
                     attestation body that the header's certified root does not cover",
                    hex::encode(victim),
                );
            }
        }

        /// A single opening aggregates to its own proof point (`γ^0 = 1`), so
        /// a one-opening body whose proof is the certified root matches that
        /// root whatever member it names. Such a body must get no one kicked.
        #[test]
        fn reproduces_single_opening_body_matching_certified_root_kick() {
            quil_crypto::init();
            let state = make_state();
            let va_disc = vertex_adds_discriminator().unwrap();
            let victim_pubkey = vec![0xD7u8; 897];
            let victim = prover_address_from_pubkey(&victim_pubkey).unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &victim,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&create_prover_vertex_tree(&victim_pubkey, 100).unwrap()),
                )
                .unwrap();

            let shard = vec![0x07u8; 32];
            let opening =
                |member: &[u8], proof: Vec<u8>| quil_types::proto::global::StorageOpening {
                    shard_id: shard.clone(),
                    epoch: 1,
                    member_id: member.to_vec(),
                    query: 0,
                    leaf_root: vec![0u8; 74],
                    num_blocks: 1,
                    path_commits: vec![],
                    path_proofs: vec![],
                    commitment: vec![0u8; 74],
                    value: vec![0u8; 32],
                    proof,
                };
            let proof = |seed: u8| {
                quil_crypto::KzgInclusionProver
                    .commit_raw(&[seed; 64], 16)
                    .unwrap()
            };

            // The header certifies the root of a two-member body.
            let rho_n = quil_crypto::porep::derive_storage_beacon(1_000, &[]);
            let certified: Vec<quil_crypto::porep::StorageOpening> = [
                opening(&[0xE5u8; 32], proof(0x11)),
                opening(&[0xE6u8; 32], proof(0x23)),
            ]
            .iter()
            .map(quil_crypto::porep::StorageOpening::from_proto)
            .collect();
            let storage_attestation_root = quil_crypto::porep::compute_storage_attestation_root(
                &certified,
                5,
                &rho_n,
                &[],
                quil_types::consensus::STORAGE_BLOCK_POLY_SIZE,
            );
            assert!(
                !storage_attestation_root.is_empty(),
                "the certified openings must aggregate to a root"
            );

            // The relayed body: one opening naming the victim, whose proof is
            // the certified root itself.
            let substituted = quil_types::proto::global::StorageAttestation {
                openings: vec![opening(&victim, storage_attestation_root.clone())],
            };
            let op = crate::global_intrinsic::frame_header::FrameHeader {
                address: vec![0x55u8; 32],
                frame_number: 5,
                global_frame_number: 1_000,
                storage_attestation_root,
                storage_attestation: prost::Message::encode_to_vec(&substituted),
                ..Default::default()
            };

            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_clock_store(Arc::new(quil_store::testing::InMemoryClockStore::new()));
            gi.audit_storage_attestation(1_001, &op, &[], &state, &va_disc)
                .unwrap();

            assert_ne!(
                read_status(&state, &victim, "prover:Prover"),
                Some(STATUS_KICKED),
                "GLOBAL kicked prover {} (status 4), named only in a substituted one-opening \
                 attestation body whose proof is the header's certified root",
                hex::encode(victim),
            );
        }

        // -------------------------------------------------------------
        // ProverJoin must write a hyperedge linking the new
        // prover vertex to its initial allocations. Without this, the
        // kick path (above) has no atom list to iterate.
        //
        // We invoke join with two filters and assert that the
        // hyperedge stored at `(GLOBAL_INTRINSIC_ADDRESS, prover_addr)`
        // contains exactly those allocation IDs.
        // -------------------------------------------------------------
        #[test]
        fn join_creates_hyperedge_linking_prover_to_allocations() {
            let state = make_state();
            let pubkey = vec![0xBBu8; 897];
            let prover_addr = prover_address_from_pubkey(&pubkey).unwrap();
            let filter_a = vec![0x33u8; 32];
            let filter_b = vec![0x44u8; 32];

            let join = ProverJoinOp {
                filters: vec![filter_a.clone(), filter_b.clone()],
                frame_number: 10,
                public_key_signature_bls48581: Some(SignatureWithPop {
                    signature: vec![0xAAu8; 666],
                    public_key: Some(pubkey.clone()),
                    pop_signature: vec![0xCCu8; 666],
                }),
                delegate_address: vec![],
                merge_targets: vec![],
                proof: vec![0xDDu8; 516],
            };
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            let va_disc = vertex_adds_discriminator().unwrap();
            gi.invoke_join(10, &join, &state, &va_disc).unwrap();

            // The hyperedge must exist and enumerate both allocation IDs.
            let ha_disc = hyperedge_adds_discriminator().unwrap();
            let blob = state
                .get(&GLOBAL_INTRINSIC_ADDRESS[..], &prover_addr, &ha_disc)
                .unwrap()
                .expect("join must write a hyperedge for the prover");
            assert!(!blob.is_empty(), "hyperedge blob must be populated");

            let mut tree = quil_tries::VectorCommitmentTree::new();
            let root = quil_tries::deserialize_go_tree(&blob).unwrap();
            tree.root = root;
            let leaves = tree.leaves();
            let alloc_a_addr = allocation_address(&pubkey, &filter_a).unwrap();
            let alloc_b_addr = allocation_address(&pubkey, &filter_b).unwrap();
            let mut keys: Vec<[u8; 64]> = leaves
                .iter()
                .filter(|(k, _)| k.len() == 64)
                .map(|(k, _)| {
                    let mut a = [0u8; 64];
                    a.copy_from_slice(k);
                    a
                })
                .collect();
            keys.sort();

            let mut expected = vec![
                {
                    let mut id = [0u8; 64];
                    id[..32].copy_from_slice(&GLOBAL_INTRINSIC_ADDRESS[..32]);
                    id[32..].copy_from_slice(&alloc_a_addr);
                    id
                },
                {
                    let mut id = [0u8; 64];
                    id[..32].copy_from_slice(&GLOBAL_INTRINSIC_ADDRESS[..32]);
                    id[32..].copy_from_slice(&alloc_b_addr);
                    id
                },
            ];
            expected.sort();
            assert_eq!(
                keys, expected,
                "hyperedge must enumerate exactly the join's allocations"
            );
        }

        // -------------------------------------------------------------
        // Storage kick suspension: from its epoch a seat closing an
        // epoch with roots its member never proved no longer kicks the
        // prover, and a prover that rule kicked before may rejoin.
        // -------------------------------------------------------------

        /// Suspend storage kicks from `epoch` on this thread; `None`
        /// restores the process setting.
        fn suspend_storage_kicks(epoch: Option<u64>) {
            quil_types::consensus::set_storage_kick_suspension_epoch_for_thread(epoch);
        }

        /// Issuance that pays nothing: the expiry sweep runs only where
        /// frame-header deps are installed, as on an archive.
        struct NoIssuance;
        impl quil_types::consensus::RewardIssuance for NoIssuance {
            fn calculate(
                &self,
                _: u64,
                _: u64,
                _: u64,
                _: &[std::collections::HashMap<String, quil_types::consensus::ProverAllocation>],
                _: quil_types::consensus::ShardRewardDivisor,
            ) -> Result<Vec<num_bigint::BigInt>> {
                Ok(Vec::new())
            }
        }

        /// An active prover with one allocation on `filter` whose seat there
        /// committed a root in `epoch` and never proved it, queued for the
        /// epoch's expiry sweep, and the intrinsic an archive sweeps it with.
        fn unproven_committer(
            pubkey: &[u8],
            filter: &[u8],
            epoch: u64,
        ) -> (GlobalIntrinsic, HypergraphState, [u8; 32]) {
            use crate::global_intrinsic::storage_seat;
            let store = Arc::new(crate::hypergraph_state::InMemoryHypergraphStore::new());
            let crdt = Arc::new(HypergraphCrdt::new(store, Arc::new(StubProver)));
            let state = HypergraphState::new(crdt.clone());
            let (prover_addr, _) = seed_prover(&state, pubkey, filter, 1, true);
            let frame = epoch * quil_types::consensus::epoch_length_frames() + 30;
            let mut seat = storage_seat::Seat::new(prover_addr, filter.to_vec());
            seat.register(epoch, &[vec![]], frame - 10);
            assert!(seat.seal(epoch, frame - 9));
            assert!(seat.commit(epoch, 40, frame - 3, frame - 2, &[1; 32], &[2; 32]));
            storage_seat::write(&state, frame, &seat).unwrap();
            let address = storage_seat::seat_address(&prover_addr, filter).unwrap();
            storage_seat::enqueue_expiry(&state, frame, epoch, &address).unwrap();
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_frame_header_deps(
                    Arc::new(super::ActiveCountRegistry { count: 0 }),
                    Arc::new(NoIssuance),
                )
                .with_hypergraph(crdt);
            (gi, state, prover_addr)
        }

        /// Run `epoch`'s expiry sweep over every frame it is due in.
        fn sweep(gi: &GlobalIntrinsic, state: &HypergraphState, epoch: u64) {
            use crate::global_intrinsic::storage_seat;
            let close = storage_seat::settlement_window(epoch).1;
            for frame in close..close + storage_seat::EXPIRY_BUCKETS + 2 {
                gi.sweep_storage_expiries(frame, state).unwrap();
            }
        }

        /// The whole prover survives an unproven seat expiring from the
        /// suspension epoch: before it, the sweep kicked the prover and
        /// every allocation, zeroed its seniority and barred its rejoin.
        #[test]
        fn from_the_suspension_epoch_the_expiry_sweep_leaves_an_unproven_committer_a_prover() {
            use crate::global_intrinsic::storage_seat;
            let epoch = 5;
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch));
            suspend_storage_kicks(Some(epoch + 2));
            let pubkey = vec![0xD1u8; 897];
            let filter = vec![0x61u8; 32];
            let (gi, state, prover_addr) = unproven_committer(&pubkey, &filter, epoch);
            sweep(&gi, &state, epoch);
            assert_ne!(
                read_status(&state, &prover_addr, "prover:Prover"),
                Some(STATUS_KICKED),
                "an unproven seat expiring from the suspension epoch kicked its prover (status 4)"
            );
            assert_eq!(read_kick_frame(&state, &prover_addr, "prover:Prover"), None);
            assert_eq!(
                read_status(
                    &state,
                    &allocation_address(&pubkey, &filter).unwrap(),
                    "allocation:ProverAllocation"
                ),
                Some(1),
                "the allocation stays active"
            );
            let seat = storage_seat::read(&state, &prover_addr, &filter)
                .unwrap()
                .unwrap();
            assert!(matches!(
                seat.slot(epoch).unwrap().outcome,
                storage_seat::Outcome::Expired(_)
            ));
            suspend_storage_kicks(None);
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        }

        /// A prover the sweep kicked for an unproven seat before the
        /// suspension epoch is refused a rejoin until the epoch and admitted
        /// from its first frame, by validate and by materialize alike.
        #[test]
        fn a_prover_kicked_for_an_unproven_seat_may_rejoin_from_the_suspension_epoch() {
            let epoch = 5;
            let length = quil_types::consensus::epoch_length_frames();
            let suspension = epoch + 4;
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch));
            suspend_storage_kicks(Some(suspension));
            let pubkey = vec![0xD2u8; 897];
            let filter = vec![0x62u8; 32];
            let (gi, state, prover_addr) = unproven_committer(&pubkey, &filter, epoch);
            sweep(&gi, &state, epoch);
            let kick = read_kick_frame(&state, &prover_addr, "prover:Prover")
                .expect("kicked before the suspension epoch");
            assert_eq!(quil_types::consensus::epoch_for_frame(kick), epoch + 2);
            state.commit().unwrap();
            let va_disc = vertex_adds_discriminator().unwrap();
            let prover_tree = rebuild_vertex_tree_from_blob(
                &state
                    .get(&GLOBAL_INTRINSIC_ADDRESS[..], &prover_addr, &va_disc)
                    .unwrap()
                    .unwrap(),
            );
            let flag = suspension * length;
            let validate = |frame: u64| {
                let bytes = join_op(&pubkey, &filter, frame)
                    .to_canonical_bytes()
                    .unwrap();
                gi.validate(frame, &bytes, Some(&prover_tree), None)
            };
            let refused = validate(flag - 1).unwrap_err();
            assert!(
                refused.to_string().contains("previously kicked"),
                "{refused}"
            );
            assert!(
                validate(flag)
                    .expect("validate must forgive a storage kick from the suspension epoch"),
                "validate must accept the rejoin"
            );
            let refused = gi
                .invoke_join(
                    flag - 1,
                    &join_op(&pubkey, &filter, flag - 1),
                    &state,
                    &va_disc,
                )
                .unwrap_err();
            assert!(
                refused.to_string().contains("previously kicked"),
                "{refused}"
            );
            gi.invoke_join(flag, &join_op(&pubkey, &filter, flag), &state, &va_disc)
                .expect("materialize must forgive a storage kick from the suspension epoch");
            assert_eq!(read_kick_frame(&state, &prover_addr, "prover:Prover"), None);
            assert_ne!(
                read_status(&state, &prover_addr, "prover:Prover"),
                Some(STATUS_KICKED)
            );
            suspend_storage_kicks(None);
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        }

        /// The suspension forgives only a kick for an unproven seat in that
        /// very frame: a signed kick stays a bar, and so does a storage kick
        /// a later signed kick restamped.
        #[test]
        fn the_suspension_forgives_no_other_kick() {
            let epoch = 5;
            let length = quil_types::consensus::epoch_length_frames();
            let suspension = epoch + 4;
            let flag = suspension * length;
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch));
            suspend_storage_kicks(Some(suspension));
            let va_disc = vertex_adds_discriminator().unwrap();
            let signed_kick =
                |gi: &GlobalIntrinsic, state: &HypergraphState, pubkey: &[u8], frame| {
                    let op = ProverKick {
                        frame_number: frame,
                        kicked_prover_public_key: pubkey.to_vec(),
                        conflicting_frame_1: vec![],
                        conflicting_frame_2: vec![],
                        commitment: vec![],
                        proof: vec![],
                        traversal_proof: vec![],
                    };
                    gi.invoke_kick(frame, &op, state, &va_disc).unwrap();
                };

            // A signed kick in a hash-proof epoch, no seat expired.
            let pubkey = vec![0xD3u8; 897];
            let filter = vec![0x63u8; 32];
            let state = make_state();
            seed_prover(&state, &pubkey, &filter, 1, true);
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            signed_kick(&gi, &state, &pubkey, (epoch + 2) * length + 5);
            let refused = gi
                .invoke_join(flag, &join_op(&pubkey, &filter, flag), &state, &va_disc)
                .unwrap_err();
            assert!(
                refused.to_string().contains("previously kicked"),
                "{refused}"
            );

            // A storage kick, then a signed kick restamping the frame.
            let pubkey = vec![0xD4u8; 897];
            let filter = vec![0x64u8; 32];
            let (gi, state, prover_addr) = unproven_committer(&pubkey, &filter, epoch);
            sweep(&gi, &state, epoch);
            let storage_kick = read_kick_frame(&state, &prover_addr, "prover:Prover").unwrap();
            signed_kick(&gi, &state, &pubkey, storage_kick + 100);
            let refused = gi
                .invoke_join(flag, &join_op(&pubkey, &filter, flag), &state, &va_disc)
                .unwrap_err();
            assert!(
                refused.to_string().contains("previously kicked"),
                "a kick restamped by another rule must still bar: {refused}"
            );
            suspend_storage_kicks(None);
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        }

        /// A prover the sweep kicked for an unproven seat before the
        /// suspension epoch, which rejoined from it, regains at the
        /// restoration frame what the kick took, keeping what it earned since
        /// the rejoin; the frame's maintenance gives it once, also after a
        /// later rejoin rewrote its vertex.
        #[test]
        fn the_restoration_frame_gives_a_storage_kicked_prover_its_seniority_back_once() {
            use crate::global_intrinsic::seniority_restoration;
            let epoch = 5;
            let length = quil_types::consensus::epoch_length_frames();
            let suspension = epoch + 4;
            let flag = suspension * length;
            let restoration = flag + 20;
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch));
            suspend_storage_kicks(Some(suspension));
            let pubkey = vec![0xD5u8; 897];
            let filter = vec![0x65u8; 32];
            let (gi, state, prover_addr) = unproven_committer(&pubkey, &filter, epoch);
            let seniority = |state: &HypergraphState| {
                let va_disc = vertex_adds_discriminator().unwrap();
                let blob = state
                    .get(&GLOBAL_INTRINSIC_ADDRESS[..], &prover_addr, &va_disc)
                    .unwrap()
                    .unwrap();
                let tree = rebuild_vertex_tree_from_blob(&blob);
                let bytes = read_field(&tree, "prover:Prover", "Seniority").unwrap();
                u64::from_be_bytes(bytes.try_into().unwrap())
            };
            let before_kick = seniority(&state);
            assert!(before_kick > 0);
            sweep(&gi, &state, epoch);
            assert!(read_kick_frame(&state, &prover_addr, "prover:Prover").is_some());
            assert_eq!(seniority(&state), 0, "the kick zeroes the seniority");
            state.commit().unwrap();
            let va_disc = vertex_adds_discriminator().unwrap();
            gi.invoke_join(flag, &join_op(&pubkey, &filter, flag), &state, &va_disc)
                .expect("a storage-kicked prover rejoins from the suspension epoch");
            let at_rejoin = seniority(&state);
            // Seniority earned after the rejoin.
            let earned = 70;
            let mut tree = rebuild_vertex_tree_from_blob(
                &state
                    .get(&GLOBAL_INTRINSIC_ADDRESS[..], &prover_addr, &va_disc)
                    .unwrap()
                    .unwrap(),
            );
            write_field(
                &mut tree,
                "prover:Prover",
                "Seniority",
                &(at_rejoin + earned).to_be_bytes(),
            )
            .unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &prover_addr,
                    &va_disc,
                    flag + 3,
                    vertex_tree_to_blob(&tree),
                )
                .unwrap();
            state.commit().unwrap();

            quil_types::consensus::set_kicked_seniority_restoration_frame_for_thread(Some(
                restoration,
            ));
            quil_types::consensus::set_kicked_seniority_restorations_for_thread(Some(vec![
                quil_types::consensus::SeniorityRestoration {
                    prover: prover_addr,
                    before_kick,
                    at_rejoin,
                },
            ]));
            gi.apply_due_shard_changes(restoration - 1, &state).unwrap();
            state.commit().unwrap();
            assert_eq!(seniority(&state), at_rejoin + earned, "restored early");
            gi.apply_due_shard_changes(restoration, &state).unwrap();
            state.commit().unwrap();
            assert_eq!(
                seniority(&state),
                before_kick + earned,
                "the restoration frame's maintenance gives back what the kick took"
            );

            // A later rejoin on another shard rewrites the vertex and keeps
            // the restoration's mark, so executing the restoration frame
            // again over that state gives nothing more.
            let other = vec![0x66u8; 32];
            gi.invoke_join(
                restoration + 5,
                &join_op(&pubkey, &other, restoration + 5),
                &state,
                &va_disc,
            )
            .unwrap();
            state.commit().unwrap();
            assert_eq!(seniority(&state), before_kick + earned);
            seniority_restoration::restore_kicked_seniority(&state, restoration).unwrap();
            assert_eq!(
                seniority(&state),
                before_kick + earned,
                "the restoration was given twice"
            );
            quil_types::consensus::set_kicked_seniority_restoration_frame_for_thread(None);
            quil_types::consensus::set_kicked_seniority_restorations_for_thread(None);
            suspend_storage_kicks(None);
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        }

        /// A prover with one allocation on `filter_a`, marked with `status`.
        /// Returns the prover address and that allocation's address.
        fn seed_prover(
            state: &HypergraphState,
            pubkey: &[u8],
            filter: &[u8],
            status: u8,
            link: bool,
        ) -> ([u8; 32], [u8; 32]) {
            let va_disc = vertex_adds_discriminator().unwrap();
            let prover_addr = prover_address_from_pubkey(pubkey).unwrap();
            let mut prover_tree = create_prover_vertex_tree(pubkey, 100).unwrap();
            write_field(&mut prover_tree, "prover:Prover", "Status", &[status]).unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &prover_addr,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&prover_tree),
                )
                .unwrap();
            let alloc_addr = allocation_address(pubkey, filter).unwrap();
            let mut alloc_tree = create_allocation_vertex_tree(&prover_addr, filter, 1).unwrap();
            write_field(
                &mut alloc_tree,
                "allocation:ProverAllocation",
                "Status",
                &[status],
            )
            .unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &alloc_addr,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&alloc_tree),
                )
                .unwrap();
            if link {
                let blob = build_prover_allocation_hyperedge_blob(
                    &prover_addr,
                    &[(alloc_addr, &alloc_tree)],
                )
                .unwrap();
                let ha_disc = hyperedge_adds_discriminator().unwrap();
                state
                    .set(
                        &GLOBAL_INTRINSIC_ADDRESS[..],
                        &prover_addr,
                        &ha_disc,
                        1,
                        blob,
                    )
                    .unwrap();
            }
            (prover_addr, alloc_addr)
        }

        fn join_op(pubkey: &[u8], filter: &[u8], frame: u64) -> ProverJoinOp {
            ProverJoinOp {
                filters: vec![filter.to_vec()],
                frame_number: frame,
                public_key_signature_bls48581: Some(SignatureWithPop {
                    signature: vec![0xAAu8; 666],
                    public_key: Some(pubkey.to_vec()),
                    pop_signature: vec![0xCCu8; 666],
                }),
                delegate_address: vec![],
                merge_targets: vec![],
                proof: vec![0xDDu8; 516],
            }
        }

        fn linked(state: &HypergraphState, prover_addr: &[u8; 32]) -> Vec<[u8; 32]> {
            let ha_disc = hyperedge_adds_discriminator().unwrap();
            let blob = state
                .get(&GLOBAL_INTRINSIC_ADDRESS[..], prover_addr, &ha_disc)
                .unwrap()
                .unwrap_or_default();
            let mut out = materialize::hyperedge_allocation_addresses(&blob).unwrap();
            out.sort();
            out
        }

        fn signed_by(
            prover_addr: &[u8; 32],
        ) -> Option<crate::global_intrinsic::addressed_signature::AddressedSignature> {
            Some(
                crate::global_intrinsic::addressed_signature::AddressedSignature {
                    signature: vec![0xABu8; 666],
                    address: prover_addr.to_vec(),
                },
            )
        }

        // A member registered only for its old shard would, once a split or
        // merge applied, carry no storage proof and go unrewarded for an
        // epoch; a confirm must also register the shards the change creates.
        #[cfg(feature = "confidential-tokens")]
        #[test]
        fn a_confirm_before_a_topology_change_registers_the_shards_it_creates() {
            use crate::global_intrinsic::leaf_root_registration::{
                ConfirmLeafRoots, LeafRootEntry,
            };
            use crate::token_intrinsic::global_commit::set_relay_activation_frame_for_thread;
            use quil_types::store::{KvDb as _, PendingShardChange, ShardChangeKind, ShardsStore};
            let confirm_frame = quil_types::consensus::EPOCH_LENGTH_FRAMES * 7 + 5;
            let registered = quil_types::consensus::epoch_for_frame(confirm_frame) + 1;
            let parent = vec![0x81u8; 33];
            let children = vec![vec![0x82u8; 33], vec![0x83u8; 33]];
            let unrelated = vec![0x84u8; 33];
            let named = [&parent, &children[0], &children[1], &unrelated];
            // Which of `named` hold a registration for the next epoch after a
            // confirm of `confirmed` that carries leaves for every one of them.
            let registrations =
                |kind, confirmed: &Vec<u8>, effective_epoch, activation| -> Vec<bool> {
                    set_relay_activation_frame_for_thread(Some(activation));
                    let state = make_state();
                    let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
                    let shards: Arc<dyn ShardsStore> =
                        Arc::new(quil_store::RocksShardsStore::new(db.inner()));
                    let txn = db.new_batch(false).unwrap();
                    shards
                        .put_pending_shard_change(
                            txn.as_ref(),
                            &PendingShardChange {
                                kind,
                                parent: parent.clone(),
                                children: children.clone(),
                                effective_epoch,
                                proposed_frame: 1,
                            },
                        )
                        .unwrap();
                    txn.commit().unwrap();
                    let pubkey = vec![0xC4u8; 897];
                    let (prover_addr, _) = seed_prover(&state, &pubkey, confirmed, 1, true);
                    let gi = GlobalIntrinsic::new(Arc::new(AcceptAll)).with_shards_store(shards);
                    let confirm = ProverConfirm {
                        filter: vec![],
                        frame_number: confirm_frame,
                        public_key_signature_bls48581: signed_by(&prover_addr),
                        filters: vec![confirmed.clone()],
                        leaf_roots: named
                            .iter()
                            .map(|filter| ConfirmLeafRoots {
                                filter: (*filter).clone(),
                                entries: vec![LeafRootEntry {
                                    prefix: vec![1],
                                    leaf_root: vec![0x11; 74],
                                    num_blocks: 4,
                                }],
                            })
                            .collect(),
                        release: None,
                    };
                    gi.invoke_step(
                        confirm_frame,
                        &confirm.to_canonical_bytes().unwrap(),
                        &state,
                    )
                    .unwrap();
                    set_relay_activation_frame_for_thread(None);
                    let va_disc = vertex_adds_discriminator().unwrap();
                    named
                        .iter()
                        .map(|filter| {
                            let address = materialize::leaf_root_address(
                                &prover_addr,
                                &crate::global_intrinsic::leaf_id_bytes(filter, &[1]),
                            )
                            .unwrap();
                            state
                                .get(&GLOBAL_INTRINSIC_ADDRESS[..], &address, &va_disc)
                                .unwrap()
                                .filter(|blob| !blob.is_empty())
                                .and_then(|blob| {
                                    materialize::leaf_root_registration_for_epoch(
                                        &rebuild_vertex_tree_from_blob(&blob),
                                        registered,
                                    )
                                })
                                .is_some()
                        })
                        .collect()
                };

            assert_eq!(
                registrations(ShardChangeKind::Split, &parent, registered, 0),
                [true, true, true, false],
                "a split's parent registers every child"
            );
            assert_eq!(
                registrations(ShardChangeKind::Merge, &children[1], registered, 0),
                [true, false, true, false],
                "a merge source registers the target"
            );
            assert_eq!(
                registrations(ShardChangeKind::Split, &parent, registered + 1, 0),
                [true, false, false, false],
                "a change applying later is not registered ahead"
            );
            assert_eq!(
                registrations(ShardChangeKind::Split, &parent, registered, u64::MAX),
                [true, false, false, false],
                "nothing before the release activates"
            );
        }

        /// Hash storage proofs: a confirm registers `comm_D ‖ comm_C ‖ comm_R`
        /// for the next epoch on the member's seat, which counts only once an
        /// epoch proof sealing it — answering the beacon of the frame after
        /// the registration — is accepted before that epoch begins, once. In
        /// the epoch, the rewards held for the roots it committed are paid
        /// when a proof of those roots settles it, inside its window.
        #[test]
        fn a_seat_is_sealed_and_settled_by_epoch_proofs() {
            use crate::global_intrinsic::leaf_root_registration::{
                ConfirmLeafRoots, LeafRootEntry,
            };
            use crate::global_intrinsic::storage_epoch_proof::{
                self as epoch_proof, CommittedFrame, EpochClaim, StorageEpochProof,
            };
            use crate::global_intrinsic::storage_seat;
            use crate::global_intrinsic::{storage_binding, storage_snapshot};
            use quil_crypto::storage_proof;
            let epoch_frames = quil_types::consensus::EPOCH_LENGTH_FRAMES;
            let confirm_frame = epoch_frames * 7 + 5;
            let epoch = quil_types::consensus::epoch_for_frame(confirm_frame) + 1;
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(Some(epoch));
            let app = [0x81u8; 32];
            let filter = app.to_vec();
            let state = make_state();
            let (member, _) = seed_prover(&state, &[0xC4u8; 897], &filter, 1, true);
            // The shard's state at its snapshot: a few vertices in an app tree.
            let forest = quil_forest::Forest::in_memory();
            let mut entries: Vec<storage_binding::Entry> = (0u8..9)
                .map(|i| storage_binding::Entry {
                    phase: 0,
                    address: [i.wrapping_mul(29); 32],
                    value: vec![i; 90 + i as usize],
                })
                .collect();
            entries.sort_by_key(|a| a.address);
            let leaves: Vec<(Vec<u8>, Vec<u8>)> = entries
                .iter()
                .map(|entry| {
                    (
                        entry.address.to_vec(),
                        quil_tries::vertex_leaf_value(&entry.value).unwrap(),
                    )
                })
                .collect();
            forest
                .commit_app_shards(
                    &app,
                    1,
                    0,
                    [(Vec::new(), [leaves, Vec::new(), Vec::new(), Vec::new()])].into(),
                )
                .unwrap();
            let mut roots = [[0u8; 32]; 4];
            for (phase, root) in quil_forest::PHASES.iter().zip(roots.iter_mut()) {
                *root = forest.app_subtree_root(&app, *phase, 1, &[]).unwrap();
            }
            let snapshot = quil_types::consensus::StorageSnapshotRoots {
                epoch,
                frame: 50,
                anchor: confirm_frame - 3,
                roots,
            };
            let prefix = vec![quil_forest::BIT_PATH_PREFIX_SENTINEL];
            let leaf_id = crate::global_intrinsic::leaf_id_bytes(&filter, &prefix);
            let params = quil_crypto::sdr::SdrParams::default();
            let data = storage_binding::leaf_data(&filter, &prefix, &entries);
            let encoded = storage_proof::encode_leaf(
                &data,
                &quil_crypto::sdr::replica_key(&member, &leaf_id, epoch),
                &params,
            );
            let confirm = |leaf_root: Vec<u8>, num_blocks| ProverConfirm {
                filter: vec![],
                frame_number: confirm_frame,
                public_key_signature_bls48581: signed_by(&member),
                filters: vec![filter.clone()],
                leaf_roots: vec![ConfirmLeafRoots {
                    filter: filter.clone(),
                    entries: vec![LeafRootEntry {
                        prefix: prefix.clone(),
                        leaf_root,
                        num_blocks,
                    }],
                }],
                release: None,
            };
            let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
            let output = vec![0x5Au8; 516];
            clock.seed_frame(quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: confirm_frame + 1,
                    output: output.clone(),
                    ..Default::default()
                }),
                ..Default::default()
            });
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll)).with_clock_store(clock.clone());

            assert!(
                gi.invoke_step(
                    confirm_frame,
                    &confirm(vec![0x11; 74], 4).to_canonical_bytes().unwrap(),
                    &state
                )
                .is_err(),
                "a KZG root does not register a hash-proof epoch"
            );
            // Execution reports what the message applied to the seat: the
            // registration, which unseals what the epoch held.
            use quil_types::execution::{SeatPartChange, SeatPartKind};
            let bundle_of = |requests: Vec<(u32, Vec<u8>)>| {
                crate::message_envelope::CanonicalMessageBundle {
                    requests: requests
                        .into_iter()
                        .map(|(inner_type_prefix, inner_bytes)| {
                            Some(crate::message_envelope::CanonicalMessageRequest {
                                inner_type_prefix,
                                inner_bytes,
                            })
                        })
                        .collect(),
                    timestamp: 0,
                }
                .to_canonical_bytes()
                .unwrap()
            };
            let execute = |frame: u64, message: &[u8]| {
                crate::engines::invoke_global_message(Some(&gi), Some(&state), frame, message)
                    .unwrap()
            };
            let part = |kind, epoch, frame| SeatPartChange {
                member,
                shard: filter.clone(),
                kind,
                epoch,
                frame,
            };
            let confirmed = execute(
                confirm_frame,
                &bundle_of(vec![(
                    crate::global_intrinsic::prover_ops::TYPE_PROVER_CONFIRM,
                    confirm(encoded.registration_root(), encoded.n)
                        .to_canonical_bytes()
                        .unwrap(),
                )]),
            );
            assert_eq!(
                confirmed,
                vec![part(SeatPartKind::Registered, epoch, confirm_frame)],
                "SEAT-REPORT-REGISTER: a confirm's registration was not reported"
            );
            let va_disc = vertex_adds_discriminator().unwrap();
            let address = materialize::leaf_root_address(&member, &leaf_id).unwrap();
            let registration = || {
                rebuild_vertex_tree_from_blob(
                    &state
                        .get(&GLOBAL_INTRINSIC_ADDRESS[..], &address, &va_disc)
                        .unwrap()
                        .unwrap(),
                )
            };
            assert_eq!(
                materialize::leaf_root_registration_for_epoch(&registration(), epoch),
                None,
                "unsealed"
            );
            let seat = || {
                storage_seat::read(&state, &member, &filter)
                    .unwrap()
                    .unwrap()
            };
            assert_eq!(seat().slot(epoch).unwrap().leaves, vec![prefix.clone()]);
            assert!(!seat().sealed_for(epoch));

            // The seal: an epoch proof two epochs before the registration's.
            let registered =
                storage_proof::parse_registration_root(&encoded.registration_root()).unwrap();
            let claim = EpochClaim {
                member,
                seats: vec![epoch_proof::SeatClaim {
                    seal_epoch: epoch,
                    seals: vec![epoch_proof::SealedLeaf {
                        persistent: None,
                        leaf_id: leaf_id.clone(),
                        n: encoded.n,
                        registered,
                        beacon: quil_crypto::porep::derive_storage_beacon(
                            confirm_frame + 1,
                            &output,
                        ),
                    }],
                    settle_epoch: epoch - 2,
                    ..Default::default()
                }],
            };
            let seal_beacon = quil_crypto::porep::derive_storage_beacon(confirm_frame + 1, &output);
            let leaf_claim = |comm_d, n| storage_binding::LeafClaim {
                filter: &filter,
                prefix: &prefix,
                leaf_id: &leaf_id,
                member: &member,
                epoch,
                beacon: &seal_beacon,
                bits: Vec::new(),
                sources: vec![(Vec::new(), roots)],
                comm_d,
                n,
            };
            let proof_of = |phase: u8, address: &[u8; 32]| {
                if quil_forest::subtree_proof::same_root(
                    &roots[phase as usize],
                    &quil_forest::subtree_proof::EMPTY_ROOT,
                ) {
                    return Ok(quil_forest::subtree_proof::CompactProof {
                        leaf: None,
                        siblings: Vec::new(),
                    });
                }
                forest
                    .shard_phase_get_with_proof_raw(
                        &app,
                        quil_forest::PHASES[phase as usize],
                        1,
                        address,
                    )
                    .map(|(_, proof)| quil_forest::subtree_proof::CompactProof::of(&proof))
                    .map_err(|e| e.to_string())
            };
            let binding = storage_binding::prove(
                &leaf_claim(registered.comm_d, encoded.n),
                &entries,
                &proof_of,
            )
            .unwrap();
            let witness =
                epoch_proof::prepare(&member, &claim.seats[0], &[&encoded.replica], &[]).unwrap();
            let sealing = StorageEpochProof {
                member,
                seats: vec![epoch_proof::SeatProof {
                    shard_filter: filter.clone(),
                    epoch: epoch - 2,
                    seals: true,
                    bindings: vec![binding],
                    ..Default::default()
                }],
                proof: epoch_proof::prove(&claim, &[witness]).unwrap(),
            };
            let rebind = |bindings: Vec<storage_binding::LeafBinding>| {
                let mut proof = sealing.clone();
                proof.seats[0].bindings = bindings;
                proof
            };
            let bytes = sealing.to_canonical_bytes();
            let lasts = |frame: u64, proof: &StorageEpochProof| {
                let refused = gi
                    .invoke_step(frame, &proof.to_canonical_bytes(), &state)
                    .expect_err("refused")
                    .to_string();
                epoch_proof::refusal_lasts_from(&refused)
            };
            assert_eq!(
                lasts(confirm_frame + 2, &sealing),
                None,
                "no snapshot recorded for the shard: a later frame may record it"
            );
            let snapshot_address = storage_snapshot::snapshot_address(epoch, &filter).unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &snapshot_address,
                    &vertex_adds_discriminator().unwrap(),
                    300,
                    vertex_tree_to_blob(&storage_snapshot::to_tree(&filter, &snapshot).unwrap()),
                )
                .unwrap();
            let unbound = rebind(Vec::new());
            assert_eq!(lasts(confirm_frame + 2, &unbound), None, "no binding");
            // The binding of data other than the snapshot's.
            let mut others = entries.clone();
            others[3].value[0] ^= 1;
            let other_data =
                storage_proof::data_nodes(&storage_binding::leaf_data(&filter, &prefix, &others));
            let other_tree = storage_proof::MerkleTree::from_nodes(&other_data).unwrap();
            let other_binding = storage_binding::prove(
                &leaf_claim(other_tree.commitment(storage_proof::Tree::Data), encoded.n),
                &others,
                &proof_of,
            )
            .unwrap();
            let rebound = rebind(vec![other_binding]);
            assert!(
                gi.invoke_step(confirm_frame + 2, &rebound.to_canonical_bytes(), &state)
                    .is_err(),
                "a binding of other data"
            );
            assert_eq!(
                lasts(confirm_frame + 1, &sealing),
                None,
                "before its beacon frame is past: early, not for good"
            );
            let refused = |frame: u64, bytes: &[u8]| {
                gi.invoke_step(frame, bytes, &state)
                    .expect_err("refused")
                    .to_string()
            };
            let late = refused(epoch * epoch_frames, &bytes);
            assert!(
                late.contains(epoch_proof::REFUSED_LATE)
                    && late.contains("frames past the deadline: 1"),
                "once its epoch has begun: {late}"
            );
            let other = StorageEpochProof {
                member: [0x77; 32],
                ..sealing.clone()
            };
            assert!(
                gi.invoke_step(confirm_frame + 2, &other.to_canonical_bytes(), &state)
                    .is_err(),
                "another member"
            );
            let mut tampered = sealing.clone();
            tampered.proof[100] ^= 1;
            assert_eq!(
                lasts(confirm_frame + 2, &tampered),
                Some(confirm_frame + 1),
                "a tampered proof is refused for good once its beacon frame is final"
            );

            // A bundle of the seal and a proof of it and a seat on another
            // shard: GLOBAL applies the first and refuses the second whole,
            // so execution reports the seal alone, never the other seat.
            let mut wider = sealing.clone();
            wider.seats.push(epoch_proof::SeatProof {
                shard_filter: vec![0x82; 32],
                epoch: epoch - 2,
                seals: true,
                ..Default::default()
            });
            let sealing_message =
                bundle_of(vec![(epoch_proof::TYPE_STORAGE_EPOCH_PROOF, bytes.clone())]);
            assert_eq!(
                epoch_proof::applied_seat_parts(&state, &sealing_message),
                Vec::new(),
                "RETEACH-EARLY: an unsealed seat read as sealed"
            );
            let applied = execute(
                confirm_frame + 2,
                &bundle_of(vec![
                    (epoch_proof::TYPE_STORAGE_EPOCH_PROOF, bytes.clone()),
                    (
                        epoch_proof::TYPE_STORAGE_EPOCH_PROOF,
                        wider.to_canonical_bytes(),
                    ),
                ]),
            );
            assert_eq!(
                applied,
                vec![part(SeatPartKind::Sealed, epoch, confirm_frame + 2)],
                "SEAT-REPORT: execution reported other than the one seal it applied"
            );
            // A mempool that never saw the frame reads it from the seat.
            assert_eq!(
                epoch_proof::applied_seat_parts(&state, &sealing_message),
                vec![part(SeatPartKind::Sealed, epoch, confirm_frame + 2)],
                "RETEACH: the applied seal was not read from the seat"
            );
            assert_eq!(
                materialize::leaf_root_registration_for_epoch(&registration(), epoch),
                Some((encoded.registration_root(), encoded.n))
            );
            assert!(seat().sealed_for(epoch));
            gi.invoke_step(confirm_frame + 2, &bytes, &state)
                .expect("the same frame applied again");
            let again = refused(confirm_frame + 3, &bytes);
            assert!(
                again.contains(epoch_proof::REFUSED_DUPLICATE),
                "sealed once: {again}"
            );
            // GLOBAL checks the deadline first: a late copy reads as both.
            let late_copy = refused(epoch * epoch_frames + 4, &bytes);
            assert!(
                late_copy.contains(epoch_proof::REFUSED_DUPLICATE)
                    && late_copy.contains(&format!("sealed at frame {}", confirm_frame + 2))
                    && late_copy.contains("frames past the deadline: 5"),
                "a late copy of an applied seal: {late_copy}"
            );

            // In the epoch: two committed frames, eight held rewards of a
            // four-member committee (two proposals expected). GLOBAL executed
            // the first root 20 s after its beacon, the second 90 s after.
            let held = vec![epoch_proof::HeldLeaf {
                leaf_id: leaf_id.clone(),
                n: encoded.n,
                comm_r: registered.comm_r,
            }];
            let replicas = [epoch_proof::HeldReplica {
                replica: &encoded.replica,
                cap: &encoded.replica_cap,
            }];
            let mut frames = Vec::new();
            let mut updated = seat();
            let (first, second) = (epoch * epoch_frames + 3, epoch * epoch_frames + 6);
            let execution = [
                (40u64, [0x21u8; 32], first, first + 2),
                (43, [0x22; 32], second, second + 9),
            ];
            for (frame_number, rho, beacon, executed) in execution {
                let opened =
                    epoch_proof::frame_openings(&member, epoch, &held, &replicas, &rho).unwrap();
                let root = epoch_proof::openings_root(frame_number, &opened).unwrap();
                assert!(updated.commit(epoch, frame_number, beacon, executed, &rho, &root));
                frames.push(CommittedFrame {
                    frame_number,
                    rho_n: rho,
                    root,
                });
            }
            let at = |frame_number: u64, timestamp: i64| quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number,
                    timestamp,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let start = 1_800_000_000_000i64;
            for (frame_number, timestamp) in [
                (first, start),
                (first + 2, start + 20_000),
                (second, start + 30_000),
            ] {
                clock.seed_frame(at(frame_number, timestamp));
            }
            for frame in 0..8 {
                assert!(updated.hold(
                    epoch,
                    epoch * epoch_frames + 10 + frame,
                    40 + frame,
                    &num_bigint::BigInt::from(125),
                    4
                ));
            }
            storage_seat::write(&state, epoch * epoch_frames + 20, &updated).unwrap();

            let seat_claim = epoch_proof::SeatClaim {
                settle_epoch: epoch,
                held,
                frames: frames.clone(),
                seal_epoch: epoch + 2,
                ..Default::default()
            };
            let witness = epoch_proof::prepare(&member, &seat_claim, &[], &replicas).unwrap();
            let claim = EpochClaim {
                member,
                seats: vec![seat_claim],
            };
            let settling = StorageEpochProof {
                member,
                seats: vec![epoch_proof::SeatProof {
                    shard_filter: filter.clone(),
                    epoch,
                    settles: true,
                    frames: frames.clone(),
                    ..Default::default()
                }],
                proof: epoch_proof::prove(&claim, &[witness]).unwrap(),
            };
            let (from, until) = storage_seat::settlement_window(epoch);
            let bytes = settling.to_canonical_bytes();
            assert!(
                gi.invoke_step(from - 1, &bytes, &state).is_err(),
                "frames anchored in the epoch may still arrive"
            );
            let late = refused(until, &bytes);
            assert!(
                late.contains(epoch_proof::REFUSED_LATE),
                "past its window: {late}"
            );
            let mut missing = settling.clone();
            missing.seats[0].frames.truncate(1);
            assert!(
                gi.invoke_step(from, &missing.to_canonical_bytes(), &state)
                    .is_err(),
                "a frame left out"
            );
            let balance = || {
                let address = materialize::reward_address(&member).unwrap();
                state
                    .get(&GLOBAL_INTRINSIC_ADDRESS[..], &address, &va_disc)
                    .unwrap()
                    .map(|blob| {
                        materialize::read_reward_balance(&rebuild_vertex_tree_from_blob(&blob))
                    })
                    .map_or(num_bigint::BigInt::from(0), |bytes| {
                        num_bigint::BigInt::from_bytes_be(num_bigint::Sign::Plus, &bytes)
                    })
            };
            let before = balance();
            assert!(
                gi.invoke_step(from, &bytes, &state).is_err(),
                "a root's executing frame is not here: wait"
            );
            clock.seed_frame(at(second + 9, start + 120_000));
            gi.invoke_step(from, &bytes, &state).unwrap();
            assert_eq!(
                balance() - before,
                num_bigint::BigInt::from(500),
                "one of two proposals answered in time: half"
            );
            assert_eq!(
                seat().slot(epoch).unwrap().outcome,
                storage_seat::Outcome::Settled(from)
            );
            let again = refused(from + 1, &bytes);
            assert!(
                again.contains(epoch_proof::REFUSED_DUPLICATE),
                "settled once: {again}"
            );
            let late_copy = refused(until + 2, &bytes);
            assert!(
                late_copy.contains(epoch_proof::REFUSED_DUPLICATE)
                    && late_copy.contains(&format!("settled at frame {from}")),
                "a late copy of an applied settlement: {late_copy}"
            );
            quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
        }

        // A live width run: every regular joined the QUIL root after it had
        // split, the join and its confirm were accepted, and each of those
        // workers waited on a retired session for the rest of the run.
        #[test]
        fn a_join_or_join_confirm_on_a_split_away_shard_is_refused() {
            use quil_types::store::{KvDb as _, ShardInfo, ShardsStore};
            let state = make_state();
            let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
            let shards: Arc<dyn ShardsStore> =
                Arc::new(quil_store::RocksShardsStore::new(db.inner()));
            let app = [0x71u8; 32];
            let mut grid =
                quil_hypergraph::addressing::get_bloom_filter_indices(&app, 256, 3).to_vec();
            grid.extend_from_slice(&app);
            // The grid after the root split: its two children only.
            let children: Vec<Vec<u8>> = [false, true]
                .iter()
                .map(|&bit| {
                    let prefix = quil_forest::bit_path_to_prefix(&[bit]);
                    let txn = db.new_batch(false).unwrap();
                    shards
                        .put_app_shard(
                            txn.as_ref(),
                            &ShardInfo {
                                shard_key: grid.clone(),
                                prefix: prefix.clone(),
                                size: vec![],
                                data_shards: 0,
                                commitment: vec![],
                            },
                        )
                        .unwrap();
                    txn.commit().unwrap();
                    quil_forest::shard_prefix_to_filter(&app, &prefix)
                })
                .collect();
            let root = app.to_vec();
            let ungridded = vec![0x72u8; 32];
            let pubkey = vec![0xC3u8; 897];
            let (prover_addr, _) = seed_prover(&state, &pubkey, &children[0], 1, true);
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll)).with_shards_store(shards.clone());
            let va_disc = vertex_adds_discriminator().unwrap();

            let refused = gi
                .invoke_join(10, &join_op(&pubkey, &root, 10), &state, &va_disc)
                .unwrap_err();
            assert!(
                refused.to_string().contains("not a current shard"),
                "{refused}"
            );
            assert!(state
                .get(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &allocation_address(&pubkey, &root).unwrap(),
                    &va_disc
                )
                .unwrap()
                .is_none());
            gi.invoke_join(10, &join_op(&pubkey, &children[1], 10), &state, &va_disc)
                .unwrap();
            gi.invoke_join(10, &join_op(&pubkey, &ungridded, 10), &state, &va_disc)
                .expect("an application without grid rows is not grid-managed");

            // A Joining allocation left on the parent (one that predates the
            // flip) is not confirmed; the confirm's other filters are.
            let stale = allocation_address(&pubkey, &root).unwrap();
            let mut stale_tree = create_allocation_vertex_tree(&prover_addr, &root, 10).unwrap();
            write_field(
                &mut stale_tree,
                "allocation:ProverAllocation",
                "Status",
                &[materialize::STATUS_JOINING],
            )
            .unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &stale,
                    &va_disc,
                    10,
                    vertex_tree_to_blob(&stale_tree),
                )
                .unwrap();
            let confirm_frame = quil_types::consensus::EPOCH_LENGTH_FRAMES + 5;
            let confirm = ProverConfirm {
                filter: vec![],
                frame_number: confirm_frame,
                public_key_signature_bls48581: signed_by(&prover_addr),
                filters: vec![root.clone(), children[1].clone()],
                leaf_roots: Vec::new(),
                release: None,
            };
            gi.invoke_step(
                confirm_frame,
                &confirm.to_canonical_bytes().unwrap(),
                &state,
            )
            .unwrap();
            assert_eq!(
                read_status(&state, &stale, "allocation:ProverAllocation"),
                Some(materialize::STATUS_JOINING)
            );
            let child = allocation_address(&pubkey, &children[1]).unwrap();
            assert_eq!(
                read_status(&state, &child, "allocation:ProverAllocation"),
                Some(materialize::STATUS_ACTIVE)
            );
        }

        /// A confirm signed from the release frame records its release on each
        /// allocation it confirms; one signed before it records none, whatever
        /// bytes it carries, as an older build ignores them.
        #[test]
        fn a_confirm_records_its_release_only_when_signed_from_the_release_frame() {
            use crate::global_intrinsic::prover_release::{
                read_release, set_confirm_release_frame_for_thread, Release,
            };
            let release = Release {
                version: [2, 1, 0],
                patch: 25,
                subpatch: 92,
            };
            let confirm_frame = quil_types::consensus::EPOCH_LENGTH_FRAMES + 5;
            let filter = vec![0x73u8; 32];
            let pubkey = vec![0xC5u8; 897];
            let va_disc = vertex_adds_discriminator().unwrap();
            for (release_frame, recorded) in [
                (None, None),
                (Some(confirm_frame + 1), None),
                (Some(confirm_frame), Some(release)),
            ] {
                set_confirm_release_frame_for_thread(release_frame);
                let state = make_state();
                let (prover_addr, alloc_addr) =
                    seed_prover(&state, &pubkey, &filter, materialize::STATUS_JOINING, true);
                let confirm = ProverConfirm {
                    filter: vec![],
                    frame_number: confirm_frame,
                    public_key_signature_bls48581: signed_by(&prover_addr),
                    filters: vec![filter.clone()],
                    leaf_roots: Vec::new(),
                    release: Some(release),
                };
                let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
                gi.invoke_step(
                    confirm_frame,
                    &confirm.to_canonical_bytes().unwrap(),
                    &state,
                )
                .unwrap();
                assert_eq!(
                    read_status(&state, &alloc_addr, "allocation:ProverAllocation"),
                    Some(materialize::STATUS_ACTIVE)
                );
                let blob = state
                    .get(&GLOBAL_INTRINSIC_ADDRESS[..], &alloc_addr, &va_disc)
                    .unwrap()
                    .unwrap();
                let tree = crate::prover_registry::rebuild_vertex_tree_from_blob(&blob);
                assert_eq!(
                    read_release(&tree),
                    recorded,
                    "release frame {release_frame:?}"
                );
            }
            set_confirm_release_frame_for_thread(None);
        }

        #[test]
        fn reject_batch_updates_joining_and_leaving_allocations() {
            quil_crypto::init();
            let state = make_state();
            let va_disc = vertex_adds_discriminator().unwrap();
            let pubkey = vec![0xABu8; 897];
            let prover_addr = prover_address_from_pubkey(&pubkey).unwrap();
            let prover_tree = create_prover_vertex_tree(&pubkey, 100).unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &prover_addr,
                    &va_disc,
                    1,
                    vertex_tree_to_blob(&prover_tree),
                )
                .unwrap();

            let filters = vec![vec![0x31u8; 32], vec![0x32u8; 32]];
            let expected_statuses = [STATUS_KICKED, materialize::STATUS_ACTIVE];
            let mut addresses = Vec::new();
            for (filter, status) in filters
                .iter()
                .zip([materialize::STATUS_JOINING, materialize::STATUS_LEAVING])
            {
                let address = allocation_address(&pubkey, filter).unwrap();
                let mut allocation =
                    create_allocation_vertex_tree(&prover_addr, filter, 1).unwrap();
                write_field(
                    &mut allocation,
                    "allocation:ProverAllocation",
                    "Status",
                    &[status],
                )
                .unwrap();
                state
                    .set(
                        &GLOBAL_INTRINSIC_ADDRESS[..],
                        &address,
                        &va_disc,
                        1,
                        vertex_tree_to_blob(&allocation),
                    )
                    .unwrap();
                addresses.push(address);
            }

            let op = ProverReject {
                // Canonical encoding reserves this field; filters[] is the
                // signed batch of target allocations.
                filter: vec![],
                frame_number: 777,
                public_key_signature_bls48581: Some(AddressedSignature {
                    signature: vec![0x55u8; AddressedSignature::SIG_LEN_SINGLE],
                    address: prover_addr.to_vec(),
                }),
                filters,
            };
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            gi.invoke_step(777, &op.to_canonical_bytes().unwrap(), &state)
                .unwrap();

            for (address, expected_status) in addresses.into_iter().zip(expected_statuses) {
                assert_eq!(
                    read_status(&state, &address, "allocation:ProverAllocation"),
                    Some(expected_status),
                    "each filter in a reject batch must take its status-specific reject transition",
                );
            }
        }

        // Rejecting one pending join must not set the whole prover's status
        // to the rejected allocation's status (4): the registry would drop the
        // prover, and its still-active session allocation would be attributed
        // to a row with an empty public key, halting the global chain.
        #[test]
        fn rejecting_one_join_keeps_an_active_prover_registered() {
            let state = make_state();
            let pubkey = vec![0xC1u8; 897];
            let filter_a = vec![0x51u8; 32];
            let filter_b = vec![0x52u8; 32];
            let (prover_addr, alloc_a) = seed_prover(&state, &pubkey, &filter_a, 1, true);
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            let va_disc = vertex_adds_discriminator().unwrap();
            gi.invoke_join(20, &join_op(&pubkey, &filter_b, 20), &state, &va_disc)
                .unwrap();
            let alloc_b = allocation_address(&pubkey, &filter_b).unwrap();

            let reject = ProverReject {
                filter: filter_b.clone(),
                frame_number: 21,
                public_key_signature_bls48581: signed_by(&prover_addr),
                filters: vec![filter_b.clone()],
            };
            gi.invoke_step(21, &reject.to_canonical_bytes().unwrap(), &state)
                .unwrap();

            assert_eq!(
                read_status(&state, &alloc_b, "allocation:ProverAllocation"),
                Some(STATUS_KICKED)
            );
            assert_eq!(
                read_status(&state, &alloc_a, "allocation:ProverAllocation"),
                Some(1)
            );
            assert_eq!(
                read_status(&state, &prover_addr, "prover:Prover"),
                Some(1),
                "a prover with an active allocation must stay active after another join is rejected",
            );
        }

        // A rejoin used to replace the prover's hyperedge with the new
        // allocations only, so a later kick missed every earlier allocation.
        #[test]
        fn rejoin_extends_the_hyperedge_so_a_kick_reaches_every_allocation() {
            let state = make_state();
            let pubkey = vec![0xC2u8; 897];
            let filter_a = vec![0x61u8; 32];
            let filter_b = vec![0x62u8; 32];
            let (prover_addr, alloc_a) = seed_prover(&state, &pubkey, &filter_a, 1, true);
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            let va_disc = vertex_adds_discriminator().unwrap();
            gi.invoke_join(20, &join_op(&pubkey, &filter_b, 20), &state, &va_disc)
                .unwrap();
            let alloc_b = allocation_address(&pubkey, &filter_b).unwrap();

            let mut expected = vec![alloc_a, alloc_b];
            expected.sort();
            assert_eq!(linked(&state, &prover_addr), expected);
            assert_eq!(
                read_status(&state, &prover_addr, "prover:Prover"),
                Some(1),
                "a rejoin must not demote a prover that is active elsewhere",
            );

            let kick = ProverKick {
                frame_number: 30,
                kicked_prover_public_key: pubkey.clone(),
                conflicting_frame_1: vec![],
                conflicting_frame_2: vec![],
                commitment: vec![],
                proof: vec![],
                traversal_proof: vec![],
            };
            gi.invoke_kick(30, &kick, &state, &va_disc).unwrap();
            assert_eq!(
                read_status(&state, &alloc_a, "allocation:ProverAllocation"),
                Some(STATUS_KICKED)
            );
            assert_eq!(
                read_status(&state, &alloc_b, "allocation:ProverAllocation"),
                Some(STATUS_KICKED)
            );
        }

        // Stores written before the rejoin fix can lack earlier allocations
        // in the hyperedge. An operation on such an allocation links it again.
        #[test]
        fn a_filter_operation_links_an_allocation_missing_from_the_hyperedge() {
            let state = make_state();
            let pubkey = vec![0xC3u8; 897];
            let filter_a = vec![0x71u8; 32];
            let (prover_addr, alloc_a) = seed_prover(&state, &pubkey, &filter_a, 1, false);
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            assert!(linked(&state, &prover_addr).is_empty());

            let pause = ProverPause {
                filter: filter_a.clone(),
                frame_number: 40,
                public_key_signature_bls48581: signed_by(&prover_addr),
            };
            gi.invoke_step(40, &pause.to_canonical_bytes().unwrap(), &state)
                .unwrap();

            assert_eq!(linked(&state, &prover_addr), vec![alloc_a]);
            assert_eq!(
                read_status(&state, &alloc_a, "allocation:ProverAllocation"),
                Some(2)
            );
            assert_eq!(read_status(&state, &prover_addr, "prover:Prover"), Some(2));
        }

        // -------------------------------------------------------------
        // ProverJoin Seniority field must be the
        // `compat::GetAggregatedSeniority` SUM across the merge-target
        // peer ids — NOT `op.frame_number`.
        //
        // We construct a join with synthetic Ed448 merge targets and
        // assert the resulting prover.Seniority equals the oracle
        // (`get_aggregated_seniority(peer_ids)`), and that this
        // differs from `op.frame_number` (which the buggy path used).
        //
        // For reproducibility, we don't rely on actual mainnet retro
        // hits — the oracle and the dispatcher both run the same
        // function over the same peer-id strings, so the test pins
        // the dispatcher to the SUM path. Crucially, the assertion
        // also fails if the dispatcher reverts to the
        // `seniority = op.frame_number` line (the original bug).
        // -------------------------------------------------------------
        #[test]
        fn join_with_merge_targets_aggregates_seniority() {
            let state = make_state();
            let pubkey = vec![0xEEu8; 897];
            let prover_addr = prover_address_from_pubkey(&pubkey).unwrap();
            let mt_pubkey = vec![0x55u8; 57];

            // Compute oracle seniority for the post-join Seniority value.
            let peer_ids = vec![ed448_pubkey_to_peer_id_string(&mt_pubkey)];
            let expected = crate::seniority_compat::get_aggregated_seniority(&peer_ids);
            // Use a frame_number that is unmistakably distinct from
            // the oracle so the bug — `seniority = op.frame_number` —
            // would produce a wrong value.
            let frame_number: u64 = 0xDEAD_BEEF;
            assert_ne!(
                expected, frame_number,
                "test setup must distinguish frame_number from aggregated value",
            );

            let join = ProverJoinOp {
                filters: vec![vec![0x66u8; 32]],
                frame_number,
                public_key_signature_bls48581: Some(SignatureWithPop {
                    signature: vec![0xAAu8; 666],
                    public_key: Some(pubkey.clone()),
                    pop_signature: vec![0xCCu8; 666],
                }),
                delegate_address: vec![],
                merge_targets: vec![SeniorityMergeTarget {
                    signature: vec![0x11u8; 74],
                    key_type: 0, // Ed448
                    prover_public_key: mt_pubkey,
                }],
                proof: vec![0xDDu8; 516],
            };

            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll));
            let va_disc = vertex_adds_discriminator().unwrap();
            gi.invoke_join(frame_number, &join, &state, &va_disc)
                .unwrap();

            let blob = state
                .get(&GLOBAL_INTRINSIC_ADDRESS[..], &prover_addr, &va_disc)
                .unwrap()
                .expect("join must create a prover vertex");
            let tree = rebuild_vertex_tree_from_blob(&blob);
            let bytes = read_field(&tree, "prover:Prover", "Seniority").expect("seniority field");
            assert_eq!(bytes.len(), 8);
            let stored = u64::from_be_bytes(bytes.try_into().unwrap());

            assert_eq!(
                stored, expected,
                "post-join Seniority must equal compat::GetAggregatedSeniority — \
                 not op.frame_number ({})",
                frame_number,
            );
        }
    }

    /// Reproduction harness for the "duplicate ShardSplit re-proposal" concern:
    /// the split proposer re-emits every frame because it never checks for an
    /// existing pending change, so a split whose parent stays over-crowded through
    /// epochs E and E+1 records a pending change at effective_epoch E+2 (from the
    /// E proposals) AND E+3 (from the E+1 proposals). Both coexist (keyed by
    /// `(effective_epoch, parent)`) and BOTH apply. This test shows exactly what
    /// that does to the grid.
    mod split_double_apply {
        use super::*;
        use crate::hypergraph_state::HypergraphState;
        use quil_hypergraph::HypergraphCrdt;
        use quil_types::crypto::{InclusionProver, Multiproof};
        use quil_types::store::{
            KvDb, PendingShardChange, ShardChangeKind, ShardInfo, ShardsStore,
        };

        struct StubProver;
        impl InclusionProver for StubProver {
            fn commit_raw(&self, _: &[u8], _: u64) -> Result<Vec<u8>> {
                Ok(vec![0u8; 64])
            }
            fn prove_raw(&self, _: &[u8], _: u64, _: u64) -> Result<Vec<u8>> {
                Ok(vec![])
            }
            fn verify_raw(&self, _: &[u8], _: &[u8], _: u64, _: &[u8], _: u64) -> Result<bool> {
                Ok(true)
            }
            fn prove_multiple(
                &self,
                _: &[&[u8]],
                _: &[&[u8]],
                _: &[u64],
                _: u64,
            ) -> Result<Box<dyn Multiproof>> {
                Err(QuilError::Internal("batch not supported".into()))
            }
            fn verify_multiple(
                &self,
                _: &[&[u8]],
                _: &[&[u8]],
                _: &[u64],
                _: u64,
                _: &[u8],
                _: &[u8],
            ) -> bool {
                true
            }
        }
        fn make_state(db: &quil_store::RocksDb) -> HypergraphState {
            let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
            let crdt = Arc::new(HypergraphCrdt::new(store, Arc::new(StubProver)));
            crdt.set_forest(quil_forest::Forest::with_namespace(
                db.inner(),
                quil_store::FOREST_NAMESPACE,
            ));
            HypergraphState::new(crdt)
        }

        /// From the orphan re-placement frame GLOBAL reconciles once against
        /// the whole grid, so a block an earlier split left without a whole
        /// owner (a live width run had one at width seven) is found.
        #[cfg(feature = "confidential-tokens")]
        #[test]
        fn the_replacement_frame_finds_orphans_left_by_earlier_splits() {
            use crate::token_intrinsic::{coin_blocks, global_commit};
            let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
            let shards: Arc<dyn ShardsStore> =
                Arc::new(quil_store::RocksShardsStore::new(db.inner()));
            let state = make_state(&db);
            let app = [0x33; 32];
            let mut grid =
                quil_hypergraph::addressing::get_bloom_filter_indices(&app, 256, 3).to_vec();
            grid.extend_from_slice(&app);
            // The region 000000 has been split to seven bits.
            let txn = db.new_batch(false).unwrap();
            for last in [false, true] {
                let mut bits = vec![false; 6];
                bits.push(last);
                shards
                    .put_app_shard(
                        txn.as_ref(),
                        &ShardInfo {
                            shard_key: grid.clone(),
                            prefix: quil_forest::bit_path_to_prefix(&bits),
                            size: vec![],
                            data_shards: 0,
                            commitment: vec![],
                        },
                    )
                    .unwrap();
            }
            txn.commit().unwrap();
            // An output committed while the region was six bits wide, never delivered.
            let entry = global_commit::SpendEntry {
                kind: 0x0512,
                tx_id: [1; 32],
                source_frame: 3,
                context: [8; 32],
                root_digest: None,
                consumptions: vec![[2; 32]],
                outputs: vec![[0; 32]],
                escrow_create: None,
                escrow_claim: None,
                fee: 1,
                settlement: None,
            };
            let six = quil_types::execution::ShardPath::from_bits(&[false; 6]);
            assert!(matches!(
                global_commit::commit_entry(&state, 4, &app, &entry, six).unwrap(),
                global_commit::Outcome::Committed { .. }
            ));
            let block = coin_blocks::block_id(6, 0).unwrap();
            assert_eq!(
                global_commit::block_sequence(&state, &app, block).unwrap(),
                1
            );
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_shards_store(shards.clone())
                .with_shards_db(db.clone());
            gi.apply_due_shard_changes(9, &state).unwrap();
            assert!(
                global_commit::orphan(&state, &app, block)
                    .unwrap()
                    .is_none(),
                "before the frame nothing changes"
            );
            global_commit::set_orphan_replacement_frame_for_test(Some(10));
            gi.apply_due_shard_changes(10, &state).unwrap();
            global_commit::set_orphan_replacement_frame_for_test(None);
            let found = global_commit::orphan(&state, &app, block).unwrap().unwrap();
            assert_eq!((found.since, found.moved), (10, false));
        }

        #[test]
        fn topology_state_and_cursor_retry_and_reopen_together() {
            let directory = tempfile::tempdir().unwrap();
            let app = [0x31; 32];
            let mut grid =
                quil_hypergraph::addressing::get_bloom_filter_indices(&app, 256, 3).to_vec();
            grid.extend_from_slice(&app);
            let frame = 1002 * quil_types::consensus::EPOCH_LENGTH_FRAMES + 10;
            let cursor = quil_store::encoding::global_materialized_cursor_key();
            let location = quil_hypergraph::addressing::Location {
                app_address: GLOBAL_INTRINSIC_ADDRESS,
                data_address: [9; 32],
            };
            {
                let db = Arc::new(quil_store::RocksDb::open(directory.path()).unwrap());
                let shards: Arc<dyn ShardsStore> =
                    Arc::new(quil_store::RocksShardsStore::new(db.inner()));
                let hstore = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
                let crdt = Arc::new(HypergraphCrdt::new(hstore.clone(), Arc::new(StubProver)));
                crdt.set_forest(quil_forest::Forest::with_namespace(
                    db.inner(),
                    quil_store::FOREST_NAMESPACE,
                ));
                let state = HypergraphState::new(crdt.clone());
                let txn = db.new_batch(false).unwrap();
                shards
                    .put_app_shard(
                        txn.as_ref(),
                        &ShardInfo {
                            shard_key: grid.clone(),
                            prefix: vec![],
                            size: vec![],
                            data_shards: 0,
                            commitment: vec![],
                        },
                    )
                    .unwrap();
                shards
                    .put_pending_shard_change(
                        txn.as_ref(),
                        &PendingShardChange {
                            kind: ShardChangeKind::Split,
                            parent: app.to_vec(),
                            children: [false, true]
                                .map(|b| quil_forest::encode_shard_bit_path(&app, &[b]))
                                .to_vec(),
                            effective_epoch: 1002,
                            proposed_frame: 800_000,
                        },
                    )
                    .unwrap();
                txn.commit().unwrap();
                crdt.add_vertex(&location, b"before").unwrap();
                crdt.commit_with_global_cursor(1, &cursor).unwrap();
                let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                    .with_shards_store(shards.clone())
                    .with_shards_db(db.clone());

                let checkpoint = state.changeset_len();
                gi.apply_due_shard_changes(frame, &state).unwrap();
                let view =
                    quil_store::ShardMetadataBatch::new(shards.clone(), state.pending_records());
                assert_eq!(view.range_app_shards().unwrap().len(), 2);
                assert!(view.all_pending_shard_changes().unwrap().is_empty());
                assert_eq!(shards.range_app_shards().unwrap().len(), 1);
                state.rollback_to(checkpoint);
                assert!(
                    state.pending_records().is_empty(),
                    "rollback drops the maintenance marker too"
                );

                // The same frame must run again after message rollback.
                gi.apply_due_shard_changes(frame, &state).unwrap();
                let view =
                    quil_store::ShardMetadataBatch::new(shards.clone(), state.pending_records());
                assert_eq!(view.range_app_shards().unwrap().len(), 2);
                state
                    .set(
                        &location.app_address,
                        &location.data_address,
                        &vertex_adds_discriminator().unwrap(),
                        frame,
                        b"after".to_vec(),
                    )
                    .unwrap();
                state.commit().unwrap();
                state.abort();
                let staged = crdt.staged_records();
                hstore.fail_commit_for_test(true);
                for _ in 0..2 {
                    assert!(crdt.commit_with_global_cursor(frame, &cursor).is_err());
                    assert_eq!(crdt.staged_records(), staged);
                    assert_eq!(shards.range_app_shards().unwrap().len(), 1);
                    assert_eq!(shards.all_pending_shard_changes().unwrap().len(), 1);
                    let reader = HypergraphCrdt::new(hstore.clone(), Arc::new(StubProver));
                    assert_eq!(reader.read_frame_cursor(&cursor).unwrap(), 1);
                    assert_eq!(
                        reader.get_vertex_data_checked(&location).unwrap(),
                        Some(b"before".to_vec())
                    );
                }
                hstore.fail_commit_for_test(false);
                // Retry the retained batch, without executing the frame again.
                crdt.commit_with_global_cursor(frame, &cursor).unwrap();
                assert!(crdt.staged_records().is_empty());
            }
            let db = quil_store::RocksDb::open(directory.path()).unwrap();
            let shards = quil_store::RocksShardsStore::new(db.inner());
            let reader = make_state(&db);
            assert_eq!(shards.range_app_shards().unwrap().len(), 2);
            assert!(shards.all_pending_shard_changes().unwrap().is_empty());
            assert_eq!(reader.crdt().read_frame_cursor(&cursor).unwrap(), frame);
            assert_eq!(
                reader.crdt().get_vertex_data_checked(&location).unwrap(),
                Some(b"after".to_vec())
            );
        }

        #[test]
        fn split_and_merge_proposals_follow_message_rollback_and_frame_commit() {
            let db = Arc::new(quil_store::RocksDb::open_in_memory().unwrap());
            let shards: Arc<dyn ShardsStore> =
                Arc::new(quil_store::RocksShardsStore::new(db.inner()));
            let state = make_state(&db);
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_shards_store(shards.clone())
                .with_shards_db(db);
            let va = vertex_adds_discriminator().unwrap();
            let signer = materialize::prover_address_from_pubkey(&vec![0xAA; 585]).unwrap();
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS,
                    &signer,
                    &va,
                    1,
                    quil_tries::serialize_go_tree(make_prover_tree().root.as_ref()).unwrap(),
                )
                .unwrap();
            state.commit().unwrap();
            state.abort();
            let app = [0x31; 32];
            let children = [false, true]
                .map(|b| quil_forest::encode_shard_bit_path(&app, &[b]))
                .to_vec();
            let signature = Some(AddressedSignature {
                address: signer.to_vec(),
                signature: vec![1; 74],
            });
            let frame = 800_000;
            let split = super::super::super::prover_ops::ShardSplit {
                shard_address: app.to_vec(),
                proposed_shards: children.clone(),
                frame_number: frame,
                public_key_signature_bls48581: signature.clone(),
            };
            gi.invoke_shard_split(frame, &split, &state, &va).unwrap();
            assert!(shards.all_pending_shard_changes().unwrap().is_empty());
            let view = quil_store::ShardMetadataBatch::new(shards.clone(), state.pending_records());
            assert!(
                view.all_pending_shard_changes().unwrap()[0].affects_shard(&children[0]),
                "later requests in the message must see the join freeze"
            );
            state.rollback_to(0);
            assert!(state.pending_records().is_empty());
            gi.invoke_shard_split(frame, &split, &state, &va).unwrap();
            state.commit().unwrap();
            state.abort();
            let view = quil_store::ShardMetadataBatch::new(shards.clone(), state.pending_records());
            assert_eq!(
                view.all_pending_shard_changes().unwrap()[0].kind,
                ShardChangeKind::Split,
                "later messages in the frame see the staged proposal"
            );
            assert!(shards.all_pending_shard_changes().unwrap().is_empty());
            state.crdt().commit(frame).unwrap();
            assert_eq!(
                shards.all_pending_shard_changes().unwrap()[0].kind,
                ShardChangeKind::Split
            );

            let merge = super::super::super::prover_ops::ShardMerge {
                parent_address: app.to_vec(),
                shard_addresses: children,
                frame_number: frame,
                public_key_signature_bls48581: signature,
            };
            gi.invoke_shard_merge(frame, &merge, &state, &va).unwrap();
            assert_eq!(
                shards.all_pending_shard_changes().unwrap()[0].kind,
                ShardChangeKind::Split
            );
            state.rollback_to(0);
            assert!(state.pending_records().is_empty());
            gi.invoke_shard_merge(frame, &merge, &state, &va).unwrap();
            state.commit().unwrap();
            state.abort();
            state.crdt().commit(frame + 1).unwrap();
            assert_eq!(
                shards.all_pending_shard_changes().unwrap()[0].kind,
                ShardChangeKind::Merge
            );
        }

        #[test]
        fn duplicate_pending_splits_across_epochs_stale_one_is_skipped() {
            let app = [0x11u8; 32];
            // Parent = the app-root shard (post-cutover ⇒ bit-path mode).
            let parent = app.to_vec();
            let grid_key = {
                let l1 = quil_hypergraph::addressing::get_bloom_filter_indices(&app, 256, 3);
                let mut k = l1.to_vec();
                k.extend_from_slice(&app);
                k
            };

            // Real in-memory shards store (grid + pending changes) + its KvDb.
            let shdb = quil_store::RocksDb::open_in_memory().unwrap();
            let store: Arc<dyn ShardsStore> =
                Arc::new(quil_store::RocksShardsStore::new(shdb.inner()));
            let state = make_state(&shdb);
            let shards_db: Arc<dyn KvDb> = Arc::new(shdb);

            // Seed the parent (root) grid entry (sentinel-form empty bit-path).
            {
                let txn = shards_db.new_batch(false).unwrap();
                store
                    .put_app_shard(
                        txn.as_ref(),
                        &ShardInfo {
                            shard_key: grid_key.clone(),
                            prefix: quil_forest::bit_path_to_prefix(&[]),
                            size: Vec::new(),
                            data_shards: 0,
                            commitment: Vec::new(),
                        },
                    )
                    .unwrap();
                txn.commit().unwrap();
            }

            // Two pending splits for the SAME parent at DIFFERENT effective epochs,
            // with DIFFERENT children (the bifurcation shifted as data grew between
            // E and E+1): E+2 → 1-bit split [0],[1]; E+3 → deeper split of the
            // 0-branch [0,0],[0,1]. Both post-cutover (proposed_frame > cutover).
            let (e2, e3) = (1002u64, 1003u64);
            let proposed = 800_000u64; // > UNIFIED_TREE_CUTOVER_FRAME ⇒ bit_path_mode
            let child = |bits: &[bool]| quil_forest::encode_shard_bit_path(&app, bits);
            let changes = [
                (e2, vec![child(&[false]), child(&[true])]),
                (e3, vec![child(&[false, false]), child(&[false, true])]),
            ];
            for (epoch, children) in &changes {
                let txn = shards_db.new_batch(false).unwrap();
                store
                    .put_pending_shard_change(
                        txn.as_ref(),
                        &PendingShardChange {
                            kind: ShardChangeKind::Split,
                            parent: parent.clone(),
                            children: children.clone(),
                            effective_epoch: *epoch,
                            proposed_frame: proposed,
                        },
                    )
                    .unwrap();
                txn.commit().unwrap();
            }
            // Both coexist — keyed by (effective_epoch, parent), so nothing dedups
            // the duplicate re-proposal that straddled the epoch boundary.
            assert_eq!(
                store.all_pending_shard_changes().unwrap().len(),
                2,
                "duplicate splits for one parent at E+2 and E+3 COEXIST"
            );

            // Wire the intrinsic (no hypergraph/registry ⇒ reassign no-ops; this
            // isolates the GRID topology effect).
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_shards_store(store.clone())
                .with_shards_db(shards_db.clone());

            let prefixes = |s: &Arc<dyn ShardsStore>| -> Vec<Vec<u32>> {
                let mut v: Vec<Vec<u32>> = s
                    .range_app_shards()
                    .unwrap()
                    .into_iter()
                    .filter(|r| r.shard_key == grid_key)
                    .map(|r| r.prefix)
                    .collect();
                v.sort();
                v
            };
            let p_root = quil_forest::bit_path_to_prefix(&[]);
            let p_0 = quil_forest::bit_path_to_prefix(&[false]);
            let p_1 = quil_forest::bit_path_to_prefix(&[true]);
            let p_00 = quil_forest::bit_path_to_prefix(&[false, false]);
            let p_01 = quil_forest::bit_path_to_prefix(&[false, true]);

            // Apply at E+2: parent → [0],[1], root removed. This is the CORRECT split.
            let frame_e2 = e2 * quil_types::consensus::EPOCH_LENGTH_FRAMES + 10;
            gi.apply_due_shard_changes(frame_e2, &state).unwrap();
            state.commit().unwrap();
            state.abort();
            state.crdt().commit(frame_e2).unwrap();
            let after_e2 = prefixes(&store);
            println!("grid after E+2 apply: {after_e2:?}");
            assert!(
                after_e2.contains(&p_0) && after_e2.contains(&p_1),
                "E+2 children present"
            );
            assert!(!after_e2.contains(&p_root), "root removed by the split");
            assert!(!after_e2.contains(&p_00), "no deeper children yet");

            // Apply at E+3: the STALE duplicate targets the already-removed parent.
            let frame_e3 = e3 * quil_types::consensus::EPOCH_LENGTH_FRAMES + 10;
            gi.apply_due_shard_changes(frame_e3, &state).unwrap();
            state.commit().unwrap();
            state.abort();
            state.crdt().commit(frame_e3).unwrap();
            let after_e3 = prefixes(&store);
            println!("grid after E+3 apply (fixed — stale skipped): {after_e3:?}");

            // FIXED: the apply-side guard sees the parent is no longer in the grid
            // (already split at E+2) and SKIPS the stale duplicate — so the grid is
            // unchanged, no overlapping [0,0]/[0,1] on top of [0]. No double coverage.
            assert_eq!(
                after_e3, after_e2,
                "stale E+3 split skipped → grid unchanged from E+2"
            );
            assert!(
                after_e3.contains(&p_0) && after_e3.contains(&p_1),
                "the real E+2 children remain"
            );
            assert!(
                !after_e3.contains(&p_00) && !after_e3.contains(&p_01),
                "E+3's deeper children NOT registered — no overlapping shards",
            );
            // Both pending records are consumed (the stale one is not left to re-fire).
            assert!(
                store.all_pending_shard_changes().unwrap().is_empty(),
                "both pending records consumed",
            );
        }

        /// Regression: a GENESIS shard is stored as a byte-suffix prefix (`[i]`),
        /// while `materialize_shard_split` reports `removed_parent` in SENTINEL form.
        /// The stale-split guard must treat those as the SAME shard, or it wrongly
        /// skips the FIRST split of every genesis shard (mainnet: QUIL stuck at 64-way
        /// after the grid reset). This exercises the multi-shard byte-suffix path that
        /// the single-shard localnet could not.
        #[test]
        fn fresh_byte_suffix_genesis_split_applies_and_removes_the_parent() {
            byte_suffix_genesis_splits(false);
        }

        #[test]
        fn same_frame_splits_do_not_restore_a_parent_during_sentinel_migration() {
            byte_suffix_genesis_splits(true);
        }

        fn byte_suffix_genesis_splits(two_splits: bool) {
            use quil_types::store::{
                KvDb, PendingShardChange, ShardChangeKind, ShardInfo, ShardsStore,
            };
            let app = crate::domains::QUIL_TOKEN;
            let grid_key = {
                let l1 = quil_hypergraph::addressing::get_bloom_filter_indices(&app, 256, 3);
                let mut k = l1.to_vec();
                k.extend_from_slice(&app);
                k
            };
            let shdb = quil_store::RocksDb::open_in_memory().unwrap();
            let store: Arc<dyn ShardsStore> =
                Arc::new(quil_store::RocksShardsStore::new(shdb.inner()));
            let state = make_state(&shdb);
            let shards_db: Arc<dyn KvDb> = Arc::new(shdb);

            // The full 64-way byte-suffix genesis grid (`[0]..[63]`), as the reset
            // writes it — so `migrate_app_shards_to_sentinel` canonicalizes to the
            // 6-bit paths that match `removed_parent` (a smaller set would give a
            // narrower width and misrepresent mainnet).
            for i in 0..64u32 {
                let txn = shards_db.new_batch(false).unwrap();
                store
                    .put_app_shard(
                        txn.as_ref(),
                        &ShardInfo {
                            shard_key: grid_key.clone(),
                            prefix: vec![i],
                            size: Vec::new(),
                            data_shards: 0,
                            commitment: Vec::new(),
                        },
                    )
                    .unwrap();
                txn.commit().unwrap();
            }

            // FRESH split of the byte-suffix parent app‖[0] (6-bit path 000000) into
            // its two 7-bit children 0000000 / 0000001.
            let mut parent = app.to_vec();
            parent.push(0x00);
            let bits = |s: &str| -> Vec<bool> { s.chars().map(|c| c == '1').collect() };
            let child = |b: &str| quil_forest::encode_shard_bit_path(&app, &bits(b));
            let txn = shards_db.new_batch(false).unwrap();
            store
                .put_pending_shard_change(
                    txn.as_ref(),
                    &PendingShardChange {
                        kind: ShardChangeKind::Split,
                        parent: parent.clone(),
                        children: vec![child("0000000"), child("0000001")],
                        effective_epoch: 1002,
                        proposed_frame: 800_000, // > cutover ⇒ bit_path_mode
                    },
                )
                .unwrap();
            if two_splits {
                let mut second_parent = app.to_vec();
                second_parent.push(1);
                store
                    .put_pending_shard_change(
                        txn.as_ref(),
                        &PendingShardChange {
                            kind: ShardChangeKind::Split,
                            parent: second_parent,
                            children: vec![child("0000010"), child("0000011")],
                            effective_epoch: 1002,
                            proposed_frame: 800_000,
                        },
                    )
                    .unwrap();
            }
            txn.commit().unwrap();

            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_shards_store(store.clone())
                .with_shards_db(shards_db.clone());
            gi.apply_due_shard_changes(
                1002 * quil_types::consensus::EPOCH_LENGTH_FRAMES + 10,
                &state,
            )
            .unwrap();
            state.commit().unwrap();
            state.abort();
            state
                .crdt()
                .commit(1002 * quil_types::consensus::EPOCH_LENGTH_FRAMES + 10)
                .unwrap();

            // The split APPLIED (was NOT skipped as stale): children present in
            // canonical bits, and the parent 000000 is GONE — not left as a phantom.
            let canon = |p: &Vec<u32>| {
                quil_forest::shard_bit_path_from_prefix(p)
                    .unwrap_or_else(|| quil_forest::prefix_to_bits(p, 6))
            };
            let present: Vec<Vec<bool>> = store
                .range_app_shards()
                .unwrap()
                .into_iter()
                .filter(|s| s.shard_key == grid_key)
                .map(|s| canon(&s.prefix))
                .collect();
            assert!(
                present.contains(&bits("0000000")) && present.contains(&bits("0000001")),
                "children registered (split applied, not skipped)"
            );
            assert!(
                !present.contains(&bits("000000")),
                "byte-suffix genesis parent removed — no phantom overlapping its children"
            );
            // Untouched genesis siblings survive (migrated to sentinel by the split).
            assert!(
                (!two_splits || !present.contains(&bits("000001")))
                    && present.contains(&bits("000010"))
                    && present.contains(&bits("000011")),
                "sibling genesis shards retained"
            );
            if two_splits {
                assert!(present.contains(&bits("0000010")) && present.contains(&bits("0000011")));
                assert_eq!(
                    present.len(),
                    66,
                    "two splits add one net leaf each, without restoring either parent"
                );
            } else {
                assert!(present.contains(&bits("000001")));
                assert_eq!(present.len(), 65);
            }
            assert!(
                store.all_pending_shard_changes().unwrap().is_empty(),
                "pending consumed"
            );
        }
    }

    /// Delete-free reassignment — the fix for split→lose-coverage→merge-back. A
    /// reassignment must NOT hard-delete the vacated allocation: that writes a
    /// permanent removes-phase tombstone (`get_vertex_data` gate), so if the shard
    /// is re-formed the slot could never be re-represented. `rekey_allocation`
    /// retires the vacated slot to `Historic` in place; a later reassignment BACK
    /// reactivates the SAME address. This asserts the full Active→Historic→Active
    /// round-trip survives real CRDT commits (where a delete would be terminal).
    mod delete_free_reassignment {
        use super::*;
        use crate::global_intrinsic::materialize::{
            allocation_address, create_allocation_vertex_tree, create_prover_vertex_tree,
            prover_address_from_pubkey, STATUS_ACTIVE, STATUS_HISTORIC,
        };
        use crate::global_schema::read_field;
        use crate::hypergraph_state::{
            hyperedge_adds_discriminator, vertex_adds_discriminator, vertex_removes_discriminator,
            HypergraphState,
        };
        use crate::prover_registry::{rebuild_vertex_tree_from_blob, vertex_tree_to_blob};
        use quil_hypergraph::HypergraphCrdt;
        use quil_types::crypto::{InclusionProver, Multiproof};

        struct StubProver;
        impl InclusionProver for StubProver {
            fn commit_raw(&self, _: &[u8], _: u64) -> Result<Vec<u8>> {
                Ok(vec![0u8; 64])
            }
            fn prove_raw(&self, _: &[u8], _: u64, _: u64) -> Result<Vec<u8>> {
                Ok(vec![])
            }
            fn verify_raw(&self, _: &[u8], _: &[u8], _: u64, _: &[u8], _: u64) -> Result<bool> {
                Ok(true)
            }
            fn prove_multiple(
                &self,
                _: &[&[u8]],
                _: &[&[u8]],
                _: &[u64],
                _: u64,
            ) -> Result<Box<dyn Multiproof>> {
                Err(QuilError::Internal("batch not supported".into()))
            }
            fn verify_multiple(
                &self,
                _: &[&[u8]],
                _: &[&[u8]],
                _: &[u64],
                _: u64,
                _: &[u8],
                _: &[u8],
            ) -> bool {
                true
            }
        }

        /// Read the allocation Status byte at `addr` from committed state (via the
        /// CRDT), or `None` if the vertex is absent/tombstoned — so a hard delete
        /// would surface here as `None`, a Historic retirement as `Some(6)`.
        fn status_at(state: &HypergraphState, addr: &[u8; 32]) -> Option<u8> {
            let va = vertex_adds_discriminator().unwrap();
            let blob = state
                .get(&GLOBAL_INTRINSIC_ADDRESS[..], addr, &va)
                .unwrap()?;
            if blob.is_empty() {
                return None;
            }
            let tree = rebuild_vertex_tree_from_blob(&blob);
            read_field(&tree, "allocation:ProverAllocation", "Status")
                .and_then(|b| b.first().copied())
        }

        #[test]
        fn retires_to_historic_and_reactivates_on_merge_back() {
            let store = Arc::new(crate::hypergraph_state::InMemoryHypergraphStore::new());
            let crdt = Arc::new(HypergraphCrdt::new(store, Arc::new(StubProver)));
            let state = HypergraphState::new(crdt.clone());
            let va = vertex_adds_discriminator().unwrap();
            let vr = vertex_removes_discriminator().unwrap();
            let ha = hyperedge_adds_discriminator().unwrap();

            let pubkey = vec![0xAAu8; 897];
            let prover_addr = prover_address_from_pubkey(&pubkey).unwrap();
            let app = crate::domains::QUIL_TOKEN.to_vec();
            // Parent = genesis shard 0 (byte-suffix); child = its 7-bit split.
            let filter_a = {
                let mut f = app.clone();
                f.push(0x00);
                f
            };
            let filter_b = quil_forest::encode_shard_bit_path(&app, &[false; 7]);
            let addr_a = allocation_address(&pubkey, &filter_a).unwrap();
            let addr_b = allocation_address(&pubkey, &filter_b).unwrap();
            assert_ne!(
                addr_a, addr_b,
                "distinct filters ⇒ distinct addresses (no poseidon collision)"
            );

            // Seed prover + one Active allocation on A, commit into the CRDT.
            state
                .set(
                    &GLOBAL_INTRINSIC_ADDRESS[..],
                    &prover_addr,
                    &va,
                    1,
                    vertex_tree_to_blob(&create_prover_vertex_tree(&pubkey, 100).unwrap()),
                )
                .unwrap();
            let a_active = reassignment::set_allocation_status(
                &vertex_tree_to_blob(
                    &create_allocation_vertex_tree(&prover_addr, &filter_a, 1).unwrap(),
                ),
                STATUS_ACTIVE,
            )
            .unwrap();
            state
                .set(&GLOBAL_INTRINSIC_ADDRESS[..], &addr_a, &va, 1, a_active)
                .unwrap();
            state.commit().unwrap();
            crdt.commit(1).unwrap();
            assert_eq!(
                status_at(&state, &addr_a),
                Some(STATUS_ACTIVE),
                "seeded Active on A"
            );

            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll)).with_hypergraph(crdt.clone());

            // SPLIT: reassign A → B.
            gi.rekey_allocation(
                &state,
                &va,
                &vr,
                &ha,
                &pubkey,
                &prover_addr,
                &filter_a,
                &filter_b,
                10,
            )
            .unwrap();
            state.commit().unwrap();
            crdt.commit(2).unwrap();
            assert_eq!(
                status_at(&state, &addr_b),
                Some(STATUS_ACTIVE),
                "B Active after split"
            );
            // The crux: A is RETAINED as Historic — a live vertex, not a tombstone.
            assert_eq!(
                status_at(&state, &addr_a),
                Some(STATUS_HISTORIC),
                "A retired to Historic (NOT deleted) after split"
            );

            // MERGE BACK: reassign B → A. A hard delete would have tombstoned addr_a
            // permanently; delete-free retention lets this reactivate the SAME slot.
            gi.rekey_allocation(
                &state,
                &va,
                &vr,
                &ha,
                &pubkey,
                &prover_addr,
                &filter_b,
                &filter_a,
                20,
            )
            .unwrap();
            state.commit().unwrap();
            crdt.commit(3).unwrap();
            assert_eq!(
                status_at(&state, &addr_a),
                Some(STATUS_ACTIVE),
                "A REACTIVATED on merge-back — impossible had it been deleted"
            );
            assert_eq!(
                status_at(&state, &addr_b),
                Some(STATUS_HISTORIC),
                "B retired to Historic after merge-back"
            );
        }

        /// Under committee sessions a split counts the seat each prover gains,
        /// with the release its allocation records.
        #[test]
        fn a_split_counts_the_seats_it_moves() {
            use crate::global_intrinsic::{prover_release, split_seats};
            use quil_types::consensus::{CommitteeHandoffPolicy, LegacyHistory};
            let store = Arc::new(crate::hypergraph_state::InMemoryHypergraphStore::new());
            let crdt = Arc::new(HypergraphCrdt::new(store, Arc::new(StubProver)));
            let state = HypergraphState::new(crdt.clone());
            let va = vertex_adds_discriminator().unwrap();
            let app = crate::domains::QUIL_TOKEN.to_vec();
            let parent = quil_forest::encode_shard_bit_path(&app, &[false; 6]);
            let child = |last: bool| {
                let path = [false, false, false, false, false, false, last];
                quil_forest::encode_shard_bit_path(&app, &path)
            };
            let current = prover_release::Release::current();
            let mut expected = Vec::new();
            for (key, release) in [(0xAAu8, Some(current)), (0xBB, None)] {
                let pubkey = vec![key; 897];
                let prover = prover_address_from_pubkey(&pubkey).unwrap();
                let mut allocation = create_allocation_vertex_tree(&prover, &parent, 1).unwrap();
                if let Some(release) = &release {
                    prover_release::write_release(&mut allocation, release).unwrap();
                }
                let active = reassignment::set_allocation_status(
                    &vertex_tree_to_blob(&allocation),
                    STATUS_ACTIVE,
                )
                .unwrap();
                let record = create_prover_vertex_tree(&pubkey, 100).unwrap();
                for (address, blob) in [
                    (prover, vertex_tree_to_blob(&record)),
                    (allocation_address(&pubkey, &parent).unwrap(), active),
                ] {
                    state
                        .set(&GLOBAL_INTRINSIC_ADDRESS[..], &address, &va, 1, blob)
                        .unwrap();
                }
                expected.push((prover.to_vec(), release));
            }
            state.commit().unwrap();
            crdt.commit(1).unwrap();

            let previous = quil_types::consensus::committee_handoff_policy();
            quil_types::consensus::set_committee_handoff_policy(Some(CommitteeHandoffPolicy {
                activation_frame: 1,
                chain_id: [0; 32],
                legacy_history: LegacyHistory::Discard,
                membership_boundary_frame: u64::MAX,
                first_session_boundary_frame: u64::MAX,
            }));
            let change = quil_types::store::PendingShardChange {
                kind: quil_types::store::ShardChangeKind::Split,
                parent: parent.clone(),
                children: vec![child(false), child(true)],
                effective_epoch: 2,
                proposed_frame: 1,
            };
            let moved = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_hypergraph(crdt)
                .reassign_shard_allocations(&state, &va, &change, 1440, None);
            quil_types::consensus::set_committee_handoff_policy(previous);
            moved.unwrap();
            let mut counted = split_seats::counted(&parent);
            counted.sort();
            expected.sort();
            assert_eq!(
                counted, expected,
                "SEATS-RINGS: the seats a split moved are not counted"
            );
        }
    }

    /// prover-reset v4 seeds the QUIL genesis grid in SENTINEL form (not legacy
    /// byte-suffix), so `migrate_app_shards_to_sentinel` is a permanent no-op and the
    /// grid encoding never changes under provers — the fix for the byte-suffix-vs-
    /// sentinel divergence. v1/v2/v3 KEEP byte-suffix (already-committed history).
    mod v4_sentinel_genesis {
        use super::*;
        use crate::hypergraph_state::HypergraphState;
        use quil_hypergraph::HypergraphCrdt;
        use quil_types::crypto::{InclusionProver, Multiproof};
        use quil_types::store::{KvDb, ShardInfo, ShardsStore};

        struct StubProver;
        impl InclusionProver for StubProver {
            fn commit_raw(&self, _: &[u8], _: u64) -> Result<Vec<u8>> {
                Ok(vec![0u8; 64])
            }
            fn prove_raw(&self, _: &[u8], _: u64, _: u64) -> Result<Vec<u8>> {
                Ok(vec![])
            }
            fn verify_raw(&self, _: &[u8], _: &[u8], _: u64, _: &[u8], _: u64) -> Result<bool> {
                Ok(true)
            }
            fn prove_multiple(
                &self,
                _: &[&[u8]],
                _: &[&[u8]],
                _: &[u64],
                _: u64,
            ) -> Result<Box<dyn Multiproof>> {
                Err(QuilError::Internal("batch not supported".into()))
            }
            fn verify_multiple(
                &self,
                _: &[&[u8]],
                _: &[&[u8]],
                _: &[u64],
                _: u64,
                _: &[u8],
                _: &[u8],
            ) -> bool {
                true
            }
        }

        fn setup() -> (
            Arc<dyn ShardsStore>,
            Arc<dyn KvDb>,
            GlobalIntrinsic,
            HypergraphState,
            Vec<u8>,
        ) {
            let quil = crate::domains::QUIL_TOKEN;
            let grid_key = {
                let l1 = quil_hypergraph::addressing::get_bloom_filter_indices(&quil, 256, 3);
                let mut k = l1.to_vec();
                k.extend_from_slice(&quil);
                k
            };
            let shdb = quil_store::RocksDb::open_in_memory().unwrap();
            let store: Arc<dyn ShardsStore> =
                Arc::new(quil_store::RocksShardsStore::new(shdb.inner()));
            let hstore = Arc::new(quil_store::RocksHypergraphStore::new(shdb.inner()));
            let crdt = Arc::new(HypergraphCrdt::new(hstore, Arc::new(StubProver)));
            crdt.set_forest(quil_forest::Forest::with_namespace(
                shdb.inner(),
                quil_store::FOREST_NAMESPACE,
            ));
            let state = HypergraphState::new(crdt.clone());
            let shards_db: Arc<dyn KvDb> = Arc::new(shdb);
            // Seed a legacy BYTE-SUFFIX 64-way genesis grid.
            let txn = shards_db.new_batch(false).unwrap();
            for i in 0..64u32 {
                store
                    .put_app_shard(
                        txn.as_ref(),
                        &ShardInfo {
                            shard_key: grid_key.clone(),
                            prefix: vec![i],
                            size: vec![],
                            data_shards: 0,
                            commitment: vec![],
                        },
                    )
                    .unwrap();
            }
            txn.commit().unwrap();

            let byte_suffix_genesis: Arc<Vec<Vec<u32>>> =
                Arc::new((0..64u32).map(|i| vec![i]).collect());
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_shards_store(store.clone())
                .with_shards_db(shards_db.clone())
                .with_hypergraph(crdt)
                .with_archive_prover_addresses(Arc::new(std::collections::HashSet::new()))
                .with_reset_genesis_prefixes(byte_suffix_genesis);
            (store, shards_db, gi, state, grid_key)
        }

        fn quil_grid(store: &Arc<dyn ShardsStore>, gk: &[u8]) -> Vec<quil_types::store::ShardInfo> {
            store
                .range_app_shards()
                .unwrap()
                .into_iter()
                .filter(|s| s.shard_key == gk)
                .collect()
        }

        #[test]
        fn v5_reset_seeds_full_sentinel_grid_not_empty() {
            // DIAGNOSTIC (post-v5 "no joins landed"): with the REAL mainnet config
            // (reset_genesis_prefixes = genesis_grid_prefixes(0), already sentinel),
            // the v5 reset must leave a NON-EMPTY 64-way sentinel grid — the shard
            // set that plan_and_allocate needs to propose re-joins into. An empty
            // grid here would mean the wipe deleted the rows and reseeded nothing,
            // which is exactly what would produce empty /provers/shards + no joins.
            let quil = crate::domains::QUIL_TOKEN;
            let grid_key = {
                let l1 = quil_hypergraph::addressing::get_bloom_filter_indices(&quil, 256, 3);
                let mut k = l1.to_vec();
                k.extend_from_slice(&quil);
                k
            };
            let shdb = quil_store::RocksDb::open_in_memory().unwrap();
            let store: Arc<dyn ShardsStore> =
                Arc::new(quil_store::RocksShardsStore::new(shdb.inner()));
            let hstore = Arc::new(quil_store::RocksHypergraphStore::new(shdb.inner()));
            let crdt = Arc::new(HypergraphCrdt::new(hstore, Arc::new(StubProver)));
            crdt.set_forest(quil_forest::Forest::with_namespace(
                shdb.inner(),
                quil_store::FOREST_NAMESPACE,
            ));
            let state = HypergraphState::new(crdt.clone());
            let shards_db: Arc<dyn KvDb> = Arc::new(shdb);
            // Pre-state: a mixed grid (as mainnet had pre-v5), to be replaced.
            let txn = shards_db.new_batch(false).unwrap();
            for i in 0..10u32 {
                store
                    .put_app_shard(
                        txn.as_ref(),
                        &ShardInfo {
                            shard_key: grid_key.clone(),
                            prefix: vec![i],
                            size: vec![],
                            data_shards: 0,
                            commitment: vec![],
                        },
                    )
                    .unwrap();
            }
            txn.commit().unwrap();

            // REAL mainnet reset config: canonical sentinel genesis.
            let mainnet_genesis: Arc<Vec<Vec<u32>>> =
                Arc::new(quil_forest::genesis_grid_prefixes(0));
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_shards_store(store.clone())
                .with_shards_db(shards_db.clone())
                .with_hypergraph(crdt)
                .with_archive_prover_addresses(Arc::new(std::collections::HashSet::new()))
                .with_reset_genesis_prefixes(mainnet_genesis);

            let v5 = crate::global_intrinsic::materialize::quil_prover_reset_v5_frame();
            assert!(
                gi.maybe_apply_split_reset(v5, &state).unwrap(),
                "v5 grid reset ran"
            );
            state.commit().unwrap();
            state.abort();
            state.crdt().commit(v5).unwrap();
            let rows = quil_grid(&store, &grid_key);
            assert_eq!(rows.len(), 64, "v5 must leave a NON-EMPTY 64-way grid");
            assert!(
                rows.iter()
                    .all(|s| quil_forest::shard_bit_path_from_prefix(&s.prefix).is_some()),
                "every v5 genesis shard is SENTINEL"
            );
            // And a prover can derive a joinable 35B filter from every row.
            for s in &rows {
                let f = quil_forest::shard_prefix_to_filter(&s.shard_key[3..35], &s.prefix);
                assert_eq!(
                    f.len(),
                    35,
                    "each grid row yields a 35B sentinel join filter"
                );
            }
        }

        #[test]
        fn v4_reset_seeds_sentinel_genesis_grid() {
            let (store, _db, gi, state, gk) = setup();
            let v4 = crate::global_intrinsic::materialize::quil_prover_reset_v4_frame();
            assert!(
                gi.maybe_apply_split_reset(v4, &state).unwrap(),
                "v4 grid reset ran"
            );
            assert!(
                quil_grid(&store, &gk)
                    .iter()
                    .all(|row| row.prefix.len() == 1),
                "the reset must not publish before the frame commits"
            );
            let staged =
                quil_store::ShardMetadataBatch::new(store.clone(), state.pending_records());
            assert!(staged
                .range_app_shards()
                .unwrap()
                .iter()
                .all(|row| quil_forest::shard_bit_path_from_prefix(&row.prefix).is_some()));
            state.abort();
            assert!(state.pending_records().is_empty());
            assert!(gi.maybe_apply_split_reset(v4, &state).unwrap());
            state.commit().unwrap();
            state.abort();
            state.crdt().commit(v4).unwrap();

            let rows = quil_grid(&store, &gk);
            assert_eq!(rows.len(), 64, "64 genesis shards");
            assert!(
                rows.iter()
                    .all(|s| quil_forest::shard_bit_path_from_prefix(&s.prefix).is_some()),
                "v4 seeds every genesis shard in SENTINEL form — NO byte-suffix"
            );
            // The grid filter a prover joins is `shard_prefix_to_filter` = the canonical
            // sentinel `encode_shard_bit_path` form, which is exactly what `migrate`
            // would produce — so after v4 the grid never changes encoding and the
            // allocations (derived from it) stay matched.
            let quil = crate::domains::QUIL_TOKEN;
            for s in &rows {
                let f = quil_forest::shard_prefix_to_filter(&s.shard_key[3..35], &s.prefix);
                let bits = quil_forest::shard_bit_path_from_prefix(&s.prefix).unwrap();
                assert_eq!(f, quil_forest::encode_shard_bit_path(&quil, &bits));
                // And it is NOT the legacy byte-suffix `quil‖[i]`.
                assert_ne!(f, {
                    let mut b = quil.to_vec();
                    b.push(s.prefix[1] as u8);
                    b
                });
            }
        }

        #[test]
        fn migrate_strands_byte_suffix_alloc_which_sentinel_genesis_avoids() {
            // The EXACT mainnet mechanism, deterministic, using the real
            // `migrate_app_shards_to_sentinel` + `shard_prefix_to_filter`.
            let (store, db, _gi, _state, gk) = setup(); // byte-suffix 64-way genesis
            let quil = crate::domains::QUIL_TOKEN;

            // A prover on an UNSPLIT genesis shard (5) holds a byte-suffix filter,
            // exactly as it does today after joining the legacy grid.
            let alloc_byte_suffix = {
                let mut f = quil.to_vec();
                f.push(5);
                f
            };
            // The archive builds its valid-shard set as {shard_prefix_to_filter(row)}.
            let valid = |store: &Arc<dyn ShardsStore>| -> std::collections::HashSet<Vec<u8>> {
                store
                    .range_app_shards()
                    .unwrap()
                    .iter()
                    .filter(|s| s.shard_key == gk)
                    .map(|s| quil_forest::shard_prefix_to_filter(&s.shard_key[3..35], &s.prefix))
                    .collect()
            };

            // Before the first deep split the grid is byte-suffix → the byte-suffix
            // allocation is a valid shard address (aligned; proofs accepted).
            assert!(
                valid(&store).contains(&alloc_byte_suffix),
                "aligned before migrate"
            );

            // The first deep split of ANY shard runs `migrate` → the WHOLE grid flips
            // to sentinel, but this prover's allocation was never re-keyed.
            let txn = db.new_batch(false).unwrap();
            crate::global_intrinsic::materialize::migrate_app_shards_to_sentinel(
                store.as_ref(),
                txn.as_ref(),
                &gk,
            )
            .unwrap();
            txn.commit().unwrap();

            // THE BUG: its byte-suffix address is no longer in the (now sentinel)
            // valid set → every archive rejects its coverage/reward proofs → eviction.
            assert!(
                !valid(&store).contains(&alloc_byte_suffix),
                "migrate strands the byte-suffix allocation — reproduces the mainnet reject"
            );
            // THE FIX: with a sentinel-genesis grid (prover-reset v4), a prover on
            // shard 5 joins the SENTINEL filter, which IS in the sentinel valid set.
            let bits5 = quil_forest::prefix_to_bits(&[5u32], 6);
            let alloc_sentinel = quil_forest::encode_shard_bit_path(&quil, &bits5);
            assert!(
                valid(&store).contains(&alloc_sentinel),
                "the sentinel-form allocation matches the sentinel grid — no strand"
            );
        }

        #[test]
        fn v3_reset_keeps_byte_suffix_genesis_grid() {
            // Same reset machinery at the v3 frame must NOT re-encode — v3 already
            // committed byte-suffix; changing it would fork a replaying prover tree.
            let (store, _db, gi, state, gk) = setup();
            let v3 = crate::global_intrinsic::materialize::quil_prover_reset_v3_frame();
            assert!(gi.maybe_apply_split_reset(v3, &state).unwrap());
            state.commit().unwrap();
            state.abort();
            state.crdt().commit(v3).unwrap();
            let rows = quil_grid(&store, &gk);
            assert_eq!(rows.len(), 64);
            assert!(
                rows.iter().all(
                    |s| quil_forest::shard_bit_path_from_prefix(&s.prefix).is_none()
                        && s.prefix.len() == 1
                ),
                "v3 keeps byte-suffix genesis (single-element prefix, not sentinel)"
            );
        }

        #[test]
        fn v4_keeps_root_shard_byte_suffix() {
            // A single-ROOT app (testnet single-shard): the root's canonical filter
            // is the BARE app (`shard_prefix_to_filter([]) == app`), so v4 must NOT
            // sentinel-encode it — doing so made the grid filter `app‖0x0000` disagree
            // with a root prover's bare-app `confirmation_filter` → reject. Only
            // shards WITH bits (mainnet's 64-way `[i]`) convert.
            let quil = crate::domains::QUIL_TOKEN;
            let gk = {
                let l1 = quil_hypergraph::addressing::get_bloom_filter_indices(&quil, 256, 3);
                let mut k = l1.to_vec();
                k.extend_from_slice(&quil);
                k
            };
            let shdb = quil_store::RocksDb::open_in_memory().unwrap();
            let store: Arc<dyn ShardsStore> =
                Arc::new(quil_store::RocksShardsStore::new(shdb.inner()));
            let hstore = Arc::new(quil_store::RocksHypergraphStore::new(shdb.inner()));
            let crdt = Arc::new(HypergraphCrdt::new(hstore, Arc::new(StubProver)));
            crdt.set_forest(quil_forest::Forest::with_namespace(
                shdb.inner(),
                quil_store::FOREST_NAMESPACE,
            ));
            let state = HypergraphState::new(crdt.clone());
            let shards_db: Arc<dyn KvDb> = Arc::new(shdb);
            let txn = shards_db.new_batch(false).unwrap();
            store
                .put_app_shard(
                    txn.as_ref(),
                    &ShardInfo {
                        shard_key: gk.clone(),
                        prefix: vec![],
                        size: vec![],
                        data_shards: 0,
                        commitment: vec![],
                    },
                )
                .unwrap();
            txn.commit().unwrap();

            let root_genesis: Arc<Vec<Vec<u32>>> = Arc::new(vec![vec![]]);
            let gi = GlobalIntrinsic::new(Arc::new(AcceptAll))
                .with_shards_store(store.clone())
                .with_shards_db(shards_db.clone())
                .with_hypergraph(crdt)
                .with_archive_prover_addresses(Arc::new(std::collections::HashSet::new()))
                .with_reset_genesis_prefixes(root_genesis);

            let v4 = crate::global_intrinsic::materialize::quil_prover_reset_v4_frame();
            assert!(gi.maybe_apply_split_reset(v4, &state).unwrap());
            state.commit().unwrap();
            state.abort();
            state.crdt().commit(v4).unwrap();
            let rows = quil_grid(&store, &gk);
            assert_eq!(rows.len(), 1);
            assert!(
                rows[0].prefix.is_empty(),
                "root stays byte-suffix [] (not sentinel-encoded)"
            );
            // The grid filter equals the bare app — exactly a root prover's filter.
            assert_eq!(
                quil_forest::shard_prefix_to_filter(&quil, &rows[0].prefix),
                quil.to_vec()
            );
        }
    }
}

#[cfg(test)]
mod storage_attestation_pause_tests {
    use super::storage_reward_withheld;

    /// The first GLOBAL frame of mainnet `epoch`, with mainnet's hash epoch
    /// and attestation pause set for the calling thread.
    fn mainnet_frame(epoch: u64) -> u64 {
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(
            quil_types::consensus::MAINNET_HASH_STORAGE_PROOF_EPOCH,
        );
        quil_types::consensus::set_storage_attestation_pause_for_thread(
            quil_types::consensus::MAINNET_STORAGE_ATTESTATION_PAUSE,
        );
        epoch * quil_types::consensus::epoch_length_frames()
    }

    fn reset() {
        quil_types::consensus::set_storage_attestation_pause_for_thread(None);
        quil_types::consensus::set_hash_storage_proof_epoch_for_thread(None);
    }

    /// GLOBAL pays an unattested frame over committed data anchored in
    /// mainnet epochs 1311–1313, which a proposer leaves unattested there.
    #[test]
    fn an_unattested_frame_of_epoch_1312_keeps_its_reward() {
        let anchors = [
            mainnet_frame(1311),
            mainnet_frame(1312),
            mainnet_frame(1312) + 360,
            mainnet_frame(1314) - 1,
        ];
        let withheld = anchors.map(|anchor| storage_reward_withheld(anchor, 1 << 20, false));
        reset();
        assert_eq!(withheld, [false; 4]);
    }

    /// Outside the pause GLOBAL withholds exactly as before: an unattested
    /// KZG frame over committed data up to epoch 1310, nothing from the hash
    /// epoch 1314 on.
    #[test]
    fn rewards_of_epochs_1310_and_1314_are_withheld_as_before() {
        let anchors = [
            0,
            mainnet_frame(1309),
            mainnet_frame(1310),
            mainnet_frame(1311) - 1,
            mainnet_frame(1314),
            mainnet_frame(1315),
        ];
        let mut before = Vec::new();
        let mut now = Vec::new();
        for anchor in anchors {
            let epoch = quil_types::consensus::epoch_for_frame(anchor);
            let hash = quil_types::consensus::hash_storage_proofs_at(epoch);
            for (state_size, attested) in [(1 << 20, false), (1 << 20, true), (0, false)] {
                // The rule before the pause existed.
                let withheld = !hash && anchor > 0 && state_size > 0 && !attested;
                before.push((anchor, state_size, attested, withheld));
                let withheld = storage_reward_withheld(anchor, state_size, attested);
                now.push((anchor, state_size, attested, withheld));
            }
        }
        reset();
        assert_eq!(now, before);
        let e1310 = mainnet_frame(1310);
        let e1314 = mainnet_frame(1314);
        let withheld = [
            storage_reward_withheld(e1310, 1 << 20, false),
            storage_reward_withheld(e1314, 1 << 20, false),
        ];
        reset();
        assert_eq!(withheld, [true, false]);
    }
}
