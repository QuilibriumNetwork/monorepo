//! Own an isolated GLOBAL materializer and its captured execution providers.
//! This checkpoint check is not selected-consensus-parent authentication.
use super::*;

#[path = "frame_materializer_live_publication.rs"]
mod publication;
use crate::execution_summary::ExecutionRole;
use crate::global_frame_size::GlobalFrameForm;
pub use publication::CanonicalAttempt;
use quil_execution::{ExecutionBranch, ExecutionBranchLimits};

#[cfg(test)]
#[path = "frame_materializer_branch_tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug)]
pub struct MaterializerBranchLimits {
    pub execution: ExecutionBranchLimits,
    pub max_metadata_entries: usize,
    pub max_metadata_bytes: usize,
    /// Canonical size without the certificate, as members voted on it
    /// ([`crate::global_frame_size`]), checked before preverification.
    /// This bounds accepted input, not allocator/RSS or proof-worker memory.
    pub max_frame_bytes: usize,
    /// Bundles plus their request slots, including empty bundles/absent slots.
    pub max_frame_items: usize,
}

impl MaterializerBranchLimits {
    /// These limits for executing a frame that is already final, without the
    /// caps that only discard the attempt. Reads hold no memory (the overlay
    /// keeps only a fixed bitmap of touched prefixes): the split at 837360
    /// read past 512 MB and fell back after six attempts. One record is
    /// part of the delta, and metadata follows the frame's writes and the
    /// applications it lays out again. The delta and registry caps stay and
    /// bound memory; the in-place fallback, which has none, executes a frame
    /// past them.
    pub fn for_finalized_frame(mut self) -> Self {
        let state = &mut self.execution.state;
        state.overlay.max_read_bytes = u64::MAX;
        state.overlay.max_read_operations = u64::MAX;
        state.overlay.max_record_bytes = usize::MAX;
        state.max_metadata_entries = usize::MAX;
        state.max_metadata_bytes = usize::MAX;
        self.max_metadata_entries = usize::MAX;
        self.max_metadata_bytes = usize::MAX;
        self
    }

    /// These per-frame limits for `frames` frames executed in one branch.
    /// Its delta, reads, metadata and registry additions accumulate across
    /// them, so those caps scale by `frames`. So does the record cap, since
    /// a frame's own record adds a key to the largest frame, and the size
    /// buckets of all applications are one record. Cursor, registry row and
    /// frame input caps bound one item each and stay.
    pub fn for_frames(mut self, frames: usize) -> Self {
        let frames = frames.max(1);
        let overlay = &mut self.execution.state.overlay;
        overlay.max_delta_bytes = overlay.max_delta_bytes.saturating_mul(frames);
        overlay.max_delta_entries = overlay.max_delta_entries.saturating_mul(frames);
        overlay.max_read_bytes = overlay.max_read_bytes.saturating_mul(frames as u64);
        overlay.max_read_operations = overlay.max_read_operations.saturating_mul(frames as u64);
        let registry = &mut self.execution.registry;
        for cap in [
            &mut overlay.max_record_bytes,
            &mut self.execution.state.max_metadata_entries,
            &mut self.execution.state.max_metadata_bytes,
            &mut registry.max_vertices,
            &mut registry.max_input_bytes,
            &mut registry.max_cache_entries,
            &mut registry.max_cache_bytes,
            &mut self.max_metadata_entries,
            &mut self.max_metadata_bytes,
        ] {
            *cap = cap.saturating_mul(frames);
        }
        self
    }
}

/// A GLOBAL execution that reads at least this much logs its totals at info.
const LOGGED_EXECUTION_READ_BYTES: u64 = 64 << 20;
const LOGGED_EXECUTION_READ_OPERATIONS: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaterializerMetadataUsage {
    pub entries: usize,
    pub bytes: usize,
}

/// Execution evidence only. Consumed bundles may leave the public mempool only
/// after an authenticated finalization publishes this frame canonically.
#[derive(Debug)]
pub struct TentativeFrameResult {
    pub frame_number: u64,
    pub processed: usize,
    pub skipped: usize,
    pub prover_root: [u8; 32],
    /// The bundles execution processed (`MaterializeResult::finalized_bundles`).
    pub consumed_bundles: Vec<Vec<u8>>,
    /// The bundles execution skipped (`MaterializeResult::skipped_bundles`).
    pub skipped_bundles: Vec<Vec<u8>>,
    /// The storage seat parts execution applied
    /// (`MaterializeResult::seat_parts`).
    pub seat_parts: Vec<quil_types::execution::SeatPartChange>,
    pub checkpoint: GlobalExecutionCheckpoint,
    pub prover_ops: crate::prover_op_tally::ProverOpTally,
    /// A publication's storage epoch proofs by outcome, logged once its batch
    /// commits.
    pub(crate) proof_outcomes: Option<crate::proof_outcome_tally::ProofOutcomeTally>,
    /// A publication's execution, recorded once its batch commits.
    pub(crate) execution: Option<crate::execution_summary::PendingExecution>,
    /// What a publication cost, known once its batch commits.
    pub(crate) times: crate::global_turn::PublicationTimes,
}

/// No primary-store, notification or writable materializer handles are exposed.
/// Dropping this owner invalidates retained storage, including on construction
/// failure. A failed or unwound frame attempt permanently closes this branch;
/// independently captured descendants keep their own generations.
pub struct MaterializerBranch {
    execution: ExecutionBranch,
    materializer: FrameMaterializer,
    metadata: MaterializerMetadataUsage,
    limits: MaterializerBranchLimits,
}

fn unavailable(message: &str) -> QuilError {
    QuilError::ExecutionUnavailable(message.into())
}

struct FrameAttempt {
    overlay: Arc<quil_forest::ExecutionOverlay>,
    succeeded: bool,
}
impl Drop for FrameAttempt {
    fn drop(&mut self) {
        if !self.succeeded {
            self.overlay.close();
        }
    }
}

impl MaterializerBranch {
    pub(super) fn execution(&self) -> &ExecutionBranch {
        &self.execution
    }

    /// Log what this branch has read executing up to `frame`, against its
    /// read caps (`None`: uncapped).
    pub(crate) fn log_reads(&self, what: &'static str, frame: u64) {
        let stats = self.execution.overlay().stats();
        let caps = self.limits.execution.state.overlay;
        let read_cap_mb = (caps.max_read_bytes != u64::MAX).then_some(caps.max_read_bytes >> 20);
        let read_cap_operations =
            (caps.max_read_operations != u64::MAX).then_some(caps.max_read_operations);
        if stats.read_bytes >= LOGGED_EXECUTION_READ_BYTES
            || stats.read_operations >= LOGGED_EXECUTION_READ_OPERATIONS
        {
            info!(what, frame, read_mb = stats.read_bytes >> 20, read_operations = stats.read_operations,
                read_cap_mb = ?read_cap_mb, read_cap_operations = ?read_cap_operations,
                "large GLOBAL execution read");
        } else {
            debug!(
                what,
                frame,
                read_bytes = stats.read_bytes,
                read_operations = stats.read_operations,
                "GLOBAL execution read"
            );
        }
    }

    fn check_open(&self) -> Result<()> {
        if self.execution.overlay().stats().closed {
            return Err(unavailable("materializer branch is closed"));
        }
        if !self.execution.overlay().execution_healthy() {
            self.execution.overlay().close();
            return Err(unavailable(
                "materializer branch has a prior storage failure",
            ));
        }
        Ok(())
    }

    pub fn cursor(&self) -> Result<u64> {
        self.check_open()?;
        Ok(self.materializer.last_materialized_frame())
    }

    /// The application state this branch was captured over, until it executes.
    pub(super) fn application_state(&self) -> Result<quil_hypergraph::ApplicationState> {
        self.materializer.hypergraph.application_state()
    }

    pub fn prover_root(&self) -> Result<[u8; 32]> {
        self.check_open()?;
        self.materializer
            .hypergraph
            .current_forest_phase_root(&[0xff; 32], 0)
    }

    pub fn storage_usage(&self) -> quil_forest::OverlayStats {
        self.execution.overlay().stats()
    }

    /// The bundle, of `bundles`, whose execution ended the last frame's here
    /// early.
    pub(super) fn stopped_at(&self, bundles: usize) -> Option<usize> {
        self.materializer
            .bundle_marks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
            .checked_sub(1)
            .filter(|&at| at < bundles)
    }

    /// What each bundle of the last frame executed here staged, in the
    /// frame's order, for as many as its execution finished; `None` for one
    /// it refused.
    pub(super) fn bundle_writes(&self) -> Vec<Option<quil_hypergraph::StagedWrites>> {
        self.materializer
            .bundle_marks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .windows(2)
            .map(|marks| {
                let ((before, refused), (after, refused_after)) = (marks[0], marks[1]);
                (refused == refused_after).then(|| after.since(before))
            })
            .collect()
    }

    pub fn metadata_usage(&self) -> MaterializerMetadataUsage {
        self.metadata
    }

    /// Local execution provenance only; absence is a legacy/unbound checkpoint
    /// and must never be replaced by guessing an identity from the clock head.
    pub fn completed_checkpoint(&self) -> Result<Option<GlobalExecutionCheckpoint>> {
        self.check_open()?;
        let checkpoint = execution_checkpoint::read_completed(
            self.execution.hypergraph_store().as_ref(),
            &self.materializer.hypergraph,
            self.cursor()?,
        )?;
        self.check_open()?;
        Ok(checkpoint)
    }

    /// A branch over this one's state, executing for the same role.
    pub fn capture_child(&self, limits: MaterializerBranchLimits) -> Result<Self> {
        self.check_open()?;
        self.materializer
            .capture_execution_branch_as(limits, self.materializer.execution_role)
    }

    /// Execute exactly the next frame. Parent selection and certificates must
    /// be authenticated by the eventual runtime owner before using this result.
    /// Neither a stored clock head nor a matching state root does that binding.
    pub fn materialize(
        &mut self,
        frame: &quil_types::proto::global::GlobalFrame,
    ) -> Result<TentativeFrameResult> {
        self.check_open()?;
        let mut attempt = FrameAttempt {
            overlay: self.execution.overlay().clone(),
            succeeded: false,
        };
        let items = frame
            .requests
            .iter()
            .try_fold(frame.requests.len(), |count, bundle| {
                count
                    .checked_add(bundle.requests.len())
                    .filter(|next| *next <= self.limits.max_frame_items)
            })
            .filter(|count| *count <= self.limits.max_frame_items);
        if items.is_none() || !GlobalFrameForm::Decoded(frame).fits(self.limits.max_frame_bytes) {
            return Err(unavailable("tentative frame input budget exceeded"));
        }
        let header = frame
            .header
            .as_ref()
            .ok_or_else(|| unavailable("tentative frame has no header"))?;
        let number = header.frame_number;
        if self.materializer.last_materialized_frame().checked_add(1) != Some(number)
            || number.checked_add(1).is_none()
        {
            return Err(unavailable(
                "tentative frame must immediately follow its captured cursor",
            ));
        }
        self.materializer
            .bundle_marks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        let result = self.materializer.materialize(frame)?;
        self.check_open()?;
        let root: [u8; 32] = result
            .local_prover_root
            .as_slice()
            .try_into()
            .map_err(|_| unavailable("tentative frame omitted its prover root"))?;
        if !result.prover_root_matched
            || self.materializer.last_materialized_frame() != number
            || read_cursor(self.execution.hypergraph_store().as_ref())? != number
        {
            return Err(unavailable("tentative frame checkpoint did not complete"));
        }
        self.check_open()?;
        let checkpoint = self
            .completed_checkpoint()?
            .ok_or_else(|| unavailable("tentative frame has no execution checkpoint"))?;
        if !checkpoint.matches_frame(frame)? {
            return Err(unavailable("tentative completion belongs to another input"));
        }
        attempt.succeeded = true;
        Ok(TentativeFrameResult {
            frame_number: number,
            processed: result.processed,
            skipped: result.skipped,
            prover_root: root,
            consumed_bundles: result.finalized_bundles,
            skipped_bundles: result.skipped_bundles,
            seat_parts: result.seat_parts,
            checkpoint,
            prover_ops: result.prover_ops,
            proof_outcomes: result.proof_outcomes,
            execution: result.execution,
            times: Default::default(),
        })
    }
}

fn read_cursor(store: &dyn HypergraphStore) -> Result<u64> {
    let txn = store.new_transaction(false)?;
    let bytes = txn.get(&quil_store::encoding::global_materialized_cursor_key())?;
    txn.abort()?;
    match bytes {
        None => Ok(0),
        Some(bytes) => {
            Ok(u64::from_be_bytes(bytes.as_slice().try_into().map_err(
                |_| unavailable("invalid captured materializer cursor"),
            )?))
        }
    }
}

impl FrameMaterializer {
    /// Another materialization, publication or capture holds the frame lock.
    pub(crate) fn frame_execution_busy(&self) -> bool {
        matches!(
            self.frame_execution.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }

    /// Capture a complete materializer over one same-store checkpoint. The
    /// frame mutex excludes materialize/frozen-skip; CRDT/engine capture excludes
    /// commits and in-flight engine mutations. Cursor comparison rejects a
    /// concurrent seeding/sync transition instead of treating clock head as the
    /// execution frontier. Strict execution checks the actual captured parent
    /// root before any maintenance, including while records are ahead of state.
    ///
    /// Public progress/admission/catch-up hooks are absent. Node coverage and
    /// mismatch diagnostics are private; immutable maintenance and crypto
    /// services may be shared. Aggregate admission, lifetime, disk policy and
    /// canonical promotion are still the runtime owner's responsibility.
    /// Its executions count as for a proposal.
    pub fn capture_execution_branch(
        &self,
        limits: MaterializerBranchLimits,
    ) -> Result<MaterializerBranch> {
        self.capture_execution_branch_as(limits, ExecutionRole::Proposal)
    }

    /// [`Self::capture_execution_branch`], executing for `role`.
    pub(in crate::frame_materializer) fn capture_execution_branch_as(
        &self,
        limits: MaterializerBranchLimits,
        role: ExecutionRole,
    ) -> Result<MaterializerBranch> {
        let _frame = self
            .frame_execution
            .try_lock()
            .map_err(|error| quil_execution::lock_unavailable("materializer frame lock", error))?;
        let _named = self.name_frame_lock("branch capture", self.last_materialized_frame());
        self.capture_execution_branch_with(limits, role, |registry| {
            self.execution_manager
                .capture_execution_branch_seeded(limits.execution, registry)
                .map(|branch| (branch, ()))
        })
        .map(|(branch, ())| branch)
    }

    /// The caller already holds the source frame lock. The factory may retain
    /// the execution barriers through publication without reacquiring them.
    /// It receives the canonical registry, which may seed the branch's own.
    /// `role`: what the branch's executions are for.
    fn capture_execution_branch_with<T>(
        &self,
        limits: MaterializerBranchLimits,
        role: ExecutionRole,
        capture: impl FnOnce(&ConcreteProverRegistry) -> Result<(ExecutionBranch, T)>,
    ) -> Result<(MaterializerBranch, T)> {
        if self.prover_sync_in_progress.load(Ordering::SeqCst) {
            return Err(unavailable("materializer prover sync is active"));
        }
        if self.unified_cutover_consolidate.is_some() || self.prover_tree_reset.is_some() {
            return Err(unavailable(
                "opaque materializer maintenance cannot be captured",
            ));
        }
        let registry = self
            .prover_registry
            .as_any()
            .and_then(|r| r.downcast_ref::<ConcreteProverRegistry>())
            .ok_or_else(|| unavailable("unsupported materializer registry"))?;
        if self
            .eviction_registry
            .as_ref()
            .is_some_and(|r| !r.shares_cache_with(registry))
        {
            return Err(unavailable(
                "materializer eviction registry differs from execution registry",
            ));
        }
        if !Arc::ptr_eq(&self.hypergraph, &self.execution_manager.crdt()) {
            return Err(unavailable("materializer execution CRDT mismatch"));
        }
        let identity = self
            .hypergraph
            .backing_store_identity()
            .ok_or_else(|| unavailable("materializer requires identifiable storage"))?;
        if self.hypergraph_store.backing_store_identity().as_ref() != Some(&identity)
            || self.clock_store.backing_store_identity().as_ref() != Some(&identity)
        {
            return Err(unavailable("materializer provider store mismatch"));
        }
        let halt_guard =
            quil_types::lock_wait::lock("coverage metadata", &self.coverage_halt_durations)
                .map_err(|_| unavailable("materializer coverage metadata poisoned"))?;
        let entries = halt_guard
            .len()
            .checked_add(2)
            .ok_or_else(|| unavailable("materializer metadata entry overflow"))?;
        let bytes = halt_guard
            .keys()
            .fold(
                4096usize.checked_add(self.prover_address.len()),
                |total, key| {
                    total
                        .and_then(|v| v.checked_add(128))
                        .and_then(|v| v.checked_add(key.len()))
                },
            )
            .ok_or_else(|| unavailable("materializer metadata byte overflow"))?;
        if entries > limits.max_metadata_entries || bytes > limits.max_metadata_bytes {
            return Err(unavailable("materializer metadata budget exceeded"));
        }
        let halt = halt_guard.clone();
        drop(halt_guard);
        self.settle_owed_layouts()?;
        let cursor = self.last_materialized_frame.load(Ordering::SeqCst);
        let epoch = self.last_eviction_pass_epoch.load(Ordering::SeqCst);
        let (execution, retained) = capture(registry)?;
        if read_cursor(execution.hypergraph_store().as_ref())? != cursor {
            return Err(unavailable(
                "captured durable cursor differs from materializer cursor",
            ));
        }
        let crdt = execution.manager().crdt();
        if crdt.prover_tree_unfinished()? {
            return Err(unavailable("captured prover tree is partly pulled"));
        }
        let root = crdt.current_forest_phase_root(&[0xff; 32], 0)?;
        match crdt.prover_root_at(cursor) {
            Some(recorded) if recorded.as_slice() != root => {
                return Err(unavailable(
                    "captured prover root differs from completed frame",
                ))
            }
            None if cursor != 0 => {
                return Err(unavailable("captured frame has no completed prover root"))
            }
            _ => {}
        }
        let registry = Arc::new(execution.registry().clone());
        let mut materializer = FrameMaterializer::new(
            execution.manager().clone(),
            registry.clone(),
            execution.clock_store().clone(),
            crdt,
            execution.hypergraph_store().clone(),
            self._reward_issuance.clone(),
            self.prover_address.clone(),
            self.archive_mode,
        );
        materializer.tentative_execution = true;
        materializer.execution_role = role;
        materializer.global_maintenance = self.global_maintenance.clone();
        materializer.seal_notes = self.seal_notes.clone();
        materializer.eviction_grace_frames = self.eviction_grace_frames;
        materializer.evictions_enabled = self.evictions_enabled;
        materializer.eviction_registry = self.eviction_registry.as_ref().map(|_| registry);
        materializer.frozen_era_recovery_enabled = self.frozen_era_recovery_enabled;
        materializer.frame_prover = self.frame_prover.clone();
        materializer.bls = self.bls.clone();
        *materializer.coverage_halt_durations.lock().unwrap() = halt;
        materializer
            .last_materialized_frame
            .store(cursor, Ordering::SeqCst);
        materializer
            .last_eviction_pass_epoch
            .store(epoch, Ordering::SeqCst);
        let branch = MaterializerBranch {
            execution,
            materializer,
            limits,
            metadata: MaterializerMetadataUsage { entries, bytes },
        };
        branch.check_open()?;
        Ok((branch, retained))
    }
}
