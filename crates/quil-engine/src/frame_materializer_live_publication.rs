//! Commit one fresh, authenticated frame and adopt its live execution state.
use super::*;

/// One attempt to execute an already-canonical GLOBAL frame atomically.
#[derive(Debug)]
pub enum CanonicalAttempt {
    /// State, receipt and cursor published in one batch.
    Published(TentativeFrameResult),
    /// The cursor already covers this exact frame.
    Replayed,
    /// Not published; nothing changed. The caller may use the in-place path.
    Unavailable(QuilError),
    /// Not published: the frame waits for a proof verdict
    /// ([`FrameMaterializer::finalized_proof_wait`]). The in-place path would
    /// run the check under the frame lock.
    Unverified,
}

impl FrameMaterializer {
    /// Execute the canonical record at the next height the way a consensus
    /// finalization is published: privately, then state, receipt and cursor in
    /// one batch. The record is already canonical (stored by sync or by the
    /// finalization fallback) and is not rewritten.
    ///
    /// The in-place path writes execution effects progressively. A crash
    /// there leaves an unfinished-execution marker that refuses every
    /// execution until a restart resolves it
    /// ([`FrameMaterializer::recover_unfinished_execution`]), so this path
    /// runs first whenever it can.
    /// Unavailable covers inputs over the branch budget, a local prover root
    /// that differs from the header (the in-place path records that
    /// divergence for reconcile), storage without branch support and a busy
    /// or conflicting capture.
    pub fn materialize_canonical_atomically(
        &self,
        frame: &quil_types::proto::global::GlobalFrame,
        limits: MaterializerBranchLimits,
    ) -> CanonicalAttempt {
        let Some(header) = frame.header.as_ref() else {
            return CanonicalAttempt::Unavailable(unavailable("canonical frame has no header"));
        };
        let number = header.frame_number;
        // A capture starts at the completed frame's recorded prover root and
        // execution needs that root to be the header's parent commitment, so
        // when they differ the attempt can only fail, and only after the
        // capture. An archive replaying far below the head, where the in-place
        // path does not compare roots, spent ~5 s capturing three times per
        // frame: 16 s a frame, a day for 5,300 frames (2026-10-12).
        let cursor = self.last_materialized_frame.load(Ordering::SeqCst);
        if cursor.checked_add(1) == Some(number)
            && self
                .hypergraph
                .prover_root_at(cursor)
                .is_some_and(|recorded| recorded != header.prover_tree_commitment)
        {
            return CanonicalAttempt::Unavailable(unavailable(
                "tentative parent prover root mismatch",
            ));
        }
        let attempt = self.publish_atomically(frame, limits, false, |branch| {
            let cursor = branch.cursor()?;
            let clock = branch.execution.clock_store();
            if clock.get_global_clock_frame(number)? != *frame {
                return Err(unavailable(
                    "frame is not the canonical record at its height",
                ));
            }
            if number == cursor {
                return match branch.completed_checkpoint()? {
                    Some(receipt) if receipt.matches_frame(frame)? => Ok(false),
                    _ => Err(unavailable(
                        "canonical frame at the cursor has no matching receipt",
                    )),
                };
            }
            if cursor.checked_add(1) != Some(number) {
                return Err(unavailable("canonical frame is not the next height"));
            }
            // A receipt must describe the canonical base; a store without
            // one keeps the in-place path's semantics for its base.
            if let Some(receipt) = branch.completed_checkpoint()? {
                if !receipt.matches_frame(&clock.get_global_clock_frame(cursor)?)? {
                    return Err(unavailable(
                        "canonical base differs from its execution receipt",
                    ));
                }
            }
            Ok(true)
        });
        match attempt {
            Ok(Some(result)) => CanonicalAttempt::Published(result),
            Ok(None) => CanonicalAttempt::Replayed,
            Err(error) if self.stopped_unverified(number, &error) => CanonicalAttempt::Unverified,
            Err(error) => CanonicalAttempt::Unavailable(error),
        }
    }

    /// The consensus owner must validate finality, ancestry and pre-state in
    /// `authenticate`, against this fresh capture. Tentative proposal leases
    /// are never promoted into the canonical store.
    pub(in crate::frame_materializer) fn materialize_atomically(
        &self,
        frame: &quil_types::proto::global::GlobalFrame,
        limits: MaterializerBranchLimits,
        authenticate: impl FnOnce(&MaterializerBranch) -> Result<bool>,
    ) -> Result<Option<TentativeFrameResult>> {
        self.publish_atomically(frame, limits, true, authenticate)
    }

    /// `write_clock`: publish the frame's clock record in the same batch.
    /// False only for a record that is already canonical.
    fn publish_atomically(
        &self,
        frame: &quil_types::proto::global::GlobalFrame,
        limits: MaterializerBranchLimits,
        write_clock: bool,
        authenticate: impl FnOnce(&MaterializerBranch) -> Result<bool>,
    ) -> Result<Option<TentativeFrameResult>> {
        let number = frame
            .header
            .as_ref()
            .ok_or_else(|| unavailable("finalized frame has no header"))?
            .frame_number;
        // Holds the frame lock (and, for a finalization, the execution lease):
        // votes and proposals on this node wait for it.
        let mut timing = crate::stage_clock::StageClock::start_publication(
            if write_clock {
                "GLOBAL finalization publication"
            } else {
                "GLOBAL canonical publication"
            },
            number,
            crate::stage_clock::SLOW_EXECUTION,
        );
        let result = self.materialize_atomically_inner(
            frame,
            limits,
            write_clock,
            authenticate,
            &mut timing,
        );
        self.execution_counters.attempted(&result);
        if let Err(error) = &result {
            self.note_missing_record(number, error);
        }
        let mut result = result?;
        if let Some(published) = &mut result {
            published.prover_ops.log(number);
            if let Some(tally) = &published.proof_outcomes {
                tally.log(number);
            }
            // Committed: an attempt that failed before here counted only
            // as abandoned.
            let execution = published.execution.take();
            published.times = crate::global_turn::PublicationTimes {
                execute_ms: timing.step_ms("execute frame"),
                publish_ms: timing
                    .step_ms("prepare snapshot")
                    .zip(timing.step_ms("publish"))
                    .map(|(prepare, commit)| prepare + commit),
                reward_ms: execution
                    .as_ref()
                    .and_then(|execution| execution.section_ms("rewards")),
            };
            if let Some(execution) = execution {
                execution.completed();
            }
            // Left out of the branch's own completion: a branch may be
            // discarded, and the epoch's penalties are logged once.
            quil_execution::seniority_penalty_log::end_frame(number);
        }
        // All execution barriers were released before these callbacks, including
        // on an authenticated replay after a previous commit or restart.
        if let Some(refresh) = &self.shard_admission_refresh {
            let refreshed = refresh(number);
            crate::bounded_warn::note_retry(ADMISSION_REFRESH, number, refreshed.as_ref().err());
        }
        if let Some(current) = &self.current_frame {
            current.materialize(number);
        }
        timing.mark("post-publication callbacks");
        Ok(result)
    }

    fn materialize_atomically_inner(
        &self,
        frame: &quil_types::proto::global::GlobalFrame,
        limits: MaterializerBranchLimits,
        write_clock: bool,
        // False is allowed only for an exact, authenticated completed replay.
        authenticate: impl FnOnce(&MaterializerBranch) -> Result<bool>,
        timing: &mut crate::stage_clock::StageClock,
    ) -> Result<Option<TentativeFrameResult>> {
        // A conflict here discards an executed frame; wait out brief holders.
        let patience = quil_types::lock_patience::Patience::new();
        let frame_guard = patience
            .lock_held_by(
                "frame lock",
                &self.frame_execution,
                quil_types::global_execution::frame_lock_holder,
            )
            .ok_or_else(|| unavailable("canonical materializer is busy or poisoned"))?;
        let named = self.name_frame_lock(
            "atomic publication",
            frame
                .header
                .as_ref()
                .map_or(0, |header| header.frame_number),
        );
        // Asked before the capture: the publication holds the engines locked.
        let proof_worker = self.execution_manager.has_proof_worker();
        let capture_started = std::time::Instant::now();
        let captured = self.capture_execution_branch_with(
            limits,
            crate::execution_summary::ExecutionRole::Publication,
            |registry| {
                self.execution_manager
                    .capture_execution_branch_guarded_seeded(limits.execution, registry)
            },
        );
        self.execution_counters.captured(capture_started.elapsed());
        let (mut branch, mut publication) = captured?;
        timing.mark("capture branch");
        // Node-local coverage and diagnostic writers must not be overwritten by
        // metadata captured before their update. Keep their locks through adoption.
        let patience = quil_types::lock_patience::Patience::new();
        let mut coverage = patience
            .lock("coverage metadata", &self.coverage_halt_durations)
            .ok_or_else(|| unavailable("canonical coverage metadata is busy or poisoned"))?;
        if *coverage
            != *branch
                .materializer
                .coverage_halt_durations
                .lock()
                .map_err(|_| unavailable("private coverage metadata poisoned"))?
        {
            return Err(unavailable("canonical coverage changed during capture"));
        }
        let status = patience
            .lock("prover status", &self.prover_status)
            .ok_or_else(|| unavailable("canonical prover status is busy or poisoned"))?;
        if !authenticate(&branch)? {
            return Ok(None);
        }
        timing.mark("authenticate");
        if write_clock {
            let clock = branch.execution.clock_store();
            let txn = clock.new_transaction(false)?;
            clock.put_global_clock_frame(frame, txn.as_ref())?;
            txn.commit()?;
        }
        // An operation without a verdict stops the attempt, which holds the
        // locks a check would keep: the gate ahead of it lets through only
        // what this state refuses, which an earlier operation may lift.
        // Without a proof worker no verdict would come to wait for.
        let recorded = proof_worker.then(quil_execution::manager::recorded_misses_scope);
        let result = match (branch.materialize(frame), recorded) {
            (Err(error), Some(recorded))
                if quil_execution::manager::is_not_verified_here_yet(&error) =>
            {
                if let (Some(stopped), Some(header)) = (recorded.stopped(), &frame.header) {
                    self.await_stopped_proof(header.frame_number, stopped);
                }
                return Err(error);
            }
            (executed, recorded) => {
                drop(recorded);
                executed?
            }
        };
        #[cfg(test)]
        crate::frame_materializer::tests::observe_frame_lock(
            "after the branch's execution",
            named.is_some(),
        );
        timing.mark("execute frame");
        branch.log_reads(
            if write_clock {
                "GLOBAL finalization publication"
            } else {
                "GLOBAL canonical publication"
            },
            result.frame_number,
        );
        let number = result.frame_number;
        let epoch = branch
            .materializer
            .last_eviction_pass_epoch
            .load(Ordering::SeqCst);
        let private_coverage = std::mem::take(
            &mut *branch
                .materializer
                .coverage_halt_durations
                .lock()
                .map_err(|_| unavailable("private coverage metadata poisoned"))?,
        );
        let synced = branch
            .materializer
            .prover_root_synced
            .load(Ordering::Relaxed);
        let mismatch = branch
            .materializer
            .prover_root_mismatch
            .load(Ordering::Relaxed);
        let verified = branch
            .materializer
            .prover_root_verified_frame
            .load(Ordering::Relaxed);
        let mut snapshot = self.hypergraph.prepare_snapshot_publication(
            result.prover_root.to_vec(),
            // Forest versions represent the pre-state of the following frame.
            number
                .checked_add(1)
                .ok_or_else(|| unavailable("publication frame overflow"))?,
        )?;
        let registry = self
            .prover_registry
            .as_any()
            .and_then(|r| r.downcast_ref::<ConcreteProverRegistry>())
            .ok_or_else(|| unavailable("unsupported canonical registry"))?;
        let context = quil_execution::ExecutionForkContext {
            crdt: self.hypergraph.clone(),
            clock_store: self.clock_store.clone(),
            global_clock_store: self.clock_store.clone(),
            shards_store: self.execution_manager.shards_store(),
            prover_registry: self.prover_registry.clone(),
        };
        timing.mark("prepare snapshot");
        publication.publish(&mut branch.execution, context, registry, |read_view| {
            *coverage = private_coverage;
            self.last_eviction_pass_epoch.store(epoch, Ordering::SeqCst);
            self.prover_root_synced.store(synced, Ordering::Relaxed);
            self.prover_root_mismatch.store(mismatch, Ordering::Relaxed);
            self.prover_aux_mismatch.store(false, Ordering::Relaxed);
            self.prover_root_verified_frame
                .store(verified, Ordering::Relaxed);
            self.last_materialized_frame.store(number, Ordering::SeqCst);
            snapshot.adopt(read_view);
        })?;
        timing.mark("publish");
        // Observer callbacks may read engines, roots, clocks and the cursor.
        // Release every internal barrier before invoking them.
        drop(snapshot);
        drop(status);
        drop(coverage);
        drop(publication);
        drop(named);
        drop(frame_guard);
        Ok(Some(result))
    }
}
