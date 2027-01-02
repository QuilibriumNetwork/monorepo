//! The one task that executes GLOBAL frames on this node, in order.
use super::*;

/// What the worker executes frames with, and what it tells of them.
pub(super) struct GlobalMaterializer {
    pub(super) m: Arc<quil_engine::frame_materializer::FrameMaterializer>,
    pub(super) cov: Arc<quil_engine::coverage::CoverageMonitor>,
    pub(super) mc: Arc<quil_engine::message_collector::MessageCollector>,
    pub(super) cf: Arc<quil_engine::current_frame::CurrentFrame>,
    /// This node's prover address.
    pub(super) pa: Vec<u8>,
    pub(super) cs: Arc<quil_store::RocksClockStore>,
    // The shard inventory of the leader-gated merge trigger: filters,
    // committed sizes and active counts.
    pub(super) crdt: Arc<quil_hypergraph::HypergraphCrdt>,
    pub(super) shards_store: Arc<dyn quil_types::store::ShardsStore>,
    pub(super) sizes: Arc<quil_engine::shard_info::CommittedShardSizes>,
    pub(super) registry: Arc<quil_execution::SharedProverRegistry>,
    /// Set once GLOBAL consensus activates, if finalization is atomic.
    pub(super) finalization:
        Arc<std::sync::OnceLock<Arc<quil_engine::global_finalization::GlobalFinalizationPipeline>>>,
    pub(super) ingest: Option<quil_engine::global_finalization::SequencedIngest>,
    /// What `ingest` runs on, once it is built.
    pub(super) app_ingest: AppIngestCell,
    pub(super) records: IngestRecords,
    /// [`RecordWait::floor_frame`].
    pub(super) record_floor: Option<u64>,
    pub(super) materializer_probe: Arc<quil_types::thread_probe::ThreadProbe>,
}

impl GlobalMaterializer {
    /// Execute what the clock store holds each time `rx` signals a frame, and
    /// after each wait, until the channel closes or a frame can only be
    /// executed by a restarted node.
    pub(super) async fn run(
        self,
        mut rx: tokio::sync::mpsc::UnboundedReceiver<(quil_types::proto::global::GlobalFrame, u64)>,
    ) -> anyhow::Result<()> {
        let Self {
            m,
            cov,
            mc,
            cf,
            pa,
            cs,
            crdt,
            shards_store,
            sizes,
            registry,
            finalization,
            ingest,
            app_ingest,
            records,
            record_floor,
            materializer_probe,
        } = self;
        // Highest signaled target. Atomic finalization
        // also retries on a timer without a new signal.
        let mut target = 0u64;
        // An archive makes one pass at once: the frame a restart finds at its
        // cursor settles then, though no other follows. Proposals on it wait
        // for that, and with every archive waiting no signal would come.
        let mut retry = ingest.as_ref().map(|_| std::time::Duration::ZERO);
        let catch_up = std::sync::Arc::new(std::sync::Mutex::new(
            quil_engine::global_catch_up::CatchUp::default(),
        ));
        // Each executed frame's path, summarized per interval.
        let summary = std::sync::Arc::new(std::sync::Mutex::new(
            quil_engine::global_catch_up::ExecutionSummary::default(),
        ));
        let record_wait = std::sync::Arc::new(std::sync::Mutex::new(RecordWait::new(
            record_floor,
            cs.clone(),
            records,
        )));
        let tree_hold = std::sync::Arc::new(std::sync::Mutex::new(TreeHold::new(cs.clone())));
        loop {
            let signal = match retry.take() {
                Some(delay) => match tokio::time::timeout(delay, rx.recv()).await {
                    Ok(None) => break,
                    Ok(signal) => signal,
                    Err(_) => None,
                },
                None => match rx.recv().await {
                    None => break,
                    signal => signal,
                },
            };
            if let Some((_, hint)) = signal {
                target = target.max(hint);
            }
            while let Ok((_, hint)) = rx.try_recv() {
                target = target.max(hint);
            }
            let pipeline = finalization.get().cloned();
            let ingest = ingest.clone();
            let app_ingest = app_ingest.clone();
            let m = m.clone();
            let cov = cov.clone();
            let mc = mc.clone();
            let cf = cf.clone();
            let pa = pa.clone();
            let cs = cs.clone();
            let crdt = crdt.clone();
            let sizes = sizes.clone();
            let shards_store = shards_store.clone();
            let registry = registry.clone();
            let catch_up = catch_up.clone();
            let summary = summary.clone();
            let record_wait = record_wait.clone();
            let tree_hold = tree_hold.clone();
            let pass_probe = materializer_probe.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                let _installed = probe::install(pass_probe);
                probe::beat();
                /// Ends the pass's watch: the next one waits for a signal.
                struct PassEnd;
                impl Drop for PassEnd {
                    fn drop(&mut self) {
                        probe::idle();
                    }
                }
                let _pass_end = PassEnd;
                let mut catch_up = catch_up.lock().unwrap_or_else(|p| p.into_inner());
                let mut summary = summary.lock().unwrap_or_else(|p| p.into_inner());
                use quil_engine::global_catch_up::ExecutionPath;
                let mut record_wait = record_wait.lock().unwrap_or_else(|p| p.into_inner());
                let mut tree_hold = tree_hold.lock().unwrap_or_else(|p| p.into_inner());
                // The freshest GLOBAL frame this node has evidence of.
                // An inflated head only starts a catch-up early:
                // frames then execute in place, as every frame
                // did before atomic execution; none is skipped.
                let head = || cf.effective().max(target);
                // A consensus finalization the pipeline handed to
                // the legacy path after its own attempts (or with
                // none allowed): its canonical record executes in
                // place directly, not after three more attempts.
                let mut handed_over: Option<u64> = None;
                // Leader-gated shard-split rebalance trigger:
                // only the producer of THIS frame proposes,
                // matching Go's `frameProver` gate (exactly one
                // proposer per frame, no duplicates). Publishes
                // ShardSplitEligible events; the shard-
                // orchestrator loop submits the op to the
                // mempool. Runs after materialize so the
                // registry reflects this frame's prover changes.
                let rebalance = |frame: &quil_types::proto::global::GlobalFrame,
                                 frame_number: u64| {
                    let producer = frame
                        .header
                        .as_ref()
                        .map(|h| h.prover.clone())
                        .unwrap_or_default();
                    if !producer.is_empty() && producer == pa {
                        // The operation is signed at the node's newest
                        // frame, so splits are not counted from a state
                        // far behind it.
                        let newest = cf.effective();
                        if newest <= frame_number + quil_engine::coverage::SPLIT_STATE_MAX_LAG {
                            cov.propose_split_rebalance(frame_number);
                        } else {
                            tracing::debug!(
                                frame = frame_number,
                                newest,
                                "no shard split proposed from a GLOBAL state this old"
                            );
                        }
                        // Leader-gated MERGE trigger (16GiB-gated).
                        // Assemble the current shard inventory
                        // (filters + committed sizes + active counts)
                        // and propose merges for under-covered
                        // factor-2 sibling pairs that fit the gate.
                        let inventory =
                            quil_engine::coverage::build_shard_inventory(
                                crdt.clone(),
                                shards_store.clone(),
                                registry.as_ref(),
                                frame_number,
                                &sizes,
                            );
                        cov.propose_merge_rebalance(
                            frame_number,
                            &inventory,
                        );
                    }
                };
                // Stop at the frame above the cursor for `wait`, with its
                // proof checks not reached: they do not hold it.
                let ahead_of_proofs = |wait| {
                    m.execution_stopped_ahead_of_proofs();
                    Ok(Some(wait))
                };
                // SINGLE-WRITER, IN-ORDER catch-up. Apply
                // `[last+1..=target]` strictly in order, reading
                // each frame from the CLOCK STORE — the source of
                // truth persisted by the archive poller and, in
                // legacy mode, the consensus finalize path.
                // Because we only ever apply `last+1` (the
                // in-order invariant: never build on roots we
                // lack), the poller can be a pure fetcher that
                // persists records + signals here, never a second
                // state writer racing the committee cache.
                // `target` is a hint (consensus frame # or poller
                // head); the loop drains to whatever is durably
                // stored. A not-yet-stored record just ends this
                // pass — the next signal retries. Self-healing.
                //
                // With atomic finalization, a consensus-finalized
                // frame is NOT in the canonical clock until it is
                // published together with its execution state, so
                // the pipeline is consulted at every missing
                // height and `target` does not bound the pass.
                loop {
                    probe::beat();
                    // A frame held at its epoch boundary pass
                    // is retried in place first, at its own
                    // backoff, and nothing else runs until it
                    // recovers; a new frame signal never
                    // brings a retry forward. A recovered
                    // frame gets the bookkeeping its failed
                    // execution call skipped.
                    {
                        use quil_engine::frame_materializer::HeldBoundary;
                        match m.retry_held_boundary_pass() {
                            HeldBoundary::NotHeld => {}
                            HeldBoundary::Retry(wait) => break Ok(Some(wait)),
                            HeldBoundary::Restart => {
                                break Err(quil_types::error::QuilError::ExecutionUnavailable(
                                    "epoch boundary pass held with its own writes staged; restart to recover".into(),
                                ))
                            }
                            HeldBoundary::Recovered(held) => {
                                let stored = cs.get_global_frame(held.frame).ok();
                                mc.learn_published(
                                    quil_engine::message_collector::Published {
                                        consumed: &held.finalized_bundles,
                                        skipped: &held.skipped_bundles,
                                        seat_parts: &held.seat_parts,
                                        frame: stored
                                            .as_ref()
                                            .and_then(|frame| frame.header.as_ref())
                                            .map(|h| (h.frame_number, h.rank)),
                                    },
                                    cf.rank_epoch(),
                                );
                                if let Some(frame) = stored {
                                    catch_up.record_in_place();
                                    summary.record(ExecutionPath::InPlace);
                                    if let Some(pipeline) = pipeline.as_ref() {
                                        if pipeline.finish_legacy(&frame) {
                                            pipeline.announce(&frame);
                                        }
                                    }
                                    rebalance(&frame, held.frame);
                                }
                                continue;
                            }
                        }
                    }
                    // Nothing executes, on any path, while a
                    // pull has the prover tree partly written.
                    let held = tree_hold.holds(&m);
                    quil_engine::bounded_warn::note_retry(
                        TREE_LISTING,
                        m.last_materialized_frame() + 1,
                        held.as_ref().err(),
                    );
                    if held.unwrap_or(true) {
                        if let Some(pipeline) = pipeline.as_ref() {
                            tree_hold.store_records(&m, |next| pipeline.store_unexecuted(next));
                        }
                        // That pull does not run while a proof
                        // check holds the next frame: a wait
                        // begun during the last pull ends with
                        // its check, and one an earlier process
                        // may have begun holds nothing here.
                        m.finalized_proof_wait();
                        break ahead_of_proofs(RECORD_WAIT_POLL);
                    }
                    // Shard layouts the last frame could not
                    // load are retried in place the same way,
                    // before anything runs on its state:
                    // ingest reads them too. A brief fault
                    // costs a wait; one that outlasts the
                    // longest wait stops the node.
                    {
                        use quil_engine::frame_materializer::OwedLayouts;
                        match m.retry_owed_layouts() {
                            OwedLayouts::Settled => {}
                            OwedLayouts::Retry(wait) => break Ok(Some(wait)),
                            OwedLayouts::GaveUp(why) => {
                                break Err(quil_types::error::QuilError::ExecutionUnavailable(why))
                            }
                        }
                    }
                    let next = m.last_materialized_frame() + 1;
                    let _on = probe::detail(format_args!("GLOBAL frame {next}"));
                    let now = std::time::Instant::now();
                    catch_up.observe_and_log(now, next - 1, head(), m.execution_counts());
                    summary.observe_and_log(now, next - 1, head());
                    // The published frame's own headers move their shards
                    // before anything can end this pass: proposals and votes
                    // on it wait for that.
                    if let Some(ingest) = ingest.as_ref().filter(|i| i.settle_due(next - 1)) {
                        probe::step(ProbeSection::MaterializerIngest);
                        let built = app_ingest.get().is_some();
                        let settled = ingest.settle(next - 1);
                        quil_engine::bounded_warn::note_retry(FRAME_SETTLE, next - 1, settled.as_ref().err());
                        let wait = match settled {
                            Ok(true) => None,
                            Ok(false) => Some(std::time::Duration::from_secs(1)),
                            Err(_) => Some(std::time::Duration::from_secs(5)),
                        };
                        if let Some(wait) = wait {
                            if let Err(e) = record_wait.holds(&m) {
                                break Err(e);
                            }
                            break if built { ahead_of_proofs(wait) } else { Ok(Some(wait)) };
                        }
                    }
                    if pipeline.is_none() && next > target {
                        break Ok(None);
                    }
                    match record_wait.holds(&m) {
                        Ok(false) => {}
                        Ok(true) => break ahead_of_proofs(RECORD_WAIT_POLL),
                        Err(e) => break Err(e),
                    }
                    // A frame whose proof check is not done
                    // is not read again until it is. No
                    // attempt is counted and the node stays
                    // up: the check's own retries do what a
                    // restart would.
                    if let Some(wait) = m.finalized_proof_wait() {
                        break Ok(Some(wait));
                    }
                    if let Some(pipeline) = pipeline.as_ref() {
                        pipeline.prune_through(next - 1);
                    }
                    let frame = match cs.get_global_frame(next) {
                        Ok(f) => f,
                        Err(_) => {
                            // A missing FROZEN-ERA record is a no-op
                            // and may be un-backfillable (shared
                            // copied DB) — skip it (advance cursor)
                            // rather than stall forever. Outside the
                            // range, a not-yet-stored record just
                            // ends this pass (do NOT skip → no hole);
                            // the next signal retries. Self-healing.
                            use quil_engine::frame_materializer::{
                                FROZEN_ERA_RECOVERY_CUTOFF,
                                FROZEN_ERA_RECOVERY_START,
                            };
                            if (FROZEN_ERA_RECOVERY_START
                                ..FROZEN_ERA_RECOVERY_CUTOFF)
                                .contains(&next)
                                && m.frozen_era_skip(next).is_ok()
                            {
                                continue;
                            }
                            let Some(pipeline) = pipeline.as_ref() else {
                                break Ok(None);
                            };
                            // Same coverage input the legacy path
                            // supplies; the branch captures it.
                            m.set_coverage_halt_durations(cov.check(next));
                            use quil_engine::global_finalization::FinalizationStep;
                            let attempts = catch_up.atomic_attempts();
                            probe::step(ProbeSection::MaterializerFinalization);
                            match pipeline.step_within(next, attempts) {
                                FinalizationStep::Published { frame, result } => {
                                    // Consumed bundles leave the mempool
                                    // only after publication.
                                    mc.learn_published(
                                        quil_engine::message_collector::Published {
                                            consumed: &result.consumed_bundles,
                                            skipped: &result.skipped_bundles,
                                            seat_parts: &result.seat_parts,
                                            frame: frame.header.as_ref().map(|h| (h.frame_number, h.rank)),
                                        },
                                        cf.rank_epoch(),
                                    );
                                    pipeline.announce(&frame);
                                    summary.record(ExecutionPath::Finalized);
                                    rebalance(&frame, next);
                                    continue;
                                }
                                // Now canonical; the legacy branch below
                                // materializes it on the next iteration.
                                FinalizationStep::Legacy => {
                                    if attempts == 0 || pipeline.attempted(next) {
                                        handed_over = Some(next);
                                    }
                                    continue;
                                }
                                FinalizationStep::Retry(delay) => break Ok(Some(delay)),
                                FinalizationStep::Idle => break Ok(None),
                            }
                        }
                    };
                    let frame_number = next;
                    // Never execute a body its header does not
                    // commit; retried, and warned, once a minute.
                    if execution_refuses(&frame) {
                        break ahead_of_proofs(std::time::Duration::from_secs(60));
                    }
                    // Nor on a state its header refutes, for as
                    // long as a pull may still replace that: the
                    // pull adopts nothing below the cursor.
                    if m.awaits_reconcile(&frame) {
                        break ahead_of_proofs(quil_engine::frame_materializer::RECONCILE_WAIT_POLL);
                    }
                    // The application frames this frame rewards
                    // must be ingested first, on every path.
                    if let Some(ingest) = ingest.as_ref() {
                        probe::step(ProbeSection::MaterializerIngest);
                        // One not built yet says nothing about the frame;
                        // a startup that goes on builds it.
                        let built = app_ingest.get().is_some();
                        let ready = ingest(&frame);
                        catch_up.note_ingest(std::time::Instant::now(), matches!(ready, Ok(true)));
                        match ready {
                            Ok(true) => quil_engine::bounded_warn::note_retry(FRAME_INGEST, frame_number, None::<&quil_types::error::QuilError>),
                            Ok(false) => {
                                let wait = std::time::Duration::from_secs(1);
                                break if built { ahead_of_proofs(wait) } else { Ok(Some(wait)) };
                            }
                            Err(error) => {
                                quil_engine::bounded_warn::note_retry(FRAME_INGEST, frame_number, Some(&error));
                                break ahead_of_proofs(std::time::Duration::from_secs(5));
                            }
                        }
                    }
                    // Its proof verdicts next, while no lock
                    // of execution is held.
                    if m.awaits_finalized_proofs(&frame) {
                        break Ok(Some(quil_engine::frame_materializer::PROOF_WAIT_POLL));
                    }
                    // Refresh halt durations right before
                    // materialize so the eviction step inside
                    // skips halted shards correctly.
                    let halts = cov.check(frame_number);
                    m.set_coverage_halt_durations(halts);
                    // Crash-safe first: a crash inside the in-place
                    // path leaves an unfinished-execution marker
                    // that refuses every retry.
                    let mut fell_back = false;
                    if atomic_global_finalization_enabled() {
                        use quil_engine::frame_materializer::{
                            CanonicalAttempt,
                        };
                        let attempts = if handed_over == Some(frame_number) {
                            0
                        } else {
                            catch_up.atomic_attempts()
                        };
                        probe::step(ProbeSection::MaterializerAtomic);
                        match canonical_atomic_attempts(&m, &frame, attempts) {
                            Some(CanonicalAttempt::Published(result)) => {
                                mc.learn_published(
                                    quil_engine::message_collector::Published {
                                        consumed: &result.consumed_bundles,
                                        skipped: &result.skipped_bundles,
                                        seat_parts: &result.seat_parts,
                                        frame: frame.header.as_ref().map(|h| (h.frame_number, h.rank)),
                                    },
                                    cf.rank_epoch(),
                                );
                                if let Some(pipeline) = pipeline.as_ref() {
                                    if pipeline.finish_canonical(&frame, Some(&result)) {
                                        pipeline.announce(&frame);
                                    }
                                }
                                // Counted by the execution summary.
                                summary.record(ExecutionPath::Atomic);
                                rebalance(&frame, frame_number);
                                continue;
                            }
                            Some(CanonicalAttempt::Replayed) => {
                                summary.record(ExecutionPath::Replayed);
                                continue;
                            }
                            Some(CanonicalAttempt::Unverified) => {
                                break Ok(Some(quil_engine::frame_materializer::PROOF_WAIT_POLL));
                            }
                            Some(CanonicalAttempt::Unavailable(error)) => {
                                match record_wait.holds(&m) {
                                    Ok(false) => {}
                                    Ok(true) => break Ok(Some(RECORD_WAIT_POLL)),
                                    Err(e) => break Err(e),
                                }
                                tracing::info!(
                                    frame = frame_number,
                                    %error,
                                    "canonical GLOBAL frame not executable atomically; executing in place"
                                );
                                fell_back = true;
                            }
                            // Trailing the head: counted by the
                            // catch-up progress line.
                            None => {}
                        }
                    }
                    probe::step(ProbeSection::MaterializerExecute);
                    match m.materialize(&frame) {
                        Ok(result) => {
                            // Consume the finalized frame's
                            // bundles from the mempool so they
                            // aren't re-proposed.
                            let in_place = m.last_materialized_frame() >= frame_number;
                            mc.learn_published(
                                quil_engine::message_collector::Published {
                                    consumed: &result.finalized_bundles,
                                    skipped: &result.skipped_bundles,
                                    seat_parts: &result.seat_parts,
                                    frame: frame
                                        .header
                                        .as_ref()
                                        .filter(|_| in_place)
                                        .map(|h| (h.frame_number, h.rank)),
                                },
                                cf.rank_epoch(),
                            );
                            if in_place {
                                catch_up.record_in_place();
                                summary.record(if fell_back {
                                    ExecutionPath::Fallback
                                } else {
                                    ExecutionPath::InPlace
                                });
                                // A consensus finalization that went
                                // through the legacy path is announced
                                // once it is materialized.
                                if let Some(pipeline) = pipeline.as_ref() {
                                    if pipeline.finish_legacy(&frame) {
                                        pipeline.announce(&frame);
                                    }
                                }
                            }
                        }
                        // A frame held by a local fault, at its epoch
                        // boundary pass or before it staged anything for
                        // want of its shard layouts, is retried in place
                        // at the top of this loop, each retry warned and
                        // waiting longer; only a frame no retry here can
                        // recover stops the node (its restart recovers
                        // it).
                        Err(e) => {
                            if m.held_in_place() {
                                continue;
                            }
                            // Any other failure may leave the frame's
                            // mutations staged, which only a restart
                            // drops: the node stops, for want of a
                            // record too, and the restart waits for it
                            // with nothing staged.
                            break Err(e);
                        }
                    }
                    rebalance(&frame, frame_number);
                }
            })
            .await;
            match outcome {
                Ok(Ok(next_retry)) => retry = next_retry,
                // A finalized frame that this node
                // cannot materialize is NOT
                // skippable: advancing to the next
                // frame would apply it on top of a
                // hole at `frame_number`, diverging
                // this node's CRDT/prover root from
                // the committee permanently (its
                // subsequent frames then fail
                // `verify_prover_root` and peers
                // reject them). Stop the materializer
                // loudly instead of silently
                // corrupting state; a restart
                // re-materializes cleanly from the
                // durable cursor. (Atomic
                // publication failures never reach
                // here; they retry or use this path.)
                //
                // The node exits with it (decided
                // 2026-10-18): a stopped materializer
                // left an archive running for over a
                // day with execution frozen at
                // 897,477, nullifying every view and
                // judging submissions by that state,
                // with one error line at the start.
                // The error shuts the supervisor
                // down, and the service manager's
                // restart re-materializes.
                Ok(Err(e)) => {
                    tracing::error!(
                        error = %e,
                        target,
                        "frame materialize failed — stopping \
                         the node to avoid a permanent state \
                         hole; a restart re-materializes from the \
                         durable cursor",
                    );
                    return Err(anyhow::anyhow!(
                        "GLOBAL materializer stopped (target {target}): {e}"
                    ));
                }
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        target,
                        "materializer task panicked — stopping \
                         the node to avoid a permanent state \
                         hole; a restart re-materializes from the \
                         durable cursor",
                    );
                    return Err(anyhow::anyhow!(
                        "GLOBAL materializer panicked (target {target}): {e}"
                    ));
                }
            }
        }
        tracing::info!("global materializer worker exited");
        Ok(())
    }
}

#[cfg(test)]
#[path = "archive_sync_global_materializer_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "archive_sync_global_materializer_wait_tests.rs"]
mod wait_tests;
