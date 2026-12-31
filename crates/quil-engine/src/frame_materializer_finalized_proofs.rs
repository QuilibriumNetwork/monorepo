//! A finalized GLOBAL frame waits for the verdicts on its confidential proofs
//! before it executes, outside the execution lease, the frame lock and the
//! forest lock. A check lasts up to the worker's wall timeout; inside
//! execution it kept votes, proposals and reconciles out for that long, and
//! one that kept failing stopped the node.
//!
//! The checks run in the admission queue, whose workers start one process per
//! check: each timed retry there does what a restart would, so the node stays
//! up. A wait for shard layouts that lasts stops it, as a restart loads those
//! again.
use super::*;
use crate::admission_verify::{self, Hold, MAX_FAILURES};
use quil_execution::manager::{ConfidentialStanding, ExecutingFrame, ResolvedProofs};
use std::time::{Duration, Instant};

/// How soon a waiting frame is looked at again.
pub const PROOF_WAIT_POLL: Duration = Duration::from_secs(1);

/// How often a wait that goes on is logged.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// One operation a frame waits for.
#[derive(Clone)]
struct Awaited {
    digest: [u8; 32],
    bytes: usize,
    proofs: Arc<ResolvedProofs>,
}

impl Awaited {
    fn new(digest: [u8; 32], bytes: usize, proofs: ResolvedProofs) -> Self {
        Self {
            digest,
            bytes,
            proofs: Arc::new(proofs),
        }
    }

    fn missing(&self) -> bool {
        matches!(self.proofs.standing(), ConfidentialStanding::Uncached(_))
    }
}

struct Wait {
    frame: u64,
    awaited: Vec<Awaited>,
    since: Instant,
    logged: Instant,
    /// The most failures one of the checks had when last looked at.
    failures: u8,
}

#[derive(Default)]
struct Waits {
    /// Whether execution in this process asked a frame for its verdicts yet,
    /// or stopped at one ahead of them. Until then the frame a previous
    /// process waited at is found from the store.
    asked: bool,
    wait: Option<Wait>,
}

/// The wait of the frame above the cursor. A leaf lock: nothing else is
/// locked or called while it is held.
#[derive(Default)]
pub(super) struct FinalizedProofs(std::sync::Mutex<Waits>);

impl FinalizedProofs {
    fn lock(&self) -> std::sync::MutexGuard<'_, Waits> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl FrameMaterializer {
    /// Whether finalized `frame` must not execute yet: it carries a
    /// confidential operation without a verdict here that this node's state
    /// does not refuse before its proof. Its checks are queued then, and
    /// [`Self::finalized_proof_wait`] says when they ended. The caller holds
    /// neither the execution lease nor the frame lock, and authenticated the
    /// frame.
    ///
    /// Never without a proof worker: no verdict would come, and execution says
    /// what is not configured. What this state refuses is not waited for:
    /// execution skips it unchecked, unless an earlier operation of the frame
    /// lifts it.
    pub fn awaits_finalized_proofs(&self, frame: &quil_types::proto::global::GlobalFrame) -> bool {
        let Some(number) = frame.header.as_ref().map(|header| header.frame_number) else {
            return false;
        };
        let awaited = if number <= self.last_materialized_frame()
            || self.skips_frozen_era(number)
            || !self.execution_manager.has_proof_worker()
        {
            Vec::new()
        } else {
            self.unverified_operations(number, frame)
                .unwrap_or_else(|error| {
                    // Execution routes the bundles the same way and says why.
                    tracing::debug!(frame = number, %error, "GLOBAL frame's bundles not routed");
                    Vec::new()
                })
        };
        if awaited.is_empty() {
            self.finalized_proofs.lock().asked = true;
            return false;
        }
        {
            // An adoption of a reconciled head is wholly before or after.
            let _execution = self
                .frame_execution
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            self.begin_finalized_proof_wait(number, awaited);
        }
        self.finalized_proof_wait().is_some()
    }

    /// The operations of frame `number` without a verdict that this state
    /// does not refuse, each once.
    fn unverified_operations(
        &self,
        number: u64,
        frame: &quil_types::proto::global::GlobalFrame,
    ) -> Result<Vec<Awaited>> {
        let routed = self.routed_global_bundles(frame)?;
        let mut seen = std::collections::HashSet::new();
        Ok(self
            .execution_manager
            .vote_operations(ExecutingFrame::Global(number), &routed)
            .into_iter()
            .filter(|operation| {
                matches!(operation.standing, ConfidentialStanding::Uncached(_))
                    && seen.insert(operation.digest)
            })
            .filter_map(|operation| {
                Some(Awaited::new(
                    operation.digest,
                    operation.bytes,
                    operation.proofs?,
                ))
            })
            .collect())
    }

    /// Wait at `number` for `awaited`. Holds the frame lock.
    fn begin_finalized_proof_wait(&self, number: u64, awaited: Vec<Awaited>) {
        if number <= self.last_materialized_frame() {
            return;
        }
        let operations = awaited.len();
        let now = Instant::now();
        {
            let mut waits = self.finalized_proofs.lock();
            waits.asked = true;
            if let Some(wait) = waits.wait.as_mut().filter(|wait| wait.frame == number) {
                wait.awaited = awaited;
                return;
            }
            waits.wait = Some(Wait {
                frame: number,
                awaited,
                since: now,
                logged: now,
                failures: 0,
            });
        }
        warn!(
            frame = number,
            operations,
            scope = "this node",
            action = "wait",
            check = "no action unless this repeats",
            "GLOBAL execution waits for a proof check: a finalized frame's confidential operations have no verdict \
             here yet"
        );
    }

    /// `stopped`, the proof private execution of finalized frame `number`
    /// stopped at for want of a verdict: wait for it. Holds the frame lock;
    /// the check is queued by [`Self::finalized_proof_wait`].
    pub(super) fn await_stopped_proof(
        &self,
        number: u64,
        stopped: quil_execution::manager::MissedProof,
    ) {
        let awaited = Awaited::new(stopped.digest, stopped.bytes, stopped.proofs);
        self.begin_finalized_proof_wait(number, vec![awaited]);
    }

    /// Whether `error`, of a private execution of finalized frame `number`,
    /// is the want of a verdict it now waits for. Queues the check: the
    /// caller let go of the locks.
    pub(super) fn stopped_unverified(&self, number: u64, error: &QuilError) -> bool {
        quil_execution::manager::is_not_verified_here_yet(error)
            && self.proof_awaited_frame() == Some(number)
            && {
                self.finalized_proof_wait();
                true
            }
    }

    /// While the frame above the cursor waits for a proof verdict: how soon
    /// to ask again. Reads no frame and takes no execution lock. A check
    /// neither queued, running nor paused any more is queued again.
    pub fn finalized_proof_wait(&self) -> Option<Duration> {
        let (frame, awaited) = {
            let waits = self.finalized_proofs.lock();
            let wait = waits.wait.as_ref()?;
            (wait.frame, wait.awaited.clone())
        };
        let passed = frame <= self.last_materialized_frame();
        let missing: Vec<_> = awaited.into_iter().filter(Awaited::missing).collect();
        if passed || missing.is_empty() {
            let mut waits = self.finalized_proofs.lock();
            let ended = waits.wait.take_if(|wait| wait.frame == frame);
            drop(waits);
            if let Some(wait) = ended {
                info!(
                    frame,
                    waited_secs = wait.since.elapsed().as_secs(),
                    failures = wait.failures,
                    executed = passed,
                    "GLOBAL execution no longer waits for a proof check"
                );
            }
            return None;
        }
        let queue = admission_verify::global();
        for operation in &missing {
            if !queue.keeps_finalized(&operation.digest) {
                admission_verify::offer_finalized_proof(
                    queue,
                    frame,
                    (operation.digest, operation.bytes),
                    operation.proofs.clone(),
                    self.held_until_executed(frame),
                );
            }
        }
        let failures = missing
            .iter()
            .map(|operation| queue.failures(&operation.digest))
            .max()
            .unwrap_or(0);
        self.log_finalized_proof_wait(frame, missing, failures);
        Some(PROOF_WAIT_POLL)
    }

    /// What holds a check in the queue: this node's execution, below `frame`.
    fn held_until_executed(&self, frame: u64) -> admission_verify::HeldBy {
        let cursor = Arc::downgrade(&self.last_materialized_frame);
        Arc::new(move || match cursor.upgrade() {
            Some(cursor) if cursor.load(Ordering::SeqCst) < frame => Hold::Finalized,
            _ => Hold::Nothing,
        })
    }

    /// Keep `missing` as what `frame` still waits for, and log the wait every
    /// [`LOG_EVERY`] and each failure from the [`MAX_FAILURES`]th on.
    fn log_finalized_proof_wait(&self, frame: u64, missing: Vec<Awaited>, failures: u8) {
        let operations = missing.len();
        let (waited_secs, stopped) = {
            let mut waits = self.finalized_proofs.lock();
            let Some(wait) = waits.wait.as_mut().filter(|wait| wait.frame == frame) else {
                return;
            };
            wait.awaited = missing;
            let stopped = failures >= MAX_FAILURES && failures > wait.failures;
            wait.failures = wait.failures.max(failures);
            if !stopped && wait.logged.elapsed() < LOG_EVERY {
                return;
            }
            wait.logged = Instant::now();
            (wait.since.elapsed().as_secs(), stopped)
        };
        if stopped {
            tracing::error!(
                frame,
                operations,
                waited_secs,
                failures,
                scope = "this node",
                action = concat!(
                    "check the proof worker's log lines and this host's memory; raise the proofWorker's \
                     wallTimeoutSecs, cpuSeconds or memory and restart; else restore the store from an \
                     archive that executed this frame: ",
                    quil_forest::restore_keeps!()
                ),
                "GLOBAL execution is stopped at a finalized frame whose proof check keeps failing: this archive does \
                 not vote; the check is retried within 600 s"
            );
        } else {
            warn!(
                frame,
                operations,
                waited_secs,
                failures,
                scope = "this node",
                action = "wait",
                check = "the proof worker's log lines say why a check failed",
                "GLOBAL execution still waits for a proof check"
            );
        }
    }

    /// The finalized frame that waits for a proof verdict in this process.
    pub fn proof_awaited_frame(&self) -> Option<u64> {
        let frame = self.finalized_proofs.lock().wait.as_ref()?.frame;
        (frame > self.last_materialized_frame()).then_some(frame)
    }

    /// Execution looked at the frame above the cursor and stopped ahead of its
    /// proof checks: a record or an application frame it needs is missing, or
    /// its body is not the one its header commits. The frame is then no longer
    /// held on the chance that a previous process waited for its proofs, as
    /// what stops it now may never come, and the reconcile that could move this
    /// node past it would never run. A wait that began here stays.
    ///
    /// The reconcile is safe then. This process stopped before it staged
    /// anything of the frame. One before it may have waited for the frame's
    /// proofs all the same: with their verdicts it went on, failed in place for
    /// an older record and restarted, and the record comes first here. What it
    /// staged went with it, and an execution it left unfinished holds the frame
    /// by its marker until that is recovered. So nothing of the frame is under
    /// way, and the reconcile does what it does for any frame this node cannot
    /// execute. Should what is missing come during a pull, the frame waits, and
    /// [`Self::adopt_reconciled_head`] says what becomes of it.
    pub fn execution_stopped_ahead_of_proofs(&self) {
        self.finalized_proofs.lock().asked = true;
    }

    /// The frame GLOBAL execution holds for a proof check. Until execution
    /// here first asked for a frame's verdicts, or stopped ahead of them
    /// ([`Self::execution_stopped_ahead_of_proofs`]), the one after the durable
    /// cursor counts if the clock has it and it lacks one, or if that cannot
    /// be told: the process before this one may have waited there, and the
    /// cursor in memory may not be seeded yet.
    pub(super) fn proof_held_frame(&self) -> Option<u64> {
        if let Some(frame) = self.proof_awaited_frame() {
            return Some(frame);
        }
        // Let go of before the engines are read: a publication holds those
        // while it begins a wait.
        let asked = self.finalized_proofs.lock().asked;
        if asked || !self.execution_manager.has_proof_worker() {
            return None;
        }
        let cursor_key = quil_store::encoding::global_materialized_cursor_key();
        let cursor = match self.hypergraph.read_frame_cursor(&cursor_key) {
            Ok(cursor) => cursor,
            Err(_) => return Some(self.last_materialized_frame().saturating_add(1)),
        };
        let next = cursor.checked_add(1)?;
        if self.skips_frozen_era(next) {
            return None;
        }
        let frame = self.clock_store.get_global_clock_frame(next).ok()?;
        let held = self
            .unverified_operations(next, &frame)
            .map_or(true, |awaited| !awaited.is_empty());
        held.then_some(next)
    }

    /// Have the wait look `by` older, for its log lines.
    #[cfg(test)]
    pub(crate) fn age_finalized_proof_wait(&self, by: Duration) {
        if let Some(wait) = self.finalized_proofs.lock().wait.as_mut() {
            wait.since = wait.since.checked_sub(by).unwrap_or(wait.since);
            wait.logged = wait.logged.checked_sub(by).unwrap_or(wait.logged);
        }
    }
}
