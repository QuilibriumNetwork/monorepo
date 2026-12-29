//! The node's GLOBAL submissions for its app-shard workers: certified shard
//! frame headers (the reward proofs GLOBAL credits a shard's provers from),
//! committee-handoff submissions, presence reports and storage sectors'
//! precommits and certificates, each sent as a one-request bundle through the
//! prover-message transport (gRPC to the archives).
//!
//! Thread workers hand them over in process; standalone workers through
//! `GlobalService.SubmitWorkerProverMessage` on their own master. Before the
//! latter existed a standalone worker's finalized frames were never submitted,
//! so a shard staffed only by standalone workers was never credited.

use std::sync::Arc;

use quil_engine::current_frame::CurrentFrame;
use quil_engine::halt_state::HaltState;
use quil_engine::prover_message_transport::ProverMessageTransport;
use quil_engine::storage_epoch_batch;
use quil_engine::worker_request::{capacity, describe};
use quil_execution::global_intrinsic::frame_header::{FrameHeader, TYPE_FRAME_HEADER};
use quil_execution::global_intrinsic::handoff::{
    presence_report_frame, TYPE_COMMITTEE_HANDOFF, TYPE_PRESENCE_REPORT,
};
use quil_execution::global_intrinsic::storage_epoch_proof::TYPE_STORAGE_EPOCH_PROOF;
use quil_execution::message_envelope::{CanonicalMessageBundle, CanonicalMessageRequest};
use quil_rpc::global_service::WorkerProverSubmitter;

/// What a worker may submit to GLOBAL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkerSubmission {
    /// A certified shard frame header: a reward proof.
    FrameHeader,
    /// A committee-handoff submission (a closing seal).
    CommitteeHandoff,
    /// A stalled session's notarize votes, as evidence of its members' presence.
    PresenceReport,
    /// A storage sector's precommit or certificate.
    Capacity,
}

impl WorkerSubmission {
    /// Whether the own-operation tracker follows it to a GLOBAL frame
    /// (`quil_engine::own_prover_ops`): a presence report. Only the master
    /// sees GLOBAL frames, so it registers the reports it publishes for its
    /// thread and standalone workers alike ([`track_worker_request`]).
    pub(crate) fn tracked(self) -> bool {
        self == Self::PresenceReport
    }

    /// Whether this node publishes it now: a presence report only while the
    /// presence report frame is set, so a node with reports off (a test
    /// network without the setting, and by default) publishes none,
    /// whatever a worker sends.
    pub(crate) fn active(self) -> bool {
        self != Self::PresenceReport || presence_report_frame() != u64::MAX
    }
}

/// Seconds since the Unix epoch of the last "not tracked" warning.
static UNTRACKED_WARNED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const UNTRACKED_WARN_SECS: u64 = 600;

/// Register a worker's request this node is about to publish, at GLOBAL
/// frame `frame`, with the own-operation tracker if it follows its kind;
/// true if registered. Registering first lets an inclusion seen before the
/// publication completes resolve it. Without a frame it is not tracked,
/// and a warning says so at most every ten minutes.
pub(crate) fn track_worker_request(request: &[u8], frame: Option<u64>) -> bool {
    if !worker_submission(request).is_some_and(WorkerSubmission::tracked) {
        return false;
    }
    let Some(frame) = frame else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let last = UNTRACKED_WARNED.load(std::sync::atomic::Ordering::Relaxed);
        if now >= last.saturating_add(UNTRACKED_WARN_SECS)
            && UNTRACKED_WARNED
                .compare_exchange(
                    last,
                    now,
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
        {
            let (kind, filter) = describe(request);
            tracing::warn!(kind, filter = %filter, scope = "local", action = "check",
                "worker submission published without inclusion tracking: this node's latest GLOBAL frame could not \
                 be read; check its clock store (repeated at most every ten minutes)");
        }
        return false;
    };
    quil_engine::own_prover_ops::tracker().submitted(request, frame);
    true
}

/// The publication of a worker's request failed or was held back: withdraw
/// it from the tracker if [`track_worker_request`] registered it, and let a
/// presence report's reporter in this process give back its budget.
pub(crate) fn unpublished(request: &[u8], tracked: bool) {
    if tracked {
        quil_engine::own_prover_ops::tracker().withdraw(request);
    }
    quil_engine::presence_reports::publication_failed(request);
}

/// The kind of a worker's canonical GLOBAL request, by its type prefix; a
/// storage epoch proof only if it is a sector's precommit or certificate.
pub(crate) fn worker_submission(request: &[u8]) -> Option<WorkerSubmission> {
    let prefix = u32::from_be_bytes(request.get(..4)?.try_into().ok()?);
    match prefix {
        TYPE_FRAME_HEADER => Some(WorkerSubmission::FrameHeader),
        TYPE_COMMITTEE_HANDOFF => Some(WorkerSubmission::CommitteeHandoff),
        TYPE_PRESENCE_REPORT => Some(WorkerSubmission::PresenceReport),
        TYPE_STORAGE_EPOCH_PROOF => capacity(request)?
            .is_ok()
            .then_some(WorkerSubmission::Capacity),
        _ => None,
    }
}

/// The kind of a standalone worker's request this node, of prover address
/// `member`, sends on, or why it refuses it. A sector message must name this
/// member; any other storage epoch proof the node makes itself, from its
/// workers' seat parts.
fn taken_from_worker(request: &[u8], member: &[u8; 32]) -> Result<WorkerSubmission, String> {
    match capacity(request) {
        Some(Ok(message)) if message.member != *member => {
            return Err("the sector message names another member than this node's".to_string());
        }
        Some(Err(error)) => {
            return Err(format!(
                "a storage epoch proof that is no sector precommit or certificate ({error}): the node makes its own"
            ));
        }
        _ => {}
    }
    let kind = worker_submission(request).ok_or_else(|| {
        "not a frame header, committee-handoff submission, presence report, or sector precommit or certificate"
            .to_string()
    })?;
    if !kind.active() {
        return Err("presence reports are not active on this node".to_string());
    }
    Ok(kind)
}

/// What the node's `SubmitWorkerProverMessage` does with a standalone
/// worker's request: it goes out as a one-request bundle through
/// `transport`, exactly as a thread worker's does, unless a coverage halt
/// (`halt`) holds it. `frames` is the GLOBAL frame a followed request is
/// registered at, and `member` this node's own prover address.
pub(crate) fn worker_prover_submitter(
    transport: Arc<dyn ProverMessageTransport>,
    halt: Arc<HaltState>,
    frames: Arc<CurrentFrame>,
    member: [u8; 32],
) -> WorkerProverSubmitter {
    Arc::new(move |core_id: u32, request: Vec<u8>| {
        let (transport, halt, frames) = (transport.clone(), halt.clone(), frames.clone());
        Box::pin(async move {
            // A storage seat part is proved here with the member's other
            // seats (`storage_epoch_batch`); the proof goes out like any
            // other submission, unless a coverage halt holds it.
            if storage_epoch_batch::is_seat_message(&request) {
                let message = storage_epoch_batch::SeatMessage::from_bytes(&request)
                    .map_err(|error| error.to_string())?;
                // Called from a storage job's thread, outside the runtime.
                let runtime = tokio::runtime::Handle::current();
                let publish: storage_epoch_batch::Publish = Arc::new(move |proof: Vec<u8>| {
                    if halt.any_halted() {
                        tracing::debug!(
                            "holding back a storage epoch proof — coverage halt active"
                        );
                        storage_epoch_batch::note_withheld(&proof);
                        return;
                    }
                    let Ok(bundle) = prover_bundle(proof) else {
                        return;
                    };
                    let transport = transport.clone();
                    runtime.spawn(async move {
                        if let Err(error) = transport.publish_prover_bundle(bundle).await {
                            tracing::warn!(%error, "storage epoch proof: transport submission failed");
                        }
                    });
                });
                storage_epoch_batch::deliver(message, publish);
                return Ok(true);
            }
            let kind = taken_from_worker(&request, &member)?;
            if halt.any_halted() {
                tracing::debug!(
                    core_id,
                    "holding back a standalone worker's GLOBAL submission — coverage halt active"
                );
                return Ok(false);
            }
            if kind == WorkerSubmission::FrameHeader {
                log_reward_proof(core_id, "standalone", &request);
            }
            let copy = request.clone();
            let bundle = prover_bundle(request)?;
            let tracked = track_worker_request(&copy, Some(frames.effective()));
            let counted = matches!(
                kind,
                WorkerSubmission::FrameHeader | WorkerSubmission::Capacity
            );
            let failed = move |error: &dyn std::fmt::Display| {
                unpublished(&copy, tracked);
                let (kind, filter) = describe(&copy);
                if counted {
                    // The transport counts what became of it in the
                    // interval's summary, and warns of a refusal or drop.
                    tracing::debug!(core_id, kind, filter = %filter, error = %error,
                        "standalone worker submission: transport submission failed");
                    return;
                }
                tracing::warn!(core_id, kind, filter = %filter, error = %error,
                    "standalone worker submission: transport submission failed");
            };
            if kind == WorkerSubmission::PresenceReport {
                // Published before answering, so that the worker learns
                // whether its report went out, and keeps its budget if not.
                return match transport.publish_prover_bundle(bundle).await {
                    Ok(()) => Ok(true),
                    Err(error) => {
                        failed(&error);
                        Err(format!("presence report not published: {error}"))
                    }
                };
            }
            tokio::spawn(async move {
                if let Err(error) = transport.publish_prover_bundle(bundle).await {
                    failed(&error);
                }
            });
            Ok(true)
        })
    })
}

/// How often the reward proofs submitted are summarised.
const REWARD_PROOF_SUMMARY_SECS: u64 = 600;

/// What became of a reward proof this node sent to the archives
/// (`prover_message_transport_prod`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RewardProofDelivery {
    /// Taken at its first send.
    Delivered,
    /// No archive took it in time: queued to be sent again until its
    /// window ends. A copy of a queued proof is not counted again: it has
    /// the queued copy's fate.
    Queued,
    /// Taken when sent again: from the retry queue, or as a copy of the
    /// queued proof.
    DeliveredResent,
    /// Every archive refused it, or failed it with no window to send it
    /// again in: not sent again.
    Refused,
    /// Still queued as its window ended: GLOBAL packs it no more.
    WindowEnded,
    /// Dropped by a full retry queue.
    QueueFull,
    /// Still queued after the retry queue's give-up time, its window not
    /// ended at a GLOBAL frame this node knows: none known, or the frames
    /// stalled.
    GaveUp,
    /// Still queued as this node shut down.
    Shutdown,
}

/// The reward proofs submitted since the last summary, and what became of
/// the proofs sent: a proof generated late in one interval may be delivered
/// or dropped in the next.
#[derive(Default)]
struct RewardProofTally {
    since: Option<std::time::Instant>,
    thread: u64,
    standalone: u64,
    shards: std::collections::HashSet<Vec<u8>>,
    delivery: DeliveryCounts,
}

/// One interval's reward proof deliveries, by outcome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DeliveryCounts {
    /// Taken by an archive, at the first send or a later one.
    pub(crate) delivered: u64,
    /// Of those, taken only when sent again.
    pub(crate) resent: u64,
    /// Queued to be sent again.
    pub(crate) queued: u64,
    /// Dropped undelivered, by reason.
    pub(crate) refused: u64,
    pub(crate) window_ended: u64,
    pub(crate) queue_full: u64,
    pub(crate) gave_up: u64,
    pub(crate) shutdown: u64,
}

impl DeliveryCounts {
    fn dropped(&self) -> u64 {
        self.refused + self.window_ended + self.queue_full + self.gave_up + self.shutdown
    }
}

/// One interval's reward proofs, by outcome.
#[derive(Debug, PartialEq, Eq)]
struct RewardProofSummary {
    secs: u64,
    thread: u64,
    standalone: u64,
    shards: usize,
    delivery: DeliveryCounts,
}

/// What [`RewardProofTally::note`] counts: a proof generated for `filter`
/// by a `thread` or `standalone` worker, or what became of a proof sent.
enum Noted<'a> {
    Generated(&'a str, Vec<u8>),
    Delivery(RewardProofDelivery),
}

impl RewardProofTally {
    /// Count `noted` at `now`; the interval's summary once it has passed.
    fn note(&mut self, now: std::time::Instant, noted: Noted) -> Option<RewardProofSummary> {
        let since = *self.since.get_or_insert(now);
        let d = &mut self.delivery;
        match noted {
            Noted::Generated("thread", filter) => {
                self.thread += 1;
                self.shards.insert(filter);
            }
            Noted::Generated(_, filter) => {
                self.standalone += 1;
                self.shards.insert(filter);
            }
            Noted::Delivery(RewardProofDelivery::Delivered) => d.delivered += 1,
            Noted::Delivery(RewardProofDelivery::DeliveredResent) => {
                d.delivered += 1;
                d.resent += 1;
            }
            Noted::Delivery(RewardProofDelivery::Queued) => d.queued += 1,
            Noted::Delivery(RewardProofDelivery::Refused) => d.refused += 1,
            Noted::Delivery(RewardProofDelivery::WindowEnded) => d.window_ended += 1,
            Noted::Delivery(RewardProofDelivery::QueueFull) => d.queue_full += 1,
            Noted::Delivery(RewardProofDelivery::GaveUp) => d.gave_up += 1,
            Noted::Delivery(RewardProofDelivery::Shutdown) => d.shutdown += 1,
        }
        let secs = now.saturating_duration_since(since).as_secs();
        (secs >= REWARD_PROOF_SUMMARY_SECS).then(|| self.summary(now, secs))
    }

    /// The interval's summary once it has passed at `now`, though nothing
    /// was noted since ([`report_reward_proof_summary`]); an interval that
    /// counted nothing has none, the next starting at `now`.
    fn due(&mut self, now: std::time::Instant) -> Option<RewardProofSummary> {
        let secs = now.saturating_duration_since(self.since?).as_secs();
        if secs < REWARD_PROOF_SUMMARY_SECS {
            return None;
        }
        if self.counted_nothing() {
            self.since = Some(now);
            return None;
        }
        Some(self.summary(now, secs))
    }

    /// The open interval's summary, cut short at `now` as this node shuts
    /// down; None if it counted nothing.
    fn flush(&mut self, now: std::time::Instant) -> Option<RewardProofSummary> {
        let since = self.since?;
        if self.counted_nothing() {
            return None;
        }
        let secs = now.saturating_duration_since(since).as_secs();
        Some(self.summary(now, secs))
    }

    fn counted_nothing(&self) -> bool {
        self.thread == 0 && self.standalone == 0 && self.delivery == DeliveryCounts::default()
    }

    /// The interval's summary, `secs` long, ending at `now`; the next
    /// interval starts from zero.
    fn summary(&mut self, now: std::time::Instant, secs: u64) -> RewardProofSummary {
        self.since = Some(now);
        let summary = RewardProofSummary {
            secs,
            thread: self.thread,
            standalone: self.standalone,
            shards: self.shards.len(),
            delivery: std::mem::take(&mut self.delivery),
        };
        self.thread = 0;
        self.standalone = 0;
        self.shards.clear();
        summary
    }
}

static REWARD_PROOFS: std::sync::Mutex<Option<RewardProofTally>> = std::sync::Mutex::new(None);

fn note_reward_proof(noted: Noted) {
    let summary = REWARD_PROOFS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert_with(Default::default)
        .note(std::time::Instant::now(), noted);
    if let Some(summary) = summary {
        log_summary(&summary, false);
    }
}

/// Log the open interval's reward proof summary, cut short as this node
/// shuts down, its proofs still queued counted (`shutdown`); returns it.
pub(crate) fn flush_reward_proof_summary() -> Option<DeliveryCounts> {
    let summary = REWARD_PROOFS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert_with(Default::default)
        .flush(std::time::Instant::now())?;
    log_summary(&summary, true);
    Some(summary.delivery)
}

/// Log the reward proof summary once its interval has passed at `now`,
/// though no proof was noted since: otherwise the next proof writes it, and
/// an interval's last counts wait for it.
pub(crate) fn report_reward_proof_summary(now: std::time::Instant) {
    let summary = REWARD_PROOFS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert_with(Default::default)
        .due(now);
    if let Some(summary) = summary {
        log_summary(&summary, false);
    }
}

/// Log one interval's reward proof summary; `shutting_down` when cut short
/// as this node shuts down.
fn log_summary(s: &RewardProofSummary, shutting_down: bool) {
    let d = s.delivery;
    if d.dropped() > 0 {
        tracing::warn!(
            secs = s.secs,
            shutting_down,
            thread = s.thread,
            standalone = s.standalone,
            shards = s.shards,
            delivered = d.delivered,
            resent = d.resent,
            queued = d.queued,
            dropped = d.dropped(),
            refused = d.refused,
            window_ended = d.window_ended,
            queue_full = d.queue_full,
            gave_up = d.gave_up,
            shutdown = d.shutdown,
            scope = "archive transport",
            action = "check",
            "reward proofs submitted to GLOBAL_PROVER: some were dropped undelivered, so GLOBAL credits \
             none for them; check this node's uplink and connection to the archives, unless all were \
             dropped by a shutdown (one summary per interval; each failed send is logged at debug)"
        );
    } else {
        tracing::info!(
            secs = s.secs,
            shutting_down,
            thread = s.thread,
            standalone = s.standalone,
            shards = s.shards,
            delivered = d.delivered,
            resent = d.resent,
            queued = d.queued,
            dropped = 0,
            "reward proofs submitted to GLOBAL_PROVER (one summary per interval; each proof is \
             logged at debug)"
        );
    }
}

/// This interval's reward proof deliveries so far (tests).
#[cfg(test)]
pub(crate) fn delivery_counts() -> DeliveryCounts {
    REWARD_PROOFS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert_with(Default::default)
        .delivery
}

/// Count what became of a reward proof sent to the archives.
pub(crate) fn reward_proof_delivery(outcome: RewardProofDelivery) {
    note_reward_proof(Noted::Delivery(outcome));
}

/// Log a certified shard frame header going out as a reward proof: one debug
/// line, and the interval's summary.
pub(crate) fn log_reward_proof(core_id: u32, worker: &'static str, header: &[u8]) {
    if let Ok(h) = FrameHeader::from_canonical_bytes(header) {
        tracing::debug!(
            core_id,
            worker,
            filter = %hex::encode(&h.address),
            frame = h.frame_number,
            rank = h.rank,
            prover = %hex::encode(&h.prover),
            "submitting reward proof to GLOBAL_PROVER"
        );
        note_reward_proof(Noted::Generated(worker, h.address));
    }
}

/// One canonical request as a bundle for the prover-message transport.
pub(crate) fn prover_bundle(request: Vec<u8>) -> Result<Vec<u8>, String> {
    let request = CanonicalMessageRequest::wrap(request).map_err(|e| e.to_string())?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    CanonicalMessageBundle {
        requests: vec![Some(request)],
        timestamp,
    }
    .to_canonical_bytes()
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reward_proofs_are_summarised_once_per_interval_by_outcome() {
        use RewardProofDelivery::*;
        let start = std::time::Instant::now();
        let at = |secs: u64| start + std::time::Duration::from_secs(secs);
        let made = |worker, filter: u8| Noted::Generated(worker, vec![filter]);
        let mut tally = RewardProofTally::default();
        assert_eq!(tally.note(at(0), made("thread", 1)), None);
        assert_eq!(tally.note(at(1), made("thread", 1)), None);
        assert_eq!(tally.note(at(2), made("standalone", 2)), None);
        for (secs, outcome) in [
            (3, Delivered),
            (3, Queued),
            (4, DeliveredResent),
            (5, Refused),
        ] {
            assert_eq!(tally.note(at(secs), Noted::Delivery(outcome)), None);
        }
        eprintln!("REACH reward-proof summary");
        assert_eq!(
            tally.note(at(REWARD_PROOF_SUMMARY_SECS), made("thread", 3)),
            Some(RewardProofSummary {
                secs: REWARD_PROOF_SUMMARY_SECS,
                thread: 3,
                standalone: 1,
                shards: 3,
                delivery: DeliveryCounts {
                    delivered: 2,
                    resent: 1,
                    queued: 1,
                    refused: 1,
                    ..Default::default()
                },
            }),
            "summary_by_outcome"
        );
        // The next interval starts from zero; each reason a proof was
        // dropped for is counted on its own.
        for (secs, outcome) in [
            (1, WindowEnded),
            (2, QueueFull),
            (3, GaveUp),
            (4, QueueFull),
        ] {
            let noted = Noted::Delivery(outcome);
            assert_eq!(
                tally.note(at(REWARD_PROOF_SUMMARY_SECS + secs), noted),
                None
            );
        }
        let summary = tally
            .note(at(2 * REWARD_PROOF_SUMMARY_SECS), made("standalone", 1))
            .expect("the interval is over");
        assert_eq!(
            (summary.thread, summary.standalone, summary.shards),
            (0, 1, 1)
        );
        assert_eq!(
            summary.delivery,
            DeliveryCounts {
                window_ended: 1,
                queue_full: 2,
                gave_up: 1,
                ..Default::default()
            }
        );
        assert_eq!(summary.delivery.dropped(), 4);
    }

    /// As this node shuts down, the open interval's summary is cut short
    /// and logged, the reward proofs still queued counted as dropped by
    /// the shutdown; an interval that counted nothing has none.
    #[test]
    fn the_open_intervals_summary_is_cut_short_at_shutdown() {
        let start = std::time::Instant::now();
        let at = |secs: u64| start + std::time::Duration::from_secs(secs);
        let mut tally = RewardProofTally::default();
        assert_eq!(tally.flush(at(0)), None, "nothing counted");
        assert_eq!(tally.note(at(1), Noted::Generated("thread", vec![1])), None);
        for outcome in [RewardProofDelivery::Queued, RewardProofDelivery::Shutdown] {
            assert_eq!(tally.note(at(2), Noted::Delivery(outcome)), None);
        }
        eprintln!("REACH reward-proof cut short");
        let summary = tally.flush(at(5)).expect("the interval counted a proof");
        assert_eq!(
            summary,
            RewardProofSummary {
                secs: 4,
                thread: 1,
                standalone: 0,
                shards: 1,
                delivery: DeliveryCounts {
                    queued: 1,
                    shutdown: 1,
                    ..Default::default()
                },
            }
        );
        assert_eq!(summary.delivery.dropped(), 1, "shutdown_dropped");
        assert_eq!(
            tally.flush(at(6)),
            None,
            "the next interval starts from zero"
        );
    }

    /// The periodic check writes an interval's summary though no proof was
    /// noted since; an interval that counted nothing has none, and its idle
    /// time does not stretch the next one's.
    #[test]
    fn the_periodic_check_writes_the_summary_without_a_later_proof() {
        let start = std::time::Instant::now();
        let at = |secs: u64| start + std::time::Duration::from_secs(secs);
        let mut tally = RewardProofTally::default();
        assert_eq!(tally.due(at(0)), None, "nothing counted");
        assert_eq!(tally.note(at(0), Noted::Generated("thread", vec![1])), None);
        assert_eq!(tally.due(at(REWARD_PROOF_SUMMARY_SECS - 1)), None);
        let summary = tally
            .due(at(REWARD_PROOF_SUMMARY_SECS))
            .expect("periodic_reward: no summary once the interval passed without a proof");
        assert_eq!(
            (summary.secs, summary.thread),
            (REWARD_PROOF_SUMMARY_SECS, 1)
        );
        assert_eq!(
            tally.due(at(2 * REWARD_PROOF_SUMMARY_SECS)),
            None,
            "an idle interval"
        );
        let next = at(2 * REWARD_PROOF_SUMMARY_SECS + 5);
        assert_eq!(
            tally.note(next, Noted::Generated("thread", vec![1])),
            None,
            "periodic_reward: the idle interval stretched the next one"
        );
        let summary = tally
            .due(at(3 * REWARD_PROOF_SUMMARY_SECS))
            .expect("the next interval is over");
        assert_eq!(
            summary.secs, REWARD_PROOF_SUMMARY_SECS,
            "periodic_reward: the idle interval stretched the next one"
        );
    }

    #[test]
    fn a_workers_request_is_a_submission_only_of_a_kind_the_node_sends_on() {
        let header = FrameHeader {
            address: vec![7; 32],
            frame_number: 9,
            ..Default::default()
        }
        .to_canonical_bytes()
        .unwrap();
        assert_eq!(
            worker_submission(&header),
            Some(WorkerSubmission::FrameHeader)
        );
        let mut handoff = TYPE_COMMITTEE_HANDOFF.to_be_bytes().to_vec();
        handoff.extend_from_slice(b"seal");
        assert_eq!(
            worker_submission(&handoff),
            Some(WorkerSubmission::CommitteeHandoff)
        );
        let mut presence = TYPE_PRESENCE_REPORT.to_be_bytes().to_vec();
        presence.extend_from_slice(b"report");
        assert_eq!(
            worker_submission(&presence),
            Some(WorkerSubmission::PresenceReport)
        );
        assert!(
            WorkerSubmission::PresenceReport.tracked(),
            "its inclusion is logged for a standalone worker too"
        );
        // Reports are relayed only while the presence report frame is set.
        quil_execution::global_intrinsic::handoff::set_presence_report_frame_for_thread(Some(
            u64::MAX,
        ));
        assert!(!WorkerSubmission::PresenceReport.active());
        assert!(
            WorkerSubmission::FrameHeader.active() && WorkerSubmission::CommitteeHandoff.active()
        );
        quil_execution::global_intrinsic::handoff::set_presence_report_frame_for_thread(Some(0));
        assert!(WorkerSubmission::PresenceReport.active());
        quil_execution::global_intrinsic::handoff::set_presence_report_frame_for_thread(Some(
            u64::MAX,
        ));
        assert!(
            !WorkerSubmission::FrameHeader.tracked()
                && !WorkerSubmission::CommitteeHandoff.tracked()
        );
        let mut join = quil_execution::global_intrinsic::TYPE_PROVER_JOIN
            .to_be_bytes()
            .to_vec();
        join.extend_from_slice(b"join");
        assert_eq!(
            worker_submission(&join),
            None,
            "a worker submits no lifecycle ops"
        );
        assert_eq!(worker_submission(&[0x03]), None);
        let sector = precommit(1);
        assert_eq!(worker_submission(&sector), Some(WorkerSubmission::Capacity));
        assert!(WorkerSubmission::Capacity.active() && !WorkerSubmission::Capacity.tracked());
        assert_eq!(
            worker_submission(&sector[..sector.len() - 1]),
            None,
            "a storage epoch proof that is no sector message"
        );

        let bundle =
            CanonicalMessageBundle::from_canonical_bytes(&prover_bundle(header.clone()).unwrap())
                .unwrap();
        let requests: Vec<_> = bundle.requests.into_iter().flatten().collect();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].inner_type_prefix, TYPE_FRAME_HEADER);
        assert_eq!(requests[0].inner_bytes, header);
    }

    /// A transport noting the bundles handed to it.
    #[derive(Default)]
    struct Sent(std::sync::Mutex<Vec<Vec<u8>>>);

    #[async_trait::async_trait]
    impl ProverMessageTransport for Sent {
        async fn latest_global_frame_header(
            &self,
        ) -> quil_types::error::Result<quil_types::proto::global::GlobalFrameHeader> {
            Ok(Default::default())
        }

        async fn publish_prover_bundle(&self, bundle: Vec<u8>) -> quil_types::error::Result<()> {
            self.0.lock().unwrap().push(bundle);
            Ok(())
        }
    }

    /// A sector's precommit of `member`.
    fn precommit(member: u8) -> Vec<u8> {
        quil_execution::global_intrinsic::persistent_storage::CapacityMessage {
            member: [member; 32],
            epoch: 1500,
            certificate: quil_crypto::persistent_storage::Certificate {
                profile: quil_types::consensus::StorageSealProfile::Eleven,
                sector: [3; 32],
                n: 32,
                columns: [0; 32],
                labels: [0; 32],
            },
            signed_at: 0,
            signature: vec![1; 666],
            proof: Vec::new(),
        }
        .envelope()
        .to_canonical_bytes()
    }

    /// The submitter of the node of member `[1; 32]`, and what it sends.
    fn submitter(halt: Arc<HaltState>) -> (WorkerProverSubmitter, Arc<Sent>) {
        let sent = Arc::new(Sent::default());
        let submit = worker_prover_submitter(sent.clone(), halt, CurrentFrame::new(), [1; 32]);
        (submit, sent)
    }

    /// A sector message naming another member is refused, and the reason
    /// says so.
    #[tokio::test]
    async fn another_members_sector_message_is_refused() {
        let (submit, sent) = submitter(Arc::new(HaltState::new()));
        let refused = submit(4, precommit(2)).await;
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.contains("another member")),
            "sector_member: {refused:?}"
        );
        assert!(
            sent.0.lock().unwrap().is_empty(),
            "sector_member: it was sent"
        );
    }

    /// Any other storage epoch proof stays refused: the node makes its
    /// member's itself. The reason says what it is not.
    #[tokio::test]
    async fn a_workers_other_storage_epoch_proof_is_refused() {
        use quil_execution::global_intrinsic::storage_epoch_proof::{SeatProof, StorageEpochProof};
        let (submit, sent) = submitter(Arc::new(HaltState::new()));
        let proof = StorageEpochProof {
            member: [1; 32],
            seats: vec![SeatProof {
                shard_filter: vec![8; 35],
                epoch: 1500,
                seals: true,
                ..Default::default()
            }],
            proof: vec![0x5a; 64],
        };
        let refused = submit(4, proof.to_canonical_bytes()).await;
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.contains("no sector precommit or certificate")),
            "other_epoch_proof: {refused:?}"
        );
        assert!(
            sent.0.lock().unwrap().is_empty(),
            "other_epoch_proof: it was sent"
        );
    }

    /// A coverage halt holds a sector message as it does the others: the
    /// worker is told so, and nothing is sent.
    #[tokio::test]
    async fn a_coverage_halt_holds_a_workers_sector_message() {
        let halt = Arc::new(HaltState::new());
        halt.mark_halted(vec![8; 35]);
        let (submit, sent) = submitter(halt);
        assert_eq!(submit(4, precommit(1)).await, Ok(false), "sector_halt");
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(
            sent.0.lock().unwrap().is_empty(),
            "sector_halt: it was sent"
        );
    }
}
