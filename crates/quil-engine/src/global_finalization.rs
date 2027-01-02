//! Serial publication of consensus-finalized GLOBAL frames.
//!
//! The consensus finalizer durably stores each certified body as a candidate
//! and queues it here; it does not write the canonical clock. The single
//! materializer worker publishes the clock record, execution state, receipt
//! and cursor in one batch through [`GlobalParentExecutor`], and only then
//! advances the advertised head, gossips the frame and updates the mempool.
//!
//! An authentic frame that cannot be published atomically — an older store
//! without an execution receipt, a canonical clock already written ahead by
//! sync, an input over the private execution budget, or repeated failures —
//! is written to the canonical clock for the legacy materializer, the
//! previous order of operations. A frame failing authentication is never
//! published; the node then relies on peers' canonical frames.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use quil_types::error::Result;
use quil_types::proto::global::GlobalFrame;
use quil_types::store::ClockStore;

use crate::consensus_wire::encode_global_frame;
use crate::cw_global_seams::HeadHook;
use crate::frame_materializer::{
    GlobalFinalizationAttempt, GlobalParentExecutor, TentativeFrameResult,
};
use crate::frame_validator::GlobalFrameVerifier;
use crate::global_turn::{GlobalTurns, Publication, RecordLines, TurnLine};
use crate::legacy_publications::{LegacyFrame, LegacyPublications};

/// Gossip is skipped for a finalized frame whose encoding exceeds this. The
/// p2p `MAX_MESSAGE_SIZE` is 16 MiB; stay under it for framing overhead.
/// Oversized frames fall back to the archive poller.
const MAX_GOSSIP_GLOBAL_FRAME: usize = 15 * 1024 * 1024;

/// Head and gossip effects of a finalized GLOBAL frame.
#[derive(Clone)]
pub struct FinalizedFrameAnnouncer {
    head_hook: HeadHook,
    /// Non-blocking hand-off to the `GLOBAL_FRAME` gossip publisher. `None`
    /// disables gossip (regulars then rely on the RPC poller).
    publisher: Option<Arc<dyn Fn(Vec<u8>) + Send + Sync>>,
    /// Only the frame's proposer gossips it, to avoid committee duplicates.
    /// A header's `prover` is the proposer's 32-byte address.
    local_prover_address: Vec<u8>,
}

impl FinalizedFrameAnnouncer {
    pub fn new(
        head_hook: HeadHook,
        publisher: Option<Arc<dyn Fn(Vec<u8>) + Send + Sync>>,
        local_prover_address: Vec<u8>,
    ) -> Self {
        Self {
            head_hook,
            publisher,
            local_prover_address,
        }
    }

    /// Call only after the frame is canonical. The published frame carries
    /// its finalization certificate, so receivers can authenticate it.
    pub fn announce(&self, frame: &GlobalFrame) {
        let Some(header) = frame.header.as_ref() else {
            return;
        };
        (self.head_hook)(header.frame_number, header.rank);
        let Some(publish) = self.publisher.as_ref() else {
            return;
        };
        if header.prover.is_empty() || header.prover != self.local_prover_address {
            return;
        }
        match encode_global_frame(frame) {
            Ok(encoded) if encoded.len() <= MAX_GOSSIP_GLOBAL_FRAME => publish(encoded),
            Ok(encoded) => tracing::debug!(
                frame = header.frame_number,
                bytes = encoded.len(),
                "finalized global frame exceeds gossip size — poller fallback"
            ),
            Err(e) => tracing::debug!(error = %e, "encode finalized frame for gossip failed"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct GlobalFinalizationLimits {
    /// Certified frames kept in memory. The durable candidate store remains
    /// the source of truth for any frame evicted from this queue.
    pub max_queued: usize,
    /// Consecutive failed attempts at one height before the legacy path.
    pub max_attempts: u32,
    /// How long after a height's first failure a source another holder is
    /// using ([`quil_execution::source_busy`]) is asked again every `retry`
    /// without counting a failure. Such an attempt fails at capture, before
    /// executing anything, and holds nothing between tries; the same source
    /// makes a vote wait up to 20 s, while three counted tries span 300 ms.
    /// With an execution of about 5 s, a frame that waits this long still
    /// publishes within the 8 s a vote or proposal yields to its publication
    /// and within the 10 s frame interval. Past it, failures count again.
    pub busy_patience: Duration,
    /// First retry delay; it doubles with each counted failure.
    pub retry: Duration,
    /// Heights above the canonical head admitted as durable certified
    /// candidates. Beyond it, frames use the legacy canonical write, so a
    /// stalled worker cannot grow the unresolved-candidate tail without bound;
    /// restart recovery restores the lowest 64. It must exceed the proposal
    /// ancestor bound (32): a finalization can arrive that far above the
    /// canonical head, and writing it directly left a hole below it.
    pub max_ahead: u64,
}

impl Default for GlobalFinalizationLimits {
    fn default() -> Self {
        Self {
            max_queued: 64,
            max_attempts: 3,
            busy_patience: Duration::from_secs(3),
            retry: Duration::from_millis(100),
            max_ahead: 64,
        }
    }
}

/// [`GlobalFinalizationPipeline::note_retry`]'s duty of a canonical clock write.
pub(crate) const CANONICAL_WRITE: &str = "canonical GLOBAL frame write";
/// [`GlobalFinalizationPipeline::note_retry`]'s duty of a frame's sequenced
/// ingest: the GLOBAL frame waits for its application frames.
pub(crate) const INGEST: &str = "GLOBAL frame waits: ingest of its application frames";
/// The duty of persisting a synced frame as a certified candidate.
pub(crate) const SYNCED_CANDIDATE: &str = "persist synced GLOBAL candidate";
/// The duty of persisting a synced chain's uncertified ancestors.
pub(crate) const SYNCED_ANCESTOR: &str = "persist synced GLOBAL ancestor candidate";

/// What the worker does after one step at its next height.
#[derive(Debug)]
pub enum FinalizationStep {
    /// No certified frame is waiting at that height.
    Idle,
    /// Published atomically. Run mempool/topology follow-ups, then announce.
    Published {
        frame: GlobalFrame,
        result: TentativeFrameResult,
    },
    /// Written to the canonical clock for the legacy materializer. Announce
    /// it after that materialization succeeds (see [`GlobalFinalizationPipeline::finish_legacy`]).
    Legacy,
    /// Nothing changed; step again after the delay.
    Retry(Duration),
}

/// Failed atomic attempts at one height, from the first failure until the
/// frame is published, executed through its canonical record or passed. An
/// operator sees one line at its start and one at its end.
struct Episode {
    frame: u64,
    /// Failures counted toward the legacy path.
    counted: u32,
    /// Every failure, including waits for a busy source.
    attempts: u32,
    started: Instant,
}

impl Episode {
    fn begin(frame: u64) -> Self {
        Self {
            frame,
            counted: 0,
            attempts: 0,
            started: Instant::now(),
        }
    }

    fn waited_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn end(self, outcome: &'static str) {
        tracing::info!(
            frame = self.frame,
            attempts = self.attempts,
            duration_ms = self.waited_ms(),
            outcome,
            "atomic GLOBAL finalization retry episode ended"
        );
    }
}

#[derive(Default)]
struct State {
    queued: BTreeMap<u64, GlobalFrame>,
    /// The failed atomic attempts at the height being published.
    episode: Option<Episode>,
    /// Inputs that failed authentication, by height and VDF output.
    rejected: BTreeSet<(u64, Vec<u8>)>,
    /// The run of frames published through the legacy materializer.
    legacy: LegacyPublications,
    /// Finalized frames this process wrote canonically, until they execute:
    /// height and view. Any other canonical record is history to this node.
    recorded: BTreeMap<u64, u64>,
    record_lines: RecordLines,
}

/// Heights [`State::recorded`] holds at most, the lowest ones.
const MAX_RECORDED: usize = 1024;

/// Which GLOBAL frame's application frames an archive is ingesting, for the
/// proposals and votes that execute beside it
/// ([`GlobalParentExecutor::application_changed`]).
#[derive(Default)]
pub(crate) struct IngestMarks {
    /// The frame whose ingest is running, or 0.
    running: AtomicU64,
    /// Highest frame whose ingest has started.
    started: AtomicU64,
    /// Highest frame whose ingest is complete.
    done: AtomicU64,
    /// Highest published frame whose own headers moved their shards, or 0:
    /// not kept across a restart, after which the cursor's frame settles
    /// again, which changes nothing that settled before.
    settled: AtomicU64,
}

/// Whether published GLOBAL frame `frame`'s own headers move their shards as
/// soon as it is published, before anything executes on it: from the follow
/// executed tip frame, where `frame`'s execution has judged them.
pub fn settles_when_published(frame: u64) -> bool {
    frame > 0 && frame >= quil_execution::global_intrinsic::handoff::follow_executed_tip_frame()
}

impl IngestMarks {
    pub(crate) fn running(&self) -> u64 {
        self.running.load(Ordering::SeqCst)
    }

    /// Highest frame whose ingest has started. It stays marked after a call
    /// that failed or found an application frame missing, until that frame's
    /// ingest completes ([`Self::done`]) or the frame publishes: a canonical
    /// frame noted nowhere else may still change the application state.
    pub(crate) fn started(&self) -> u64 {
        self.started.load(Ordering::SeqCst)
    }

    pub(crate) fn done(&self) -> u64 {
        self.done.load(Ordering::SeqCst)
    }

    /// Highest published frame that settled here.
    pub(crate) fn settled(&self) -> u64 {
        self.settled.load(Ordering::SeqCst)
    }

    /// Whether `published`, the highest published frame, has yet to settle.
    pub(crate) fn unsettled(&self, published: u64) -> bool {
        settles_when_published(published) && self.settled() < published
    }
}

/// Clears [`IngestMarks::running`], also when the ingest unwinds.
struct RunningIngest<'a>(&'a IngestMarks);

impl Drop for RunningIngest<'_> {
    fn drop(&mut self) {
        self.0.running.store(0, Ordering::SeqCst);
    }
}

/// Brings an archive's application state to the point the GLOBAL frame about
/// to execute requires: every shard's frames through the highest one the frame
/// references. `Ok(false)` while a needed application frame is missing.
///
/// Call it like the closure it holds. Every call is marked while it runs, and
/// its frame until it completes or publishes ([`IngestMarks::started`]),
/// whoever makes it and whether or not a pipeline exists yet: the pipeline,
/// and the catch-up worker for a canonical record. Calls must not overlap,
/// since the first to end would clear the mark of the other. They cannot: one
/// worker makes them all, and the startup replay before it ends before that
/// worker and GLOBAL consensus start.
#[derive(Clone)]
pub struct SequencedIngest {
    run: Arc<IngestFn>,
    settle: Arc<SettleFn>,
    marks: Arc<IngestMarks>,
}

type IngestFn = dyn Fn(&GlobalFrame) -> Result<bool> + Send + Sync;
type SettleFn = dyn Fn(u64) -> Result<bool> + Send + Sync;

impl SequencedIngest {
    pub fn new(ingest: impl Fn(&GlobalFrame) -> Result<bool> + Send + Sync + 'static) -> Self {
        let marks = Arc::new(IngestMarks::default());
        let run = {
            let marks = marks.clone();
            move |frame: &GlobalFrame| {
                let number = frame.header.as_ref().map_or(0, |h| h.frame_number);
                // Running before started: a reader that sees the started
                // mark but not the running one takes the ingest as stopped.
                marks.running.store(number, Ordering::SeqCst);
                marks.started.fetch_max(number, Ordering::SeqCst);
                let _running = RunningIngest(&marks);
                let ingested = ingest(frame);
                if matches!(ingested, Ok(true)) {
                    // Before the mark clears: a reader takes that one first.
                    marks.done.fetch_max(number, Ordering::SeqCst);
                }
                ingested
            }
        };
        Self {
            run: Arc::new(run),
            settle: Arc::new(|_| Ok(true)),
            marks,
        }
    }

    /// Settle a published frame with `settle`, which takes its number: move
    /// the shards its own headers name, as the ingest of the frame after it
    /// would, and answer `Ok(false)` while that waits for something.
    pub fn with_settle(
        mut self,
        settle: impl Fn(u64) -> Result<bool> + Send + Sync + 'static,
    ) -> Self {
        self.settle = Arc::new(settle);
        self
    }

    /// Whether `published`, the highest published frame, has yet to settle.
    pub fn settle_due(&self, published: u64) -> bool {
        self.marks.unsettled(published)
    }

    /// Settle `published`, the highest published frame. Private executions on
    /// it wait until this answered `Ok(true)`
    /// ([`GlobalParentExecutor::sequenced_publication_wait`]).
    pub fn settle(&self, published: u64) -> Result<bool> {
        let settled = (self.settle)(published)?;
        if settled {
            self.marks.settled.fetch_max(published, Ordering::SeqCst);
        }
        Ok(settled)
    }
}

impl std::ops::Deref for SequencedIngest {
    type Target = IngestFn;

    fn deref(&self) -> &IngestFn {
        self.run.as_ref()
    }
}

pub struct GlobalFinalizationPipeline {
    executor: Arc<GlobalParentExecutor>,
    verifier: Arc<GlobalFrameVerifier>,
    clock: Arc<dyn ClockStore>,
    announcer: FinalizedFrameAnnouncer,
    limits: GlobalFinalizationLimits,
    state: Mutex<State>,
    sequenced_ingest: Option<SequencedIngest>,
    /// What this node saw of the views whose frames are not published yet.
    turns: GlobalTurns,
}

impl GlobalFinalizationPipeline {
    pub fn new(
        executor: Arc<GlobalParentExecutor>,
        verifier: Arc<GlobalFrameVerifier>,
        clock: Arc<dyn ClockStore>,
        announcer: FinalizedFrameAnnouncer,
        limits: GlobalFinalizationLimits,
    ) -> Self {
        Self {
            executor,
            verifier,
            clock,
            announcer,
            limits,
            state: Mutex::new(State::default()),
            sequenced_ingest: None,
            turns: GlobalTurns::default(),
        }
    }

    pub(crate) fn turns(&self) -> &GlobalTurns {
        &self.turns
    }

    /// The line of a finalized frame, once it is executed here.
    fn log_turn(&self, frame: &GlobalFrame, publication: Publication, what: &'static str) {
        let view = frame.header.as_ref().map_or(0, |h| h.rank);
        let turn = self.turns.take(view);
        let local = &self.announcer.local_prover_address;
        if let Some(line) = TurnLine::of(frame, turn, local, publication) {
            line.log(what);
        }
    }

    /// Run `ingest` on each frame before executing it (archives only). A
    /// proposal or vote then waits for finalized frames to publish rather than
    /// execute them without it
    /// ([`GlobalParentExecutor::sequenced_publication_wait`]).
    pub fn with_sequenced_ingest(mut self, ingest: SequencedIngest) -> Self {
        self.executor.sequence_with_ingest(ingest.marks.clone());
        self.sequenced_ingest = Some(ingest);
        self.note_durable();
        self
    }

    /// Note the certified frames the candidate store holds above the published
    /// one, so that proposals and votes wait for them from the start. After a
    /// restart nothing else has: the worker notes a frame only as it reaches
    /// it, and a proposal or vote that came first executed it privately. Each
    /// is authenticated first, as in [`Self::note_implied`]; one that fails is
    /// left to the worker, which rejects it.
    ///
    /// From the follow executed tip frame only: before it, members differ in
    /// what they execute then, as ever.
    fn note_durable(&self) {
        let mut next = self.executor.published_frame().saturating_add(1);
        let last = next.saturating_add(self.limits.max_ahead);
        let mut through = None;
        while next < last && settles_when_published(next) {
            let (frame, chain, descendant) = match self.durable(next) {
                Some(frame) => (frame, Vec::new(), None),
                None => match self.implied(next) {
                    Some((frame, chain, descendant)) => (frame, chain, Some(descendant)),
                    None => break,
                },
            };
            let implied = descendant.as_ref().map(|top| (chain.as_slice(), top));
            if let Err(error) =
                self.executor
                    .authenticate_for_legacy(&frame, implied, &self.verifier)
            {
                tracing::warn!(
                    frame = next,
                    %error,
                    scope = "this node",
                    action = "none: publication checks it again and refuses it",
                    "stored certified GLOBAL frame failed authentication; not waiting for it"
                );
                break;
            }
            let top = next.saturating_add(descendant.map_or(0, |_| chain.len() as u64 + 1));
            self.executor.note_finalized(top);
            through = Some(top);
            next = top.saturating_add(1);
        }
        if let Some(through) = through {
            tracing::info!(
                published = self.executor.published_frame(),
                through,
                "certified GLOBAL frames recovered from this node's store; proposals and votes wait for them to publish"
            );
        }
    }

    /// Apply the sequenced ingest `frame` requires. False: wait and retry.
    pub fn ingest_before(&self, frame: &GlobalFrame) -> bool {
        let Some(ingest) = self.sequenced_ingest.as_ref() else {
            return true;
        };
        let _section =
            quil_types::thread_probe::section(quil_types::thread_probe::Section::SequencedIngest);
        let number = frame.header.as_ref().map_or(0, |h| h.frame_number);
        let ingested = ingest(frame);
        self.note_retry(INGEST, number, ingested.as_ref().err(), Instant::now());
        ingested.unwrap_or(false)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // The state is a cache over durable candidates; no invariant spans a
        // panic, so recover from poisoning instead of halting finalization.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Queue a certified body the finalizer has already made durable. The
    /// first body at a height is kept. A full queue keeps the lowest heights;
    /// an evicted frame is reloaded from the candidate store when needed.
    pub fn offer(&self, frame: GlobalFrame) -> bool {
        let Some(number) = frame.header.as_ref().map(|h| h.frame_number) else {
            return false;
        };
        let mut state = self.lock();
        if state.queued.contains_key(&number) {
            return true;
        }
        if state.queued.len() >= self.limits.max_queued {
            match state.queued.last_key_value() {
                Some((&highest, _)) if highest > number => {
                    state.queued.remove(&highest);
                }
                _ => return false,
            }
        }
        state.queued.insert(number, frame);
        drop(state);
        self.executor.note_finalized(number);
        true
    }

    /// True when `number` may wait as a durable certified candidate: above the
    /// canonical head and within `max_ahead` of it.
    pub fn admits(&self, number: u64) -> bool {
        let head = match self.clock.get_latest_global_clock_frame() {
            Ok(frame) => frame.header.map_or(0, |h| h.frame_number),
            Err(quil_types::error::QuilError::NotFound(_)) => 0,
            Err(_) => return false,
        };
        number > head && number - head <= self.limits.max_ahead
    }

    /// A validated frame fetched from a peer archive. When it carries the
    /// finalization certificate of its frame's committee and is admitted, keep it as a durable
    /// certified candidate and queue it, so it is published with its execution
    /// state. False: the caller stores it canonically (legacy order).
    pub fn offer_synced(&self, frame: &GlobalFrame) -> bool {
        let Some(header) = frame.header.as_ref() else {
            return false;
        };
        if !self.admits(header.frame_number)
            || self.verifier.global_finalization_parent(header).is_none()
        {
            return false;
        }
        // The consensus finalizer (or an earlier poll) usually holds this
        // frame already. Rewriting it would record a candidate write under the
        // plan executing it, which read its candidate, and that plan would then
        // fall back. Certificates of one block may differ; either suffices.
        if !self.holds_certified_candidate(frame) {
            let persisted = self
                .clock
                .put_global_clock_frame_candidate(frame, &crate::cw_global_seams::NoopTxn);
            crate::bounded_warn::note_retry(
                SYNCED_CANDIDATE,
                header.frame_number,
                persisted.as_ref().err(),
            );
            if persisted.is_err() {
                return false;
            }
        }
        // A full queue reloads this durable candidate at its height.
        self.offer(frame.clone());
        true
    }

    /// Whether the clock already holds `frame`'s body as a certified candidate
    /// under its identity.
    fn holds_certified_candidate(&self, frame: &GlobalFrame) -> bool {
        let Some(header) = frame.header.as_ref() else {
            return false;
        };
        let Ok(identity) = quil_crypto::poseidon::hash_bytes_to_32(&header.output) else {
            return false;
        };
        self.clock
            .get_global_clock_frame_candidate(header.frame_number, &identity)
            .is_ok_and(|stored| {
                stored.requests == frame.requests
                    && stored.header.as_ref().is_some_and(|h| {
                        h.frame_number == header.frame_number
                            && h.public_key_signature_bls48581
                                .as_ref()
                                .is_some_and(|s| !s.signature.is_empty())
                    })
            })
    }

    /// [`Self::offer_synced`] for a certified frame preceded by the uncertified
    /// ancestors it links down to by parent selector, lowest first: how a peer
    /// serves ancestors Simplex finalized through a descendant, without
    /// certificates of their own. Every ancestor is kept as a durable candidate
    /// (not canonical), so the implied-ancestor path publishes it atomically,
    /// authenticating the chain from the certified frame. False when any link,
    /// the certificate or admission fails; the caller then stores them
    /// canonically as before.
    pub fn offer_synced_chain(&self, chain: &[GlobalFrame]) -> bool {
        let Some((top, ancestors)) = chain.split_last() else {
            return false;
        };
        if ancestors.is_empty() {
            return self.offer_synced(top);
        }
        let Some(header) = top.header.as_ref() else {
            return false;
        };
        if !self.admits(header.frame_number)
            || self.verifier.global_finalization_parent(header).is_none()
        {
            return false;
        }
        let mut child = top;
        for parent in ancestors.iter().rev() {
            let (Some(child_header), Some(parent_header)) =
                (child.header.as_ref(), parent.header.as_ref())
            else {
                return false;
            };
            let links = parent_header.frame_number.checked_add(1)
                == Some(child_header.frame_number)
                && quil_crypto::poseidon::hash_bytes_to_32(&parent_header.output).is_ok_and(
                    |identity| identity.as_slice() == child_header.parent_selector.as_slice(),
                );
            if !links || !self.admits(parent_header.frame_number) {
                return false;
            }
            child = parent;
        }
        for ancestor in ancestors {
            let persisted = self
                .clock
                .put_global_clock_frame_candidate(ancestor, &crate::cw_global_seams::NoopTxn);
            crate::bounded_warn::note_retry(
                SYNCED_ANCESTOR,
                ancestor.header.as_ref().map_or(0, |h| h.frame_number),
                persisted.as_ref().err(),
            );
            if persisted.is_err() {
                return false;
            }
        }
        self.offer_synced(top)
    }

    /// Forget every height at or below the executed cursor.
    pub fn prune_through(&self, cursor: u64) {
        self.prune_through_at(cursor, Instant::now());
    }

    /// [`Self::prune_through`] at `now`.
    pub(crate) fn prune_through_at(&self, cursor: u64, now: Instant) {
        let mut state = self.lock();
        state.legacy.passed(cursor, now);
        state.queued.retain(|number, _| *number > cursor);
        state.rejected.retain(|(number, _)| *number > cursor);
        state.recorded.retain(|number, _| *number > cursor);
        let passed = state.episode.take_if(|episode| episode.frame <= cursor);
        drop(state);
        if let Some(episode) = passed {
            episode.end("passed");
        }
    }

    pub fn queued(&self) -> usize {
        self.lock().queued.len()
    }

    pub fn announce(&self, frame: &GlobalFrame) {
        self.announcer.announce(frame);
    }

    /// Whether the pipeline made failed atomic attempts at `number` that its
    /// legacy hand-over has not yet completed: the worker then executes the
    /// canonical record in place rather than attempt it again.
    pub fn attempted(&self, number: u64) -> bool {
        matches!(&self.lock().episode, Some(episode) if episode.frame == number)
    }

    /// The legacy materializer completed `frame`. True when it is the queued
    /// consensus finalization at that height, which the caller then announces.
    pub fn finish_legacy(&self, frame: &GlobalFrame) -> bool {
        self.finish_canonical(frame, None)
    }

    /// [`Self::finish_legacy`], with the `result` of an atomic publication of
    /// the canonical record.
    pub fn finish_canonical(
        &self,
        frame: &GlobalFrame,
        result: Option<&TentativeFrameResult>,
    ) -> bool {
        self.finish_canonical_at(frame, result, Instant::now())
    }

    /// [`Self::finish_canonical`] at `now`. The turn line also covers a
    /// finalized frame that was not queued, whose return value stays false.
    pub(crate) fn finish_canonical_at(
        &self,
        frame: &GlobalFrame,
        result: Option<&TentativeFrameResult>,
        now: Instant,
    ) -> bool {
        let recorded = self.take_recorded(frame);
        let queued = self.end_canonical(frame);
        if (queued || recorded) && self.lock().record_lines.admit(now) {
            self.log_turn(
                frame,
                result.map(Publication::from).unwrap_or_default(),
                "GLOBAL frame executed from its canonical record",
            );
        }
        queued
    }

    /// This process is about to write the finalized `frame` canonically, ahead
    /// of its execution. Called before the write, since the worker may execute
    /// the record as soon as it is there.
    pub(crate) fn note_recorded(&self, frame: &GlobalFrame) {
        let Some(header) = frame.header.as_ref() else {
            return;
        };
        let mut state = self.lock();
        state.recorded.insert(header.frame_number, header.rank);
        if state.recorded.len() > MAX_RECORDED {
            state.recorded.pop_last();
        }
    }

    /// Whether `frame` is the one [`Self::note_recorded`] was told of.
    fn take_recorded(&self, frame: &GlobalFrame) -> bool {
        frame.header.as_ref().is_some_and(|header| {
            self.lock().recorded.remove(&header.frame_number) == Some(header.rank)
        })
    }

    fn end_canonical(&self, frame: &GlobalFrame) -> bool {
        let Some(header) = frame.header.as_ref() else {
            return false;
        };
        let mut state = self.lock();
        if let Some(episode) = state
            .episode
            .take_if(|episode| episode.frame == header.frame_number)
        {
            episode.end("canonical record");
        }
        match state.queued.remove(&header.frame_number) {
            Some(queued) => {
                let same = queued.header.as_ref().map(|h| &h.output) == Some(&header.output);
                if !same {
                    tracing::warn!(
                        frame = header.frame_number,
                        "canonical GLOBAL frame differs from the local finalization"
                    );
                }
                same
            }
            None => false,
        }
    }

    /// Store the finalized frame at `next` canonically without executing it
    /// or ingesting what it rewards: a held execution's repair is pinned by
    /// the records above the cursor. True once it is stored.
    pub fn store_unexecuted(&self, next: u64) -> bool {
        let queued = self.lock().queued.get(&next).cloned();
        let durable = match queued {
            Some(frame) => Some(frame),
            None => match self.load_durable(next) {
                Ok(frame) => frame,
                Err((frame, error)) => {
                    self.reject(next, *frame, error);
                    return false;
                }
            },
        };
        let (frame, implied) = match durable {
            Some(frame) => (frame, None),
            None => match self.implied(next) {
                Some((frame, chain, descendant)) => (frame, Some((chain, descendant))),
                None => return false,
            },
        };
        if let Some((chain, descendant)) = implied.as_ref() {
            if let Err(error) = self.note_implied(&frame, chain, descendant) {
                self.reject(next, frame, error);
                return false;
            }
        }
        let implied = implied
            .as_ref()
            .map(|(chain, descendant)| (chain.as_slice(), descendant));
        match self
            .executor
            .authenticate_for_legacy(&frame, implied, &self.verifier)
        {
            Ok(()) => matches!(self.write_canonical(next, &frame), FinalizationStep::Legacy),
            Err(error) => {
                self.reject(next, frame, error);
                false
            }
        }
    }

    /// Try to publish the certified frame at `next` (the executed cursor + 1).
    /// The caller has already found no canonical clock record at `next`.
    pub fn step(&self, next: u64) -> FinalizationStep {
        self.step_within(next, self.limits.max_attempts)
    }

    /// [`Self::step`] with at most `max_attempts` atomic attempts at `next`
    /// (see [`crate::global_catch_up::atomic_attempts`]). With none, an
    /// authentic frame goes straight to the legacy materializer.
    pub fn step_within(&self, next: u64, max_attempts: u32) -> FinalizationStep {
        let max_attempts = max_attempts.min(self.limits.max_attempts);
        let queued = self.lock().queued.get(&next).cloned();
        let durable = match queued {
            Some(frame) => Some(frame),
            None => match self.load_durable(next) {
                Ok(frame) => frame,
                Err((frame, error)) => return self.reject(next, *frame, error),
            },
        };
        let (frame, implied) = match durable {
            Some(frame) => (frame, None),
            None => match self.implied(next) {
                Some((frame, chain, descendant)) => (frame, Some((chain, descendant))),
                None => return FinalizationStep::Idle,
            },
        };
        // A sync hole below the canonical head cannot use the executed base.
        if let Ok(latest) = self.clock.get_latest_global_clock_frame() {
            if latest.header.is_some_and(|h| h.frame_number >= next) {
                return self.legacy(next, &frame, "canonical clock is ahead of execution");
            }
        }
        if let Some((chain, descendant)) = implied.as_ref() {
            if let Err(error) = self.note_implied(&frame, chain, descendant) {
                return self.reject(next, frame, error);
            }
        }
        if !self.ingest_before(&frame) {
            return FinalizationStep::Retry(self.limits.retry);
        }
        if max_attempts == 0 {
            let implied = implied
                .as_ref()
                .map(|(chain, descendant)| (chain.as_slice(), descendant));
            return match self
                .executor
                .authenticate_for_legacy(&frame, implied, &self.verifier)
            {
                Ok(()) => self.legacy_quietly(next, &frame),
                Err(error) => self.reject(next, frame, error),
            };
        }
        let attempt = match implied.as_ref() {
            None => self.executor.attempt_finalization(&frame, &self.verifier),
            Some((chain, descendant)) => self.executor.attempt_implied_finalization(
                &frame,
                chain,
                descendant,
                &self.verifier,
            ),
        };
        if implied.is_some() && matches!(attempt, GlobalFinalizationAttempt::Published(_)) {
            tracing::info!(
                frame = next,
                "GLOBAL ancestor finalized by a certified descendant"
            );
        }
        match attempt {
            GlobalFinalizationAttempt::Published(result) => {
                self.finish(next, "published");
                self.log_turn(
                    &frame,
                    Publication::from(&result),
                    "GLOBAL frame published atomically",
                );
                FinalizationStep::Published { frame, result }
            }
            GlobalFinalizationAttempt::Replayed => {
                self.finish(next, "replayed");
                FinalizationStep::Idle
            }
            GlobalFinalizationAttempt::Busy => FinalizationStep::Retry(self.limits.retry / 2),
            // No episode: the wait logs itself, and only a verdict ends it.
            GlobalFinalizationAttempt::Unverified => {
                FinalizationStep::Retry(crate::frame_materializer::PROOF_WAIT_POLL)
            }
            GlobalFinalizationAttempt::Rejected(error) => self.reject(next, frame, error),
            GlobalFinalizationAttempt::Unavailable {
                error,
                retryable: false,
            } => self.legacy(next, &frame, &error.to_string()),
            GlobalFinalizationAttempt::Unavailable {
                error,
                retryable: true,
            } => {
                let busy = quil_execution::source_busy(&error);
                let (attempts, counted, waiting) = {
                    let mut state = self.lock();
                    if state.episode.as_ref().is_some_and(|e| e.frame != next) {
                        state.episode = None;
                    }
                    let episode = state.episode.get_or_insert_with(|| Episode::begin(next));
                    episode.attempts = episode.attempts.saturating_add(1);
                    let waiting = busy && episode.started.elapsed() < self.limits.busy_patience;
                    if !waiting {
                        episode.counted = episode.counted.saturating_add(1);
                    }
                    (episode.attempts, episode.counted, waiting)
                };
                if !waiting && counted >= max_attempts {
                    return self.legacy(next, &frame, &error.to_string());
                }
                if attempts == 1 {
                    tracing::info!(
                        frame = next,
                        attempt = attempts,
                        reason = %error,
                        scope = "this node",
                        until = "it publishes, else it executes in place",
                        "atomic GLOBAL finalization unavailable; retrying"
                    );
                } else {
                    tracing::debug!(
                        frame = next,
                        attempt = attempts,
                        reason = %error,
                        "atomic GLOBAL finalization unavailable; retrying"
                    );
                }
                if waiting {
                    return FinalizationStep::Retry(self.limits.retry);
                }
                FinalizationStep::Retry(
                    self.limits
                        .retry
                        .saturating_mul(1 << counted.saturating_sub(1).min(8)),
                )
            }
        }
    }

    fn reject(
        &self,
        next: u64,
        frame: GlobalFrame,
        error: quil_types::error::QuilError,
    ) -> FinalizationStep {
        tracing::error!(
            frame = next,
            %error,
            "finalized GLOBAL frame failed authentication; not publishing it"
        );
        let output = frame.header.map(|h| h.output).unwrap_or_default();
        self.lock().rejected.insert((next, output));
        self.finish(next, "rejected");
        FinalizationStep::Idle
    }

    /// `next` needs nothing more from the worker: forget it and end its
    /// episode, if it had one.
    fn finish(&self, next: u64, outcome: &'static str) {
        let mut state = self.lock();
        state.queued.remove(&next);
        let episode = state.episode.take();
        drop(state);
        if let Some(episode) = episode {
            episode.end(outcome);
        }
    }

    fn legacy(&self, next: u64, frame: &GlobalFrame, reason: &str) -> FinalizationStep {
        let step = self.write_canonical(next, frame);
        if matches!(step, FinalizationStep::Legacy) {
            self.note_legacy(next, reason, Instant::now());
        }
        step
    }

    /// Log that `next` goes through the legacy materializer at `now`, bounded
    /// by [`LegacyPublications`]: below a canonical clock written ahead by
    /// sync every frame does.
    pub(crate) fn note_legacy(&self, next: u64, reason: &str, now: Instant) {
        let mut state = self.lock();
        let (attempts, waited_ms) = match &state.episode {
            Some(episode) if episode.frame == next => (episode.attempts, episode.waited_ms()),
            _ => (0, 0),
        };
        let legacy = LegacyFrame {
            frame: next,
            attempts,
            waited_ms,
            reason,
        };
        state.legacy.note(legacy, now);
    }

    /// [`Self::legacy`] for a frame not attempted while execution catches up:
    /// expected for every such frame, counted by the catch-up progress line.
    fn legacy_quietly(&self, next: u64, frame: &GlobalFrame) -> FinalizationStep {
        let step = self.write_canonical(next, frame);
        if matches!(step, FinalizationStep::Legacy) {
            tracing::debug!(
                frame = next,
                "GLOBAL execution trails the head; finalized frame executes in place"
            );
        }
        step
    }

    fn write_canonical(&self, next: u64, frame: &GlobalFrame) -> FinalizationStep {
        self.note_recorded(frame);
        let write = || -> Result<()> {
            let txn = self.clock.new_transaction(false)?;
            self.clock.put_global_clock_frame(frame, txn.as_ref())?;
            txn.commit()
        };
        let written = write();
        self.note_retry(
            CANONICAL_WRITE,
            next,
            written.as_ref().err(),
            Instant::now(),
        );
        match written {
            Ok(()) => FinalizationStep::Legacy,
            Err(_) => FinalizationStep::Retry(self.limits.retry),
        }
    }

    /// Log the outcome of `duty` ([`CANONICAL_WRITE`], [`INGEST`]) for frame
    /// `next` at `now`, bounded per duty by
    /// [`crate::bounded_warn::note_retry_at`]: a store that refuses writes
    /// fails every retry, every [`GlobalFinalizationLimits::retry`].
    pub(crate) fn note_retry(
        &self,
        duty: &'static str,
        next: u64,
        error: Option<&quil_types::error::QuilError>,
        now: Instant,
    ) {
        crate::bounded_warn::note_retry_at(duty, next, error, now);
    }

    /// The frame at `next` when a certified frame above it finalizes it as an
    /// ancestor: the lowest certified frame above `next` (queued, else durable
    /// within the admission window), walked down to `next` through local
    /// candidates by parent selector. Returns `(frame, frames between, lowest
    /// first, descendant)`. The executor authenticates the whole chain.
    fn implied(&self, next: u64) -> Option<(GlobalFrame, Vec<GlobalFrame>, GlobalFrame)> {
        let queued = self
            .lock()
            .queued
            .range(next.checked_add(1)?..)
            .next()
            .map(|(_, frame)| frame.clone());
        let descendant = queued.or_else(|| {
            let upper = next.saturating_add(self.limits.max_ahead);
            let candidates = self
                .clock
                .range_global_clock_frame_candidates(next + 1, upper, 256)
                .ok()?;
            let rejected = self.lock().rejected.clone();
            candidates
                .into_iter()
                .filter(|frame| {
                    frame.header.as_ref().is_some_and(|h| {
                        h.frame_number > next
                            && !rejected.contains(&(h.frame_number, h.output.clone()))
                            && self.verifier.global_finalization_parent(h).is_some()
                    })
                })
                .min_by_key(|frame| frame.header.as_ref().map_or(u64::MAX, |h| h.frame_number))
        })?;
        let top = descendant.header.as_ref()?.frame_number;
        let mut chain = Vec::with_capacity((top - next) as usize);
        let mut child = descendant.clone();
        for number in (next..top).rev() {
            let selector = child.header.as_ref()?.parent_selector.clone();
            let parent = self
                .clock
                .get_global_clock_frame_candidate(number, &selector)
                .ok()?;
            if parent.header.as_ref()?.frame_number != number {
                return None;
            }
            chain.push(parent.clone());
            child = parent;
        }
        let frame = chain.pop()?;
        chain.reverse();
        Some((frame, chain, descendant))
    }

    /// Have proposals and votes wait for every frame through `descendant`, as
    /// for one queued here. After a restart only the candidate store holds it;
    /// unnoted, they executed `frame` without its application frames.
    ///
    /// The chain is authenticated first. The note never falls and rejecting
    /// `frame` does not reject `descendant`, so noting one whose chain is later
    /// rejected would hold every proposal and vote for ever. Once authentic,
    /// each frame through it publishes, atomically or by the legacy
    /// materializer, and the wait ends.
    fn note_implied(
        &self,
        frame: &GlobalFrame,
        chain: &[GlobalFrame],
        descendant: &GlobalFrame,
    ) -> Result<()> {
        let top = descendant.header.as_ref().map_or(0, |h| h.frame_number);
        if self.executor.finalized_frame() < top {
            self.executor.authenticate_for_legacy(
                frame,
                Some((chain, descendant)),
                &self.verifier,
            )?;
            self.executor.note_finalized(top);
        }
        Ok(())
    }

    /// A certified candidate the finalizer persisted before a restart or a
    /// queue eviction. Unfinalized (certificate-less) candidates are ignored.
    ///
    /// Queueing one notes it as finalized, and the note never falls: from the
    /// follow executed tip frame it is authenticated first, as in
    /// [`Self::note_implied`]. An error names a frame that is not authentic.
    #[allow(clippy::type_complexity)] // the refused frame and why
    fn load_durable(
        &self,
        next: u64,
    ) -> std::result::Result<Option<GlobalFrame>, (Box<GlobalFrame>, quil_types::error::QuilError)>
    {
        let Some(frame) = self.durable(next) else {
            return Ok(None);
        };
        if settles_when_published(next) && self.executor.finalized_frame() < next {
            if let Err(error) = self
                .executor
                .authenticate_for_legacy(&frame, None, &self.verifier)
            {
                return Err((Box::new(frame), error));
            }
        }
        self.offer(frame.clone());
        Ok(Some(frame))
    }

    /// The certified candidate at `next` in the durable store, unless it was
    /// rejected: its certificate is read, not the rest of it.
    fn durable(&self, next: u64) -> Option<GlobalFrame> {
        let candidates = match self
            .clock
            .range_global_clock_frame_candidates(next, next, 8)
        {
            Ok(candidates) => candidates,
            Err(error) => {
                tracing::debug!(frame = next, %error, "GLOBAL candidate scan failed");
                return None;
            }
        };
        let rejected = self.lock().rejected.clone();
        candidates.into_iter().find(|frame| {
            frame.header.as_ref().is_some_and(|h| {
                h.frame_number == next
                    && !rejected.contains(&(next, h.output.clone()))
                    && self.verifier.global_finalization_parent(h).is_some()
            })
        })
    }
}
