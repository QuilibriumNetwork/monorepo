//! A worker's prewarm of the proofs its replay will wait on: a joiner's of its
//! predecessor session's, a seated member's catching up of its own.
//!
//! A worker that joins a shard's committee installs an archive checkpoint and
//! starts its session only once it replayed the predecessor session's frames
//! past it. Replaying a frame carrying a confidential operation waits for the
//! operation's proof verdict (`defer_for_proof_verification`). A joiner that
//! never received the submission verified it only then: 179 s for one bundle,
//! during which a 3-member committee needing every vote produced nothing
//! (release-candidate devnet, 2026-11-21). The joiner's seat shows when the
//! predecessor session closes and its successor counts the worker
//! ([`SessionWait::Seal`]), minutes before that successor starts. From then
//! this worker fetches the predecessor's frames past its cursor from an
//! archive and queues their confidential submissions on the admission queue's
//! seat lane, verified as the replay executes them (at each frame's GLOBAL
//! anchor), so the replay finds their verdicts cached. A joiner whose recovery
//! first installs a checkpoint fetches nothing until then: the frames before it
//! are never replayed, and would spend the prewarm's bound
//! (`awaits_checkpoint`). An install that wait did not foresee (the shard's
//! first frame does not apply to the worker's state, frames held for a data
//! import past their bound) moves the cursor past what was fetched: the
//! prewarm restarts there, its frame and byte bounds whole
//! (`restart_prewarm_past_install`).
//!
//! A seated member catching up mid-session waits the same way: its archive
//! recovery replays one frame at a time, each queueing only its own proofs
//! when reached, and verdicts live in memory, so a restarted member verifies
//! every confidential frame of its session again, one after another. Once
//! its archive recovery's frame waits for proofs ([`ProofWait::recovering`]),
//! the same prewarm runs past that frame ([`Cause::CatchUp`]); it ends once
//! the cursor passed every frame it fetched with no frame waiting, at an
//! install past them, or past [`MAX_LIFETIME`]; one runs per waiting frame,
//! so the next wait past an install begins another. A member that waits only
//! on the frame consensus just finalized fetches nothing: the archive has no
//! later frame to give.
//!
//! Bounds: the seat lane runs behind the submissions this node's frames wait
//! on and its vote-time warm-ups and never pushes either out
//! ([`crate::admission_verify`]). One fetch at a time per worker, at most
//! [`BATCH_FRAMES`] frames, one every [`RETRY`] while the prewarm runs; at most
//! [`MAX_FRAMES`] frames and [`MAX_BYTES`] per prewarm, a seat's counted anew
//! from an install that passes them. A fetch stops at the
//! first submission the seat lane has no room for, keeping none, and the next
//! resumes at its frame: a prewarm holds at most the frame it reads, and
//! what it queued counts against the queue's own bounds. The fetched frames are
//! not authenticated: a verdict is a pure function of the bytes, so a lying
//! archive costs only bounded verification time, and the replay authenticates
//! what it executes. A seat prewarm ends when the session starts, when the
//! seat goes or past [`MAX_LIFETIME`]; its queued submissions are then
//! dropped. It logs its start, one line per fetch, an overrun past
//! [`OVERRUN`] and its end.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};

use super::{AppConsensusEngine, DeliveryFrameSource, ProofWait, SessionWait, StartContext};
use crate::admission_verify::{self, AdmissionQueue, SeatOffer, SeatRun};

/// Frames one fetch reads at most.
pub(super) const BATCH_FRAMES: u64 = 64;
/// Frames, and their encoded bytes, one seat's prewarm reads at most.
pub(super) const MAX_FRAMES: u64 = 512;
pub(super) const MAX_BYTES: usize = 64 << 20;
/// Between fetches while the seat waits: the predecessor's last frames are
/// produced until it seals.
pub(super) const RETRY: Duration = Duration::from_secs(30);
/// A prewarm still running this long after it started warns once: a
/// successor session starts within minutes of its seat showing.
pub(super) const OVERRUN: Duration = Duration::from_secs(300);
/// A prewarm ends this long after it started, whatever the start says, as
/// its queued submissions expire.
pub(super) const MAX_LIFETIME: Duration = admission_verify::SEAT_PREWARM_TTL;

/// What a prewarm fetched and offered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Fetched {
    /// Frames fetched, and their encoded bytes.
    pub(super) frames: u64,
    pub(super) bytes: usize,
    /// Confidential submissions offered and their operations, and those
    /// queued (the others were queued or verifying already, or refused).
    pub(super) submissions: usize,
    pub(super) operations: usize,
    pub(super) queued: usize,
    /// The last fetch stopped at a submission the seat lane had no room
    /// for: the next starts at its frame.
    pub(super) lane_full: bool,
}

impl Fetched {
    fn add(&mut self, other: Fetched) {
        self.frames += other.frames;
        self.bytes += other.bytes;
        self.submissions += other.submissions;
        self.operations += other.operations;
        self.queued += other.queued;
        self.lane_full = other.lane_full;
    }
}

/// Where a start attempt leaves the seat prewarm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SeatPhase {
    /// The closing session `generation`'s successor counts this worker:
    /// prewarm.
    Seat { generation: Option<u64> },
    /// The start was refused for something other than a missing seat (the
    /// worker is seated and waits for its replay of the predecessor, or the
    /// refusal came before seating was known): a running prewarm goes on.
    Waiting,
    /// A running prewarm ends, for this reason.
    End(&'static str),
}

/// Where a start attempt that `started` its session, or was refused with
/// what it learned in `context`, leaves the seat prewarm.
pub(super) fn seat_phase(started: bool, context: &StartContext) -> SeatPhase {
    if started {
        return SeatPhase::End("its session started");
    }
    match context.not_seated.as_ref() {
        None => SeatPhase::Waiting,
        Some(not_seated) => match not_seated.awaits_seat() {
            Some(SessionWait::Seal { seats: true, .. }) => SeatPhase::Seat {
                generation: context.generation,
            },
            _ => SeatPhase::End("its seat went: no closing session's successor counts this worker"),
        },
    }
}

/// Why a prewarm runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cause {
    /// The closing session's successor seats this worker, which will replay
    /// the predecessor's frames.
    Seat,
    /// This worker's archive recovery waits for a frame's proofs, and will
    /// replay the frames past it.
    CatchUp,
}

impl Cause {
    fn as_str(self) -> &'static str {
        match self {
            Cause::Seat => "seat",
            Cause::CatchUp => "catch-up",
        }
    }
}

/// A running prewarm, ended when dropped.
pub(super) struct Run {
    cause: Cause,
    generation: Option<u64>,
    /// Its run on the queue's seat lane: ended, nothing it offers queues.
    seat: SeatRun,
    started: Instant,
    queue: Arc<AdmissionQueue>,
    /// The next frame to fetch.
    next: u64,
    /// The frame past the last one the latest fetch was asked for, or, once
    /// a step took up where that fetch ended, `next`.
    asked_to: u64,
    asked: Option<Instant>,
    fetch: Option<tokio::task::JoinHandle<()>>,
    progress: Arc<Mutex<Progress>>,
    overran: bool,
}

#[derive(Default)]
struct Progress {
    totals: Fetched,
    /// Set by a fetch as it ends: where the next starts.
    resume: Option<u64>,
}

impl Drop for Run {
    fn drop(&mut self) {
        if let Some(fetch) = self.fetch.take() {
            fetch.abort();
        }
        self.queue.end_seat_prewarm(&self.seat);
    }
}

/// This worker's prewarm, seat or catch-up, if one runs.
#[derive(Default)]
pub(super) struct SeatPrewarm {
    run: Option<Run>,
    /// The frame the last catch-up prewarm began waiting on: one prewarm
    /// per waiting frame, so a wait that outlasts the prewarm's bound reads
    /// its frames from the archive once.
    caught_up_from: Option<u64>,
}

impl SeatPrewarm {
    /// Whether a prewarm runs.
    pub(super) fn running(&self) -> bool {
        self.run.is_some()
    }

    /// Why the running prewarm runs.
    #[cfg(test)]
    pub(super) fn cause(&self) -> Option<Cause> {
        self.run.as_ref().map(|run| run.cause)
    }

    /// What the running prewarm fetched and offered so far.
    #[cfg(test)]
    pub(super) fn fetched(&self) -> Option<Fetched> {
        self.run.as_ref().map(|run| {
            run.progress
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .totals
        })
    }

    /// Wait for the running prewarm's fetch to end.
    #[cfg(test)]
    pub(super) async fn settle(&mut self) {
        if let Some(fetch) = self.run.as_mut().and_then(|run| run.fetch.take()) {
            let _ = fetch.await;
        }
    }
}

/// One fetch: frames `from..from + count` of `filter` from the archive,
/// stopping at the first it lacks, past `budget` bytes or at the first
/// submission the seat lane has no room for, their confidential submissions
/// offered to `queue`'s seat lane.
struct Fetch {
    cause: Cause,
    source: DeliveryFrameSource,
    queue: Arc<AdmissionQueue>,
    exec: Arc<quil_execution::ExecutionEngineManager>,
    application: Vec<u8>,
    filter: Vec<u8>,
    seat: SeatRun,
    core_id: u32,
    from: u64,
    count: u64,
    budget: usize,
    progress: Arc<Mutex<Progress>>,
}

impl Fetch {
    fn offer(
        &self,
        canonical: &[u8],
        anchor: Option<u64>,
        frame: u64,
    ) -> Option<(SeatOffer, usize)> {
        admission_verify::offer_seat_submission(
            &self.queue,
            &self.exec,
            &self.application,
            canonical,
            anchor,
            &self.seat,
            frame,
        )
    }

    async fn run(self) {
        let began = Instant::now();
        let mut batch = Fetched::default();
        let mut next = self.from;
        let mut tip = false;
        'frames: for number in self.from..self.from.saturating_add(self.count) {
            let fetched = (self.source)(self.filter.clone(), number).await;
            let Some(frame) = fetched.filter(|frame| {
                frame.header.as_ref().map(|header| header.frame_number) == Some(number)
            }) else {
                tip = true;
                break;
            };
            batch.frames += 1;
            batch.bytes += prost::Message::encoded_len(&frame);
            next = number + 1;
            let anchor = crate::archive_preverify::frame_anchor(&frame);
            for bundle in &frame.requests {
                let Ok(canonical) = crate::consensus_wire::app_bundle_to_canonical_bytes(bundle)
                else {
                    continue;
                };
                let Some((offer, operations)) = self.offer(&canonical, anchor, number) else {
                    continue;
                };
                batch.submissions += 1;
                batch.operations += operations;
                match offer {
                    SeatOffer::Queued => batch.queued += 1,
                    SeatOffer::Full => {
                        // The replay needs the earliest first: stop here,
                        // keeping nothing, and resume at this frame.
                        batch.lane_full = true;
                        next = number;
                        break 'frames;
                    }
                    SeatOffer::Pending | SeatOffer::Refused => {}
                }
            }
            if batch.bytes >= self.budget {
                break;
            }
        }
        info!(
            core_id = self.core_id,
            filter = %hex::encode(&self.filter),
            prewarm = self.cause.as_str(),
            from = self.from,
            next,
            frames = batch.frames,
            bytes = batch.bytes,
            submissions = batch.submissions,
            operations = batch.operations,
            queued = batch.queued,
            lane_full = batch.lane_full,
            archive_tip = tip,
            fetch_ms = began.elapsed().as_millis() as u64,
            scope = "this worker",
            "proof prewarm fetched frames past this worker's cursor from an archive and queued their \
             confidential submissions' proofs for verification before this worker's replay of them; \
             prewarm: seat (its successor session seats it) or catch-up (its archive recovery waits \
             for proofs); lane_full: the seat lane had no room, the next fetch resumes at frame next; \
             archive_tip: the archive has no later frame yet"
        );
        let mut progress = self.progress.lock().unwrap_or_else(|p| p.into_inner());
        progress.totals.add(batch);
        progress.resume = Some(next);
    }
}

impl AppConsensusEngine {
    /// After a start attempt that `started` its session or was refused:
    /// begin the seat prewarm when the closing session's successor counts
    /// this worker, fetch the next frames while it waits, and end it when
    /// the session started, the seat went or the prewarm outlasted its
    /// bound. Submissions go to `queue`'s seat lane. A catch-up prewarm is
    /// left to [`Self::step_catch_up_prewarm`] unless a seat replaces it.
    pub(super) fn step_seat_prewarm(
        &mut self,
        started: bool,
        queue: &Arc<AdmissionQueue>,
        now: Instant,
    ) {
        let seat_run = |prewarm: &SeatPrewarm| {
            prewarm
                .run
                .as_ref()
                .is_some_and(|run| run.cause == Cause::Seat)
        };
        match seat_phase(started, &self.start_context) {
            SeatPhase::End(reason) => {
                if seat_run(&self.seat_prewarm) {
                    self.end_seat_prewarm(reason, now);
                }
                return;
            }
            SeatPhase::Seat { generation } => {
                if self
                    .seat_prewarm
                    .run
                    .as_ref()
                    .is_some_and(|run| run.cause == Cause::CatchUp || run.generation != generation)
                {
                    self.end_seat_prewarm("a later session's successor seats this worker", now);
                }
                if !self.seat_prewarm.running() {
                    self.begin_prewarm(
                        Cause::Seat,
                        generation,
                        self.last_materialized_frame,
                        queue,
                        now,
                    );
                }
            }
            SeatPhase::Waiting => {}
        }
        if !seat_run(&self.seat_prewarm) {
            return;
        }
        let Some(run) = self.seat_prewarm.run.as_mut() else {
            return;
        };
        let elapsed = now.saturating_duration_since(run.started);
        if elapsed >= MAX_LIFETIME {
            self.end_seat_prewarm("it outlasted its bound", now);
            return;
        }
        if elapsed >= OVERRUN && !run.overran {
            run.overran = true;
            let totals = run
                .progress
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .totals;
            warn!(
                core_id = self.core_id,
                filter = %hex::encode(&self.filter),
                generation = ?run.generation,
                elapsed_secs = elapsed.as_secs(),
                frames = totals.frames,
                submissions = totals.submissions,
                queued = totals.queued,
                scope = "this worker",
                action = "the prewarm goes on until the session starts or the seat goes; the start refusal \
                          lines say what holds the session",
                "seat prewarm overran: this worker's successor session has not started this long after its \
                 seat showed"
            );
        }
        if self.awaits_checkpoint() {
            return;
        }
        self.ask_seat_frames(now);
    }

    /// Whether this worker's archive recovery installs a checkpoint before it
    /// replays anything (`recover_shard_from_latest`): it has materialized no
    /// frame, and its store holds none of the shard's or only a genesis whose
    /// state it lacks ([`Self::holds_no_shard_state`]). The frames up to that
    /// checkpoint are never replayed; the install moves the cursor to it.
    fn awaits_checkpoint(&self) -> bool {
        self.last_materialized_frame == 0
            && (matches!(
                self.clock_store
                    .get_latest_shard_clock_frame_number(&self.filter),
                Ok(None)
            ) || self.holds_no_shard_state())
    }

    /// An install moved the cursor to `installed`. When that passes every
    /// frame the running prewarm fetched, and every frame a fetch still
    /// running was asked for, the replay reaches none of them. A seat
    /// prewarm then drops their queued submissions and fetches from past
    /// `installed` at the next step, with the frame and byte bounds whole;
    /// it keeps its start, so its lifetime stays bounded. A catch-up prewarm
    /// ends: the frame it ran for is passed, and the next its recovery waits
    /// on begins another. An install among the frames of a running fetch
    /// leaves the prewarm as it is: the replay reaches the later ones. A
    /// replay that passes the fetched frames restarts nothing: it used them.
    pub(super) fn restart_prewarm_past_install(&mut self, installed: u64) {
        let Some(run) = self.seat_prewarm.run.as_mut() else {
            return;
        };
        let (totals, next) = {
            let progress = run.progress.lock().unwrap_or_else(|p| p.into_inner());
            (progress.totals, progress.resume.unwrap_or(run.asked_to))
        };
        if run.asked.is_none() || installed.saturating_add(1) < next {
            return;
        }
        if run.cause == Cause::CatchUp {
            self.end_seat_prewarm(
                "an installed checkpoint passed every frame it fetched",
                Instant::now(),
            );
            return;
        }
        if let Some(fetch) = run.fetch.take() {
            fetch.abort();
        }
        let dropped = run.queue.end_seat_prewarm(&run.seat);
        run.seat = run.queue.begin_seat_prewarm(&self.filter);
        run.next = installed.saturating_add(1);
        run.asked = None;
        // A fetch still ending counts in the progress it was given.
        run.progress = Arc::default();
        info!(
            core_id = self.core_id,
            filter = %hex::encode(&self.filter),
            prewarm = run.cause.as_str(),
            generation = ?run.generation,
            installed,
            fetched_before = next,
            frames = totals.frames,
            bytes = totals.bytes,
            submissions = totals.submissions,
            queued = totals.queued,
            dropped,
            scope = "this worker",
            "proof prewarm restarted past an installed checkpoint: this worker's replay never reaches the \
             frames it fetched, all below frame fetched_before; it fetches the frames past the checkpoint \
             next, its frame and byte bounds counted anew; dropped: submissions of the earlier frames \
             still queued"
        );
    }

    /// After the follower materializer ran: begin a catch-up prewarm of the
    /// frames past the one this worker's archive recovery waits on for
    /// proofs, fetch the next frames while it runs, and end it once the
    /// cursor passed every frame it fetched with no frame waiting, or past
    /// its bound; one per waiting frame. A seat prewarm runs on its own
    /// steps. Submissions go to `queue`'s seat lane.
    pub(super) fn step_catch_up_prewarm(&mut self, queue: &Arc<AdmissionQueue>, now: Instant) {
        let cursor = self.last_materialized_frame;
        // A wait an archive recovery found: frames past it are committed
        // and an archive serves them. One on the frame consensus just
        // finalized has none past it yet.
        let waits = self
            .proof_wait
            .filter(|wait| wait.frame == cursor + 1)
            .filter(ProofWait::recovering);
        match self.seat_prewarm.run.as_ref().map(|run| run.cause) {
            Some(Cause::Seat) => return,
            Some(Cause::CatchUp) => {}
            None => {
                let Some(wait) =
                    waits.filter(|wait| self.seat_prewarm.caught_up_from != Some(wait.frame))
                else {
                    return;
                };
                self.seat_prewarm.caught_up_from = Some(wait.frame);
                self.begin_prewarm(
                    Cause::CatchUp,
                    self.start_context.generation,
                    wait.frame,
                    queue,
                    now,
                );
            }
        }
        let Some(run) = self.seat_prewarm.run.as_ref() else {
            return;
        };
        if now.saturating_duration_since(run.started) >= MAX_LIFETIME {
            self.end_seat_prewarm("it outlasted its bound", now);
            return;
        }
        let fetching = run.fetch.as_ref().is_some_and(|fetch| !fetch.is_finished());
        let next = run
            .progress
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .resume
            .unwrap_or(run.next);
        if waits.is_none() && !fetching && cursor + 1 >= next {
            self.end_seat_prewarm(
                "it caught up: the cursor passed every frame it fetched and no frame waits for proofs",
                now,
            );
            return;
        }
        self.ask_seat_frames(now);
    }

    /// Begin a prewarm for `cause` of the frames past `cursor`.
    fn begin_prewarm(
        &mut self,
        cause: Cause,
        generation: Option<u64>,
        cursor: u64,
        queue: &Arc<AdmissionQueue>,
        now: Instant,
    ) {
        if self.execution_engine.is_none() || self.delivery_frame_source.is_none() {
            debug!(
                core_id = self.core_id,
                filter = %hex::encode(&self.filter),
                prewarm = cause.as_str(),
                "proof prewarm skipped: no execution engine or archive frame source"
            );
            return;
        }
        match cause {
            Cause::Seat => info!(
                core_id = self.core_id,
                filter = %hex::encode(&self.filter),
                generation = ?generation,
                cursor,
                awaits_checkpoint = self.awaits_checkpoint(),
                scope = "this worker",
                "seat prewarm started: the closing session's successor counts this worker; it verifies the \
                 confidential proofs of the predecessor's frames past its cursor before its replay of them \
                 asks, behind this node's own frames and warm-ups; awaits_checkpoint: it fetches nothing \
                 until its archive recovery installs the shard's checkpoint"
            ),
            Cause::CatchUp => info!(
                core_id = self.core_id,
                filter = %hex::encode(&self.filter),
                generation = ?generation,
                waiting_frame = cursor,
                scope = "this worker",
                "catch-up prewarm started: this worker's archive recovery waits for a frame's proofs; it \
                 verifies the confidential proofs of the frames past that one before its replay of them \
                 asks, behind this node's own frames and warm-ups"
            ),
        }
        self.seat_prewarm.run = Some(Run {
            cause,
            generation,
            seat: queue.begin_seat_prewarm(&self.filter),
            started: now,
            queue: queue.clone(),
            next: cursor + 1,
            asked_to: cursor + 1,
            asked: None,
            fetch: None,
            progress: Arc::default(),
            overran: false,
        });
    }

    /// Start the next fetch, once the last ended and [`RETRY`] passed, while
    /// the prewarm's bounds leave room.
    fn ask_seat_frames(&mut self, now: Instant) {
        let cursor = self.last_materialized_frame;
        let (Some(exec), Some(source)) = (
            self.execution_engine.clone(),
            self.delivery_frame_source.clone(),
        ) else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let application = self.app_address[..self.app_address.len().min(32)].to_vec();
        let (filter, core_id) = (self.filter.clone(), self.core_id);
        let Some(run) = self.seat_prewarm.run.as_mut() else {
            return;
        };
        if run.fetch.as_ref().is_some_and(|fetch| !fetch.is_finished()) {
            return;
        }
        run.fetch = None;
        let totals = {
            let mut progress = run.progress.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(resume) = progress.resume.take() {
                run.next = resume;
                run.asked_to = resume;
            }
            progress.totals
        };
        if totals.frames >= MAX_FRAMES || totals.bytes >= MAX_BYTES {
            return;
        }
        if run
            .asked
            .is_some_and(|asked| now.saturating_duration_since(asked) < RETRY)
        {
            return;
        }
        run.asked = Some(now);
        let from = run.next.max(cursor + 1);
        let count = BATCH_FRAMES.min(MAX_FRAMES - totals.frames);
        run.asked_to = from.saturating_add(count);
        let fetch = Fetch {
            cause: run.cause,
            source,
            queue: run.queue.clone(),
            exec,
            application,
            filter,
            seat: run.seat.clone(),
            core_id,
            from,
            count,
            budget: MAX_BYTES - totals.bytes,
            progress: run.progress.clone(),
        };
        run.fetch = Some(runtime.spawn(fetch.run()));
    }

    /// End the running prewarm for `reason`, dropping its queued
    /// submissions.
    fn end_seat_prewarm(&mut self, reason: &'static str, now: Instant) {
        let Some(mut run) = self.seat_prewarm.run.take() else {
            return;
        };
        if let Some(fetch) = run.fetch.take() {
            fetch.abort();
        }
        let dropped = run.queue.end_seat_prewarm(&run.seat);
        let totals = run
            .progress
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .totals;
        info!(
            core_id = self.core_id,
            filter = %hex::encode(&self.filter),
            prewarm = run.cause.as_str(),
            generation = ?run.generation,
            reason,
            elapsed_secs = now.saturating_duration_since(run.started).as_secs(),
            frames = totals.frames,
            bytes = totals.bytes,
            submissions = totals.submissions,
            operations = totals.operations,
            queued = totals.queued,
            dropped,
            cursor = self.last_materialized_frame,
            scope = "this worker",
            "proof prewarm ended; dropped: its submissions still queued, which the replay verifies \
             as it needs them"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::NotSeated;
    use super::*;
    use quil_types::consensus::EffectiveStatus;

    fn context(
        allocations: Vec<EffectiveStatus>,
        session_wait: Option<SessionWait>,
    ) -> StartContext {
        StartContext {
            generation: Some(2),
            members: Some(3),
            not_seated: Some(NotSeated {
                allocations,
                global_frame: 900,
                release: None,
                join_wait: None,
                session_wait,
            }),
            ..StartContext::default()
        }
    }

    /// Only a seat the closing session's successor gives this worker starts
    /// a prewarm: an active allocation waiting for the next epoch's pass, a
    /// successor that leaves the worker out, or a joining allocation reads
    /// a seat that went, and a seated worker refused for anything else, or
    /// a refusal before seating was known, keeps a running prewarm without
    /// starting one.
    #[test]
    fn only_a_seat_in_the_closing_sessions_successor_starts_a_prewarm() {
        let seal = |seats| {
            Some(SessionWait::Seal {
                fence_frame: 960,
                seats,
            })
        };
        let active = vec![EffectiveStatus::Active];
        assert_eq!(
            seat_phase(false, &context(active.clone(), seal(true))),
            SeatPhase::Seat {
                generation: Some(2)
            },
            "a successor seating this worker"
        );
        for (what, context) in [
            (
                "a successor leaving the worker out",
                context(active.clone(), seal(false)),
            ),
            (
                "the next epoch's pass",
                context(active.clone(), Some(SessionWait::Boundary { frame: 960 })),
            ),
            (
                "a joining allocation",
                context(vec![EffectiveStatus::Joining], seal(true)),
            ),
            ("no allocation", context(Vec::new(), seal(true))),
        ] {
            assert!(
                matches!(seat_phase(false, &context), SeatPhase::End(_)),
                "TAG-PREWARMED-UNSEATED: {what} starts or keeps a seat prewarm"
            );
        }
        assert_eq!(
            seat_phase(false, &StartContext::default()),
            SeatPhase::Waiting
        );
        assert!(matches!(
            seat_phase(true, &context(active, seal(true))),
            SeatPhase::End("its session started")
        ));
    }

    /// Prewarms of several workers on a node whose seat lane is full: each
    /// fetch stops at the first submission the lane has no room for,
    /// keeping none of what it read, and resumes at that frame. Kept for
    /// later offers instead, a prewarm's submissions took up to 64 MiB,
    /// times the workers prewarming at once.
    #[tokio::test]
    async fn prewarms_on_a_full_seat_lane_stop_there_and_keep_nothing() {
        use super::super::shield_hold_tests::{
            formed_batch_shield_with, half, rig, Proofs, REFUTED_PROOF,
        };
        use quil_execution::manager::PreverifyCounts;
        use quil_execution::token_intrinsic::global_commit;
        use quil_lattice_ct::confidential::relation::membership::IDENTITY_BYTES;
        use quil_types::proto::global::{
            message_request::Request, AppShardFrame, FrameHeader, MessageBundle, MessageRequest,
        };
        const FROM: u64 = 211;
        const LAST: u64 = 242;
        let rig = rig(half(false), Proofs::Refuting);
        let exec = rig.engine.execution_engine.clone().unwrap();
        let shield = formed_batch_shield_with(&rig, [0xff; IDENTITY_BYTES], REFUTED_PROOF);
        let canonical_len = shield.len();
        let bundle = MessageBundle {
            requests: vec![MessageRequest {
                timestamp: 0,
                request: Some(Request::TokenOperation(
                    quil_types::proto::token::TokenOperation {
                        canonical_bytes: shield,
                    },
                )),
            }],
            timestamp: 1,
        };
        // Every frame past the cursor carries a confidential submission.
        let source: DeliveryFrameSource = Arc::new(move |asked: Vec<u8>, number: u64| {
            let frame = (FROM..=LAST).contains(&number).then(|| AppShardFrame {
                header: Some(FrameHeader {
                    address: asked,
                    frame_number: number,
                    global_frame_number: 999,
                    ..Default::default()
                }),
                requests: vec![bundle.clone()],
                ..Default::default()
            });
            Box::pin(async move { frame })
        });
        let queue = AdmissionQueue::new(256, 64 << 20, false);
        let other = queue.begin_seat_prewarm(b"other worker");
        for n in 0..admission_verify::MAX_SEAT_PREWARMS {
            let job: admission_verify::AdmissionJob = Arc::new(PreverifyCounts::default);
            assert_eq!(
                queue.offer_seat([n as u8; 32], 10, 1, job, &other, 1),
                SeatOffer::Queued
            );
        }
        let application = rig.engine.app_address[..32].to_vec();
        let filters = [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()];
        let prewarms = filters.len();
        let [one, two, three] = filters.map(|filter| Fetch {
            cause: Cause::Seat,
            source: source.clone(),
            queue: queue.clone(),
            exec: exec.clone(),
            application: application.clone(),
            seat: queue.begin_seat_prewarm(&filter),
            filter,
            core_id: 1,
            from: FROM,
            count: BATCH_FRAMES,
            budget: MAX_BYTES,
            progress: Arc::default(),
        });
        let progress = [&one, &two, &three].map(|fetch| fetch.progress.clone());
        global_commit::set_canonical_owner_frame_for_thread(Some(1_000));
        global_commit::set_batch_shield_frame_for_thread(Some(0));
        tokio::join!(one.run(), two.run(), three.run());
        global_commit::set_canonical_owner_frame_for_thread(None);
        global_commit::set_batch_shield_frame_for_thread(None);
        let ends: Vec<(Fetched, Option<u64>)> = progress
            .iter()
            .map(|progress| {
                let progress = progress.lock().unwrap();
                (progress.totals, progress.resume)
            })
            .collect();
        let kept: usize = ends
            .iter()
            .map(|(totals, _)| totals.submissions - totals.queued)
            .sum();
        assert!(
            kept <= prewarms,
            "TAG-HELD-UNBOUNDED: {prewarms} prewarms on a full seat lane kept {kept} submissions \
             ({} bytes) for later offers ({ends:?})",
            kept.saturating_sub(prewarms) * canonical_len
        );
        for (totals, resume) in &ends {
            assert_eq!(
                (totals.frames, totals.lane_full, *resume),
                (1, true, Some(FROM)),
                "TAG-HELD-UNBOUNDED: a fetch read on past the first frame the seat lane had no \
                 room for, or resumes elsewhere"
            );
        }
        assert_eq!(
            queue.end_seat_prewarm(&other),
            admission_verify::MAX_SEAT_PREWARMS
        );
    }
}
