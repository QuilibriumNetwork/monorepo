//! What one GLOBAL turn cost, in at most one line per finalized frame.
//!
//! The line is logged once the frame executes here: always when it publishes
//! atomically, and from its canonical record when this process queued it or
//! wrote that record as a finalization. A record that sync or gossip wrote, or
//! that was there when the node started, has no line: nothing tells a late
//! finalization from history there. Lines from canonical records are bounded
//! ([`RecordLines`]), as a node catching up executes thousands; the GLOBAL
//! execution summary counts every frame.
//!
//! The stages of a turn run in different places: the proposer builds and
//! proves, the consensus reporter sees votes and certificates, the worker
//! executes and publishes. [`GlobalTurns`] holds what each saw of a view until
//! the frame is published, and [`TurnLine`] joins it with what the frame
//! itself tells. A field this node did not see is left out of the line, never
//! written as zero: a voter has no build time, and a node that restarted
//! during the view saw neither its votes nor their order.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use quil_types::proto::global::{message_request::Request, GlobalFrame};

/// Views held at most. A view whose frame never finalizes is dropped once a
/// later one publishes; this bounds a node that publishes nothing.
const MAX_VIEWS: usize = 256;

thread_local! {
    /// Time this thread spent proving frame headers since [`start_proofs`].
    static PROVING: Cell<Option<Duration>> = const { Cell::new(None) };
}

/// Forget the header proofs this thread made before.
pub(crate) fn start_proofs() {
    PROVING.set(None);
}

/// This thread proved a frame header in `took`. One proposal may prove
/// several times.
pub(crate) fn note_proof(took: Duration) {
    PROVING.set(Some(PROVING.get().unwrap_or_default() + took));
}

/// The header proofs this thread made since [`start_proofs`], if any.
pub(crate) fn take_proofs() -> Option<Duration> {
    PROVING.take()
}

fn ms(duration: Duration) -> u64 {
    duration.as_millis() as u64
}

/// What this node saw of one view.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Turn {
    /// The time this node took to propose, and the part of it that proved
    /// the header.
    proposed: Option<(Duration, Option<Duration>)>,
    /// This node was asked to vote on the view's proposal.
    voting: bool,
    /// When this node had proposed, or was first asked to vote.
    joined: Option<Instant>,
    first_vote: Option<Instant>,
    quorum: Option<Instant>,
    /// Length of the certified proposal's bytes as this node received them.
    bytes: Option<usize>,
}

impl Turn {
    /// First vote to quorum, from this node's own part in the view at the
    /// earliest. Votes are reported before their signature is checked, and for
    /// the next view too: a member voting early would otherwise stretch the
    /// span by as long as it likes. After a restart consensus reports a view's
    /// votes and certificate again from its journal, moments apart; only a
    /// node that took part in the view since it started knows the real span.
    fn quorum_ms(&self) -> Option<u64> {
        let start = self.first_vote?.max(self.joined?);
        self.quorum?.checked_duration_since(start).map(ms)
    }
}

/// The turns whose frames are not published yet, by view.
#[derive(Default)]
pub(crate) struct GlobalTurns(Mutex<BTreeMap<u64, Turn>>);

impl GlobalTurns {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<u64, Turn>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn note(&self, view: u64, note: impl FnOnce(&mut Turn)) {
        let mut turns = self.lock();
        note(turns.entry(view).or_default());
        if turns.len() > MAX_VIEWS {
            turns.pop_first();
        }
    }

    /// This node had proposed at `view` by `at`, in `took`, of which `proving`
    /// went to the header proof.
    pub(crate) fn proposed(
        &self,
        view: u64,
        took: Duration,
        proving: Option<Duration>,
        at: Instant,
    ) {
        self.note(view, |turn| {
            turn.proposed = Some((took, proving));
            turn.joined.get_or_insert(at);
        });
    }

    /// Consensus asked this node at `at` to vote at `view`; again after each
    /// deferral, of which the first counts.
    pub(crate) fn voting(&self, view: u64, at: Instant) {
        self.note(view, |turn| {
            turn.voting = true;
            turn.joined.get_or_insert(at);
        });
    }

    /// A vote for `view`'s proposal arrived at `at`, or with `quorum` its
    /// certificate. The first of each counts.
    pub(crate) fn votes(&self, view: u64, quorum: bool, at: Instant) {
        self.note(view, |turn| {
            let seen = if quorum {
                &mut turn.quorum
            } else {
                &mut turn.first_vote
            };
            seen.get_or_insert(at);
        });
    }

    /// The certified proposal of `view` is `bytes` long.
    pub(crate) fn certified(&self, view: u64, bytes: usize) {
        self.note(view, |turn| turn.bytes = Some(bytes));
    }

    /// What this node saw of `view`, whose frame is published: it and every
    /// earlier view are forgotten.
    pub(crate) fn take(&self, view: u64) -> Turn {
        let mut turns = self.lock();
        let turn = turns.remove(&view).unwrap_or_default();
        turns.retain(|held, _| *held > view);
        turn
    }
}

/// Turn lines from canonical records in one [`RECORD_INTERVAL`]: a node at the
/// head executes about 60 frames in it, so a catch-up logs no more than that.
pub(crate) const MAX_RECORD_LINES: u32 = 64;
pub(crate) const RECORD_INTERVAL: Duration = Duration::from_secs(600);

/// Bounds the turn lines of frames executed from their canonical record.
#[derive(Default)]
pub(crate) struct RecordLines {
    /// When the current interval began, and its lines so far.
    interval: Option<(Instant, u32)>,
}

impl RecordLines {
    /// Whether one more line may be logged at `now`; true counts it.
    pub(crate) fn admit(&mut self, now: Instant) -> bool {
        let (began, lines) = self.interval.get_or_insert((now, 0));
        if now.saturating_duration_since(*began) >= RECORD_INTERVAL {
            (*began, *lines) = (now, 0);
        }
        let admitted = *lines < MAX_RECORD_LINES;
        *lines += u32::from(admitted);
        admitted
    }
}

/// What an atomic publication cost, as its own clock measured it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PublicationTimes {
    pub(crate) execute_ms: Option<u64>,
    /// Preparing the snapshot and committing it.
    pub(crate) publish_ms: Option<u64>,
    /// The rewards step of the execution, over all shard headers.
    pub(crate) reward_ms: Option<u64>,
}

/// The worker's part of a line; all absent for a frame executed in place.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Publication {
    pub(crate) processed: Option<usize>,
    pub(crate) skipped: Option<usize>,
    pub(crate) times: PublicationTimes,
}

impl From<&crate::frame_materializer::TentativeFrameResult> for Publication {
    fn from(result: &crate::frame_materializer::TentativeFrameResult) -> Self {
        Self {
            processed: Some(result.processed),
            skipped: Some(result.skipped),
            times: result.times,
        }
    }
}

/// One finalized frame's line.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TurnLine {
    frame: u64,
    view: u64,
    /// "leader", or "voter" for a node asked to vote, one that declined or
    /// deferred included; absent when this node was neither, or restarted
    /// since.
    role: Option<&'static str>,
    headers: usize,
    bytes: Option<usize>,
    storage_proofs: usize,
    storage_proof_bytes: usize,
    shield_batches: usize,
    processed: Option<usize>,
    skipped: Option<usize>,
    /// Proposing, without the header proof.
    build_ms: Option<u64>,
    vdf_ms: Option<u64>,
    quorum_ms: Option<u64>,
    execute_ms: Option<u64>,
    reward_ms: Option<u64>,
    publish_ms: Option<u64>,
}

impl TurnLine {
    /// The line of `frame` on the node whose prover address is `local`.
    pub(crate) fn of(
        frame: &GlobalFrame,
        turn: Turn,
        local: &[u8],
        publication: Publication,
    ) -> Option<Self> {
        let header = frame.header.as_ref()?;
        let led = turn.proposed.is_some() || (!local.is_empty() && header.prover == local);
        let mut line = Self {
            frame: header.frame_number,
            view: header.rank,
            role: match (led, turn.voting) {
                (true, _) => Some("leader"),
                (false, true) => Some("voter"),
                (false, false) => None,
            },
            headers: 0,
            bytes: turn.bytes,
            storage_proofs: 0,
            storage_proof_bytes: 0,
            shield_batches: 0,
            processed: publication.processed,
            skipped: publication.skipped,
            build_ms: turn
                .proposed
                .map(|(took, proving)| ms(took.saturating_sub(proving.unwrap_or_default()))),
            vdf_ms: turn.proposed.and_then(|(_, proving)| proving).map(ms),
            quorum_ms: turn.quorum_ms(),
            execute_ms: publication.times.execute_ms,
            reward_ms: publication.times.reward_ms,
            publish_ms: publication.times.publish_ms,
        };
        for request in frame.requests.iter().flat_map(|bundle| &bundle.requests) {
            match &request.request {
                Some(Request::Shard(_)) => line.headers += 1,
                Some(Request::StorageEpochProof(proof)) => {
                    line.storage_proofs += 1;
                    line.storage_proof_bytes += proof.len();
                }
                Some(Request::TokenOperation(operation))
                    if quil_execution::token_intrinsic::wire::is_shield_batch(
                        &operation.canonical_bytes,
                    ) =>
                {
                    line.shield_batches += 1;
                }
                _ => {}
            }
        }
        Some(line)
    }

    /// Log the line under `what`. An absent field is not written.
    pub(crate) fn log(&self, what: &'static str) {
        tracing::info!(
            frame = self.frame,
            view = self.view,
            role = self.role,
            headers = self.headers,
            bytes = self.bytes,
            storage_proofs = self.storage_proofs,
            storage_proof_bytes = self.storage_proof_bytes,
            shield_batches = self.shield_batches,
            processed = self.processed,
            skipped = self.skipped,
            build_ms = self.build_ms,
            vdf_ms = self.vdf_ms,
            quorum_ms = self.quorum_ms,
            execute_ms = self.execute_ms,
            reward_ms = self.reward_ms,
            publish_ms = self.publish_ms,
            "{what}"
        );
    }
}

#[cfg(test)]
#[path = "global_turn_tests.rs"]
mod tests;
