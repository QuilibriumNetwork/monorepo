//! App-engine runtime for globally authorized committee sessions.
//!
//! Everything here reads COMMITTED state: the GLOBAL authorization records and
//! cursor from one snapshot, and the shard's phase roots, cursor and outgoing
//! history from another. Read failures are errors, never an empty checkpoint,
//! so a member that cannot establish its parent abstains instead of voting.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use quil_cw_consensus::adapters::ProposalContext;
use quil_cw_consensus::handoff::automaton::{
    execution_wait, AuthorizedParent, BehindProbe, CheckpointReader, ClosingAbsence, ClosingProbe,
    ParentReader,
};
use quil_cw_consensus::handoff::reseal_wait::{
    EndedWait, ResealWait, ResealWaits, Uncarried, WaitEnd,
};
use quil_cw_consensus::handoff::{Checkpoint, Seal, Session};
use quil_execution::global_intrinsic::handoff::{
    self, schedule, CertificateSubmission, CommittedView, Status,
};
use quil_execution::token_intrinsic::{is_proof_worker_failed, proof_unanswered};
use quil_forest::subtree_proof::holds_shard_roots;
use quil_hypergraph::HypergraphCrdt;
use quil_types::error::{QuilError, Result};
use quil_types::store::ClockStore;

/// Consecutive request-free data frames required under the selected parent
/// before a seal may be proposed. Header N+1 carries frame N's fee total,
/// settlements, spends and accumulator report to the global chain; a seal has
/// no header, so the last frames with outflows must be followed by data frames
/// that relay them. Two gives the relay one redundant carrier.
pub const DRAIN_FRAMES: u64 = 2;

fn unavailable(message: impl Into<String>) -> QuilError {
    QuilError::ExecutionUnavailable(format!("app committee session: {}", message.into()))
}

/// Why [`successor_state_matches`] refuses a member that does not yet hold
/// its same-filter predecessor's state through the seal.
const PREDECESSOR_UNRECOVERED: &str = "predecessor state has not been recovered through its seal";

/// Whether `error` is [`successor_state_matches`] waiting for this member to
/// recover its predecessor's sealed state.
pub fn predecessor_unrecovered(error: &QuilError) -> bool {
    matches!(error, QuilError::ExecutionUnavailable(reason) if reason.ends_with(PREDECESSOR_UNRECOVERED))
}

/// The same-filter predecessor whose state a member of a shard's current
/// session must hold before it may start ([`successor_state_matches`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredecessorSeal {
    pub session_generation: u64,
    pub predecessor_generation: u64,
    /// The frame its seal, or its fence, names.
    pub through: u64,
    pub fenced: bool,
}

/// The [`PredecessorSeal`] of `filter`'s current session, if it has a
/// same-filter origin.
pub fn same_filter_predecessor(
    global: &Arc<HypergraphCrdt>,
    filter: &[u8],
) -> Result<Option<PredecessorSeal>> {
    let view = CommittedView::capture(global)?;
    let Some(session) = handoff::head(&view, filter)? else {
        return Ok(None);
    };
    for (source, checkpoint) in effective_origins(&view, &session)?.origins {
        if source.filter == session.filter {
            return Ok(Some(PredecessorSeal {
                session_generation: session.generation,
                predecessor_generation: source.generation,
                through: checkpoint.frame,
                fenced: handoff::is_fenced(&view, &source.id()?)?,
            }));
        }
    }
    Ok(None)
}

/// How this shard's consensus must be started, per committed GLOBAL state.
pub enum SessionChoice {
    /// The application never entered the protocol: legacy registry committee.
    Legacy,
    /// The protocol governs this network but no usable session exists yet
    /// (not authorized, or the head is retired and its successor is pending).
    Pending(&'static str),
    Session(Session),
}

/// GLOBAL's committed view, or `None` where it is unavailable and no
/// committee-handoff policy is installed. A regular node records the GLOBAL
/// cursor a committed view needs only while a policy is installed, and a node
/// upgraded from the mainnet build has none. Without a policy nothing creates
/// sessions or legacy tips, so every shard is legacy; refusing instead kept
/// every regular's shards from starting.
pub fn committed_view(global: &Arc<HypergraphCrdt>) -> Result<Option<CommittedView>> {
    match CommittedView::capture(global) {
        Ok(view) => Ok(Some(view)),
        Err(_) if quil_types::consensus::committee_handoff_policy().is_none() => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn resolve(
    global: &Arc<HypergraphCrdt>,
    filter: &[u8],
    global_frame: u64,
) -> Result<SessionChoice> {
    let Some(view) = committed_view(global)? else {
        return Ok(SessionChoice::Legacy);
    };
    if let Some(session) = handoff::head(&view, filter)? {
        return Ok(match handoff::status(&view, &session.id()?)? {
            Status::Closed(_) => SessionChoice::Pending("head session is retired"),
            _ => SessionChoice::Session(session),
        });
    }
    // A shard with legacy history that GLOBAL has not registered as generation
    // zero yet keeps producing under the legacy verifier, before and after
    // activation: its tip must keep advancing for
    // the registration to find a tip certified in the current epoch.
    if handoff::legacy::pending(&view, filter)? {
        return Ok(SessionChoice::Legacy);
    }
    if handoff::manages_application(&view, filter)? {
        return Ok(SessionChoice::Pending(
            "application is managed; shard has no session",
        ));
    }
    Ok(match quil_types::consensus::committee_handoff_policy() {
        Some(policy) if global_frame >= policy.activation_frame => {
            SessionChoice::Pending("first session not authorized yet")
        }
        _ => SessionChoice::Legacy,
    })
}

/// [`resolve`] at `clock`'s GLOBAL head. A store that holds no GLOBAL frame
/// is at frame 0; a head that does not read, or whose frame is missing, is no
/// frame 0, before activation, so it never makes a governed shard legacy.
pub fn resolve_at_head(
    global: &Arc<HypergraphCrdt>,
    filter: &[u8],
    clock: &dyn ClockStore,
) -> Result<SessionChoice> {
    let head = match clock.get_latest_global_clock_frame_header() {
        Ok(header) => Ok(header.frame_number),
        Err(QuilError::NotFound(_)) => Ok(0),
        Err(error) => Err(error),
    };
    let choice = resolve(global, filter, *head.as_ref().unwrap_or(&0))?;
    match (&choice, head) {
        (SessionChoice::Legacy, Err(error))
            if quil_types::consensus::committee_handoff_policy().is_some() =>
        {
            Err(error)
        }
        _ => Ok(choice),
    }
}

/// Whether `session` is the first session of a shard that a merge created:
/// its activating request sealed more than one source. A member of such a
/// session holds at most the data of the source it came from, so it must
/// inherit the merged range from an archive before it can build or verify a
/// frame. (A split child's members already hold the parent's whole range, which
/// covers the child.)
pub fn merged_from(global: &Arc<HypergraphCrdt>, session: &Session) -> Result<bool> {
    if session.generation != 1 {
        return Ok(false);
    }
    let view = CommittedView::capture(global)?;
    Ok(
        handoff::schedule::activating_request(&view, &session.filter)?
            .is_some_and(|request| request.sources.len() + request.vacant.len() > 1),
    )
}

/// Whether the running session is still the one to run: `Ok(false)` once it is
/// retired or superseded, so the run loop stops the host and resolves again.
pub fn still_current(global: &Arc<HypergraphCrdt>, session: &Session) -> Result<bool> {
    let view = CommittedView::capture(global)?;
    let id = session.id()?;
    let Some(head) = handoff::head(&view, &session.filter)? else {
        return Err(QuilError::Store(
            "running session lost its head record".into(),
        ));
    };
    Ok(head.id()? == id && !matches!(handoff::status(&view, &id)?, Status::Closed(_)))
}

/// Whether this prover's worker must keep running consensus on `filter`: it is
/// a member of the shard's head session and that session has not supplied its
/// terminal seal. The SESSION decides this, not the registry: a member whose
/// allocation is already Leaving, Kicked or reassigned is still part of the
/// quorum that must finalize frames and, eventually, the seal. (Otherwise a
/// shard can lose its whole closing committee to voluntary leaves.)
///
/// `None` while a GLOBAL state sync withholds the committed view between its
/// chunks (every few minutes, for seconds): the wait says nothing about the
/// session, so whether it retains the worker is unknown, not "no".
pub fn worker_retention(
    global: &Arc<HypergraphCrdt>,
    filter: &[u8],
    member: &[u8],
) -> Option<bool> {
    worker_retention_in(&CommittedView::capture(global), filter, member)
}

/// [`worker_retention`] in a view captured once for many workers
/// (`CommittedView::capture`): a reconcile pass asks for each of its
/// workers and reads them all from one snapshot.
pub fn worker_retention_in(
    view: &Result<CommittedView>,
    filter: &[u8],
    member: &[u8],
) -> Option<bool> {
    let check = |view: &CommittedView| -> Result<bool> {
        let Some(session) = handoff::head(view, filter)? else {
            return Ok(false);
        };
        if !session.members.iter().any(|key| key == member) {
            return Ok(false);
        }
        Ok(match handoff::status(view, &session.id()?)? {
            Status::Active => true,
            Status::Sealing(_) => !schedule::seal_submitted(view, &session)?,
            Status::Closed(_) => false,
        })
    };
    match view {
        Ok(view) => match check(view) {
            Ok(retain) => Some(retain),
            Err(error) => retention_unknown(&error, filter),
        },
        Err(error) => retention_unknown(error, filter),
    }
}

/// What [`worker_retention`] answers when the committed view cannot be read.
fn retention_unknown(error: &QuilError, filter: &[u8]) -> Option<bool> {
    match error {
        error if handoff::global_sync_in_progress(error) => None,
        // No authenticated GLOBAL state yet: this node cannot be running a
        // session host (startup needs the same snapshot), so nothing is closing.
        QuilError::ExecutionUnavailable(_) => Some(false),
        // A store or decoding failure says nothing about the session: do not
        // release a possibly closing member on it.
        // Once a minute at most: the reconcile asks every frame, and the
        // recovery gate on each recovery request.
        error => {
            static LAST_WARN_SECS: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let last = LAST_WARN_SECS.load(std::sync::atomic::Ordering::Relaxed);
            if now.saturating_sub(last) >= 60
                && LAST_WARN_SECS
                    .compare_exchange(
                        last,
                        now,
                        std::sync::atomic::Ordering::Relaxed,
                        std::sync::atomic::Ordering::Relaxed,
                    )
                    .is_ok()
            {
                tracing::warn!(filter = hex::encode(filter), %error,
                    "committee authorization unreadable; retaining the worker (repeats at most once a minute)");
            }
            Some(true)
        }
    }
}

/// [`worker_retention`] for a caller that only withholds a release or a
/// removal: while a GLOBAL state sync withholds the view, a possibly hosting
/// member is kept.
pub fn retains_worker(global: &Arc<HypergraphCrdt>, filter: &[u8], member: &[u8]) -> bool {
    worker_retention(global, filter, member).unwrap_or(true)
}

/// Of `filters`, those whose head session counts `member` and is not closed,
/// each with that session's id: the sessions this prover's workers are there
/// to host.
pub fn member_sessions(
    global: &Arc<HypergraphCrdt>,
    filters: &[Vec<u8>],
    member: &[u8],
) -> Result<std::collections::HashMap<Vec<u8>, [u8; 32]>> {
    let view = CommittedView::capture(global)?;
    let mut counted = std::collections::HashMap::new();
    for filter in filters {
        let Some(session) = handoff::head(&view, filter)? else {
            continue;
        };
        if !session.members.iter().any(|key| key == member) {
            continue;
        }
        let id = session.id()?;
        if !matches!(handoff::status(&view, &id)?, Status::Closed(_)) {
            counted.insert(filter.clone(), id);
        }
    }
    Ok(counted)
}

struct HistoryTip {
    frame: u64,
    root: [u8; 32],
}

/// When the waits of this process's members to repeat a seal started: a host
/// started again resumes its wait.
static RESEAL_WAITS: std::sync::LazyLock<Arc<ResealWaits>> = std::sync::LazyLock::new(Arc::default);

/// Executes a checkpoint above the local materialized tip privately
/// (`AppParentExecutor::prepare_checkpoint`).
pub(crate) type CheckpointExecutor =
    Arc<dyn Fn(&Checkpoint) -> Result<Arc<crate::app_engine::PrivateAppParent>> + Send + Sync>;

/// What a repeated seal of one checkpoint would leave behind while GLOBAL has
/// not executed it. The checkpoint's digest fixes both.
#[derive(Clone, Copy)]
struct CheckpointFrames {
    digest: [u8; 32],
    /// The checkpoint frame's GLOBAL anchor; 0 names none.
    anchor: u64,
    /// The highest frame with requests above GLOBAL's executed tip when it
    /// was read; 0 for none.
    requested: u64,
}

/// Frames up to a checkpoint whose requests could not be read.
struct UnreadBodies {
    highest: u64,
    count: u64,
    /// Why the highest one could not.
    error: QuilError,
}

/// Reads the authorized, durably materialized parent for the handoff proposer.
pub struct ParentSource {
    session: Session,
    session_id: [u8; 32],
    global: Arc<HypergraphCrdt>,
    shard: Arc<HypergraphCrdt>,
    clock: Arc<dyn ClockStore>,
    /// Shared with the leader: request-free frames while the session closes.
    closing: Arc<AtomicBool>,
    history: Mutex<Option<HistoryTip>>,
    /// The last checkpoint a repeated seal named ([`Self::uncarried`]).
    checkpoint_frames: Mutex<Option<CheckpointFrames>>,
    /// Whether the session was closing for a split or a merge when GLOBAL's
    /// records were last read ([`Self::closes_shard`]).
    closes_shard: AtomicBool,
    /// Unix seconds of the last operator-visible "parent unavailable" line.
    last_reported: std::sync::atomic::AtomicU64,
    /// The engine's staged-data flag: no parent, and so no seal, while false.
    /// At its base a session's checkpoint is this member's committed shard
    /// roots, and a seal checks only that members agree on them: members that
    /// had not staged the shard's data agreed on their partial roots and
    /// certified them, and every same-filter successor then required those
    /// roots. Data frames are gated on the same flag
    /// (`AppSeamProposer::data_ready`). Required at construction, so an
    /// unbound flag cannot read as staged.
    data_ready: Arc<AtomicBool>,
}

impl ParentSource {
    pub fn new(
        session: Session,
        global: Arc<HypergraphCrdt>,
        shard: Arc<HypergraphCrdt>,
        clock: Arc<dyn ClockStore>,
        closing: Arc<AtomicBool>,
        staged: Arc<AtomicBool>,
    ) -> Result<Arc<Self>> {
        let session_id = session.id()?;
        Ok(Arc::new(Self {
            session,
            session_id,
            global,
            shard,
            clock,
            closing,
            history: Mutex::new(None),
            checkpoint_frames: Mutex::new(None),
            closes_shard: AtomicBool::new(false),
            last_reported: std::sync::atomic::AtomicU64::new(0),
            data_ready: staged,
        }))
    }

    fn check_staged(&self) -> Result<()> {
        if self.data_ready.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(unavailable("covered shard data is not staged"))
        }
    }

    pub fn reader(self: &Arc<Self>) -> ParentReader {
        self.reader_of(true)
    }

    /// Behind for longer than a leader's parent waits: the committed GLOBAL
    /// view is withheld while a state sync installs its chunks and no view
    /// from before it was kept, so no parent reads until the sync records
    /// its cursor (`HandoffProposer::with_behind_probe`).
    pub fn behind_probe(self: &Arc<Self>) -> BehindProbe {
        let source = self.clone();
        Arc::new(move || match CommittedView::capture(&source.global) {
            Err(error) if handoff::global_sync_in_progress(&error) => Some(error.to_string()),
            _ => None,
        })
    }

    /// The authorized checkpoint at the local materialized tip, whatever the
    /// selected parent: a re-seal's voters compare the notarized seal they
    /// extend against it (`HandoffProposer::with_seal_parents`).
    pub fn tip_reader(self: &Arc<Self>) -> ParentReader {
        self.reader_of(false)
    }

    fn reader_of(self: &Arc<Self>, selected: bool) -> ParentReader {
        let source = self.clone();
        Arc::new(move |context| {
            source.authorized(context, selected).inspect_err(|error| {
                // Expected while this member catches up to the selected parent;
                // persistent repetition means its state or history is incomplete.
                // This is the only trace of why a member abstains, so surface it
                // to operators, at most twice a minute.
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let last = source.last_reported.load(Ordering::Relaxed);
                if now >= last + 30 && source.last_reported
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
                {
                    tracing::info!(filter = %hex::encode(&source.session.filter), generation = source.session.generation,
                        view = context.view, parent_view = context.parent_view, %error,
                        "committee session parent unavailable; abstaining");
                } else {
                    tracing::debug!(filter = %hex::encode(&source.session.filter), generation = source.session.generation,
                        view = context.view, parent_view = context.parent_view, %error,
                        "committee session parent unavailable; abstaining");
                }
            })
        })
    }

    /// The checkpoint of a seal to repeat while it lies above the local
    /// materialized tip, executed by `private`
    /// (`HandoffProposer::with_private_checkpoint_reader`). An execution whose
    /// proof got no answer, or during which a GLOBAL state sync began to
    /// install, reads as [`QuilError::ParentExecuting`]: the vote is asked
    /// again while its view lasts, a leader's turn as often as for any parent
    /// it cannot read yet.
    pub(crate) fn checkpoint_reader(
        self: &Arc<Self>,
        private: CheckpointExecutor,
    ) -> CheckpointReader {
        let source = self.clone();
        Arc::new(move |context, checkpoint| {
            let read = private(checkpoint).and_then(|parent| {
                source.read_private(
                    ProposalContext {
                        parent: parent.digest,
                        parent_view: parent.view,
                        ..context
                    },
                    &parent,
                )
            });
            read.map_err(|error| {
                named_crash(waits_when(error, |error| {
                    proof_unanswered(error) || handoff::global_sync_in_progress(error)
                }))
            })
        })
    }

    fn frame_is_request_free(&self, frame: u64) -> Result<bool> {
        // A predecessor drained before its seal, so a session's base and below
        // carry no unrelayed outflows. Generation zero's base is a legacy tip
        // that never drained: its frames count as they are.
        if frame <= self.session.base_frame && self.session.generation != 0 {
            return Ok(true);
        }
        Ok(self
            .clock
            .get_shard_clock_frame(&self.session.filter, frame, false)?
            .requests
            .is_empty())
    }

    /// Extend the cached chain when the tip only advanced; otherwise rebuild.
    fn history_root(
        &self,
        records: &dyn quil_types::store::SnapshotReadable,
        through: u64,
    ) -> Result<[u8; 32]> {
        let mut cache = self
            .history
            .lock()
            .map_err(|_| unavailable("history cache poisoned"))?;
        let root = match cache.as_ref() {
            Some(tip) if tip.frame == through => tip.root,
            Some(tip) if tip.frame < through => {
                handoff::history::extend(records, &self.session, tip.frame, tip.root, through)?
            }
            _ => handoff::history::root(records, &self.session, through)?,
        };
        *cache = Some(HistoryTip {
            frame: through,
            root,
        });
        Ok(root)
    }

    #[cfg(test)]
    fn read(&self, context: ProposalContext) -> Result<AuthorizedParent> {
        self.authorized(context, true)
    }

    /// Why this member's parent names no closing request, for a seal of its
    /// session it is asked to vote on (`HandoffProposer::with_closing_probe`).
    /// `anchors` holds the GLOBAL headers this node received. A request
    /// absent from a committed view behind the GLOBAL head asks `refresh` for
    /// an early pull of that view; the seal waits only if one can land soon,
    /// which needs this process's sync task to honour requests.
    pub fn closing_probe(
        self: &Arc<Self>,
        anchors: Arc<dyn ClockStore>,
        refresh: Arc<crate::global_view_refresh::ViewRefresh>,
    ) -> ClosingProbe {
        let source = self.clone();
        Arc::new(move || source.closing_absence(anchors.as_ref(), &refresh))
    }

    fn closing_absence(
        &self,
        anchors: &dyn ClockStore,
        refresh: &crate::global_view_refresh::ViewRefresh,
    ) -> ClosingAbsence {
        let absent = |detail: String| ClosingAbsence {
            detail,
            refreshing: false,
        };
        let view = match CommittedView::capture(&self.global) {
            Ok(view) => view,
            Err(error) => return absent(format!("committed GLOBAL view unavailable: {error}")),
        };
        let at = view.frame();
        match schedule::closing_request(&view, &self.session) {
            Ok(Some(_)) => absent(format!(
                "closing request in the committed GLOBAL view at frame {at}, but the checkpoint is not \
                 sealable: its last {DRAIN_FRAMES} frames are not free of requests, or it is the base"
            )),
            Ok(None) => {
                let head = anchors.get_latest_global_clock_frame().ok()
                    .and_then(|frame| frame.header).map(|header| header.frame_number);
                // A header's prover root binds the state before its frame, so
                // a refresh now reaches the frame below the head.
                let reach = head.map(|head| head.saturating_sub(1)).filter(|reach| *reach > at);
                let refreshing = reach.is_some_and(|reach| refresh.request(
                    crate::global_view_refresh::Reason::SealBeforeClosingRequest, reach, std::time::Instant::now(),
                ));
                ClosingAbsence {
                    detail: format!(
                        "no closing request in the committed GLOBAL view at frame {at}, GLOBAL head {}",
                        head.map_or_else(|| "unknown".to_string(), |head| head.to_string()),
                    ),
                    refreshing,
                }
            }
            Err(error) => absent(format!("closing request unreadable at committed GLOBAL frame {at}: {error}")),
        }
    }

    /// How this member waits before it repeats a seal of its session
    /// (`HandoffProposer::with_reseal_wait`). `anchors` holds the GLOBAL
    /// headers this node received: they pass a header's window while the
    /// committed GLOBAL view of a regular node waits for its next refresh.
    pub(crate) fn reseal_wait(
        self: &Arc<Self>,
        anchors: Arc<dyn ClockStore>,
        private: Option<CheckpointExecutor>,
    ) -> ResealWait {
        let source = self.clone();
        let session = self.session.clone();
        ResealWait {
            uncarried: Arc::new(move |_, checkpoint| {
                source
                    .uncarried(checkpoint, anchors.as_ref(), private.as_ref())
                    .unwrap_or_else(|error| {
                        // A session not known to close its shard may be closing
                        // for a membership change, which never waits.
                        if passes(&error) && source.closes_shard.load(Ordering::Acquire) {
                            report_passing_error(&source.session, checkpoint.frame, &error);
                            return Some(Uncarried::unread(checkpoint.frame));
                        }
                        report_unread_checkpoint(&source.session, checkpoint.frame, &error);
                        None
                    })
            }),
            waits: RESEAL_WAITS.clone(),
            report: Arc::new(move |ended| report_ended_wait(&session, ended)),
        }
    }

    /// Whether the session is closing for a split or a merge, whose shard ends
    /// with it. Remembered for while a state sync withholds GLOBAL's records.
    fn closes_shard(&self, view: &CommittedView) -> Result<bool> {
        let closes = handoff::split_or_merge_of(view, &self.session)?.is_some();
        self.closes_shard.store(closes, Ordering::Release);
        Ok(closes)
    }

    /// The frames with requests a repeated seal of `checkpoint` would leave
    /// behind: only a split's or merge's, since a membership change's shard
    /// goes on, and none for a checkpoint at the session's base or one whose
    /// anchor is missing.
    fn uncarried(
        &self,
        checkpoint: &Checkpoint,
        anchors: &dyn ClockStore,
        private: Option<&CheckpointExecutor>,
    ) -> Result<Option<Uncarried>> {
        if checkpoint.frame <= self.session.base_frame {
            return Ok(None);
        }
        let view = CommittedView::capture(&self.global)?;
        if !self.closes_shard(&view)? {
            return Ok(None);
        }
        let executed = handoff::session_tip(&view, &self.session_id)?
            .map_or(self.session.base_frame, |tip| tip.frame);
        if executed >= checkpoint.frame {
            return Ok(None);
        }
        let (frames, unread) = self.checkpoint_frames(checkpoint, executed, private)?;
        if frames.requested <= executed {
            if let Some(unread) = unread {
                report_unread_body(&self.session, checkpoint.frame, executed, &unread);
            }
            return Ok(None);
        }
        if frames.anchor == 0 {
            return Ok(None);
        }
        let head = anchors
            .get_latest_global_clock_frame_header()
            .map(|header| header.frame_number)
            .unwrap_or_else(|error| {
                // An empty clock is no failure: no header was received yet.
                if !matches!(error, QuilError::NotFound(_)) {
                    report_unread_head(&self.session, checkpoint.frame, view.frame(), &error);
                }
                0
            });
        Ok(Some(Uncarried {
            requested: frames.requested,
            executed,
            global: view.frame().max(head),
            // A frame's window reaches back from the frame below it.
            expires: frames.anchor
                + 2
                + quil_execution::global_intrinsic::frame_header::STORAGE_ANCHOR_LOCKSTEP_WINDOW,
        }))
    }

    /// The [`CheckpointFrames`] of `checkpoint`, from the stored frames, or
    /// from the private execution while it is not materialized here; and the
    /// frames whose requests could not be read, if any.
    fn checkpoint_frames(
        &self,
        checkpoint: &Checkpoint,
        executed: u64,
        private: Option<&CheckpointExecutor>,
    ) -> Result<(CheckpointFrames, Option<UnreadBodies>)> {
        let known = *self
            .checkpoint_frames
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(known) = known.filter(|known| known.digest == checkpoint.digest) {
            return Ok((known, None));
        }
        let stored_anchor = || {
            let header = self
                .clock
                .get_shard_clock_frame_header(&self.session.filter, checkpoint.frame)?;
            let digest = quil_crypto::poseidon::hash_bytes_to_32(&header.output)?;
            if digest != checkpoint.digest {
                return Err(unavailable("another frame is held at its number"));
            }
            Ok(header.global_frame_number)
        };
        let (anchor, bodies) = match (stored_anchor(), private) {
            (Ok(anchor), _) => (anchor, Vec::new()),
            (Err(_), Some(execute)) => match execute(checkpoint) {
                Ok(parent) => {
                    let bodies = parent.chain_bodies.iter().map(|(_, _, bytes)| {
                        crate::cw_app_seams::decode_app_frame(bytes).ok_or_else(|| {
                            unavailable("a frame below the checkpoint does not decode")
                        })
                    });
                    let header = parent.frame.header.as_ref();
                    (
                        header.map_or(0, |header| header.global_frame_number),
                        bodies.collect::<Result<Vec<_>>>()?,
                    )
                }
                // It fails too when the checkpoint committed after the read
                // above.
                Err(error) => match stored_anchor() {
                    Ok(anchor) => (anchor, Vec::new()),
                    Err(stored) if is_storage(&stored) => return Err(stored),
                    Err(_) => return Err(error),
                },
            },
            (Err(error), None) => return Err(error),
        };
        let has_requests = |number: u64| -> Result<bool> {
            let body = bodies.iter().find(|frame| {
                frame
                    .header
                    .as_ref()
                    .is_some_and(|header| header.frame_number == number)
            });
            match body {
                Some(frame) => Ok(!frame.requests.is_empty()),
                None => Ok(!self
                    .clock
                    .get_shard_clock_frame(&self.session.filter, number, false)?
                    .requests
                    .is_empty()),
            }
        };
        // Not kept past an unreadable frame, so it is read again.
        let (mut requested, mut unread) = (0, None::<UnreadBodies>);
        for number in (executed + 1..=checkpoint.frame).rev() {
            match has_requests(number) {
                Ok(true) => {
                    requested = number;
                    break;
                }
                Ok(false) => {}
                Err(error) => {
                    unread
                        .get_or_insert(UnreadBodies {
                            highest: number,
                            count: 0,
                            error,
                        })
                        .count += 1;
                }
            }
        }
        let frames = CheckpointFrames {
            digest: checkpoint.digest,
            anchor,
            requested,
        };
        if unread.is_none() {
            *self
                .checkpoint_frames
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(frames);
        }
        Ok((frames, unread))
    }

    /// The authorized checkpoint at the local materialized tip; when
    /// `selected`, only if it is the selected parent.
    fn authorized(&self, context: ProposalContext, selected: bool) -> Result<AuthorizedParent> {
        self.check_staged()?;
        let view = CommittedView::capture(&self.global)?;
        let head = handoff::head(&view, &self.session.filter)?
            .ok_or_else(|| unavailable("session has no head record"))?;
        if head.id()? != self.session_id {
            return Err(unavailable("session was superseded"));
        }
        let request = schedule::closing_request(&view, &self.session)?;
        self.closing.store(request.is_some(), Ordering::Release);
        if request.is_some() {
            // Only remembered here: the wait's own read reports an error.
            let _ = self.closes_shard(&view);
        }

        let shard = self.shard.capture_committed_shard(&self.session.filter)?;
        let recorded = shard
            .records
            .read_record(&quil_store::encoding::consensus_materialized_cursor_key(
                &self.session.filter,
            ))?
            .map(|bytes| {
                bytes
                    .as_slice()
                    .try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| QuilError::Store("malformed materialized cursor".into()))
            })
            .transpose()?;
        let cursor = match recorded {
            Some(cursor) => cursor,
            // A shard that has never materialized a frame has no cursor record.
            None if self.session.base_frame == 0 => 0,
            None => return Err(unavailable("source state has not been recovered")),
        };
        if cursor < self.session.base_frame {
            return Err(unavailable(
                "materialized state precedes the session genesis",
            ));
        }
        // Generation zero continues a legacy instance: its base is a certified
        // legacy frame the instance resumes from as its finalized floor, not a
        // virtual genesis at view zero.
        let (view_number, digest) =
            if cursor == self.session.base_frame && self.session.generation != 0 {
                (0, self.session.genesis)
            } else {
                let frame =
                    self.clock
                        .get_shard_clock_frame(&self.session.filter, cursor, false)?;
                let header = frame
                    .header
                    .ok_or_else(|| QuilError::Store("materialized frame has no header".into()))?;
                if header.frame_number != cursor || header.address != self.session.filter {
                    return Err(QuilError::Store(
                        "materialized frame record is inconsistent".into(),
                    ));
                }
                (
                    header.rank,
                    quil_crypto::poseidon::hash_bytes_to_32(&header.output)?,
                )
            };
        if selected && (digest != context.parent.0 || view_number != context.parent_view) {
            return Err(unavailable(format!(
                "selected parent (view {}, {}) is not the local materialized tip (frame {cursor}, view {view_number}, {})",
                context.parent_view, hex::encode(&context.parent.0[..4]), hex::encode(&digest[..4]),
            )));
        }
        let history_root = match recorded {
            Some(_) => self.history_root(shard.records.as_ref(), cursor)?,
            None => handoff::history::start(&self.session)?,
        };

        // A generation-0 seal must name a frame above its base: the base is the
        // registration's tip, and only a later frame carries this session's
        // certificate (`Seal::validate`).
        let sealable = self.session.generation != 0 || cursor > self.session.base_frame;
        let mut drained = sealable;
        if sealable {
            for back in 0..DRAIN_FRAMES {
                match cursor.checked_sub(back) {
                    Some(frame) => drained &= self.frame_is_request_free(frame)?,
                    None => break,
                }
            }
        }
        Ok(AuthorizedParent {
            checkpoint: Checkpoint {
                frame: cursor,
                view: view_number,
                digest,
                state_roots: shard.roots,
                history_root,
            },
            closing_request: request.filter(|_| drained),
        })
    }
}

impl ParentSource {
    /// The session's read of a selected parent that is not materialized here:
    /// `parents` executes it privately, then [`Self::read_private`]. A proof
    /// without an answer reads as in [`Self::checkpoint_reader`], and one whose
    /// proof worker crashed as [`QuilError::ProofWorkerFailed`].
    pub(crate) fn execute_private(
        &self,
        parents: &crate::app_engine::AppParentExecutor,
        context: ProposalContext,
    ) -> Result<AuthorizedParent> {
        let parent = parents
            .prepare(context.parent, context.parent_view)
            .map_err(|error| named_crash(waits_when(error, proof_unanswered)))?;
        self.read_private(context, &parent)
    }

    /// Checkpoint of a selected parent executed privately over the materialized
    /// tip: the committed checkpoint extended by exactly that frame, with roots
    /// and outgoing history read from the private branch. Caches nothing.
    pub(crate) fn read_private(
        &self,
        context: ProposalContext,
        parent: &crate::app_engine::PrivateAppParent,
    ) -> Result<AuthorizedParent> {
        self.check_staged()?;
        let view = CommittedView::capture(&self.global)?;
        let head = handoff::head(&view, &self.session.filter)?
            .ok_or_else(|| unavailable("session has no head record"))?;
        if head.id()? != self.session_id {
            return Err(unavailable("session was superseded"));
        }
        let request = schedule::closing_request(&view, &self.session)?;
        self.closing.store(request.is_some(), Ordering::Release);
        if request.is_some() {
            // Only remembered here: the wait's own read reports an error.
            let _ = self.closes_shard(&view);
        }
        if parent.digest != context.parent
            || parent.view != context.parent_view
            || parent.base < self.session.base_frame
            || parent.frame_number <= self.session.base_frame
        {
            return Err(unavailable(
                "private parent differs from the selection or session",
            ));
        }
        let committed = self.shard.capture_committed_shard(&self.session.filter)?;
        let recorded = committed.records.read_record(
            &quil_store::encoding::consensus_materialized_cursor_key(&self.session.filter),
        )?;
        let base_root = match recorded {
            Some(_) => self.history_root(committed.records.as_ref(), parent.base)?,
            None if parent.base == self.session.base_frame => {
                handoff::history::start(&self.session)?
            }
            None => return Err(unavailable("source state has not been recovered")),
        };
        let branch = parent
            .crdt
            .capture_committed_shard(&self.session.filter)
            .map_err(|error| parent.limited(error))?;
        let history_root = handoff::history::extend(
            branch.records.as_ref(),
            &self.session,
            parent.base,
            base_root,
            parent.frame_number,
        )
        .map_err(|error| parent.limited(error))?;
        // The parent itself, the unfinalized frames below it, then the
        // committed frames below those.
        let unfinalized: Vec<bool> = std::iter::once(parent.frame.requests.is_empty())
            .chain(parent.request_free_below.iter().rev().copied())
            .take(DRAIN_FRAMES as usize)
            .collect();
        let mut drained = unfinalized.iter().all(|free| *free);
        for back in 0..(DRAIN_FRAMES as usize).saturating_sub(unfinalized.len()) {
            match parent.base.checked_sub(back as u64) {
                Some(frame) => drained &= self.frame_is_request_free(frame)?,
                None => break,
            }
        }
        Ok(AuthorizedParent {
            checkpoint: Checkpoint {
                frame: parent.frame_number,
                view: parent.view,
                digest: parent.digest.0,
                state_roots: branch.roots,
                history_root,
            },
            closing_request: request.filter(|_| drained),
        })
    }
}

/// Whether `error` says only that the read cannot be made now: a private
/// execution is busy, stopped, overtaken by the tip, without a free proof
/// worker or past a proof's deadline, or a state sync installs GLOBAL's
/// records.
fn passes(error: &QuilError) -> bool {
    execution_wait(error).is_some()
        || error.is_parent_executing()
        || proof_unanswered(error)
        || handoff::global_sync_in_progress(error)
}

/// The error of a private read, as [`QuilError::ParentExecuting`] when it
/// `passes`: it says nothing about the frames, so a vote is asked again.
fn waits_when(error: QuilError, passes: impl Fn(&QuilError) -> bool) -> QuilError {
    let passes = passes(&error);
    match error {
        QuilError::ExecutionUnavailable(why) if passes => QuilError::ParentExecuting(why),
        error => error,
    }
}

/// The error of a private execution, as [`QuilError::ProofWorkerFailed`] when
/// the proof worker crashed or could not run: no wait ends that.
pub(crate) fn named_crash(error: QuilError) -> QuilError {
    let crashed = is_proof_worker_failed(&error);
    match error {
        QuilError::ExecutionUnavailable(why) if crashed => QuilError::ProofWorkerFailed(why),
        error => error,
    }
}

/// Whether a stored record could not be read, or does not decode.
fn is_storage(error: &QuilError) -> bool {
    matches!(
        error,
        QuilError::Store(_) | QuilError::Io(_) | QuilError::Serialization(_)
    )
}

/// `with_disk` when `error` is a storage error, else `stores`.
fn storage_advice(
    error: &QuilError,
    stores: &'static str,
    with_disk: &'static str,
) -> &'static str {
    if is_storage(error) {
        with_disk
    } else {
        stores
    }
}

/// One line for a split or merge seal kept back because what it leaves behind
/// cannot be read for now ([`passes`]).
fn report_passing_error(session: &Session, checkpoint: u64, error: &QuilError) {
    const REASON: &str = "repeated seal's checkpoint not readable yet";
    let Some(occurrences) = crate::bounded_warn::due(REASON, &session.filter, &[]) else {
        return;
    };
    tracing::info!(
        filter = %hex::encode(&session.filter),
        generation = session.generation,
        checkpoint_frame = checkpoint,
        %error,
        occurrences,
        scope = "this node",
        action = "none: it asks again each second, for ten minutes at most",
        "a repeated seal waits to learn whether it leaves this shard's last frames with requests \
         behind"
    );
}

/// One line for a wait that goes on without the newest GLOBAL header this node
/// received.
fn report_unread_head(session: &Session, checkpoint: u64, committed: u64, error: &QuilError) {
    const REASON: &str = "repeated seal's GLOBAL head unread";
    let Some(occurrences) = crate::bounded_warn::due(REASON, &session.filter, &[]) else {
        return;
    };
    tracing::warn!(
        filter = %hex::encode(&session.filter),
        generation = session.generation,
        checkpoint_frame = checkpoint,
        committed_global_frame = committed,
        %error,
        occurrences,
        scope = "this node",
        action = storage_advice(
            error,
            "if it repeats, check this node's GLOBAL store",
            "if it repeats, check this node's GLOBAL store and its disk",
        ),
        "cannot read the newest GLOBAL frame this node received: a repeated seal waits by the \
         committed GLOBAL view alone, and may wait longer than it needs to"
    );
}

/// One line for a split or merge seal repeated at once because what it leaves
/// behind could not be read.
fn report_unread_checkpoint(session: &Session, checkpoint: u64, error: &QuilError) {
    const REASON: &str = "repeated seal's checkpoint unread";
    let Some(occurrences) = crate::bounded_warn::due(REASON, &session.filter, &[]) else {
        return;
    };
    tracing::warn!(
        filter = %hex::encode(&session.filter),
        generation = session.generation,
        checkpoint_frame = checkpoint,
        %error,
        occurrences,
        scope = "this node",
        action = storage_advice(
            error,
            "if it repeats, check this node's shard and GLOBAL stores",
            "if it repeats, check this node's shard and GLOBAL stores and its disk",
        ),
        "cannot read whether a repeated seal leaves this shard's last frames with requests \
         behind: it does not wait, and archives may lack those frames"
    );
}

/// One line for a split or merge seal repeated at once although the requests
/// of some frames above GLOBAL's executed tip could not be read.
fn report_unread_body(session: &Session, checkpoint: u64, executed: u64, unread: &UnreadBodies) {
    const REASON: &str = "repeated seal's frame body unread";
    let Some(occurrences) = crate::bounded_warn::due(REASON, &session.filter, &[]) else {
        return;
    };
    tracing::warn!(
        filter = %hex::encode(&session.filter),
        generation = session.generation,
        frame = unread.highest,
        unread_frames = unread.count,
        checkpoint_frame = checkpoint,
        executed_frame = executed,
        error = %unread.error,
        occurrences,
        scope = "this node",
        action = "if it repeats, check that this node's shard store holds the frame's body",
        "cannot read whether a frame GLOBAL has not executed has requests, and found none in the \
         others: a repeated seal does not wait for it, and archives may lack it"
    );
}

/// One line for a repeated seal that no longer waits although GLOBAL, as this
/// node sees it, has not executed the shard's last frames with requests.
fn report_ended_wait(session: &Session, ended: &EndedWait) {
    const REASON: &str = "repeated seal no longer waits";
    let Some(occurrences) = crate::bounded_warn::due(REASON, &session.filter, &[]) else {
        return;
    };
    if ended.uncarried.is_unread() {
        tracing::warn!(
            filter = %hex::encode(&session.filter),
            generation = session.generation,
            checkpoint_frame = ended.checkpoint,
            waited_s = ended.waited.as_secs(),
            occurrences,
            scope = "this node",
            action = "check why this node cannot execute this shard's frames, or why its GLOBAL \
                      state sync does not end; an earlier line on this seal names the error",
            "a split or merge seal is repeated although this node could not learn, for the \
             longest wait, whether it leaves this shard's last frames with requests behind; \
             archives may lack those frames"
        );
        return;
    }
    tracing::warn!(
        filter = %hex::encode(&session.filter),
        generation = session.generation,
        checkpoint_frame = ended.checkpoint,
        requested_frame = ended.uncarried.requested,
        executed_frame = ended.uncarried.executed,
        global_frame = ended.uncarried.global,
        waited_s = ended.waited.as_secs(),
        ended_by = match ended.end {
            WaitEnd::Expired => "GLOBAL passed the last frame the checkpoint's header could ride",
            WaitEnd::Capped => "the longest wait passed; this node's GLOBAL view may lag",
        },
        occurrences,
        scope = "this shard",
        "a split or merge seal is repeated before this node saw GLOBAL execute the shard's last \
         frames with requests; archives may lack those frames"
    );
}

/// `filter`'s local frame `number` for `check`, `None` when none is held or it
/// cannot be read; the latter is said ([`note_unread_frame`]).
fn frame_or_unread(
    clock: &dyn ClockStore,
    filter: &[u8],
    number: u64,
    check: &'static str,
) -> Option<quil_types::proto::global::AppShardFrame> {
    clock
        .get_shard_clock_frame(filter, number, false)
        .inspect_err(|error| note_unread_frame(filter, Some(number), check, error))
        .ok()
}

/// One line for a local frame of `filter` (`None`: its latest) that `check`
/// takes for one not held because it cannot be read. Silent when none is held.
fn note_unread_frame(filter: &[u8], number: Option<u64>, check: &'static str, error: &QuilError) {
    const REASON: &str = "local shard frame unread, taken for none";
    if matches!(error, QuilError::NotFound(_)) {
        return;
    }
    let Some(occurrences) = crate::bounded_warn::due(REASON, filter, check.as_bytes()) else {
        return;
    };
    tracing::warn!(
        filter = %hex::encode(filter),
        frame = %number.map_or_else(|| "latest".to_string(), |number| number.to_string()),
        check,
        %error,
        occurrences,
        scope = "this node",
        action = storage_advice(
            error,
            "if it repeats, check this node's shard store",
            "if it repeats, check this node's shard store and its disk",
        ),
        "cannot read a local shard frame: the check goes on as if this worker held none there, and \
         may refuse or re-anchor a shard whose frames are good"
    );
}

/// One line for a member past its session's fenced predecessor that a start
/// refuses because GLOBAL has executed none of the session's frames and the
/// frames held do not show that its state is the session's.
fn report_joiner_refused(session: &Session, fence: u64, cursor: u64, chain: &OwnChain) {
    const NOT_OWN: &str = "late joiner refused: first frame not this session's or not held";
    const BROKEN: &str = "late joiner refused: frames do not form this session's chain";
    let (reason, cause) = match chain {
        OwnChain::NotOwn => (
            NOT_OWN,
            "the frame after the fence is not held, or does not name this session's genesis",
        ),
        OwnChain::Broken(reason) => (BROKEN, reason.as_str()),
        OwnChain::Held | OwnChain::Unverified(_) => return,
    };
    let Some(occurrences) = crate::bounded_warn::due(reason, &session.filter, &[]) else {
        return;
    };
    tracing::warn!(
        filter = %hex::encode(&session.filter),
        generation = session.generation,
        fence,
        local_head = cursor,
        session_tip = "none",
        cause,
        occurrences,
        scope = "this node",
        action = "none while the shard's other members produce: the start passes once GLOBAL has \
                  executed a frame of this session that this worker holds; if session_tip stays \
                  none, check that the shard's other members run",
        "this worker waits to join its shard's session: it cannot show that its state is the \
         session's, and GLOBAL has executed none of the session's frames yet"
    );
}

/// The most frames read only to word a line: each start may read them again.
const LINE_WALK_FRAMES: usize = 64;

/// What this worker's state past `checkpoint` links to in `session`, if
/// anything: the nearest certificate at or below `cursor`, or without one the
/// session's genesis, over held frames that each link to the next. `None` too
/// when neither is within [`LINE_WALK_FRAMES`] of the cursor.
fn linked_to_session(
    clock: &dyn ClockStore,
    session: &Session,
    checkpoint: &Checkpoint,
    cursor: u64,
) -> Option<&'static str> {
    use crate::frame_validator::app_frame_links_to_child;
    let first = checkpoint.frame + 1;
    let mut child = None;
    for number in (first..=cursor).rev().take(LINE_WALK_FRAMES) {
        let header = held_header(clock, &session.filter, number)
            .ok()
            .flatten()
            .filter(|header| {
                child
                    .as_ref()
                    .is_none_or(|child| app_frame_links_to_child(header, child))
            })?;
        if let Some(generation) = certified_generation(&header) {
            return (generation == session.generation).then_some("a certificate of this session");
        }
        if number == first {
            return (header.parent_selector == session.genesis).then_some("this session's genesis");
        }
        child = Some(header);
    }
    None
}

/// A frame past the fence that anchors before GLOBAL fenced the predecessor.
#[derive(Clone, Copy)]
struct DatedFrame {
    number: u64,
    /// The GLOBAL frame it names.
    global: u64,
    /// The GLOBAL frame the predecessor was fenced at.
    fenced_at: u64,
}

/// One line for a shard re-anchored for the date of one frame although its
/// state links to this session.
fn report_dated_reanchor(
    clock: &dyn ClockStore,
    session: &Session,
    checkpoint: &Checkpoint,
    cursor: u64,
    tip: Option<u64>,
    dated: DatedFrame,
) {
    const REASON: &str = "late joiner re-anchored by date although its frames link";
    let Some(linked_to) = linked_to_session(clock, session, checkpoint, cursor) else {
        return;
    };
    let Some(occurrences) = crate::bounded_warn::due(REASON, &session.filter, &[]) else {
        return;
    };
    tracing::warn!(
        filter = %hex::encode(&session.filter),
        generation = session.generation,
        fence = checkpoint.frame,
        local_head = cursor,
        session_tip = %tip.map_or_else(|| "none".to_string(), |tip| tip.to_string()),
        cause = "a frame past the fence names a GLOBAL frame before the one that fenced the predecessor",
        dated_frame = dated.number,
        dated_at = dated.global,
        fenced_at = dated.fenced_at,
        linked_to,
        occurrences,
        scope = "this node",
        action = "none: the shard is re-anchored from an archive, and its consensus starts after \
                  that; if it stays in re-anchor, check this node's archive connections",
        "this shard's state is replaced from an archive although its frames link to this session"
    );
}

/// What this worker holds at the last frame GLOBAL executed for its session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowAtTip {
    Matches,
    /// Another frame than the one GLOBAL executed, and this worker's state is
    /// built on it.
    Differs,
    /// Another frame, but not shown to be what this worker's state is built
    /// on: an archive checkpoint installed above leaves the frames of the
    /// shard before it was re-created.
    PerhapsLeftOver,
    Missing,
    Unreadable,
    /// Another frame, but perhaps a later session's, which this node's GLOBAL
    /// view does not show yet: a later session numbers its frames from its
    /// base, at or below an earlier one's tip.
    PerhapsLater,
}

impl RowAtTip {
    fn text(self) -> &'static str {
        match self {
            Self::Matches => "matches",
            Self::Differs => "differs",
            Self::PerhapsLeftOver => "differs, perhaps left there by this shard's earlier session",
            Self::Missing => "none held",
            Self::Unreadable => "cannot be read",
            Self::PerhapsLater => {
                "differs, perhaps of a session newer than this node's GLOBAL view"
            }
        }
    }
}

/// A worker's head beside the last frame GLOBAL executed for its session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeadAtTip {
    generation: u64,
    tip: u64,
    head: u64,
    pub(crate) row: RowAtTip,
    /// Whether the head lies above the tip and carries no certificate: the
    /// session's next frame and another look the same.
    pub(crate) unproven: bool,
}

/// Whether the frames held from `row` to `cursor` each link to the next:
/// whether the state at `cursor` is built on `row`. `false` too when a frame
/// is not held or read, or more than [`LINE_WALK_FRAMES`] lie between.
fn built_on(
    clock: &dyn ClockStore,
    filter: &[u8],
    row: &quil_types::proto::global::FrameHeader,
    cursor: u64,
) -> bool {
    if cursor.saturating_sub(row.frame_number) > LINE_WALK_FRAMES as u64 {
        return false;
    }
    let mut parent = row.clone();
    for number in row.frame_number + 1..=cursor {
        match held_header(clock, filter, number) {
            Ok(Some(child))
                if crate::frame_validator::app_frame_links_to_child(&parent, &child) =>
            {
                parent = child;
            }
            _ => return false,
        }
    }
    true
}

/// [`HeadAtTip`] of `filter`'s worker with its state at `cursor`, `None` when
/// GLOBAL has executed no frame of the session at or below it. Reads two
/// frames, and where the one at the tip differs those up to the cursor
/// ([`built_on`]).
pub(crate) fn head_at_tip(
    global: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    filter: &[u8],
    cursor: u64,
) -> Result<Option<HeadAtTip>> {
    use quil_execution::token_intrinsic::constants::GLOBAL_ANCHOR_SAFETY_MARGIN;
    let view = CommittedView::capture(global)?;
    let Some(session) = handoff::head(&view, filter)? else {
        return Ok(None);
    };
    let Some(tip) = handoff::session_tip(&view, &session.id()?)?
        .filter(|tip| tip.frame > session.base_frame && tip.frame <= cursor)
    else {
        return Ok(None);
    };
    let Some(number) = held_head(clock, filter)? else {
        return Ok(None);
    };
    let Some(head) = held_header(clock, filter, number)? else {
        return Ok(None);
    };
    let later = |header: &quil_types::proto::global::FrameHeader| {
        certified_generation(header).is_some_and(|generation| generation > session.generation)
    };
    let row = match held_header(clock, filter, tip.frame) {
        Ok(None) => RowAtTip::Missing,
        Err(_) => RowAtTip::Unreadable,
        Ok(Some(row)) if quil_crypto::poseidon::hash_bytes_to_32(&row.output)? == tip.digest => {
            RowAtTip::Matches
        }
        // A session's frames anchor at most the margin before the GLOBAL
        // frame that authorized it, which a view not showing it lies below.
        Ok(Some(row))
            if later(&row)
                || later(&head)
                || view.frame() < row.global_frame_number + GLOBAL_ANCHOR_SAFETY_MARGIN =>
        {
            RowAtTip::PerhapsLater
        }
        // An older session's frame, or one under a head this session
        // certified, is not what the state is built on.
        Ok(Some(row))
            if certified_generation(&row)
                .is_some_and(|generation| generation < session.generation)
                || certified_generation(&head) == Some(session.generation)
                || !built_on(clock, filter, &row, cursor) =>
        {
            RowAtTip::PerhapsLeftOver
        }
        Ok(Some(_)) => RowAtTip::Differs,
    };
    Ok(Some(HeadAtTip {
        generation: session.generation,
        tip: tip.frame,
        head: number,
        row,
        unproven: number > tip.frame && certified_generation(&head).is_none(),
    }))
}

/// One line for a worker whose head GLOBAL's executed frames do not vouch
/// for, its state having stood for `stood` and its last start refused with
/// `refusal`, which may be for another reason.
pub(crate) fn report_head_at_tip(
    filter: &[u8],
    head: &HeadAtTip,
    stood: std::time::Duration,
    refusal: &QuilError,
) {
    const REASON: &str = "shard head not vouched for by GLOBAL's executed frames";
    let differs = head.row == RowAtTip::Differs;
    let source: &[u8] = if differs { b"differs" } else { b"undecided" };
    let Some(occurrences) = crate::bounded_warn::due(REASON, filter, source) else {
        return;
    };
    tracing::warn!(
        filter = %hex::encode(filter),
        generation = head.generation,
        local_head = head.head,
        session_tip = head.tip,
        row_at_tip = head.row.text(),
        no_progress_secs = stood.as_secs(),
        start_refused_with = %refusal,
        occurrences,
        scope = "this node",
        action = if differs {
            "this worker's frame at session_tip is not the one GLOBAL executed, and no start \
             attempt replaces it: it ends once GLOBAL executes the shard past local_head, when \
             archive replays re-anchor the shard; if session_tip stays, report this line"
        } else {
            "not known to be wrong: the head may be this session's next frame, not executed yet; \
             it ends once GLOBAL executes the shard to local_head or a later certified frame \
             reaches this worker; if session_tip stays, report this line"
        },
        "GLOBAL's executed frames do not vouch for this worker's shard head, and its consensus may \
         stay stopped"
    );
}

/// Canonical `CommitteeHandoff` request for a finalized seal, ready for the
/// prover-message transport. Resubmission of the same seal is harmless.
pub fn submission(seal_bytes: &[u8], certificate: Vec<u8>) -> Result<Vec<u8>> {
    CertificateSubmission {
        seal: Seal::decode(seal_bytes)?,
        certificate,
    }
    .to_canonical_bytes()
}

/// The canonical GLOBAL `FrameHeader` of a finalized app frame, its
/// certificate carried in the signature field as the frame stores it: what a
/// member submits for the frame's work, and a seal's drain header.
pub fn canonical_header(frame: &quil_types::proto::global::AppShardFrame) -> Result<Vec<u8>> {
    let header = frame
        .header
        .as_ref()
        .ok_or_else(|| unavailable("stored frame has no header"))?;
    quil_execution::global_intrinsic::frame_header::FrameHeader {
        address: header.address.clone(),
        frame_number: header.frame_number,
        rank: header.rank,
        timestamp: header.timestamp,
        difficulty: header.difficulty,
        output: header.output.clone(),
        parent_selector: header.parent_selector.clone(),
        requests_root: header.requests_root.clone(),
        state_roots: header.state_roots.clone(),
        prover: header.prover.clone(),
        fee_multiplier_vote: header.fee_multiplier_vote as i64,
        public_key_signature_bls48581: header
            .public_key_signature_bls48581
            .as_ref()
            .map(|signature| signature.signature.clone())
            .unwrap_or_default(),
        storage_attestation_root: header.storage_attestation_root.clone(),
        global_frame_number: header.global_frame_number,
        storage_attestation: frame
            .storage_attestation
            .as_ref()
            .map(prost::Message::encode_to_vec)
            .unwrap_or_default(),
        fee_total: header.fee_total.clone(),
        settlements: header.settlements.clone(),
        accumulator: header.accumulator.clone(),
        spends: header.spends.clone(),
    }
    .to_canonical_bytes()
}

/// A finalized app frame that carried no requests, rebuilt from the header
/// a GLOBAL frame carries for it ([`canonical_header`], back as a proto
/// `FrameHeader`): the frame its members stored. That header carries the
/// committee's storage attestation, which the body holds beside its header
/// and whose header field stays empty, and a commonware certificate there
/// lacks the empty public key members store with it. The second value says
/// why the frame comes without the attestation its header commits to (a
/// member that held none submitted the header, or the bytes do not decode),
/// so its possession proof cannot be verified; `None` when it carries the
/// attestation or commits to none.
pub fn frame_from_carried_header(
    carried: &quil_types::proto::global::FrameHeader,
) -> (quil_types::proto::global::AppShardFrame, Option<String>) {
    use prost::Message;
    let mut header = carried.clone();
    let encoded = std::mem::take(&mut header.storage_attestation);
    if let Some(signature) = header
        .public_key_signature_bls48581
        .as_mut()
        .filter(|signature| {
            signature.public_key.is_none()
                && quil_cw_consensus::app_cert::unwrap_cert_from_header(&signature.signature)
                    .is_some()
        })
    {
        signature.public_key = Some(quil_types::proto::keys::Bls48581g2PublicKey {
            key_value: Vec::new(),
        });
    }
    let (storage_attestation, missing) = if encoded.is_empty() {
        let missing = (!header.storage_attestation_root.is_empty())
            .then(|| "the carried header holds no storage attestation".to_string());
        (None, missing)
    } else {
        match quil_types::proto::global::StorageAttestation::decode(encoded.as_slice()) {
            Ok(attestation) => (Some(attestation), None),
            Err(error) => (
                None,
                Some(format!(
                    "the carried storage attestation does not decode: {error}"
                )),
            ),
        }
    };
    (
        quil_types::proto::global::AppShardFrame {
            header: Some(header),
            requests: Vec::new(),
            storage_attestation,
        },
        missing,
    )
}

/// A finalized seal as submitted: the encoded submission, with the drain
/// headers GLOBAL needs to accept it (#699).
pub struct DrainedSeal {
    pub bytes: Vec<u8>,
    /// The source frame GLOBAL has executed through (its base before any).
    pub executed: u64,
    pub checkpoint: u64,
    pub attached: usize,
    /// Why the drain is what it is: `attached`, `partial` (the next
    /// [`MAX_DRAIN_HEADERS`](quil_execution::global_intrinsic::handoff::MAX_DRAIN_HEADERS)
    /// of more missing; a later submission brings the rest and the seal),
    /// `executed` (GLOBAL has the checkpoint), `inactive` (before the drain
    /// frame) or `too_many` (more missing than one submission carries, before
    /// the partial drain frame; the fence closes the session).
    pub reason: &'static str,
}

/// `base` (an encoded `CertificateSubmission`) with drain headers: the
/// source's stored frames from the one after GLOBAL's committed executed tip
/// through the sealed checkpoint (`handoff::SealSubmission`). GLOBAL accepts a
/// seal only once it has executed its checkpoint frame, and a sealed session's
/// last headers can miss their lockstep window for good. None are attached
/// when GLOBAL has executed the checkpoint or before the drain frame. When
/// more are missing than one submission carries, the next ones are (a partial
/// drain), from the partial drain frame; before it none are, and the fence
/// closes such a session.
pub fn drained_seal(
    global: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    base: &[u8],
) -> Result<DrainedSeal> {
    use quil_execution::global_intrinsic::handoff::{self as h, SealSubmission, MAX_DRAIN_HEADERS};
    let submission = CertificateSubmission::from_canonical_bytes(base)?;
    let view = CommittedView::capture(global)?;
    let id = submission.seal.session;
    let session =
        h::session(&view, &id)?.ok_or_else(|| unavailable("sealed session is not recorded"))?;
    let executed = h::session_tip(&view, &id)?.map_or(session.base_frame, |tip| tip.frame);
    let checkpoint = submission.seal.checkpoint.frame;
    let plain = |reason| DrainedSeal {
        bytes: base.to_vec(),
        executed,
        checkpoint,
        attached: 0,
        reason,
    };
    if executed >= checkpoint {
        return Ok(plain("executed"));
    }
    // The submission lands in a later GLOBAL frame than the one viewed.
    if view.frame().saturating_add(1) < h::seal_drain_frame() {
        return Ok(plain("inactive"));
    }
    let partial = checkpoint - executed > MAX_DRAIN_HEADERS as u64;
    if partial && view.frame().saturating_add(1) < h::seal_recovery_frame() {
        return Ok(plain("too_many"));
    }
    let through = if partial {
        executed + MAX_DRAIN_HEADERS as u64
    } else {
        checkpoint
    };
    let drain = (executed + 1..=through)
        .map(|number| {
            canonical_header(&clock.get_shard_clock_frame(&session.filter, number, false)?)
        })
        .collect::<Result<Vec<_>>>()?;
    let attached = drain.len();
    Ok(DrainedSeal {
        bytes: SealSubmission { submission, drain }.to_canonical_bytes()?,
        executed,
        checkpoint,
        attached,
        reason: if partial { "partial" } else { "attached" },
    })
}

/// One page of a shard's recorded outgoing records `[from, through]`, fetched
/// from an archive: contiguous from `from`, possibly shorter. Unauthenticated
/// until its chain is checked against a certified history root.
pub type OutgoingHistorySource = Arc<
    dyn Fn(
            Vec<u8>,
            u64,
            u64,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<FrameOutgoing>>> + Send>,
        > + Send
        + Sync,
>;

pub use quil_execution::global_intrinsic::handoff::history::FrameOutgoing;

/// Fetched history held before its chain is verified.
const MAX_FETCHED_HISTORY_BYTES: usize = 256 << 20;
/// Records written per commit when installing verified history.
const MAX_INSTALL_BATCH_BYTES: usize = 8 << 20;

/// Same-filter predecessors whose certified outgoing history must be audited
/// before this member can start the successor at its local checkpoint.
/// Fences supply no certified history root; their checkpoint is verified by
/// [`successor_state_matches`] instead of delaying startup for a history audit.
pub fn predecessor_history_sources(
    view: &CommittedView,
    session: &Session,
    cursor: u64,
) -> Result<Vec<(Session, Checkpoint)>> {
    let mut sources = Vec::new();
    for (source, checkpoint) in effective_origins(view, session)?.origins {
        if source.filter == session.filter
            && checkpoint.frame == cursor
            && !handoff::is_fenced(view, &source.id()?)?
        {
            sources.push((source, checkpoint));
        }
    }
    Ok(sources)
}

/// Install a same-filter predecessor's outgoing history this member cannot
/// re-derive locally (it joined through an archive-anchored jump, or its
/// records differ), fetched from an archive and accepted only if its chain
/// equals the predecessor's sealed, quorum-certified history root. A fenced
/// predecessor has no certified root and is skipped, as is a member whose
/// cursor is not at the sealed frame. Returns how many histories it installed.
pub async fn recover_sealed_history(
    global: &Arc<HypergraphCrdt>,
    shard: &Arc<HypergraphCrdt>,
    session: &Session,
    fetch: &OutgoingHistorySource,
) -> Result<usize> {
    let view = CommittedView::capture(global)?;
    let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&session.filter);
    let mut installed = 0;
    for (source, checkpoint) in effective_origins(&view, session)?.origins {
        if source.filter != session.filter
            || checkpoint.frame <= source.base_frame
            || handoff::is_fenced(&view, &source.id()?)?
        {
            continue;
        }
        let local = shard.capture_committed_shard(&session.filter)?;
        let cursor = local
            .records
            .read_record(&cursor_key)?
            .and_then(|bytes| bytes.as_slice().try_into().ok().map(u64::from_be_bytes));
        if cursor != Some(checkpoint.frame) {
            continue;
        }
        match handoff::history::root(local.records.as_ref(), &source, checkpoint.frame) {
            Ok(root) if root == checkpoint.history_root => continue,
            Ok(_) => {}
            Err(QuilError::ExecutionUnavailable(_)) => {}
            Err(error) => return Err(error),
        }
        let mut root = handoff::history::start(&source)?;
        let mut fetched = Vec::new();
        let mut bytes = 0usize;
        let mut next = source.base_frame + 1;
        while next <= checkpoint.frame {
            let page = fetch(session.filter.clone(), next, checkpoint.frame)
                .await
                .map_err(|error| match error {
                    QuilError::ExecutionUnavailable(message) => unavailable(format!(
                        "generation {} outgoing history (frames {}-{}, sealed root {}): {message}",
                        source.generation,
                        source.base_frame + 1,
                        checkpoint.frame,
                        hex::encode(&checkpoint.history_root[..8]),
                    )),
                    other => other,
                })?;
            if page.is_empty() {
                return Err(unavailable(format!(
                    "no archive served generation {}'s outgoing records from frame {next} through {}",
                    source.generation, checkpoint.frame,
                )));
            }
            for outgoing in page {
                if outgoing.frame != next || next > checkpoint.frame {
                    return Err(unavailable(
                        "archive outgoing history is not the requested range",
                    ));
                }
                root = handoff::history::link(root, &outgoing)?;
                bytes += outgoing.fees.len()
                    + outgoing.settlements.len()
                    + outgoing.spends.len()
                    + outgoing.digest.len()
                    + outgoing.report.len();
                if bytes > MAX_FETCHED_HISTORY_BYTES {
                    return Err(unavailable(
                        "predecessor outgoing history exceeds the fetch limit",
                    ));
                }
                fetched.push(outgoing);
                next += 1;
            }
        }
        if root != checkpoint.history_root {
            return Err(unavailable(
                "archive outgoing history does not match the sealed history root",
            ));
        }
        let mut batch = Vec::new();
        let mut batch_bytes = 0usize;
        for record in fetched
            .iter()
            .flat_map(|outgoing| outgoing.records(&session.filter))
        {
            batch_bytes += record.0.len() + record.1.len();
            batch.push(record);
            if batch_bytes >= MAX_INSTALL_BATCH_BYTES {
                shard.checkpoint_shard_records(
                    &session.filter,
                    &local.roots,
                    &cursor_key,
                    checkpoint.frame,
                    &batch,
                )?;
                batch.clear();
                batch_bytes = 0;
            }
        }
        if !batch.is_empty() {
            shard.checkpoint_shard_records(
                &session.filter,
                &local.roots,
                &cursor_key,
                checkpoint.frame,
                &batch,
            )?;
        }
        tracing::info!(
            filter = hex::encode(&session.filter), generation = source.generation,
            frames = fetched.len(), through = checkpoint.frame,
            "installed predecessor outgoing history fetched from an archive and matched to its sealed root",
        );
        installed += 1;
    }
    Ok(installed)
}

/// Frames past a checkpoint that [`own_session_chain`],
/// [`applied_old_lineage`] and [`earlier_sessions_head`] walk at most: a
/// longer local chain is not taken as the session's own, nor as an earlier
/// session's. Sessions seen on mainnet ran a few hundred frames past their
/// fence.
pub(crate) const MAX_OWN_CHAIN_FRAMES: u64 = 4096;

/// The prefix of [`fence_rewind`]'s refusal of the frames at a fence.
const FENCE_FRAMES_DIFFER: &str = "local frames at the fence differ from the fenced frame";

/// Why [`fence_rewind`] re-anchors a member whose frames past the fence
/// name its session's genesis but contradict its chain
/// ([`OwnChain::Broken`]).
pub(crate) const OWN_CHAIN_BROKEN: &str =
    "local frames past the fence do not form this session's chain";

/// What a member's frames past its session's fenced same-filter
/// predecessor checkpoint are ([`own_session_chain`]).
#[derive(Debug, PartialEq, Eq)]
pub enum OwnChain {
    /// The frames from the fence to the materialized cursor are the
    /// session's own: the first names the session's authorized genesis over
    /// the fenced frame, and each later one extends the one before it.
    Held,
    /// The frame after the fence does not name the session's genesis (or is
    /// absent): what lies past the fence is not the session's.
    NotOwn,
    /// The frame after the fence names the session's genesis, but the frames
    /// contradict its chain, for the reason given.
    Broken(String),
    /// The frame after the fence names the session's genesis, but this node
    /// holds too few of the frames to its head to verify the chain (one is
    /// missing, or more than [`MAX_OWN_CHAIN_FRAMES`] lie past the fence): a
    /// shard sync can supply them.
    Unverified(String),
}

/// An [`OwnChain::Held`] that one start found, for a session (its ID), a
/// materialized cursor and the digest of the frame there: the start's later
/// check reuses it instead of walking the frames again.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HeldOwnChain(Option<OwnChainHead>);

/// A session's ID, a materialized cursor and the digest of the frame there.
type OwnChainHead = ([u8; 32], u64, [u8; 32]);

/// The [`OwnChainHead`] of `session` at `cursor`; `None` without a frame
/// there.
fn own_chain_head(
    clock: &dyn ClockStore,
    session: &Session,
    cursor: u64,
) -> Result<Option<OwnChainHead>> {
    let head = frame_or_unread(clock, &session.filter, cursor, "own chain's head")
        .and_then(|frame| frame.header)
        .map(|header| quil_crypto::poseidon::hash_bytes_to_32(&header.output))
        .transpose()?;
    head.map(|head| session.id().map(|id| (id, cursor, head)))
        .transpose()
}

/// Whether [`ended_frames_floor_held`] found a session's own chain broken at
/// an [`OwnChainHead`]. Frames mended below that head go unseen until it
/// moves, and are held until then; a start, which must see them, reuses only
/// a [`HeldOwnChain`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JudgedOwnChain(Option<((OwnChainHead, bool), bool)>);

/// Whether [`own_session_chain`] is broken or, when the frame after
/// `checkpoint` is not held (`first_held`), the head is an earlier session's
/// ([`earlier_sessions_head`]), reusing and recording `judged`.
fn own_session_chain_broken(
    clock: &dyn ClockStore,
    session: &Session,
    checkpoint: &Checkpoint,
    cursor: u64,
    first_held: bool,
    judged: &mut JudgedOwnChain,
) -> Result<bool> {
    let head = own_chain_head(clock, session, cursor)?.map(|head| (head, first_held));
    if let Some((_, broken)) = judged.0.filter(|(at, _)| Some(*at) == head) {
        return Ok(broken);
    }
    let broken = if first_held {
        let chain = own_session_chain(clock, session, checkpoint, cursor)?;
        matches!(chain, OwnChain::Broken(_))
    } else {
        earlier_sessions_head(clock, session, checkpoint, cursor, None)?
    };
    if let Some(head) = head {
        judged.0 = Some((head, broken));
    }
    Ok(broken)
}

/// [`own_session_chain`], reusing and recording `held`.
fn own_session_chain_held(
    clock: &dyn ClockStore,
    session: &Session,
    checkpoint: &Checkpoint,
    cursor: u64,
    held: &mut HeldOwnChain,
) -> Result<OwnChain> {
    let key = own_chain_head(clock, session, cursor)?;
    if key.is_some() && held.0 == key {
        return Ok(OwnChain::Held);
    }
    let chain = own_session_chain(clock, session, checkpoint, cursor)?;
    if chain == OwnChain::Held {
        held.0 = key;
    }
    Ok(chain)
}

/// Lifecycle lines said once per process for a kind, shard filter, session
/// generation and fence frame: a start retried every 10 s repeated them.
/// Bounded; a full set starts over.
static SAID_ONCE: Mutex<std::collections::BTreeSet<(&'static str, Vec<u8>, u64, u64)>> =
    Mutex::new(std::collections::BTreeSet::new());
const MAX_SAID_ONCE: usize = 1024;

/// Whether this process has not yet said `kind` for `session` at `fence`.
fn first_said(kind: &'static str, session: &Session, fence: u64) -> bool {
    let mut said = SAID_ONCE.lock().unwrap_or_else(|e| e.into_inner());
    if said.len() >= MAX_SAID_ONCE {
        said.clear();
    }
    said.insert((kind, session.filter.clone(), session.generation, fence))
}

/// Whether this member's frames past `checkpoint`, the fenced checkpoint
/// `session` is based at, through materialized cursor `cursor`, are
/// `session`'s own chain. A session's first frame names its authorized
/// genesis, not the fenced frame; that genesis derives from the GLOBAL
/// authorization made after the fence, so no frame of the fenced session
/// names it. A member restarting inside its session holds such a chain
/// before GLOBAL has executed any of it, or while GLOBAL's executed tip lies
/// past its head. This only classifies frames this node already stored; it
/// accepts none.
pub fn own_session_chain(
    clock: &dyn ClockStore,
    session: &Session,
    checkpoint: &Checkpoint,
    cursor: u64,
) -> Result<OwnChain> {
    let fence = checkpoint.frame;
    // The clock store holds a shard's frame `n` only as a frame of that
    // shard at `n`: it refuses to commit any other there.
    let header = |number: u64| {
        frame_or_unread(clock, &session.filter, number, "own chain").and_then(|frame| frame.header)
    };
    let Some(first) = header(fence + 1).filter(|first| first.parent_selector == session.genesis)
    else {
        return Ok(OwnChain::NotOwn);
    };
    if session.base_frame != fence {
        return Ok(OwnChain::Broken(format!(
            "frame {} names this session's genesis, but the session is based at {}, not at the fence {fence}",
            fence + 1, session.base_frame,
        )));
    }
    let fenced = header(fence)
        .map(|fenced| quil_crypto::poseidon::hash_bytes_to_32(&fenced.output))
        .transpose()?;
    if fenced != Some(checkpoint.digest) {
        return Ok(OwnChain::Broken(format!(
            "local frame {fence} at the fence is not the fenced frame"
        )));
    }
    let past = cursor.saturating_sub(fence);
    if past > MAX_OWN_CHAIN_FRAMES {
        return Ok(OwnChain::Unverified(format!(
            "{past} frames past the fence exceed the {MAX_OWN_CHAIN_FRAMES} this check walks",
        )));
    }
    let mut parent = first;
    for number in fence + 2..=cursor {
        let Some(child) = header(number) else {
            return Ok(OwnChain::Unverified(format!(
                "no local frame {number} below the head {cursor}"
            )));
        };
        if !crate::frame_validator::app_frame_links_to_child(&parent, &child) {
            return Ok(OwnChain::Broken(format!(
                "local frame {number} does not extend frame {}",
                number - 1
            )));
        }
        parent = child;
    }
    Ok(OwnChain::Held)
}

/// The prefix of [`fence_rewind`]'s refusal of frames past a checkpoint
/// that name a looked-through session's genesis but are not its chain.
const ENDED_FRAMES_REFUSED: &str =
    "local frames past the checkpoint name a session GLOBAL ended at its base";

/// A frame header's pre-state roots: the state after the frame before it.
fn header_state_roots(header: &quil_types::proto::global::FrameHeader) -> Result<[[u8; 32]; 4]> {
    header
        .state_roots
        .iter()
        .map(|root| <[u8; 32]>::try_from(root.as_slice()).ok())
        .collect::<Option<Vec<_>>>()
        .and_then(|roots| roots.try_into().ok())
        .ok_or_else(|| {
            QuilError::Consensus(format!(
                "frame {} carries malformed state roots",
                header.frame_number
            ))
        })
}

/// A rewind refused because its target state is not retained here: a
/// member that pruned it, or never held it.
pub(crate) fn not_retained(error: &QuilError) -> bool {
    matches!(error, QuilError::ExecutionUnavailable(_))
        && error.to_string().contains("not retained here")
}

/// Rewind `filter`'s shard from its head `cursor` to frame `to`, whose
/// state has roots `roots`: state, cursor and clock head move back, and the
/// frames past `to` are deleted. Changes nothing when that state is not
/// retained here ([`not_retained`]). Stopped at any step, the next start
/// goes on: up to the cursor's move it rewinds again, for which it reads the
/// frames past `to`, so they go last; past it, the clock head still names
/// them ([`drop_unapplied_past_fence`]).
fn rewind_shard(
    shard: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    filter: &[u8],
    to: u64,
    cursor: u64,
    roots: &[[u8; 32]; 4],
) -> Result<()> {
    // Before anything moves: past the cursor's move no later start rewinds
    // the frames above it.
    let stored = held_head(clock, filter)?.unwrap_or(cursor);
    shard.rewind_app_shard(filter, roots)?;
    for frame in to + 1..=cursor {
        shard.invalidate_domain_shard_commit(frame, &filter[..32])?;
    }
    shard.checkpoint_frame_cursor(
        to,
        &quil_store::encoding::consensus_materialized_cursor_key(filter),
    )?;
    clock.move_shard_clock_head_back(filter, to, to + 1, cursor.max(stored) + 1)
}

/// Whether this member holds `session`'s frame at GLOBAL's executed tip
/// `tip` of it, past `checkpoint`, with its cursor at or past that tip: it
/// is on the session's own chain there, whatever its frames below hold (an
/// archive bootstrap onto the chain keeps the frames below its anchor).
fn holds_executed_tip(
    clock: &dyn ClockStore,
    session: &Session,
    checkpoint: &Checkpoint,
    tip: &Checkpoint,
    cursor: u64,
) -> bool {
    tip.frame > checkpoint.frame
        && cursor >= tip.frame
        && frame_or_unread(
            clock,
            &session.filter,
            tip.frame,
            "frame at the executed tip",
        )
        .and_then(|frame| frame.header)
        .and_then(|header| quil_crypto::poseidon::hash_bytes_to_32(&header.output).ok())
            == Some(tip.digest)
}

/// Whether the frames a member running `session` holds past `checkpoint`,
/// to its head `cursor`, are none of that session's: `first`, the one after
/// the checkpoint, names another parent than the session's genesis (the
/// fenced frame, which its own session's next frame extends, or the genesis
/// of a session ended at its base), wherever it anchors, and GLOBAL's
/// executed tip `executed` of the session does not vouch for the head
/// ([`holds_executed_tip`]). A start rewinds or re-anchors them
/// ([`fence_rewind`]), and reads them to do so ([`ended_frames_floor`]).
fn past_checkpoint_not_own(
    clock: &dyn ClockStore,
    session: &Session,
    checkpoint: &Checkpoint,
    first: &quil_types::proto::global::FrameHeader,
    executed: Option<&Checkpoint>,
    cursor: u64,
) -> bool {
    first.parent_selector != session.genesis
        && !executed.is_some_and(|tip| holds_executed_tip(clock, session, checkpoint, tip, cursor))
}

/// The session of `looked_through` whose frames a member running `session`
/// holds from `checkpoint` to its head `cursor`, with GLOBAL's executed tip
/// of `session`: `first`, its frame after the checkpoint, names that
/// session's genesis. `None` when it names none, or the frames are the
/// session's own ([`past_checkpoint_not_own`]).
fn held_ended_session<'a>(
    view: &CommittedView,
    clock: &dyn ClockStore,
    session: &Session,
    checkpoint: &Checkpoint,
    looked_through: &'a [Session],
    first: &quil_types::proto::global::FrameHeader,
    cursor: u64,
) -> Result<Option<(&'a Session, Option<Checkpoint>)>> {
    let Some(ended) = looked_through
        .iter()
        .find(|ended| first.parent_selector == ended.genesis)
    else {
        return Ok(None);
    };
    let executed = handoff::session_tip(view, &session.id()?)?;
    let held =
        past_checkpoint_not_own(clock, session, checkpoint, first, executed.as_ref(), cursor);
    Ok(held.then_some((ended, executed)))
}

/// The lowest frame a later start of `filter`'s current session needs of
/// those an engine left in `clock`'s store:
/// - the checkpoint that session starts from, when the frame after it is not
///   the session's, or names its genesis past a fence but the frames to the
///   materialized cursor break its chain ([`OwnChain::Broken`]).
///   [`fence_rewind`] reads the frame at the checkpoint and those past it to
///   rewind or re-anchor them; without them the start takes the member for
///   one that joined later, which votes on nothing over that state and links
///   no archive frame to it. Not when GLOBAL's executed tip is the frame at
///   the cursor ([`holds_executed_tip`]): the member goes on from there. A
///   tip below the cursor vouches for the head too, but only until it has
///   passed it, so the frames stay. When the frame after the checkpoint is
///   not held, certified ones linked to the cursor's tell whose they are
///   ([`earlier_sessions_head`]), and an earlier session's stay too;
/// - the materialized cursor, when the store holds later frames: the next
///   frame replayed links to the one there, whichever session runs now.
///
/// `None` when no engine materialized the shard in this store, or neither
/// holds. The first ends with that start, with that tip, or once GLOBAL has a
/// later session based at or past the cursor: no start rewinds to a
/// checkpoint below that. The
/// second ends only once the cursor reaches the latest frame: a member behind
/// a later session's base still replays from its cursor to catch up. Without
/// a start in this store the cursor stays, and every later frame stored is
/// held too: a store other engines' frames are copied to must not ask for a
/// shard those engines run elsewhere. An error when that cannot be read, or
/// no `global` is there to read it.
pub fn ended_frames_floor(
    global: Option<&Arc<HypergraphCrdt>>,
    clock: &dyn ClockStore,
    filter: &[u8],
) -> Result<Option<u64>> {
    ended_frames_floor_held(global, clock, filter, &mut JudgedOwnChain::default())
}

/// [`ended_frames_floor`], reusing and recording in `judged` what the
/// session's own chain is: walking [`MAX_OWN_CHAIN_FRAMES`] frames takes
/// seconds.
pub fn ended_frames_floor_held(
    global: Option<&Arc<HypergraphCrdt>>,
    clock: &dyn ClockStore,
    filter: &[u8],
    judged: &mut JudgedOwnChain,
) -> Result<Option<u64>> {
    let txn = clock.new_transaction(false)?;
    let cursor = txn.get(&quil_store::encoding::consensus_materialized_cursor_key(
        filter,
    ));
    let _ = txn.abort();
    let Some(cursor) = cursor? else {
        return Ok(None);
    };
    let cursor = <[u8; 8]>::try_from(cursor.as_slice())
        .map(u64::from_be_bytes)
        .map_err(|_| QuilError::Store("malformed materialized cursor".into()))?;
    let global =
        global.ok_or_else(|| QuilError::ExecutionUnavailable("no GLOBAL state to read".into()))?;
    let view = CommittedView::capture(global)?;
    let Some(session) = handoff::head(&view, filter)? else {
        return Ok(None);
    };
    let latest = clock.get_latest_shard_clock_frame_number(filter)?;
    let mut floor = latest.filter(|&latest| latest > cursor).map(|_| cursor);
    let executed = handoff::session_tip(&view, &session.id()?)?;
    for (source, checkpoint) in effective_origins(&view, &session)?.origins {
        if source.filter != filter || cursor <= checkpoint.frame {
            continue;
        }
        let first = match clock.get_shard_clock_frame_header(filter, checkpoint.frame + 1) {
            Ok(first) => Some(first),
            Err(QuilError::NotFound(_)) => None,
            Err(error) => return Err(error),
        };
        let tip = executed.as_ref().filter(|tip| tip.frame > checkpoint.frame);
        if tip.is_some_and(|tip| {
            tip.frame == cursor && holds_executed_tip(clock, &session, &checkpoint, tip, cursor)
        }) {
            continue;
        }
        // Without a tip past the checkpoint no prune reaches these frames.
        let first_held = first.is_some();
        let mut broken = || -> Result<bool> {
            Ok(tip.is_some()
                && (!first_held || handoff::is_fenced(&view, &source.id()?)?)
                && own_session_chain_broken(
                    clock,
                    &session,
                    &checkpoint,
                    cursor,
                    first_held,
                    judged,
                )?)
        };
        if first.is_some_and(|first| first.parent_selector != session.genesis) || broken()? {
            floor = Some(floor.map_or(checkpoint.frame, |low| low.min(checkpoint.frame)));
        }
    }
    Ok(floor)
}

/// [`fence_rewind`] of a member holding, past `checkpoint`, the frames of a
/// session [`effective_origins`] looked through to it (`looked_through`).
/// GLOBAL ended that session at its base, this checkpoint, having executed
/// none of its frames, and authorized this session from the checkpoint:
/// the frames are discarded whether the checkpoint was sealed or fenced.
/// Rewinds to the checkpoint when the frame after it names that session's
/// genesis over the checkpoint frame, with the checkpoint's state where the
/// checkpoint certifies one (a fence at a tip carries no roots), and the
/// frames to the head `cursor` extend it. `None` when that frame names no
/// looked-through session's genesis, or GLOBAL's executed tip of this
/// session vouches for the member's head ([`holds_executed_tip`]). Frames
/// it cannot verify here (no or another frame at the checkpoint, a hole, a
/// chain that does not link or is too long to walk, another pre-state) are
/// unrewindable, for a re-anchor at the checkpoint to replace. A member
/// behind GLOBAL's executed tip whose frames below an archive anchor are the
/// ended session's is such a case: it is re-anchored rather than caught up.
/// Frames of a session GLOBAL executed are refused.
fn rewind_looked_through(
    view: &CommittedView,
    shard: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    session: &Session,
    checkpoint: &Checkpoint,
    looked_through: &[Session],
    cursor: u64,
) -> Result<Option<FenceRewind>> {
    let header = |number: u64| {
        frame_or_unread(clock, &session.filter, number, "ended session's frames")
            .and_then(|frame| frame.header)
    };
    let Some(first) = header(checkpoint.frame + 1) else {
        return Ok(None);
    };
    let Some((ended, executed)) = held_ended_session(
        view,
        clock,
        session,
        checkpoint,
        looked_through,
        &first,
        cursor,
    )?
    else {
        return Ok(None);
    };
    let tip = executed.as_ref().map(|tip| tip.frame);
    let refuse = |detail: String| {
        fence_refusal(
            ENDED_FRAMES_REFUSED,
            &format!("generation {}: {detail}", ended.generation),
            session,
            cursor,
            tip,
        )
    };
    let unrewindable =
        |reason: &'static str, error: Option<QuilError>| -> Result<Option<FenceRewind>> {
            Ok(Some(FenceRewind::Unrewindable {
                fence: UnrewindableFence {
                    generation: session.generation,
                    local_head: cursor,
                    fence: checkpoint.frame,
                    session_tip: tip,
                    reason,
                },
                error,
            }))
        };
    // GLOBAL ends a session at its base only while it has executed none of
    // its frames; frames it executed are never discarded.
    if handoff::session_tip(view, &ended.id()?)?.is_some() {
        return Err(refuse("GLOBAL executed frames of the session".into()));
    }
    let at_checkpoint = header(checkpoint.frame)
        .map(|frame| quil_crypto::poseidon::hash_bytes_to_32(&frame.output))
        .transpose()?;
    match at_checkpoint {
        None => {
            let reason = match held_header(clock, &session.filter, checkpoint.frame) {
                Err(_) => "local frame at the checkpoint cannot be read",
                Ok(_) => "no local frame at the checkpoint",
            };
            return unrewindable(reason, None);
        }
        Some(digest) if digest != checkpoint.digest => {
            return unrewindable(
                "local frame at the checkpoint is not the checkpoint's",
                None,
            );
        }
        Some(_) => {}
    }
    // The walk that tells a session's own frames past its base, here for
    // the looked-through session's.
    match own_session_chain(clock, ended, checkpoint, cursor)? {
        OwnChain::Held => {}
        OwnChain::NotOwn => return Ok(None),
        OwnChain::Broken(_) => {
            return unrewindable(
                "local frames past the checkpoint do not form the ended session's chain",
                None,
            );
        }
        OwnChain::Unverified(_) => {
            return unrewindable("local frames past the checkpoint are incomplete", None)
        }
    }
    let roots = header_state_roots(&first)?;
    if checkpoint.state_roots != [[0; 32]; 4]
        && !holds_shard_roots(&session.filter, &roots, &checkpoint.state_roots)
    {
        return unrewindable(
            "local frame after the checkpoint starts from state other than the checkpoint's",
            None,
        );
    }
    match rewind_shard(
        shard,
        clock,
        &session.filter,
        checkpoint.frame,
        cursor,
        &roots,
    ) {
        Ok(()) => {}
        Err(error) if not_retained(&error) => {
            return unrewindable("checkpoint state not retained locally", Some(error))
        }
        Err(error) => return Err(error),
    }
    tracing::warn!(
        filter = hex::encode(&session.filter), generation = session.generation,
        ended_generation = ended.generation, from = cursor, to = checkpoint.frame,
        "rewound shard state past the frames of a session GLOBAL ended at its base without executing them",
    );
    Ok(Some(FenceRewind::Rewound(checkpoint.frame)))
}

/// A refusal of a member's frames past a fence: `prefix`, `detail`, and the
/// shard, session, local head and GLOBAL's executed tip of the session.
fn fence_refusal(
    prefix: &str,
    detail: &str,
    session: &Session,
    cursor: u64,
    tip: Option<u64>,
) -> QuilError {
    QuilError::Consensus(format!(
        "{prefix}: {detail} (filter {}, generation {}, local_head {cursor}, session_tip {})",
        hex::encode(&session.filter),
        session.generation,
        tip.map_or_else(|| "none".to_string(), |tip| tip.to_string()),
    ))
}

/// A successor may vote only over the state its sources ended at. For a source
/// on this same filter the local committed roots at the checkpoint frame must
/// equal the sealed roots exactly, and the local outgoing history must
/// re-derive the sealed, quorum-certified history root: a member that cannot
/// (it joined through an archive-anchored jump) first recovers it from
/// certified headers or an archive ([`recover_sealed_history`]), and abstains
/// until it has. Other shapes (split child, merged parent) are authenticated by
/// the shard sync that stages their data, pinned to the sources' sealed roots
/// ([`origin_anchors`]); this check cannot compare a sub-range against the
/// source's whole-range roots. Where no source state is certified (a fenced
/// source, a first session) or an archive no longer resolves it, the staged
/// data is unauthenticated and the committee's first header attests it.
///
/// A source GLOBAL fenced after its closing timeout has no certified history
/// root and, for a fence at its executed tip, no certified post-state roots.
/// Its successor requires the member to hold exactly the fenced frame, the
/// frame the fence names, and accepts it without a history comparison; the
/// successor committee's first header then attests the roots.
pub fn successor_state_matches(
    global: &Arc<HypergraphCrdt>,
    shard: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    session: &Session,
) -> Result<()> {
    successor_state_matches_held(global, shard, clock, session, &mut HeldOwnChain::default())
}

/// [`successor_state_matches`], reusing the own chain the start's
/// [`fence_rewind_held`] found.
pub fn successor_state_matches_held(
    global: &Arc<HypergraphCrdt>,
    shard: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    session: &Session,
    held: &mut HeldOwnChain,
) -> Result<()> {
    let view = CommittedView::capture(global)?;
    for (source, checkpoint) in effective_origins(&view, session)?.origins {
        if source.filter != session.filter {
            continue;
        }
        let local = shard.capture_committed_shard(&session.filter)?;
        let recorded = local
            .records
            .read_record(&quil_store::encoding::consensus_materialized_cursor_key(
                &session.filter,
            ))?
            .and_then(|bytes| bytes.as_slice().try_into().ok().map(u64::from_be_bytes));
        let cursor = recorded.unwrap_or(0);
        if cursor < checkpoint.frame {
            return Err(unavailable(PREDECESSOR_UNRECOVERED));
        }
        if handoff::is_fenced(&view, &source.id()?)? {
            if cursor > checkpoint.frame {
                // Past the fence is this session's own chain when GLOBAL has
                // executed the session's frames past it and the local frame
                // at that tip is the one GLOBAL executed: a member restarting
                // inside a successor it already ran. Refusing it would stop the
                // shard, every member refusing itself at a restart. Otherwise the member executed
                // predecessor frames the fence discarded.
                // A member behind that tip (a new joiner synced between the
                // fence and it, or a member restarted while its session ran
                // on) catches up first. Before GLOBAL has executed any of the
                // session's frames, a member holding them as the session's
                // own chain ([`own_session_chain`]) resumes too.
                let own_tip = handoff::session_tip(&view, &session.id()?)?
                    .filter(|tip| tip.frame > checkpoint.frame);
                let tip = own_tip.as_ref().map(|tip| tip.frame);
                if let Some(tip) = tip.filter(|tip| cursor < *tip) {
                    return Err(unavailable(format!(
                        "behind this session's executed frames (local_head {cursor}, session_tip {tip})",
                    )));
                }
                let executed = own_tip.and_then(|tip| {
                    let frame = frame_or_unread(
                        clock,
                        &session.filter,
                        tip.frame,
                        "start check at the executed tip",
                    )?;
                    let digest =
                        quil_crypto::poseidon::hash_bytes_to_32(&frame.header?.output).ok()?;
                    Some(digest == tip.digest)
                });
                let refusal = match executed {
                    Some(true) => None,
                    Some(false) => Some("the local frame at this session's executed tip is not the one GLOBAL executed".to_string()),
                    None if tip.is_some() => Some("no local frame at this session's executed tip".to_string()),
                    None => {
                        let chain =
                            own_session_chain_held(clock, session, &checkpoint, cursor, held)?;
                        report_joiner_refused(session, checkpoint.frame, cursor, &chain);
                        match chain {
                            OwnChain::Held => None,
                            OwnChain::NotOwn => Some("the frames past it are not this session's, which GLOBAL has not executed".to_string()),
                            OwnChain::Broken(reason) | OwnChain::Unverified(reason) => Some(reason),
                        }
                    }
                };
                if let Some(detail) = refusal {
                    return Err(fence_refusal(
                        "local state is past the predecessor's fenced checkpoint",
                        &detail,
                        session,
                        cursor,
                        tip,
                    ));
                }
                if first_said("own-frames-past-fence", session, checkpoint.frame) {
                    tracing::info!(
                        filter = hex::encode(&session.filter), generation = session.generation,
                        fence = checkpoint.frame, local_head = cursor,
                        session_tip = %tip.map_or_else(|| "none".to_string(), |tip| tip.to_string()),
                        "this session's own frames past its fenced predecessor's checkpoint pass the fence check",
                    );
                }
                continue;
            }
            if checkpoint.state_roots != [[0; 32]; 4]
                && !holds_shard_roots(&session.filter, &local.roots, &checkpoint.state_roots)
            {
                return Err(QuilError::Consensus(
                    "local state differs from the predecessor's fenced checkpoint".into(),
                ));
            }
            let digest = if cursor == source.base_frame {
                source.genesis
            } else {
                let frame = clock.get_shard_clock_frame(&session.filter, cursor, false)?;
                let header = frame
                    .header
                    .ok_or_else(|| unavailable("fenced frame has no header"))?;
                quil_crypto::poseidon::hash_bytes_to_32(&header.output)?
            };
            if digest != checkpoint.digest {
                return Err(QuilError::Consensus(
                    "local frame at the fence differs from the fenced frame".into(),
                ));
            }
            // An accepted lifecycle state, not a fault: said once, though a
            // worker refused later in its start, such as one not seated,
            // repeats this check every 10 s.
            if first_said("fenced-predecessor-accepted", session, cursor) {
                tracing::info!(
                    filter = hex::encode(&session.filter), generation = session.generation, frame = cursor,
                    "predecessor was fenced after its closing timeout; accepting its checkpoint without \
                     a certified history root",
                );
            }
            continue;
        }
        // Past a sealed checkpoint lies this session's own chain, whose first
        // frame names its genesis.
        if cursor > checkpoint.frame {
            let first = frame_or_unread(
                clock,
                &session.filter,
                checkpoint.frame + 1,
                "start check past a sealed checkpoint",
            )
            .and_then(|frame| frame.header);
            // A frame there naming another genesis, such as a looked-through
            // session's that [`fence_rewind`] discards, carries state GLOBAL
            // never executed, unless GLOBAL's executed tip of this session
            // vouches for the head above it ([`holds_executed_tip`]). A member
            // behind that tip catches up first. A member holding no frame
            // there, such as an archive-anchored joiner, is not checked here:
            // [`fence_rewind`] judges it by the frames it holds.
            if let Some(first) = first.filter(|first| first.parent_selector != session.genesis) {
                let own_tip = handoff::session_tip(&view, &session.id()?)?;
                let tip = own_tip.as_ref().map(|tip| tip.frame);
                if !own_tip
                    .as_ref()
                    .is_some_and(|own| holds_executed_tip(clock, session, &checkpoint, own, cursor))
                {
                    if let Some(tip) = tip.filter(|tip| *tip > checkpoint.frame && cursor < *tip) {
                        return Err(unavailable(format!(
                            "behind this session's executed frames (local_head {cursor}, session_tip {tip})",
                        )));
                    }
                    return Err(fence_refusal(
                        "local state is past the predecessor's sealed checkpoint",
                        &format!(
                            "local frame {} names parent {}, not this session's genesis {}",
                            first.frame_number,
                            hex::encode(&first.parent_selector),
                            hex::encode(session.genesis),
                        ),
                        session,
                        cursor,
                        tip,
                    ));
                }
            }
        }
        if cursor == checkpoint.frame {
            if !holds_shard_roots(&session.filter, &local.roots, &checkpoint.state_roots) {
                // This member does not hold the state its predecessor sealed
                // (it never held the range, or holds another version). As a
                // recoverable gap it requests the shard sync, which installs
                // the state from an archive pinned to the sealed roots
                // ([`sealed_state_mismatch`]); as a consensus error it retried
                // the same comparison forever. The refusal names both roots.
                return Err(unavailable(
                    SealedStateMismatch {
                        generation: source.generation,
                        frame: checkpoint.frame,
                        local_roots: local.roots,
                        sealed_roots: checkpoint.state_roots,
                    }
                    .to_string(),
                ));
            }
            // A shard that never materialized a frame has no cursor record; its
            // history is the chain's starting value, as the parent reader has it.
            let history = match recorded {
                Some(_) => handoff::history::root(local.records.as_ref(), &source, cursor)?,
                None => handoff::history::start(&source)?,
            };
            if history != checkpoint.history_root {
                return Err(QuilError::Consensus(
                    "local outgoing history differs from the predecessor's sealed history".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Why [`successor_state_matches`] refuses a member at its same-filter
/// predecessor's sealed checkpoint that holds other state there.
pub const SEALED_STATE_DIFFERS: &str =
    "local state differs from the predecessor's sealed checkpoint";

/// A member whose committed cursor is at its same-filter predecessor's
/// sealed checkpoint, with committed roots other than the sealed ones
/// ([`sealed_state_mismatch`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedStateMismatch {
    /// The predecessor's generation.
    pub generation: u64,
    /// The frame its seal names, at which this member's cursor is.
    pub frame: u64,
    /// This member's committed roots.
    pub local_roots: [[u8; 32]; 4],
    pub sealed_roots: [[u8; 32]; 4],
}

impl SealedStateMismatch {
    /// The first four bytes of each of `roots`, in hex.
    pub fn prefixes(roots: &[[u8; 32]; 4]) -> String {
        roots
            .iter()
            .map(|root| hex::encode(&root[..4]))
            .collect::<Vec<_>>()
            .join(",")
    }
}

impl std::fmt::Display for SealedStateMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{SEALED_STATE_DIFFERS} (generation {} sealed at frame {}: committed roots here {}, sealed roots {})",
            self.generation, self.frame, Self::prefixes(&self.local_roots), Self::prefixes(&self.sealed_roots))
    }
}

/// The [`SealedStateMismatch`] for which [`successor_state_matches`] refuses
/// a member of `filter`'s current session, if any: its committed cursor is at
/// a same-filter origin's sealed (not fenced) checkpoint, the origins taken
/// as [`effective_origins`] gives them, and its committed roots are not the
/// sealed ones. Such a member has no frame to replay: the shard sync installs
/// the sealed state, pinned to its roots, instead.
pub fn sealed_state_mismatch(
    global: &Arc<HypergraphCrdt>,
    shard: &Arc<HypergraphCrdt>,
    filter: &[u8],
) -> Result<Option<SealedStateMismatch>> {
    let view = CommittedView::capture(global)?;
    let Some(session) = handoff::head(&view, filter)? else {
        return Ok(None);
    };
    let origins = match effective_origins(&view, &session) {
        Ok(effective) => effective.origins,
        Err(QuilError::ExecutionUnavailable(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    for (source, checkpoint) in origins {
        if source.filter != filter || handoff::is_fenced(&view, &source.id()?)? {
            continue;
        }
        let local = shard.capture_committed_shard(filter)?;
        let cursor = local
            .records
            .read_record(&quil_store::encoding::consensus_materialized_cursor_key(
                filter,
            ))?
            .and_then(|bytes| bytes.as_slice().try_into().ok().map(u64::from_be_bytes))
            .unwrap_or(0);
        if cursor == checkpoint.frame
            && !holds_shard_roots(filter, &local.roots, &checkpoint.state_roots)
        {
            return Ok(Some(SealedStateMismatch {
                generation: source.generation,
                frame: checkpoint.frame,
                local_roots: local.roots,
                sealed_roots: checkpoint.state_roots,
            }));
        }
    }
    Ok(None)
}

/// A session's origins as the state it starts from: each same-filter origin
/// that sealed or was fenced at its own base, never having produced a frame,
/// is replaced by that origin's own origins, again and again. Such a
/// checkpoint names only its genesis; its roots are what its closing members
/// held, which nothing checked. Members that had not staged the shard's data
/// sealed their partial roots that way, and every successor then required
/// them, for good. Looking through gives the state the origin was authorized
/// from: the same roots when its members held them, the certified roots below
/// otherwise. Generation zero is not looked through: its base is a certified
/// legacy frame. Each looked-through origin is its successor's predecessor,
/// one generation below it, so the walk ends without a step limit: a limit
/// refused every session of a shard whose committees had sealed at their
/// base more often, and each refused session sealed at its base in turn.
pub struct EffectiveOrigins {
    pub origins: Vec<(Session, quil_cw_consensus::handoff::Checkpoint)>,
    /// A looked-through origin had no origins of its own (a first session):
    /// part of the state was never certified.
    pub uncertified: bool,
    /// The same-filter sessions looked through. Each ended at its base, the
    /// checkpoint frame of the origin it was based at, so GLOBAL executed
    /// none of its frames: a member's frames of one past that checkpoint
    /// are discarded ([`fence_rewind`]).
    pub looked_through: Vec<Session>,
}

pub fn effective_origins(view: &CommittedView, session: &Session) -> Result<EffectiveOrigins> {
    let start = session.id()?;
    let mut origins = Vec::new();
    let mut uncertified = false;
    let mut looked_through = Vec::new();
    let mut pending = vec![(start, session.generation)];
    while let Some((id, generation)) = pending.pop() {
        let direct = handoff::origins(view, &id)?;
        if direct.is_empty() && id != start {
            uncertified = true;
        }
        for (source, checkpoint) in direct {
            let at_base = source.filter == session.filter
                && source.generation != 0
                && checkpoint.frame == source.base_frame
                && checkpoint.digest == source.genesis;
            if at_base {
                if source.generation >= generation {
                    return Err(QuilError::Store(
                        "a same-filter origin does not precede its successor".into(),
                    ));
                }
                pending.push((source.id()?, source.generation));
                looked_through.push(source);
            } else {
                origins.push((source, checkpoint));
            }
        }
    }
    Ok(EffectiveOrigins {
        origins,
        uncertified,
        looked_through,
    })
}

/// The digest (`poseidon(output)`) GLOBAL committed for `filter`'s frame
/// `number`: the executed tip of the shard's current session or of a
/// same-filter origin, or the checkpoint an origin sealed or was fenced at.
/// GLOBAL verified that frame's certificate when it executed or sealed it, so
/// a frame whose output hashes to this digest is authenticated by committed
/// state even when it carries no certificate of its own (a frame final only
/// through a descendant, or a sealed session's last frame).
pub fn committed_frame_digest(
    global: &Arc<HypergraphCrdt>,
    filter: &[u8],
    number: u64,
) -> Result<Option<[u8; 32]>> {
    committed_frame_digest_in(&CommittedView::capture(global)?, filter, number, false)
}

/// The identity GLOBAL committed at `number` of `filter`: the head's
/// lookup ([`committed_frame_digest_looked_through_in`]), else the frame a
/// session based there follows ([`sealed_frame_digest_in`]), which finds a
/// sealed last frame below a later session boundary.
pub fn committed_or_sealed_digest_in(
    view: &CommittedView,
    filter: &[u8],
    number: u64,
) -> Result<Option<[u8; 32]>> {
    if let Some(digest) = committed_frame_digest_looked_through_in(view, filter, number)? {
        return Ok(Some(digest));
    }
    sealed_frame_digest_in(view, filter, number)
}

/// [`committed_or_sealed_digest_in`] read from GLOBAL's current state.
pub fn committed_or_sealed_digest(
    global: &Arc<HypergraphCrdt>,
    filter: &[u8],
    number: u64,
) -> Result<Option<[u8; 32]>> {
    committed_or_sealed_digest_in(&CommittedView::capture(global)?, filter, number)
}

/// [`committed_frame_digest`] read from a captured `view`, with the origins
/// taken as [`effective_origins`] gives them: a same-filter session sealed or
/// fenced at its base, never having run, is looked through to the checkpoint
/// below it. A shard whose successors each closed at the sealed checkpoint
/// without a frame of their own has only such sessions as direct origins,
/// which name no frame.
pub fn committed_frame_digest_looked_through_in(
    view: &CommittedView,
    filter: &[u8],
    number: u64,
) -> Result<Option<[u8; 32]>> {
    committed_frame_digest_in(view, filter, number, true)
}

fn committed_frame_digest_in(
    view: &CommittedView,
    filter: &[u8],
    number: u64,
    look_through: bool,
) -> Result<Option<[u8; 32]>> {
    let Some(head) = handoff::head(view, filter)? else {
        return Ok(None);
    };
    let tip_of = |session: &Session| -> Result<Option<[u8; 32]>> {
        Ok(handoff::session_tip(view, &session.id()?)?
            .filter(|tip| tip.frame == number)
            .map(|tip| tip.digest))
    };
    if let Some(digest) = tip_of(&head)? {
        return Ok(Some(digest));
    }
    let origins = match look_through.then(|| effective_origins(view, &head)) {
        Some(Ok(effective)) => effective.origins,
        Some(Err(QuilError::ExecutionUnavailable(_))) | None => {
            handoff::origins(view, &head.id()?)?
        }
        Some(Err(error)) => return Err(error),
    };
    for (source, checkpoint) in origins {
        if source.filter != filter {
            continue;
        }
        if checkpoint.frame == number && checkpoint.frame != source.base_frame {
            return Ok(Some(checkpoint.digest));
        }
        // Frames an origin executed past its checkpoint are not this
        // shard's history: its successor continues from the checkpoint.
        if number > checkpoint.frame {
            continue;
        }
        if let Some(digest) = tip_of(&source)? {
            return Ok(Some(digest));
        }
    }
    Ok(None)
}

/// What a session's first frame follows ([`sealed_at`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sealed {
    /// The frame at the session's base, by identity (`poseidon(output)`):
    /// the checkpoint its predecessor sealed there, looked through
    /// predecessors that closed at their base without a frame of their own;
    /// for a generation-0 (legacy source) session, the legacy tip it is
    /// based at.
    Frame([u8; 32]),
    /// No frame: the shard's first session, based at frame 0.
    First,
}

fn inconsistent_session(session: &Session, what: &str) -> QuilError {
    QuilError::Store(format!(
        "committee session generation {} based at {}: {what}",
        session.generation, session.base_frame
    ))
}

/// The frame `session`'s first frame follows: the frame at its base, which
/// that first frame names only through the session's genesis. Answers are
/// immutable once found (a session is sealed once and its checkpoint never
/// changes), so they are kept in `memo` by session id, for the session and
/// every predecessor looked through; an `Err` is never kept. `Err` when the
/// records the session's creation required are missing or disagree.
pub fn sealed_at(
    view: &CommittedView,
    session: &Session,
    memo: &mut std::collections::HashMap<[u8; 32], Sealed>,
) -> Result<Sealed> {
    let mut looked_through = Vec::new();
    let mut current = session.clone();
    let answer = loop {
        let id = current.id()?;
        if let Some(&answer) = memo.get(&id) {
            break answer;
        }
        looked_through.push(id);
        // A legacy source is based at the legacy tip, whose checkpoint
        // digest is its genesis: the frame there, with no record to read.
        if current.generation == 0 {
            break Sealed::Frame(current.genesis);
        }
        let Some(previous_generation) = current.generation.checked_sub(1) else {
            return Err(inconsistent_session(&current, "no previous generation"));
        };
        let previous = handoff::session_at_generation(view, &current.filter, previous_generation)?;
        let Some(previous) = previous else {
            if current.generation == 1 && current.base_frame == 0 {
                break Sealed::First;
            }
            return Err(inconsistent_session(
                &current,
                "its previous session is not recorded",
            ));
        };
        let Some(checkpoint) = handoff::closed_checkpoint(view, &previous.id()?)? else {
            return Err(inconsistent_session(
                &current,
                "its previous session is not sealed",
            ));
        };
        if checkpoint.frame != current.base_frame {
            return Err(inconsistent_session(
                &current,
                "its previous session sealed at another frame",
            ));
        }
        let never_ran = previous.generation != 0
            && checkpoint.frame == previous.base_frame
            && checkpoint.digest == previous.genesis;
        if !never_ran {
            break Sealed::Frame(checkpoint.digest);
        }
        current = previous;
    };
    for id in looked_through {
        memo.insert(id, answer);
    }
    Ok(answer)
}

/// The identity of `filter`'s frame `number` as a session based there
/// follows it ([`sealed_at`]): GLOBAL sealed that frame when it closed the
/// session before. Read from the head down to the first session based
/// below `number`, as bases never decrease with generation. Finds a sealed
/// last frame [`committed_frame_digest_looked_through_in`] misses: one the
/// head's origins do not name, below a later boundary.
pub fn sealed_frame_digest_in(
    view: &CommittedView,
    filter: &[u8],
    number: u64,
) -> Result<Option<[u8; 32]>> {
    let Some(head) = handoff::head(view, filter)? else {
        return Ok(None);
    };
    let mut memo = std::collections::HashMap::new();
    for generation in (0..=head.generation).rev() {
        let Some(session) = handoff::session_at_generation(view, filter, generation)? else {
            continue;
        };
        if session.base_frame < number {
            break;
        }
        if session.base_frame == number {
            return Ok(match sealed_at(view, &session, &mut memo)? {
                Sealed::Frame(digest) => Some(digest),
                Sealed::First => None,
            });
        }
    }
    Ok(None)
}

/// The frame GLOBAL has executed `filter`'s current session through: its
/// recorded tip, else its base (nothing executed yet). `None` without a
/// session.
pub fn committed_tip(global: &Arc<HypergraphCrdt>, filter: &[u8]) -> Result<Option<u64>> {
    committed_tip_in(&CommittedView::capture(global)?, filter)
}

/// [`committed_tip`] read from a captured `view`.
pub fn committed_tip_in(view: &CommittedView, filter: &[u8]) -> Result<Option<u64>> {
    Ok(committed_tip_record_in(view, filter)?.map(|tip| tip.frame))
}

/// A shard's [`committed_tip`] and the session it is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommittedTip {
    pub session: [u8; 32],
    pub frame: u64,
    /// The identity of the frame executed there; `None` at the session's
    /// base, where [`committed_or_sealed_digest_in`] finds it.
    pub digest: Option<[u8; 32]>,
}

/// [`committed_tip_in`] with its session and digest.
pub fn committed_tip_record_in(
    view: &CommittedView,
    filter: &[u8],
) -> Result<Option<CommittedTip>> {
    let Some(head) = handoff::head(view, filter)? else {
        return Ok(None);
    };
    let session = head.id()?;
    let executed = handoff::session_tip(view, &session)?;
    Ok(Some(CommittedTip {
        session,
        frame: executed.as_ref().map_or(head.base_frame, |tip| tip.frame),
        digest: executed.map(|tip| tip.digest),
    }))
}

/// Why [`frames_committed`] cannot answer for a shard without a session.
const ORIGINS_UNNAMED: &str =
    "the shard has no session yet to name the shards its state comes from";

/// Whether `error` is [`frames_committed`]'s wait for GLOBAL to say: its
/// state is not here yet, or names no session of the shard. A store that
/// cannot be read is no wait.
pub fn frames_not_known_yet(error: &QuilError) -> bool {
    handoff::global_state_not_ready(error)
        || matches!(error, QuilError::ExecutionUnavailable(m) if m == ORIGINS_UNNAMED)
}

/// Whether GLOBAL committed a frame of `filter`, or of a shard its state
/// comes from: a split or merge starts a new filter at frame 0 over the
/// frames of the shards it replaces. An error while that is not known: no
/// GLOBAL view, or a shard of a managed application without a session yet.
pub fn frames_committed(global: &Arc<HypergraphCrdt>, filter: &[u8]) -> Result<bool> {
    let view = CommittedView::capture(global)?;
    let Some(tip) = committed_tip_record_in(&view, filter)? else {
        if handoff::legacy::pending(&view, filter)? {
            return Ok(true);
        }
        if handoff::manages_application(&view, filter)? {
            return Err(QuilError::ExecutionUnavailable(ORIGINS_UNNAMED.into()));
        }
        return Ok(false);
    };
    if tip.frame > 0 {
        return Ok(true);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut pending = vec![tip.session];
    while let Some(session) = pending.pop() {
        if !seen.insert(session) {
            continue;
        }
        for (source, checkpoint) in handoff::origins(&view, &session)? {
            if checkpoint.frame > 0 {
                return Ok(true);
            }
            pending.push(source.id()?);
        }
    }
    Ok(false)
}

/// The lowest of its own shard frames a member running `session` may still
/// read: its base (the journal genesis), and of each same-filter origin it
/// took over from, or was looked through to, the base and checkpoint. A
/// handoff reads an origin's executed tip, its checkpoint and the frames past
/// it ([`own_session_chain`], [`fence_rewind_held`],
/// [`successor_state_matches_held`]); each lies at or above that origin's
/// base.
pub fn session_floor(global: &Arc<HypergraphCrdt>, session: &Session) -> Result<u64> {
    let view = CommittedView::capture(global)?;
    let effective = effective_origins(&view, session)?;
    let origins = effective
        .origins
        .iter()
        .filter(|(origin, _)| origin.filter == session.filter)
        .flat_map(|(origin, checkpoint)| [origin.base_frame, checkpoint.frame]);
    let looked_through = effective.looked_through.iter().map(|past| past.base_frame);
    Ok(origins
        .chain(looked_through)
        .fold(session.base_frame, u64::min))
}

/// The lowest of its own shard frames a member running `session` still
/// reads once GLOBAL has executed the session past its base: GLOBAL's
/// executed tip of it, when the member holds GLOBAL's frame there and its
/// materialized cursor `cursor` is at or past it. `None` otherwise, and for
/// generation zero, whose restart reads its legacy journal's genesis frame:
/// the [`session_floor`] its start pinned still holds.
///
/// Past its start a session reads its frames from its head down only to
/// publish a seal ([`drained_seal`]: GLOBAL's executed tip to the
/// checkpoint). A restart of it reads, through [`fence_rewind_held`] and
/// [`successor_state_matches_held`], the frame at that tip and returns
/// there ([`holds_executed_tip`]); a frame it reads below it, the one after
/// the checkpoint, is optional (a member holding none there is not
/// checked). Its genesis comes from GLOBAL, not this store. GLOBAL never
/// discards the frames it executed, so a successor's checkpoint lies at or
/// past the tip.
pub fn executed_session_floor(
    global: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    session: &Session,
    cursor: u64,
) -> Result<Option<u64>> {
    if session.generation == 0 {
        return Ok(None);
    }
    let view = CommittedView::capture(global)?;
    let Some(tip) = handoff::session_tip(&view, &session.id()?)? else {
        return Ok(None);
    };
    let held = frame_or_unread(clock, &session.filter, tip.frame, "lowest frame kept")
        .and_then(|frame| frame.header)
        .map(|header| quil_crypto::poseidon::hash_bytes_to_32(&header.output))
        .transpose()?;
    let past_base = tip.frame > session.base_frame && cursor >= tip.frame;
    Ok((past_base && held == Some(tip.digest)).then_some(tip.frame))
}

/// Which ended session journals of a shard may go while `running` runs,
/// judged by session identity (a journal dir is named for its session's id).
///
/// A host journals only under its running session, and replays a journal
/// only when it runs that session again. GLOBAL's head record is written
/// only when a new session is created, and creation refuses a generation or
/// id already authorized (`create_session`), so executed GLOBAL frames never
/// make an ended session the head again. Only a GLOBAL view that steps back
/// (this node's GLOBAL state behind what it was) could run one again. Kept,
/// so that such a step back finds its journal: the session one generation
/// below the running one, every same-filter session the running one's
/// handoff reads ([`effective_origins`]: origins and sessions looked
/// through), every session of another filter and every one GLOBAL's view
/// does not show. Only an older session of the same filter goes.
pub struct EndedJournals {
    filter: Vec<u8>,
    generation: u64,
    origins: std::collections::HashSet<[u8; 32]>,
    view: Option<CommittedView>,
}

impl EndedJournals {
    /// Read from GLOBAL's committed view for `running`.
    pub fn read(global: &Arc<HypergraphCrdt>, running: &Session) -> Result<Self> {
        let view = CommittedView::capture(global)?;
        let effective = effective_origins(&view, running)?;
        let origins = effective
            .origins
            .iter()
            .map(|(origin, _)| origin)
            .chain(effective.looked_through.iter())
            .filter(|origin| origin.filter == running.filter)
            .map(Session::id)
            .collect::<Result<_>>()?;
        Ok(Self {
            filter: running.filter.clone(),
            generation: running.generation,
            origins,
            view: Some(view),
        })
    }

    /// Whether the journal of session `id` may go.
    pub fn may_go(&self, id: &[u8; 32]) -> bool {
        let ended = self
            .view
            .as_ref()
            .and_then(|view| handoff::session(view, id).ok().flatten());
        self.judge(
            id,
            ended
                .as_ref()
                .map(|ended| (ended.filter.as_slice(), ended.generation)),
        )
    }

    /// [`Self::may_go`] for session `id`, which GLOBAL's view shows as
    /// `ended` (its filter and generation), or does not.
    fn judge(&self, id: &[u8; 32], ended: Option<(&[u8], u64)>) -> bool {
        let Some((filter, generation)) = ended else {
            return false;
        };
        filter == self.filter.as_slice()
            && generation.saturating_add(1) < self.generation
            && !self.origins.contains(id)
    }
}

/// Whether `ended`, a session of `filter`, is one the current session was
/// looked through to ([`effective_origins`]: same filter, ended at its base,
/// none of its frames executed) at the current session's base, while GLOBAL
/// has executed no frame of the current session. Its base state is then the
/// current session's.
pub fn shares_unexecuted_base(
    global: &Arc<HypergraphCrdt>,
    filter: &[u8],
    ended: &Session,
) -> Result<bool> {
    let view = CommittedView::capture(global)?;
    let Some(head) = handoff::head(&view, filter)? else {
        return Ok(false);
    };
    if handoff::session_tip(&view, &head.id()?)?.is_some() {
        return Ok(false);
    }
    let id = ended.id()?;
    Ok(effective_origins(&view, &head)?
        .looked_through
        .iter()
        .any(|through| {
            through.base_frame == head.base_frame && through.id().is_ok_and(|other| other == id)
        }))
}

/// The certified state a member of `filter` with no frame of its own can
/// authenticate an archive's copy against: `(source filter, sealed roots)` for
/// each origin of the shard's current session. The sources partition the
/// shard's range, so syncing each one pinned to its roots yields the shard's
/// state, verified. A same-filter origin sealed or fenced at its base (a
/// session that never ran) is looked through ([`effective_origins`]).
/// Empty when any part of the state has no certified roots: a first session,
/// or a source fenced after it ran (a fence certifies no post-state).
pub fn origin_anchors(
    global: &Arc<HypergraphCrdt>,
    filter: &[u8],
) -> Result<Vec<(Vec<u8>, [[u8; 32]; 4])>> {
    let view = CommittedView::capture(global)?;
    let Some(session) = handoff::head(&view, filter)? else {
        return Ok(Vec::new());
    };
    let effective = match effective_origins(&view, &session) {
        Ok(effective) => effective,
        Err(QuilError::ExecutionUnavailable(_)) => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    if effective.uncertified || effective.origins.is_empty() {
        return Ok(Vec::new());
    }
    let mut anchors: Vec<(Vec<u8>, [[u8; 32]; 4])> = Vec::new();
    for (source, checkpoint) in effective.origins {
        if checkpoint.state_roots == [[0; 32]; 4] {
            return Ok(Vec::new());
        }
        if !anchors
            .iter()
            .any(|(f, roots)| *f == source.filter && *roots == checkpoint.state_roots)
        {
            anchors.push((source.filter, checkpoint.state_roots));
        }
    }
    Ok(anchors)
}

/// What a session of a re-created shard starts from. A split or merge can
/// name a filter that ran before: its new session is based at the filter's
/// last sealed frame, while its state is that of the other shards it was
/// authorized from. Nothing a member holds under the filter is that state,
/// and the filter's own frame at the base only numbers the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InheritedBase {
    /// The session's id.
    pub session: [u8; 32],
    pub generation: u64,
    pub frame: u64,
    /// The identity GLOBAL sealed for the filter's frame at the base.
    pub digest: [u8; 32],
    /// The origins' sealed state ([`origin_anchors`]); empty when any part
    /// has no certified roots.
    pub anchors: Vec<(Vec<u8>, [[u8; 32]; 4])>,
    /// This member's committed state is the origins' sealed state. A worker
    /// with an unfinished install over the shard reads `false` here whatever
    /// its roots are (`AppConsensusEngine::inherited_base`).
    pub state_held: bool,
    /// This member holds the filter's frame at the base, its clock head there
    /// or on the session's own frames past it.
    pub frame_held: bool,
    /// GLOBAL executed a frame of the session: archives serve its state.
    pub executed: bool,
}

impl InheritedBase {
    /// Whether this member holds all its session starts from.
    pub fn held(&self) -> bool {
        self.state_held && self.frame_held
    }

    /// Whether GLOBAL sealed roots for all of the state, and this member does
    /// not hold the state they name.
    pub fn state_refused(&self) -> bool {
        !self.anchors.is_empty() && !self.state_held
    }
}

/// The [`InheritedBase`] of `filter`'s current session, for a member whose
/// cursor is at or below it. `None` when the session continues the filter's
/// own chain, starts at frame 0, or `cursor` is past its base.
pub fn inherited_base(
    global: &Arc<HypergraphCrdt>,
    shard: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    filter: &[u8],
    cursor: u64,
) -> Result<Option<InheritedBase>> {
    let view = CommittedView::capture(global)?;
    let Some(session) = handoff::head(&view, filter)? else {
        return Ok(None);
    };
    if cursor > session.base_frame {
        return Ok(None);
    }
    let Some(digest) = inherited_base_digest(&view, &session)? else {
        return Ok(None);
    };
    let anchors = origin_anchors(global, filter)?;
    let mut state_held = !anchors.is_empty();
    for (source, roots) in &anchors {
        state_held = state_held
            && holds_shard_roots(source, &shard.capture_committed_shard(source)?.roots, roots);
    }
    let frame_held = holds_base_frame(clock, &session, &digest).unwrap_or_else(|error| {
        // Not held: the recovery fetches it and stores it anew.
        if let Some(attempts) =
            crate::bounded_warn::due("re-created-shard-base-unread", filter, &[])
        {
            tracing::warn!(
                filter = hex::encode(filter), generation = session.generation,
                base_frame = session.base_frame, attempts, %error, scope = "this node",
                action = "none once this shard's consensus starts; if its start refusals persist, \
                          check this node's store and report this line",
                "the shard's base frame cannot be read: this worker fetches it from an archive",
            );
        }
        false
    });
    let id = session.id()?;
    Ok(Some(InheritedBase {
        session: id,
        generation: session.generation,
        frame: session.base_frame,
        digest,
        anchors,
        state_held,
        frame_held,
        executed: handoff::session_tip(&view, &id)?.is_some(),
    }))
}

/// Whether this member holds the frame `digest` names at `session`'s base,
/// its clock head there or past it.
fn holds_base_frame(clock: &dyn ClockStore, session: &Session, digest: &[u8; 32]) -> Result<bool> {
    let filter = &session.filter;
    match clock.get_shard_clock_frame(filter, session.base_frame, false) {
        Ok(frame) => Ok(is_frame(&frame, filter, session.base_frame, digest)?
            && clock
                .get_latest_shard_clock_frame_number(filter)?
                .is_some_and(|head| head >= session.base_frame)),
        Err(QuilError::NotFound(_)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The identity GLOBAL sealed for the frame at `session`'s base, when the
/// session has an [`InheritedBase`].
fn inherited_base_digest(view: &CommittedView, session: &Session) -> Result<Option<[u8; 32]>> {
    if session.generation == 0 || session.base_frame == 0 {
        return Ok(None);
    }
    let origins = match effective_origins(view, session) {
        Ok(effective) => effective.origins,
        Err(QuilError::ExecutionUnavailable(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    if origins.is_empty()
        || origins
            .iter()
            .any(|(source, _)| source.filter == session.filter)
    {
        return Ok(None);
    }
    sealed_frame_digest_in(view, &session.filter, session.base_frame)
}

/// Drops the finalized records above a frame that extend one of the digests or
/// claim another generation than the one given.
pub type DropRecords<'a> = dyn FnMut(u64, &[[u8; 32]], u64) -> Result<()> + 'a;

/// Drop what a member holds of the old shard past the [`InheritedBase`] of
/// `filter`'s current session: frames an old session finalized above the last
/// one GLOBAL sealed. They are none of the session's, whose first frame names
/// its genesis, and a start reads them as its head and refuses it. A member
/// that applied some goes back to the base first, without the records it made
/// of them; the state there is its origins', which a sync installs. One on
/// the session's own state drops those above it
/// ([`drop_old_frames_above`], which calls `drop_records`). `None` when the
/// session has no such base, or this member keeps what it holds.
pub fn drop_old_lineage_past_base(
    global: &Arc<HypergraphCrdt>,
    shard: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    filter: &[u8],
    drop_records: &mut DropRecords<'_>,
) -> Result<Option<FenceRewind>> {
    let view = CommittedView::capture(global)?;
    let Some(session) = handoff::head(&view, filter)? else {
        return Ok(None);
    };
    let Some(digest) = inherited_base_digest(&view, &session)? else {
        return Ok(None);
    };
    let base = Checkpoint {
        frame: session.base_frame,
        view: 0,
        digest,
        state_roots: [[0; 32]; 4],
        history_root: [0; 32],
    };
    let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(filter);
    let cursor = shard.read_frame_cursor(&cursor_key)?;
    if cursor > base.frame {
        let vouched = handoff::session_tip(&view, &session.id()?)?
            .is_some_and(|tip| holds_executed_tip(clock, &session, &base, &tip, cursor));
        let old = if vouched {
            Some(false)
        } else {
            applied_old_lineage(clock, &session, &base, cursor)
        };
        match old {
            Some(true) => {}
            Some(false) => return drop_old_frames_above(clock, &session, cursor, drop_records),
            None => return Ok(None),
        }
        // The cursor moves last: interrupted before it, this repeats.
        delete_frame_records(shard, clock, filter, base.frame + 1, cursor)?;
        shard.checkpoint_frame_cursor(base.frame, &cursor_key)?;
    }
    drop_unapplied_past_fence(clock, &session, &base, vec![base.digest]).map(Some)
}

/// Whether the state of a member at `cursor`, past `base`, is the old
/// shard's; `None` when nothing tells. A frame after the base that names
/// `session`'s genesis says no. Else the certificate nearest the cursor's
/// frame tells, below it and then above, but only over held frames that each
/// link to the next ([`crate::frame_validator::app_frame_links_to_child`]);
/// linked down to the frame after the base, the state is the old shard's. An
/// archive checkpoint is installed at a frame that may carry no certificate,
/// over old frames it does not link to: judged by one of those, the
/// session's own state was dropped at the next start. When nothing linked
/// tells, the state stays, with a bounded warning, since nothing replaces it
/// if it is the old shard's. A frame that cannot be read tells nothing
/// either, and the warning names it: once this member's history is audited a
/// start needs none of these frames but its head, and returned, the error
/// refused it for good.
fn applied_old_lineage(
    clock: &dyn ClockStore,
    session: &Session,
    base: &Checkpoint,
    cursor: u64,
) -> Option<bool> {
    use crate::frame_validator::app_frame_links_to_child;
    let mut unread = None;
    let mut held = |number: u64| {
        held_header(clock, &session.filter, number).unwrap_or_else(|error| {
            unread.get_or_insert(error);
            None
        })
    };
    if held(base.frame + 1).is_some_and(|first| first.parent_selector == session.genesis) {
        return Some(false);
    }
    let limit = MAX_OWN_CHAIN_FRAMES as usize;
    let mut child = None;
    for number in (base.frame + 1..=cursor).rev().take(limit) {
        let Some(header) = held(number).filter(|header| {
            child
                .as_ref()
                .is_none_or(|child| app_frame_links_to_child(header, child))
        }) else {
            break;
        };
        if let Some(generation) = certified_generation(&header) {
            return Some(generation < session.generation);
        }
        if number == base.frame + 1 {
            return Some(true);
        }
        child = Some(header);
    }
    let mut parent = held(cursor);
    for number in (cursor + 1..).take(limit) {
        let Some(below) = parent else {
            break;
        };
        parent = held(number).filter(|header| app_frame_links_to_child(&below, header));
        if let Some(generation) = parent.as_ref().and_then(certified_generation) {
            return Some(generation < session.generation);
        }
    }
    if let Some(attempts) =
        crate::bounded_warn::due("re-created-shard-state-undecided", &session.filter, &[])
    {
        let unread = unread.map_or_else(|| "none".to_string(), |error| error.to_string());
        tracing::warn!(
            filter = hex::encode(&session.filter), generation = session.generation,
            base_frame = base.frame, local_head = cursor, attempts, walk_limit = MAX_OWN_CHAIN_FRAMES,
            failed_read = %unread, scope = "this node",
            action = "compare local_head with the shard's frame on another node: none while it advances; \
                      if it stays, this worker may hold the old shard's state, which nothing replaces: \
                      report this line",
            "cannot tell whether this worker's state is of this session or of the shard before it was \
             re-created: no certified frame it holds links to its head; the state is kept",
        );
    }
    None
}

/// Why frames above a member's state are not shown to be the old shard's, or
/// are not dropped ([`old_frames_above`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeptAbove {
    /// A run without a certificate ends at a gap or a frame it does not
    /// extend.
    UncertifiedUnlinked,
    /// None of the frames read carries an older generation's certificate, and
    /// they do not link to the cursor's.
    NoOldCertificate,
    /// No frame to move the head back to is held within
    /// [`MAX_OWN_CHAIN_FRAMES`] below the old ones.
    NoFrameBelow,
    /// The old frames extend the cursor's.
    OldExtendHead,
}

impl KeptAbove {
    /// The cause as logged, also the key that bounds its line.
    fn cause(self) -> &'static str {
        match self {
            Self::UncertifiedUnlinked => "uncertified-run-unlinked",
            Self::NoOldCertificate => "no-old-certificate",
            Self::NoFrameBelow => "no-frame-below",
            Self::OldExtendHead => "old-frames-extend-head",
        }
    }
}

/// What [`old_frames_above`] found above a member's state.
#[derive(Debug)]
enum OldFramesAbove {
    /// No frame, a newer session's, or frames that extend the state.
    None,
    /// The clock head, the lowest of the frames to drop below it and the
    /// highest held below that one.
    Found(u64, Box<quil_types::proto::global::FrameHeader>, u64),
    /// Frames that stay, and may hold the start: why, the clock head and the
    /// lowest frame read above the state, if any.
    Kept(KeptAbove, u64, Option<u64>),
}

/// One line for the frames above this worker's state that stay there.
fn report_kept_above(
    session: &Session,
    cursor: u64,
    why: KeptAbove,
    stored: u64,
    lowest: Option<u64>,
) {
    let cause = why.cause();
    let Some(attempts) = crate::bounded_warn::due(cause, &session.filter, &[]) else {
        return;
    };
    tracing::warn!(
        filter = hex::encode(&session.filter), generation = session.generation, local_head = cursor,
        clock_head = stored, lowest_read = %lowest.map_or_else(|| "none".to_string(), |n| n.to_string()),
        cause, attempts, scope = "this node",
        action = "none while local_head advances: it ends once the shard's own frames pass clock_head; if \
                  consensus start refusals of this shard persist, report them with this line",
        "frames above this worker's state are kept, and a start reads the highest as its head: they may be \
         of the shard before it was re-created",
    );
}

/// Drop the old shard's frames that a member on `session`'s own state at
/// `cursor` holds above it: an archive checkpoint is installed below them,
/// and the highest stays the clock head, which a start refuses until the
/// shard passes it. From the head down to the first frame not shown to be
/// old, those go that carry an older generation's certificate, or link up or
/// down to one that does; the head becomes the frame below them. Frames that
/// link down to the cursor's stay. So does all of it when a frame on the way
/// cannot be read, with a bounded warning, as for the frames [`KeptAbove`]
/// names. `None` when nothing was dropped.
///
/// Their finalized records go first, by `drop_records`: only the frames show
/// which those are, so where that fails the next start finds both again.
fn drop_old_frames_above(
    clock: &dyn ClockStore,
    session: &Session,
    cursor: u64,
    drop_records: &mut DropRecords<'_>,
) -> Result<Option<FenceRewind>> {
    let (stored, lowest, head) = match old_frames_above(clock, session, cursor) {
        Ok(OldFramesAbove::Found(stored, lowest, head)) => (stored, lowest, head),
        Ok(OldFramesAbove::None) => return Ok(None),
        Ok(OldFramesAbove::Kept(why, stored, lowest)) => {
            report_kept_above(session, cursor, why, stored, lowest);
            return Ok(None);
        }
        Err(error) => {
            if let Some(attempts) = crate::bounded_warn::due(
                "re-created-shard-frames-above-unread",
                &session.filter,
                &[],
            ) {
                tracing::warn!(
                    filter = hex::encode(&session.filter), generation = session.generation,
                    local_head = cursor, attempts, %error, scope = "this node",
                    action = "none while local_head advances; if consensus start refusals of this shard \
                              persist, report them with this line",
                    "cannot tell whether this worker holds frames of the shard before it was re-created \
                     above its state: a frame there cannot be read; they are kept",
                );
            }
            return Ok(None);
        }
    };
    // Its finalized records are told by what they extend: never `head`,
    // which the session's own next frame extends.
    let fenced = lowest.parent_selector.as_slice().try_into();
    let fenced = vec![fenced.unwrap_or_default()];
    drop_records(head, &fenced, session.generation)?;
    clock.move_shard_clock_head_back(&session.filter, head, lowest.frame_number, stored + 1)?;
    Ok(Some(FenceRewind::Unapplied {
        fence: head,
        fenced,
        generation: session.generation,
        dropped: stored - lowest.frame_number + 1,
    }))
}

/// The frames [`drop_old_frames_above`] drops above a state at `cursor`.
fn old_frames_above(
    clock: &dyn ClockStore,
    session: &Session,
    cursor: u64,
) -> Result<OldFramesAbove> {
    use crate::frame_validator::app_frame_links_to_child;
    let held = |number: u64| held_header(clock, &session.filter, number);
    let limit = MAX_OWN_CHAIN_FRAMES as usize;
    let Some(stored) = clock
        .get_latest_shard_clock_frame_number(&session.filter)
        .map_err(|error| unreadable(&session.filter, "latest frame number", error))?
        .filter(|&stored| stored > cursor)
    else {
        return Ok(OldFramesAbove::None);
    };
    let mut lowest = None;
    // Why the frames stay when none is shown to be old, `None` when that is
    // as it should be, and the lowest frame read.
    let mut kept = Some(KeptAbove::NoOldCertificate);
    let mut read = None;
    // The frame above, and whether it is shown to be old.
    let mut above: Option<(quil_types::proto::global::FrameHeader, bool)> = None;
    for number in (cursor + 1..=stored).rev().take(limit) {
        let header = held(number)?;
        let linked = header
            .as_ref()
            .zip(above.as_ref())
            .and_then(|(header, (child, old))| {
                app_frame_links_to_child(header, child).then_some(*old)
            });
        // An uncertified run ends without a link to an old frame.
        if matches!(above, Some((_, false))) && linked.is_none() {
            kept = Some(KeptAbove::UncertifiedUnlinked);
            break;
        }
        above = match header {
            Some(header) => {
                read = Some(number);
                let old = match certified_generation(&header) {
                    Some(generation) if generation >= session.generation => {
                        kept = None;
                        break;
                    }
                    Some(_) => true,
                    None => linked == Some(true),
                };
                if old {
                    lowest = Some(header.clone());
                }
                Some((header, old))
            }
            None => None,
        };
    }
    let kept_above = |why| OldFramesAbove::Kept(why, stored, read);
    let Some(lowest) = lowest else {
        let Some(why) = kept else {
            return Ok(OldFramesAbove::None);
        };
        // Frames not applied yet extend the state.
        let extends = match above.filter(|(run, _)| run.frame_number == cursor + 1) {
            Some((run, _)) => held(cursor)?.is_some_and(|own| app_frame_links_to_child(&own, &run)),
            None => false,
        };
        return Ok(if extends {
            OldFramesAbove::None
        } else {
            kept_above(why)
        });
    };
    if held(cursor)?.is_some_and(|own| app_frame_links_to_child(&own, &lowest)) {
        return Ok(kept_above(KeptAbove::OldExtendHead));
    }
    for number in (cursor..lowest.frame_number).rev().take(limit) {
        if held(number)?.is_some() {
            let lowest = Box::new(lowest);
            return Ok(OldFramesAbove::Found(stored, lowest, number));
        }
    }
    Ok(kept_above(KeptAbove::NoFrameBelow))
}

/// Whether `frame` is `filter`'s frame `number` of identity `digest`.
pub(crate) fn is_frame(
    frame: &quil_types::proto::global::AppShardFrame,
    filter: &[u8],
    number: u64,
    digest: &[u8; 32],
) -> Result<bool> {
    let Some(header) = frame.header.as_ref() else {
        return Ok(false);
    };
    Ok(header.address == filter
        && header.frame_number == number
        && quil_crypto::poseidon::hash_bytes_to_32(&header.output)? == *digest)
}

/// A shard head past its session's fence that this node cannot rewind: the
/// frames above the fence are the fenced predecessor's, which the fence
/// discarded, and the frames or state the rewind needs are not held here.
/// It needs a re-anchor at the fence from an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnrewindableFence {
    pub generation: u64,
    /// The shard's materialized cursor.
    pub local_head: u64,
    pub fence: u64,
    /// The frame GLOBAL has executed the session through, if any.
    pub session_tip: Option<u64>,
    pub reason: &'static str,
}

/// What [`fence_rewind`] found.
#[derive(Debug)]
pub enum FenceRewind {
    /// Nothing to rewind: no fenced same-filter origin, a head at or below
    /// the fence, or this session's own frames past it.
    Untouched,
    /// The shard was rewound to this fence frame.
    Rewound(u64),
    /// A head at or below the fence, which never applied a frame past it:
    /// the fenced session's frames past it that the clock store held
    /// (`dropped`, from the fence up) were deleted
    /// ([`drop_unapplied_past_fence`]). Its finalized records past the fence
    /// that are not `generation`'s, or extend what one of `fenced` names (the
    /// fence frame, or the genesis of a session ended at its base), are
    /// discarded too, and go as well.
    Unapplied {
        fence: u64,
        fenced: Vec<[u8; 32]>,
        generation: u64,
        dropped: u64,
    },
    /// Discarded frames past the fence that cannot be rewound here. `error`
    /// is the rewind's own refusal when it ran, which is still the result.
    Unrewindable {
        fence: UnrewindableFence,
        error: Option<QuilError>,
    },
}

impl FenceRewind {
    /// The re-anchor at the fence a head this node cannot rewind owes
    /// ([`rebase_for_reanchor`]); `None` for anything else.
    pub fn reanchor(&self) -> Option<ReanchorMarker> {
        match self {
            FenceRewind::Unrewindable { fence, .. } => Some(ReanchorMarker {
                generation: fence.generation,
                fence: fence.fence,
                from_cursor: fence.local_head,
                head: None,
            }),
            FenceRewind::Untouched | FenceRewind::Rewound(_) | FenceRewind::Unapplied { .. } => {
                None
            }
        }
    }
}

/// [`fence_rewind`] as the fence frame when it rewound. A head it cannot
/// rewind is not rewound, or fails with the rewind's refusal.
pub fn rewind_past_fence(
    global: &Arc<HypergraphCrdt>,
    shard: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    session: &Session,
) -> Result<Option<u64>> {
    match fence_rewind(global, shard, clock, session)? {
        FenceRewind::Rewound(fence) => Ok(Some(fence)),
        FenceRewind::Unrewindable {
            error: Some(error), ..
        } => Err(error),
        FenceRewind::Untouched
        | FenceRewind::Unapplied { .. }
        | FenceRewind::Unrewindable { error: None, .. } => Ok(None),
    }
}

/// Whether `header`, a frame past `checkpoint` that `session` was
/// authorized from, is the session's own: its first frame names the
/// session's genesis, and each certified one carries the session's
/// generation. One that extends the checkpoint frame, or carries another
/// generation's certificate or none, is not.
fn own_frame_past(
    session: &Session,
    checkpoint: &Checkpoint,
    header: &quil_types::proto::global::FrameHeader,
) -> bool {
    if header.frame_number == checkpoint.frame + 1 {
        return header.parent_selector == session.genesis;
    }
    certified_generation(header) == Some(session.generation)
}

/// The first of the frames past `checkpoint`, a fence, up to `stored` that
/// are not `session`'s own ([`own_frame_past`]) and go with all above it;
/// `None` when they are its own. The lowest held tells. A lowest
/// above the frame after the fence that carries no certificate, one its
/// quorum finalized through a certified descendant, is judged by the lowest
/// held frame above it that carries one, when every held frame between
/// links to the one below it ([`crate::frame_validator::app_frame_links_to_child`]:
/// the same shard, the next frame number, a later rank, and the parent
/// selector naming the one below's output); with none, or a gap or another
/// parent on the way, it is not shown to be the session's. Judged by its missing
/// certificate alone, the session's own frame was deleted as the fenced
/// session's; judged by a certified frame it does not link to, a fenced
/// session's frame was kept as the session's, and its start refused it.
/// When none tells and a held one could not be read, that error is returned:
/// skipped, the session's own frames above it were deleted. A held one that
/// could not be read below those that tell stays: it may be the session's,
/// which its own number and parent would show.
fn first_fenced_past(
    session: &Session,
    checkpoint: &Checkpoint,
    stored: u64,
    held: impl Fn(u64) -> Result<Option<quil_types::proto::global::FrameHeader>>,
) -> Result<Option<u64>> {
    let mut first = checkpoint.frame + 1;
    let mut unread = None;
    let mut below: Option<quil_types::proto::global::FrameHeader> = None;
    for number in checkpoint.frame + 1..=stored {
        let header = match held(number) {
            Ok(Some(header)) => header,
            Ok(None) => continue,
            Err(error) => {
                unread.get_or_insert(error);
                first = number + 1;
                continue;
            }
        };
        let linked = below
            .as_ref()
            .is_none_or(|below| crate::frame_validator::app_frame_links_to_child(below, &header));
        if !linked {
            break;
        }
        if number == checkpoint.frame + 1 || certified_generation(&header).is_some() {
            return Ok((!own_frame_past(session, checkpoint, &header)).then_some(first));
        }
        below = Some(header);
    }
    unread.map_or(Ok(Some(first)), Err)
}

/// The generation the certificate a frame header carries claims, unverified.
fn certified_generation(header: &quil_types::proto::global::FrameHeader) -> Option<u64> {
    header
        .public_key_signature_bls48581
        .as_ref()
        .and_then(|sig| quil_cw_consensus::app_cert::unwrap_cert_from_header(&sig.signature))
        .and_then(quil_cw_consensus::app_cert::unverified_finalization_epoch)
}

/// `error`, a failed read of `what` of `filter`'s local store, naming both:
/// a start it refuses says what to check.
fn unreadable(filter: &[u8], what: &str, error: QuilError) -> QuilError {
    let named = |detail: String| {
        format!(
            "local {what} of shard {} cannot be read: {detail}",
            hex::encode(filter)
        )
    };
    match error {
        QuilError::Serialization(detail) => QuilError::Serialization(named(detail)),
        QuilError::Store(detail) => QuilError::Store(named(detail)),
        other => QuilError::Store(named(other.to_string())),
    }
}

/// The header of `filter`'s local frame `number`, `None` when none is held.
/// Any other read failure is returned: it says nothing of the frame.
fn held_header(
    clock: &dyn ClockStore,
    filter: &[u8],
    number: u64,
) -> Result<Option<quil_types::proto::global::FrameHeader>> {
    match clock.get_shard_clock_frame_header(filter, number) {
        Ok(header) => Ok(Some(header)),
        Err(QuilError::NotFound(_)) => Ok(None),
        Err(error) => Err(unreadable(filter, &format!("frame {number}"), error)),
    }
}

/// The number of `filter`'s latest local frame, `None` when none is held. A
/// failed read is returned: taken for no frame, it left the frames a fence
/// discarded in place. The next start reads again.
fn held_head(clock: &dyn ClockStore, filter: &[u8]) -> Result<Option<u64>> {
    clock
        .get_latest_shard_clock_frame_number(filter)
        .map_err(|error| unreadable(filter, "latest frame number", error))
}

/// Whether the state of a member at `cursor`, past `checkpoint` and without
/// a readable frame right after it, is an earlier session's. That frame names
/// the genesis of the session it belongs to; without it, the certificate
/// nearest the state says whose it is: the highest certified frame at or
/// below the cursor, over held frames that each link to the next
/// ([`crate::frame_validator::app_frame_links_to_child`]). An archive sync
/// onto `session`'s own chain leaves a member without the first frame too,
/// perhaps over an earlier session's older frames, and one whose GLOBAL view
/// lags may be in a later session: neither is an earlier session's. Judged by
/// such an older frame its head does not link to, the member re-anchored,
/// which deleted the session's own frames. Only when no linked frame at or
/// below the cursor is certified does the lowest certified one that links up
/// from the cursor's tell, and only of an earlier session: this session's own
/// frame there was never applied. When
/// none tells, or none of the first [`MAX_OWN_CHAIN_FRAMES`] read does,
/// the member counts as an archive joiner, said once; but if the first frame
/// is held and could not be read, `unread`, that error is returned. So is a
/// failed read met before a certificate tells. Either wait ends once GLOBAL's
/// executed tip vouches for the head, or a frame replayed or installed past
/// it carries a certificate that tells. An earlier session's head takes no
/// frame of the network: each is refused as unlinked, and that refusal,
/// persisting, owes a re-anchor which keeps every frame through the head
/// (`AppConsensusEngine::note_unlinked_replay`).
fn earlier_sessions_head(
    clock: &dyn ClockStore,
    session: &Session,
    checkpoint: &Checkpoint,
    cursor: u64,
    unread: Option<QuilError>,
) -> Result<bool> {
    use crate::frame_validator::app_frame_links_to_child;
    let held = |number: u64| held_header(clock, &session.filter, number);
    let mut child = None;
    let mut left = MAX_OWN_CHAIN_FRAMES;
    let applied = (checkpoint.frame + 1..=cursor).rev();
    for number in applied.take(MAX_OWN_CHAIN_FRAMES as usize) {
        left -= 1;
        let Some(header) = held(number)?.filter(|header| {
            child
                .as_ref()
                .is_none_or(|child| app_frame_links_to_child(header, child))
        }) else {
            break;
        };
        if let Some(generation) = certified_generation(&header) {
            return Ok(generation < session.generation);
        }
        child = Some(header);
    }
    // A prune keeps a shard's latest frame, which may lie past the cursor.
    let latest = held_head(clock, &session.filter)?.map_or(cursor, |latest| latest.max(cursor));
    let mut above = None;
    let mut parent = held(cursor)?;
    for number in (cursor + 1..=latest).take(left as usize) {
        let Some(below) = parent else {
            break;
        };
        parent = held(number)?.filter(|header| app_frame_links_to_child(&below, header));
        above = parent.as_ref().and_then(certified_generation);
        if above.is_some() {
            break;
        }
    }
    if above.is_some_and(|generation| generation < session.generation) {
        return Ok(true);
    }
    if let Some(error) = unread {
        return Err(error);
    }
    if first_said("head-past-checkpoint-undecided", session, checkpoint.frame) {
        tracing::info!(
            filter = hex::encode(&session.filter), generation = session.generation,
            checkpoint = checkpoint.frame, local_head = cursor, latest_frame = latest,
            certified_above_head = ?above, walk_limit = MAX_OWN_CHAIN_FRAMES, scope = "this node",
            action = "none while the shard's frames advance; if they do not, report this line with the \
                      consensus start refusals",
            "cannot tell whose session this shard's state is: the frame after the predecessor's checkpoint \
             is not held, and no certified frame linked to the head tells; treated as an archive joiner",
        );
    }
    Ok(false)
}

/// [`fence_rewind`] of a member whose head is at or below `checkpoint`, a
/// fence: it never applied a frame past it, but may hold some. One that
/// refused the frame after the fence (a fee vote out of bounds) kept the
/// frames the fenced session finalized on top of it in its clock store,
/// which its start reads as its head and refuses, and their finalized
/// records, which it replays into the successor at every start: it retried
/// every 10 s and never resumed. Frames past the fence whose lowest is not
/// this session's ([`own_frame_past`]) are the fenced session's, which
/// GLOBAL discarded: deleted, the head back at the fence frame. A member
/// that holds no frame at the fence keeps its frames for the shard sync.
/// Above a gap after the fence, a frame finalized through a certified
/// descendant carries no certificate to tell whose it is: the lowest held
/// certified frame above it decides ([`first_fenced_past`]), when every
/// held frame between links to the one below it
/// ([`crate::frame_validator::app_frame_links_to_child`]: next number, later
/// rank, parent selector naming its output). The first frame dropped extends
/// one of `fenced`: the fence frame, or the genesis of a session ended at its
/// base.
fn drop_unapplied_past_fence(
    clock: &dyn ClockStore,
    session: &Session,
    checkpoint: &Checkpoint,
    fenced: Vec<[u8; 32]>,
) -> Result<FenceRewind> {
    let unapplied = |dropped: u64| FenceRewind::Unapplied {
        fence: checkpoint.frame,
        fenced: fenced.clone(),
        generation: session.generation,
        dropped,
    };
    let held = |number: u64| held_header(clock, &session.filter, number);
    let Some(stored) =
        held_head(clock, &session.filter)?.filter(|&stored| stored > checkpoint.frame)
    else {
        return Ok(unapplied(0));
    };
    // An index may name a frame that is not stored: nothing to drop. A fence
    // frame that does not read counts as one not held, which is asked for.
    let fence = held(checkpoint.frame).inspect_err(|error| {
        note_unread_frame(
            &session.filter,
            Some(checkpoint.frame),
            "frame at the fence",
            error,
        );
    });
    if !matches!(fence, Ok(Some(_))) || held(stored)?.is_none() {
        return Ok(unapplied(0));
    }
    let Some(first) = first_fenced_past(session, checkpoint, stored, held)? else {
        return Ok(unapplied(0));
    };
    clock.move_shard_clock_head_back(&session.filter, checkpoint.frame, first, stored + 1)?;
    Ok(unapplied(stored + 1 - first))
}

/// A member whose session GLOBAL authorized from a fenced same-filter
/// predecessor, holding shard state past the fence that is not this
/// session's own, holds frames the fence discarded: it can neither continue
/// the fenced session nor start this one. Rewind the shard to the fence. The
/// frame after the fence (this member's own, certified by the fenced
/// session) names the fenced frame's post-state roots, and must build on the
/// frame the fence names. State, cursor and clock head move back to the
/// fence; the discarded frames are deleted. A member without those frames or
/// the fenced state is named as such ([`UnrewindableFence`]) and left as it
/// is, as is one whose own frames past the fence contradict its session's
/// chain ([`OWN_CHAIN_BROKEN`]): both owe a re-anchor.
pub fn fence_rewind(
    global: &Arc<HypergraphCrdt>,
    shard: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    session: &Session,
) -> Result<FenceRewind> {
    fence_rewind_held(global, shard, clock, session, &mut HeldOwnChain::default())
}

/// [`fence_rewind`], recording in `held` the session's own chain it finds
/// for the start's later [`successor_state_matches_held`].
pub fn fence_rewind_held(
    global: &Arc<HypergraphCrdt>,
    shard: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    session: &Session,
    held: &mut HeldOwnChain,
) -> Result<FenceRewind> {
    let view = CommittedView::capture(global)?;
    let EffectiveOrigins {
        origins,
        looked_through,
        ..
    } = effective_origins(&view, session)?;
    for (source, checkpoint) in origins {
        if source.filter != session.filter {
            continue;
        }
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&session.filter);
        let local = shard.capture_committed_shard(&session.filter)?;
        let cursor = local
            .records
            .read_record(&cursor_key)?
            .and_then(|bytes| bytes.as_slice().try_into().ok().map(u64::from_be_bytes))
            .unwrap_or(0);
        if !handoff::is_fenced(&view, &source.id()?)? {
            // Past a sealed checkpoint lies this session's own chain, which
            // `successor_state_matches` checks, or a looked-through session's.
            if cursor > checkpoint.frame {
                if let Some(outcome) = rewind_looked_through(
                    &view,
                    shard,
                    clock,
                    session,
                    &checkpoint,
                    &looked_through,
                    cursor,
                )? {
                    return Ok(outcome);
                }
                // Any other frame there that is not this session's, with no
                // executed tip of it vouching for the head, is state to start
                // over neither (`successor_state_matches` refuses it) nor to
                // rewind here: a re-anchor at the checkpoint replaces it.
                let executed = handoff::session_tip(&view, &session.id()?)?;
                let vouched = executed.as_ref().is_some_and(|tip| {
                    holds_executed_tip(clock, session, &checkpoint, tip, cursor)
                });
                // A first frame that is held but cannot be read refuses the
                // start only when nothing else tells whose the state is.
                let foreign = || -> Result<Option<&'static str>> {
                    let first = held_header(clock, &session.filter, checkpoint.frame + 1);
                    let (unread, reason) = match first {
                        Ok(Some(first)) => {
                            let other = first.parent_selector != session.genesis;
                            let reason = "local frame after the checkpoint is not this session's";
                            return Ok(other.then_some(reason));
                        }
                        Ok(None) => (
                            None,
                            "no local frame after the checkpoint; a later one is an earlier session's",
                        ),
                        Err(error) => (
                            Some(error),
                            "local frame after the checkpoint cannot be read; a later one is an earlier session's",
                        ),
                    };
                    let earlier =
                        earlier_sessions_head(clock, session, &checkpoint, cursor, unread)?;
                    Ok(earlier.then_some(reason))
                };
                let foreign = if vouched { None } else { foreign()? };
                if let Some(reason) = foreign {
                    return Ok(FenceRewind::Unrewindable {
                        fence: UnrewindableFence {
                            generation: session.generation,
                            local_head: cursor,
                            fence: checkpoint.frame,
                            session_tip: executed.map(|tip| tip.frame),
                            reason,
                        },
                        error: None,
                    });
                }
            } else if cursor == checkpoint.frame && !looked_through.is_empty() {
                // A looked-through session's frames past it were never
                // applied, or their rewind stopped before it deleted them. A
                // failed read is an error: as no frame, they stayed for good.
                let Some(first) = held_header(clock, &session.filter, cursor + 1)? else {
                    // Its finalized records may outlive the frames, and no
                    // frame tells whose they are: they are looked for at
                    // every start here.
                    return Ok(FenceRewind::Unapplied {
                        fence: checkpoint.frame,
                        fenced: looked_through.iter().map(|ended| ended.genesis).collect(),
                        generation: session.generation,
                        dropped: 0,
                    });
                };
                let ended = looked_through
                    .iter()
                    .find(|ended| first.parent_selector == ended.genesis);
                if let Some(ended) = ended {
                    let fenced = vec![ended.genesis];
                    return drop_unapplied_past_fence(clock, session, &checkpoint, fenced);
                }
            }
            continue;
        }
        if cursor <= checkpoint.frame {
            // Past the fence may lie the fenced session's frames or those of a
            // session looked through to it, whose first names that session's
            // genesis: neither is this session's. Which one is not read here,
            // since the records may outlive the frames.
            let ended = looked_through.iter().map(|ended| ended.genesis);
            let fenced = std::iter::once(checkpoint.digest).chain(ended).collect();
            return drop_unapplied_past_fence(clock, session, &checkpoint, fenced);
        }
        // Past the fence is this session's own chain once GLOBAL has executed
        // the session's frames past it and the local frame at that tip is the
        // one GLOBAL executed, as `successor_state_matches` accepts it. A
        // member behind that tip, or whose frame there differs, may still
        // hold the predecessor's discarded frames once the successor has
        // produced: the anchor check below tells them apart.
        let executed = handoff::session_tip(&view, &session.id()?)?;
        let at_tip = executed
            .as_ref()
            .filter(|tip| tip.frame > checkpoint.frame)
            .and_then(|tip| {
                let frame = frame_or_unread(
                    clock,
                    &session.filter,
                    tip.frame,
                    "fence check at the executed tip",
                )?;
                let digest = quil_crypto::poseidon::hash_bytes_to_32(&frame.header?.output).ok()?;
                Some(digest == tip.digest)
            });
        let vouches = |tip| holds_executed_tip(clock, session, &checkpoint, tip, cursor);
        if executed.as_ref().is_some_and(vouches) {
            return Ok(FenceRewind::Untouched);
        }
        // A session looked through to this fence, GLOBAL having ended it at
        // its base, left its frames here.
        if let Some(outcome) = rewind_looked_through(
            &view,
            shard,
            clock,
            session,
            &checkpoint,
            &looked_through,
            cursor,
        )? {
            return Ok(outcome);
        }
        let unrewindable =
            |reason: &'static str, error: Option<QuilError>| FenceRewind::Unrewindable {
                fence: UnrewindableFence {
                    generation: session.generation,
                    local_head: cursor,
                    fence: checkpoint.frame,
                    session_tip: executed.as_ref().map(|tip| tip.frame),
                    reason,
                },
                error,
            };
        // The fenced session's frames anchor before GLOBAL fenced it, at
        // `schedule::fence_frame`: the frame recorded for an early fence,
        // else `schedule::fence_due_frame` of its closing request's frame,
        // as GLOBAL dates the fence; this session's at or after that.
        let requested_at = || -> Result<Option<u64>> {
            let request = match handoff::status(&view, &source.id()?)? {
                Status::Sealing(request) | Status::Closed(request) => {
                    handoff::request(&view, &request)?
                }
                Status::Active => None,
            };
            Ok(request.map(|request| request.frame))
        };
        let fenced = clock.get_shard_clock_frame(&session.filter, checkpoint.frame, false);
        let next = clock.get_shard_clock_frame(&session.filter, checkpoint.frame + 1, false);
        let (fenced, next) = match (fenced, next) {
            (Ok(fenced), Ok(next)) => (fenced, next),
            (fenced, next) => {
                // A member that holds no frame at the fence or after it
                // joined after it (by an archive sync onto this session's
                // chain), with nothing here to rewind, or holds the
                // predecessor's discarded frames without the ones a rewind
                // needs (an archive-installed head). A frame past the fence
                // anchored before GLOBAL fenced it, or a frame at the
                // session's executed tip that differs from GLOBAL's, says
                // which; so do the certificates of the frames held when the
                // one after the fence is not ([`earlier_sessions_head`]): a
                // looked-through session's anchor after the fence. Unknown
                // counts as a joiner, unless the frame after the fence is held
                // and cannot be read: that error is returned.
                let (first, unread) = match next {
                    Ok(frame) => (Some(frame), None),
                    Err(QuilError::NotFound(_)) => (None, None),
                    Err(error) => {
                        let what = format!("frame {}", checkpoint.frame + 1);
                        (None, Some(unreadable(&session.filter, &what, error)))
                    }
                };
                if let Err(error) = &fenced {
                    let fence = Some(checkpoint.frame);
                    note_unread_frame(&session.filter, fence, "frame at the fence", error);
                }
                let first_held = first.is_some();
                let first_unread = unread.is_some();
                let fenced_at = source
                    .id()
                    .ok()
                    .and_then(|id| schedule::fence_frame(&view, &id).ok().flatten());
                let differs = at_tip == Some(false);
                let dated = fenced_at.filter(|_| !differs).and_then(|due| {
                    let before = |frame: Option<quil_types::proto::global::AppShardFrame>| {
                        frame
                            .and_then(|frame| frame.header)
                            .filter(|header| {
                                header.frame_number > checkpoint.frame
                                    && header.global_frame_number < due
                            })
                            .map(|header| DatedFrame {
                                number: header.frame_number,
                                global: header.global_frame_number,
                                fenced_at: due,
                            })
                    };
                    let filter = &session.filter;
                    let latest = || {
                        clock
                            .get_latest_shard_clock_frame(filter)
                            .inspect_err(|error| {
                                note_unread_frame(filter, None, "date of the latest frame", error);
                            })
                            .ok()
                    };
                    before(first)
                        .or_else(|| {
                            before(frame_or_unread(clock, filter, cursor, "date of the head"))
                        })
                        .or_else(|| before(latest()))
                });
                if let Some(dated) = dated {
                    let tip = executed.as_ref().map(|tip| tip.frame);
                    report_dated_reanchor(clock, session, &checkpoint, cursor, tip, dated);
                }
                let discarded = differs
                    || dated.is_some()
                    || (!first_held
                        && earlier_sessions_head(clock, session, &checkpoint, cursor, unread)?);
                if !discarded {
                    return Ok(FenceRewind::Untouched);
                }
                let reason = match fenced {
                    Err(QuilError::NotFound(_)) => "no local frame at the fence",
                    Err(_) => "local frame at the fence cannot be read",
                    Ok(_) if first_unread => "local frame after the fence cannot be read",
                    Ok(_) => "no local frame after the fence",
                };
                return Ok(unrewindable(reason, None));
            }
        };
        let fenced = fenced
            .header
            .ok_or_else(|| unavailable("fenced frame has no header"))?;
        let header = next
            .header
            .ok_or_else(|| unavailable("frame after the fence has no header"))?;
        let tip = executed.as_ref().map(|tip| tip.frame);
        let differ =
            |detail: String| fence_refusal(FENCE_FRAMES_DIFFER, &detail, session, cursor, tip);
        let fenced_digest = quil_crypto::poseidon::hash_bytes_to_32(&fenced.output)?;
        if fenced_digest != checkpoint.digest {
            return Err(differ(format!(
                "local frame {} has digest {}, the fenced frame {}",
                checkpoint.frame,
                hex::encode(fenced_digest),
                hex::encode(checkpoint.digest),
            )));
        }
        // This session's own frames past the fence, before GLOBAL has
        // executed any or while its executed tip lies past this head, are no
        // predecessor's: kept ([`own_session_chain`]). Its frame at the
        // executed tip differing from GLOBAL's is refused. Too few of its
        // frames to verify, behind the executed tip, are left for the
        // successor check, which asks the shard sync for them.
        //
        // Own frames that contradict the session's chain (a frame that does
        // not extend the one before it) cannot all be the session's, and
        // this node cannot tell which are: refused, the member stayed
        // blocked for good (an operator's node: "local frame 5779 does not
        // extend frame 5778" for 6.5 hours), as no start, sync or replay
        // mends a stored frame below the head. The shard is re-anchored at
        // the frame GLOBAL committed instead: its state is synced pinned to
        // that frame's roots, and the session's later frames are replayed
        // from archives, each linked to its parent. A head GLOBAL's
        // executed tip vouches for returned untouched above.
        let behind = tip.is_some_and(|tip| tip > cursor);
        match own_session_chain_held(clock, session, &checkpoint, cursor, held)? {
            OwnChain::Held if at_tip != Some(false) => return Ok(FenceRewind::Untouched),
            OwnChain::Held => {
                return Err(differ(
                    "this session's local frame at its executed tip is not the one GLOBAL executed"
                        .into(),
                ));
            }
            OwnChain::Unverified(_) if behind => return Ok(FenceRewind::Untouched),
            OwnChain::Broken(reason) => {
                return Ok(unrewindable(
                    OWN_CHAIN_BROKEN,
                    Some(fence_refusal(
                        OWN_CHAIN_BROKEN,
                        &reason,
                        session,
                        cursor,
                        tip,
                    )),
                ));
            }
            OwnChain::Unverified(reason) => return Err(differ(reason)),
            OwnChain::NotOwn => {}
        }
        if !crate::frame_validator::app_frame_links_to_child(&fenced, &header) {
            return Err(differ(format!(
                "local frame {} names parent {}, neither the fenced frame nor this session's genesis {}",
                header.frame_number, hex::encode(&header.parent_selector), hex::encode(session.genesis),
            )));
        }
        // A frame that extends the fenced frame is the fenced session's,
        // whenever it anchors: this session's first frame names its genesis
        // instead. GLOBAL discarded every frame past the fence.
        let requested = requested_at()?
            .ok_or_else(|| unavailable("fenced predecessor has no closing request"))?;
        let roots = header_state_roots(&header)?;
        match rewind_shard(
            shard,
            clock,
            &session.filter,
            checkpoint.frame,
            cursor,
            &roots,
        ) {
            Ok(()) => {}
            Err(error) if not_retained(&error) => {
                return Ok(unrewindable(
                    "fence state not retained locally",
                    Some(error),
                ));
            }
            Err(error) => return Err(error),
        }
        tracing::warn!(
            filter = hex::encode(&session.filter),
            generation = session.generation,
            from = cursor,
            to = checkpoint.frame,
            after_epochs = schedule::fence_after_epochs(requested),
            "rewound shard state to the checkpoint GLOBAL fenced its predecessor at",
        );
        return Ok(FenceRewind::Rewound(checkpoint.frame));
    }
    Ok(FenceRewind::Untouched)
}

/// A shard re-anchor at its session fence whose rebase has not committed
/// ([`rebase_for_reanchor`]). Kept durably from before the shard sync may
/// write the shard's trees until the rebase moves the materialized cursor
/// ([`reanchor_gate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReanchorMarker {
    pub generation: u64,
    /// The fence the head lay past.
    pub fence: u64,
    /// The materialized cursor the re-anchor began at.
    pub from_cursor: u64,
    /// The digest (`poseidon(output)`) of the local frame at `from_cursor`
    /// when the re-anchor began, if there was one.
    pub head: Option<[u8; 32]>,
}

impl ReanchorMarker {
    /// This marker, naming the digest of `filter`'s local frame at its cursor.
    pub fn with_head(mut self, clock: &dyn ClockStore, filter: &[u8]) -> Self {
        self.head = local_frame_digest(clock, filter, self.from_cursor);
        self
    }
}

/// The re-anchor a shard owes once certified archive frames have kept
/// failing to replay onto this worker's trees at materialized cursor
/// `cursor` (a pre-state mismatch): the trees no longer hold the state the
/// local lineage claims, and no replay can bring them back. It anchors at
/// `committed`, the frame GLOBAL committed for the shard
/// ([`committed_tip`]), which must lie above the cursor: the cursor stands
/// as the fence, so the rebase ([`rebase_for_reanchor`]) keeps the lineage
/// through it and drops only frames stored past it, and the trees are
/// synced pinned to the anchor's roots. `None` without a committed frame
/// above the cursor: nothing GLOBAL committed names the state to sync.
pub fn replay_mismatch_reanchor(
    generation: u64,
    cursor: u64,
    committed: Option<u64>,
) -> Option<ReanchorMarker> {
    committed
        .filter(|&tip| tip > cursor)
        .map(|_| ReanchorMarker {
            generation,
            fence: cursor,
            from_cursor: cursor,
            head: None,
        })
}

/// The re-anchor a shard owes when a payload eviction dropped its subtree
/// from this worker's store at materialized cursor `cursor`
/// ([`dropped_lineage`]): as [`replay_mismatch_reanchor`], except that it
/// anchors at the cursor itself when GLOBAL committed no frame above it, as
/// on a shard whose committee stalled at this worker's head. The trees
/// cannot match any frame there, so the shard would otherwise start on an
/// empty subtree; the rebase replaces the local frame at an anchor that is
/// the fence ([`rebase_for_reanchor`]). `None` without a committed frame at
/// or above the cursor.
pub fn evicted_lineage_reanchor(
    generation: u64,
    cursor: u64,
    committed: Option<u64>,
) -> Option<ReanchorMarker> {
    committed
        .filter(|&tip| tip >= cursor)
        .map(|_| ReanchorMarker {
            generation,
            fence: cursor,
            from_cursor: cursor,
            head: None,
        })
}

/// Why a shard owes a re-anchor, read from its marker: a head past its
/// session fence records the fence below that head ([`fence_rewind`]), a
/// persistent replay mismatch records the cursor itself
/// ([`replay_mismatch_reanchor`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReanchorCause {
    /// The head lies past its session's fence on frames the fence discarded.
    PastFence,
    /// The trees no longer hold the state the local lineage claims.
    ReplayMismatch,
}

impl ReanchorCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PastFence => "head past the session fence",
            Self::ReplayMismatch => "persistent replay mismatch",
        }
    }
}

impl ReanchorMarker {
    /// Why it is owed ([`ReanchorCause`]).
    pub fn cause(&self) -> ReanchorCause {
        if self.from_cursor > self.fence {
            ReanchorCause::PastFence
        } else {
            ReanchorCause::ReplayMismatch
        }
    }
}

/// What a persistent replay mismatch of `filter` needs of GLOBAL: the frame
/// it committed for the shard ([`committed_tip`]), the head session's
/// generation (0 without one), and whether a re-anchor finds its anchor
/// under that session ([`reanchor_applies`]).
pub fn replay_mismatch_inputs(
    global: &Arc<HypergraphCrdt>,
    filter: &[u8],
) -> Result<(Option<u64>, u64, bool)> {
    let committed = committed_tip(global, filter)?;
    let view = CommittedView::capture(global)?;
    let generation = handoff::head(&view, filter)?.map_or(0, |head| head.generation);
    Ok((committed, generation, reanchor_applies(global, filter)?))
}

/// The digest (`poseidon(output)`) of `filter`'s local frame `number`, if
/// this node holds it.
pub fn local_frame_digest(clock: &dyn ClockStore, filter: &[u8], number: u64) -> Option<[u8; 32]> {
    let frame = frame_or_unread(clock, filter, number, "digest of a held frame")?;
    quil_crypto::poseidon::hash_bytes_to_32(&frame.header?.output).ok()
}

/// What a recorded re-anchor marker means for the shard as it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReanchorGate {
    /// No marker.
    Absent,
    /// Its rebase has not committed: the trees may hold a partial sync over
    /// the discarded head, and nothing may start on them.
    Owed(ReanchorMarker),
    /// Its rebase committed (the cursor moved), or another frame stands at
    /// the head it was recorded for: it is cleared.
    Stale(ReanchorMarker),
}

/// [`ReanchorGate`] of `marker` at materialized cursor `cursor`, whose
/// local frame has digest `head` (`None`: no frame there). A rebase deletes
/// the head frame before it moves the cursor, so a missing frame at an
/// unmoved cursor is a rebase in progress: still owed.
pub fn reanchor_gate(
    marker: Option<ReanchorMarker>,
    cursor: u64,
    head: Option<[u8; 32]>,
) -> ReanchorGate {
    let Some(marker) = marker else {
        return ReanchorGate::Absent;
    };
    if cursor != marker.from_cursor {
        return ReanchorGate::Stale(marker);
    }
    match (marker.head, head) {
        (Some(recorded), Some(found)) if recorded != found => ReanchorGate::Stale(marker),
        _ => ReanchorGate::Owed(marker),
    }
}

/// [`reanchor_gate`] of `marker` for `filter` as its stores stand.
pub fn reanchor_gate_at(
    shard: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    filter: &[u8],
    marker: Option<ReanchorMarker>,
) -> Result<ReanchorGate> {
    if marker.is_none() {
        return Ok(ReanchorGate::Absent);
    }
    let cursor = shard.read_frame_cursor(
        &quil_store::encoding::consensus_materialized_cursor_key(filter),
    )?;
    Ok(reanchor_gate(
        marker,
        cursor,
        local_frame_digest(clock, filter, cursor),
    ))
}

#[cfg(test)]
pub fn read_reanchor_marker(
    clock: &dyn ClockStore,
    filter: &[u8],
) -> Result<Option<ReanchorMarker>> {
    let txn = clock.new_transaction(false)?;
    let value = txn.get(&quil_store::encoding::app_reanchor_key(filter));
    let _ = txn.abort();
    let Some(bytes) = value? else { return Ok(None) };
    decode_reanchor_marker(&bytes)
        .map(Some)
        .ok_or_else(|| QuilError::Store("malformed shard re-anchor marker".into()))
}

/// A marker's bytes: generation, fence and cursor (8-byte BE each), then
/// the head digest (zero for none), which a marker written without it
/// lacks.
fn decode_reanchor_marker(bytes: &[u8]) -> Option<ReanchorMarker> {
    let field = |i: usize| {
        bytes
            .get(i * 8..i * 8 + 8)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_be_bytes)
    };
    let head = match bytes.len() {
        24 => None,
        56 => Some(<[u8; 32]>::try_from(&bytes[24..56]).ok()?).filter(|head| *head != [0; 32]),
        _ => return None,
    };
    Some(ReanchorMarker {
        generation: field(0)?,
        fence: field(1)?,
        from_cursor: field(2)?,
        head,
    })
}

/// [`read_reanchor_marker`] for a check that must not stay blocked: a
/// malformed marker is cleared and reported by its length (`Some(len)`).
/// If the head still lies past the fence, the next rewind check records a
/// fresh marker for it before anything starts.
pub fn load_reanchor_marker(
    clock: &dyn ClockStore,
    filter: &[u8],
) -> Result<(Option<ReanchorMarker>, Option<usize>)> {
    let txn = clock.new_transaction(false)?;
    let value = txn.get(&quil_store::encoding::app_reanchor_key(filter));
    let _ = txn.abort();
    let Some(bytes) = value? else {
        return Ok((None, None));
    };
    match decode_reanchor_marker(&bytes) {
        Some(marker) => Ok((Some(marker), None)),
        None => {
            clear_reanchor_marker(clock, filter)?;
            Ok((None, Some(bytes.len())))
        }
    }
}

pub fn write_reanchor_marker(
    clock: &dyn ClockStore,
    filter: &[u8],
    marker: &ReanchorMarker,
) -> Result<()> {
    let mut value = Vec::with_capacity(56);
    for field in [marker.generation, marker.fence, marker.from_cursor] {
        value.extend_from_slice(&field.to_be_bytes());
    }
    value.extend_from_slice(&marker.head.unwrap_or([0; 32]));
    let txn = clock.new_transaction(false)?;
    if let Err(error) = txn.set(&quil_store::encoding::app_reanchor_key(filter), &value) {
        let _ = txn.abort();
        return Err(error);
    }
    txn.commit()
}

pub fn clear_reanchor_marker(clock: &dyn ClockStore, filter: &[u8]) -> Result<()> {
    let txn = clock.new_transaction(false)?;
    if let Err(error) = txn.delete(&quil_store::encoding::app_reanchor_key(filter)) {
        let _ = txn.abort();
        return Err(error);
    }
    txn.commit()
}

/// The roots attested for the base of `filter`'s shard, which GLOBAL executed
/// no frame past ([`quil_store::encoding::CONSENSUS_APP_ATTESTED_BASE`]).
pub fn attested_base(clock: &dyn ClockStore, filter: &[u8]) -> Result<Option<Vec<Vec<u8>>>> {
    let txn = clock.new_transaction(false)?;
    let value = txn.get(&quil_store::encoding::app_attested_base_key(filter));
    let _ = txn.abort();
    // Malformed roots name nothing.
    let roots = value?.filter(|bytes| bytes.len() == 4 * 32);
    Ok(roots.map(|bytes| bytes.chunks(32).map(<[u8]>::to_vec).collect()))
}

pub fn write_attested_base(clock: &dyn ClockStore, filter: &[u8], roots: &[Vec<u8>]) -> Result<()> {
    let key = quil_store::encoding::app_attested_base_key(filter);
    let txn = clock.new_transaction(false)?;
    if let Err(error) = txn.set(&key, &roots.concat()) {
        let _ = txn.abort();
        return Err(error);
    }
    txn.commit()
}

/// The materialized cursor at which a payload eviction dropped `filter`'s
/// subtree from this worker's store while its frames and cursor stayed
/// ([`quil_store::encoding::CONSENSUS_APP_LINEAGE_DROPPED`]), while that
/// record still describes the shard: its cursor has not moved since. A
/// record the cursor moved past (a sync or re-anchor installed the state
/// again) is cleared, as is a malformed one.
pub fn dropped_lineage(
    shard: &HypergraphCrdt,
    clock: &dyn ClockStore,
    filter: &[u8],
) -> Result<Option<u64>> {
    let txn = clock.new_transaction(false)?;
    let value = txn.get(&quil_store::encoding::app_lineage_dropped_key(filter));
    let _ = txn.abort();
    let Some(bytes) = value? else { return Ok(None) };
    let cursor = shard.read_frame_cursor(
        &quil_store::encoding::consensus_materialized_cursor_key(filter),
    )?;
    match <[u8; 8]>::try_from(bytes.as_slice()).map(u64::from_be_bytes) {
        Ok(dropped) if dropped == cursor && cursor > 0 => Ok(Some(cursor)),
        _ => {
            clear_dropped_lineage(clock, filter)?;
            Ok(None)
        }
    }
}

pub fn clear_dropped_lineage(clock: &dyn ClockStore, filter: &[u8]) -> Result<()> {
    let txn = clock.new_transaction(false)?;
    if let Err(error) = txn.delete(&quil_store::encoding::app_lineage_dropped_key(filter)) {
        let _ = txn.abort();
        return Err(error);
    }
    txn.commit()
}

/// Whether `anchor` is the frame GLOBAL committed for `filter` at its
/// number: the executed tip of the shard's current session, or a
/// same-filter origin's checkpoint or tip, the origins taken as
/// [`effective_origins`] gives them, as the re-anchor's fence was found
/// ([`fence_rewind`]). A session sealed or fenced at its base, never having
/// run, is looked through to the checkpoint below it: otherwise a fence
/// under such a session could never be re-anchored at until its successor
/// ran, which may need this member. A re-anchor installs nothing else: its
/// validation alone would accept any certified frame of the session.
pub fn anchor_is_committed(
    global: &Arc<HypergraphCrdt>,
    filter: &[u8],
    anchor: &quil_types::proto::global::AppShardFrame,
) -> Result<bool> {
    let Some(header) = anchor
        .header
        .as_ref()
        .filter(|header| header.address == filter)
    else {
        return Ok(false);
    };
    let (number, digest) = (
        header.frame_number,
        quil_crypto::poseidon::hash_bytes_to_32(&header.output)?,
    );
    let view = CommittedView::capture(global)?;
    let Some(head) = handoff::head(&view, filter)? else {
        return Ok(false);
    };
    let at_tip = |session: &Session| -> Result<bool> {
        Ok(handoff::session_tip(&view, &session.id()?)?
            .is_some_and(|tip| tip.frame == number && tip.digest == digest))
    };
    if at_tip(&head)? {
        return Ok(true);
    }
    let effective = match effective_origins(&view, &head) {
        Ok(effective) => effective,
        Err(QuilError::ExecutionUnavailable(_)) => return Ok(false),
        Err(error) => return Err(error),
    };
    for (source, checkpoint) in effective.origins {
        if source.filter != filter {
            continue;
        }
        if (checkpoint.frame == number && checkpoint.digest == digest) || at_tip(&source)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The anchor a re-anchor attempt found to be the frame GLOBAL committed
/// ([`anchor_is_committed`]). Validated before the tree sync and again at
/// installation, it is accepted the second time though GLOBAL has since
/// executed the successor past it: the head session's tip moves with every
/// frame GLOBAL executes, and an executed frame stays committed.
/// The memo holds only under the head session it was found under: a new
/// session is checked afresh.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CommittedAnchor(Option<([u8; 32], u64, [u8; 32])>);

impl CommittedAnchor {
    /// Whether `anchor` is the frame GLOBAL committed: the one already found
    /// so under the same head session, or one [`anchor_is_committed`]
    /// accepts now, then remembered with that head.
    pub fn accept(
        &mut self,
        global: &Arc<HypergraphCrdt>,
        filter: &[u8],
        anchor: &quil_types::proto::global::AppShardFrame,
    ) -> Result<bool> {
        let Some(header) = anchor
            .header
            .as_ref()
            .filter(|header| header.address == filter)
        else {
            return Ok(false);
        };
        let (frame, digest) = (
            header.frame_number,
            quil_crypto::poseidon::hash_bytes_to_32(&header.output)?,
        );
        let view = CommittedView::capture(global)?;
        let Some(head) = handoff::head(&view, filter)?
            .map(|head| head.id())
            .transpose()?
        else {
            return Ok(false);
        };
        if self.remembers(head, frame, digest) {
            return Ok(true);
        }
        let committed = anchor_is_committed(global, filter, anchor)?;
        if committed {
            self.0 = Some((head, frame, digest));
        }
        Ok(committed)
    }

    /// Whether `(frame, digest)` was found committed under head session `head`.
    fn remembers(&self, head: [u8; 32], frame: u64, digest: [u8; 32]) -> bool {
        self.0 == Some((head, frame, digest))
    }
}

/// Whether a re-anchor can still find its anchor under `filter`'s current
/// head session: the head executed frames of its own, or one of its
/// effective origins ([`effective_origins`]) is of this filter, whose
/// checkpoint or tip the anchor is. A later session whose origins are all
/// other shards', or that has none, gives the shard its state another way
/// (its origins' pinned state), and the marker no longer applies. Unknown
/// keeps it: no head (a view behind, or a retired shard, is no proof the
/// fence is gone) or an unresolvable origin.
pub fn reanchor_applies(global: &Arc<HypergraphCrdt>, filter: &[u8]) -> Result<bool> {
    let view = CommittedView::capture(global)?;
    let Some(head) = handoff::head(&view, filter)? else {
        return Ok(true);
    };
    if handoff::session_tip(&view, &head.id()?)?.is_some() {
        return Ok(true);
    }
    match effective_origins(&view, &head) {
        Ok(effective) => Ok(continues_filter(&effective.origins, filter)),
        Err(QuilError::ExecutionUnavailable(_)) => Ok(true),
        Err(error) => Err(error),
    }
}

/// `filter`'s current head session, as (generation, effective origins), for
/// naming it; `None` without one, or when its origins do not resolve.
pub fn head_summary(global: &Arc<HypergraphCrdt>, filter: &[u8]) -> Option<(u64, usize)> {
    let view = CommittedView::capture(global).ok()?;
    let head = handoff::head(&view, filter).ok()??;
    let origins = effective_origins(&view, &head).ok()?.origins.len();
    Some((head.generation, origins))
}

/// Whether any of `origins` is of `filter`.
fn continues_filter(origins: &[(Session, Checkpoint)], filter: &[u8]) -> bool {
    origins.iter().any(|(source, _)| source.filter == filter)
}

/// Persist certified `frame` as `filter`'s shard frame `frame_number`. The
/// clock head moves to it only when it is above the head.
pub(crate) fn commit_clock_head(
    clock: &dyn ClockStore,
    filter: &[u8],
    frame: &quil_types::proto::global::AppShardFrame,
    frame_number: u64,
) -> Result<()> {
    let header = frame
        .header
        .as_ref()
        .ok_or_else(|| QuilError::InvalidArgument("shard clock frame has no header".into()))?;
    if header.frame_number != frame_number || header.address != filter {
        return Err(QuilError::InvalidArgument(
            "shard clock frame context mismatch".into(),
        ));
    }
    let selector = quil_crypto::poseidon::hash_bytes_to_32(&header.output)?.to_vec();
    // The clock store resolves staged bytes from committed storage, so
    // staging must finish before the canonical/head transaction is built.
    let txn = clock.new_transaction(false)?;
    if let Err(error) = clock.stage_shard_clock_frame(&selector, frame, txn.as_ref()) {
        let _ = txn.abort();
        return Err(error);
    }
    txn.commit()?;
    let txn = clock.new_transaction(false)?;
    if let Err(error) =
        clock.commit_shard_clock_frame(filter, frame_number, &selector, txn.as_ref(), false)
    {
        let _ = txn.abort();
        return Err(error);
    }
    txn.commit()
}

/// Delete what this member recorded of `filter`'s frames `from..=to` as it
/// applied them: relay records (fee total, settlements, spends, accumulator
/// digest) and shard commits.
pub(crate) fn delete_frame_records(
    shard: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    filter: &[u8],
    from: u64,
    to: u64,
) -> Result<()> {
    use quil_store::encoding;
    let app = filter
        .get(..32)
        .ok_or_else(|| QuilError::InvalidArgument("not a shard filter".into()))?;
    let records = clock.new_transaction(false)?;
    for frame in from..=to {
        for key in [
            encoding::clock_shard_frame_fee_total_key(filter, frame),
            encoding::clock_shard_frame_settlements_key(filter, frame),
            encoding::clock_shard_frame_spends_key(filter, frame),
            encoding::clock_shard_frame_accumulator_key(filter, frame),
        ] {
            if let Err(error) = records.delete(&key) {
                let _ = records.abort();
                return Err(error);
            }
        }
    }
    records.commit()?;
    for frame in from..=to {
        shard.invalidate_domain_shard_commit(frame, app)?;
    }
    Ok(())
}

/// The local frames a rebase dropped, `from..=to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rebased {
    pub from: u64,
    pub to: u64,
}

/// Rebase a shard whose owed re-anchor ([`ReanchorMarker`]) synced its
/// trees to archive anchor `anchor`'s pre-state (the state after frame
/// `anchor - 1`, which the anchor's header names), before the anchor is
/// replayed. The anchor is at or above the fence. Every local frame from
/// the first past the fence, or from the anchor when that is the fence,
/// up to the old head goes, with its relay records (fee total,
/// settlements, spends, accumulator digest) and shard commits: past the
/// fence they are the fenced predecessor's discarded frames, and frames
/// below a later anchor are never materialized here again, so their
/// records would stay for the relay windows and the session's outgoing
/// history to read. `discard_above` then drops what the caller keeps of
/// frames above `min(anchor - 1, fence)` (finalized records, fee window).
/// The anchor's certified predecessor becomes the clock head and, last,
/// the materialized cursor moves to it, which commits the rebase; the
/// marker is cleared after it. Interrupted before the cursor moves, the
/// re-anchor stays owed and repeats every step.
pub fn rebase_for_reanchor(
    shard: &Arc<HypergraphCrdt>,
    clock: &dyn ClockStore,
    filter: &[u8],
    marker: &ReanchorMarker,
    anchor: u64,
    predecessor: Option<&quil_types::proto::global::AppShardFrame>,
    discard_above: impl FnOnce(u64) -> Result<()>,
) -> Result<Rebased> {
    use quil_store::encoding;
    if anchor < marker.fence {
        return Err(QuilError::InvalidArgument(
            "a re-anchor never anchors below its fence".into(),
        ));
    }
    let synced_to = anchor.checked_sub(1).ok_or_else(|| {
        QuilError::InvalidArgument("a re-anchor needs an anchor above genesis".into())
    })?;
    let cursor_key = encoding::consensus_materialized_cursor_key(filter);
    let cursor = shard.read_frame_cursor(&cursor_key)?;
    let stored = held_head(clock, filter)?.unwrap_or(0);
    let top = cursor.max(stored).max(marker.from_cursor);
    let from = anchor.min(marker.fence.saturating_add(1));
    if from <= top {
        delete_frame_records(shard, clock, filter, from, top)?;
        clock.delete_shard_clock_frame_range(filter, from, top + 1)?;
    }
    // Before the cursor moves: a crash after it would leave records above
    // the cursor that a later start replays into the successor.
    discard_above(synced_to.min(marker.fence))?;
    clock.set_latest_shard_clock_frame_number(filter, synced_to)?;
    if synced_to > 0 {
        let predecessor = predecessor.ok_or_else(|| {
            QuilError::InvalidArgument("a re-anchor needs its anchor's predecessor".into())
        })?;
        commit_clock_head(clock, filter, predecessor, synced_to)?;
    }
    shard.checkpoint_frame_cursor(synced_to, &cursor_key)?;
    clear_reanchor_marker(clock, filter)?;
    clear_dropped_lineage(clock, filter)?;
    Ok(Rebased { from, to: top })
}

#[cfg(test)]
#[path = "app_handoff_reseal_wait_tests.rs"]
mod reseal_wait_tests;

#[cfg(test)]
pub(crate) mod successor_tests {
    use super::*;
    use quil_cw_consensus::handoff::{Checkpoint, Seal};
    use quil_execution::global_intrinsic::handoff::{CertificateSubmission, DesiredCommittee};
    use quil_execution::hypergraph_state::HypergraphState;
    use quil_execution::token_intrinsic::{settlement_record, spend_relay};
    use quil_types::crypto::Signer as _;

    pub(crate) fn crdt() -> Arc<HypergraphCrdt> {
        crdt_on(&quil_store::RocksDb::open_in_memory().unwrap())
    }

    fn crdt_on(db: &quil_store::RocksDb) -> Arc<HypergraphCrdt> {
        let crdt = Arc::new(HypergraphCrdt::new(
            Arc::new(quil_store::RocksHypergraphStore::new(db.inner())),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        crdt
    }

    /// Frame `frame`'s outgoing records, as the materializer writes them.
    pub(crate) fn outflow_records(filter: &[u8], frame: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
        use quil_store::encoding;
        vec![
            (
                encoding::clock_shard_frame_fee_total_key(filter, frame),
                0u128.to_be_bytes().to_vec(),
            ),
            (
                encoding::clock_shard_frame_settlements_key(filter, frame),
                settlement_record::encode_entries(&[]).unwrap(),
            ),
            (
                encoding::clock_shard_frame_spends_key(filter, frame),
                spend_relay::encode_frame_entries(&[]).unwrap(),
            ),
            (
                encoding::clock_shard_frame_accumulator_key(filter, frame),
                Vec::new(),
            ),
        ]
    }

    pub(crate) fn global_state() -> (Arc<HypergraphCrdt>, HypergraphState) {
        let global = crdt();
        let state = HypergraphState::new(global.clone());
        (global, state)
    }

    pub(crate) fn commit(global: &Arc<HypergraphCrdt>, state: &HypergraphState, frame: u64) {
        state.commit().unwrap();
        state.abort();
        global
            .commit_with_global_cursor(
                frame,
                &quil_store::encoding::global_materialized_cursor_key(),
            )
            .unwrap();
    }

    /// On a real store, while a holder keeps the GLOBAL commit lock, the
    /// committed view is the last release's: `still_current` answers at once
    /// from another thread, as a worker thread's status check does, and sees
    /// the holder's commit only once it released.
    #[test]
    fn a_committed_view_waits_for_no_holder_of_the_global_commit_lock() {
        let (global, state) = global_state();
        commit(&global, &state, 1);
        assert_eq!(CommittedView::capture(&global).unwrap().frame(), 1);
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|scope| {
            let holder = global.clone();
            scope.spawn(move || {
                let _held = holder.hold_commit_lock();
                held_tx.send(()).unwrap();
                done_rx
                    .recv_timeout(std::time::Duration::from_secs(30))
                    .unwrap();
            });
            held_rx.recv().unwrap();
            let asked = std::time::Instant::now();
            assert_eq!(CommittedView::capture(&global).unwrap().frame(), 1);
            assert!(asked.elapsed() < std::time::Duration::from_secs(5));
            done_tx.send(()).unwrap();
        });
        commit(&global, &state, 2);
        assert_eq!(CommittedView::capture(&global).unwrap().frame(), 2);
    }

    /// A first session on `filter` with a successor scheduled at frame 3.
    pub(crate) fn closing_session(
        global: &Arc<HypergraphCrdt>,
        state: &HypergraphState,
        filter: &[u8],
    ) -> (Session, Vec<quil_crypto::FalconSigner>, handoff::Request) {
        let signers: Vec<_> = (0..3)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let mut members: Vec<Vec<u8>> = signers.iter().map(|s| s.public_key().to_vec()).collect();
        members.sort();
        let source = Session {
            chain_id: [7; 32],
            filter: filter.to_vec(),
            generation: 1,
            genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
            base_frame: 0,
            authorization: [0; 32],
            members: members.clone(),
        };
        commit(global, state, 1);
        handoff::initialize(state, 2, &source).unwrap();
        commit(global, state, 2);
        let request = handoff::schedule(
            state,
            3,
            vec![filter.to_vec()],
            vec![DesiredCommittee {
                filter: filter.to_vec(),
                members,
            }],
        )
        .unwrap();
        commit(global, state, 3);
        (source, signers, request)
    }

    pub(crate) fn outgoing(filter: &[u8], frame: u64) -> FrameOutgoing {
        let mut outgoing = FrameOutgoing {
            frame,
            ..Default::default()
        };
        for (key, value) in outflow_records(filter, frame) {
            use quil_store::encoding;
            if key == encoding::clock_shard_frame_fee_total_key(filter, frame) {
                outgoing.fees = value;
            } else if key == encoding::clock_shard_frame_settlements_key(filter, frame) {
                outgoing.settlements = value;
            } else if key == encoding::clock_shard_frame_spends_key(filter, frame) {
                outgoing.spends = value;
            } else {
                outgoing.digest = value;
            }
        }
        outgoing
    }

    /// An archive that serves `frames` from memory, at most two per page.
    fn archive(frames: Vec<FrameOutgoing>) -> OutgoingHistorySource {
        Arc::new(move |_filter, from, through| {
            let page: Vec<_> = frames
                .iter()
                .filter(|f| f.frame >= from && f.frame <= through)
                .take(2)
                .cloned()
                .collect();
            Box::pin(async move { Ok(page) })
        })
    }

    /// While an archive state sync of GLOBAL installs its chunks, the
    /// committed view from before it is served: a member of the head session
    /// keeps its worker and its session retains it, and its leaders are not
    /// behind. Once the sync is in, the view shows the archive's state (here
    /// without the session).
    #[test]
    fn a_global_sync_between_chunks_serves_the_prior_view_and_keeps_the_worker() {
        let (global, state) = global_state();
        let filter = vec![0x0c; 32];
        let (source, _, _) = closing_session(&global, &state, &filter);
        let member = source.members[0].clone();
        assert!(retains_worker(&global, &filter, &member));
        let retention = worker_retention(&global, &filter, &member);
        assert!(retention.is_some(), "{retention:?}");
        let behind = ParentSource::new(
            source.clone(),
            global.clone(),
            crdt(),
            Arc::new(quil_store::testing::InMemoryClockStore::new()) as Arc<dyn ClockStore>,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap()
        .behind_probe();
        assert_eq!(behind(), None);

        let archive = global_archive(1..=3);
        let (mut plan, blobs, root) = global_sync_plan(&archive, &global);
        global.apply_sync_chunk(&mut plan, &blobs[..1]).unwrap();
        assert!(!plan.remaining().is_empty());
        let view = CommittedView::capture(&global)
            .expect("the view from before the sync is served between its chunks");
        assert_eq!(view.frame(), 3);
        assert_eq!(
            handoff::head(&view, &filter)
                .unwrap()
                .map(|head| head.generation),
            Some(1),
            "the session head of the view from before the sync"
        );
        drop(view);
        assert_eq!(
            behind(),
            None,
            "leaders are not behind while the sync installs"
        );
        assert!(
            retains_worker(&global, &filter, &member),
            "the member keeps its worker while the sync installs"
        );
        assert_eq!(
            worker_retention(&global, &filter, &member),
            retention,
            "its session retains it as before the sync"
        );

        global.apply_sync_chunk(&mut plan, &blobs[1..]).unwrap();
        assert_eq!(global.finish_phase_sync(&plan).unwrap(), root);
        let view = CommittedView::capture(&global).unwrap();
        assert_eq!(behind(), None);
        assert!(handoff::head(&view, &filter).unwrap().is_none());
        assert!(!retains_worker(&global, &filter, &member));
        assert_eq!(worker_retention(&global, &filter, &member), Some(false));
    }

    /// GLOBAL's word on whether a shard has a committed state: none before
    /// its first frame, one from then on, also for a shard split from it,
    /// and unknown without a view or before that shard has a session.
    #[test]
    fn frames_are_committed_from_the_first_one_and_across_a_split() {
        let (global, state) = global_state();
        let app = vec![0x0d; 32];
        let halves = [false, true].map(|bit| quil_forest::encode_shard_bit_path(&app, &[bit]));
        assert!(
            frames_committed(&global, &app).is_err(),
            "UNKNOWN-FRAMES-TAKEN-AS-NONE: no view"
        );
        commit(&global, &state, 1);
        assert!(!frames_committed(&global, &app).unwrap());
        let members = vec![quil_crypto::FalconSigner::generate().public_key().to_vec()];
        let source = Session {
            chain_id: [7; 32],
            filter: app.clone(),
            generation: 1,
            genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
            base_frame: 0,
            authorization: [0; 32],
            members: members.clone(),
        };
        handoff::initialize(&state, 2, &source).unwrap();
        commit(&global, &state, 2);
        assert!(!frames_committed(&global, &app).unwrap());
        assert!(
            frames_committed(&global, &halves[0]).is_err(),
            "UNKNOWN-FRAMES-TAKEN-AS-NONE: no session"
        );
        let targets = halves.iter().map(|filter| DesiredCommittee {
            filter: filter.clone(),
            members: members.clone(),
        });
        let split = handoff::schedule(&state, 3, vec![app.clone()], targets.collect()).unwrap();
        let tip = Checkpoint {
            frame: 3,
            view: 5,
            digest: [3; 32],
            state_roots: [[1; 32]; 4],
            history_root: [2; 32],
        };
        handoff::record_session_tip(&state, 4, &source.id().unwrap(), &tip).unwrap();
        commit(&global, &state, 4);
        assert!(frames_committed(&global, &app).unwrap());
        let due = schedule::fence_due_frame(split.frame);
        schedule::fence_stalled_sources(&state, due, std::slice::from_ref(&app), None).unwrap();
        commit(&global, &state, due);
        assert_eq!(committed_tip(&global, &halves[0]).unwrap(), Some(0));
        assert!(
            frames_committed(&global, &halves[0]).unwrap(),
            "SPLIT-SHARD-TAKEN-AS-NEW"
        );
    }

    /// Install `archive`'s GLOBAL records into `global` as a regular node's
    /// verified prover-tree sync does, in one chunk, before its cursor is
    /// recorded.
    pub(crate) fn sync_global_from(archive: &Arc<HypergraphCrdt>, global: &Arc<HypergraphCrdt>) {
        let (mut plan, blobs, root) = global_sync_plan(archive, global);
        plan.hold_view();
        if !blobs.is_empty() {
            global.apply_sync_chunk(&mut plan, &blobs).unwrap();
        }
        assert_eq!(global.finish_phase_sync(&plan).unwrap(), root);
    }

    /// An archive whose GLOBAL shard holds one record per byte of `bytes`.
    pub(crate) fn global_archive(bytes: std::ops::RangeInclusive<u8>) -> Arc<HypergraphCrdt> {
        let archive = crdt();
        for byte in bytes {
            let location = quil_hypergraph::Location {
                app_address: [0xff; 32],
                data_address: [byte; 32],
            };
            archive.add_vertex(&location, &[byte; 48]).unwrap();
        }
        archive.commit(1).unwrap();
        archive
    }

    /// An unheld sync of `archive`'s GLOBAL records into `global`, the blob
    /// of each leaf it plans, in order, and the root it installs. The
    /// archive's records replace the local ones, which it lacks.
    pub(crate) fn global_sync_plan(
        archive: &Arc<HypergraphCrdt>,
        global: &Arc<HypergraphCrdt>,
    ) -> (
        quil_hypergraph::crdt::ForestSyncPlan,
        Vec<Vec<u8>>,
        [u8; 32],
    ) {
        let address = [0xff; 32];
        let (version, root) = archive.serve_forest_head(&address, 0).unwrap();
        let reader = quil_hypergraph::testing::CrdtTreeReader {
            source: archive.clone(),
            shard_id: address.to_vec(),
            phase: 0,
        };
        let plan = global
            .prepare_phase_sync(
                &reader,
                version,
                &address,
                0,
                &[],
                Some(quil_forest::SubtreeSyncAnchor::AppRoot(root)),
                None,
            )
            .unwrap();
        let blob = |key: &[u8; 32]| {
            let location = quil_hypergraph::Location {
                app_address: address,
                data_address: *key,
            };
            archive.get_vertex_data_checked(&location).unwrap()
        };
        let blobs = plan
            .remaining()
            .iter()
            .map(|(key, leaf)| leaf.as_ref().and_then(|_| blob(key)).unwrap_or_default())
            .collect();
        (plan, blobs, root)
    }

    /// A regular node's verified GLOBAL sync, held and installed one leaf
    /// per chunk, swaps the committed view in one step: a reader on another
    /// thread is served the view from before it, cursor and records
    /// together, until the cursor record ends the hold, then the synced
    /// view; never part of either, a refusal or a step back.
    #[test]
    fn a_held_global_sync_swaps_the_committed_view_in_one_step() {
        use std::sync::atomic::Ordering;
        let filter = vec![0x0f; 32];
        let (archive, archive_state) = global_state();
        let _ = closing_session(&archive, &archive_state, &filter);
        let (global, state) = global_state();
        commit(&global, &state, 1);
        let cursor = quil_store::encoding::global_materialized_cursor_key();
        // The frame of a view that is the state before the sync or the
        // synced one.
        let whole = |view: &CommittedView| {
            let head = handoff::head(view, &filter).unwrap();
            assert!(
                matches!((view.frame(), head.is_some()), (1, false) | (3, true)),
                "the committed view pairs frame {} with the session head {:?}",
                view.frame(),
                head.map(|session| session.generation),
            );
            view.frame()
        };
        let prior = |when: &str| {
            let view = CommittedView::capture(&global)
                .unwrap_or_else(|error| panic!("no committed view {when}: {error}"));
            assert_eq!(whole(&view), 1, "{when}");
        };
        prior("before the sync");
        let done = AtomicBool::new(false);
        // Stops the reader also when this thread panics.
        struct Stop<'a>(&'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        std::thread::scope(|scope| {
            let stop = Stop(&done);
            let reader = scope.spawn(|| {
                let mut frames: Vec<u64> = Vec::new();
                loop {
                    let last = done.load(Ordering::SeqCst);
                    let view = CommittedView::capture(&global)
                        .unwrap_or_else(|error| panic!("no committed view mid-sync: {error}"));
                    let frame = whole(&view);
                    if frames.last() != Some(&frame) {
                        frames.push(frame);
                    }
                    if last {
                        return frames;
                    }
                }
            });
            let (mut plan, blobs, root) = global_sync_plan(&archive, &global);
            plan.hold_view();
            assert!(blobs.len() >= 2, "{} leaves", blobs.len());
            for blob in &blobs {
                global
                    .apply_sync_chunk(&mut plan, std::slice::from_ref(blob))
                    .unwrap();
                prior("between the sync's chunks");
            }
            assert_eq!(global.finish_phase_sync(&plan).unwrap(), root);
            prior("with every chunk in and the cursor not yet recorded");
            let checkpoint = global
                .checkpoint_synced_view(&[0xff; 32], 3, &cursor)
                .unwrap();
            assert_eq!((checkpoint.previous, checkpoint.held), (Some(1), true));
            let view = CommittedView::capture(&global).unwrap();
            assert_eq!(whole(&view), 3, "the synced view once its cursor is in");
            drop(view);
            drop(stop);
            let frames = reader.join().unwrap();
            assert!(
                frames == [1, 3] || frames == [3],
                "the reader saw the frames {frames:?}"
            );
        });
    }

    /// A held GLOBAL sync given up after a chunk, or whose cursor record
    /// fails, leaves the view from before it served; the next verified sync
    /// that records its cursor swaps the synced view in.
    #[test]
    fn a_failed_or_abandoned_global_sync_keeps_the_prior_view() {
        let filter = vec![0x10; 32];
        let (archive, archive_state) = global_state();
        let _ = closing_session(&archive, &archive_state, &filter);
        let (global, store) = failing_global();
        let state = HypergraphState::new(global.clone());
        commit(&global, &state, 1);
        let cursor = quil_store::encoding::global_materialized_cursor_key();
        let prior = |when: &str| {
            let view = CommittedView::capture(&global)
                .unwrap_or_else(|error| panic!("no committed view {when}: {error}"));
            assert_eq!(view.frame(), 1, "{when}");
            assert!(handoff::head(&view, &filter).unwrap().is_none(), "{when}");
        };
        prior("before the sync");

        let (mut plan, blobs, _) = global_sync_plan(&archive, &global);
        plan.hold_view();
        assert!(blobs.len() >= 2, "{} leaves", blobs.len());
        global.apply_sync_chunk(&mut plan, &blobs[..1]).unwrap();
        drop(plan);
        prior("after a sync given up after its first chunk");

        sync_global_from(&archive, &global);
        store.fail_commit_for_test(true);
        let failed = global.checkpoint_synced_view(&[0xff; 32], 3, &cursor);
        assert!(failed.is_err(), "{failed:?}");
        store.fail_commit_for_test(false);
        prior("after a failed cursor record");

        sync_global_from(&archive, &global);
        let checkpoint = global
            .checkpoint_synced_view(&[0xff; 32], 3, &cursor)
            .unwrap();
        assert_eq!((checkpoint.previous, checkpoint.held), (Some(1), true));
        let view = CommittedView::capture(&global).unwrap();
        assert_eq!(view.frame(), 3);
        assert!(handoff::head(&view, &filter).unwrap().is_some());
    }

    /// The reconcile's end line counts the reads a GLOBAL sync served from
    /// the view before it and those it refused: none before the sync, one
    /// per read while it is held with a view kept, and a refusal on a node
    /// that kept none, as after a restart during the sync. A view watched
    /// before the sync starts is kept with no read before it.
    #[test]
    fn reads_during_a_global_sync_are_counted_as_prior_or_refused() {
        use quil_hypergraph::crdt::WholeViewReads;
        let address = [0xff; 32];
        let cursor = quil_store::encoding::global_materialized_cursor_key();
        let archive = global_archive(1..=3);
        let reads = |prior, refused| WholeViewReads { prior, refused };

        let (global, state) = global_state();
        commit(&global, &state, 1);
        CommittedView::capture(&global).unwrap();
        let start = global.whole_view_reads(&address);
        assert_eq!(start, reads(0, 0));
        sync_global_from(&archive, &global);
        CommittedView::capture(&global).unwrap();
        CommittedView::capture(&global).unwrap();
        global.checkpoint_synced_view(&address, 3, &cursor).unwrap();
        CommittedView::capture(&global).unwrap();
        assert_eq!(
            global.whole_view_reads(&address).since(start),
            reads(2, 0),
            "prior_reads_counted"
        );

        // A node whose first read comes mid-sync kept no view to serve.
        let (global, state) = global_state();
        commit(&global, &state, 1);
        sync_global_from(&archive, &global);
        let error = CommittedView::capture(&global)
            .err()
            .expect("no view kept to serve");
        assert!(
            quil_execution::global_intrinsic::handoff::global_sync_in_progress(&error),
            "{error}"
        );
        assert_eq!(
            global.whole_view_reads(&address),
            reads(0, 1),
            "refused_reads_counted"
        );

        // Watched before the sync, as the reconcile does, the view is kept
        // though no read came before it.
        let (global, state) = global_state();
        commit(&global, &state, 1);
        global.watch_whole_view(&address).unwrap();
        sync_global_from(&archive, &global);
        let view = CommittedView::capture(&global)
            .unwrap_or_else(|error| panic!("watched_view_not_kept: {error}"));
        assert_eq!(view.frame(), 1);
        assert_eq!(global.whole_view_reads(&address), reads(1, 0));
    }

    /// The reconcile's end line reports how long the view from before a
    /// GLOBAL sync has been kept while the sync holds it: none while the
    /// latest view is whole, from when the view was kept through a failed
    /// cursor record, and none again once a sync records its cursor.
    #[test]
    fn a_kept_global_view_reports_its_age_while_a_sync_holds_it() {
        use std::time::Instant;
        let address = [0xff; 32];
        let cursor = quil_store::encoding::global_materialized_cursor_key();
        let archive = global_archive(1..=3);
        let (global, store) = failing_global();
        let state = HypergraphState::new(global.clone());
        let before_kept = Instant::now();
        commit(&global, &state, 1);
        global.watch_whole_view(&address).unwrap();
        assert_eq!(
            global.prior_view_age(&address).unwrap(),
            None,
            "prior_view_age_when_whole"
        );
        // A capture of the whole shard, as the call above makes, keeps the
        // view again; the sync below keeps none.
        let kept = Instant::now();

        sync_global_from(&archive, &global);
        let at_least = kept.elapsed();
        let age = global
            .prior_view_age(&address)
            .unwrap()
            .expect("an age while the sync holds the view");
        let at_most = before_kept.elapsed();
        assert!(
            at_least <= age && age <= at_most,
            "age {age:?} outside {at_least:?}..={at_most:?}"
        );

        store.fail_commit_for_test(true);
        let failed = global.checkpoint_synced_view(&address, 3, &cursor);
        assert!(failed.is_err(), "{failed:?}");
        store.fail_commit_for_test(false);
        let at_least = kept.elapsed();
        let age = global
            .prior_view_age(&address)
            .unwrap()
            .expect("an age after a failed cursor record");
        assert!(at_least <= age, "age {age:?} below {at_least:?}: kept anew");

        sync_global_from(&archive, &global);
        global.checkpoint_synced_view(&address, 3, &cursor).unwrap();
        assert_eq!(global.prior_view_age(&address).unwrap(), None);
    }

    /// A regular node's verified GLOBAL sync installs the archive's records
    /// before it records the frame they belong to. Meanwhile the committed
    /// view must not pair the synced session with the cursor from before the
    /// sync, a frame that never had it: reads wait instead.
    #[test]
    fn a_verified_global_sync_never_shows_its_records_with_the_previous_cursor() {
        use quil_execution::global_intrinsic::handoff::global_sync_in_progress;
        let filter = vec![0x0d; 32];
        let (archive, archive_state) = global_state();
        let _ = closing_session(&archive, &archive_state, &filter);
        let (global, state) = global_state();
        commit(&global, &state, 1);
        let before = CommittedView::capture(&global).unwrap();
        assert_eq!(before.frame(), 1);
        assert!(handoff::head(&before, &filter).unwrap().is_none());
        drop(before);

        sync_global_from(&archive, &global);
        match CommittedView::capture(&global) {
            Err(error) => assert!(global_sync_in_progress(&error), "{error}"),
            Ok(view) => {
                let head = handoff::head(&view, &filter).unwrap();
                assert!(
                    head.is_none() || view.frame() >= 3,
                    "the committed view shows the synced session head (generation {:?}) \
                     with the cursor from before the sync (frame {})",
                    head.map(|session| session.generation),
                    view.frame(),
                );
            }
        }
    }

    /// A GLOBAL store whose commits can be made to fail.
    fn failing_global() -> (Arc<HypergraphCrdt>, Arc<quil_store::RocksHypergraphStore>) {
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let store = Arc::new(quil_store::RocksHypergraphStore::new(db.inner()));
        let crdt = Arc::new(HypergraphCrdt::new(
            store.clone(),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        crdt.set_forest(quil_forest::Forest::with_namespace(
            db.inner(),
            quil_store::FOREST_NAMESPACE,
        ));
        (crdt, store)
    }

    /// The view a verified sync withholds stays withheld while its cursor
    /// cannot be recorded, and recovers at the next verified sync, which
    /// records it even with nothing left to install. A checkpoint at a lower
    /// frame never moves the cursor back.
    #[test]
    fn a_global_view_withheld_by_a_failed_cursor_record_recovers_at_the_next_sync() {
        use quil_execution::global_intrinsic::handoff::global_sync_in_progress;
        let filter = vec![0x0e; 32];
        let (archive, archive_state) = global_state();
        let _ = closing_session(&archive, &archive_state, &filter);
        let (global, store) = failing_global();
        let state = HypergraphState::new(global.clone());
        commit(&global, &state, 1);
        let cursor = quil_store::encoding::global_materialized_cursor_key();

        sync_global_from(&archive, &global);
        store.fail_commit_for_test(true);
        let failed = global.checkpoint_synced_view(&[0xff; 32], 3, &cursor);
        assert!(failed.is_err(), "{failed:?}");
        store.fail_commit_for_test(false);
        let error = CommittedView::capture(&global)
            .err()
            .expect("withheld while the cursor is not recorded");
        assert!(global_sync_in_progress(&error), "{error}");
        assert_eq!(
            global.read_frame_cursor(&cursor).unwrap(),
            1,
            "the failed record wrote nothing"
        );

        sync_global_from(&archive, &global);
        let checkpoint = global
            .checkpoint_synced_view(&[0xff; 32], 3, &cursor)
            .unwrap();
        assert_eq!((checkpoint.previous, checkpoint.held), (Some(1), true));
        let view = CommittedView::capture(&global).unwrap();
        assert_eq!(view.frame(), 3);
        assert!(handoff::head(&view, &filter).unwrap().is_some());
        drop(view);

        let checkpoint = global
            .checkpoint_synced_view(&[0xff; 32], 2, &cursor)
            .unwrap();
        assert_eq!((checkpoint.previous, checkpoint.held), (Some(3), false));
        assert_eq!(CommittedView::capture(&global).unwrap().frame(), 3);
    }

    /// A member whose cursor is at its predecessor's sealed checkpoint, with
    /// other state there, is refused with the frame and both roots, and
    /// [`sealed_state_mismatch`] names the same, also under a session sealed
    /// at its base: the shard sync installs the sealed state from them. A
    /// member holding the sealed state, or one behind the seal, has none
    /// (…091f80 at frame 4693, 2026-10-23).
    #[test]
    fn a_member_at_a_sealed_checkpoint_with_other_state_is_named_with_both_roots() {
        let (global, state) = global_state();
        let clock = quil_store::RocksClockStore::new(
            quil_store::RocksDb::open_in_memory().unwrap().inner(),
        );
        let filter = vec![0x0b; 32];
        let (source, signers, request) = closing_session(&global, &state, &filter);
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        let at = |byte: u8| quil_hypergraph::Location {
            app_address: [0x0b; 32],
            data_address: [byte; 32],
        };
        let member = crdt();
        member.add_vertex(&at(7), &[7; 64]).unwrap();
        let mut history = handoff::history::start(&source).unwrap();
        for frame in 1..=3 {
            member
                .commit_with_frame_cursor_and_records(
                    frame,
                    &cursor_key,
                    &outflow_records(&filter, frame),
                )
                .unwrap();
            history = handoff::history::link(history, &outgoing(&filter, frame)).unwrap();
        }
        let sealed = member.capture_committed_shard(&filter).unwrap().roots;
        let seal = Seal {
            request: request.id().unwrap(),
            session: source.id().unwrap(),
            view: 9,
            checkpoint: Checkpoint {
                frame: 3,
                view: 5,
                digest: [0x33; 32],
                state_roots: sealed,
                history_root: history,
            },
        };
        let certificate = crate::test_support::certify_seal(&source, &signers, &seal);
        handoff::record_session_tip(&state, 4, &seal.session, &seal.checkpoint).unwrap();
        assert!(
            handoff::apply_submission(&state, 4, &CertificateSubmission { seal, certificate })
                .unwrap()
        );
        commit(&global, &state, 4);
        let second = handoff::head(&state, &filter).unwrap().unwrap();
        let close = handoff::schedule(
            &state,
            5,
            vec![filter.clone()],
            vec![DesiredCommittee {
                filter: filter.clone(),
                members: second.members.clone(),
            }],
        )
        .unwrap();
        commit(&global, &state, 5);
        let seal = Seal {
            request: close.id().unwrap(),
            session: second.id().unwrap(),
            view: 9,
            checkpoint: Checkpoint {
                frame: 3,
                view: 0,
                digest: second.genesis,
                state_roots: [[0xb0; 32]; 4],
                history_root: [0xb1; 32],
            },
        };
        let certificate = crate::test_support::certify_seal(&second, &signers, &seal);
        assert!(
            handoff::apply_submission(&state, 6, &CertificateSubmission { seal, certificate })
                .unwrap()
        );
        commit(&global, &state, 6);
        let third = handoff::head(&state, &filter).unwrap().unwrap();
        assert_eq!((third.generation, third.base_frame), (3, 3));

        let other = crdt();
        other.add_vertex(&at(9), &[9; 64]).unwrap();
        other
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&filter, 3))
            .unwrap();
        let local = other.capture_committed_shard(&filter).unwrap().roots;
        assert_ne!(local, sealed);
        assert_eq!(
            sealed_state_mismatch(&global, &other, &filter).unwrap(),
            Some(SealedStateMismatch {
                generation: 1,
                frame: 3,
                local_roots: local,
                sealed_roots: sealed
            })
        );
        let error = successor_state_matches(&global, &other, &clock, &third).unwrap_err();
        assert!(
            matches!(error, QuilError::ExecutionUnavailable(_)),
            "a recoverable gap: {error}"
        );
        assert_eq!(error.to_string(), format!(
            "execution unavailable: app committee session: local state differs from the predecessor's sealed \
            checkpoint (generation 1 sealed at frame 3: committed roots here {}, sealed roots {})",
            SealedStateMismatch::prefixes(&local), SealedStateMismatch::prefixes(&sealed)));

        assert_eq!(
            sealed_state_mismatch(&global, &member, &filter).unwrap(),
            None,
            "holds the sealed state"
        );
        successor_state_matches(&global, &member, &clock, &third).expect("holds the sealed state");
        let behind = crdt();
        behind.add_vertex(&at(9), &[9; 64]).unwrap();
        behind
            .commit_with_frame_cursor_and_records(2, &cursor_key, &outflow_records(&filter, 2))
            .unwrap();
        assert_eq!(
            sealed_state_mismatch(&global, &behind, &filter).unwrap(),
            None,
            "behind the seal: it replays"
        );
    }

    /// A member that joined the predecessor through an archive-anchored jump
    /// holds no outgoing records before its anchor and cannot re-walk the
    /// sealed history. It abstains (no acceptance on state-root equality) until
    /// it installs the predecessor's records from an archive, accepted only if
    /// their chain equals the sealed, quorum-certified history root.
    #[tokio::test]
    async fn successor_requires_the_sealed_history_and_recovers_it_from_an_archive() {
        let (global, state) = global_state();
        let filter = vec![0x01; 32];
        let (source, signers, request) = closing_session(&global, &state, &filter);
        let clock = quil_store::RocksClockStore::new(
            quil_store::RocksDb::open_in_memory().unwrap().inner(),
        );

        // The true history, frames 1..=3, and its certified root.
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        let certified: Vec<_> = (1..=3).map(|frame| outgoing(&filter, frame)).collect();
        let mut history = handoff::history::start(&source).unwrap();
        for frame in &certified {
            history = handoff::history::link(history, frame).unwrap();
        }

        // The member's shard: cursor at the sealed frame, records for that
        // frame only (frames 1 and 2 predate its anchor).
        let shard = crdt();
        shard
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&filter, 3))
            .unwrap();
        let sealed_roots = shard.capture_committed_shard(&filter).unwrap().roots;
        let seal = Seal {
            request: request.id().unwrap(),
            session: source.id().unwrap(),
            view: 9,
            checkpoint: Checkpoint {
                frame: 3,
                view: 5,
                digest: [0x33; 32],
                state_roots: sealed_roots,
                history_root: history,
            },
        };
        let certificate = crate::test_support::certify_seal(&source, &signers, &seal);
        handoff::record_session_tip(&state, 4, &seal.session, &seal.checkpoint).unwrap();
        assert!(
            handoff::apply_submission(&state, 4, &CertificateSubmission { seal, certificate })
                .unwrap()
        );
        commit(&global, &state, 4);
        let successor = handoff::head(&state, &filter).unwrap().unwrap();
        assert_eq!((successor.generation, successor.base_frame), (2, 3));
        let view = CommittedView::capture(&global).unwrap();
        let sources = predecessor_history_sources(&view, &successor, 3).unwrap();
        assert_eq!(
            sources.len(),
            1,
            "a sealed predecessor still requires its history"
        );
        assert_eq!(sources[0].0.id().unwrap(), source.id().unwrap());
        assert!(
            predecessor_history_sources(&view, &successor, 2)
                .unwrap()
                .is_empty(),
            "state below the checkpoint must be recovered first"
        );

        let error = successor_state_matches(&global, &shard, &clock, &successor).unwrap_err();
        assert!(
            matches!(error, QuilError::ExecutionUnavailable(_)),
            "no acceptance on roots alone: {error}"
        );

        // Records that do not chain to the sealed root are refused, and nothing is written.
        let mut forged = certified.clone();
        forged[0].fees = 7u128.to_be_bytes().to_vec();
        let error = recover_sealed_history(&global, &shard, &successor, &archive(forged))
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not match the sealed history root"),
            "{error}"
        );
        assert!(successor_state_matches(&global, &shard, &clock, &successor).is_err());
        let error = recover_sealed_history(
            &global,
            &shard,
            &successor,
            &archive(certified[1..].to_vec()),
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("not the requested range"),
            "a gap is refused: {error}"
        );

        assert_eq!(
            recover_sealed_history(&global, &shard, &successor, &archive(certified.clone()))
                .await
                .unwrap(),
            1
        );
        successor_state_matches(&global, &shard, &clock, &successor).unwrap();
        assert_eq!(
            recover_sealed_history(&global, &shard, &successor, &archive(Vec::new()))
                .await
                .unwrap(),
            0,
            "a re-derivable history needs no fetch"
        );

        // A complete but different local lineage is a mismatch, which certified
        // archive records then correct.
        let differing = crdt();
        for frame in 1..=3 {
            let mut records = outflow_records(&filter, frame);
            if frame == 2 {
                records[0].1 = 9u128.to_be_bytes().to_vec();
            }
            differing
                .commit_with_frame_cursor_and_records(frame, &cursor_key, &records)
                .unwrap();
        }
        let error = successor_state_matches(&global, &differing, &clock, &successor).unwrap_err();
        assert!(
            matches!(error, QuilError::Consensus(_))
                && error.to_string().contains("sealed history"),
            "{error}"
        );
        assert_eq!(
            recover_sealed_history(&global, &differing, &successor, &archive(certified))
                .await
                .unwrap(),
            1
        );
        successor_state_matches(&global, &differing, &clock, &successor).unwrap();

        // Behind the seal: recoverable, not a mismatch.
        let behind = crdt();
        behind
            .commit_with_frame_cursor_and_records(2, &cursor_key, &outflow_records(&filter, 2))
            .unwrap();
        let error = successor_state_matches(&global, &behind, &clock, &successor).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not been recovered through its seal"),
            "{error}"
        );

        // At the sealed frame with other state: recoverable by a sync pinned to
        // the sealed roots, so it requests one instead of refusing for good.
        let other = crdt();
        other
            .add_vertex(
                &quil_hypergraph::Location {
                    app_address: [0x01; 32],
                    data_address: [9; 32],
                },
                &[9; 64],
            )
            .unwrap();
        other
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&filter, 3))
            .unwrap();
        let error = successor_state_matches(&global, &other, &clock, &successor).unwrap_err();
        assert!(
            matches!(error, QuilError::ExecutionUnavailable(_))
                && error.to_string().contains("sealed checkpoint"),
            "{error}"
        );
    }

    /// A predecessor GLOBAL fenced after its closing timeout has no certified
    /// history root. Its successor accepts a member holding exactly the fenced
    /// frame, and refuses one past it or holding a different frame there.
    /// A split child with no frame of its own authenticates its state against
    /// the parent's sealed roots, also after it stalled and was fenced at its
    /// base; a first session, and a child whose parent was fenced after it
    /// ran, have no certified state to anchor to.
    #[test]
    fn a_frameless_child_anchors_to_its_parents_sealed_state() {
        let (global, state) = global_state();
        let root = vec![0x03; 32];
        let child = |bit: u8| {
            let mut f = root.clone();
            f.extend_from_slice(&[0, 1, bit]);
            f
        };
        let (left, right) = (child(0), child(128));
        let signers: Vec<_> = (0..3)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let mut members: Vec<Vec<u8>> = signers.iter().map(|s| s.public_key().to_vec()).collect();
        members.sort();
        let parent = Session {
            chain_id: [7; 32],
            filter: root.clone(),
            generation: 1,
            genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
            base_frame: 0,
            authorization: [0; 32],
            members: members.clone(),
        };
        commit(&global, &state, 1);
        handoff::initialize(&state, 2, &parent).unwrap();
        commit(&global, &state, 2);
        assert!(
            origin_anchors(&global, &root).unwrap().is_empty(),
            "a first session"
        );
        let split = handoff::schedule(
            &state,
            3,
            vec![root.clone()],
            vec![
                DesiredCommittee {
                    filter: left.clone(),
                    members: members.clone(),
                },
                DesiredCommittee {
                    filter: right.clone(),
                    members: members.clone(),
                },
            ],
        )
        .unwrap();
        commit(&global, &state, 3);
        let sealed = [[0x51; 32], [0x52; 32], [0x53; 32], [0x54; 32]];
        let seal = Seal {
            request: split.id().unwrap(),
            session: parent.id().unwrap(),
            view: 9,
            checkpoint: Checkpoint {
                frame: 6,
                view: 8,
                digest: [0x66; 32],
                state_roots: sealed,
                history_root: [0x67; 32],
            },
        };
        let certificate = crate::test_support::certify_seal(&parent, &signers, &seal);
        handoff::record_session_tip(&state, 4, &seal.session, &seal.checkpoint).unwrap();
        assert!(
            handoff::apply_submission(&state, 4, &CertificateSubmission { seal, certificate })
                .unwrap()
        );
        commit(&global, &state, 4);
        assert_eq!(
            origin_anchors(&global, &left).unwrap(),
            vec![(root.clone(), sealed)]
        );

        // The left child never runs; a membership change asks it to close, and
        // it is fenced at its base. Its successor still anchors to the parent.
        let stalled = handoff::head(&state, &left).unwrap().unwrap();
        let change = handoff::schedule(
            &state,
            5,
            vec![left.clone()],
            vec![DesiredCommittee {
                filter: left.clone(),
                members: members.clone(),
            }],
        )
        .unwrap();
        commit(&global, &state, 5);
        let due = 5 + schedule::FENCE_AFTER_EPOCHS * quil_types::consensus::epoch_length_frames();
        assert_eq!(
            schedule::fence_stalled_sources(&state, due, &[left.clone()], None).unwrap(),
            1
        );
        commit(&global, &state, due);
        assert!(schedule::activated(
            &CommittedView::capture(&global).unwrap(),
            &change.id().unwrap()
        )
        .unwrap());
        assert_ne!(
            handoff::head(&state, &left).unwrap().unwrap().id().unwrap(),
            stalled.id().unwrap()
        );
        assert_eq!(
            origin_anchors(&global, &left).unwrap(),
            vec![(root.clone(), sealed)],
            "looked through the base fence"
        );

        // The right child ran (GLOBAL executed a frame), then stalled and was
        // fenced at its tip: nothing certifies its post-state.
        let right_session = handoff::head(&state, &right).unwrap().unwrap();
        handoff::record_session_tip(
            &state,
            due + 1,
            &right_session.id().unwrap(),
            &Checkpoint {
                frame: 2,
                view: 3,
                digest: [0x22; 32],
                state_roots: [[9; 32]; 4],
                history_root: [0; 32],
            },
        )
        .unwrap();
        handoff::schedule(
            &state,
            due + 1,
            vec![right.clone()],
            vec![DesiredCommittee {
                filter: right.clone(),
                members,
            }],
        )
        .unwrap();
        commit(&global, &state, due + 1);
        let later =
            due + 1 + schedule::FENCE_AFTER_EPOCHS * quil_types::consensus::epoch_length_frames();
        assert_eq!(
            schedule::fence_stalled_sources(&state, later, &[right.clone()], None).unwrap(),
            1
        );
        commit(&global, &state, later);
        assert!(
            origin_anchors(&global, &right).unwrap().is_empty(),
            "a source fenced after it ran"
        );
    }

    /// A session sealed at its base never produced a frame: its seal names
    /// only its genesis, with whatever roots its closing members held. Members
    /// that had not staged the shard's data certified partial roots that way,
    /// and every successor then required them. Successors look through it: to
    /// nothing when the chain began with a first session (no requirement, an
    /// unpinned sync), and to the certified checkpoint below otherwise.
    #[test]
    fn a_session_sealed_at_its_base_is_looked_through_to_its_origins() {
        let (global, state) = global_state();
        let clock = quil_store::RocksClockStore::new(
            quil_store::RocksDb::open_in_memory().unwrap().inner(),
        );
        let bogus = [[0xb0; 32]; 4];
        let seal_at_base = |session: &Session,
                            signers: &[quil_crypto::FalconSigner],
                            request: &handoff::Request,
                            frame| {
            let seal = Seal {
                request: request.id().unwrap(),
                session: session.id().unwrap(),
                view: 9,
                checkpoint: Checkpoint {
                    frame: session.base_frame,
                    view: 0,
                    digest: session.genesis,
                    state_roots: bogus,
                    history_root: [0xb1; 32],
                },
            };
            let certificate = crate::test_support::certify_seal(session, signers, &seal);
            assert!(handoff::apply_submission(
                &state,
                frame,
                &CertificateSubmission { seal, certificate }
            )
            .unwrap());
            commit(&global, &state, frame);
            handoff::head(&state, &session.filter).unwrap().unwrap()
        };

        // A first session sealed at its base: nothing below it is certified.
        let first = vec![0x05; 32];
        let (source, signers, request) = closing_session(&global, &state, &first);
        let successor = seal_at_base(&source, &signers, &request, 4);
        assert_eq!((successor.generation, successor.base_frame), (2, 0));
        let holder = crdt();
        holder
            .add_vertex(
                &quil_hypergraph::Location {
                    app_address: [0x05; 32],
                    data_address: [9; 32],
                },
                &[9; 64],
            )
            .unwrap();
        holder.commit(1).unwrap();
        successor_state_matches(&global, &holder, &clock, &successor)
            .expect("the shard's real state is not refused for the roots of a seal at base");
        assert!(
            origin_anchors(&global, &first).unwrap().is_empty(),
            "nothing certified: unpinned"
        );

        // A session that ran and sealed its roots, then a successor sealed at
        // its base: the next one requires the certified roots.
        let ran = vec![0x06; 32];
        let (source, signers, request) = closing_session(&global, &state, &ran);
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&ran);
        let member = crdt();
        member
            .add_vertex(
                &quil_hypergraph::Location {
                    app_address: [0x06; 32],
                    data_address: [7; 32],
                },
                &[7; 64],
            )
            .unwrap();
        let mut history = handoff::history::start(&source).unwrap();
        for frame in 1..=3 {
            member
                .commit_with_frame_cursor_and_records(
                    frame,
                    &cursor_key,
                    &outflow_records(&ran, frame),
                )
                .unwrap();
            history = handoff::history::link(history, &outgoing(&ran, frame)).unwrap();
        }
        let certified = member.capture_committed_shard(&ran).unwrap().roots;
        let seal = Seal {
            request: request.id().unwrap(),
            session: source.id().unwrap(),
            view: 9,
            checkpoint: Checkpoint {
                frame: 3,
                view: 5,
                digest: [0x33; 32],
                state_roots: certified,
                history_root: history,
            },
        };
        let certificate = crate::test_support::certify_seal(&source, &signers, &seal);
        handoff::record_session_tip(&state, 5, &seal.session, &seal.checkpoint).unwrap();
        assert!(
            handoff::apply_submission(&state, 5, &CertificateSubmission { seal, certificate })
                .unwrap()
        );
        commit(&global, &state, 5);
        let second = handoff::head(&state, &ran).unwrap().unwrap();
        let close = handoff::schedule(
            &state,
            6,
            vec![ran.clone()],
            vec![DesiredCommittee {
                filter: ran.clone(),
                members: second.members.clone(),
            }],
        )
        .unwrap();
        commit(&global, &state, 6);
        let third = seal_at_base(&second, &signers, &close, 7);
        assert_eq!((third.generation, third.base_frame), (3, 3));
        assert_eq!(
            origin_anchors(&global, &ran).unwrap(),
            vec![(ran.clone(), certified)]
        );
        successor_state_matches(&global, &member, &clock, &third)
            .expect("holds the certified state");
        let other = crdt();
        other
            .add_vertex(
                &quil_hypergraph::Location {
                    app_address: [0x06; 32],
                    data_address: [9; 32],
                },
                &[9; 64],
            )
            .unwrap();
        other
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&ran, 3))
            .unwrap();
        let error = successor_state_matches(&global, &other, &clock, &third).unwrap_err();
        assert!(
            error.to_string().contains("sealed checkpoint"),
            "other state is still refused: {error}"
        );
    }

    /// A session that ran and sealed at frame 3, then sessions based at the
    /// seal that each sealed at their base: the sealed frame's digest, which
    /// the head's direct origin does not name, still authenticates the
    /// headers an outgoing-history or carry-window read starts from, and
    /// only that frame's (…091f80: generation 12 sealed at frame 4693,
    /// generations 13 to 23 sealed or fenced there, 2026-10-23).
    #[test]
    fn history_reads_take_a_sealed_frame_under_sessions_sealed_at_its_seal() {
        let (global, state) = global_state();
        let filter = vec![0x0a; 32];
        let (source, signers, request) = closing_session(&global, &state, &filter);
        let sealed = [0x3a; 32];
        let seal = Seal {
            request: request.id().unwrap(),
            session: source.id().unwrap(),
            view: 9,
            checkpoint: Checkpoint {
                frame: 3,
                view: 5,
                digest: sealed,
                state_roots: [[4; 32]; 4],
                history_root: [5; 32],
            },
        };
        let certificate = crate::test_support::certify_seal(&source, &signers, &seal);
        handoff::record_session_tip(&state, 4, &seal.session, &seal.checkpoint).unwrap();
        assert!(
            handoff::apply_submission(&state, 4, &CertificateSubmission { seal, certificate })
                .unwrap()
        );
        commit(&global, &state, 4);
        let mut head = handoff::head(&state, &filter).unwrap().unwrap();
        let committed = |number| {
            crate::app_history_recovery::committed_digest(Some(&global), &filter, number).unwrap()
        };
        assert_eq!(
            committed(3),
            Some(sealed),
            "the sealed checkpoint, a direct origin"
        );
        for frame in [5, 7] {
            let close = handoff::schedule(
                &state,
                frame,
                vec![filter.clone()],
                vec![DesiredCommittee {
                    filter: filter.clone(),
                    members: head.members.clone(),
                }],
            )
            .unwrap();
            commit(&global, &state, frame);
            let seal = Seal {
                request: close.id().unwrap(),
                session: head.id().unwrap(),
                view: 9,
                checkpoint: Checkpoint {
                    frame: head.base_frame,
                    view: 0,
                    digest: head.genesis,
                    state_roots: [[4; 32]; 4],
                    history_root: [0xb1; 32],
                },
            };
            let certificate = crate::test_support::certify_seal(&head, &signers, &seal);
            assert!(handoff::apply_submission(
                &state,
                frame + 1,
                &CertificateSubmission { seal, certificate }
            )
            .unwrap());
            commit(&global, &state, frame + 1);
            head = handoff::head(&state, &filter).unwrap().unwrap();
        }
        assert_eq!((head.generation, head.base_frame), (4, 3));
        assert_eq!(
            committed_frame_digest(&global, &filter, 3).unwrap(),
            None,
            "direct origins name only a base"
        );
        assert_eq!(committed(3), Some(sealed), "looked through to the seal");
        for number in [2, 4] {
            assert_eq!(committed(number), None);
        }
        assert_eq!(
            crate::app_history_recovery::committed_digest(None, &filter, 3).unwrap(),
            None,
            "no GLOBAL state"
        );
    }

    /// Committees that cannot produce keep sealing at their base, one session
    /// after another. However long that run grows, a successor still looks
    /// through it to the last certified checkpoint, rather than refusing to
    /// start and so sealing at its base too.
    #[test]
    fn a_long_run_of_sessions_sealed_at_their_base_is_looked_through() {
        let (global, state) = global_state();
        let clock = quil_store::RocksClockStore::new(
            quil_store::RocksDb::open_in_memory().unwrap().inner(),
        );
        let filter = vec![0x09; 32];
        let (source, signers, request) = closing_session(&global, &state, &filter);
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        let member = crdt();
        member
            .add_vertex(
                &quil_hypergraph::Location {
                    app_address: [0x09; 32],
                    data_address: [7; 32],
                },
                &[7; 64],
            )
            .unwrap();
        let mut history = handoff::history::start(&source).unwrap();
        for frame in 1..=3 {
            member
                .commit_with_frame_cursor_and_records(
                    frame,
                    &cursor_key,
                    &outflow_records(&filter, frame),
                )
                .unwrap();
            history = handoff::history::link(history, &outgoing(&filter, frame)).unwrap();
        }
        let certified = member.capture_committed_shard(&filter).unwrap().roots;
        let seal = Seal {
            request: request.id().unwrap(),
            session: source.id().unwrap(),
            view: 9,
            checkpoint: Checkpoint {
                frame: 3,
                view: 5,
                digest: [0x33; 32],
                state_roots: certified,
                history_root: history,
            },
        };
        let certificate = crate::test_support::certify_seal(&source, &signers, &seal);
        handoff::record_session_tip(&state, 5, &seal.session, &seal.checkpoint).unwrap();
        assert!(
            handoff::apply_submission(&state, 5, &CertificateSubmission { seal, certificate })
                .unwrap()
        );
        commit(&global, &state, 5);

        let mut head = handoff::head(&state, &filter).unwrap().unwrap();
        let mut frame = 6;
        for _ in 0..20 {
            let close = handoff::schedule(
                &state,
                frame,
                vec![filter.clone()],
                vec![DesiredCommittee {
                    filter: filter.clone(),
                    members: head.members.clone(),
                }],
            )
            .unwrap();
            commit(&global, &state, frame);
            let seal = Seal {
                request: close.id().unwrap(),
                session: head.id().unwrap(),
                view: 9,
                checkpoint: Checkpoint {
                    frame: head.base_frame,
                    view: 0,
                    digest: head.genesis,
                    state_roots: [[0xb0; 32]; 4],
                    history_root: [0xb1; 32],
                },
            };
            let certificate = crate::test_support::certify_seal(&head, &signers, &seal);
            assert!(handoff::apply_submission(
                &state,
                frame + 1,
                &CertificateSubmission { seal, certificate }
            )
            .unwrap());
            commit(&global, &state, frame + 1);
            head = handoff::head(&state, &filter).unwrap().unwrap();
            frame += 2;
        }
        assert_eq!((head.generation, head.base_frame), (22, 3));
        let view = CommittedView::capture(&global).unwrap();
        let effective = effective_origins(&view, &head).unwrap();
        assert!(!effective.uncertified);
        assert_eq!(effective.origins.len(), 1);
        assert_eq!(
            (
                effective.origins[0].0.generation,
                effective.origins[0].1.frame
            ),
            (1, 3)
        );
        assert_eq!(
            origin_anchors(&global, &filter).unwrap(),
            vec![(filter.clone(), certified)]
        );
        successor_state_matches(&global, &member, &clock, &head)
            .expect("holds the certified state");
    }

    /// GLOBAL authenticates a frame by the digest it committed for it: the
    /// checkpoint a predecessor sealed, or an executed tip. A seal at a
    /// session's base names its genesis, not a frame, and authenticates none.
    #[test]
    fn committed_frame_digests_are_sealed_checkpoints_and_executed_tips() {
        let (global, state) = global_state();
        let filter = vec![0x07; 32];
        let (source, signers, request) = closing_session(&global, &state, &filter);
        assert_eq!(committed_frame_digest(&global, &filter, 3).unwrap(), None);
        handoff::record_session_tip(
            &state,
            4,
            &source.id().unwrap(),
            &Checkpoint {
                frame: 2,
                view: 3,
                digest: [0x22; 32],
                state_roots: [[1; 32]; 4],
                history_root: [0; 32],
            },
        )
        .unwrap();
        commit(&global, &state, 4);
        assert_eq!(
            committed_frame_digest(&global, &filter, 2).unwrap(),
            Some([0x22; 32]),
            "the executed tip"
        );
        let seal = Seal {
            request: request.id().unwrap(),
            session: source.id().unwrap(),
            view: 9,
            checkpoint: Checkpoint {
                frame: 3,
                view: 5,
                digest: [0x33; 32],
                state_roots: [[1; 32]; 4],
                history_root: [0x44; 32],
            },
        };
        let certificate = crate::test_support::certify_seal(&source, &signers, &seal);
        handoff::record_session_tip(&state, 5, &seal.session, &seal.checkpoint).unwrap();
        assert!(
            handoff::apply_submission(&state, 5, &CertificateSubmission { seal, certificate })
                .unwrap()
        );
        commit(&global, &state, 5);
        let successor = handoff::head(&state, &filter).unwrap().unwrap();
        assert_eq!(successor.generation, 2);
        assert_eq!(
            committed_frame_digest(&global, &filter, 3).unwrap(),
            Some([0x33; 32]),
            "the sealed checkpoint"
        );
        assert_eq!(
            committed_frame_digest(&global, &filter, 2).unwrap(),
            None,
            "below the predecessor's tip"
        );
        assert_eq!(
            committed_frame_digest(&global, &[0x08; 32], 3).unwrap(),
            None,
            "another shard"
        );
        handoff::record_session_tip(
            &state,
            6,
            &source.id().unwrap(),
            &Checkpoint {
                frame: 4,
                view: 6,
                digest: [0x55; 32],
                state_roots: [[1; 32]; 4],
                history_root: [0; 32],
            },
        )
        .unwrap();
        commit(&global, &state, 6);
        assert_eq!(
            committed_frame_digest(&global, &filter, 4).unwrap(),
            None,
            "a predecessor's tip past its seal"
        );
    }

    /// A session fenced at its base without an executed frame is looked
    /// through by its successor based at the same frame: its base state is
    /// the successor's until GLOBAL executes a frame of the successor.
    #[test]
    fn a_session_fenced_at_its_base_shares_its_successors_unexecuted_base() {
        let (global, state) = global_state();
        let filter = vec![0x0c; 32];
        let (source, _, _) = closing_session(&global, &state, &filter);
        assert!(
            !shares_unexecuted_base(&global, &filter, &source).unwrap(),
            "still the head"
        );
        let due = 3 + schedule::FENCE_AFTER_EPOCHS * quil_types::consensus::epoch_length_frames();
        assert_eq!(
            schedule::fence_stalled_sources(&state, due, &[filter.clone()], None).unwrap(),
            1
        );
        commit(&global, &state, due);
        let successor = handoff::head(&state, &filter).unwrap().unwrap();
        assert_eq!(successor.base_frame, source.base_frame);
        assert!(shares_unexecuted_base(&global, &filter, &source).unwrap());
        assert!(
            !shares_unexecuted_base(&global, &filter, &successor).unwrap(),
            "the head is not looked through"
        );
        handoff::record_session_tip(
            &state,
            due + 1,
            &successor.id().unwrap(),
            &Checkpoint {
                frame: 1,
                view: 1,
                digest: [0x55; 32],
                state_roots: [[1; 32]; 4],
                history_root: [0; 32],
            },
        )
        .unwrap();
        commit(&global, &state, due + 1);
        assert!(
            !shares_unexecuted_base(&global, &filter, &source).unwrap(),
            "GLOBAL executed a successor frame"
        );
    }

    #[test]
    fn successor_of_a_fenced_predecessor_requires_exactly_the_fenced_frame() {
        use quil_types::store::ClockStore as _;
        let (global, state) = global_state();
        let filter = vec![0x02; 32];
        let (source, _, request) = closing_session(&global, &state, &filter);
        let clock_db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(clock_db.inner());
        let store_frame = |number: u64, output: u8| {
            let frame = quil_types::proto::global::AppShardFrame {
                header: Some(quil_types::proto::global::FrameHeader {
                    address: filter.clone(),
                    frame_number: number,
                    output: vec![output; 32],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let selector = vec![number as u8; 32];
            let txn = clock.new_transaction(false).unwrap();
            clock
                .stage_shard_clock_frame(&selector, &frame, txn.as_ref())
                .unwrap();
            txn.commit().unwrap();
            let txn = clock.new_transaction(false).unwrap();
            clock
                .commit_shard_clock_frame(&filter, number, &selector, txn.as_ref(), false)
                .unwrap();
            txn.commit().unwrap();
        };
        store_frame(3, 0x33);
        let digest = quil_crypto::poseidon::hash_bytes_to_32(&[0x33; 32]).unwrap();
        handoff::record_session_tip(
            &state,
            4,
            &source.id().unwrap(),
            &Checkpoint {
                frame: 3,
                view: 5,
                digest,
                state_roots: [[1; 32]; 4],
                history_root: [2; 32],
            },
        )
        .unwrap();
        let due = 3 + schedule::FENCE_AFTER_EPOCHS * quil_types::consensus::epoch_length_frames();
        assert_eq!(
            schedule::fence_stalled_sources(&state, due, &[filter.clone()], None).unwrap(),
            1
        );
        commit(&global, &state, due);
        assert!(handoff::is_fenced(
            &CommittedView::capture(&global).unwrap(),
            &source.id().unwrap()
        )
        .unwrap());
        assert!(schedule::activated(
            &CommittedView::capture(&global).unwrap(),
            &request.id().unwrap()
        )
        .unwrap());
        let successor = handoff::head(&state, &filter).unwrap().unwrap();
        assert_eq!(successor.base_frame, 3);
        assert!(
            predecessor_history_sources(&CommittedView::capture(&global).unwrap(), &successor, 3,)
                .unwrap()
                .is_empty(),
            "a fenced predecessor has no certified history to audit"
        );

        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        let at_fence = crdt();
        at_fence
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&filter, 3))
            .unwrap();
        successor_state_matches(&global, &at_fence, &clock, &successor).unwrap();

        let past = crdt();
        past.commit_with_frame_cursor_and_records(4, &cursor_key, &outflow_records(&filter, 4))
            .unwrap();
        let error = successor_state_matches(&global, &past, &clock, &successor).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("past the predecessor's fenced checkpoint"),
            "{error}"
        );

        // Once GLOBAL has executed the successor's own frames past the fence,
        // a member restarting inside it holds that chain and resumes; one
        // whose frame there differs, or that has not reached it, does not.
        store_frame(6, 0x66);
        handoff::record_session_tip(
            &state,
            due + 1,
            &successor.id().unwrap(),
            &Checkpoint {
                frame: 6,
                view: 9,
                digest: quil_crypto::poseidon::hash_bytes_to_32(&[0x66; 32]).unwrap(),
                state_roots: [[3; 32]; 4],
                history_root: [0; 32],
            },
        )
        .unwrap();
        commit(&global, &state, due + 1);
        let resumed = crdt();
        resumed
            .commit_with_frame_cursor_and_records(6, &cursor_key, &outflow_records(&filter, 6))
            .unwrap();
        successor_state_matches(&global, &resumed, &clock, &successor).unwrap();
        assert_eq!(
            rewind_past_fence(&global, &resumed, &clock, &successor).unwrap(),
            None,
            "a member inside a successor that has run is never rewound"
        );
        // A member behind the executed tip (a new joiner synced between the
        // fence and it) is told to catch up, which requests a shard sync.
        let error = successor_state_matches(&global, &past, &clock, &successor).unwrap_err();
        assert!(
            matches!(error, QuilError::ExecutionUnavailable(_))
                && error.to_string().contains("behind this session"),
            "{error}"
        );
        store_frame(6, 0x67);
        let error = successor_state_matches(&global, &resumed, &clock, &successor).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("past the predecessor's fenced checkpoint"),
            "{error}"
        );

        store_frame(3, 0x44);
        let error = successor_state_matches(&global, &at_fence, &clock, &successor).unwrap_err();
        assert!(
            error.to_string().contains("differs from the fenced frame"),
            "{error}"
        );
    }

    #[test]
    fn a_headless_rewind_with_an_optional_fence_still_updates_the_handoff_cursor_and_clock() {
        use quil_types::store::{ClockStore as _, HypergraphStore as _};

        let store = Arc::new(quil_hypergraph::testing::MemStore::new());
        let shard = Arc::new(HypergraphCrdt::new(
            store.clone(),
            Arc::new(quil_hypergraph::testing::StubProver),
        ));
        let app = [5; 32];
        let filter = [app.as_slice(), &[1]].concat();
        let forest = quil_forest::Forest::in_memory();
        // Migration can install real version-zero nodes without a head.
        let staged = forest
            .stage_synced_phase(
                &app,
                quil_forest::Phase::VertexAdds,
                0,
                [(quil_forest::KeyHash([1; 32]), Some(vec![9]))],
                &[],
                None,
            )
            .unwrap();
        let root = staged.root();
        staged.publish_memory().unwrap();
        shard.set_forest(forest);
        shard.set_unified_tree(true);
        let scope = [b"rewind/".as_slice(), filter.as_slice()].concat();
        store.set_coin_changes_installing(&scope, true).unwrap();
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        shard.checkpoint_frame_cursor(4, &cursor_key).unwrap();
        let clock_db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(clock_db.inner());
        for number in [3, 4] {
            store_header(
                &clock,
                header_frame(&filter, number, number as u8).header.unwrap(),
            );
        }
        assert_eq!(shard.read_frame_cursor(&cursor_key).unwrap(), 4);
        assert_eq!(
            clock.get_latest_shard_clock_frame_number(&filter).unwrap(),
            Some(4)
        );
        assert_eq!(shard.current_forest_phase_root(&app, 0).unwrap(), root);

        rewind_shard(&shard, &clock, &filter, 3, 4, &[[0; 32]; 4]).unwrap();

        assert_eq!(shard.read_frame_cursor(&cursor_key).unwrap(), 3);
        assert_eq!(
            clock.get_latest_shard_clock_frame_number(&filter).unwrap(),
            Some(3)
        );
        assert!(clock.get_shard_clock_frame(&filter, 3, false).is_ok());
        assert!(clock.get_shard_clock_frame(&filter, 4, false).is_err());
        assert!(store.coin_change_installing());
        assert_eq!(shard.current_forest_phase_root(&app, 0).unwrap(), root);
    }

    // Fixture k's shard …000804: GLOBAL fenced its generation 5 at app frame
    // 651 while every member had materialized 652, so none could start the
    // successor. A member past the fence rewinds to it: state, cursor and head.
    #[test]
    fn a_member_past_a_fence_rewinds_its_shard_to_the_fenced_frame() {
        use quil_types::store::ClockStore as _;
        let (global, state) = global_state();
        let filter = vec![0x02; 32];
        let (source, _, _) = closing_session(&global, &state, &filter);
        let clock_db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(clock_db.inner());
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        let shard = crdt();
        shard.set_unified_tree(true);
        let at = |byte: u8| quil_hypergraph::Location {
            app_address: [0x02; 32],
            data_address: [byte; 32],
        };
        shard.add_vertex(&at(1), b"one").unwrap();
        shard.add_vertex(&at(2), b"two").unwrap();
        shard
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&filter, 3))
            .unwrap();
        let fenced_roots = shard.capture_committed_shard(&filter).unwrap().roots;
        shard
            .add_vertex(&at(1), b"one, changed after the fence")
            .unwrap();
        shard.add_vertex(&at(3), b"added after the fence").unwrap();
        shard.remove_vertex(&at(2)).unwrap();
        shard
            .commit_with_frame_cursor_and_records(4, &cursor_key, &outflow_records(&filter, 4))
            .unwrap();
        assert_ne!(
            shard.capture_committed_shard(&filter).unwrap().roots,
            fenced_roots
        );

        let store_frame = |header: quil_types::proto::global::FrameHeader| {
            let number = header.frame_number;
            let frame = quil_types::proto::global::AppShardFrame {
                header: Some(header),
                ..Default::default()
            };
            let selector = vec![number as u8; 32];
            let txn = clock.new_transaction(false).unwrap();
            clock
                .stage_shard_clock_frame(&selector, &frame, txn.as_ref())
                .unwrap();
            txn.commit().unwrap();
            let txn = clock.new_transaction(false).unwrap();
            clock
                .commit_shard_clock_frame(&filter, number, &selector, txn.as_ref(), false)
                .unwrap();
            txn.commit().unwrap();
        };
        let fenced_digest = quil_crypto::poseidon::hash_bytes_to_32(&[0x33; 32]).unwrap();
        store_frame(quil_types::proto::global::FrameHeader {
            address: filter.clone(),
            frame_number: 3,
            rank: 5,
            output: vec![0x33; 32],
            ..Default::default()
        });
        store_frame(quil_types::proto::global::FrameHeader {
            address: filter.clone(),
            frame_number: 4,
            rank: 6,
            output: vec![0x44; 32],
            parent_selector: fenced_digest.to_vec(),
            state_roots: fenced_roots.iter().map(|root| root.to_vec()).collect(),
            ..Default::default()
        });
        handoff::record_session_tip(
            &state,
            4,
            &source.id().unwrap(),
            &Checkpoint {
                frame: 3,
                view: 5,
                digest: fenced_digest,
                state_roots: [[1; 32]; 4],
                history_root: [2; 32],
            },
        )
        .unwrap();
        let due = 3 + schedule::FENCE_AFTER_EPOCHS * quil_types::consensus::epoch_length_frames();
        assert_eq!(
            schedule::fence_stalled_sources(&state, due, &[filter.clone()], None).unwrap(),
            1
        );
        commit(&global, &state, due);
        let successor = handoff::head(&state, &filter).unwrap().unwrap();
        assert!(
            successor_state_matches(&global, &shard, &clock, &successor).is_err(),
            "wedged past the fence"
        );

        assert_eq!(
            rewind_past_fence(&global, &shard, &clock, &successor).unwrap(),
            Some(3)
        );
        assert_eq!(
            shard.capture_committed_shard(&filter).unwrap().roots,
            fenced_roots
        );
        assert_eq!(
            shard.get_vertex_data(&at(1)),
            Some(b"one".to_vec()),
            "a change after the fence is undone"
        );
        assert_eq!(
            shard.get_vertex_data(&at(2)),
            Some(b"two".to_vec()),
            "a removal after the fence is undone"
        );
        assert_eq!(
            shard.get_vertex_data(&at(3)),
            None,
            "an add after the fence is gone"
        );
        assert_eq!(shard.read_frame_cursor(&cursor_key).unwrap(), 3);
        assert_eq!(
            clock
                .get_latest_shard_clock_frame(&filter)
                .unwrap()
                .header
                .unwrap()
                .frame_number,
            3
        );
        assert!(
            clock.get_shard_clock_frame(&filter, 4, false).is_err(),
            "the discarded frame is deleted"
        );
        successor_state_matches(&global, &shard, &clock, &successor).unwrap();
        assert_eq!(
            rewind_past_fence(&global, &shard, &clock, &successor).unwrap(),
            None,
            "once"
        );

        // The successor's own first frame names the session's genesis, not
        // the fenced frame. Before GLOBAL has executed it, it stays.
        shard.add_vertex(&at(4), b"the successor's own").unwrap();
        shard
            .commit_with_frame_cursor_and_records(4, &cursor_key, &outflow_records(&filter, 4))
            .unwrap();
        store_frame(quil_types::proto::global::FrameHeader {
            address: filter.clone(),
            frame_number: 4,
            rank: 7,
            output: vec![0x55; 32],
            parent_selector: successor.genesis.to_vec(),
            global_frame_number: due,
            state_roots: fenced_roots.iter().map(|root| root.to_vec()).collect(),
            ..Default::default()
        });
        assert_eq!(
            rewind_past_fence(&global, &shard, &clock, &successor).unwrap(),
            None
        );
        assert_eq!(
            shard.get_vertex_data(&at(4)),
            Some(b"the successor's own".to_vec())
        );

        // A member that joined after the fence holds no frame at it.
        let joiner_clock_db = quil_store::RocksDb::open_in_memory().unwrap();
        let joiner_clock = quil_store::RocksClockStore::new(joiner_clock_db.inner());
        let joiner = crdt();
        joiner
            .commit_with_frame_cursor_and_records(5, &cursor_key, &outflow_records(&filter, 5))
            .unwrap();
        assert_eq!(
            rewind_past_fence(&global, &joiner, &joiner_clock, &successor).unwrap(),
            None
        );
    }

    /// A successor member that had materialized the predecessor's frame 4
    /// past the fence GLOBAL set at frame 3, as in
    /// `a_member_past_a_fence_rewinds_its_shard_to_the_fenced_frame`: shard
    /// state, cursor and frames 3 and 4 as the fenced session left them.
    pub(crate) struct PastFence {
        pub(crate) global: Arc<HypergraphCrdt>,
        state: HypergraphState,
        pub(crate) shard: Arc<HypergraphCrdt>,
        pub(crate) clock: quil_store::RocksClockStore,
        pub(crate) _clock_db: quil_store::RocksDb,
        successor: Session,
        pub(crate) filter: Vec<u8>,
        fenced_digest: [u8; 32],
        pub(crate) fenced_roots: [[u8; 32]; 4],
        due: u64,
    }

    impl PastFence {
        /// GLOBAL fences the successor at its base, never having run, and
        /// authorizes the next session from it: also based at the fence.
        fn fence_successor_at_its_base(&self) -> Session {
            let next = self.fence_successor(self.due + 1);
            assert_eq!(next.base_frame, 3);
            next
        }

        /// GLOBAL fences the successor, asked to close at its frame
        /// `frame`, and authorizes the next session from there.
        fn fence_successor(&self, frame: u64) -> Session {
            let request = handoff::schedule(
                &self.state,
                frame,
                vec![self.filter.clone()],
                vec![DesiredCommittee {
                    filter: self.filter.clone(),
                    members: self.successor.members.clone(),
                }],
            )
            .unwrap();
            commit(&self.global, &self.state, frame);
            let due = schedule::fence_due_frame(request.frame);
            assert_eq!(
                schedule::fence_stalled_sources(&self.state, due, &[self.filter.clone()], None)
                    .unwrap(),
                1
            );
            commit(&self.global, &self.state, due);
            let next = handoff::head(&self.state, &self.filter).unwrap().unwrap();
            assert_eq!(next.generation, self.successor.generation + 1);
            next
        }
    }

    pub(crate) fn store_header(
        clock: &quil_store::RocksClockStore,
        header: quil_types::proto::global::FrameHeader,
    ) {
        store_frame(
            clock,
            quil_types::proto::global::AppShardFrame {
                header: Some(header),
                ..Default::default()
            },
        );
    }

    /// Commit `frame` to `clock` as its shard's frame at that height.
    fn store_frame(
        clock: &quil_store::RocksClockStore,
        frame: quil_types::proto::global::AppShardFrame,
    ) {
        use quil_types::store::ClockStore as _;
        let header = frame.header.as_ref().unwrap();
        let (filter, number) = (header.address.clone(), header.frame_number);
        let selector = vec![number as u8; 32];
        let txn = clock.new_transaction(false).unwrap();
        clock
            .stage_shard_clock_frame(&selector, &frame, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        let txn = clock.new_transaction(false).unwrap();
        clock
            .commit_shard_clock_frame(&filter, number, &selector, txn.as_ref(), false)
            .unwrap();
        txn.commit().unwrap();
    }

    /// Whether `outcome` is a pass at the fence (frame 3) by a member of
    /// `session` that holds nothing past it to drop, so that nothing is
    /// rewound or deleted. At or below a fence that is `Unapplied` with
    /// nothing dropped rather than `Untouched`: the start then also drops
    /// the fenced session's finalized records past the fence, which a start
    /// stopped after its frames went may still hold.
    fn nothing_past_the_fence(outcome: &FenceRewind, session: &Session) -> bool {
        matches!(outcome, FenceRewind::Unapplied { fence: 3, generation, dropped: 0, .. }
            if *generation == session.generation)
    }

    pub(crate) fn past_fence() -> PastFence {
        past_fence_due(
            3 + schedule::FENCE_AFTER_EPOCHS * quil_types::consensus::epoch_length_frames(),
        )
    }

    /// [`past_fence`], with GLOBAL fencing the predecessor (requested at
    /// frame 3) at `due` and not at the frame before it.
    fn past_fence_due(due: u64) -> PastFence {
        past_fence_from(
            due,
            quil_types::proto::global::FrameHeader {
                address: vec![0x02; 32],
                frame_number: 3,
                rank: 5,
                output: vec![0x33; 32],
                ..Default::default()
            },
            true,
        )
    }

    /// [`past_fence_due`] with frame 3 as `fence`, of the whole application
    /// it names, and without any vertex unless `rows`.
    fn past_fence_from(
        due: u64,
        fence: quil_types::proto::global::FrameHeader,
        rows: bool,
    ) -> PastFence {
        let (global, state) = global_state();
        let filter = fence.address.clone();
        let app_address: [u8; 32] = filter.as_slice().try_into().unwrap();
        let (source, _, _) = closing_session(&global, &state, &filter);
        let clock_db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(clock_db.inner());
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        let shard = crdt_on(&clock_db);
        shard.set_unified_tree(true);
        let at = |byte: u8| quil_hypergraph::Location {
            app_address,
            data_address: [byte; 32],
        };
        if rows {
            shard.add_vertex(&at(1), b"one").unwrap();
        }
        shard
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&filter, 3))
            .unwrap();
        let fenced_roots = shard.capture_committed_shard(&filter).unwrap().roots;
        if rows {
            shard
                .add_vertex(&at(1), b"one, changed after the fence")
                .unwrap();
        }
        shard
            .commit_with_frame_cursor_and_records(4, &cursor_key, &outflow_records(&filter, 4))
            .unwrap();
        let fenced_digest = quil_crypto::poseidon::hash_bytes_to_32(&fence.output).unwrap();
        store_header(&clock, fence);
        store_header(
            &clock,
            quil_types::proto::global::FrameHeader {
                address: filter.clone(),
                frame_number: 4,
                rank: 6,
                output: vec![0x44; 32],
                parent_selector: fenced_digest.to_vec(),
                state_roots: fenced_roots.iter().map(|root| root.to_vec()).collect(),
                ..Default::default()
            },
        );
        handoff::record_session_tip(
            &state,
            4,
            &source.id().unwrap(),
            &Checkpoint {
                frame: 3,
                view: 5,
                digest: fenced_digest,
                state_roots: [[1; 32]; 4],
                history_root: [2; 32],
            },
        )
        .unwrap();
        assert_eq!(
            schedule::fence_stalled_sources(&state, due - 1, &[filter.clone()], None).unwrap(),
            0
        );
        assert_eq!(
            schedule::fence_stalled_sources(&state, due, &[filter.clone()], None).unwrap(),
            1
        );
        commit(&global, &state, due);
        let successor = handoff::head(&state, &filter).unwrap().unwrap();
        PastFence {
            global,
            state,
            shard,
            clock,
            _clock_db: clock_db,
            successor,
            filter,
            fenced_digest,
            fenced_roots,
            due,
        }
    }

    /// `header` of a frame without requests, with the output it produces.
    fn sealed_header(
        mut header: quil_types::proto::global::FrameHeader,
    ) -> quil_types::proto::global::FrameHeader {
        header.requests_root = vec![0; 32];
        sealed_over(header, &[])
    }

    /// `header` with the output it produces, `global_output` being that of
    /// the GLOBAL frame it is anchored at.
    pub(crate) fn sealed_over(
        mut header: quil_types::proto::global::FrameHeader,
        global_output: &[u8],
    ) -> quil_types::proto::global::FrameHeader {
        header.output = quil_crypto::porep::deterministic_app_frame_output(
            &header.parent_selector,
            &header.requests_root,
            &header.state_roots,
            &quil_crypto::porep::derive_storage_beacon(header.global_frame_number, global_output),
            header.frame_number,
            header.rank,
            &header.prover,
            header.difficulty,
            header.fee_multiplier_vote,
            header.timestamp,
            &header.storage_attestation_root,
            quil_execution::global_intrinsic::frame_header::fee_total_from_bytes(&header.fee_total),
            &header.settlements,
            &header.accumulator,
            &header.spends,
        )
        .to_vec();
        header
    }

    /// A member whose cursor and clock head, frame 4, are the frame GLOBAL
    /// last committed for the current session: that session's first frame,
    /// over frame 3 where it was authorized. Frame 4 has no requests. With
    /// `rows` the shard holds one vertex, whose blob was since written over
    /// by an edit that is no frame's; without, nothing.
    pub(crate) fn at_committed_tip(rows: bool) -> PastFence {
        at_committed_tip_of([0x02; 32], rows, |_, header| {
            quil_types::proto::global::AppShardFrame {
                header: Some(sealed_header(header)),
                ..Default::default()
            }
        })
    }

    /// [`at_committed_tip`] for application `app`, with the frame 4 that
    /// `tip` makes of its header, not yet sealed.
    pub(crate) fn at_committed_tip_of(
        app: [u8; 32],
        rows: bool,
        tip: impl FnOnce(
            &PastFence,
            quil_types::proto::global::FrameHeader,
        ) -> quil_types::proto::global::AppShardFrame,
    ) -> PastFence {
        let address = app.to_vec();
        let past = past_fence_from(
            3 + schedule::FENCE_AFTER_EPOCHS * quil_types::consensus::epoch_length_frames(),
            sealed_header(quil_types::proto::global::FrameHeader {
                address: address.clone(),
                frame_number: 3,
                rank: 5,
                state_roots: vec![vec![1; 32]; 4],
                ..Default::default()
            }),
            rows,
        );
        let header = quil_types::proto::global::FrameHeader {
            address,
            frame_number: 4,
            rank: 6,
            parent_selector: past.successor.genesis.to_vec(),
            state_roots: past.fenced_roots.iter().map(|root| root.to_vec()).collect(),
            ..Default::default()
        };
        let tip = tip(&past, header);
        past.clock
            .delete_shard_clock_frame_range(&past.filter, 4, 5)
            .unwrap();
        let output = &tip.header.as_ref().unwrap().output;
        past.execute_successor_at(quil_crypto::poseidon::hash_bytes_to_32(output).unwrap());
        store_frame(&past.clock, tip);
        past
    }

    impl PastFence {
        /// GLOBAL executes the successor through frame 4, whose output is `output`.
        pub(crate) fn execute_successor(&self, output: u8) {
            self.execute_successor_at(
                quil_crypto::poseidon::hash_bytes_to_32(&[output; 32]).unwrap(),
            );
        }

        fn execute_successor_at(&self, digest: [u8; 32]) {
            handoff::record_session_tip(
                &self.state,
                self.due + 1,
                &self.successor.id().unwrap(),
                &Checkpoint {
                    frame: 4,
                    view: 9,
                    digest,
                    state_roots: [[3; 32]; 4],
                    history_root: [0; 32],
                },
            )
            .unwrap();
            commit(&self.global, &self.state, self.due + 1);
        }

        fn cursor(&self) -> u64 {
            self.shard
                .read_frame_cursor(&quil_store::encoding::consensus_materialized_cursor_key(
                    &self.filter,
                ))
                .unwrap()
        }
    }

    /// Stores and applies the successor's own frame `number`, anchored at
    /// `anchor`, as [`dated_own_frames`] makes it.
    fn dated_own_frame(past: &PastFence, number: u64, anchor: u64, certified: bool) {
        let output = |number: u64| vec![0xA0 + number as u8; 32];
        let parent_selector = if number == 4 {
            past.successor.genesis
        } else {
            quil_crypto::poseidon::hash_bytes_to_32(&output(number - 1)).unwrap()
        };
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: number,
                rank: number + 2,
                parent_selector: parent_selector.to_vec(),
                output: output(number),
                global_frame_number: anchor,
                state_roots: past.fenced_roots.iter().map(|root| root.to_vec()).collect(),
                public_key_signature_bls48581: certified
                    .then(|| certificate_of(past.successor.generation, number + 2)),
                ..Default::default()
            },
        );
        if number > past.cursor() {
            let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
            past.shard
                .commit_with_frame_cursor_and_records(
                    number,
                    &cursor_key,
                    &outflow_records(&past.filter, number),
                )
                .unwrap();
        }
    }

    /// The successor's own frames 4..=`head`, each anchored at `anchor`, in
    /// place of the fenced session's, the cursor at `head`. Frame 4 names the
    /// successor's genesis. With `certified` each carries the certificate an
    /// archive serves it with.
    fn dated_own_frames(past: &PastFence, head: u64, anchor: u64, certified: bool) {
        use quil_types::store::ClockStore as _;
        past.clock
            .delete_shard_clock_frame_range(&past.filter, 4, 9)
            .unwrap();
        for number in 4..=head {
            dated_own_frame(past, number, anchor, certified);
        }
        assert_eq!(past.cursor(), head);
    }

    /// An uncertified frame `number` of the fenced session, linked to none.
    fn old_frame(past: &PastFence, number: u64) {
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: number,
                rank: number + 2,
                output: vec![0x40 | number as u8; 32],
                parent_selector: vec![0x99; 32],
                global_frame_number: past.due - 40,
                ..Default::default()
            },
        );
    }

    /// Commit the re-anchor `outcome` owes at the fence, frame 3, as the
    /// shard sync and the actor do: the fenced frame and its state are held.
    fn commit_reanchor(past: &PastFence, outcome: &FenceRewind) {
        let marker = outcome.reanchor().expect("owes a re-anchor");
        let marker = marker.with_head(&past.clock, &past.filter);
        write_reanchor_marker(&past.clock, &past.filter, &marker).unwrap();
        rebase_for_reanchor(
            &past.shard,
            &past.clock,
            &past.filter,
            &marker,
            3,
            Some(&header_frame(&past.filter, 2, 0x22)),
            |_| Ok(()),
        )
        .unwrap();
        past.shard
            .rewind_app_shard(&past.filter, &past.fenced_roots)
            .unwrap();
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 3,
                rank: 5,
                output: vec![0x33; 32],
                ..Default::default()
            },
        );
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        past.shard.checkpoint_frame_cursor(3, &cursor_key).unwrap();
        assert_eq!(gate_of(past), ReanchorGate::Absent);
    }

    fn drop_frame(past: &PastFence, number: u64) {
        use quil_types::store::ClockStore as _;
        past.clock
            .delete_shard_clock_frame_range(&past.filter, number, number + 1)
            .unwrap();
    }

    /// Frame `number` stays listed, its stored row no frame.
    fn unreadable_row(past: &PastFence, number: u64) {
        past._clock_db
            .inner()
            .put(
                quil_store::encoding::clock_shard_frame_key(&past.filter, number),
                [0xff; 16],
            )
            .unwrap();
    }

    fn judged(past: &PastFence) -> FenceRewind {
        fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap()
    }

    fn accepted(past: &PastFence) -> Result<()> {
        successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor)
    }

    // A leader whose latest GLOBAL frame authorized its session (`due`)
    // anchors a margin before it. The member that holds the fenced frame and
    // the session's first one keeps its frames, whatever they anchor.
    #[test]
    fn a_voter_keeps_own_frames_anchored_before_the_fence_date() {
        for back in [4, 3, 2, 1, 0, 40] {
            let past = past_fence();
            dated_own_frames(&past, 6, past.due - back, false);
            let outcome = judged(&past);
            assert!(
                matches!(outcome, FenceRewind::Untouched),
                "back {back}: {outcome:?}"
            );
            accepted(&past).unwrap();
        }
    }

    // A joiner that lacks the fenced frame (an archive bootstrap at frame 5
    // installs 4 and 5), or the session's first one too (a bootstrap at 6),
    // is judged by the date its frames anchor: before the fence they
    // re-anchor the shard, though they link to the session's genesis; from
    // the fence on they stay.
    #[test]
    fn a_late_joiner_is_judged_by_the_date_its_own_frames_anchor() {
        for (missing, back, reanchored) in
            [(3, 4, true), (3, 1, true), (3, 0, false), (4, 0, false)]
        {
            let past = past_fence();
            dated_own_frames(&past, 6, past.due - back, true);
            drop_frame(&past, missing);
            let outcome = judged(&past);
            assert_eq!(
                outcome.reanchor().is_some(),
                reanchored,
                "missing {missing} back {back}: {outcome:?}"
            );
            assert!(
                reanchored || matches!(outcome, FenceRewind::Untouched),
                "missing {missing} back {back}: {outcome:?}"
            );
        }
    }

    // The joiner without the fenced frame, before GLOBAL has executed a frame
    // it holds: its frames stay, and its start is refused over the fenced
    // frame it never held.
    #[test]
    fn a_late_joiner_without_the_fenced_frame_is_refused_before_global_executes() {
        let past = past_fence();
        dated_own_frames(&past, 6, past.due, true);
        drop_frame(&past, 3);
        assert!(matches!(judged(&past), FenceRewind::Untouched));
        let refused = accepted(&past).unwrap_err();
        assert!(
            matches!(&refused, QuilError::Consensus(text)
                if text.contains("local frame 3 at the fence is not the fenced frame")),
            "{refused}"
        );
    }

    // The joiner without the session's first frame, anchored at the fence
    // and before GLOBAL has executed any: its frames stay, and its start is
    // refused as if they were another session's.
    #[test]
    fn a_late_joiner_without_the_first_frame_is_refused_before_global_executes() {
        let past = past_fence();
        dated_own_frames(&past, 6, past.due, true);
        drop_frame(&past, 4);
        assert!(matches!(judged(&past), FenceRewind::Untouched));
        let refused = accepted(&past).unwrap_err();
        assert!(
            matches!(&refused, QuilError::Consensus(text)
                if text.contains("the frames past it are not this session's")),
            "{refused}"
        );
    }

    // A joiner without the fenced frame, installed below a frame of the
    // fenced session it still holds, is re-anchored: the clock head's date
    // tells. That holds with GLOBAL's executed tip just above the cursor,
    // below the old frame, and above both.
    #[test]
    fn a_joiner_below_an_old_frame_is_reanchored() {
        for back in [4, 0] {
            for tip in [None, Some(7), Some(10)] {
                let past = past_fence();
                dated_own_frames(&past, 6, past.due - back, true);
                drop_frame(&past, 3);
                old_frame(&past, 9);
                if let Some(tip) = tip {
                    execute_successor_through(&past, tip, 0xA0 | tip as u8);
                }
                let outcome = judged(&past);
                assert!(
                    outcome.reanchor().is_some(),
                    "back {back} tip {tip:?}: {outcome:?}"
                );
            }
        }
    }

    // Without the session's first frame, a head anchored just before the
    // fence, GLOBAL having executed no frame, is re-anchored, and the start
    // then passes.
    #[test]
    fn a_joiner_without_the_first_frame_or_a_tip_is_reanchored_and_starts() {
        for back in 1..=4 {
            let past = past_fence();
            dated_own_frames(&past, 6, past.due - back, true);
            drop_frame(&past, 4);
            let outcome = judged(&past);
            assert!(
                outcome.reanchor().is_some(),
                "no tip, back {back}: {outcome:?}, then the start: {:?}",
                accepted(&past)
            );
            commit_reanchor(&past, &outcome);
            let outcome = judged(&past);
            assert!(
                nothing_past_the_fence(&outcome, &past.successor),
                "{outcome:?}"
            );
            accepted(&past).unwrap();
        }
    }

    // The same with GLOBAL's executed tip below the head and no frame held
    // there to compare.
    #[test]
    fn a_joiner_without_the_first_frame_above_an_unheld_tip_is_reanchored() {
        for back in 1..=4 {
            let past = past_fence();
            dated_own_frames(&past, 6, past.due - back, true);
            drop_frame(&past, 4);
            drop_frame(&past, 5);
            execute_successor_through(&past, 5, 0xA5);
            let outcome = judged(&past);
            assert!(
                outcome.reanchor().is_some(),
                "tip below, back {back}: {outcome:?}, then the start: {:?}",
                accepted(&past)
            );
        }
    }

    // The same behind GLOBAL's executed tip: re-anchored too, though the
    // frames up to the tip would tell whose the head is.
    #[test]
    fn a_joiner_without_the_first_frame_behind_the_tip_is_reanchored() {
        for back in 1..=4 {
            let past = past_fence();
            dated_own_frames(&past, 6, past.due - back, true);
            drop_frame(&past, 4);
            execute_successor_through(&past, 8, 0xA8);
            let outcome = judged(&past);
            assert!(
                outcome.reanchor().is_some(),
                "tip above, back {back}: {outcome:?}"
            );
        }
    }

    // With neither the head's row nor the first frame, any frame held tells:
    // a higher one anchored before the fence re-anchors the shard.
    #[test]
    fn a_member_without_its_head_row_is_judged_by_the_frames_held() {
        let past = past_fence();
        dated_own_frames(&past, 6, past.due, false);
        drop_frame(&past, 4);
        drop_frame(&past, 6);
        old_frame(&past, 8);
        let outcome = judged(&past);
        assert!(outcome.reanchor().is_some(), "head row absent: {outcome:?}");
    }

    // A re-anchor at the fence and the replay of the session's frames past it
    // end the matter, though those anchor before the fence: a later start
    // finds the session's own chain.
    #[test]
    fn a_second_start_after_the_reanchor_leaves_the_member_untouched() {
        let past = past_fence();
        let anchor = past.due - 4;
        dated_own_frames(&past, 6, anchor, true);
        drop_frame(&past, 4);
        let outcome = judged(&past);
        commit_reanchor(&past, &outcome);
        for number in 4..=6 {
            dated_own_frame(&past, number, anchor, true);
        }
        for start in 1..=2 {
            let outcome = judged(&past);
            assert!(
                matches!(outcome, FenceRewind::Untouched),
                "after the re-anchor, start {start}: {outcome:?}"
            );
            accepted(&past).unwrap();
        }
    }

    // The session's first frame, installed under frames of the fenced session
    // that do not link to it, does not make them the session's.
    #[test]
    fn an_own_first_frame_under_unlinked_old_frames_is_reanchored() {
        let past = past_fence();
        dated_own_frames(&past, 4, past.due, true);
        for number in [5, 6] {
            old_frame(&past, number);
        }
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        past.shard
            .commit_with_frame_cursor_and_records(6, &cursor_key, &outflow_records(&past.filter, 6))
            .unwrap();
        drop_frame(&past, 3);
        let outcome = judged(&past);
        assert!(outcome.reanchor().is_some(), "{outcome:?}");
    }

    // Without the first frame and any certificate, a head anchored within the
    // margin before the fence is either session's: the shard is re-anchored.
    #[test]
    fn an_uncertified_head_anchored_within_the_margin_is_reanchored() {
        for back in 1..=4 {
            let past = past_fence();
            dated_own_frames(&past, 6, past.due - back, false);
            drop_frame(&past, 4);
            let outcome = judged(&past);
            assert!(outcome.reanchor().is_some(), "back {back}: {outcome:?}");
        }
    }

    // Below the margin the date alone tells: the fenced session's.
    #[test]
    fn a_head_anchored_below_the_margin_is_reanchored() {
        let past = past_fence();
        dated_own_frames(&past, 6, past.due - 5, false);
        drop_frame(&past, 4);
        let outcome = judged(&past);
        assert!(outcome.reanchor().is_some(), "{outcome:?}");
    }

    // A fenced or a first frame that is stored but cannot be read: a head
    // anchored before the fence is re-anchored, a later one is left as it is
    // and refused.
    #[test]
    fn an_unreadable_fenced_or_first_frame_is_reanchored_by_date_or_refused() {
        for unread in [3, 4] {
            for back in [1, 0] {
                let past = past_fence();
                dated_own_frames(&past, 6, past.due - back, true);
                unreadable_row(&past, unread);
                let outcome = judged(&past);
                assert_eq!(
                    outcome.reanchor().is_some(),
                    back == 1,
                    "unread {unread} back {back}: {outcome:?}"
                );
                assert!(accepted(&past).is_err(), "unread {unread} back {back}");
            }
        }
    }

    // A clock head that cannot be read says nothing of its date: the member
    // it alone would re-anchor keeps its frames.
    #[test]
    fn an_unreadable_clock_head_is_passed_over_by_the_date_check() {
        let past = past_fence();
        dated_own_frames(&past, 6, past.due, true);
        drop_frame(&past, 3);
        old_frame(&past, 9);
        assert!(judged(&past).reanchor().is_some(), "the head read");
        unreadable_row(&past, 9);
        let outcome = judged(&past);
        assert!(matches!(outcome, FenceRewind::Untouched), "{outcome:?}");
    }

    // Another frame than GLOBAL's held above the cursor at its executed tip
    // judges the member, though never applied: refused with the fenced and
    // the first frame held, re-anchored without either.
    #[test]
    fn another_frame_above_the_cursor_at_the_executed_tip_judges_the_head() {
        for missing in [None, Some(3), Some(4)] {
            let past = past_fence();
            dated_own_frames(&past, 6, past.due, true);
            store_header(
                &past.clock,
                quil_types::proto::global::FrameHeader {
                    address: past.filter.clone(),
                    frame_number: 7,
                    rank: 9,
                    output: vec![0x99; 32],
                    parent_selector: vec![0x98; 32],
                    global_frame_number: past.due,
                    ..Default::default()
                },
            );
            if let Some(missing) = missing {
                drop_frame(&past, missing);
            }
            execute_successor_through(&past, 7, 0xA7);
            let outcome = fence_rewind(&past.global, &past.shard, &past.clock, &past.successor);
            match (missing, outcome) {
                (None, Err(QuilError::Consensus(text))) => {
                    assert!(text.contains("is not the one GLOBAL executed"), "{text}")
                }
                (Some(_), Ok(outcome)) if outcome.reanchor().is_some() => {}
                (_, outcome) => panic!("missing {missing:?}: {outcome:?}"),
            }
        }
    }

    /// The lines a start of `past`'s member logs that contain `text`.
    fn said(past: &PastFence, text: &str) -> Vec<String> {
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _guard = logs.install();
        let _ = fence_rewind(&past.global, &past.shard, &past.clock, &past.successor);
        let _ = accepted(past);
        logs.lines_with(text)
    }

    const DATED: &str = "replaced from an archive although its frames link to this session";
    const WAITS: &str = "this worker waits to join its shard's session";

    // A shard re-anchored for one frame's date is named only when its state
    // links to the session: by a certificate, or by the session's genesis.
    #[test]
    fn a_shard_reanchored_by_date_although_it_links_is_named() {
        let past = past_fence();
        dated_own_frames(&past, 6, past.due - 1, false);
        drop_frame(&past, 3);
        drop_frame(&past, 5);
        assert!(judged(&past).reanchor().is_some());
        assert_eq!(
            said(&past, DATED),
            Vec::<String>::new(),
            "a hole below the head"
        );

        dated_own_frames(&past, 6, past.due - 1, false);
        let lines = said(&past, DATED);
        assert_eq!(lines.len(), 1, "{lines:?}");
        for field in [
            format!("filter={}", hex::encode(&past.filter)),
            format!("generation={}", past.successor.generation),
            "fence=3 local_head=6 session_tip=none".into(),
            format!(
                "dated_frame=4 dated_at={} fenced_at={}",
                past.due - 1,
                past.due
            ),
            "linked_to=\"this session's genesis\"".into(),
        ] {
            assert!(lines[0].contains(&field), "{field}: {lines:?}");
        }
        assert_eq!(said(&past, DATED), Vec::<String>::new(), "a repeat");
    }

    // The frames read for that line are few, however long the chain: a link
    // further below the head is not looked for.
    #[test]
    fn a_shard_reanchored_by_date_far_past_its_last_link_is_not_named() {
        let named_at = |head: u64| {
            let past = past_fence();
            dated_own_frames(&past, head, past.due - 1, false);
            drop_frame(&past, 3);
            let lines = said(&past, DATED);
            assert!(judged(&past).reanchor().is_some(), "head {head}");
            lines.len()
        };
        let most = 3 + 64;
        assert_eq!(named_at(most + 1), 0, "past the walk's bound");
        assert_eq!(named_at(most), 1, "at the walk's bound");
    }

    #[test]
    fn a_shard_reanchored_by_date_over_its_own_certificate_is_named() {
        let past = past_fence();
        dated_own_frames(&past, 6, past.due - 1, true);
        drop_frame(&past, 4);
        let lines = said(&past, DATED);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("linked_to=\"a certificate of this session\"")
                && lines[0].contains("dated_frame=6"),
            "{lines:?}"
        );
    }

    // A late joiner that a start refuses before GLOBAL has executed any frame
    // of its session is named with the cause and what it waits for; a member
    // that passes is not.
    #[test]
    fn a_late_joiner_refused_without_the_first_frame_is_named() {
        let past = past_fence();
        dated_own_frames(&past, 6, past.due, true);
        assert_eq!(said(&past, WAITS), Vec::<String>::new(), "a voter");
        drop_frame(&past, 4);
        let lines = said(&past, WAITS);
        assert_eq!(lines.len(), 1, "{lines:?}");
        for field in [
            format!("generation={}", past.successor.generation),
            "fence=3 local_head=6 session_tip=\"none\"".into(),
            "cause=\"the frame after the fence is not held, or".into(),
            "the start passes once GLOBAL has executed a frame".into(),
        ] {
            assert!(lines[0].contains(&field), "{field}: {lines:?}");
        }
        assert_eq!(said(&past, WAITS), Vec::<String>::new(), "a repeat");
        execute_successor_through(&past, 6, 0xA6);
        accepted(&past).unwrap();
    }

    #[test]
    fn a_late_joiner_refused_without_the_fenced_frame_is_named() {
        let past = past_fence();
        dated_own_frames(&past, 6, past.due, true);
        drop_frame(&past, 3);
        let lines = said(&past, WAITS);
        assert_eq!(lines.len(), 1, "{lines:?}");
        let cause = "cause=\"local frame 3 at the fence is not the fenced frame\"";
        assert!(lines[0].contains(cause), "{lines:?}");
        assert_eq!(said(&past, WAITS), Vec::<String>::new(), "a repeat");
        execute_successor_through(&past, 6, 0xA6);
        accepted(&past).unwrap();
    }

    /// What a start says of the frames `above` frame 4, each a number, its
    /// parent and the generation its certificate claims, if it has one; and
    /// whether it says more at a second start.
    fn kept_above(above: &[(u64, [u8; 32], Option<u64>)]) -> Vec<String> {
        let past = past_fence();
        dated_own_frames(&past, 4, past.due, false);
        for (number, parent, generation) in above {
            store_header(
                &past.clock,
                quil_types::proto::global::FrameHeader {
                    address: past.filter.clone(),
                    frame_number: *number,
                    rank: number + 2,
                    output: vec![0x40 | *number as u8; 32],
                    parent_selector: parent.to_vec(),
                    public_key_signature_bls48581: generation
                        .map(|generation| certificate_of(generation, number + 2)),
                    ..Default::default()
                },
            );
        }
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _guard = logs.install();
        for _ in 0..2 {
            let dropped =
                drop_old_frames_above(&past.clock, &past.successor, 4, &mut |_, _, _| Ok(()));
            assert!(dropped.unwrap().is_none(), "{above:?}");
        }
        logs.lines_with("frames above this worker's state are kept")
    }

    /// The identity of a frame that [`dated_own_frame`] (`0xA0`) or
    /// [`kept_above`] (`0x40`) gives `output`.
    fn id_of(output: u8) -> [u8; 32] {
        quil_crypto::poseidon::hash_bytes_to_32(&[output; 32]).unwrap()
    }

    fn assert_kept(above: &[(u64, [u8; 32], Option<u64>)], cause: &str, head: u64, lowest: u64) {
        let lines = kept_above(above);
        assert_eq!(lines.len(), 1, "{cause}: {lines:?}");
        let fields =
            format!("local_head=4 clock_head={head} lowest_read={lowest} cause=\"{cause}\"");
        assert!(lines[0].contains(&fields), "{fields}: {lines:?}");
    }

    const OTHER: [u8; 32] = [0x99; 32];

    // Frames that stay above the state, and may hold the start, are named
    // with the cause, once for two starts.
    #[test]
    fn an_uncertified_run_over_a_gap_is_named() {
        let run = [(6, OTHER, None), (7, id_of(0x46), None)];
        assert_kept(&run, "uncertified-run-unlinked", 7, 6);
    }

    #[test]
    fn an_uncertified_run_that_leaves_the_state_is_named() {
        let run = [(5, OTHER, None), (6, id_of(0x45), None)];
        assert_kept(&run, "no-old-certificate", 6, 5);
    }

    #[test]
    fn old_frames_over_no_held_frame_are_named() {
        let far = 4 + MAX_OWN_CHAIN_FRAMES + 10;
        assert_kept(&[(far, OTHER, Some(0))], "no-frame-below", far, far);
    }

    #[test]
    fn old_frames_that_extend_the_state_are_named() {
        let run = [(5, id_of(0xA4), Some(0))];
        assert_kept(&run, "old-frames-extend-head", 5, 5);
    }

    // Frames not applied yet, and those a certificate of the session (or a
    // later one) covers, are as they should be.
    #[test]
    fn ordinary_frames_above_the_state_are_not_named() {
        let silent = Vec::<String>::new();
        assert_eq!(kept_above(&[]), silent, "nothing above");
        let unapplied = [(5, id_of(0xA4), None), (6, id_of(0x45), None)];
        assert_eq!(kept_above(&unapplied), silent, "not applied yet");
        let own = past_fence().successor.generation;
        for generation in [own, own + 1] {
            let certified = [(7, OTHER, Some(generation))];
            assert_eq!(kept_above(&certified), silent, "generation {generation}");
        }
    }

    // A frame that cannot be read is taken for one not held, as before, and
    // each check that does so says it once; a frame not held is not named.
    #[test]
    fn a_frame_taken_for_none_because_it_cannot_be_read_is_named() {
        const UNREAD: &str = "the check goes on as if this worker held none there";
        let checks = |lines: Vec<String>| -> std::collections::BTreeSet<String> {
            let named: Vec<String> = lines
                .iter()
                .map(|line| line.split("check=\"").nth(1).unwrap())
                .map(|rest| rest.split('"').next().unwrap().to_string())
                .collect();
            let once: std::collections::BTreeSet<String> = named.iter().cloned().collect();
            assert_eq!(once.len(), named.len(), "{lines:?}");
            once
        };
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _guard = logs.install();
        let start = |past: &PastFence| {
            let _ = fence_rewind(&past.global, &past.shard, &past.clock, &past.successor);
            let _ = accepted(past);
        };

        let past = past_fence();
        dated_own_frames(&past, 6, past.due, true);
        for absent in [6, 4, 3] {
            drop_frame(&past, absent);
            start(&past);
            assert!(local_frame_digest(&past.clock, &past.filter, absent).is_none());
        }
        assert_eq!(logs.lines_with(UNREAD), Vec::<String>::new(), "not held");

        let past = past_fence();
        dated_own_frames(&past, 6, past.due, true);
        old_frame(&past, 9);
        for unread in [9, 6, 4, 3] {
            unreadable_row(&past, unread);
            start(&past);
            start(&past);
        }
        execute_successor_through(&past, 6, 0xA6);
        start(&past);
        let floor = executed_session_floor(&past.global, &past.clock, &past.successor, 6);
        assert_eq!(floor.unwrap(), None);
        assert!(local_frame_digest(&past.clock, &past.filter, 6).is_none());

        let sealed = ended_at_base(true);
        sealed.ended_frames();
        sealed
            ._clock_db
            .inner()
            .put(
                quil_store::encoding::clock_shard_frame_key(&sealed.filter, 4),
                [0xff; 16],
            )
            .unwrap();
        let _ = successor_state_matches(
            &sealed.global,
            &sealed.shard,
            &sealed.clock,
            &sealed.successor,
        );

        let expected = [
            "date of the head",
            "date of the latest frame",
            "digest of a held frame",
            "ended session's frames",
            "fence check at the executed tip",
            "frame at the executed tip",
            "frame at the fence",
            "lowest frame kept",
            "own chain",
            "own chain's head",
            "start check at the executed tip",
            "start check past a sealed checkpoint",
        ];
        assert_eq!(
            checks(logs.lines_with(UNREAD)),
            expected.map(String::from).into(),
        );
    }

    // A member that refused the frame after a fence (a fee vote out of
    // bounds; devnet r6, 2026-11-11) never applied it: its cursor stayed at
    // the fence, but its clock store kept the frames the fenced session
    // finalized on top of it. Its start read the highest as its head and
    // refused it ("outside the terminal checkpoint: above its frame") every
    // 10 s to the run's end. They go, the head back at the fence frame; the
    // session's own frame past the fence stays.
    #[test]
    fn a_member_that_never_applied_a_frame_past_a_fence_drops_the_fenced_sessions_frames() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        let at_fence = crdt();
        at_fence
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&past.filter, 3))
            .unwrap();
        // The refused frame 4 never reached its clock store; the frames the
        // fenced session finalized on top of it did.
        past.clock
            .delete_shard_clock_frame_range(&past.filter, 4, 5)
            .unwrap();
        for (number, output) in [(5, 0x55), (6, 0x66)] {
            store_header(
                &past.clock,
                quil_types::proto::global::FrameHeader {
                    address: past.filter.clone(),
                    frame_number: number,
                    rank: number + 2,
                    output: vec![output; 32],
                    parent_selector: vec![output - 0x11; 32],
                    ..Default::default()
                },
            );
        }
        let head = || {
            past.clock
                .get_latest_shard_clock_frame(&past.filter)
                .unwrap()
                .header
                .unwrap()
                .frame_number
        };
        assert_eq!(head(), 6, "SETUP");

        fence_rewind(&past.global, &at_fence, &past.clock, &past.successor).unwrap();
        assert_eq!(
            head(),
            3,
            "REFUSER: the fenced session's frames past the fence stayed this member's head"
        );
        for number in [5, 6] {
            assert!(
                past.clock
                    .get_shard_clock_frame(&past.filter, number, false)
                    .is_err(),
                "frame {number} of the fenced session is deleted"
            );
        }
        assert_eq!(at_fence.read_frame_cursor(&cursor_key).unwrap(), 3);
        successor_state_matches(&past.global, &at_fence, &past.clock, &past.successor).unwrap();

        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 4,
                rank: 7,
                output: vec![0x45; 32],
                parent_selector: past.successor.genesis.to_vec(),
                global_frame_number: past.due,
                ..Default::default()
            },
        );
        fence_rewind(&past.global, &at_fence, &past.clock, &past.successor).unwrap();
        assert_eq!(head(), 4, "the session's own frame past the fence went");
    }

    /// `past`'s index of its latest shard frame cannot be read.
    fn unreadable_head(past: &PastFence) -> quil_store::testing::UnreadableValue {
        quil_store::testing::UnreadableValue::new(
            &past._clock_db.inner(),
            &quil_store::encoding::clock_shard_latest_index(&past.filter),
        )
    }

    fn holds(past: &PastFence, number: u64) -> bool {
        use quil_types::store::ClockStore as _;
        past.clock
            .get_shard_clock_frame(&past.filter, number, false)
            .is_ok()
    }

    /// Frame 6 of the fenced session, finalized on top of what this member
    /// applied.
    fn store_unapplied(past: &PastFence) {
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 6,
                rank: 8,
                output: vec![0x66; 32],
                ..Default::default()
            },
        );
    }

    /// A rewind to the fence that cannot read the latest frame's number,
    /// though its start just did, changes nothing, and the next start
    /// rewinds: it moved the cursor and left the discarded frames above the
    /// old one for good.
    #[test]
    fn a_rewind_that_cannot_read_the_latest_frame_is_left_to_the_next_start() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        // Apart from the shard's state, which the rewind reads too.
        let clock_db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(clock_db.inner());
        for number in [3, 4, 6] {
            let frame = header_frame(&past.filter, number, number as u8);
            store_header(&clock, frame.header.unwrap());
        }
        let holds = |number| {
            clock
                .get_shard_clock_frame(&past.filter, number, false)
                .is_ok()
        };
        let unreadable = quil_store::testing::UnreadableValue::new(
            &clock_db.inner(),
            &quil_store::encoding::clock_shard_latest_index(&past.filter),
        );
        let rewind = || {
            let roots = &past.fenced_roots;
            rewind_shard(&past.shard, &clock, &past.filter, 3, 4, roots)
        };
        let refused = rewind();
        assert!(
            refused.is_err() && past.cursor() == 4 && holds(4),
            "REWOUND-UNREAD: {refused:?}, cursor {}, frame 6 held: {}",
            past.cursor(),
            holds(6)
        );
        unreadable.repair();
        rewind().unwrap();
        assert_eq!(past.cursor(), 3);
        assert!(holds(3) && !holds(4) && !holds(6));
    }

    /// A member that never applied a frame past the fence does not start
    /// over discarded ones because the latest number could not be read.
    #[test]
    fn unapplied_frames_past_a_fence_are_not_kept_by_a_failed_read_of_the_latest() {
        let past = past_fence();
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        let at_fence = crdt();
        at_fence
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&past.filter, 3))
            .unwrap();
        let unreadable = unreadable_head(&past);
        let rewind = || fence_rewind(&past.global, &at_fence, &past.clock, &past.successor);
        let refused = rewind();
        assert!(refused.is_err(), "KEPT-UNREAD: {refused:?}");
        unreadable.repair();
        let outcome = rewind().unwrap();
        assert!(
            matches!(outcome, FenceRewind::Unapplied { dropped: 1, .. }),
            "{outcome:?}"
        );
        assert!(holds(&past, 3) && !holds(&past, 4));
    }

    /// Fail the delete of `filter`'s frame `number`: it reads this key
    /// first, which nothing else does.
    fn undeletable(
        db: &quil_store::RocksDb,
        filter: &[u8],
        number: u64,
    ) -> quil_store::testing::UnreadableValue {
        quil_store::testing::UnreadableValue::new(
            &db.inner(),
            &quil_store::encoding::clock_prover_trie_key(filter, 0, number),
        )
    }

    /// A rewind to a fence whose delete of the discarded frames fails is
    /// finished by the next start: the clock head had moved apart from them,
    /// so no later start looked for them.
    #[test]
    fn a_rewind_whose_delete_fails_is_finished_by_the_next_start() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        let rewind = || fence_rewind(&past.global, &past.shard, &past.clock, &past.successor);
        let fault = undeletable(&past._clock_db, &past.filter, 4);
        let stopped = rewind();
        assert!(stopped.is_err(), "premise: {stopped:?}");
        fault.repair();
        let finished = rewind();
        assert!(
            finished.is_ok() && !holds(&past, 4),
            "REWIND-UNFINISHED: {finished:?}"
        );
        assert_eq!(past.cursor(), 3);
        let head = past
            .clock
            .get_latest_shard_clock_frame_number(&past.filter)
            .unwrap();
        assert_eq!(head, Some(3));
    }

    /// A rewind to a sealed checkpoint, past a session GLOBAL ended there,
    /// is finished by the next start too.
    #[test]
    fn a_rewind_to_a_sealed_checkpoint_whose_delete_fails_is_finished_by_the_next_start() {
        let ended = ended_at_base(true);
        ended.ended_frames();
        let rewind = || fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor);
        let fault = undeletable(&ended._clock_db, &ended.filter, 4);
        let stopped = rewind();
        assert!(stopped.is_err(), "premise: {stopped:?}");
        fault.repair();
        use quil_types::store::ClockStore as _;
        let finished = rewind();
        assert!(
            finished.is_ok()
                && ended
                    .clock
                    .get_shard_clock_frame(&ended.filter, 4, false)
                    .is_err(),
            "SEALED-UNFINISHED: {finished:?}"
        );
        ended.assert_rewound();
    }

    /// The start that finishes that rewind cannot read the frame after the
    /// checkpoint: it is refused, and the next one finishes it. Taken for no
    /// frame, the member started over the ended session's.
    #[test]
    fn a_rewind_to_a_sealed_checkpoint_is_not_ended_by_a_failed_read() {
        let ended = ended_at_base(true);
        ended.ended_frames();
        let rewind = || fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor);
        let fault = undeletable(&ended._clock_db, &ended.filter, 4);
        let stopped = rewind();
        assert!(stopped.is_err(), "premise: {stopped:?}");
        fault.repair();
        let db = ended._clock_db.inner();
        let key = quil_store::encoding::clock_shard_frame_key(&ended.filter, 4);
        let frame = db.get(&key).unwrap().unwrap();
        ended.unreadable(4);
        let refused = rewind();
        db.put(&key, frame).unwrap();
        assert!(refused.is_err(), "SEALED-UNREAD: {refused:?}");
        rewind().unwrap();
        ended.assert_rewound();
    }

    /// The start that finishes a rewind to a fence drops the finalized
    /// records of the ended session it was looked through, the uncertified
    /// one of its first frame too, whether or not its frames are still held.
    /// That record was replayed into the successor at every start.
    #[test]
    fn a_finished_rewind_to_a_fence_drops_the_ended_sessions_records() {
        use quil_types::store::ClockStore as _;
        for (sealed, frames_held) in [(false, true), (false, false), (true, true), (true, false)] {
            let ended = ended_at_base(sealed);
            ended.ended_frames();
            let directory = tempfile::tempdir().unwrap();
            let records =
                crate::cw_app_seams::FinalizedRecords::open(directory.path().join("records"))
                    .unwrap();
            for number in [4, 5] {
                let frame = ended
                    .clock
                    .get_shard_clock_frame(&ended.filter, number, false)
                    .unwrap();
                records
                    .persist_implied(number, false, &prost::Message::encode_to_vec(&frame))
                    .unwrap();
            }
            let rewind =
                || fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor);
            if frames_held {
                let fault = undeletable(&ended._clock_db, &ended.filter, 4);
                let stopped = rewind();
                assert!(stopped.is_err(), "premise: {stopped:?}");
                fault.repair();
            } else {
                rewind().unwrap();
            }
            let finished = rewind();
            if let Ok(FenceRewind::Unapplied {
                fence,
                fenced,
                generation,
                ..
            }) = &finished
            {
                records
                    .discard_unapplied_above(*fence, fenced, *generation)
                    .unwrap();
            }
            assert!(
                !records.any_above(3),
                "ENDED-RECORDS-KEPT: sealed {sealed}, frames held {frames_held}: {finished:?}"
            );
        }
    }

    /// This session's own frames past a fence stay when the first of them
    /// does not read: skipped, it left the next, finalized through a
    /// descendant, without anything to show whose it is, and both went.
    #[test]
    fn own_frames_past_a_fence_are_not_dropped_by_a_failed_read() {
        let past = past_fence();
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        let at_fence = crdt();
        at_fence
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&past.filter, 3))
            .unwrap();
        let link = quil_crypto::poseidon::hash_bytes_to_32(&[0x45; 32]).unwrap();
        for (number, output, parent) in [(4, 0x45, past.successor.genesis), (5, 0x46, link)] {
            store_header(
                &past.clock,
                quil_types::proto::global::FrameHeader {
                    address: past.filter.clone(),
                    frame_number: number,
                    rank: number + 3,
                    output: vec![output; 32],
                    parent_selector: parent.to_vec(),
                    global_frame_number: past.due,
                    ..Default::default()
                },
            );
        }
        let rewind = || fence_rewind(&past.global, &at_fence, &past.clock, &past.successor);
        let db = past._clock_db.inner();
        let key = quil_store::encoding::clock_shard_frame_key(&past.filter, 4);
        let frame = db.get(&key).unwrap().unwrap();
        db.put(&key, [0xff; 16]).unwrap();
        let refused = rewind();
        assert!(
            refused.is_err() && db.get(&key).unwrap().is_some() && holds(&past, 5),
            "OWN-DROPPED-UNREAD: {refused:?}"
        );
        db.put(&key, frame).unwrap();
        let kept = rewind().unwrap();
        assert!(nothing_past_the_fence(&kept, &past.successor), "{kept:?}");
        assert!(holds(&past, 4) && holds(&past, 5));
    }

    /// A frame right after a fence that does not read stays when the fenced
    /// session's certified frame above it goes: it may be this session's own,
    /// which, read, keeps both. The clock head moves back to the fence, and
    /// the next start finds nothing left to drop.
    #[test]
    fn an_unread_frame_past_a_fence_stays_when_fenced_frames_above_it_go() {
        use quil_types::store::ClockStore as _;
        for above in [5, 6] {
            let past = past_fence();
            let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
            let at_fence = crdt();
            at_fence
                .commit_with_frame_cursor_and_records(
                    3,
                    &cursor_key,
                    &outflow_records(&past.filter, 3),
                )
                .unwrap();
            let own = past.successor.generation;
            for (number, parent, generation) in [
                (4, past.successor.genesis, own),
                (above, [0x99; 32], own - 1),
            ] {
                store_header(
                    &past.clock,
                    quil_types::proto::global::FrameHeader {
                        address: past.filter.clone(),
                        frame_number: number,
                        rank: number + 2,
                        output: vec![0x60 | number as u8; 32],
                        parent_selector: parent.to_vec(),
                        global_frame_number: past.due,
                        public_key_signature_bls48581: claiming(generation),
                        ..Default::default()
                    },
                );
            }
            let db = past._clock_db.inner();
            let key = quil_store::encoding::clock_shard_frame_key(&past.filter, 4);
            let frame = db.get(&key).unwrap().unwrap();
            db.put(&key, [0xff; 16]).unwrap();
            let rewind = || fence_rewind(&past.global, &at_fence, &past.clock, &past.successor);
            let dropped = rewind();
            assert!(
                db.get(&key).unwrap().is_some(),
                "UNREAD-DROPPED: fenced frame {above}: {dropped:?}"
            );
            assert!(
                matches!(dropped, Ok(FenceRewind::Unapplied { fence: 3, .. }))
                    && !holds(&past, above),
                "FENCED-KEPT: fenced frame {above}: {dropped:?}"
            );
            let head = past.clock.get_latest_shard_clock_frame_number(&past.filter);
            assert_eq!(head.unwrap(), Some(3));
            for stored in [None, Some(frame)] {
                if let Some(frame) = stored {
                    db.put(&key, frame).unwrap();
                }
                let again = rewind().unwrap();
                assert!(nothing_past_the_fence(&again, &past.successor), "{again:?}");
            }
            assert!(holds(&past, 4));
        }
    }

    /// A member at a fence whose drop of the frames past it fails drops them
    /// at the next start.
    #[test]
    fn a_drop_past_a_fence_whose_delete_fails_is_finished_by_the_next_start() {
        let past = past_fence();
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        let at_fence = crdt();
        at_fence
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&past.filter, 3))
            .unwrap();
        let rewind = || fence_rewind(&past.global, &at_fence, &past.clock, &past.successor);
        let fault = undeletable(&past._clock_db, &past.filter, 4);
        let stopped = rewind();
        assert!(stopped.is_err(), "premise: {stopped:?}");
        fault.repair();
        let finished = rewind();
        assert!(
            matches!(finished, Ok(FenceRewind::Unapplied { dropped: 1, .. })) && !holds(&past, 4),
            "DROP-UNFINISHED: {finished:?}"
        );
        assert!(holds(&past, 3));
    }

    /// A re-anchor's rebase that cannot read the latest frame's number
    /// stays owed: it committed, and left the discarded frames above the
    /// cursor for good.
    #[test]
    fn a_rebase_that_cannot_read_the_latest_frame_stays_owed() {
        let past = past_fence();
        store_unapplied(&past);
        let marker = ReanchorMarker {
            generation: past.successor.generation,
            fence: 3,
            from_cursor: 4,
            head: None,
        };
        write_reanchor_marker(&past.clock, &past.filter, &marker).unwrap();
        let unreadable = unreadable_head(&past);
        let predecessor = quil_types::proto::global::AppShardFrame {
            header: Some(quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 2,
                output: vec![0x22; 32],
                ..Default::default()
            }),
            ..Default::default()
        };
        let rebase = || {
            rebase_for_reanchor(
                &past.shard,
                &past.clock,
                &past.filter,
                &marker,
                3,
                Some(&predecessor),
                |_| Ok(()),
            )
        };
        let refused = rebase();
        assert!(
            refused.is_err() && past.cursor() == 4 && holds(&past, 4),
            "REBASED-UNREAD: {refused:?}, cursor {}, frame 6 held: {}",
            past.cursor(),
            holds(&past, 6)
        );
        assert_eq!(
            read_reanchor_marker(&past.clock, &past.filter).unwrap(),
            Some(marker)
        );
        unreadable.repair();
        assert_eq!(rebase().unwrap(), Rebased { from: 3, to: 6 });
        assert_eq!(past.cursor(), 2);
        assert!(!holds(&past, 4) && !holds(&past, 6));
    }

    /// A header signature whose certificate claims `generation`, unsigned:
    /// what reads a frame's generation unverified takes it.
    fn claiming(generation: u64) -> Option<quil_types::proto::keys::Bls48581AggregateSignature> {
        use quil_cw_consensus::_codec::Encode as _;
        use quil_cw_consensus::_consensus::{
            simplex::types::Proposal,
            types::{Epoch, Round, View},
        };
        let certificate = Proposal::new(
            Round::new(Epoch::new(generation), View::new(5)),
            View::new(0),
            quil_cw_consensus::_crypto::sha256::Digest([0; 32]),
        )
        .encode()
        .to_vec();
        Some(quil_types::proto::keys::Bls48581AggregateSignature {
            signature: quil_cw_consensus::app_cert::wrap_cert_for_header(&certificate),
            ..Default::default()
        })
    }

    // A member at a fence that holds its session's own frames past it, but
    // not the first (a gap after the fence), keeps them: a certified one by
    // its certificate's generation, and one its quorum finalized only
    // through a certified descendant, with no certificate of its own, by
    // that descendant's. Judged by its missing certificate alone, the
    // session's own implied frame was deleted as the fenced session's. The
    // fenced session's frames above such a gap go, implied or certified.
    #[test]
    fn own_frames_above_a_gap_past_a_fence_stay_implied_or_certified() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        let at_fence = crdt();
        at_fence
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&past.filter, 3))
            .unwrap();
        past.clock
            .delete_shard_clock_frame_range(&past.filter, 4, 5)
            .unwrap();
        let store = |number: u64, generation: Option<u64>| {
            store_header(
                &past.clock,
                quil_types::proto::global::FrameHeader {
                    address: past.filter.clone(),
                    frame_number: number,
                    rank: number + 2,
                    output: vec![0x60 | number as u8; 32],
                    parent_selector: quil_crypto::poseidon::hash_bytes_to_32(
                        &[0x60 | (number - 1) as u8; 32],
                    )
                    .unwrap()
                    .to_vec(),
                    public_key_signature_bls48581: generation.and_then(claiming),
                    ..Default::default()
                },
            )
        };
        let head = || {
            past.clock
                .get_latest_shard_clock_frame(&past.filter)
                .unwrap()
                .header
                .unwrap()
                .frame_number
        };
        let (own, fenced) = (past.successor.generation, past.successor.generation - 1);

        store(5, Some(own));
        assert!(
            nothing_past_the_fence(
                &fence_rewind(&past.global, &at_fence, &past.clock, &past.successor).unwrap(),
                &past.successor
            ),
            "the rewind dropped the session's own certified frame past a gap"
        );
        assert_eq!(
            head(),
            5,
            "the session's own certified frame past a gap went"
        );

        past.clock
            .delete_shard_clock_frame_range(&past.filter, 5, 6)
            .unwrap();
        store(6, None);
        store(7, Some(own));
        assert!(
            nothing_past_the_fence(
                &fence_rewind(&past.global, &at_fence, &past.clock, &past.successor).unwrap(),
                &past.successor
            ),
            "IMPLIED_OWN: the rewind judged the session's own implied frame past a gap the fenced session's and dropped it"
        );
        assert_eq!(head(), 7, "the session's own frames past a gap went");
        assert!(past
            .clock
            .get_shard_clock_frame(&past.filter, 6, false)
            .is_ok());

        store(7, Some(fenced));
        fence_rewind(&past.global, &at_fence, &past.clock, &past.successor).unwrap();
        assert_eq!(head(), 3, "the fenced session's frames past a gap stayed");
        for number in [6, 7] {
            assert!(
                past.clock
                    .get_shard_clock_frame(&past.filter, number, false)
                    .is_err(),
                "frame {number} of the fenced session is deleted"
            );
        }
    }

    // Above a gap after a fence, an implied frame is the session's own only
    // through the certified frame it links up to, frame by frame. One the
    // lowest own certified frame does not extend, or extends only through a
    // frame not held, is not shown to be the session's: the frames past the
    // fence go, as when the fenced session's are lowest, and the shard sync
    // brings back the session's own. Kept, a fenced session's frame would
    // stay this member's head, which its start refuses at every retry.
    #[test]
    fn an_implied_frame_past_a_fence_an_own_frame_does_not_extend_goes() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        let at_fence = crdt();
        at_fence
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&past.filter, 3))
            .unwrap();
        let own = past.successor.generation;
        let store = |number: u64, parent: u8, generation: Option<u64>| {
            store_header(
                &past.clock,
                quil_types::proto::global::FrameHeader {
                    address: past.filter.clone(),
                    frame_number: number,
                    rank: number + 2,
                    output: vec![0x60 | number as u8; 32],
                    parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&[parent; 32])
                        .unwrap()
                        .to_vec(),
                    public_key_signature_bls48581: generation.and_then(claiming),
                    ..Default::default()
                },
            )
        };
        let head = || {
            past.clock
                .get_latest_shard_clock_frame(&past.filter)
                .unwrap()
                .header
                .unwrap()
                .frame_number
        };
        let held = |number: u64| {
            past.clock
                .get_shard_clock_frame(&past.filter, number, false)
                .is_ok()
        };

        // Frame 7 extends a frame 6 other than the one held.
        past.clock
            .delete_shard_clock_frame_range(&past.filter, 4, 9)
            .unwrap();
        store(6, 0x55, None);
        store(7, 0x99, Some(own));
        fence_rewind(&past.global, &at_fence, &past.clock, &past.successor).unwrap();
        assert!(
            head() == 3 && !held(6),
            "UNLINKED: an implied frame past a fence that the session's own frame does not \
             extend stayed as the session's"
        );

        // Frame 8 names frame 6's output as its parent, but is not the frame
        // after it: frame 7 is not held.
        store(6, 0x55, None);
        store(8, 0x66, Some(own));
        fence_rewind(&past.global, &at_fence, &past.clock, &past.successor).unwrap();
        assert!(
            head() == 3 && !held(6),
            "NUMBER: an implied frame past a fence below a gap the session's own frame \
             names as its parent across the gap stayed as the session's"
        );
    }

    // A member still holding the fenced predecessor's frames once the
    // successor has produced past the fence was never rewound: the rewind
    // waited for GLOBAL to have executed nothing past the fence. A member
    // whose frame at the executed tip is not the one GLOBAL executed
    // rewinds all the same, and then holds exactly the fenced frame.
    #[test]
    fn a_member_past_a_fence_rewinds_after_its_successor_has_produced() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        past.execute_successor(0x55);
        assert!(
            successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor)
                .is_err()
        );

        assert_eq!(
            rewind_past_fence(&past.global, &past.shard, &past.clock, &past.successor).unwrap(),
            Some(3)
        );
        assert_eq!(
            past.shard
                .capture_committed_shard(&past.filter)
                .unwrap()
                .roots,
            past.fenced_roots
        );
        assert_eq!(past.cursor(), 3);
        assert!(
            past.clock
                .get_shard_clock_frame(&past.filter, 4, false)
                .is_err(),
            "the discarded frame is deleted"
        );
        successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
    }

    // From the early fence frame GLOBAL fences two epochs after the closing
    // request (`schedule::fence_due_frame`). A frame past the fence that
    // extends the fenced frame is the predecessor's and is discarded, here
    // one anchored the frame before the fence; the successor's own first
    // frame names the session's genesis and stays. The anchor does not tell
    // them apart (`a_frame_extending_the_fence_is_rewound_however_late_it_anchors`).
    #[test]
    fn an_early_fence_rewinds_the_predecessors_frame_and_keeps_the_sessions_own() {
        handoff::set_early_fence_frame_for_thread(Some(0));
        let due = 3 + 2 * quil_types::consensus::epoch_length_frames();
        assert_eq!(schedule::fence_due_frame(3), due);
        let past = past_fence_due(due);
        let header = |rank: u64, output: u8, anchor: u64| quil_types::proto::global::FrameHeader {
            address: past.filter.clone(),
            frame_number: 4,
            rank,
            output: vec![output; 32],
            parent_selector: past.fenced_digest.to_vec(),
            global_frame_number: anchor,
            state_roots: past.fenced_roots.iter().map(|root| root.to_vec()).collect(),
            ..Default::default()
        };
        store_header(&past.clock, header(6, 0x44, due - 1));
        assert_eq!(
            rewind_past_fence(&past.global, &past.shard, &past.clock, &past.successor).unwrap(),
            Some(3),
            "extends the fenced frame: the predecessor's"
        );
        assert_eq!(past.cursor(), 3);

        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        let own = quil_hypergraph::Location {
            app_address: [0x02; 32],
            data_address: [4; 32],
        };
        past.shard.add_vertex(&own, b"the successor's own").unwrap();
        past.shard
            .commit_with_frame_cursor_and_records(4, &cursor_key, &outflow_records(&past.filter, 4))
            .unwrap();
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                parent_selector: past.successor.genesis.to_vec(),
                ..header(7, 0x55, due)
            },
        );
        assert_eq!(
            rewind_past_fence(&past.global, &past.shard, &past.clock, &past.successor).unwrap(),
            None,
            "names the session's genesis: the successor's own"
        );
        assert_eq!(past.cursor(), 4);
        assert_eq!(
            past.shard.get_vertex_data(&own),
            Some(b"the successor's own".to_vec())
        );
        handoff::set_early_fence_frame_for_thread(None);
    }

    // A member whose frame at the executed tip is the one GLOBAL executed
    // holds this session's own chain, whatever its frames' anchors say.
    #[test]
    fn a_member_holding_the_executed_tip_is_not_rewound() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        past.execute_successor(0x44);
        let roots = past
            .shard
            .capture_committed_shard(&past.filter)
            .unwrap()
            .roots;
        assert!(matches!(
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap(),
            FenceRewind::Untouched
        ));
        assert_eq!(
            rewind_past_fence(&past.global, &past.shard, &past.clock, &past.successor).unwrap(),
            None
        );
        assert_eq!(
            past.shard
                .capture_committed_shard(&past.filter)
                .unwrap()
                .roots,
            roots
        );
        assert_eq!(past.cursor(), 4);
        assert!(past
            .clock
            .get_shard_clock_frame(&past.filter, 4, false)
            .is_ok());
        successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
    }

    /// The successor's own frames 4 through `through` past the fence at 3,
    /// anchored at the fence, materialized through the last: the first names
    /// the session's genesis, as a session's first frame does, and frame `n`
    /// has output `0x50 | n`.
    fn own_frames(past: &PastFence, through: u64) {
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        let mut parent = past.successor.genesis;
        for number in 4..=through {
            let output = vec![0x50 | number as u8; 32];
            store_header(
                &past.clock,
                quil_types::proto::global::FrameHeader {
                    address: past.filter.clone(),
                    frame_number: number,
                    rank: number,
                    output: output.clone(),
                    parent_selector: parent.to_vec(),
                    global_frame_number: past.due,
                    ..Default::default()
                },
            );
            parent = quil_crypto::poseidon::hash_bytes_to_32(&output).unwrap();
        }
        past.shard
            .commit_with_frame_cursor_and_records(
                through,
                &cursor_key,
                &outflow_records(&past.filter, through),
            )
            .unwrap();
    }

    /// GLOBAL executes the successor through frame `frame`, whose output is `output`.
    fn execute_successor_through(past: &PastFence, frame: u64, output: u8) {
        handoff::record_session_tip(
            &past.state,
            past.due + 1,
            &past.successor.id().unwrap(),
            &Checkpoint {
                frame,
                view: 9,
                digest: quil_crypto::poseidon::hash_bytes_to_32(&[output; 32]).unwrap(),
                state_roots: [[3; 32]; 4],
                history_root: [0; 32],
            },
        )
        .unwrap();
        commit(&past.global, &past.state, past.due + 1);
    }

    /// The fenced checkpoint the successor is based at.
    fn fence_of(past: &PastFence) -> Checkpoint {
        let view = CommittedView::capture(&past.global).unwrap();
        effective_origins(&view, &past.successor)
            .unwrap()
            .origins
            .remove(0)
            .1
    }

    // A member restarted inside its session before GLOBAL executed any of
    // the session's frames holds them past the fence. Its first frame names
    // the session's genesis, not the fenced frame: it is no predecessor's
    // and resumes, unrewound. Refused before as frames that "differ from the
    // fenced frame", the member stayed blocked for its whole session.
    #[test]
    fn a_member_restarted_inside_its_session_before_global_executed_it_resumes() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        own_frames(&past, 5);
        let roots = past
            .shard
            .capture_committed_shard(&past.filter)
            .unwrap()
            .roots;
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        assert!(matches!(outcome, FenceRewind::Untouched), "{outcome:?}");
        assert_eq!(
            rewind_past_fence(&past.global, &past.shard, &past.clock, &past.successor).unwrap(),
            None
        );
        assert_eq!(
            past.shard
                .capture_committed_shard(&past.filter)
                .unwrap()
                .roots,
            roots
        );
        assert_eq!(past.cursor(), 5);
        assert!(
            past.clock
                .get_shard_clock_frame(&past.filter, 4, false)
                .is_ok(),
            "its own frames stay"
        );
        successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
    }

    // A member restarted while its session ran on lies behind GLOBAL's
    // executed tip of the session. It is told to catch up, which requests
    // the shard sync, instead of being refused on its own frames, which
    // requested nothing. Caught up, it resumes.
    #[test]
    fn a_member_restarted_behind_its_sessions_executed_tip_catches_up() {
        let past = past_fence();
        own_frames(&past, 5);
        execute_successor_through(&past, 7, 0x57);
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        assert!(matches!(outcome, FenceRewind::Untouched), "{outcome:?}");
        assert_eq!(past.cursor(), 5);
        let error =
            successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor)
                .unwrap_err();
        assert!(
            matches!(error, QuilError::ExecutionUnavailable(_))
                && error.to_string().contains("behind this session"),
            "{error}"
        );

        own_frames(&past, 7);
        assert!(matches!(
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap(),
            FenceRewind::Untouched
        ));
        successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
    }

    // A frame past the fence that extends the fenced frame is the fenced
    // session's, however late it anchors: GLOBAL discarded every frame past
    // the fence, and this session's own first frame names its genesis. Kept
    // when anchored at or after the fence, it left the member refused on it
    // for good, never rewound or re-anchored.
    #[test]
    fn a_frame_extending_the_fence_is_rewound_however_late_it_anchors() {
        use quil_types::store::ClockStore as _;
        for late in [0, 5] {
            let past = past_fence();
            store_header(
                &past.clock,
                quil_types::proto::global::FrameHeader {
                    address: past.filter.clone(),
                    frame_number: 4,
                    rank: 6,
                    output: vec![0x44; 32],
                    parent_selector: past.fenced_digest.to_vec(),
                    global_frame_number: past.due + late,
                    state_roots: past.fenced_roots.iter().map(|root| root.to_vec()).collect(),
                    ..Default::default()
                },
            );
            assert_eq!(
                rewind_past_fence(&past.global, &past.shard, &past.clock, &past.successor).unwrap(),
                Some(3),
                "anchored {late} frames after the fence"
            );
            assert_eq!(past.cursor(), 3);
            assert!(
                past.clock
                    .get_shard_clock_frame(&past.filter, 4, false)
                    .is_err(),
                "the discarded frame is deleted"
            );
            successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor)
                .unwrap();
        }
    }

    // A member behind its session's executed tip with a hole in its own
    // frames cannot verify them, and is asked to sync instead of being
    // refused on them. Without an executed tip past its head it stays
    // refused.
    #[test]
    fn a_hole_in_the_own_frames_behind_the_executed_tip_asks_for_a_sync() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        own_frames(&past, 6);
        past.clock
            .delete_shard_clock_frame_range(&past.filter, 5, 6)
            .unwrap();
        let error =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap_err();
        assert!(
            error.to_string().contains("differ from the fenced frame"),
            "{error}"
        );
        execute_successor_through(&past, 9, 0x59);
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        assert!(matches!(outcome, FenceRewind::Untouched), "{outcome:?}");
        assert_eq!(past.cursor(), 6);
        let error =
            successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor)
                .unwrap_err();
        assert!(
            matches!(error, QuilError::ExecutionUnavailable(_))
                && error.to_string().contains("behind this session"),
            "{error}"
        );
    }

    // Frames past the fence that are not the session's own chain stay
    // refused: a frame after the fence naming neither the fenced frame nor
    // the session's genesis, own frames over a frame at the fence that is not
    // the fenced one, and own frames whose frame at GLOBAL's executed tip is
    // not the one GLOBAL executed. Own frames broken by a frame that does
    // not extend the one before it are re-anchored instead
    // (`own_frames_broken_past_the_fence_are_reanchored`).
    #[test]
    fn frames_past_a_fence_that_are_not_the_sessions_own_chain_stay_refused() {
        let refused = |past: &PastFence, case: &str| {
            let error =
                fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap_err();
            assert!(
                error.to_string().contains("differ from the fenced frame"),
                "{case}: {error}"
            );
            let error =
                successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor)
                    .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("past the predecessor's fenced checkpoint"),
                "{case}: {error}"
            );
        };
        let past = past_fence();
        own_frames(&past, 5);
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 4,
                rank: 6,
                output: vec![0x54; 32],
                parent_selector: vec![0x99; 32],
                global_frame_number: past.due,
                ..Default::default()
            },
        );
        refused(&past, "neither parent");

        let past = past_fence();
        own_frames(&past, 5);
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 3,
                rank: 5,
                output: vec![0x34; 32],
                ..Default::default()
            },
        );
        refused(&past, "another frame at the fence");

        let past = past_fence();
        own_frames(&past, 5);
        execute_successor_through(&past, 5, 0x66);
        refused(&past, "another frame at the executed tip");
    }

    // A member's own frames past the fence broken by a frame that does not
    // extend the one before it owe a re-anchor at the frame GLOBAL
    // committed, rather than a refusal for good (an operator's node: "local
    // frame 5779 does not extend frame 5778" for 6.5 hours, nothing owed).
    // Nothing is rewound locally; the rebase drops the frames past the
    // fence, and the anchor's replay leaves a member the successor accepts,
    // at the fence with nothing past it to drop ([`nothing_past_the_fence`]).
    // Behind GLOBAL's executed tip it is re-anchored at that tip; a head
    // GLOBAL's executed tip vouches for stays untouched whatever lies below.
    #[test]
    fn own_frames_broken_past_the_fence_are_reanchored() {
        use quil_types::store::ClockStore as _;
        let broken = |through: u64| {
            let past = past_fence();
            own_frames(&past, through);
            store_header(
                &past.clock,
                quil_types::proto::global::FrameHeader {
                    address: past.filter.clone(),
                    frame_number: 5,
                    rank: 5,
                    output: vec![0x55; 32],
                    parent_selector: vec![0x99; 32],
                    global_frame_number: past.due,
                    ..Default::default()
                },
            );
            past
        };
        let past = broken(6);
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        let FenceRewind::Unrewindable { fence, error } = &outcome else {
            panic!("{outcome:?}")
        };
        assert_eq!(
            (
                fence.fence,
                fence.local_head,
                fence.session_tip,
                fence.reason
            ),
            (3, 6, None, OWN_CHAIN_BROKEN)
        );
        let error = error
            .as_ref()
            .expect("the broken link is named")
            .to_string();
        assert!(
            error.contains(&format!(
                "{OWN_CHAIN_BROKEN}: local frame 5 does not extend frame 4"
            )) && error.contains("local_head 6"),
            "{error}"
        );
        assert!(
            !error.contains(FENCE_FRAMES_DIFFER),
            "the fenced frame matched: {error}"
        );
        assert_eq!(past.cursor(), 6, "nothing is rewound locally");
        let marker = outcome
            .reanchor()
            .expect("a broken own chain owes a re-anchor");
        assert_eq!(
            marker,
            ReanchorMarker {
                generation: past.successor.generation,
                fence: 3,
                from_cursor: 6,
                head: None
            }
        );
        assert_eq!(
            committed_tip(&past.global, &past.filter).unwrap(),
            Some(3),
            "the anchor is the fence"
        );
        let marker = marker.with_head(&past.clock, &past.filter);
        write_reanchor_marker(&past.clock, &past.filter, &marker).unwrap();
        assert_eq!(gate_of(&past), ReanchorGate::Owed(marker));

        // The shard sync installed frame 3's pre-state; the actor rebases.
        let rebased = rebase_for_reanchor(
            &past.shard,
            &past.clock,
            &past.filter,
            &marker,
            3,
            Some(&header_frame(&past.filter, 2, 0x22)),
            |kept| {
                assert_eq!(kept, 2);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(rebased, Rebased { from: 3, to: 6 });
        assert_eq!(past.cursor(), 2);
        for number in 4..=6 {
            assert!(
                past.clock
                    .get_shard_clock_frame(&past.filter, number, false)
                    .is_err(),
                "frame {number} is dropped"
            );
        }
        assert_eq!(gate_of(&past), ReanchorGate::Absent);
        // The anchor's replay: the fenced frame and the state after it.
        past.shard
            .rewind_app_shard(&past.filter, &past.fenced_roots)
            .unwrap();
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 3,
                rank: 5,
                output: vec![0x33; 32],
                ..Default::default()
            },
        );
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        past.shard.checkpoint_frame_cursor(3, &cursor_key).unwrap();
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        assert!(
            nothing_past_the_fence(&outcome, &past.successor),
            "{outcome:?}"
        );
        successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor).unwrap();

        // Behind GLOBAL's executed tip: re-anchored at that tip.
        let past = broken(6);
        execute_successor_through(&past, 9, 0x59);
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        assert!(
            matches!(&outcome, FenceRewind::Unrewindable { fence, error: Some(_) }
            if fence.reason == OWN_CHAIN_BROKEN && fence.session_tip == Some(9)),
            "{outcome:?}"
        );
        assert_eq!(committed_tip(&past.global, &past.filter).unwrap(), Some(9));

        // A head at GLOBAL's executed tip, its frame the one GLOBAL executed.
        let past = broken(7);
        execute_successor_through(&past, 7, 0x57);
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        assert!(matches!(outcome, FenceRewind::Untouched), "{outcome:?}");
        assert_eq!(past.cursor(), 7);
    }

    // The own-chain check names why frames past a fence are not the
    // session's own, and walks a bounded number of them.
    #[test]
    fn the_own_chain_check_names_why_frames_are_not_the_sessions() {
        let past = past_fence();
        let fence = fence_of(&past);
        assert_eq!(
            own_session_chain(&past.clock, &past.successor, &fence, 4).unwrap(),
            OwnChain::NotOwn,
            "the predecessor's discarded frame names the fenced frame"
        );
        own_frames(&past, 6);
        assert_eq!(
            own_session_chain(&past.clock, &past.successor, &fence, 6).unwrap(),
            OwnChain::Held
        );
        match own_session_chain(&past.clock, &past.successor, &fence, 7).unwrap() {
            OwnChain::Unverified(reason) => {
                assert!(reason.contains("no local frame 7"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        match own_session_chain(
            &past.clock,
            &past.successor,
            &fence,
            3 + MAX_OWN_CHAIN_FRAMES + 1,
        )
        .unwrap()
        {
            OwnChain::Unverified(reason) => assert!(reason.contains("exceed"), "{reason}"),
            other => panic!("{other:?}"),
        }
        let mut elsewhere = past.successor.clone();
        elsewhere.base_frame = 2;
        match own_session_chain(&past.clock, &elsewhere, &fence, 6).unwrap() {
            OwnChain::Broken(reason) => assert!(reason.contains("not at the fence"), "{reason}"),
            other => panic!("{other:?}"),
        }
        let mut another = past.successor.clone();
        another.genesis = quil_crypto::poseidon::hash_bytes_to_32(&[0x77; 32]).unwrap();
        assert_eq!(
            own_session_chain(&past.clock, &another, &fence, 6).unwrap(),
            OwnChain::NotOwn,
            "a frame naming another session's genesis"
        );
        let mut held = HeldOwnChain::default();
        assert_eq!(
            own_session_chain_held(&past.clock, &past.successor, &fence, 6, &mut held).unwrap(),
            OwnChain::Held
        );
        assert_ne!(held, HeldOwnChain::default(), "a held chain is recorded");
        assert_eq!(
            own_session_chain_held(&past.clock, &another, &fence, 6, &mut held).unwrap(),
            OwnChain::NotOwn,
            "for its own session only"
        );
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 4,
                rank: 6,
                output: vec![0x54; 32],
                parent_selector: vec![0x99; 32],
                global_frame_number: past.due,
                ..Default::default()
            },
        );
        let error = fence_rewind(&past.global, &past.shard, &past.clock, &past.successor)
            .unwrap_err()
            .to_string();
        assert_eq!(
            own_session_chain(&past.clock, &past.successor, &fence, 6).unwrap(),
            OwnChain::NotOwn
        );
        for named in [
            "neither the fenced frame nor this session's genesis".to_string(),
            format!("filter {}", hex::encode(&past.filter)),
            format!("generation {}", past.successor.generation),
            "local_head 6".to_string(),
            "session_tip none".to_string(),
        ] {
            assert!(error.contains(&named), "{named}: {error}");
        }
    }

    /// A predecessor (generation 1) that ended at frame 3, sealed there or
    /// fenced at its executed tip there; a session (generation 2) whose
    /// members finalized frames past it that GLOBAL never executed, so
    /// GLOBAL fenced it at its base; and the successor (generation 3) looked
    /// through it to the predecessor's checkpoint. The member's shard is at
    /// the checkpoint, with frames 1 to 3 materialized. With `runs` above
    /// one, as many sessions in a row ended at their base (`all_ended`).
    pub(crate) struct EndedAtBase {
        pub(crate) global: Arc<HypergraphCrdt>,
        state: HypergraphState,
        pub(crate) shard: Arc<HypergraphCrdt>,
        pub(crate) clock: quil_store::RocksClockStore,
        pub(crate) _clock_db: quil_store::RocksDb,
        pub(crate) filter: Vec<u8>,
        /// The members' keys, the same in every session.
        pub(crate) signers: Vec<quil_crypto::FalconSigner>,
        ended: Session,
        all_ended: Vec<Session>,
        successor: Session,
        roots: [[u8; 32]; 4],
        frame: u64,
        sealed: bool,
    }

    /// A consensus certificate's unauthenticated prefix, which names the
    /// session generation that made it.
    fn certificate_of(
        generation: u64,
        view: u64,
    ) -> quil_types::proto::keys::Bls48581AggregateSignature {
        use quil_cw_consensus::_codec::Encode as _;
        use quil_cw_consensus::_consensus::{
            simplex::types::Proposal,
            types::{Epoch, Round, View},
        };
        let proposal = Proposal::new(
            Round::new(Epoch::new(generation), View::new(view)),
            View::new(view - 1),
            quil_cw_consensus::_crypto::sha256::Digest([0; 32]),
        );
        quil_types::proto::keys::Bls48581AggregateSignature {
            signature: quil_cw_consensus::app_cert::wrap_cert_for_header(&proposal.encode()),
            ..Default::default()
        }
    }

    fn location(byte: u8) -> quil_hypergraph::Location {
        quil_hypergraph::Location {
            app_address: [0x02; 32],
            data_address: [byte; 32],
        }
    }

    pub(crate) fn ended_at_base(sealed: bool) -> EndedAtBase {
        ended_at_base_runs(sealed, 1)
    }

    fn ended_at_base_runs(sealed: bool, runs: u64) -> EndedAtBase {
        ended_at_base_on(vec![0x02; 32], sealed, runs, |roots| roots)
    }

    /// [`ended_at_base_runs`] of shard `filter`, whose seal names its roots as
    /// `seal_roots` gives them.
    fn ended_at_base_on(
        filter: Vec<u8>,
        sealed: bool,
        runs: u64,
        seal_roots: fn([[u8; 32]; 4]) -> [[u8; 32]; 4],
    ) -> EndedAtBase {
        let (global, state) = global_state();
        let (source, signers, request) = closing_session(&global, &state, &filter);
        let clock_db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(clock_db.inner());
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        // One database for the shard's state and frames, as a worker's.
        let shard = crdt_on(&clock_db);
        shard.set_unified_tree(true);
        let mut history = handoff::history::start(&source).unwrap();
        for frame in 1..=3 {
            if frame == 3 {
                shard.add_vertex(&location(1), b"one").unwrap();
            }
            shard
                .commit_with_frame_cursor_and_records(
                    frame,
                    &cursor_key,
                    &outflow_records(&filter, frame),
                )
                .unwrap();
            history = handoff::history::link(history, &outgoing(&filter, frame)).unwrap();
        }
        let roots = shard.capture_committed_shard(&filter).unwrap().roots;
        store_header(
            &clock,
            quil_types::proto::global::FrameHeader {
                address: filter.clone(),
                frame_number: 3,
                rank: 5,
                output: vec![0x33; 32],
                ..Default::default()
            },
        );
        let digest = quil_crypto::poseidon::hash_bytes_to_32(&[0x33; 32]).unwrap();
        let mut frame = if sealed {
            let seal = Seal {
                request: request.id().unwrap(),
                session: source.id().unwrap(),
                view: 9,
                checkpoint: Checkpoint {
                    frame: 3,
                    view: 5,
                    digest,
                    state_roots: seal_roots(roots),
                    history_root: history,
                },
            };
            let certificate = crate::test_support::certify_seal(&source, &signers, &seal);
            handoff::record_session_tip(&state, 4, &seal.session, &seal.checkpoint).unwrap();
            assert!(handoff::apply_submission(
                &state,
                4,
                &CertificateSubmission { seal, certificate }
            )
            .unwrap());
            commit(&global, &state, 4);
            4
        } else {
            handoff::record_session_tip(
                &state,
                4,
                &source.id().unwrap(),
                &Checkpoint {
                    frame: 3,
                    view: 5,
                    digest,
                    state_roots: [[1; 32]; 4],
                    history_root: [2; 32],
                },
            )
            .unwrap();
            let due = schedule::fence_due_frame(3);
            assert_eq!(
                schedule::fence_stalled_sources(&state, due, &[filter.clone()], None).unwrap(),
                1
            );
            commit(&global, &state, due);
            due
        };
        let mut all_ended = Vec::new();
        for _ in 0..runs {
            let ended = handoff::head(&state, &filter).unwrap().unwrap();
            assert_eq!(ended.base_frame, 3);
            frame += 1;
            handoff::schedule(
                &state,
                frame,
                vec![filter.clone()],
                vec![DesiredCommittee {
                    filter: filter.clone(),
                    members: ended.members.clone(),
                }],
            )
            .unwrap();
            commit(&global, &state, frame);
            frame = schedule::fence_due_frame(frame);
            assert_eq!(
                schedule::fence_stalled_sources(&state, frame, &[filter.clone()], None).unwrap(),
                1
            );
            commit(&global, &state, frame);
            all_ended.push(ended);
        }
        let ended = all_ended[0].clone();
        assert_eq!(ended.generation, 2);
        let due = frame;
        let view = CommittedView::capture(&global).unwrap();
        for ended in &all_ended {
            assert!(handoff::is_fenced(&view, &ended.id().unwrap()).unwrap());
            assert!(handoff::session_tip(&view, &ended.id().unwrap())
                .unwrap()
                .is_none());
        }
        let successor = handoff::head(&state, &filter).unwrap().unwrap();
        assert_eq!((successor.generation, successor.base_frame), (2 + runs, 3));
        let effective = effective_origins(&view, &successor).unwrap();
        assert_eq!(effective.origins.len(), 1);
        assert_eq!(
            effective.origins[0].0.id().unwrap(),
            source.id().unwrap(),
            "looked through to the predecessor"
        );
        assert_eq!(
            handoff::is_fenced(&view, &source.id().unwrap()).unwrap(),
            !sealed
        );
        EndedAtBase {
            global,
            state,
            shard,
            clock,
            _clock_db: clock_db,
            filter,
            signers,
            ended,
            all_ended,
            successor,
            roots,
            frame: due,
            sealed,
        }
    }

    impl EndedAtBase {
        /// Frames 4 and 5 past the checkpoint, materialized: frame 4 names
        /// `genesis` over the checkpoint's state (as `first` leaves it) and
        /// changes vertex 1, frame 5 extends it and adds vertex 2.
        fn frames(
            &self,
            genesis: [u8; 32],
            first: impl FnOnce(&mut quil_types::proto::global::FrameHeader),
        ) {
            let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&self.filter);
            self.shard
                .add_vertex(&location(1), b"one, changed past the checkpoint")
                .unwrap();
            self.shard
                .commit_with_frame_cursor_and_records(
                    4,
                    &cursor_key,
                    &outflow_records(&self.filter, 4),
                )
                .unwrap();
            self.shard
                .add_vertex(&location(2), b"added past the checkpoint")
                .unwrap();
            self.shard
                .commit_with_frame_cursor_and_records(
                    5,
                    &cursor_key,
                    &outflow_records(&self.filter, 5),
                )
                .unwrap();
            let mut header = quil_types::proto::global::FrameHeader {
                address: self.filter.clone(),
                frame_number: 4,
                rank: 6,
                output: vec![0x44; 32],
                parent_selector: genesis.to_vec(),
                state_roots: self.roots.iter().map(|root| root.to_vec()).collect(),
                ..Default::default()
            };
            first(&mut header);
            store_header(&self.clock, header);
            store_header(
                &self.clock,
                quil_types::proto::global::FrameHeader {
                    address: self.filter.clone(),
                    frame_number: 5,
                    rank: 7,
                    output: vec![0x45; 32],
                    parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&[0x44; 32])
                        .unwrap()
                        .to_vec(),
                    ..Default::default()
                },
            );
        }

        /// The ended session's frames 4 and 5.
        fn ended_frames(&self) {
            self.frames(self.ended.genesis, |_| {});
        }

        fn cursor(&self) -> u64 {
            self.shard
                .read_frame_cursor(&quil_store::encoding::consensus_materialized_cursor_key(
                    &self.filter,
                ))
                .unwrap()
        }

        /// Frame `number` over the frames held, its certificate, if any, of
        /// session generation `generation`.
        pub(crate) fn frame_of(&self, number: u64, generation: Option<u64>) {
            store_header(
                &self.clock,
                quil_types::proto::global::FrameHeader {
                    address: self.filter.clone(),
                    frame_number: number,
                    rank: number + 2,
                    output: vec![0x40 | number as u8; 32],
                    parent_selector: quil_crypto::poseidon::hash_bytes_to_32(
                        &[0x40 | (number - 1) as u8; 32],
                    )
                    .unwrap()
                    .to_vec(),
                    global_frame_number: self.frame,
                    public_key_signature_bls48581: generation
                        .map(|generation| certificate_of(generation, number + 2)),
                    ..Default::default()
                },
            );
        }

        /// Frames 4 and 5 materialized, of which only frame 5 is still held,
        /// its certificate of `generation` ([`Self::frame_of`]).
        pub(crate) fn head_alone(&self, generation: Option<u64>) {
            use quil_types::store::ClockStore as _;
            self.ended_frames();
            self.frame_of(5, generation);
            self.clock
                .delete_shard_clock_frame_range(&self.filter, 4, 5)
                .unwrap();
            assert!(self
                .clock
                .get_shard_clock_frame(&self.filter, 4, false)
                .is_err());
            assert_eq!(self.cursor(), 5);
        }

        /// Materialized through `number`.
        pub(crate) fn applied_through(&self, number: u64) {
            self.shard
                .commit_with_frame_cursor_and_records(
                    number,
                    &quil_store::encoding::consensus_materialized_cursor_key(&self.filter),
                    &outflow_records(&self.filter, number),
                )
                .unwrap();
        }

        /// Frame `number` is stored, and cannot be decoded.
        fn unreadable(&self, number: u64) {
            use quil_types::store::ClockStore as _;
            self._clock_db
                .inner()
                .put(
                    quil_store::encoding::clock_shard_frame_key(&self.filter, number),
                    [0xff; 16],
                )
                .unwrap();
            assert!(matches!(
                self.clock
                    .get_shard_clock_frame(&self.filter, number, false),
                Err(QuilError::Serialization(_))
            ));
        }

        /// GLOBAL executed the successor's frame `number`, of `digest`.
        pub(crate) fn executed_tip(&self, number: u64, digest: [u8; 32]) {
            handoff::record_session_tip(
                &self.state,
                self.frame + 1,
                &self.successor.id().unwrap(),
                &Checkpoint {
                    frame: number,
                    view: number + 2,
                    digest,
                    state_roots: [[3; 32]; 4],
                    history_root: [0; 32],
                },
            )
            .unwrap();
            commit(&self.global, &self.state, self.frame + 1);
        }

        fn outcome(&self) -> FenceRewind {
            fence_rewind(&self.global, &self.shard, &self.clock, &self.successor).unwrap()
        }

        /// The ended session's frames are gone: state, cursor and head are
        /// the checkpoint's, which the successor accepts.
        fn assert_rewound(&self) {
            use quil_types::store::ClockStore as _;
            assert_eq!(
                self.shard
                    .capture_committed_shard(&self.filter)
                    .unwrap()
                    .roots,
                self.roots
            );
            assert_eq!(
                self.shard.get_vertex_data(&location(1)),
                Some(b"one".to_vec()),
                "a change past it is undone"
            );
            assert_eq!(
                self.shard.get_vertex_data(&location(2)),
                None,
                "an add past it is gone"
            );
            assert_eq!(self.cursor(), 3);
            assert_eq!(
                self.clock
                    .get_latest_shard_clock_frame(&self.filter)
                    .unwrap()
                    .header
                    .unwrap()
                    .frame_number,
                3
            );
            assert!(
                self.clock
                    .get_shard_clock_frame(&self.filter, 4, false)
                    .is_err(),
                "frame 4 is deleted"
            );
            assert!(
                self.clock
                    .get_shard_clock_frame(&self.filter, 5, false)
                    .is_err(),
                "frame 5 is deleted"
            );
            successor_state_matches(&self.global, &self.shard, &self.clock, &self.successor)
                .unwrap();
            // Once: nothing is left to rewind or drop, and the ended
            // sessions' records are looked for again.
            let outcome =
                fence_rewind(&self.global, &self.shard, &self.clock, &self.successor).unwrap();
            assert!(
                nothing_past_the_fence(&outcome, &self.successor),
                "once, sealed {}: {outcome:?}",
                self.sealed
            );
        }

        /// The member's state, cursor and frames past the checkpoint stay.
        fn assert_kept(&self, roots: [[u8; 32]; 4]) {
            use quil_types::store::ClockStore as _;
            assert_eq!(
                self.shard
                    .capture_committed_shard(&self.filter)
                    .unwrap()
                    .roots,
                roots
            );
            assert_eq!(self.cursor(), 5);
            assert!(self
                .clock
                .get_shard_clock_frame(&self.filter, 4, false)
                .is_ok());
        }
    }

    // A member holding frames of a session GLOBAL ended at its base, having
    // executed none, past its sealed predecessor's checkpoint: the successor
    // is looked through to that checkpoint, and the member started it over
    // the discarded frames' state, for no check ran past a sealed
    // checkpoint. It rewinds to the checkpoint.
    #[test]
    fn frames_of_a_session_ended_at_its_base_are_rewound_to_a_sealed_checkpoint() {
        let ended = ended_at_base(true);
        ended.ended_frames();
        let outcome =
            fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor).unwrap();
        assert!(matches!(outcome, FenceRewind::Rewound(3)), "{outcome:?}");
        ended.assert_rewound();
    }

    /// `roots` with the other form of each empty one, which a member holding
    /// other siblings of the shard reads.
    fn other_empty_form(roots: [[u8; 32]; 4]) -> [[u8; 32]; 4] {
        assert!(roots.contains(&[0; 32]), "a phase is empty");
        roots.map(|root| {
            if root == [0; 32] {
                quil_forest::subtree_proof::EMPTY_ROOT
            } else {
                root
            }
        })
    }

    /// A shard that is part of an application, holding [`location`] 1 and 2.
    fn part_filter() -> Vec<u8> {
        quil_forest::encode_shard_bit_path(&[0x02; 32], &[false; 6])
    }

    // The checkpoint was sealed by members whose empty phases read in the
    // other form: this member holds the sealed state.
    #[test]
    fn a_seal_naming_the_other_empty_form_is_held() {
        let ended = ended_at_base_on(part_filter(), true, 1, other_empty_form);
        assert_eq!(
            sealed_state_mismatch(&ended.global, &ended.shard, &ended.filter).unwrap(),
            None,
            "SEAL-FORM-REFUSED"
        );
        successor_state_matches(&ended.global, &ended.shard, &ended.clock, &ended.successor)
            .expect("SEAL-FORM-UNMATCHED");
    }

    // The ended session's first frame names the checkpoint's state in the
    // other empty form: its frames are rewound like any other of it.
    #[test]
    fn frames_naming_the_other_empty_form_are_rewound_to_the_checkpoint() {
        let ended = ended_at_base_on(part_filter(), true, 1, |roots| roots);
        ended.frames(ended.ended.genesis, |header| {
            header.state_roots = other_empty_form(ended.roots)
                .iter()
                .map(|root| root.to_vec())
                .collect();
        });
        let outcome = ended.outcome();
        assert!(
            matches!(outcome, FenceRewind::Rewound(3)),
            "FORM-NOT-REWOUND: {outcome:?}"
        );
        ended.assert_rewound();
    }

    // The same past a predecessor fenced at its tip: refused before as frames
    // that differ from the fenced frame, the member stayed blocked, and no
    // re-anchor followed. Rewound, it is at the fence with nothing past it
    // to drop ([`nothing_past_the_fence`]).
    #[test]
    fn frames_of_a_session_ended_at_its_base_are_rewound_to_a_fenced_checkpoint() {
        let ended = ended_at_base(false);
        ended.ended_frames();
        let outcome =
            fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor).unwrap();
        assert!(matches!(outcome, FenceRewind::Rewound(3)), "{outcome:?}");
        ended.assert_rewound();
    }

    // The frames a later start rewinds are held from the checkpoint it
    // rewinds to, sealed or fenced, through every session ended there; the
    // running session's own, and those of a shard no engine materialized
    // here, are not. Unread GLOBAL state or frames are an error, never
    // "nothing held".
    #[test]
    fn frames_of_a_session_ended_at_its_base_are_held_until_a_start_rewinds_them() {
        for (sealed, runs) in [(true, 1), (false, 1), (true, 2), (false, 2)] {
            let ended = ended_at_base_runs(sealed, runs);
            let floor =
                || ended_frames_floor(Some(&ended.global), &ended.clock, &ended.filter).unwrap();
            assert_eq!(floor(), None, "nothing past the checkpoint");
            ended.frames(ended.all_ended.last().unwrap().genesis, |_| {});
            assert_eq!(floor(), Some(3), "sealed {sealed}, runs {runs}");
            assert!(ended_frames_floor(None, &ended.clock, &ended.filter).is_err());
            let elsewhere = ended_frames_floor(None, &ended.clock, &[9; 32]).unwrap();
            assert_eq!(elsewhere, None, "never materialized here");
            let outcome =
                fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor).unwrap();
            assert!(matches!(outcome, FenceRewind::Rewound(3)), "{outcome:?}");
            assert_eq!(floor(), None, "the start ended the hold");

            let own = ended_at_base_runs(sealed, runs);
            own.frames(own.successor.genesis, |_| {});
            let floor = ended_frames_floor(Some(&own.global), &own.clock, &own.filter).unwrap();
            assert_eq!(floor, None, "the running session's own frames");
        }
    }

    // Without the frame after the checkpoint, sealed or fenced, a start
    // tells an earlier session's head by the nearest certificate below it.
    // The frames are held while one does, as a prune up to the latest frame
    // would delete it; the session's own, and those whose head GLOBAL
    // executed, are not.
    #[test]
    fn a_foreign_head_without_the_frame_after_a_checkpoint_is_held() {
        for sealed in [true, false] {
            for (foreign, tip, held) in [(true, 9, Some(3)), (false, 9, None), (true, 6, None)] {
                let ended = ended_at_base(sealed);
                let certified = if foreign {
                    &ended.ended
                } else {
                    &ended.successor
                };
                ended.head_alone(Some(certified.generation));
                ended.frame_of(6, None);
                ended.applied_through(6);
                let digest =
                    quil_crypto::poseidon::hash_bytes_to_32(&[0x40 | tip as u8; 32]).unwrap();
                ended.executed_tip(tip, digest);
                let floor =
                    ended_frames_floor(Some(&ended.global), &ended.clock, &ended.filter).unwrap();
                assert_eq!(
                    floor, held,
                    "first_lost: sealed {sealed}, foreign {foreign}, tip {tip}"
                );
                assert_eq!(ended.outcome().reanchor().is_some(), held.is_some());
            }
        }
    }

    /// The lowest frame a start of `past`'s shard still needs.
    fn floor_of(past: &PastFence) -> Option<u64> {
        ended_frames_floor(Some(&past.global), &past.clock, &past.filter).unwrap()
    }

    // The frames that extend a fenced one are held from the fence wherever
    // they anchor, as the start that takes the shard up rewinds them
    // wherever they do; that start ends the hold, and so does a later
    // session GLOBAL bases past them.
    #[test]
    fn frames_past_a_fence_are_held_until_a_start_rewinds_them() {
        for anchor in [-1, 0, 5] {
            let past = past_fence();
            store_header(
                &past.clock,
                quil_types::proto::global::FrameHeader {
                    address: past.filter.clone(),
                    frame_number: 4,
                    rank: 6,
                    output: vec![0x44; 32],
                    parent_selector: past.fenced_digest.to_vec(),
                    global_frame_number: past.due.checked_add_signed(anchor).unwrap(),
                    state_roots: past.fenced_roots.iter().map(|root| root.to_vec()).collect(),
                    ..Default::default()
                },
            );
            let held = "fenced_hold: anchored";
            assert_eq!(floor_of(&past), Some(3), "{held} {anchor} from the fence");
            assert!(ended_frames_floor(None, &past.clock, &past.filter).is_err());
            execute_successor_through(&past, 7, 0x77);
            assert_eq!(floor_of(&past), Some(3), "{held} {anchor}, executed");
            if anchor == 0 {
                assert_eq!(past.fence_successor(past.due + 2).base_frame, 7);
                assert_eq!(floor_of(&past), None, "a later checkpoint");
                continue;
            }
            let outcome =
                fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
            assert!(matches!(outcome, FenceRewind::Rewound(3)), "{outcome:?}");
            assert_eq!(floor_of(&past), None, "the start ended the hold");
        }
    }

    // Frames past a fence that break the running session's chain, or are not
    // its own, are held wherever GLOBAL's executed tip is, below the head
    // too, though the local frame there is GLOBAL's: the tip moves past the
    // head. Only the head itself executed ends the hold.
    #[test]
    fn frames_past_a_fence_are_held_until_global_executes_the_head() {
        let floor = |parents: [Option<[u8; 32]>; 2], tip, output| {
            let past = past_fence();
            own_frames(&past, 6);
            for (number, parent) in (4u64..).zip(parents) {
                let Some(parent) = parent else { continue };
                store_header(
                    &past.clock,
                    quil_types::proto::global::FrameHeader {
                        address: past.filter.clone(),
                        frame_number: number,
                        rank: number,
                        output: vec![0x50 | number as u8; 32],
                        parent_selector: parent.to_vec(),
                        global_frame_number: past.due,
                        ..Default::default()
                    },
                );
            }
            execute_successor_through(&past, tip, output);
            floor_of(&past)
        };
        let not_own = [Some(past_fence().fenced_digest), None];
        for (tip, output, held) in [
            (4, 0x54, Some(3)),
            (6, 0x56, None),
            (6, 0x99, Some(3)),
            (9, 0x59, Some(3)),
        ] {
            let floors = [[None, Some([0x99; 32])], not_own, [None, None]]
                .map(|parents| floor(parents, tip, output));
            assert_eq!(
                floors,
                [held, held, None],
                "tip_hold: (broken, not own, whole) at tip {tip}, output {output:#x}"
            );
        }
    }

    // The running session's own frames past a fence are not held, whether
    // GLOBAL has executed any of them or its tip lies past them, unless they
    // break its chain: then the start re-anchors the shard, which without
    // them it would take for a joiner's.
    #[test]
    fn own_frames_past_a_fence_are_held_only_when_broken() {
        let past = past_fence();
        own_frames(&past, 6);
        assert_eq!(floor_of(&past), None, "own_hold: none executed");
        execute_successor_through(&past, 9, 0x59);
        assert_eq!(floor_of(&past), None, "own_hold: behind the tip");
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 5,
                rank: 5,
                output: vec![0x55; 32],
                parent_selector: vec![0x99; 32],
                global_frame_number: past.due,
                ..Default::default()
            },
        );
        assert_eq!(floor_of(&past), Some(3), "broken_hold");
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        assert!(outcome.reanchor().is_some(), "{outcome:?}");
    }

    // The frame at the materialized cursor is held while later frames are
    // stored: the replay of the next one links to it.
    #[test]
    fn the_frame_at_the_cursor_is_held_below_later_frames() {
        let past = past_fence();
        own_frames(&past, 6);
        execute_successor_through(&past, 9, 0x59);
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 7,
                rank: 7,
                output: vec![0x57; 32],
                parent_selector: quil_crypto::poseidon::hash_bytes_to_32(&[0x56; 32])
                    .unwrap()
                    .to_vec(),
                ..Default::default()
            },
        );
        assert_eq!(floor_of(&past), Some(6), "cursor_hold");
    }

    // The hold ends without a start once GLOBAL has a session based past the
    // ended session's frames: no start rewinds them from there.
    #[test]
    fn frames_of_a_session_ended_at_its_base_are_not_held_past_a_later_checkpoint() {
        let ended = ended_at_base(true);
        ended.ended_frames();
        let floor =
            || ended_frames_floor(Some(&ended.global), &ended.clock, &ended.filter).unwrap();
        let tip = Checkpoint {
            frame: 7,
            view: 20,
            digest: [0x77; 32],
            state_roots: [[3; 32]; 4],
            history_root: [0; 32],
        };
        let running = ended.successor.id().unwrap();
        let mut frame = ended.frame + 1;
        handoff::record_session_tip(&ended.state, frame, &running, &tip).unwrap();
        commit(&ended.global, &ended.state, frame);
        assert_eq!(floor(), Some(3), "while the session runs on");
        frame += 1;
        handoff::schedule(
            &ended.state,
            frame,
            vec![ended.filter.clone()],
            vec![DesiredCommittee {
                filter: ended.filter.clone(),
                members: ended.successor.members.clone(),
            }],
        )
        .unwrap();
        commit(&ended.global, &ended.state, frame);
        frame = schedule::fence_due_frame(frame);
        let filters = [ended.filter.clone()];
        assert_eq!(
            schedule::fence_stalled_sources(&ended.state, frame, &filters, None).unwrap(),
            1
        );
        commit(&ended.global, &ended.state, frame);
        let head = handoff::head(&ended.state, &ended.filter).unwrap().unwrap();
        assert_eq!((head.generation, head.base_frame), (4, 7));
        assert_eq!(floor(), None);
        let outcome = fence_rewind(&ended.global, &ended.shard, &ended.clock, &head).unwrap();
        assert!(!matches!(outcome, FenceRewind::Rewound(_)), "{outcome:?}");
    }

    // A member that no longer holds the checkpoint's state is named as one
    // that cannot rewind here, which a re-anchor at the checkpoint resolves.
    #[test]
    fn frames_of_a_session_ended_at_its_base_without_the_checkpoint_state_are_unrewindable() {
        for sealed in [true, false] {
            let ended = ended_at_base(sealed);
            ended.ended_frames();
            let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&ended.filter);
            let pruned = crdt();
            pruned.set_unified_tree(true);
            pruned
                .add_vertex(&location(9), b"only the head's state")
                .unwrap();
            pruned
                .commit_with_frame_cursor_and_records(
                    5,
                    &cursor_key,
                    &outflow_records(&ended.filter, 5),
                )
                .unwrap();
            let roots = pruned.capture_committed_shard(&ended.filter).unwrap().roots;
            match fence_rewind(&ended.global, &pruned, &ended.clock, &ended.successor).unwrap() {
                FenceRewind::Unrewindable {
                    fence,
                    error: Some(QuilError::ExecutionUnavailable(_)),
                } => {
                    assert_eq!(
                        fence,
                        UnrewindableFence {
                            generation: 3,
                            local_head: 5,
                            fence: 3,
                            session_tip: None,
                            reason: "checkpoint state not retained locally",
                        },
                        "sealed {sealed}"
                    );
                }
                other => panic!("sealed {sealed}: {other:?}"),
            }
            assert_eq!(
                pruned.capture_committed_shard(&ended.filter).unwrap().roots,
                roots
            );
            assert_eq!(pruned.read_frame_cursor(&cursor_key).unwrap(), 5);
        }
    }

    // The successor's own frames past a sealed checkpoint name its genesis:
    // kept, and accepted, as are a joiner's state without frames there.
    #[test]
    fn the_sessions_own_frames_past_a_sealed_checkpoint_stay() {
        let ended = ended_at_base(true);
        ended.frames(ended.successor.genesis, |_| {});
        let roots = ended
            .shard
            .capture_committed_shard(&ended.filter)
            .unwrap()
            .roots;
        let outcome =
            fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor).unwrap();
        assert!(matches!(outcome, FenceRewind::Untouched), "{outcome:?}");
        ended.assert_kept(roots);
        successor_state_matches(&ended.global, &ended.shard, &ended.clock, &ended.successor)
            .unwrap();

        let joiner_clock_db = quil_store::RocksDb::open_in_memory().unwrap();
        let joiner_clock = quil_store::RocksClockStore::new(joiner_clock_db.inner());
        let joiner = crdt();
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&ended.filter);
        joiner
            .commit_with_frame_cursor_and_records(
                5,
                &cursor_key,
                &outflow_records(&ended.filter, 5),
            )
            .unwrap();
        store_header(
            &joiner_clock,
            quil_types::proto::global::FrameHeader {
                address: ended.filter.clone(),
                frame_number: 5,
                rank: 9,
                output: vec![0x66; 32],
                ..Default::default()
            },
        );
        assert!(matches!(
            fence_rewind(&ended.global, &joiner, &joiner_clock, &ended.successor).unwrap(),
            FenceRewind::Untouched
        ));
        successor_state_matches(&ended.global, &joiner, &joiner_clock, &ended.successor).unwrap();
    }

    // A member at frame 5 of a session GLOBAL ended at its base that no
    // longer holds frame 4, the one naming that session's genesis: the held
    // frame's certificate still says whose the state is. Read as a joiner,
    // the member started over the discarded state, or was refused at every
    // start with no re-anchor owed.
    fn a_foreign_head_alone_is_reanchored(sealed: bool, reason: &str) {
        let ended = ended_at_base(sealed);
        ended.head_alone(Some(ended.ended.generation));
        let outcome = ended.outcome();
        let accepted =
            successor_state_matches(&ended.global, &ended.shard, &ended.clock, &ended.successor);
        assert_eq!(
            outcome.reanchor(),
            Some(ReanchorMarker {
                generation: 3,
                fence: 3,
                from_cursor: 5,
                head: None
            }),
            "a foreign head alone owes a re-anchor: {outcome:?}, successor check {accepted:?}"
        );
        assert!(
            matches!(&outcome, FenceRewind::Unrewindable { fence, error: None }
            if fence.reason == reason && fence.session_tip.is_none()),
            "{outcome:?}"
        );
        assert_eq!(ended.cursor(), 5, "nothing is moved here");
    }

    #[test]
    fn a_foreign_head_without_the_frame_after_a_sealed_checkpoint_is_reanchored() {
        a_foreign_head_alone_is_reanchored(
            true,
            "no local frame after the checkpoint; a later one is an earlier session's",
        );
    }

    #[test]
    fn a_foreign_head_without_the_frame_after_a_fence_is_reanchored() {
        a_foreign_head_alone_is_reanchored(false, "no local frame after the fence");
    }

    // A member an archive sync put on the session's own chain holds no frame
    // right after the checkpoint either: its head's certificate is the
    // session's.
    #[test]
    fn an_archive_joiner_without_the_frame_after_the_checkpoint_stays() {
        for sealed in [true, false] {
            let ended = ended_at_base(sealed);
            ended.head_alone(Some(ended.successor.generation));
            let logs = crate::outage::test_logs::CapturedLogs::default();
            let _guard = logs.install();
            let outcome = ended.outcome();
            assert!(
                matches!(outcome, FenceRewind::Untouched),
                "an archive joiner stays, sealed {sealed}: {outcome:?}"
            );
            assert_eq!(logs.lines_with("cannot tell whose").len(), 0);
        }
    }

    // The same over an older frame of the ended session, which the sync left
    // below its anchor: the state is the later frame's.
    #[test]
    fn an_archive_joiner_over_an_ended_sessions_frame_stays() {
        for sealed in [true, false] {
            let ended = ended_at_base(sealed);
            ended.head_alone(Some(ended.ended.generation));
            ended.frame_of(6, Some(ended.successor.generation));
            let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&ended.filter);
            ended
                .shard
                .commit_with_frame_cursor_and_records(
                    6,
                    &cursor_key,
                    &outflow_records(&ended.filter, 6),
                )
                .unwrap();
            let outcome = ended.outcome();
            assert!(
                matches!(outcome, FenceRewind::Untouched),
                "a joiner over a stale frame stays, sealed {sealed}: {outcome:?}"
            );
        }
    }

    // A session's own frame held above a foreign head was never applied, so
    // it says nothing of the state.
    #[test]
    fn an_own_frame_above_a_foreign_head_does_not_vouch_for_it() {
        let ended = ended_at_base(true);
        ended.head_alone(Some(ended.ended.generation));
        ended.frame_of(6, Some(ended.successor.generation));
        assert_eq!(ended.cursor(), 5);
        let outcome = ended.outcome();
        assert!(
            outcome.reanchor().is_some(),
            "an unapplied own frame vouches for nothing: {outcome:?}"
        );
    }

    // A member holding its session's own chain in full, certified.
    #[test]
    fn a_member_holding_its_own_certified_chain_in_full_stays() {
        let ended = ended_at_base(true);
        ended.frames(ended.successor.genesis, |_| {});
        ended.frame_of(5, Some(ended.successor.generation));
        let roots = ended
            .shard
            .capture_committed_shard(&ended.filter)
            .unwrap()
            .roots;
        let outcome = ended.outcome();
        assert!(
            matches!(outcome, FenceRewind::Untouched),
            "the session's own chain stays: {outcome:?}"
        );
        ended.assert_kept(roots);
        successor_state_matches(&ended.global, &ended.shard, &ended.clock, &ended.successor)
            .unwrap();
    }

    // A member without the fenced frame but with its session's first one is
    // told by that frame: its uncertified chain is not called undecided.
    #[test]
    fn an_own_first_frame_without_the_fenced_one_is_not_undecided() {
        use quil_types::store::ClockStore as _;
        super::SAID_ONCE.lock().unwrap().clear();
        let ended = ended_at_base(false);
        ended.frames(ended.successor.genesis, |first| {
            first.global_frame_number = ended.frame;
        });
        ended.frame_of(5, None);
        ended
            .clock
            .delete_shard_clock_frame_range(&ended.filter, 3, 4)
            .unwrap();
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _guard = logs.install();
        let outcome = ended.outcome();
        assert!(matches!(outcome, FenceRewind::Untouched), "{outcome:?}");
        let lines = logs.lines_with("cannot tell whose");
        assert_eq!(lines.len(), 0, "the first frame tells: {lines:?}");
    }

    // Held frames without a certificate say nothing, nor does one above the
    // cursor, never applied, of this session (generation 3) or a later one:
    // the member is left as it was, and one line per process says so.
    #[test]
    fn held_frames_that_cannot_tell_whose_the_head_is_leave_it_and_say_so_once() {
        for above in [None, Some(3), Some(4)] {
            for sealed in [true, false] {
                super::SAID_ONCE.lock().unwrap().clear();
                let ended = ended_at_base(sealed);
                assert_eq!(ended.successor.generation, 3);
                ended.head_alone(None);
                if above.is_some() {
                    ended.frame_of(6, above);
                }
                let logs = crate::outage::test_logs::CapturedLogs::default();
                let _guard = logs.install();
                for _ in 0..2 {
                    let outcome = ended.outcome();
                    assert!(
                        matches!(outcome, FenceRewind::Untouched),
                        "undecided frames change nothing, above {above:?}, sealed {sealed}: {outcome:?}"
                    );
                }
                let lines = logs.lines_with("cannot tell whose");
                assert_eq!(
                    lines.len(),
                    1,
                    "undecided frames are said once, above {above:?}, sealed {sealed}: {lines:?}"
                );
                assert!(lines[0].contains("local_head=5"), "{}", lines[0]);
            }
        }
    }

    // A head certified by a later session than this node's GLOBAL view shows,
    // over an ended session's frame: the view lags, and the state is not an
    // earlier session's.
    #[test]
    fn a_later_sessions_head_over_an_ended_sessions_frame_stays() {
        for sealed in [true, false] {
            let ended = ended_at_base(sealed);
            ended.head_alone(Some(ended.ended.generation));
            ended.frame_of(6, Some(ended.successor.generation + 1));
            ended.applied_through(6);
            let outcome = ended.outcome();
            assert!(
                matches!(outcome, FenceRewind::Untouched),
                "a later session's head stays, sealed {sealed}: {outcome:?}"
            );
        }
    }

    // An ended session's head over a frame certified by this session: the
    // state is the head's.
    #[test]
    fn an_ended_sessions_head_over_an_own_frame_is_reanchored() {
        for sealed in [true, false] {
            let ended = ended_at_base(sealed);
            ended.head_alone(Some(ended.successor.generation));
            ended.frame_of(6, Some(ended.ended.generation));
            ended.applied_through(6);
            let outcome = ended.outcome();
            assert!(
                outcome.reanchor().is_some(),
                "an own frame below a foreign head does not vouch, sealed {sealed}: {outcome:?}"
            );
        }
    }

    // No frame at or below the cursor is certified: the lowest certified one
    // above it, an ended session's, tells.
    #[test]
    fn an_uncertified_head_under_an_ended_sessions_frame_is_reanchored() {
        for sealed in [true, false] {
            let ended = ended_at_base(sealed);
            ended.head_alone(None);
            ended.frame_of(6, Some(ended.ended.generation));
            assert_eq!(ended.cursor(), 5);
            let outcome = ended.outcome();
            assert!(
                outcome.reanchor().is_some(),
                "the frame above tells, sealed {sealed}: {outcome:?}"
            );
        }
    }

    // A frame that is stored but cannot be read is not an absent one: the
    // head, over an ended session's frame that would speak for the state, or
    // the frame after the checkpoint when no later one tells. Nothing is
    // judged, moved or discarded, and the error says what to check.
    #[test]
    fn an_unreadable_frame_that_nothing_else_settles_is_an_error_and_not_absent() {
        for sealed in [true, false] {
            for unreadable in [6, 4] {
                let ended = ended_at_base(sealed);
                ended.head_alone((unreadable == 6).then_some(ended.ended.generation));
                ended.frame_of(6, None);
                ended.applied_through(6);
                ended.unreadable(unreadable);
                let roots = ended
                    .shard
                    .capture_committed_shard(&ended.filter)
                    .unwrap()
                    .roots;
                let outcome =
                    fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor);
                assert!(
                    matches!(outcome, Err(QuilError::Serialization(_))),
                    "unreadable frame {unreadable} is an error, sealed {sealed}: {outcome:?}"
                );
                let error = outcome.unwrap_err().to_string();
                assert!(
                    error.contains(&hex::encode(&ended.filter))
                        && error.contains(&format!("frame {unreadable} ")),
                    "the error names the shard and frame {unreadable}, sealed {sealed}: {error}"
                );
                assert_eq!(ended.cursor(), 6);
                assert_eq!(
                    ended
                        .shard
                        .capture_committed_shard(&ended.filter)
                        .unwrap()
                        .roots,
                    roots
                );
                for number in [3, 5] {
                    assert!(ended
                        .clock
                        .get_shard_clock_frame(&ended.filter, number, false)
                        .is_ok());
                }
            }
        }
    }

    // An unreadable frame after a fence refuses no member that other frames
    // settle: a head anchored before the fence, or one that differs from the
    // frame GLOBAL executed there.
    #[test]
    fn a_fenced_member_with_an_unreadable_first_frame_is_reanchored_on_other_evidence() {
        for anchored in [true, false] {
            let ended = ended_at_base(false);
            ended.ended_frames();
            if !anchored {
                ended.frame_of(5, None);
                ended.executed_tip(5, [9; 32]);
            }
            ended.unreadable(4);
            let outcome = fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor);
            assert!(
                matches!(&outcome, Ok(outcome) if outcome.reanchor().is_some()),
                "other evidence re-anchors, anchored before the fence {anchored}: {outcome:?}"
            );
            assert_eq!(ended.cursor(), 5, "nothing is moved here");
        }
    }

    // A head certified by this session tells over an unreadable frame after
    // the checkpoint: the member stays, and starts past a sealed one.
    #[test]
    fn an_own_certified_head_over_an_unreadable_first_frame_stays() {
        for sealed in [true, false] {
            let ended = ended_at_base(sealed);
            ended.head_alone(None);
            ended.frame_of(6, Some(ended.successor.generation));
            ended.applied_through(6);
            ended.unreadable(4);
            let outcome = fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor);
            assert!(
                matches!(outcome, Ok(FenceRewind::Untouched)),
                "the head's certificate settles it, sealed {sealed}: {outcome:?}"
            );
            if sealed {
                successor_state_matches(
                    &ended.global,
                    &ended.shard,
                    &ended.clock,
                    &ended.successor,
                )
                .unwrap();
            }
        }
    }

    // The same of a head certified by an ended session: a re-anchor is owed,
    // its reason a frame that cannot be read, not one absent or read as
    // another session's.
    #[test]
    fn an_ended_sessions_head_over_an_unreadable_first_frame_is_reanchored() {
        for (sealed, reason) in [
            (
                true,
                "local frame after the checkpoint cannot be read; a later one is an earlier session's",
            ),
            (false, "local frame after the fence cannot be read"),
        ] {
            let ended = ended_at_base(sealed);
            ended.head_alone(Some(ended.ended.generation));
            ended.unreadable(4);
            let outcome = fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor);
            assert!(
                matches!(&outcome, Ok(outcome) if outcome.reanchor().is_some()),
                "a foreign certificate settles it, sealed {sealed}: {outcome:?}"
            );
            assert!(
                matches!(&outcome, Ok(FenceRewind::Unrewindable { fence, error: None })
                if fence.reason == reason),
                "the reason names the unreadable first frame, sealed {sealed}: {outcome:?}"
            );
        }
    }

    // A frame at the fence, or at the checkpoint an ended session's frames
    // build on, that is stored but cannot be read is not named as absent.
    #[test]
    fn an_unreadable_frame_at_the_fence_is_not_named_absent() {
        let past = past_fence();
        past._clock_db
            .inner()
            .put(
                quil_store::encoding::clock_shard_frame_key(&past.filter, 3),
                [0xff; 16],
            )
            .unwrap();
        let outcome = fence_rewind(&past.global, &past.shard, &past.clock, &past.successor);
        assert!(
            matches!(&outcome, Ok(FenceRewind::Unrewindable { fence, error: None })
            if fence.reason == "local frame at the fence cannot be read"),
            "the reason names the unreadable fence frame: {outcome:?}"
        );
    }

    #[test]
    fn an_unreadable_frame_at_the_checkpoint_is_not_named_absent() {
        for sealed in [true, false] {
            let ended = ended_at_base(sealed);
            ended.ended_frames();
            ended.unreadable(3);
            let outcome = fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor);
            assert!(
                matches!(&outcome, Ok(FenceRewind::Unrewindable { fence, error: None })
                if fence.reason == "local frame at the checkpoint cannot be read"),
                "the reason names the unreadable checkpoint frame, sealed {sealed}: {outcome:?}"
            );
        }
    }

    // The walk stops at its bound before it meets the unreadable frame after
    // the checkpoint: undecided, the member is refused for that frame.
    #[test]
    fn an_unreadable_first_frame_past_the_walks_bound_is_an_error() {
        for sealed in [true, false] {
            let ended = ended_at_base(sealed);
            ended.head_alone(None);
            let head = 4 + MAX_OWN_CHAIN_FRAMES;
            for number in 6..=head {
                ended.frame_of(number, None);
            }
            ended.applied_through(head);
            ended.unreadable(4);
            let outcome = fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor);
            assert!(
                matches!(&outcome, Err(error) if error.to_string().contains("frame 4 ")),
                "undecided at the bound, frame 4 is the error, sealed {sealed}: {outcome:?}"
            );
        }
    }

    // The walk up from the cursor may read what the walk down left of the
    // bound: the frames read, not the cursor's distance from the checkpoint.
    // Past that distance, a gap right below the cursor left an ended
    // session's head undecided.
    #[test]
    fn a_gap_below_a_far_head_leaves_the_walk_up_its_reads() {
        for sealed in [true, false] {
            let ended = ended_at_base(sealed);
            ended.head_alone(None);
            let head = 3 + MAX_OWN_CHAIN_FRAMES + 10;
            ended.frame_of(head, None);
            ended.frame_of(head + 1, Some(ended.ended.generation));
            ended.applied_through(head);
            let outcome = ended.outcome();
            assert!(
                outcome.reanchor().is_some(),
                "WALK-UP-SKIPPED: sealed {sealed}: {outcome:?}"
            );
        }
    }

    /// A damaged frame after the checkpoint that a drop of the ended
    /// session's frames keeps refuses no member for good: the successor's own
    /// frame there replaces it, and the next start goes on.
    #[test]
    fn a_successors_commit_replaces_a_kept_damaged_first_frame() {
        use quil_types::store::ClockStore as _;
        for sealed in [true, false] {
            let ended = ended_at_base(sealed);
            ended.frame_of(6, Some(ended.ended.generation));
            ended.unreadable(4);
            let kept = fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor);
            if sealed {
                assert!(
                    matches!(&kept, Err(error) if error.to_string().contains("frame 4 ")),
                    "{kept:?}"
                );
            } else {
                assert!(
                    matches!(&kept, Ok(FenceRewind::Unapplied { dropped, .. }) if *dropped > 0),
                    "{kept:?}"
                );
            }
            ended.frames(ended.successor.genesis, |header| {
                header.global_frame_number = ended.frame;
                header.public_key_signature_bls48581 =
                    Some(certificate_of(ended.successor.generation, 6));
            });
            let first = ended.clock.get_shard_clock_frame(&ended.filter, 4, false);
            assert!(
                first
                    .as_ref()
                    .ok()
                    .and_then(|frame| frame.header.as_ref())
                    .is_some_and(|header| header.parent_selector == ended.successor.genesis),
                "DAMAGED-FRAME-KEPT: sealed {sealed}: {first:?}"
            );
            let outcome = ended.outcome();
            assert!(
                matches!(outcome, FenceRewind::Untouched),
                "sealed {sealed}: {outcome:?}"
            );
            successor_state_matches(&ended.global, &ended.shard, &ended.clock, &ended.successor)
                .unwrap_or_else(|error| panic!("sealed {sealed}: {error}"));
        }
    }

    /// A damaged frame after the checkpoint with a gap below an uncertified
    /// cursor errors at each start until an archive installs past it: a
    /// certified frame installed as the head decides at once, one without a
    /// certificate as soon as GLOBAL's executed tip vouches for it.
    #[test]
    fn an_archive_install_past_a_damaged_first_frame_ends_its_error() {
        use quil_types::store::ClockStore as _;
        for sealed in [true, false] {
            for certified in [true, false] {
                let ended = ended_at_base(sealed);
                ended.head_alone(None);
                ended.frame_of(7, None);
                ended.applied_through(7);
                ended.unreadable(4);
                let start =
                    || fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor);
                let refused = start();
                assert!(
                    matches!(&refused, Err(error) if error.to_string().contains("frame 4 ")),
                    "sealed {sealed}: {refused:?}"
                );
                let own = ended.successor.generation;
                let marker = replay_mismatch_reanchor(own, 7, Some(9)).unwrap();
                let installed = quil_types::proto::global::AppShardFrame {
                    header: Some(quil_types::proto::global::FrameHeader {
                        address: ended.filter.clone(),
                        frame_number: 8,
                        rank: 12,
                        output: vec![0x78; 32],
                        parent_selector: vec![0x99; 32],
                        global_frame_number: ended.frame,
                        public_key_signature_bls48581: certified.then(|| certificate_of(own, 12)),
                        ..Default::default()
                    }),
                    ..Default::default()
                };
                rebase_for_reanchor(
                    &ended.shard,
                    &ended.clock,
                    &ended.filter,
                    &marker,
                    9,
                    Some(&installed),
                    |_| Ok(()),
                )
                .unwrap();
                assert_eq!(ended.cursor(), 8);
                for number in [5, 7] {
                    ended
                        .clock
                        .get_shard_clock_frame(&ended.filter, number, false)
                        .unwrap_or_else(|error| panic!("frame {number} was dropped: {error}"));
                }
                if !certified {
                    start().unwrap_err();
                    let digest = quil_crypto::poseidon::hash_bytes_to_32(&[0x78; 32]).unwrap();
                    ended.executed_tip(8, digest);
                }
                let outcome = start();
                assert!(
                    matches!(outcome, Ok(FenceRewind::Untouched)),
                    "DAMAGED-FRAME-REFUSES: sealed {sealed}, certified {certified}: {outcome:?}"
                );
            }
        }
    }

    // The latest frame's number is asked for only when no frame at or below
    // the cursor is certified; a failed read of it is then an error.
    #[test]
    fn a_latest_frame_number_that_cannot_be_read_is_an_error_only_when_needed() {
        for sealed in [true, false] {
            for certified in [true, false] {
                let ended = ended_at_base(sealed);
                ended.head_alone(certified.then_some(ended.ended.generation));
                // A damaged number is answered from the frames; a failed read
                // is not.
                let _unreadable = quil_store::testing::UnreadableValue::new(
                    &ended._clock_db.inner(),
                    &quil_store::encoding::clock_shard_latest_index(&ended.filter),
                );
                let outcome =
                    fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor);
                if certified {
                    assert!(
                        matches!(&outcome, Ok(outcome) if outcome.reanchor().is_some()),
                        "the head's certificate needs no latest number, sealed {sealed}: {outcome:?}"
                    );
                } else {
                    assert!(
                        matches!(&outcome, Err(error)
                            if error.to_string().contains(&hex::encode(&ended.filter))),
                        "an unread latest number is an error, sealed {sealed}: {outcome:?}"
                    );
                }
            }
        }
    }

    // The walk over the held frames is bounded: an ended session's frame at
    // the bound still tells, one past it leaves the member undecided. That
    // ends once GLOBAL's executed tip vouches for the head.
    #[test]
    fn a_head_past_the_walks_bound_is_undecided_until_global_vouches_for_it() {
        for sealed in [true, false] {
            super::SAID_ONCE.lock().unwrap().clear();
            let ended = ended_at_base(sealed);
            ended.head_alone(Some(ended.ended.generation));
            let at_bound = 5 + MAX_OWN_CHAIN_FRAMES - 1;
            for number in 6..=at_bound {
                ended.frame_of(number, None);
            }
            ended.applied_through(at_bound);
            let outcome = ended.outcome();
            assert!(
                outcome.reanchor().is_some(),
                "a frame at the bound tells, sealed {sealed}: {outcome:?}"
            );

            let head = at_bound + 1;
            ended.frame_of(head, None);
            ended.applied_through(head);
            let logs = crate::outage::test_logs::CapturedLogs::default();
            let _guard = logs.install();
            let outcome = ended.outcome();
            assert!(
                matches!(outcome, FenceRewind::Untouched),
                "a frame past the bound is not read, sealed {sealed}: {outcome:?}"
            );
            assert_eq!(logs.lines_with("cannot tell whose").len(), 1);
            let matches_held = || {
                successor_state_matches(&ended.global, &ended.shard, &ended.clock, &ended.successor)
            };
            if !sealed {
                matches_held().unwrap_err();
            }

            let digest = quil_crypto::poseidon::hash_bytes_to_32(&[0x40 | head as u8; 32]);
            ended.executed_tip(head, digest.unwrap());
            super::SAID_ONCE.lock().unwrap().clear();
            let outcome = ended.outcome();
            assert!(
                matches!(outcome, FenceRewind::Untouched),
                "GLOBAL vouches, sealed {sealed}: {outcome:?}"
            );
            assert_eq!(
                logs.lines_with("cannot tell whose").len(),
                1,
                "no longer undecided, sealed {sealed}"
            );
            matches_held().unwrap_or_else(|error| panic!("sealed {sealed}: {error}"));
        }
    }

    /// The session's own head, with no certificate and without the frame after
    /// the checkpoint, is judged only by certified frames that link to it: for
    /// an ended session's older one below a gap, one that is another parent,
    /// or one above that does not extend it, it owed a re-anchor, which
    /// deleted the session's own frames.
    #[test]
    fn an_own_head_no_ended_sessions_frame_links_to_is_not_reanchored() {
        use quil_types::store::ClockStore as _;
        const HEAD: u64 = 7;
        for (case, number) in [("gap", 5), ("parent", 6), ("above", 8)] {
            for sealed in [true, false] {
                let ended = ended_at_base(sealed);
                ended.head_alone(None);
                let ended_frame = || {
                    store_header(
                        &ended.clock,
                        quil_types::proto::global::FrameHeader {
                            address: ended.filter.clone(),
                            frame_number: number,
                            rank: number + 2,
                            output: vec![0x70 | number as u8; 32],
                            parent_selector: vec![0x99; 32],
                            global_frame_number: ended.frame,
                            public_key_signature_bls48581: Some(certificate_of(
                                ended.ended.generation,
                                number + 2,
                            )),
                            ..Default::default()
                        },
                    )
                };
                if number < HEAD {
                    ended_frame();
                }
                ended.frame_of(HEAD, None);
                if number > HEAD {
                    ended_frame();
                }
                ended.applied_through(HEAD);
                let floor =
                    ended_frames_floor(Some(&ended.global), &ended.clock, &ended.filter).unwrap();
                let outcome = ended.outcome();
                if let Some(marker) = outcome.reanchor() {
                    let predecessor = quil_types::proto::global::AppShardFrame {
                        header: Some(quil_types::proto::global::FrameHeader {
                            address: ended.filter.clone(),
                            frame_number: 2,
                            output: vec![0x22; 32],
                            ..Default::default()
                        }),
                        ..Default::default()
                    };
                    rebase_for_reanchor(
                        &ended.shard,
                        &ended.clock,
                        &ended.filter,
                        &marker,
                        3,
                        Some(&predecessor),
                        |_| Ok(()),
                    )
                    .unwrap();
                }
                assert!(
                    ended
                        .clock
                        .get_shard_clock_frame(&ended.filter, HEAD, false)
                        .is_ok(),
                    "OWN-HEAD-DELETED: {case}, sealed {sealed}: {outcome:?}"
                );
                assert!(
                    matches!(outcome, FenceRewind::Untouched),
                    "OWN-HEAD-JUDGED: {case}, sealed {sealed}: {outcome:?}"
                );
                // Under a later frame the cursor's is held, never the checkpoint.
                let held = (number > HEAD).then_some(HEAD);
                assert_eq!(floor, held, "OWN-HEAD-HELD: {case}, sealed {sealed}");
                assert_eq!(ended.cursor(), HEAD);
            }
        }
    }

    // The highest certified frame at or below the cursor decides, whatever
    // the certified frames below it say.
    #[test]
    fn the_highest_certified_frame_at_or_below_the_cursor_decides() {
        let ended = ended_at_base(true);
        let checkpoint = Checkpoint {
            frame: 3,
            view: 5,
            digest: [0; 32],
            state_roots: ended.roots,
            history_root: [0; 32],
        };
        assert_eq!(ended.successor.generation, 3);
        let foreign =
            || earlier_sessions_head(&ended.clock, &ended.successor, &checkpoint, 6, None).unwrap();
        ended.frame_of(4, Some(2));
        ended.frame_of(6, Some(4));
        assert!(!foreign(), "a later session's head over an earlier's frame");
        ended.frame_of(5, Some(3));
        ended.frame_of(6, Some(2));
        assert!(foreign(), "an earlier session's head over an own frame");
    }

    // Frames past the checkpoint that are not a looked-through session's
    // discardable chain are neither rewound nor accepted: another parent,
    // another pre-state, another frame at the checkpoint, or a session GLOBAL
    // executed frames of. All but the last are left for a re-anchor.
    #[test]
    fn frames_past_a_checkpoint_that_are_not_an_ended_sessions_chain_stay_refused() {
        let cases: [(&str, fn(&EndedAtBase)); 4] = [
            ("another parent", |ended| ended.frames([0x99; 32], |_| {})),
            ("another pre-state", |ended| {
                ended.frames(ended.ended.genesis, |header| {
                    header.state_roots = vec![vec![0x07; 32]; 4];
                })
            }),
            ("another frame at the checkpoint", |ended| {
                ended.ended_frames();
                store_header(
                    &ended.clock,
                    quil_types::proto::global::FrameHeader {
                        address: ended.filter.clone(),
                        frame_number: 3,
                        rank: 5,
                        output: vec![0x34; 32],
                        ..Default::default()
                    },
                );
            }),
            ("executed by GLOBAL", |ended| {
                ended.ended_frames();
                handoff::record_session_tip(
                    &ended.state,
                    ended.frame + 1,
                    &ended.ended.id().unwrap(),
                    &Checkpoint {
                        frame: 4,
                        view: 6,
                        digest: quil_crypto::poseidon::hash_bytes_to_32(&[0x44; 32]).unwrap(),
                        state_roots: ended.roots,
                        history_root: [0; 32],
                    },
                )
                .unwrap();
                commit(&ended.global, &ended.state, ended.frame + 1);
            }),
        ];
        for sealed in [true, false] {
            for (case, make) in &cases {
                if !sealed && *case == "another pre-state" {
                    // A fence at a tip certifies no roots to compare.
                    continue;
                }
                let ended = ended_at_base(sealed);
                make(&ended);
                let roots = ended
                    .shard
                    .capture_committed_shard(&ended.filter)
                    .unwrap()
                    .roots;
                match (fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor), *case) {
                    // A frame there that is not the checkpoint's is one a
                    // re-anchor at the checkpoint replaces.
                    (Ok(FenceRewind::Unrewindable { fence, error: None }), "another frame at the checkpoint")
                        if fence.reason == "local frame at the checkpoint is not the checkpoint's" => {}
                    // Past a sealed checkpoint a frame naming no looked-through
                    // session's genesis is replaced by a re-anchor too.
                    (Ok(FenceRewind::Unrewindable { fence, error: None }), "another parent")
                        if sealed && fence.reason == "local frame after the checkpoint is not this session's" => {}
                    (Ok(FenceRewind::Unrewindable { fence, error: None }), "another pre-state")
                        if fence.reason == "local frame after the checkpoint starts from state other than the checkpoint's" => {}
                    (Err(QuilError::Consensus(_)), "another parent") if !sealed => {}
                    (Err(QuilError::Consensus(_)), "executed by GLOBAL") => {}
                    (other, _) => panic!("{case}, sealed {sealed}: {other:?}"),
                }
                ended.assert_kept(roots);
                let error = successor_state_matches(
                    &ended.global,
                    &ended.shard,
                    &ended.clock,
                    &ended.successor,
                )
                .unwrap_err();
                assert!(
                    matches!(error, QuilError::Consensus(_)),
                    "{case}, sealed {sealed}: {error}"
                );
            }
        }
    }

    // A successor member an archive bootstrap moved onto the session's chain
    // at the frame GLOBAL executed it through keeps the frames below its
    // anchor, here the ended session's first two: GLOBAL's executed tip
    // vouches for its head, which is neither rewound nor refused. A frame
    // there other than GLOBAL's is refused. Behind the tip nothing vouches
    // for it and the frames below its anchor cannot be walked: it is named
    // unrewindable, which a re-anchor at the checkpoint resolves, while the
    // successor check asks it to catch up.
    #[test]
    fn a_member_at_the_sessions_executed_tip_keeps_stale_frames_below_it() {
        for sealed in [true, false] {
            let ended = ended_at_base(sealed);
            ended.ended_frames();
            let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&ended.filter);
            store_header(
                &ended.clock,
                quil_types::proto::global::FrameHeader {
                    address: ended.filter.clone(),
                    frame_number: 7,
                    rank: 20,
                    output: vec![0x77; 32],
                    ..Default::default()
                },
            );
            ended
                .shard
                .add_vertex(&location(3), b"the successor's state")
                .unwrap();
            ended
                .shard
                .commit_with_frame_cursor_and_records(
                    7,
                    &cursor_key,
                    &outflow_records(&ended.filter, 7),
                )
                .unwrap();
            let tip = |frame: u64, output: u8| Checkpoint {
                frame,
                view: 20,
                digest: quil_crypto::poseidon::hash_bytes_to_32(&[output; 32]).unwrap(),
                state_roots: [[3; 32]; 4],
                history_root: [0; 32],
            };
            handoff::record_session_tip(
                &ended.state,
                ended.frame + 1,
                &ended.successor.id().unwrap(),
                &tip(7, 0x77),
            )
            .unwrap();
            commit(&ended.global, &ended.state, ended.frame + 1);
            let roots = ended
                .shard
                .capture_committed_shard(&ended.filter)
                .unwrap()
                .roots;
            let outcome =
                fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor).unwrap();
            assert!(
                matches!(outcome, FenceRewind::Untouched),
                "sealed {sealed}: {outcome:?}"
            );
            assert_eq!(
                ended
                    .shard
                    .capture_committed_shard(&ended.filter)
                    .unwrap()
                    .roots,
                roots
            );
            assert_eq!(ended.cursor(), 7);
            successor_state_matches(&ended.global, &ended.shard, &ended.clock, &ended.successor)
                .unwrap_or_else(|error| panic!("sealed {sealed}: {error}"));

            store_header(
                &ended.clock,
                quil_types::proto::global::FrameHeader {
                    address: ended.filter.clone(),
                    frame_number: 7,
                    rank: 20,
                    output: vec![0x78; 32],
                    ..Default::default()
                },
            );
            assert!(
                successor_state_matches(
                    &ended.global,
                    &ended.shard,
                    &ended.clock,
                    &ended.successor
                )
                .is_err(),
                "sealed {sealed}: another frame at the executed tip"
            );

            store_header(
                &ended.clock,
                quil_types::proto::global::FrameHeader {
                    address: ended.filter.clone(),
                    frame_number: 7,
                    rank: 20,
                    output: vec![0x77; 32],
                    ..Default::default()
                },
            );
            handoff::record_session_tip(
                &ended.state,
                ended.frame + 2,
                &ended.successor.id().unwrap(),
                &tip(9, 0x99),
            )
            .unwrap();
            commit(&ended.global, &ended.state, ended.frame + 2);
            match fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor).unwrap()
            {
                FenceRewind::Unrewindable { fence, error: None } => assert_eq!(
                    fence,
                    UnrewindableFence {
                        generation: 3,
                        local_head: 7,
                        fence: 3,
                        session_tip: Some(9),
                        reason: "local frames past the checkpoint are incomplete",
                    },
                    "sealed {sealed}"
                ),
                other => panic!("sealed {sealed}: {other:?}"),
            }
            assert_eq!(ended.cursor(), 7);
            let error = successor_state_matches(
                &ended.global,
                &ended.shard,
                &ended.clock,
                &ended.successor,
            )
            .unwrap_err();
            assert!(
                matches!(error, QuilError::ExecutionUnavailable(_))
                    && error.to_string().contains("behind this session"),
                "sealed {sealed}: {error}"
            );
        }
    }

    // A member behind its session's executed tip that holds the frame at
    // the tip above its cursor, over the fenced predecessor's discarded
    // frame: the frame at the tip alone said it was on the session's chain,
    // and its predecessor's state stayed under the frames it caught up.
    // It rewinds to the fence.
    #[test]
    fn a_member_behind_the_executed_tip_still_rewinds_the_predecessors_frames() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 9,
                rank: 20,
                output: vec![0x59; 32],
                ..Default::default()
            },
        );
        execute_successor_through(&past, 9, 0x59);
        assert_eq!(past.cursor(), 4);
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        assert!(matches!(outcome, FenceRewind::Rewound(3)), "{outcome:?}");
        assert_eq!(past.cursor(), 3);
        assert_eq!(
            past.shard
                .capture_committed_shard(&past.filter)
                .unwrap()
                .roots,
            past.fenced_roots
        );
        assert!(
            past.clock
                .get_shard_clock_frame(&past.filter, 4, false)
                .is_err(),
            "the discarded frame is deleted"
        );
        successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
    }

    // Frames of an ended session this node cannot verify, with no frame at
    // the checkpoint or a hole below the head, are named unrewindable, for a
    // re-anchor at the checkpoint, rather than refused for good.
    #[test]
    fn unverifiable_frames_of_a_session_ended_at_its_base_are_unrewindable() {
        use quil_types::store::ClockStore as _;
        for sealed in [true, false] {
            for (missing, reason) in [
                (3, "no local frame at the checkpoint"),
                (5, "local frames past the checkpoint are incomplete"),
            ] {
                let ended = ended_at_base(sealed);
                ended.ended_frames();
                ended
                    .clock
                    .delete_shard_clock_frame_range(&ended.filter, missing, missing + 1)
                    .unwrap();
                let roots = ended
                    .shard
                    .capture_committed_shard(&ended.filter)
                    .unwrap()
                    .roots;
                match fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor) {
                    Ok(FenceRewind::Unrewindable { fence, error: None }) => assert_eq!(
                        fence,
                        UnrewindableFence {
                            generation: 3,
                            local_head: 5,
                            fence: 3,
                            session_tip: None,
                            reason,
                        },
                        "sealed {sealed}"
                    ),
                    other => panic!("missing {missing}, sealed {sealed}: {other:?}"),
                }
                ended.assert_kept(roots);
                assert!(successor_state_matches(
                    &ended.global,
                    &ended.shard,
                    &ended.clock,
                    &ended.successor
                )
                .is_err());
            }
        }
    }

    // Two sessions in a row ended at their base: frames of either are told
    // apart by the genesis they name, and rewound.
    #[test]
    fn frames_of_either_of_two_sessions_ended_at_their_base_are_rewound() {
        for sealed in [true, false] {
            for which in 0..2 {
                let ended = ended_at_base_runs(sealed, 2);
                assert_eq!(ended.all_ended.len(), 2);
                ended.frames(ended.all_ended[which].genesis, |_| {});
                let outcome =
                    fence_rewind(&ended.global, &ended.shard, &ended.clock, &ended.successor)
                        .unwrap();
                assert!(
                    matches!(outcome, FenceRewind::Rewound(3)),
                    "sealed {sealed}, session {which}: {outcome:?}"
                );
                ended.assert_rewound();
            }
        }
    }

    // Without the rewind, the successor check alone refuses to start over a
    // looked-through session's frames past a sealed checkpoint, naming them.
    #[test]
    fn the_successor_check_refuses_another_sessions_frames_past_a_sealed_checkpoint() {
        let ended = ended_at_base(true);
        ended.ended_frames();
        let error =
            successor_state_matches(&ended.global, &ended.shard, &ended.clock, &ended.successor)
                .unwrap_err();
        assert!(matches!(error, QuilError::Consensus(_)), "{error}");
        let error = error.to_string();
        for named in [
            "past the predecessor's sealed checkpoint".to_string(),
            format!("names parent {}", hex::encode(ended.ended.genesis)),
            format!("filter {}", hex::encode(&ended.filter)),
            "generation 3".to_string(),
            "local_head 5".to_string(),
        ] {
            assert!(error.contains(&named), "{named}: {error}");
        }
    }

    // A frame of another shard cannot stand as the shard's frame after the
    // fence, even naming the session's genesis: the clock store refuses to
    // commit it there, which the own-chain check relies on.
    #[test]
    fn a_first_frame_of_another_shard_cannot_stand_after_the_fence() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        own_frames(&past, 5);
        let frame = quil_types::proto::global::AppShardFrame {
            header: Some(quil_types::proto::global::FrameHeader {
                address: vec![0x03; 32],
                frame_number: 4,
                rank: 4,
                output: vec![0x54; 32],
                parent_selector: past.successor.genesis.to_vec(),
                global_frame_number: past.due,
                ..Default::default()
            }),
            ..Default::default()
        };
        let selector = vec![0xf4; 32];
        let txn = past.clock.new_transaction(false).unwrap();
        past.clock
            .stage_shard_clock_frame(&selector, &frame, txn.as_ref())
            .unwrap();
        txn.commit().unwrap();
        let txn = past.clock.new_transaction(false).unwrap();
        assert!(past
            .clock
            .commit_shard_clock_frame(&past.filter, 4, &selector, txn.as_ref(), false)
            .is_err());
        let _ = txn.abort();
        assert_eq!(
            own_session_chain(&past.clock, &past.successor, &fence_of(&past), 5).unwrap(),
            OwnChain::Held,
            "the session's own frame 4 still stands"
        );
    }

    // A start at a fenced predecessor's checkpoint says once, at info, that
    // it accepts the checkpoint, however often the start is retried: it
    // warned at every 10 s retry of a worker refused later in its start.
    #[test]
    fn a_start_at_a_fence_says_once_that_the_predecessor_was_fenced() {
        let (global, state) = global_state();
        let filter = vec![0x0c; 32];
        let (source, _, _) = closing_session(&global, &state, &filter);
        let clock_db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(clock_db.inner());
        store_header(
            &clock,
            quil_types::proto::global::FrameHeader {
                address: filter.clone(),
                frame_number: 3,
                rank: 5,
                output: vec![0x33; 32],
                ..Default::default()
            },
        );
        let digest = quil_crypto::poseidon::hash_bytes_to_32(&[0x33; 32]).unwrap();
        handoff::record_session_tip(
            &state,
            4,
            &source.id().unwrap(),
            &Checkpoint {
                frame: 3,
                view: 5,
                digest,
                state_roots: [[1; 32]; 4],
                history_root: [2; 32],
            },
        )
        .unwrap();
        let due = 3 + schedule::FENCE_AFTER_EPOCHS * quil_types::consensus::epoch_length_frames();
        assert_eq!(
            schedule::fence_stalled_sources(&state, due, &[filter.clone()], None).unwrap(),
            1
        );
        commit(&global, &state, due);
        let successor = handoff::head(&state, &filter).unwrap().unwrap();
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        let at_fence = crdt();
        at_fence
            .commit_with_frame_cursor_and_records(3, &cursor_key, &outflow_records(&filter, 3))
            .unwrap();

        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _guard = logs.install();
        for _ in 0..3 {
            successor_state_matches(&global, &at_fence, &clock, &successor).unwrap();
        }
        let lines = logs.lines_with("predecessor was fenced");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("INFO"), "{lines:?}");
    }

    // A member past the fence on the predecessor's discarded frames without
    // the fenced frame (an archive-installed head), or without the fenced
    // state, cannot rewind here: the check names why and leaves the shard
    // as it was, with the rewind's refusal still its result. A joiner on
    // the successor's chain is not named.
    #[test]
    fn a_member_past_a_fence_that_cannot_rewind_here_is_named() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        past.clock
            .delete_shard_clock_frame_range(&past.filter, 3, 4)
            .unwrap();
        let roots = past
            .shard
            .capture_committed_shard(&past.filter)
            .unwrap()
            .roots;
        match fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap() {
            FenceRewind::Unrewindable { fence, error: None } => assert_eq!(
                fence,
                UnrewindableFence {
                    generation: past.successor.generation,
                    local_head: 4,
                    fence: 3,
                    session_tip: None,
                    reason: "no local frame at the fence",
                }
            ),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            rewind_past_fence(&past.global, &past.shard, &past.clock, &past.successor).unwrap(),
            None
        );
        assert_eq!(
            past.shard
                .capture_committed_shard(&past.filter)
                .unwrap()
                .roots,
            roots
        );
        assert_eq!(past.cursor(), 4);

        let past = past_fence();
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 4,
                rank: 6,
                output: vec![0x44; 32],
                parent_selector: past.fenced_digest.to_vec(),
                state_roots: vec![vec![0x09; 32]; 4],
                ..Default::default()
            },
        );
        match fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap() {
            FenceRewind::Unrewindable {
                fence,
                error: Some(QuilError::ExecutionUnavailable(_)),
            } => {
                assert_eq!(fence.reason, "fence state not retained locally");
            }
            other => panic!("{other:?}"),
        }
        let error =
            rewind_past_fence(&past.global, &past.shard, &past.clock, &past.successor).unwrap_err();
        assert!(error.to_string().contains("not retained here"), "{error}");
        assert_eq!(past.cursor(), 4);

        let joiner_clock_db = quil_store::RocksDb::open_in_memory().unwrap();
        let joiner_clock = quil_store::RocksClockStore::new(joiner_clock_db.inner());
        let joiner = crdt();
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        joiner
            .commit_with_frame_cursor_and_records(5, &cursor_key, &outflow_records(&past.filter, 5))
            .unwrap();
        store_header(
            &joiner_clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 5,
                rank: 9,
                output: vec![0x66; 32],
                global_frame_number: past.due,
                ..Default::default()
            },
        );
        assert!(matches!(
            fence_rewind(&past.global, &joiner, &joiner_clock, &past.successor).unwrap(),
            FenceRewind::Untouched
        ));
    }

    /// Discarded frames `numbers` of the predecessor past the fence at 3,
    /// anchored before GLOBAL fenced it, materialized through the last.
    fn discarded_head(past: &PastFence, numbers: &[u64]) {
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        for &number in numbers {
            store_header(
                &past.clock,
                quil_types::proto::global::FrameHeader {
                    address: past.filter.clone(),
                    frame_number: number,
                    rank: number + 3,
                    output: vec![0x40 | number as u8; 32],
                    ..Default::default()
                },
            );
        }
        let changed = quil_hypergraph::Location {
            app_address: [0x02; 32],
            data_address: [9; 32],
        };
        past.shard
            .add_vertex(&changed, b"a discarded frame's")
            .unwrap();
        let last = *numbers.last().unwrap();
        past.shard
            .commit_with_frame_cursor_and_records(
                last,
                &cursor_key,
                &outflow_records(&past.filter, last),
            )
            .unwrap();
    }

    fn header_frame(
        filter: &[u8],
        number: u64,
        output: u8,
    ) -> quil_types::proto::global::AppShardFrame {
        quil_types::proto::global::AppShardFrame {
            header: Some(quil_types::proto::global::FrameHeader {
                address: filter.to_vec(),
                frame_number: number,
                output: vec![output; 32],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// Frame `frame`'s relay records, as a member that materialized it keeps them.
    fn store_relay_records(clock: &quil_store::RocksClockStore, filter: &[u8], frame: u64) {
        use quil_types::store::ClockStore as _;
        clock.put_shard_frame_fee_total(filter, frame, 7).unwrap();
        clock
            .put_shard_frame_settlements(filter, frame, &[frame as u8])
            .unwrap();
        clock
            .put_shard_frame_spends(filter, frame, &[frame as u8])
            .unwrap();
        clock
            .put_shard_frame_accumulator(filter, frame, &[frame as u8; 32], b"report")
            .unwrap();
    }

    fn relay_records_of(
        clock: &quil_store::RocksClockStore,
        filter: &[u8],
        frame: u64,
    ) -> [bool; 4] {
        use quil_types::store::ClockStore as _;
        [
            clock
                .get_shard_frame_fee_total(filter, frame)
                .unwrap()
                .is_some(),
            clock
                .get_shard_frame_settlements(filter, frame)
                .unwrap()
                .is_some(),
            clock
                .get_shard_frame_spends(filter, frame)
                .unwrap()
                .is_some(),
            clock
                .get_shard_frame_accumulator(filter, frame)
                .unwrap()
                .is_some(),
        ]
    }

    fn gate_of(past: &PastFence) -> ReanchorGate {
        let marker = read_reanchor_marker(&past.clock, &past.filter).unwrap();
        reanchor_gate_at(&past.shard, &past.clock, &past.filter, marker).unwrap()
    }

    // An operator's worker installed an archive checkpoint past the fence
    // (2026-10-13): it held the predecessor's discarded frames 5 and 6 and
    // nothing at the fence, so it could neither rewind nor start, for six
    // days. It owes a re-anchor at the frame GLOBAL committed, which while
    // the successor has executed nothing is the fence, its base. Once the
    // shard sync has installed that frame's pre-state, the rebase drops the
    // discarded frames and moves head and cursor below the anchor; the
    // anchor's replay then leaves a member the successor accepts, at the
    // fence with nothing past it to drop ([`nothing_past_the_fence`]).
    #[test]
    fn a_head_past_a_fence_without_its_frames_is_reanchored_at_the_fence() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        past.clock
            .delete_shard_clock_frame_range(&past.filter, 3, 5)
            .unwrap();
        discarded_head(&past, &[5, 6]);
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        assert!(
            matches!(&outcome, FenceRewind::Unrewindable { fence, error: None }
            if fence.reason == "no local frame at the fence"),
            "{outcome:?}"
        );
        let marker = outcome
            .reanchor()
            .expect("a head past the fence that cannot rewind owes a re-anchor");
        assert_eq!(
            marker,
            ReanchorMarker {
                generation: past.successor.generation,
                fence: 3,
                from_cursor: 6,
                head: None
            }
        );
        let marker = marker.with_head(&past.clock, &past.filter);
        assert_eq!(
            marker.head,
            Some(quil_crypto::poseidon::hash_bytes_to_32(&[0x46; 32]).unwrap())
        );
        assert_eq!(
            past.successor.base_frame, 3,
            "a fenced predecessor's successor is based at the fence"
        );
        assert_eq!(
            committed_tip(&past.global, &past.filter).unwrap(),
            Some(3),
            "the anchor is the fence"
        );
        write_reanchor_marker(&past.clock, &past.filter, &marker).unwrap();
        assert_eq!(gate_of(&past), ReanchorGate::Owed(marker));

        // The shard sync installed frame 3's pre-state; the actor rebases.
        let rebased = rebase_for_reanchor(
            &past.shard,
            &past.clock,
            &past.filter,
            &marker,
            3,
            Some(&header_frame(&past.filter, 2, 0x22)),
            |kept| {
                assert_eq!(kept, 2);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(rebased, Rebased { from: 3, to: 6 });
        assert_eq!(past.cursor(), 2);
        assert_eq!(
            past.clock
                .get_latest_shard_clock_frame(&past.filter)
                .unwrap()
                .header
                .unwrap()
                .frame_number,
            2
        );
        for number in [5, 6] {
            assert!(
                past.clock
                    .get_shard_clock_frame(&past.filter, number, false)
                    .is_err(),
                "frame {number} is dropped"
            );
        }
        assert_eq!(
            read_reanchor_marker(&past.clock, &past.filter).unwrap(),
            None,
            "the rebase committed"
        );
        assert_eq!(gate_of(&past), ReanchorGate::Absent);

        // The anchor's replay: the fenced frame and the state after it.
        past.shard
            .rewind_app_shard(&past.filter, &past.fenced_roots)
            .unwrap();
        store_header(
            &past.clock,
            quil_types::proto::global::FrameHeader {
                address: past.filter.clone(),
                frame_number: 3,
                rank: 5,
                output: vec![0x33; 32],
                ..Default::default()
            },
        );
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&past.filter);
        past.shard.checkpoint_frame_cursor(3, &cursor_key).unwrap();
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        assert!(
            nothing_past_the_fence(&outcome, &past.successor),
            "{outcome:?}"
        );
        successor_state_matches(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
    }

    // Once GLOBAL has executed the successor past the fence, the anchor is
    // its executed tip, and the frame there that is not GLOBAL's still says
    // the head is the predecessor's. The rebase drops every discarded frame
    // past the fence, not only those from the anchor up, and their relay
    // records: frames below the anchor are never materialized here again.
    // It never anchors below the fence.
    #[test]
    fn a_reanchor_past_the_successors_tip_drops_every_discarded_frame() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        past.clock
            .delete_shard_clock_frame_range(&past.filter, 3, 5)
            .unwrap();
        discarded_head(&past, &[5, 6, 8]);
        for frame in [3, 5, 6, 8] {
            store_relay_records(&past.clock, &past.filter, frame);
        }
        handoff::record_session_tip(
            &past.state,
            past.due + 1,
            &past.successor.id().unwrap(),
            &Checkpoint {
                frame: 8,
                view: 12,
                digest: quil_crypto::poseidon::hash_bytes_to_32(&[0x88; 32]).unwrap(),
                state_roots: [[3; 32]; 4],
                history_root: [0; 32],
            },
        )
        .unwrap();
        commit(&past.global, &past.state, past.due + 1);
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        let marker = outcome
            .reanchor()
            .expect("the frame at the executed tip differs from GLOBAL's");
        assert_eq!(marker.from_cursor, 8);
        assert_eq!(
            committed_tip(&past.global, &past.filter).unwrap(),
            Some(8),
            "the anchor is the executed tip"
        );

        let below = rebase_for_reanchor(
            &past.shard,
            &past.clock,
            &past.filter,
            &marker,
            2,
            Some(&header_frame(&past.filter, 1, 0x11)),
            |_| Ok(()),
        );
        assert!(below.is_err(), "an anchor below the fence");
        assert_eq!(past.cursor(), 8);
        assert!(
            past.clock
                .get_shard_clock_frame(&past.filter, 5, false)
                .is_ok(),
            "nothing dropped"
        );

        let rebased = rebase_for_reanchor(
            &past.shard,
            &past.clock,
            &past.filter,
            &marker,
            8,
            Some(&header_frame(&past.filter, 7, 0x77)),
            |kept| {
                assert_eq!(kept, 3);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(rebased, Rebased { from: 4, to: 8 });
        assert_eq!(past.cursor(), 7);
        assert_eq!(
            past.clock
                .get_latest_shard_clock_frame(&past.filter)
                .unwrap()
                .header
                .unwrap()
                .output,
            vec![0x77; 32]
        );
        for number in [5, 6, 8] {
            assert!(
                past.clock
                    .get_shard_clock_frame(&past.filter, number, false)
                    .is_err(),
                "frame {number} is dropped"
            );
            assert_eq!(
                relay_records_of(&past.clock, &past.filter, number),
                [false; 4],
                "frame {number}'s relay records"
            );
        }
        assert_eq!(
            relay_records_of(&past.clock, &past.filter, 3),
            [true; 4],
            "the fence's records stay"
        );
    }

    // A member past the fence on this session's own chain owes nothing:
    // its frame at the executed tip is the one GLOBAL executed.
    #[test]
    fn a_member_on_the_sessions_own_chain_owes_no_reanchor() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        past.execute_successor(0x44);
        past.clock
            .delete_shard_clock_frame_range(&past.filter, 3, 4)
            .unwrap();
        let roots = past
            .shard
            .capture_committed_shard(&past.filter)
            .unwrap()
            .roots;
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        assert!(matches!(outcome, FenceRewind::Untouched), "{outcome:?}");
        assert_eq!(outcome.reanchor(), None);
        assert_eq!(
            past.shard
                .capture_committed_shard(&past.filter)
                .unwrap()
                .roots,
            roots
        );
        assert_eq!(past.cursor(), 4);
        assert!(past
            .clock
            .get_shard_clock_frame(&past.filter, 4, false)
            .is_ok());
    }

    // The marker outlives a restart, per shard, with or without the head it
    // names, also in the layout without a head. A malformed marker is an
    // error to a plain read; a check that must not block clears it.
    #[test]
    fn a_reanchor_marker_survives_a_restart_and_a_malformed_one_is_cleared() {
        use quil_types::store::ClockStore as _;
        let clock_db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(clock_db.inner());
        let filter = vec![0x02; 32];
        assert_eq!(read_reanchor_marker(&clock, &filter).unwrap(), None);
        for head in [Some([0x46; 32]), None] {
            let marker = ReanchorMarker {
                generation: 2,
                fence: 1015,
                from_cursor: 1018,
                head,
            };
            write_reanchor_marker(&clock, &filter, &marker).unwrap();
            let restarted = quil_store::RocksClockStore::new(clock_db.inner());
            assert_eq!(
                read_reanchor_marker(&restarted, &filter).unwrap(),
                Some(marker)
            );
            assert_eq!(
                read_reanchor_marker(&restarted, &[0x03; 32]).unwrap(),
                None,
                "per shard"
            );
        }
        clear_reanchor_marker(&clock, &filter).unwrap();
        assert_eq!(read_reanchor_marker(&clock, &filter).unwrap(), None);
        let txn = clock.new_transaction(false).unwrap();
        let mut short = Vec::new();
        for field in [2u64, 1015, 1018] {
            short.extend_from_slice(&field.to_be_bytes());
        }
        txn.set(&quil_store::encoding::app_reanchor_key(&filter), &short)
            .unwrap();
        txn.commit().unwrap();
        let headless = ReanchorMarker {
            generation: 2,
            fence: 1015,
            from_cursor: 1018,
            head: None,
        };
        assert_eq!(
            read_reanchor_marker(&clock, &filter).unwrap(),
            Some(headless),
            "the layout without a head"
        );
        assert_eq!(
            load_reanchor_marker(&clock, &filter).unwrap(),
            (Some(headless), None)
        );

        // The 56-byte layout with a head, written raw.
        let mut full = short.clone();
        full.extend_from_slice(&[0x46; 32]);
        let txn = clock.new_transaction(false).unwrap();
        txn.set(&quil_store::encoding::app_reanchor_key(&filter), &full)
            .unwrap();
        txn.commit().unwrap();
        let headed = ReanchorMarker {
            head: Some([0x46; 32]),
            ..headless
        };
        assert_eq!(
            load_reanchor_marker(&clock, &filter).unwrap(),
            (Some(headed), None),
            "the 56-byte layout"
        );

        let mut longer = full.clone();
        longer.push(1);
        for malformed in [vec![1; 17], longer] {
            let txn = clock.new_transaction(false).unwrap();
            txn.set(&quil_store::encoding::app_reanchor_key(&filter), &malformed)
                .unwrap();
            txn.commit().unwrap();
            assert!(
                read_reanchor_marker(&clock, &filter).is_err(),
                "{} bytes",
                malformed.len()
            );
            assert_eq!(
                load_reanchor_marker(&clock, &filter).unwrap(),
                (None, Some(malformed.len())),
                "cleared, not blocking"
            );
            assert_eq!(read_reanchor_marker(&clock, &filter).unwrap(), None);
        }
    }

    // Owed while the cursor stands where the re-anchor began and the head
    // there is the one recorded, or already deleted by the rebase; stale
    // once the cursor moved (the rebase committed) or another frame stands
    // at that cursor (the shard reached that height another way).
    #[test]
    fn a_reanchor_is_owed_until_its_rebase_moves_the_cursor_or_its_head_is_replaced() {
        let head = Some([0x46; 32]);
        let marker = ReanchorMarker {
            generation: 2,
            fence: 3,
            from_cursor: 6,
            head,
        };
        assert_eq!(reanchor_gate(None, 6, head), ReanchorGate::Absent);
        assert_eq!(
            reanchor_gate(Some(marker), 6, head),
            ReanchorGate::Owed(marker),
            "a partial sync may be in the trees"
        );
        assert_eq!(
            reanchor_gate(Some(marker), 6, None),
            ReanchorGate::Owed(marker),
            "the rebase deleted the head"
        );
        assert_eq!(
            reanchor_gate(Some(marker), 2, None),
            ReanchorGate::Stale(marker),
            "the rebase committed"
        );
        assert_eq!(
            reanchor_gate(Some(marker), 2, head),
            ReanchorGate::Stale(marker)
        );
        assert_eq!(
            reanchor_gate(Some(marker), 6, Some([0x66; 32])),
            ReanchorGate::Stale(marker),
            "another frame there"
        );
        let unheaded = ReanchorMarker {
            head: None,
            ..marker
        };
        assert_eq!(
            reanchor_gate(Some(unheaded), 6, Some([0x66; 32])),
            ReanchorGate::Owed(unheaded)
        );
    }

    /// An evicted lineage anchors at the frame GLOBAL committed, or at its
    /// own head when that is the committed tip, as on a shard whose
    /// committee stalled there; a replay mismatch needs a committed frame
    /// above the head.
    #[test]
    fn an_evicted_lineage_anchors_at_its_head_when_the_shard_stalled_there() {
        let at = |fence| {
            Some(ReanchorMarker {
                generation: 3,
                fence,
                from_cursor: fence,
                head: None,
            })
        };
        assert_eq!(
            evicted_lineage_reanchor(3, 5, Some(5)),
            at(5),
            "the stalled shard"
        );
        assert_eq!(evicted_lineage_reanchor(3, 5, Some(9)), at(5));
        assert_eq!(
            evicted_lineage_reanchor(3, 5, Some(4)),
            None,
            "GLOBAL behind the head"
        );
        assert_eq!(evicted_lineage_reanchor(3, 5, None), None);
        assert_eq!(replay_mismatch_reanchor(3, 5, Some(5)), None);
        assert_eq!(at(5).unwrap().cause(), ReanchorCause::ReplayMismatch);
    }

    // An operator's joining worker held a lineage from an earlier tenure
    // whose trees no longer matched it (2026-10-20): every archive frame
    // past its head failed to replay with a pre-state mismatch, for hours,
    // from every archive. Its session was never fenced. Once that persists
    // it owes a re-anchor at the frame GLOBAL committed above its head: the
    // rebase keeps the lineage through the head, drops the frames stored
    // past it with their relay records, and moves the cursor below the
    // anchor, which then replays as the session's executed tip. Without a
    // committed frame above the head it owes none.
    #[test]
    fn a_lineage_whose_trees_diverged_is_reanchored_at_the_committed_frame_above_it() {
        use quil_types::proto::global::FrameHeader;
        use quil_types::store::ClockStore as _;
        // A first session on its own chain, never fenced, executed through 9.
        let (global, state) = global_state();
        let filter = vec![0x06; 32];
        let signers: Vec<_> = (0..3)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let mut members: Vec<Vec<u8>> = signers.iter().map(|s| s.public_key().to_vec()).collect();
        members.sort();
        let session = Session {
            chain_id: [7; 32],
            filter: filter.clone(),
            generation: 1,
            genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
            base_frame: 0,
            authorization: [0; 32],
            members,
        };
        commit(&global, &state, 1);
        handoff::initialize(&state, 2, &session).unwrap();
        commit(&global, &state, 2);
        let tip = quil_crypto::poseidon::hash_bytes_to_32(&[0x99; 32]).unwrap();
        handoff::record_session_tip(
            &state,
            3,
            &session.id().unwrap(),
            &Checkpoint {
                frame: 9,
                view: 12,
                digest: tip,
                state_roots: [[3; 32]; 4],
                history_root: [0; 32],
            },
        )
        .unwrap();
        commit(&global, &state, 3);
        assert_eq!(
            replay_mismatch_inputs(&global, &filter).unwrap(),
            (Some(9), 1, true)
        );

        // The worker's lineage through 5, materialized through 4.
        let clock_db = quil_store::RocksDb::open_in_memory().unwrap();
        let clock = quil_store::RocksClockStore::new(clock_db.inner());
        let shard = crdt();
        shard.set_unified_tree(true);
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        for number in 1..=5u64 {
            store_header(
                &clock,
                FrameHeader {
                    address: filter.clone(),
                    frame_number: number,
                    rank: number,
                    output: vec![0x10 | number as u8; 32],
                    ..Default::default()
                },
            );
            store_relay_records(&clock, &filter, number);
        }
        shard
            .commit_with_frame_cursor_and_records(4, &cursor_key, &outflow_records(&filter, 4))
            .unwrap();
        let cursor = || shard.read_frame_cursor(&cursor_key).unwrap();
        assert_eq!(cursor(), 4);

        for (head, committed) in [(4, None), (9, Some(9)), (10, Some(9))] {
            assert_eq!(
                replay_mismatch_reanchor(1, head, committed),
                None,
                "{head} {committed:?}"
            );
        }
        let marker = replay_mismatch_reanchor(1, 4, Some(9))
            .unwrap()
            .with_head(&clock, &filter);
        assert_eq!(
            marker,
            ReanchorMarker {
                generation: 1,
                fence: 4,
                from_cursor: 4,
                head: Some(quil_crypto::poseidon::hash_bytes_to_32(&[0x14; 32]).unwrap())
            }
        );
        assert_eq!(marker.cause(), ReanchorCause::ReplayMismatch);
        assert_eq!(
            ReanchorMarker {
                fence: 3,
                from_cursor: 6,
                ..marker
            }
            .cause(),
            ReanchorCause::PastFence
        );
        write_reanchor_marker(&clock, &filter, &marker).unwrap();
        let gate = || {
            reanchor_gate_at(
                &shard,
                &clock,
                &filter,
                read_reanchor_marker(&clock, &filter).unwrap(),
            )
            .unwrap()
        };
        assert_eq!(gate(), ReanchorGate::Owed(marker));
        // A payload eviction's record of the dropped subtree at the cursor.
        let dropped_key = quil_store::encoding::app_lineage_dropped_key(&filter);
        let txn = clock.new_transaction(false).unwrap();
        txn.set(&dropped_key, &4u64.to_be_bytes()).unwrap();
        txn.commit().unwrap();
        assert_eq!(dropped_lineage(&shard, &clock, &filter).unwrap(), Some(4));
        assert!(reanchor_applies(&global, &filter).unwrap());
        assert!(anchor_is_committed(&global, &filter, &header_frame(&filter, 9, 0x99)).unwrap());
        assert!(!anchor_is_committed(&global, &filter, &header_frame(&filter, 9, 0x98)).unwrap());
        assert!(
            !anchor_is_committed(&global, &filter, &header_frame(&filter, 5, 0x15)).unwrap(),
            "a lineage frame"
        );

        let rebased = rebase_for_reanchor(
            &shard,
            &clock,
            &filter,
            &marker,
            9,
            Some(&header_frame(&filter, 8, 0x88)),
            |kept| {
                assert_eq!(kept, 4);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(rebased, Rebased { from: 5, to: 5 });
        assert_eq!(cursor(), 8);
        assert!(
            clock.get_shard_clock_frame(&filter, 5, false).is_err(),
            "the frame past the head is dropped"
        );
        assert_eq!(relay_records_of(&clock, &filter, 5), [false; 4]);
        for number in 1..=4u64 {
            assert_eq!(
                clock
                    .get_shard_clock_frame(&filter, number, false)
                    .unwrap()
                    .header
                    .unwrap()
                    .output,
                vec![0x10 | number as u8; 32],
                "frame {number} stays"
            );
            assert_eq!(
                relay_records_of(&clock, &filter, number),
                [true; 4],
                "frame {number}'s records stay"
            );
        }
        assert_eq!(
            clock
                .get_latest_shard_clock_frame(&filter)
                .unwrap()
                .header
                .unwrap()
                .output,
            vec![0x88; 32]
        );
        assert_eq!(gate(), ReanchorGate::Absent, "the rebase committed");
        let txn = clock.new_transaction(false).unwrap();
        assert_eq!(
            txn.get(&dropped_key).unwrap(),
            None,
            "and cleared the dropped-lineage record"
        );
        let _ = txn.abort();

        // The anchor replays: the head is the frame GLOBAL executed.
        store_header(
            &clock,
            FrameHeader {
                address: filter.clone(),
                frame_number: 9,
                rank: 12,
                output: vec![0x99; 32],
                ..Default::default()
            },
        );
        shard.checkpoint_frame_cursor(9, &cursor_key).unwrap();
        assert_eq!(local_frame_digest(&clock, &filter, cursor()), Some(tip));
        assert_eq!(gate(), ReanchorGate::Absent);
    }

    // A rebase interrupted after its deletions, before the cursor moves (a
    // crash there), leaves the re-anchor owed; run again it converges: the
    // marker is cleared, and the records kept above the cursor are dropped
    // before the cursor moves.
    #[test]
    fn a_rebase_interrupted_before_its_cursor_moves_stays_owed_and_converges_when_rerun() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        past.clock
            .delete_shard_clock_frame_range(&past.filter, 3, 5)
            .unwrap();
        discarded_head(&past, &[5, 6]);
        let outcome =
            fence_rewind(&past.global, &past.shard, &past.clock, &past.successor).unwrap();
        let marker = outcome
            .reanchor()
            .unwrap()
            .with_head(&past.clock, &past.filter);
        write_reanchor_marker(&past.clock, &past.filter, &marker).unwrap();
        let predecessor = header_frame(&past.filter, 2, 0x22);

        let crashed = rebase_for_reanchor(
            &past.shard,
            &past.clock,
            &past.filter,
            &marker,
            3,
            Some(&predecessor),
            |_| Err(QuilError::Internal("stopped after the deletions".into())),
        );
        assert!(crashed.is_err());
        assert_eq!(past.cursor(), 6, "the cursor has not moved");
        assert!(
            past.clock
                .get_shard_clock_frame(&past.filter, 6, false)
                .is_err(),
            "the head is already deleted"
        );
        assert_eq!(
            gate_of(&past),
            ReanchorGate::Owed(marker),
            "still owed after a restart"
        );

        let finalized = std::cell::RefCell::new(vec![2u64, 3, 5, 6]);
        let rebased = rebase_for_reanchor(
            &past.shard,
            &past.clock,
            &past.filter,
            &marker,
            3,
            Some(&predecessor),
            |kept| {
                assert_eq!(
                    past.cursor(),
                    6,
                    "kept records are dropped before the cursor moves"
                );
                finalized.borrow_mut().retain(|&number| number <= kept);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(rebased, Rebased { from: 3, to: 6 });
        assert_eq!(past.cursor(), 2);
        assert!(
            finalized
                .borrow()
                .iter()
                .all(|&number| number <= past.cursor()),
            "{:?}",
            finalized.borrow()
        );
        assert_eq!(
            gate_of(&past),
            ReanchorGate::Absent,
            "the marker is cleared"
        );
        assert_eq!(
            past.clock
                .get_latest_shard_clock_frame(&past.filter)
                .unwrap()
                .header
                .unwrap()
                .frame_number,
            2
        );
    }

    // A successor fenced at its base, never having run, does not hide the
    // fence below it: the head is still owed a re-anchor there, and the
    // fenced frame is the committed anchor, as before the successor closed.
    #[test]
    fn a_fence_under_a_session_closed_at_its_base_is_still_the_committed_anchor() {
        use quil_types::store::ClockStore as _;
        let past = past_fence();
        past.clock
            .delete_shard_clock_frame_range(&past.filter, 3, 5)
            .unwrap();
        discarded_head(&past, &[5, 6]);
        let next = past.fence_successor_at_its_base();
        assert_eq!(
            committed_tip(&past.global, &past.filter).unwrap(),
            Some(3),
            "the anchor is the fence"
        );
        assert_eq!(
            committed_frame_digest(&past.global, &past.filter, 3).unwrap(),
            None,
            "direct origins name only the successor's base"
        );
        let outcome = fence_rewind(&past.global, &past.shard, &past.clock, &next).unwrap();
        assert_eq!(
            outcome
                .reanchor()
                .map(|marker| (marker.fence, marker.from_cursor)),
            Some((3, 6))
        );
        let committed = |frame| anchor_is_committed(&past.global, &past.filter, &frame).unwrap();
        assert!(
            committed(header_frame(&past.filter, 3, 0x33)),
            "the fenced frame, looked through to"
        );
        assert!(!committed(header_frame(&past.filter, 3, 0x34)));
    }

    // A sealed or fenced frame stays committed when the successors based at
    // it each closed there without a frame: looked through, their origin's
    // checkpoint names it. Only that frame, under its own digest.
    #[test]
    fn a_checkpoint_under_sessions_closed_at_their_base_keeps_its_committed_digest() {
        let past = past_fence();
        past.fence_successor_at_its_base();
        assert_eq!(
            committed_frame_digest(&past.global, &past.filter, 3).unwrap(),
            None
        );
        let view = CommittedView::capture(&past.global).unwrap();
        assert_eq!(
            committed_frame_digest_looked_through_in(&view, &past.filter, 3).unwrap(),
            Some(past.fenced_digest),
            "the checkpoint the closed successor was based at"
        );
        for (filter, number) in [
            (past.filter.clone(), 2),
            (past.filter.clone(), 4),
            (vec![0x08; 32], 3),
        ] {
            assert_eq!(
                committed_frame_digest_looked_through_in(&view, &filter, number).unwrap(),
                None
            );
        }
    }

    // The anchor an attempt validated as GLOBAL's executed tip is accepted
    // at installation though GLOBAL executed the successor past it since:
    // the head's tip moves with each frame GLOBAL executes.
    #[test]
    fn a_committed_anchor_stays_accepted_after_the_successor_produces_past_it() {
        let past = past_fence();
        past.execute_successor(0x55);
        let anchor = header_frame(&past.filter, 4, 0x55);
        let mut attempt = CommittedAnchor::default();
        assert!(
            attempt.accept(&past.global, &past.filter, &anchor).unwrap(),
            "validated before the tree sync"
        );
        handoff::record_session_tip(
            &past.state,
            past.due + 2,
            &past.successor.id().unwrap(),
            &Checkpoint {
                frame: 5,
                view: 10,
                digest: quil_crypto::poseidon::hash_bytes_to_32(&[0x66; 32]).unwrap(),
                state_roots: [[3; 32]; 4],
                history_root: [0; 32],
            },
        )
        .unwrap();
        commit(&past.global, &past.state, past.due + 2);
        assert!(
            !anchor_is_committed(&past.global, &past.filter, &anchor).unwrap(),
            "no longer the executed tip"
        );
        assert!(
            attempt.accept(&past.global, &past.filter, &anchor).unwrap(),
            "accepted again at installation"
        );
        assert!(!attempt
            .accept(
                &past.global,
                &past.filter,
                &header_frame(&past.filter, 4, 0x56)
            )
            .unwrap());
        assert!(
            !CommittedAnchor::default()
                .accept(&past.global, &past.filter, &anchor)
                .unwrap(),
            "a new attempt"
        );
    }

    // A re-anchor applies while the shard's current session continues this
    // filter's chain (its own tip, or a same-filter origin, looked through
    // sessions closed at their base); not under a session whose origins are
    // all other shards', or that has none.
    #[test]
    fn a_reanchor_applies_while_the_current_session_continues_this_shards_chain() {
        let past = past_fence();
        assert!(
            reanchor_applies(&past.global, &past.filter).unwrap(),
            "the successor of the fenced session"
        );
        past.fence_successor_at_its_base();
        assert!(
            reanchor_applies(&past.global, &past.filter).unwrap(),
            "looked through a session closed at its base"
        );
        let origin = |filter: u8| {
            (
                Session {
                    chain_id: [7; 32],
                    filter: vec![filter; 32],
                    generation: 1,
                    genesis: [0; 32],
                    base_frame: 0,
                    authorization: [0; 32],
                    members: Vec::new(),
                },
                Checkpoint {
                    frame: 3,
                    view: 5,
                    digest: [0; 32],
                    state_roots: [[0; 32]; 4],
                    history_root: [0; 32],
                },
            )
        };
        assert!(continues_filter(&[origin(0x01), origin(0x02)], &[0x02; 32]));
        assert!(
            !continues_filter(&[origin(0x01), origin(0x03)], &[0x02; 32]),
            "origins on other shards"
        );
        assert!(!continues_filter(&[], &[0x02; 32]), "no origins");
        assert!(
            reanchor_applies(&past.global, &[0x07; 32]).unwrap(),
            "no head: kept"
        );
        assert_eq!(
            head_summary(&past.global, &past.filter),
            Some((past.successor.generation + 1, 1))
        );
    }

    // The memo of a committed anchor holds only under the head session it
    // was found under.
    #[test]
    fn a_committed_anchor_is_remembered_only_under_its_head_session() {
        let memo = CommittedAnchor(Some(([1; 32], 4, [0x55; 32])));
        assert!(memo.remembers([1; 32], 4, [0x55; 32]));
        assert!(
            !memo.remembers([2; 32], 4, [0x55; 32]),
            "another head session"
        );
        assert!(!memo.remembers([1; 32], 4, [0x56; 32]));
        assert!(!CommittedAnchor::default().remembers([1; 32], 4, [0x55; 32]));
    }

    // A re-anchor installs only the frame GLOBAL committed: the fenced frame
    // while the successor has executed nothing, its executed tip after.
    #[test]
    fn a_reanchor_anchor_must_be_the_frame_global_committed() {
        let past = past_fence();
        let committed = |frame| anchor_is_committed(&past.global, &past.filter, &frame).unwrap();
        assert!(
            committed(header_frame(&past.filter, 3, 0x33)),
            "the fenced frame"
        );
        assert!(
            !committed(header_frame(&past.filter, 3, 0x34)),
            "another frame at the fence"
        );
        assert!(
            !committed(header_frame(&past.filter, 4, 0x44)),
            "a discarded frame"
        );
        assert!(
            !committed(header_frame(&[0x03; 32], 3, 0x33)),
            "another shard's frame"
        );
        past.execute_successor(0x55);
        assert!(
            committed(header_frame(&past.filter, 4, 0x55)),
            "the successor's executed tip"
        );
        assert!(!committed(header_frame(&past.filter, 4, 0x44)));
    }

    // The same rewind on a sub-shard of a split application: only the shard's
    // subtree goes back; a sibling's later changes stay. Its removes subtree
    // was empty at the target while the tree held a sibling's removal.
    #[test]
    fn a_rewind_restores_one_sub_shard_and_leaves_its_siblings() {
        let app = [0x05u8; 32];
        let bits = [false, false, false, false, false, true, false, false];
        let filter = quil_forest::encode_shard_bit_path(&app, &bits);
        let inside = |byte: u8| quil_hypergraph::Location {
            app_address: app,
            data_address: [
                0x04, byte, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, byte,
            ],
        };
        let outside = |byte: u8| quil_hypergraph::Location {
            app_address: app,
            data_address: [0x80 | byte; 32],
        };
        let shard = crdt();
        shard.set_unified_tree(true);
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        shard.add_vertex(&inside(1), b"inside one").unwrap();
        shard.add_vertex(&inside(2), b"inside two").unwrap();
        shard.add_vertex(&outside(1), b"sibling one").unwrap();
        shard.add_vertex(&outside(2), b"sibling two").unwrap();
        shard
            .commit_with_frame_cursor_and_records(3, &cursor_key, &[])
            .unwrap();
        shard.remove_vertex(&outside(2)).unwrap();
        shard
            .commit_with_frame_cursor_and_records(4, &cursor_key, &[])
            .unwrap();
        let target = shard.capture_committed_shard(&filter).unwrap().roots;
        assert_eq!(
            target[1], [0; 32],
            "the tree holds only a sibling's removal"
        );

        shard
            .add_vertex(&inside(1), b"inside one, changed")
            .unwrap();
        shard.add_vertex(&inside(3), b"inside three").unwrap();
        shard.remove_vertex(&inside(2)).unwrap();
        shard.add_vertex(&outside(3), b"sibling three").unwrap();
        shard
            .commit_with_frame_cursor_and_records(5, &cursor_key, &[])
            .unwrap();
        shard.rewind_app_shard(&filter, &target).unwrap();

        assert_eq!(
            shard.capture_committed_shard(&filter).unwrap().roots,
            target
        );
        assert_eq!(
            shard.get_vertex_data(&inside(1)),
            Some(b"inside one".to_vec())
        );
        assert_eq!(
            shard.get_vertex_data(&inside(2)),
            Some(b"inside two".to_vec())
        );
        assert_eq!(shard.get_vertex_data(&inside(3)), None);
        assert_eq!(
            shard.get_vertex_data(&outside(2)),
            None,
            "a sibling's removal stays"
        );
        assert_eq!(
            shard.get_vertex_data(&outside(3)),
            Some(b"sibling three".to_vec()),
            "a sibling's later add stays"
        );
        shard.rewind_app_shard(&filter, &target).unwrap();
        assert_eq!(
            shard.capture_committed_shard(&filter).unwrap().roots,
            target,
            "a second rewind changes nothing"
        );
    }

    /// A rewind sizes the application anew after the state went back. A part a
    /// sibling lost, which nothing proves, does not stop it there: the cursor
    /// and the clock follow the state.
    #[test]
    fn a_rewind_over_an_unproven_loss_moves_its_cursor() {
        use quil_types::store::ClockStore as _;

        let app = [0x05u8; 32];
        let bits = [false, false, false, false, false, true, false, false];
        let filter = quil_forest::encode_shard_bit_path(&app, &bits);
        let at = |first: u8, last: u8| {
            let mut data_address = [last; 32];
            data_address[0] = first;
            quil_hypergraph::Location {
                app_address: app,
                data_address,
            }
        };
        let db = quil_store::RocksDb::open_in_memory().unwrap();
        let shard = crdt_on(&db);
        shard.set_unified_tree(true);
        let clock = quil_store::RocksClockStore::new(db.inner());
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        let commit = |frame: u64| {
            shard
                .commit_with_frame_cursor_and_records(frame, &cursor_key, &[])
                .unwrap();
            let header = header_frame(&filter, frame, frame as u8).header;
            store_header(&clock, header.unwrap());
        };
        for location in [at(0x04, 1), at(0x04, 2), at(0x81, 1), at(0x82, 1)] {
            shard.add_vertex(&location, b"held").unwrap();
        }
        commit(4);
        let target = shard.capture_committed_shard(&filter).unwrap().roots;
        shard.add_vertex(&at(0x04, 3), b"later").unwrap();
        commit(5);
        quil_forest::Forest::with_namespace(db.inner(), quil_store::FOREST_NAMESPACE)
            .lose_unproven(&app, quil_forest::Phase::VertexAdds, 8)
            .unwrap();

        let rewound = rewind_shard(&shard, &clock, &filter, 4, 5, &target);
        assert!(rewound.is_ok(), "REWIND-STOPS: {rewound:?}");
        assert_eq!(shard.read_frame_cursor(&cursor_key).unwrap(), 4);
        assert_eq!(
            clock.get_latest_shard_clock_frame_number(&filter).unwrap(),
            Some(4)
        );
        assert_eq!(
            shard.capture_committed_shard(&filter).unwrap().roots,
            target
        );
        assert_eq!(shard.total_size(), 8.into(), "without the lost part");
    }

    /// With no committee-handoff policy (mainnet today) a regular node never
    /// records the GLOBAL cursor a committed view needs. Its shards still start,
    /// as legacy, instead of failing to read GLOBAL session state forever.
    #[test]
    fn without_a_policy_a_node_without_a_global_cursor_starts_legacy_shards() {
        assert!(quil_types::consensus::committee_handoff_policy().is_none());
        let global = crdt();
        assert!(
            CommittedView::capture(&global).is_err(),
            "no GLOBAL cursor recorded"
        );
        assert!(matches!(
            resolve(&global, &[0x03; 32], 100).unwrap(),
            SessionChoice::Legacy
        ));
    }

    /// A seal this member cannot authorize names the missing input: a closing
    /// request its committed GLOBAL view does not hold, refreshed early while
    /// the GLOBAL head is ahead of that view and this process's sync task
    /// honours requests, or a held request whose checkpoint is not sealable.
    #[test]
    fn a_seal_before_the_closing_request_asks_for_a_fresher_global_view() {
        let (global, state) = global_state();
        let filter = vec![0x05; 32];
        let mut members: Vec<Vec<u8>> = (0..3)
            .map(|_| quil_crypto::FalconSigner::generate().public_key().to_vec())
            .collect();
        members.sort();
        let session = Session {
            chain_id: [7; 32],
            filter: filter.clone(),
            generation: 1,
            genesis: quil_crypto::poseidon::hash_bytes_to_32(&[0; 32]).unwrap(),
            base_frame: 0,
            authorization: [0; 32],
            members: members.clone(),
        };
        commit(&global, &state, 1);
        handoff::initialize(&state, 2, &session).unwrap();
        commit(&global, &state, 2);
        let anchors = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let head = |number: u64| {
            anchors.seed_frame(quil_types::proto::global::GlobalFrame {
                header: Some(quil_types::proto::global::GlobalFrameHeader {
                    frame_number: number,
                    ..Default::default()
                }),
                ..Default::default()
            })
        };
        let source = ParentSource::new(
            session.clone(),
            global.clone(),
            crdt(),
            anchors.clone() as Arc<dyn ClockStore>,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();
        use crate::global_view_refresh::{Reason, ViewRefresh};
        let refresh = Arc::new(ViewRefresh::default());
        let probe = source.closing_probe(anchors.clone() as Arc<dyn ClockStore>, refresh.clone());

        // The head's root binds frame 2, which the view holds: nothing newer.
        head(3);
        let current = probe();
        assert!(!current.refreshing);
        assert_eq!(
            current.detail,
            "no closing request in the committed GLOBAL view at frame 2, GLOBAL head 3"
        );

        // GLOBAL moved on. A process whose sync task does not honour requests
        // (an archive, a separate worker) refuses at once, naming its view.
        head(10);
        let unhonoured = probe();
        assert!(!unhonoured.refreshing);
        assert_eq!(
            unhonoured.detail,
            "no closing request in the committed GLOBAL view at frame 2, GLOBAL head 10"
        );
        assert_eq!(refresh.requested(Reason::SealBeforeClosingRequest), None);

        // A regular node's in-process worker asks for frame 9 and waits.
        refresh.enable(720);
        assert!(probe().refreshing);
        assert_eq!(refresh.requested(Reason::SealBeforeClosingRequest), Some(9));
        // Not while a pull short of frame 9 runs: the next starts after it.
        refresh.begin(5);
        assert!(!probe().refreshing);
        refresh.end(std::time::Instant::now());
        refresh.settle(9);

        // The refreshed view holds the request: what is missing is a sealable checkpoint.
        handoff::schedule(
            &state,
            3,
            vec![filter.clone()],
            vec![DesiredCommittee {
                filter: filter.clone(),
                members,
            }],
        )
        .unwrap();
        commit(&global, &state, 9);
        let held = probe();
        assert!(!held.refreshing);
        assert!(held.detail.starts_with("closing request in the committed GLOBAL view at frame 9, but the checkpoint is not sealable"),
            "{}", held.detail);
        assert_eq!(refresh.requested(Reason::SealBeforeClosingRequest), None);
    }

    /// Generation zero continues a legacy chain: its base is the registered
    /// tip, a certified frame at its own view, so the parent there is that
    /// frame (never a view-0 virtual genesis) and no seal names it. The tip
    /// never drained, so its requests count toward the drain; the first
    /// drained frame after it is sealable, and its history starts at the tip.
    #[test]
    fn generation_zero_extends_its_legacy_tip_and_seals_only_after_it() {
        use quil_execution::global_intrinsic::handoff::legacy;
        use quil_types::consensus::{CommitteeHandoffPolicy, ProverAllocationInfo, ProverStatus};
        let global = crdt();
        let state = HypergraphState::new(global.clone());
        let commit = |frame: u64| {
            state.commit().unwrap();
            state.abort();
            global
                .commit_with_global_cursor(
                    frame,
                    &quil_store::encoding::global_materialized_cursor_key(),
                )
                .unwrap();
        };
        let filter = vec![0x02; 32];
        let signers: Vec<_> = (0..3)
            .map(|_| quil_crypto::FalconSigner::generate())
            .collect();
        let mut pubkeys = std::collections::HashMap::new();
        let mut allocations = Vec::new();
        for signer in &signers {
            let address = quil_crypto::poseidon::hash_bytes_to_32(signer.public_key())
                .unwrap()
                .to_vec();
            pubkeys.insert(address.clone(), signer.public_key().to_vec());
            allocations.push((
                address,
                ProverAllocationInfo {
                    status: ProverStatus::Active,
                    confirmation_filter: filter.clone(),
                    rejection_filter: vec![],
                    join_frame_number: 0,
                    leave_frame_number: 0,
                    pause_frame_number: 0,
                    resume_frame_number: 0,
                    kick_frame_number: 0,
                    join_confirm_frame_number: 0,
                    join_reject_frame_number: 0,
                    leave_confirm_frame_number: 0,
                    leave_reject_frame_number: 0,
                    last_active_frame_number: 0,
                    last_signed_frame_number: 0,
                    epoch: u64::MAX,
                    ring: 0,
                    vertex_address: vec![],
                },
            ));
        }
        let scan =
            quil_execution::prover_registry::CommittedProverScan::from_parts(pubkeys, allocations);

        // The shard's legacy frames 4 and 5, as materialized locally.
        let clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let shard = crdt();
        let cursor_key = quil_store::encoding::consensus_materialized_cursor_key(&filter);
        let put = |number: u64, rank: u64, requests: usize| {
            let frame = quil_types::proto::global::AppShardFrame {
                header: Some(quil_types::proto::global::FrameHeader {
                    address: filter.clone(),
                    frame_number: number,
                    rank,
                    output: vec![number as u8; 516],
                    ..Default::default()
                }),
                requests: vec![Default::default(); requests],
                ..Default::default()
            };
            let selector =
                quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output)
                    .unwrap();
            let txn = clock.new_transaction(false).unwrap();
            clock
                .stage_shard_clock_frame(&selector, &frame, txn.as_ref())
                .unwrap();
            clock
                .commit_shard_clock_frame(&filter, number, &selector, txn.as_ref(), false)
                .unwrap();
            txn.commit().unwrap();
            shard
                .commit_with_frame_cursor_and_records(
                    number,
                    &cursor_key,
                    &outflow_records(&filter, number),
                )
                .unwrap();
            selector
        };
        put(4, 15, 0);
        // The tip was not drained: it carries a request.
        let tip_digest = put(5, 17, 1);

        // GLOBAL records frame 5 as the tip and registers generation 0 there.
        let policy = CommitteeHandoffPolicy {
            activation_frame: 0,
            chain_id: [7; 32],
            legacy_history: quil_types::consensus::LegacyHistory::Migrate,
            membership_boundary_frame: u64::MAX,
            first_session_boundary_frame: u64::MAX,
        };
        commit(1);
        let tip = legacy::LegacyTip {
            checkpoint: Checkpoint {
                frame: 5,
                view: 17,
                digest: tip_digest,
                state_roots: [[0; 32]; 4],
                history_root: [0; 32],
            },
            anchor: 0,
        };
        legacy::record_tip(&state, 2, &filter, &tip).unwrap();
        commit(2);
        assert_eq!(
            legacy::migrate(&state, 3, &policy, &[filter.clone()], &scan).unwrap(),
            1
        );
        commit(3);
        let zero = handoff::head(&state, &filter).unwrap().unwrap();
        assert_eq!((zero.generation, zero.base_frame), (0, 5));
        let request = schedule::closing_request(&CommittedView::capture(&global).unwrap(), &zero)
            .unwrap()
            .unwrap();

        let closing = Arc::new(AtomicBool::new(false));
        // A member that has not staged the shard's data reads no parent, so it
        // can neither propose nor verify a seal of its partial roots.
        let staged = Arc::new(AtomicBool::new(false));
        let source = ParentSource::new(
            zero.clone(),
            global.clone(),
            shard.clone(),
            clock.clone() as Arc<dyn ClockStore>,
            closing.clone(),
            staged.clone(),
        )
        .unwrap();
        let context = |view: u64, parent_view: u64, parent: [u8; 32]| ProposalContext {
            epoch: 0,
            view,
            parent_view,
            parent: quil_cw_consensus::adapters::digest_from_identity(parent),
            leader: None,
        };
        let unstaged = source.read(context(18, 17, tip_digest)).unwrap_err();
        assert!(unstaged.to_string().contains("not staged"), "{unstaged}");
        staged.store(true, Ordering::Release);
        // At the tip: the certified frame itself, drained or not, is no seal.
        let at_tip = source.read(context(18, 17, tip_digest)).unwrap();
        assert_eq!(
            (
                at_tip.checkpoint.frame,
                at_tip.checkpoint.view,
                at_tip.checkpoint.digest
            ),
            (5, 17, tip_digest)
        );
        assert_eq!(at_tip.closing_request, None);
        assert!(
            closing.load(Ordering::Acquire),
            "the committee drains from registration"
        );
        assert!(
            source.read(context(18, 0, zero.genesis)).is_err(),
            "no view-0 virtual genesis"
        );

        // A member whose tip WAS drained (frames 4 and 5 request-free) still
        // offers no seal of the tip itself.
        let drained_clock = Arc::new(quil_store::testing::InMemoryClockStore::new());
        let drained_shard = crdt();
        for (number, rank) in [(4u64, 15u64), (5, 17)] {
            let frame = quil_types::proto::global::AppShardFrame {
                header: Some(quil_types::proto::global::FrameHeader {
                    address: filter.clone(),
                    frame_number: number,
                    rank,
                    output: vec![number as u8; 516],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let selector =
                quil_crypto::poseidon::hash_bytes_to_32(&frame.header.as_ref().unwrap().output)
                    .unwrap();
            let txn = drained_clock.new_transaction(false).unwrap();
            drained_clock
                .stage_shard_clock_frame(&selector, &frame, txn.as_ref())
                .unwrap();
            drained_clock
                .commit_shard_clock_frame(&filter, number, &selector, txn.as_ref(), false)
                .unwrap();
            txn.commit().unwrap();
            drained_shard
                .commit_with_frame_cursor_and_records(
                    number,
                    &cursor_key,
                    &outflow_records(&filter, number),
                )
                .unwrap();
        }
        let drained_source = ParentSource::new(
            zero.clone(),
            global.clone(),
            drained_shard,
            drained_clock as Arc<dyn ClockStore>,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();
        assert_eq!(
            drained_source
                .read(context(18, 17, tip_digest))
                .unwrap()
                .closing_request,
            None
        );

        // The first frame past it is not drained yet: the tip's own request
        // counts, though the tip is the base.
        let next = put(6, 19, 0);
        assert_eq!(
            source.read(context(20, 19, next)).unwrap().closing_request,
            None
        );
        // Two request-free frames past the tip seal, over the history since it.
        let drained = put(7, 21, 0);
        let sealable = source.read(context(22, 21, drained)).unwrap();
        assert_eq!(sealable.closing_request, Some(request));
        assert_eq!(sealable.checkpoint.frame, 7);
        let records = shard.capture_committed_shard(&filter).unwrap().records;
        assert_eq!(
            sealable.checkpoint.history_root,
            handoff::history::root(records.as_ref(), &zero, 7).unwrap()
        );
    }

    /// A member's session floor reaches down to what a handoff reads of the
    /// same-filter sessions it took over from, also through a session it
    /// looks through: here the fenced first session, based at 0, whose
    /// checkpoint is frame 3.
    #[test]
    fn a_session_floor_covers_the_origins_a_handoff_reads() {
        let past = past_fence();
        assert_eq!(past.successor.base_frame, 3);
        assert_eq!(
            session_floor(&past.global, &past.successor).unwrap(),
            0,
            "the fenced origin's frames stay"
        );
        let next = past.fence_successor_at_its_base();
        assert_eq!(
            session_floor(&past.global, &next).unwrap(),
            0,
            "a session looked through leaves its origin's frames held"
        );
    }

    /// The ended journals a running session lets go are only those of
    /// older sessions of its filter: never one GLOBAL's view does not show,
    /// one of another filter, the generation below the running one or an
    /// origin its handoff reads.
    #[test]
    fn only_older_sessions_of_the_filter_lose_their_journals() {
        let judge = EndedJournals {
            filter: vec![7; 32],
            generation: 5,
            origins: [[2; 32]].into(),
            view: None,
        };
        let filter = [7u8; 32];
        assert!(
            judge.judge(&[1; 32], Some((&filter, 3))),
            "an older session of the filter goes"
        );
        assert!(
            !judge.judge(&[1; 32], Some((&filter, 4))),
            "the generation below the running one keeps its journal"
        );
        assert!(
            !judge.judge(&[2; 32], Some((&filter, 1))),
            "an origin the handoff reads stays"
        );
        assert!(
            !judge.judge(&[1; 32], Some((&[8; 32], 1))),
            "another filter's session stays"
        );
        assert!(
            !judge.judge(&[1; 32], None),
            "a session GLOBAL does not show stays"
        );
        assert!(!judge.may_go(&[1; 32]), "without a view nothing goes");
    }

    /// Read from GLOBAL, the sessions a handoff reads keep their journals
    /// by identity: here the session looked through and the fenced origin
    /// below it, two generations below the running one.
    #[test]
    fn the_origins_of_a_running_session_keep_their_journals() {
        let past = past_fence();
        let next = past.fence_successor_at_its_base();
        let judge = EndedJournals::read(&past.global, &next).unwrap();
        let sessions: Vec<Session> = (0..next.generation)
            .filter_map(|generation| {
                handoff::session_at_generation(&past.state, &past.filter, generation).unwrap()
            })
            .collect();
        let oldest = sessions
            .first()
            .expect("an origin below the running session");
        assert!(oldest.generation + 1 < next.generation);
        for ended in &sessions {
            assert!(
                !judge.may_go(&ended.id().unwrap()),
                "an origin the handoff reads keeps its journal (generation {})",
                ended.generation
            );
        }
    }
}
