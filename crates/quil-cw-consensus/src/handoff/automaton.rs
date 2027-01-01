//! Terminal handoff proposals over the ordinary application frame proposer.
//!
//! The parent reader is a trusted application boundary: it must authenticate the
//! globally authorized session/request and return durably materialized DATA
//! state, including outgoing history, for the selected parent. A header's
//! pre-state roots, the latest local clock head, or a seal itself cannot supply
//! that state. Read/sync failures must return an error, never an empty checkpoint.

use std::sync::Arc;

use quil_forest::subtree_proof::{holds_phase_root, holds_shard_roots, EMPTY_ROOT};
use quil_types::error::{QuilError, Result};

use crate::adapters::{
    digest_from_identity, BlockStore, Deferral, Digest, GlobalProposer, Liveness, ProposalContext,
    Step,
};

use super::{
    reseal_wait::{ResealWait, RESEAL_WAIT_POLL},
    Checkpoint, Seal, Session,
};

/// Whether `named` is the checkpoint a member of shard `filter` holds as
/// `held`. An empty phase has two forms and the member's siblings choose its
/// own ([`holds_phase_root`]), so a member compares with this and then signs
/// or repeats the bytes of `named`, never its own.
fn same_checkpoint(filter: &[u8], held: &Checkpoint, named: &Checkpoint) -> bool {
    holds_shard_roots(filter, &held.state_roots, &named.state_roots) && same_but_roots(held, named)
}

/// Whether `named` and `held` agree in all but their state roots, which may
/// agree too.
fn same_but_roots(held: &Checkpoint, named: &Checkpoint) -> bool {
    Checkpoint {
        state_roots: held.state_roots,
        ..named.clone()
    } == *held
}

/// `held` of shard `filter` in every form another member may hold it: itself,
/// then with its empty phases in the other form. Sixteen at most.
fn root_forms(filter: &[u8], held: &[[u8; 32]; 4]) -> Vec<[[u8; 32]; 4]> {
    let mut forms = vec![*held];
    for (phase, root) in held.iter().enumerate() {
        for other in [EMPTY_ROOT, [0; 32]] {
            if other != *root && holds_phase_root(filter, root, &other) {
                forms.extend(forms.clone().into_iter().map(|mut form| {
                    form[phase] = other;
                    form
                }));
            }
        }
    }
    forms
}

/// One consistent, authorized view of the selected materialized data parent.
/// A pending request causes leaders to propose a seal; previously proposed data
/// frames can still be verified while that request is pending.
#[derive(Clone, Debug)]
pub struct AuthorizedParent {
    pub checkpoint: Checkpoint,
    pub closing_request: Option<[u8; 32]>,
}

/// Called for both proposal production and voting, including after restart.
/// The reader must reject retired sessions and incomplete state/history. Its
/// checkpoint must identify a data frame (or the authorized virtual genesis),
/// so descendants of a terminal seal fail even without local seal history;
/// the only exception is a re-seal ([`HandoffProposer::with_seal_parents`]).
pub type ParentReader = Arc<dyn Fn(ProposalContext) -> Result<AuthorizedParent> + Send + Sync>;

/// Reconstruct a seal's data checkpoint through bounded private execution.
/// The reader must authenticate the current session and closing request and
/// derive state and history locally; the supplied roots are never trusted.
pub type CheckpointReader =
    Arc<dyn Fn(ProposalContext, &Checkpoint) -> Result<AuthorizedParent> + Send + Sync>;

pub struct HandoffProposer {
    inner: Arc<dyn GlobalProposer>,
    session: Session,
    session_id: [u8; 32],
    read_parent: ParentReader,
    /// Authorizes a selected parent that is notarized but not yet
    /// materialized, from a private execution of it. A leader uses it only
    /// after its waits; a voter uses it at once.
    read_private_parent: Option<ParentReader>,
    read_private_checkpoint: Option<CheckpointReader>,
    /// View whose parent this leader could not read yet, and how often it asked.
    parent_waits: std::sync::Mutex<(u64, u32)>,
    /// The last view whose waits for the committed parent were spent. Its
    /// later asks read the private parent at once: waiting again, each would
    /// reach the data proposer seconds after the one before.
    waited_view: std::sync::Mutex<Option<u64>>,
    /// Where this member's reasons for declining and refusing are noted.
    liveness: Option<Arc<Liveness>>,
    /// Re-sealing ([`Self::with_seal_parents`]): the proposal bodies this
    /// member holds, and the authorized checkpoint at its materialized tip
    /// whatever the selection.
    seal_parents: Option<(BlockStore, ParentReader)>,
    /// Told, for each seal of this close it verifies, whether the seal's
    /// state roots equal its own ([`Self::with_checkpoint_votes`]).
    checkpoint_votes: Option<CheckpointVotes>,
    /// Asked why no closing request authorizes a seal
    /// ([`Self::with_closing_probe`]).
    closing_probe: Option<ClosingProbe>,
    /// Asked, when a leader cannot read its parent, whether it is behind
    /// for longer than its waits last ([`Self::with_behind_probe`]).
    behind: Option<BehindProbe>,
    /// Asked before each repeated seal whether it waits
    /// ([`Self::with_reseal_wait`]).
    reseal_wait: Option<ResealWait>,
    /// Votes waiting for the GLOBAL state sync the probe names
    /// ([`Self::with_behind_probe`]).
    sync_waits: std::sync::Mutex<SyncWaits>,
}

/// Votes whose parent read waited for a GLOBAL state sync to install, and
/// how those waits ended since the last summary line.
#[derive(Default)]
struct SyncWaits {
    /// The views waiting now, each with when it began.
    waiting: Vec<(u64, std::time::Instant)>,
    /// Waits that ended in a complete check.
    checked: u64,
    /// Waits the vote's patience ended (the proposal was refused).
    gave_up: u64,
    longest: std::time::Duration,
    summarized: Option<std::time::Instant>,
}

/// Why this member is behind its committee for longer than a leader's
/// parent waits last, or `None` ([`HandoffProposer::with_behind_probe`]).
pub type BehindProbe = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// Called with `true` when a verified seal's checkpoint equals this member's,
/// and `false` when it differs only in its state roots.
pub type CheckpointVotes = Arc<dyn Fn(bool) + Send + Sync>;

/// Why this member's authorized parent names no closing request, asked when a
/// seal of its session arrives ([`HandoffProposer::with_closing_probe`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosingAbsence {
    /// The missing input, for the refusal: the request absent from the
    /// committed GLOBAL view at its frame, or present while the checkpoint is
    /// not yet sealable.
    pub detail: String,
    /// The committed GLOBAL view is behind the GLOBAL head and a refresh that
    /// can land within the vote's patience is on its way, so a later check
    /// can find the request.
    pub refreshing: bool,
}

pub type ClosingProbe = Arc<dyn Fn() -> ClosingAbsence + Send + Sync>;

/// How long a seal waits before it is checked again while this member's
/// committed GLOBAL view is being refreshed.
pub const CLOSING_REQUEST_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// Why no authorized parent was found: a short reason and its specifics.
type Unauthorized = (&'static str, String);

/// The first bytes of a digest, in hex.
fn short(digest: &[u8; 32]) -> String {
    digest[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A new view opens when its parent is notarized; the leader materializes that
/// parent only once it is finalized, moments later. It asks again this many
/// times (250 ms apart) before giving the view up, so a member that is really
/// behind costs the committee seconds, not its whole leader timeout. A parent
/// body it lacks ends the turn here too, though it may still arrive: no peer
/// serves bodies, and a later leader holding this one re-sends it only once
/// this view is nullified. The data proposer's own waits for the parent count
/// here too ([`GlobalProposer::lacks_parent`]).
const PARENT_WAITS: u32 = 12;

/// The refusal of a proposal whose body has not reached this member.
pub const BLOCK_NOT_DELIVERED: &str = "block not delivered";

/// The refusal of a proposal whose selected parent this member cannot read.
pub const PARENT_UNAVAILABLE: &str = "parent unavailable";

/// The refusal of a proposal whose selected parent this member's proof worker
/// crashed on, or could not run for. Unlike [`PARENT_UNAVAILABLE`], no wait
/// ends it.
pub const PARENT_PROOF_WORKER_FAILED: &str = "proof worker failed on the parent";

/// The refusal of a proposal whose selected parent this member's store cannot
/// give: a failed read, or a damaged record.
pub const PARENT_STORE_FAULT: &str = "parent not readable from the store";

/// The refusal of a proposal whose notarized parent fails this member's own
/// checks of it.
pub const PARENT_FAILS_CHECKS: &str = "notarized parent fails this node's checks";

/// The refusal of a proposal whose selected parent this member's private
/// execution stopped on, at a limit it sets itself or the age of its view of
/// the store. Neither the store nor the parent is at fault.
pub const PARENT_EXECUTION_LIMITED: &str = "parent execution stopped at this node's limit";

/// The refusal of a re-seal whose checkpoint this member's proof worker
/// crashed on, or could not run for.
pub const CHECKPOINT_PROOF_WORKER_FAILED: &str = "proof worker failed on the seal checkpoint";

/// The fault or limit of this member that failed a read of a selected parent
/// with `error`; `None` when a wait may clear it.
pub fn parent_fault(error: &QuilError) -> Option<&'static str> {
    match error {
        QuilError::ExecutionLimited(_) => Some(PARENT_EXECUTION_LIMITED),
        QuilError::ProofWorkerFailed(_) => Some(PARENT_PROOF_WORKER_FAILED),
        QuilError::Store(_) | QuilError::Io(_) | QuilError::Serialization(_) => {
            Some(PARENT_STORE_FAULT)
        }
        QuilError::SelectedParentInvalid(_)
        | QuilError::Crypto(_)
        | QuilError::InvalidArgument(_)
        | QuilError::InvalidSignature(_) => Some(PARENT_FAILS_CHECKS),
        _ => None,
    }
}

/// The reason a read of a selected parent failed with `error`.
fn parent_unread(error: &QuilError) -> &'static str {
    unread(error, parent_fault(error).unwrap_or(PARENT_UNAVAILABLE))
}

/// Whether `reason` is a failed read of the selected parent, as
/// [`parent_unread`] names it, that refuses the vote. A lasting fault is
/// answered as [`PARENT_UNAVAILABLE`] is: only its name differs.
fn is_parent_unread(reason: &str) -> bool {
    matches!(
        reason,
        PARENT_UNAVAILABLE
            | PARENT_PROOF_WORKER_FAILED
            | PARENT_STORE_FAULT
            | PARENT_FAILS_CHECKS
            | PARENT_EXECUTION_LIMITED
    )
}

/// Why a turn is declined when no body of its selected parent is here.
pub const PARENT_NOT_HELD: &str = "parent body not held";

/// Why a turn is declined when a body is held under the selected parent's
/// digest and cannot be built on; the detail says why.
pub const PARENT_NOT_USABLE: &str = "parent body held but not usable";

/// Why a turn or vote waits while this member executes another parent
/// privately. The wait lasts as long as the view and refuses nothing.
pub const PARENT_BUSY: &str = "private execution of another parent running";

/// Why a turn or vote waits after this member's private execution of the
/// parent was stopped, by a stopping host or a discarded history: it says
/// nothing about the parent. Waits as on [`PARENT_BUSY`].
pub const EXECUTION_STOPPED: &str = "private execution of the parent stopped";

/// Why a vote waits while this member still executes the parent, or a frame
/// below it, canonically: once that ends the parent is readable. So does one
/// whose private execution of the parent, or of a seal's checkpoint, got no
/// answer on a proof.
/// Waits as on [`PARENT_BUSY`]; a leader's turn keeps its counted wait.
pub const PARENT_EXECUTING: &str = "parent executing here";

/// Whether a vote whose parent read failed for `reason` waits as long as the
/// view: the failure says nothing about the parent.
fn vote_waits(reason: &str) -> bool {
    matches!(reason, PARENT_BUSY | EXECUTION_STOPPED | PARENT_EXECUTING)
}

/// Why a turn or vote waits before a seal is repeated
/// ([`HandoffProposer::with_reseal_wait`]).
pub const FRAMES_NOT_CARRIED: &str = "repeated seal waits for frames GLOBAL has not executed";

/// Why a private execution that failed with `error` is to be waited for;
/// `None`: the failure is about the parent.
pub fn execution_wait(error: &QuilError) -> Option<&'static str> {
    match error {
        QuilError::PrivateExecutionBusy(_) => Some(PARENT_BUSY),
        QuilError::StorageWorkStopped(_) => Some(EXECUTION_STOPPED),
        _ => None,
    }
}

/// The reason a read failed with `error`: an [`execution_wait`],
/// [`PARENT_EXECUTING`], or `otherwise`.
fn unread(error: &QuilError, otherwise: &'static str) -> &'static str {
    if error.is_parent_executing() {
        return PARENT_EXECUTING;
    }
    execution_wait(error).unwrap_or(otherwise)
}

/// A vote's complete check.
enum Checked {
    Known(bool),
    /// The selected parent could not be read ([`is_parent_unread`], noted),
    /// which a GLOBAL state sync may clear.
    ParentUnread(&'static str),
    /// Not decidable yet; asked again after the deferral.
    Deferred(Deferral),
}

/// How often a vote whose parent read a GLOBAL state sync withholds is
/// checked again; the adapter's `VERIFY_PATIENCE` bounds the wait.
pub const GLOBAL_SYNC_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

/// Views whose votes are tracked waiting at once; past it the oldest is
/// forgotten (its end goes uncounted).
const SYNC_WAIT_VIEWS: usize = 8;

/// Shortest interval between two summary lines of the votes that waited for
/// a GLOBAL state sync.
const SYNC_WAIT_SUMMARY: std::time::Duration = std::time::Duration::from_secs(600);

impl HandoffProposer {
    pub fn new(
        inner: Arc<dyn GlobalProposer>,
        session: Session,
        read_parent: ParentReader,
    ) -> Result<Self> {
        let session_id = session.id()?;
        Ok(Self {
            inner,
            session,
            session_id,
            read_parent,
            read_private_parent: None,
            read_private_checkpoint: None,
            parent_waits: std::sync::Mutex::new((0, 0)),
            waited_view: std::sync::Mutex::new(None),
            liveness: None,
            seal_parents: None,
            checkpoint_votes: None,
            closing_probe: None,
            behind: None,
            reseal_wait: None,
            sync_waits: Default::default(),
        })
    }

    /// Give a turn up at once, not after `PARENT_WAITS`, when the parent
    /// read fails while `probe` names why this member is behind for longer
    /// than the waits last. A regular node's committed GLOBAL view is
    /// withheld while a state sync installs: 11-27 s every 5 min, and about
    /// a minute after a restart (2026-11-05), so its waits ended in a
    /// nullify anyway, 3 s later. Its nullify now lets the next leader
    /// propose at once; it proposes again at its first turn after the probe
    /// clears. A member whose read succeeds, or that is not behind, is
    /// unchanged.
    ///
    /// A vote, unlike a turn, holds up no one: one whose parent read fails
    /// while the probe names a GLOBAL state sync waits for it to install
    /// ([`GLOBAL_SYNC_WAIT`], within the adapter's patience), then is checked
    /// in full. Refused at once, it cost this member the view's certificate
    /// signatures: a few views per sync on every worker of a regular node
    /// (mainnet, 2026-11-06).
    pub fn with_behind_probe(mut self, probe: Option<BehindProbe>) -> Self {
        self.behind = probe;
        self
    }

    /// Report each verified seal's agreement with this member's own state
    /// roots. At a session base no data frame is proposed, so a member whose
    /// committed state differs from everyone else's (a partial or stale
    /// download) only ever sees seals it refuses; this is how it learns that
    /// no one shares its roots, and re-installs its shard's data (a live
    /// shard: 34 members, about 20 on one root, each dissenter on its own).
    pub fn with_checkpoint_votes(mut self, votes: Option<CheckpointVotes>) -> Self {
        self.checkpoint_votes = votes;
        self
    }

    /// Name what a refused seal of this session lacked, and let it wait while
    /// this member's committed GLOBAL view is behind and a refresh can land
    /// (the probe says when: on a regular node, for its in-process workers).
    /// Such a node refreshes that view from an archive, so at an epoch
    /// boundary a leader whose view was fresher proposed seals its members
    /// refused, losing views until most of them had refreshed. Each later
    /// check is the complete verification, so waiting never accepts a seal
    /// that a current view refuses.
    pub fn with_closing_probe(mut self, probe: Option<ClosingProbe>) -> Self {
        self.closing_probe = probe;
        self
    }

    /// The wait for a seal of this session whose closing request the
    /// committed GLOBAL view does not hold while a refresh is on its way.
    fn closing_wait(&self, context: ProposalContext, bytes: &[u8]) -> Option<std::time::Duration> {
        let probe = self.closing_probe.as_ref()?;
        Seal::decode(bytes)
            .ok()
            .filter(|seal| seal.session == self.session_id)?;
        let absence = probe();
        if !absence.refreshing {
            return None;
        }
        // Counted only if the view ends before the request arrives.
        self.note(
            Step::Verify,
            context,
            "seal while no closing request",
            absence.detail,
        );
        Some(CLOSING_REQUEST_WAIT)
    }

    /// `proposed` against this member's `local` checkpoint: agreement, or a
    /// difference in the state roots alone. Anything else says nothing about
    /// this member's state.
    fn vote_roots(&self, proposed: &Checkpoint, local: &Checkpoint) {
        let Some(vote) = self.checkpoint_votes.as_ref() else {
            return;
        };
        if same_but_roots(local, proposed) {
            vote(same_checkpoint(&self.session.filter, local, proposed));
        }
    }

    /// Let a seal extend a notarized seal of the same checkpoint (a re-seal).
    ///
    /// A seal ends its session: nothing may build data on it, so only a
    /// finalization of its own view makes it final. A member that nullified
    /// that view can no longer finalize it, and Simplex keeps selecting the
    /// notarized seal as the parent of every later view. When more members
    /// nullified it than the quorum can spare, every later view was nullified
    /// until GLOBAL fenced the session, discarding its certified history
    /// (a live shard: seal notarized by 16 of quorum 16, finalized by 12).
    ///
    /// A re-seal is an ordinary [`Seal`] of the same request, session and
    /// checkpoint, at its own view, whose parent is the notarized seal. Its
    /// `checkpoint.view` names that parent's view, so GLOBAL verifies its
    /// finalization exactly as any other (`verify_seal`: the certified parent
    /// view equals `checkpoint.view`; the frame and digest are the executed
    /// tip's). Above a seal at the session base (the genesis at view zero)
    /// GLOBAL accepts one only from its seal recovery frame
    /// (`verify_seal_with`); until then it waits, resubmitted, as a fenced
    /// session would. Voters accept one only above a seal whose request,
    /// session and checkpoint frame, digest, roots and history equal their own
    /// authorized tip's, so every finalized chain still ends at that frame.
    ///
    /// `blocks` holds the seal bodies this member built or voted for (kept
    /// across restarts); `tip` reads the authorized checkpoint at the local
    /// materialized tip, ignoring the selected parent.
    pub fn with_seal_parents(mut self, blocks: BlockStore, tip: ParentReader) -> Self {
        self.seal_parents = Some((blocks, tip));
        self
    }

    pub fn with_private_reader(mut self, reader: Option<ParentReader>) -> Self {
        self.read_private_parent = reader;
        self
    }

    /// Authorize a re-seal above the committed tip through private execution
    /// of its underlying data. Exact checkpoint and closing-request equality
    /// is still required; this never repairs a same-height disagreement.
    pub fn with_private_checkpoint_reader(mut self, reader: Option<CheckpointReader>) -> Self {
        self.read_private_checkpoint = reader;
        self
    }

    /// Keep a repeated seal back, as leader and as voter, while `wait` names a
    /// frame with requests above GLOBAL's executed tip. A first seal never
    /// waits. Each turn and vote waits within the adapter's patience, so the
    /// views go on: a member whose patience ran out nullifies the view, as for
    /// any proposal it could not check.
    pub fn with_reseal_wait(mut self, wait: Option<ResealWait>) -> Self {
        self.reseal_wait = wait;
        self
    }

    /// The deferral of `step` while `seal`, which repeats `parent`, waits.
    fn reseal_deferred(
        &self,
        step: Step,
        context: ProposalContext,
        parent: &Seal,
        seal: &Seal,
    ) -> Option<Deferral> {
        let wait = self.reseal_wait.as_ref()?;
        let named = parent.checkpoint.view;
        let left = wait.pending(self.session_id, context, named, &seal.checkpoint)?;
        self.note(
            step,
            context,
            FRAMES_NOT_CARRIED,
            if left.is_unread() {
                format!(
                    "the frames up to checkpoint frame {} cannot be read for now",
                    seal.checkpoint.frame,
                )
            } else {
                format!(
                    "frame {} with requests, GLOBAL executed through {}, checkpoint frame {}, \
                     GLOBAL frame {} of {}",
                    left.requested, left.executed, seal.checkpoint.frame, left.global, left.expires,
                )
            },
        );
        Some(RESEAL_WAIT_POLL.into())
    }

    /// Note in `liveness` why this member declines a turn or refuses a vote.
    pub fn with_liveness(mut self, liveness: Option<Arc<Liveness>>) -> Self {
        self.liveness = liveness;
        self
    }

    fn note(&self, step: Step, context: ProposalContext, reason: &'static str, detail: String) {
        if let Some(liveness) = self.liveness.as_ref() {
            liveness.note(step, context.view, reason, detail);
        }
    }

    /// The committed parent, else, when allowed, a private execution of it;
    /// and whether it is the committed one.
    fn parent_or_private(
        &self,
        context: ProposalContext,
        private: bool,
    ) -> std::result::Result<(AuthorizedParent, bool), Unauthorized> {
        match self.checked_parent(context, &self.read_parent) {
            Ok(parent) => Ok((parent, true)),
            Err((reason, committed)) => {
                let Some(reader) = self.read_private_parent.as_ref().filter(|_| private) else {
                    return Err((reason, committed));
                };
                self.checked_parent(context, reader)
                    .map(|parent| (parent, false))
                    .map_err(|(reason, private)| {
                        (reason, format!("{committed}; unfinalized: {private}"))
                    })
            }
        }
    }

    fn checked_parent(
        &self,
        context: ProposalContext,
        reader: &ParentReader,
    ) -> std::result::Result<AuthorizedParent, Unauthorized> {
        if context.epoch != self.session.generation {
            return Err((
                "epoch is not the session's generation",
                format!(
                    "epoch {}, generation {}",
                    context.epoch, self.session.generation
                ),
            ));
        }
        if context.view <= context.parent_view {
            return Err((
                "view not above its parent's",
                format!("view {}, parent view {}", context.view, context.parent_view),
            ));
        }
        let parent =
            (reader)(context).map_err(|error| (parent_unread(&error), error.to_string()))?;
        let checkpoint = &parent.checkpoint;
        let differs = |what: &str| {
            (
                "parent differs from the authorized checkpoint",
                format!(
                    "{what}: checkpoint frame {} view {} {}, selected view {} {}",
                    checkpoint.frame,
                    checkpoint.view,
                    short(&checkpoint.digest),
                    context.parent_view,
                    short(&context.parent.0),
                ),
            )
        };
        if checkpoint.view != context.parent_view || checkpoint.digest != context.parent.0 {
            return Err(differs("selection"));
        }
        if checkpoint.frame < self.session.base_frame {
            return Err(differs("below the session base"));
        }
        if checkpoint.frame == self.session.base_frame {
            // Generation zero's base is the registered legacy tip: a certified
            // frame at its own view, not a virtual genesis at view zero.
            let virtual_genesis = self.session.generation != 0;
            if (virtual_genesis && checkpoint.view != 0)
                || checkpoint.digest != self.session.genesis
            {
                return Err(differs("not the session genesis"));
            }
        } else if checkpoint.view == 0 {
            return Err(differs("view zero above the base"));
        }
        Ok(parent)
    }

    /// The selected parent, when it is a seal body this member holds.
    fn selected_seal(&self, context: ProposalContext) -> Option<Seal> {
        let (blocks, _) = self.seal_parents.as_ref()?;
        let bytes = blocks.get(&context.parent)?;
        if !Seal::is_encoding(&bytes) {
            return None;
        }
        // The digest names these exact bytes: the notarized block at the view.
        Seal::decode(&bytes)
            .ok()
            .filter(|seal| seal.digest() == context.parent.0)
    }

    /// The selected parent, when it is the seal of this member's own tip
    /// that it did not build or vote for (so holds no body of): the same
    /// request, session and checkpoint at the parent's view. Recognised by
    /// its digest alone, which the parent's notarization certifies, in
    /// whichever form its leader read an empty phase. A re-seal of a re-seal
    /// still needs that parent's body.
    fn recognised_seal(&self, context: ProposalContext) -> Option<Seal> {
        let (_, read_tip) = self.seal_parents.as_ref()?;
        let tip = read_tip(context).ok()?;
        let mut seal = Seal {
            request: tip.closing_request?,
            session: self.session_id,
            view: context.parent_view,
            checkpoint: tip.checkpoint,
        };
        root_forms(&self.session.filter, &seal.checkpoint.state_roots)
            .into_iter()
            .any(|form| {
                seal.checkpoint.state_roots = form;
                seal.digest() == context.parent.0
            })
            .then_some(seal)
    }

    /// Note that `step` waits for a private execution, and wait. A turn's
    /// wait is not counted toward [`PARENT_WAITS`].
    fn wait_busy(
        &self,
        step: Step,
        context: ProposalContext,
        reason: &'static str,
        detail: String,
    ) -> Deferral {
        self.note(step, context, reason, detail.clone());
        Deferral::busy(detail)
    }

    fn propose_reseal(
        &self,
        context: ProposalContext,
        parent: &Seal,
    ) -> std::result::Result<Option<(Digest, Vec<u8>)>, Deferral> {
        match self.reseal(context, parent, false) {
            Ok(seal) => {
                if let Some(deferral) = self.reseal_deferred(Step::Propose, context, parent, &seal)
                {
                    return Err(deferral);
                }
                *self.parent_waits.lock().unwrap() = (context.view, 0);
                Ok(Some((digest_from_identity(seal.digest()), seal.encode())))
            }
            Err((reason @ (PARENT_BUSY | EXECUTION_STOPPED), detail)) => {
                Err(self.wait_busy(Step::Propose, context, reason, detail))
            }
            Err((reason, detail)) => {
                self.decline(context, reason, detail);
                Ok(None)
            }
        }
    }

    /// Above a seal only its re-seal: nothing else continues a closed session.
    /// A tip that cannot be read may wait for a GLOBAL state sync, as any
    /// parent does ([`Self::with_behind_probe`]).
    fn verify_reseal(
        &self,
        context: ProposalContext,
        parent: &Seal,
        digest: Digest,
        bytes: &[u8],
    ) -> Checked {
        let expected = match self.reseal(context, parent, true) {
            Ok(seal) => seal,
            Err((reason, detail)) if vote_waits(reason) => {
                return Checked::Deferred(self.wait_busy(Step::Verify, context, reason, detail));
            }
            Err((reason, detail)) => {
                self.note(Step::Verify, context, reason, detail);
                return if is_parent_unread(reason) {
                    Checked::ParentUnread(reason)
                } else {
                    Checked::Known(false)
                };
            }
        };
        if !Seal::is_encoding(bytes) {
            self.note(
                Step::Verify,
                context,
                "data frame above a terminal seal",
                String::new(),
            );
            return Checked::Known(false);
        }
        let decoded = Seal::decode(bytes).ok();
        let valid = decoded.as_ref() == Some(&expected) && expected.digest() == digest.0;
        // Only a seal this member would accept is worth a wait.
        if valid {
            if let Some(deferral) = self.reseal_deferred(Step::Verify, context, parent, &expected) {
                return Checked::Deferred(deferral);
            }
        }
        if let Some(seal) = decoded
            .as_ref()
            .filter(|seal| seal.request == expected.request && seal.session == expected.session)
        {
            self.vote_roots(&seal.checkpoint, &expected.checkpoint);
        }
        if !valid {
            self.note(
                Step::Verify,
                context,
                "re-seal differs from the local checkpoint",
                format!(
                    "local frame {}, parent view {}",
                    expected.checkpoint.frame, expected.checkpoint.view,
                ),
            );
        }
        Checked::Known(valid)
    }

    /// The re-seal extending `parent`, a seal selected as the parent
    /// ([`Self::with_seal_parents`]): the same request, session and
    /// checkpoint, in the parent's own bytes, at this view, with
    /// `checkpoint.view` naming the parent's.
    /// When `voting`, a parent seal differing from the tip in its state roots
    /// alone counts as a disagreement ([`Self::with_checkpoint_votes`]).
    fn reseal(
        &self,
        context: ProposalContext,
        parent: &Seal,
        voting: bool,
    ) -> std::result::Result<Seal, Unauthorized> {
        let refused = |what: &str| {
            (
                "seal parent differs from the authorized checkpoint",
                format!(
                    "{what}: seal parent view {} frame {} {}",
                    parent.view,
                    parent.checkpoint.frame,
                    short(&parent.checkpoint.digest),
                ),
            )
        };
        if context.epoch != self.session.generation {
            return Err((
                "epoch is not the session's generation",
                format!(
                    "epoch {}, generation {}",
                    context.epoch, self.session.generation
                ),
            ));
        }
        if context.view <= context.parent_view {
            return Err((
                "view not above its parent's",
                format!("view {}, parent view {}", context.view, context.parent_view),
            ));
        }
        if parent.session != self.session_id || parent.view != context.parent_view {
            return Err(refused("another session or view"));
        }
        let Some((_, read_tip)) = self.seal_parents.as_ref() else {
            return Err(("selected parent is a terminal seal", String::new()));
        };
        let mut tip =
            read_tip(context).map_err(|error| (parent_unread(&error), error.to_string()))?;
        // A seal can be built above privately executed data that is notarized
        // but not finalized. Requiring that data to materialize before its
        // seal can finalize leaves every later view unable to extend it.
        // Reconstruct only a checkpoint above our tip; mismatching state at
        // the same height must continue to fail closed.
        if parent.checkpoint.frame > tip.checkpoint.frame {
            if let Some(read) = &self.read_private_checkpoint {
                tip = read(context, &parent.checkpoint).map_err(|error| {
                    let otherwise = match error {
                        QuilError::ProofWorkerFailed(_) => CHECKPOINT_PROOF_WORKER_FAILED,
                        _ => "seal checkpoint unavailable",
                    };
                    (unread(&error, otherwise), error.to_string())
                })?;
            }
        }
        let Some(request) = tip.closing_request else {
            return Err(("seal parent while no closing request", String::new()));
        };
        if parent.request != request {
            return Err(refused("another request"));
        }
        let checkpoint = &tip.checkpoint;
        // The seal's view apart: a re-seal's names its own parent's.
        let sealed = Checkpoint {
            view: checkpoint.view,
            ..parent.checkpoint.clone()
        };
        if !same_checkpoint(&self.session.filter, checkpoint, &sealed) {
            if voting {
                self.vote_roots(&sealed, checkpoint);
            }
            // The local frame tells a member behind the checkpoint from one
            // whose state differs at it.
            return Err(refused(&format!(
                "checkpoint (local frame {} {})",
                checkpoint.frame,
                short(&checkpoint.digest)
            )));
        }
        // A seal at the base names the genesis at view zero; its re-seal names
        // the genesis at the seal's view, which GLOBAL accepts only from its
        // seal recovery frame (`Seal::validate_with`). Generation zero never
        // seals at its base (a certified legacy frame).
        if checkpoint.frame <= self.session.base_frame && self.session.generation == 0 {
            return Err((
                "a seal at the session base cannot be re-sealed",
                String::new(),
            ));
        }
        Ok(Seal {
            request,
            session: self.session_id,
            view: context.view,
            checkpoint: Checkpoint {
                view: context.parent_view,
                ..sealed
            },
        })
    }

    /// `reason` for a declined turn: an unreadable parent told apart by
    /// whether its body is here. A session's genesis has no body.
    fn turn_reason(&self, context: ProposalContext, reason: &'static str) -> &'static str {
        let Some((blocks, _)) = self
            .seal_parents
            .as_ref()
            .filter(|_| is_parent_unread(reason) && context.parent.0 != self.session.genesis)
        else {
            return reason;
        };
        if blocks.get(&context.parent).is_some() {
            PARENT_NOT_USABLE
        } else {
            PARENT_NOT_HELD
        }
    }

    /// Note why a turn was declined, and count the wait for its parent.
    fn decline(&self, context: ProposalContext, reason: &'static str, detail: String) {
        self.note(Step::Propose, context, reason, detail);
        let mut waits = self.parent_waits.lock().unwrap();
        *waits = if waits.0 == context.view {
            (context.view, waits.1 + 1)
        } else {
            (context.view, 1)
        };
    }

    /// The wait for a vote whose parent read failed for `reason`, while the
    /// probe names a GLOBAL state sync installing
    /// ([`Self::with_behind_probe`]); `None` refuses the vote at once, as
    /// before.
    fn sync_wait(
        &self,
        context: ProposalContext,
        reason: &'static str,
    ) -> Option<std::time::Duration> {
        let why = self.behind.as_ref().and_then(|probe| probe())?;
        let now = std::time::Instant::now();
        let began = {
            let mut waits = self.sync_waits.lock().unwrap_or_else(|e| e.into_inner());
            match waits.waiting.iter().find(|(view, _)| *view == context.view) {
                Some((_, began)) => *began,
                None => {
                    if waits.waiting.len() >= SYNC_WAIT_VIEWS {
                        waits.waiting.remove(0);
                    }
                    waits.waiting.push((context.view, now));
                    now
                }
            }
        };
        // Counted under the noted reason if the vote's patience runs out
        // first. A lasting fault keeps its own: the sync does not clear it.
        if reason != PARENT_UNAVAILABLE {
            return Some(GLOBAL_SYNC_WAIT);
        }
        self.note(
            Step::Verify,
            context,
            PARENT_UNAVAILABLE,
            format!(
                "{why}; the vote waited {} ms for it",
                now.duration_since(began).as_millis()
            ),
        );
        Some(GLOBAL_SYNC_WAIT)
    }

    /// The vote for `context` stopped waiting for a GLOBAL state sync:
    /// checked in full, or refused when its patience ran out (`gave_up`).
    /// Summarized in one line at most every [`SYNC_WAIT_SUMMARY`].
    fn sync_wait_ended(&self, context: ProposalContext, gave_up: bool) {
        let mut waits = self.sync_waits.lock().unwrap_or_else(|e| e.into_inner());
        let Some(index) = waits
            .waiting
            .iter()
            .position(|(view, _)| *view == context.view)
        else {
            return;
        };
        let (_, began) = waits.waiting.remove(index);
        let now = std::time::Instant::now();
        waits.longest = waits.longest.max(now.duration_since(began));
        if gave_up {
            waits.gave_up += 1;
        } else {
            waits.checked += 1;
        }
        if waits
            .summarized
            .is_some_and(|at| now.duration_since(at) < SYNC_WAIT_SUMMARY)
        {
            return;
        }
        let since = waits.summarized.replace(now);
        let filter: String = self
            .session
            .filter
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        tracing::info!(
            %filter,
            generation = self.session.generation,
            checked = waits.checked,
            gave_up = waits.gave_up,
            longest_ms = waits.longest.as_millis() as u64,
            since_secs = since.map(|at| now.duration_since(at).as_secs()),
            scope = "this worker",
            action = "an expected wait: a vote whose parent is withheld while this node's GLOBAL \
                      state sync installs is checked once it lands; gave_up counts votes the sync \
                      outlasted, refused as 'parent unavailable'",
            "votes waited for a GLOBAL state sync to install before checking their parent"
        );
        waits.checked = 0;
        waits.gave_up = 0;
        waits.longest = std::time::Duration::ZERO;
    }
}

impl GlobalProposer for HandoffProposer {
    // This implementation requires the full context. Fabricating epoch/parent
    // coordinates from the old convenience interface would bypass its purpose.
    fn propose(&self, _view: u64, _parent: Digest) -> Option<(Digest, Vec<u8>)> {
        None
    }

    fn verify(
        &self,
        _view: u64,
        _parent: Digest,
        _digest: Digest,
        _bytes: Option<Vec<u8>>,
    ) -> bool {
        false
    }

    fn propose_retry(&self) -> Option<std::time::Duration> {
        let (_, waits) = *self.parent_waits.lock().unwrap();
        match waits {
            0 => self.inner.propose_retry(),
            1..=PARENT_WAITS => Some(std::time::Duration::from_millis(250)),
            _ => None,
        }
    }

    fn proposal_pacing(&self, context: ProposalContext) -> Option<std::time::Duration> {
        self.inner.proposal_pacing(context)
    }

    fn propose_with_context(&self, context: ProposalContext) -> Option<(Digest, Vec<u8>)> {
        self.propose_or_defer(context).unwrap_or(None)
    }

    fn propose_or_defer(
        &self,
        context: ProposalContext,
    ) -> std::result::Result<Option<(Digest, Vec<u8>)>, Deferral> {
        if let Some(sealed) = self.selected_seal(context) {
            return self.propose_reseal(context, &sealed);
        }
        let waited = {
            let waits = self.parent_waits.lock().unwrap();
            let mut spent = self.waited_view.lock().unwrap();
            if waits.0 == context.view && waits.1 >= PARENT_WAITS {
                *spent = Some(context.view);
            }
            *spent == Some(context.view)
        };
        let (parent, committed) = match self.parent_or_private(context, waited) {
            Ok(parent) => parent,
            Err((reason, detail)) => {
                if let Some(sealed) = self.recognised_seal(context) {
                    return self.propose_reseal(context, &sealed);
                }
                // Before both the `behind` probe and the count of waits: this
                // member is about to be able to read the parent.
                if matches!(reason, PARENT_BUSY | EXECUTION_STOPPED) {
                    return Err(self.wait_busy(Step::Propose, context, reason, detail));
                }
                let reason = self.turn_reason(context, reason);
                if let Some(behind) = self.behind.as_ref().and_then(|probe| probe()) {
                    if let Some(liveness) = self.liveness.as_ref() {
                        liveness.note_behind(
                            context.view,
                            reason,
                            format!("{detail}; behind ({behind}): turn given up at once"),
                        );
                    }
                    *self.parent_waits.lock().unwrap() = (context.view, PARENT_WAITS + 1);
                    return Ok(None);
                }
                self.decline(context, reason, detail);
                return Ok(None);
            }
        };
        // From here a retry is the data proposer's to ask for.
        let spent = std::mem::replace(&mut *self.parent_waits.lock().unwrap(), (context.view, 0));
        if let Some(request) = parent.closing_request {
            // Seal only a checkpoint that finalized on its own (a committed
            // parent: one a finalized descendant made final is never the one
            // selected). A seal finalizes a notarized parent with no
            // certificate of its own, which no proof or drain carried to
            // GLOBAL, so GLOBAL refused the seal until it fenced the session
            // (eight sessions, 2026-10-15). Extend it with data instead: that
            // frame's finalization makes it final, and a later view seals
            // (decided 2026-10-16).
            if committed {
                let seal = Seal {
                    request,
                    session: self.session_id,
                    view: context.view,
                    checkpoint: parent.checkpoint,
                };
                return Ok(Some((digest_from_identity(seal.digest()), seal.encode())));
            }
            self.note(
                Step::Propose,
                context,
                "seal waits for a finalized checkpoint; proposing data",
                String::new(),
            );
        }
        let Some((digest, bytes)) = self.inner.propose_or_defer(context)? else {
            // The parent was read here and not there: one bound for both, or
            // each such answer would start this proposer's waits over.
            if self.inner.propose_retry().is_some() && self.inner.lacks_parent() {
                let spent = if spent.0 == context.view { spent.1 } else { 0 };
                *self.parent_waits.lock().unwrap() = (context.view, spent + 1);
            }
            return Ok(None);
        };
        // The data proposer cannot originate a seal outside the authorized path.
        if Seal::is_encoding(&bytes) {
            self.note(
                Step::Propose,
                context,
                "data proposer built a seal",
                String::new(),
            );
            return Ok(None);
        }
        Ok(Some((digest, bytes)))
    }

    fn still_deferred(&self, context: ProposalContext) -> bool {
        self.inner.still_deferred(context)
    }

    /// A data frame waits as the data proposer says (its GLOBAL anchor just
    /// ahead of this node); without this a member that receives the anchor
    /// moments after the leader refuses the proposal outright. A seal waits
    /// for its checkpoint to finalize here, and for a closing request this
    /// member's refreshing GLOBAL view does not hold yet; otherwise it is
    /// checked at once.
    fn verify_delay(&self, context: ProposalContext, bytes: &[u8]) -> Option<std::time::Duration> {
        if Seal::is_encoding(bytes) {
            if self.selected_seal(context).is_some() {
                return None;
            }
            return match self.checked_parent(context, &self.read_parent) {
                // A seal's checkpoint must have finalized here first (see
                // `propose_with_context`); it does moments after the view opens.
                Err(_) => self
                    .recognised_seal(context)
                    .is_none()
                    .then_some(std::time::Duration::from_millis(250)),
                Ok(parent) if parent.closing_request.is_none() => self.closing_wait(context, bytes),
                Ok(_) => None,
            };
        }
        self.inner.verify_delay(context, bytes)
    }

    fn verify_patience_ran_out(&self, context: ProposalContext, waited: std::time::Duration) {
        self.sync_wait_ended(context, true);
        self.inner.verify_patience_ran_out(context, waited)
    }

    /// [`Self::verify_with_context`], waiting while a GLOBAL state sync
    /// withholds the parent read ([`Self::with_behind_probe`]), while this
    /// member executes, and while the data proposer asks to.
    fn verify_or_defer(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> std::result::Result<bool, Deferral> {
        if let Some(delay) = bytes
            .as_deref()
            .and_then(|bytes| self.verify_delay(context, bytes))
        {
            return Err(delay.into());
        }
        let verdict = match self.check(context, digest, bytes) {
            Checked::Known(verdict) => verdict,
            Checked::Deferred(deferral) => return Err(deferral),
            Checked::ParentUnread(reason) => {
                if let Some(delay) = self.sync_wait(context, reason) {
                    return Err(delay.into());
                }
                false
            }
        };
        self.sync_wait_ended(context, false);
        Ok(verdict)
    }

    fn verify_with_context(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> bool {
        matches!(self.check(context, digest, bytes), Checked::Known(true))
    }
}

impl HandoffProposer {
    fn check(&self, context: ProposalContext, digest: Digest, bytes: Option<Vec<u8>>) -> Checked {
        let Some(bytes) = bytes else {
            tracing::debug!(view = context.view, parent_view = context.parent_view,
                session = %digest_from_identity(self.session_id), "handoff verify: proposal bytes unavailable");
            self.note(Step::Verify, context, BLOCK_NOT_DELIVERED, String::new());
            return Checked::Known(false);
        };
        if let Some(sealed) = self.selected_seal(context) {
            return self.verify_reseal(context, &sealed, digest, &bytes);
        }
        let (parent, committed) = match self.parent_or_private(context, true) {
            Ok(parent) => parent,
            Err((reason, detail)) => {
                if let Some(sealed) = self.recognised_seal(context) {
                    return self.verify_reseal(context, &sealed, digest, &bytes);
                }
                if vote_waits(reason) {
                    return Checked::Deferred(self.wait_busy(
                        Step::Verify,
                        context,
                        reason,
                        detail,
                    ));
                }
                self.note(Step::Verify, context, reason, detail);
                return if is_parent_unread(reason) {
                    Checked::ParentUnread(reason)
                } else {
                    Checked::Known(false)
                };
            }
        };
        if Seal::is_encoding(&bytes) {
            let Some(request) = parent.closing_request else {
                // Only a seal of this session asks this member's view, which
                // may request a refresh of it.
                let ours = Seal::decode(&bytes).is_ok_and(|seal| seal.session == self.session_id);
                let detail = self
                    .closing_probe
                    .as_ref()
                    .filter(|_| ours)
                    .map(|probe| probe().detail)
                    .unwrap_or_default();
                self.note(
                    Step::Verify,
                    context,
                    "seal while no closing request",
                    detail,
                );
                return Checked::Known(false);
            };
            let Ok(seal) = Seal::decode(&bytes) else {
                self.note(Step::Verify, context, "undecodable seal", String::new());
                return Checked::Known(false);
            };
            if seal.request == request && seal.session == self.session_id {
                self.vote_roots(&seal.checkpoint, &parent.checkpoint);
            }
            let valid = seal.request == request
                && seal.session == self.session_id
                && seal.view == context.view
                && same_checkpoint(&self.session.filter, &parent.checkpoint, &seal.checkpoint)
                && seal.digest() == digest.0;
            if !valid {
                let roots_match = holds_shard_roots(
                    &self.session.filter,
                    &parent.checkpoint.state_roots,
                    &seal.checkpoint.state_roots,
                );
                tracing::debug!(view = context.view, parent_view = context.parent_view,
                    session = %digest_from_identity(self.session_id),
                    request_matches = (seal.request == request),
                    session_matches = (seal.session == self.session_id),
                    view_matches = (seal.view == context.view),
                    digest_matches = (seal.digest() == digest.0),
                    proposed_frame = seal.checkpoint.frame, local_frame = parent.checkpoint.frame,
                    proposed_parent_view = seal.checkpoint.view, local_parent_view = parent.checkpoint.view,
                    parent_digest_matches = (seal.checkpoint.digest == parent.checkpoint.digest),
                    state_roots_match = roots_match,
                    proposed_history = %digest_from_identity(seal.checkpoint.history_root),
                    local_history = %digest_from_identity(parent.checkpoint.history_root),
                    "handoff verify: seal differs from the authorized local checkpoint");
                self.note(
                    Step::Verify,
                    context,
                    "seal differs from the local checkpoint",
                    format!(
                        "proposed frame {} view {}, local frame {} view {}, state roots match {}",
                        seal.checkpoint.frame,
                        seal.checkpoint.view,
                        parent.checkpoint.frame,
                        parent.checkpoint.view,
                        roots_match,
                    ),
                );
            }
            // A seal of a checkpoint that has not finalized here would finalize
            // it with no certificate of its own (see `propose_with_context`).
            if valid && !committed {
                self.note(
                    Step::Verify,
                    context,
                    "seal of a checkpoint not finalized",
                    format!(
                        "checkpoint frame {} view {}",
                        parent.checkpoint.frame, parent.checkpoint.view,
                    ),
                );
                return Checked::Known(false);
            }
            return Checked::Known(valid);
        }
        match self.inner.verify_or_defer(context, digest, Some(bytes)) {
            Ok(verdict) => Checked::Known(verdict),
            Err(deferral) => Checked::Deferred(deferral),
        }
    }
}
