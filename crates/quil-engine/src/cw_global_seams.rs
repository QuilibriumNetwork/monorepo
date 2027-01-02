//! Real-state implementations of the commonware-simplex consensus seams for
//! GLOBAL consensus. These bridge `quil-cw-consensus`'s three narrow seam
//! traits to Quilibrium's existing global-chain machinery:
//!
//! - [`GlobalSeamProposer`] (`GlobalProposer`) — `propose` builds the next frame
//! via `LeaderProvider::prove_next_state`; `verify` runs `GlobalFrameVerifier`.
//! - [`GlobalSeamSink`] (`FrameSink`) — ships frame bytes to the committee over
//! the CW `:8340` transport on the dedicated block channel (channel 3).
//! - [`GlobalSeamFinalizer`] (`FrameFinalizer`) — hands finalized frames to
//! execution (atomically via the finalization pipeline when wired), writes a
//! candidate on notarize.
//!
//! The simplex digest is the 32-byte global-frame identity
//! (`Poseidon(header.output)`), so `digest ↔ Identity` is a direct byte map.
//!
//! This module is self-contained and compiles against the real interfaces;
//! the node wires these seams into GLOBAL consensus.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use quil_cw_consensus::_utils::{Faults, N3f1};
use quil_cw_consensus::adapters::{
    digest_from_identity, digest_to_identity, Digest, FrameFinalizer, FrameSink, GlobalProposer,
    ProposalContext, Recipients,
};
use quil_cw_consensus::falcon_base::FalconPublicKey;

use quil_consensus::leader_provider::LeaderProvider;
use quil_consensus::models::State;
use quil_hypergraph::ApplicationState;
use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader};
use quil_types::store::{ClockStore, Transaction};

use crate::consensus_types::GlobalState;
use crate::consensus_wire::{decode_global_frame, encode_global_frame};
use crate::cw_app_seams::timed_write;
use crate::frame_materializer::{DeclaredState, ForkTarget};
use crate::frame_validator::GlobalFrameVerifier;
use crate::global_frame_size::GlobalFrameForm;

/// No-op transaction for the non-batched clock-store writes on the consensus
/// path (mirrors the local `NoTxn` in `archive_sync.rs`).
pub(crate) struct NoopTxn;
impl Transaction for NoopTxn {
    fn get(&self, _: &[u8]) -> quil_types::error::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn set(&self, _: &[u8], _: &[u8]) -> quil_types::error::Result<()> {
        Ok(())
    }
    fn commit(self: Box<Self>) -> quil_types::error::Result<()> {
        Ok(())
    }
    fn delete(&self, _: &[u8]) -> quil_types::error::Result<()> {
        Ok(())
    }
    fn abort(self: Box<Self>) -> quil_types::error::Result<()> {
        Ok(())
    }
    fn new_iter(
        &self,
        _: &[u8],
        _: &[u8],
    ) -> quil_types::error::Result<Box<dyn quil_types::store::Iterator>> {
        Err(quil_types::error::QuilError::NotFound("noop".into()))
    }
    fn delete_range(&self, _: &[u8], _: &[u8]) -> quil_types::error::Result<()> {
        Ok(())
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Rebuild a `GlobalFrame` from a produced/finalized `State<GlobalState>`.
/// Mirrors the finalized-frame rebuild at `archive_sync.rs:1932`.
pub(crate) fn global_frame_from_state(state: &State<GlobalState>) -> GlobalFrame {
    let app = &state.state;
    let header = GlobalFrameHeader {
        frame_number: app.frame_number,
        rank: app.rank,
        timestamp: app.timestamp,
        difficulty: app.difficulty,
        output: app.output.clone(),
        parent_selector: app.parent_selector.clone(),
        prover: app.prover.clone(),
        prover_tree_commitment: app.prover_tree_commitment.clone(),
        global_commitments: app.global_commitments.clone(),
        prover_tree_aux_roots: app.prover_tree_aux_roots.clone(),
        world_state_size: app.world_state_size,
        requests_root: app.requests_root.clone(),
        ..Default::default()
    };
    GlobalFrame {
        header: Some(header),
        requests: app.messages.clone(),
    }
}

/// Frame identity (`Poseidon(output)[..32]`) as the consensus digest.
fn frame_digest(header: &GlobalFrameHeader) -> Option<Digest> {
    let id = quil_crypto::poseidon::hash_bytes_to_32(&header.output).ok()?;
    Some(digest_from_identity(id))
}

/// Whether `bytes` are a GLOBAL frame that `digest` names, at `view` when
/// given, with a header proof `verifier` accepts and the requests its header
/// commits: what a voter checks of a body before it executes it. The digest
/// covers only the header's output, so a member can deliver under it a body
/// with another frame number, parent or roots; the header proof binds those.
fn global_body_authenticates(
    verifier: &GlobalFrameVerifier,
    view: Option<u64>,
    digest: &Digest,
    bytes: &[u8],
) -> bool {
    let Ok(frame) = decode_global_frame(bytes) else {
        return false;
    };
    let Some(header) = frame.header.as_ref() else {
        return false;
    };
    view.is_none_or(|view| header.rank == view)
        && frame_digest(header) == Some(*digest)
        && verifier.verify_global_requests_root(header, &frame.requests)
        && verifier.validate(&frame).unwrap_or(false)
}

// ---------------------------------------------------------------------------
// GlobalProposer
// ---------------------------------------------------------------------------

/// Builds/validates global frames via the existing leader-provider + verifier.
pub struct GlobalSeamProposer {
    leader_provider: Arc<dyn LeaderProvider<GlobalState>>,
    verifier: Arc<GlobalFrameVerifier>,
    filter: Vec<u8>,
    /// digest → frame_number, so `propose` can resolve the parent frame number
    /// from the simplex parent digest (simplex only carries the digest).
    block_meta: Arc<Mutex<HashMap<Digest, u64>>>,
    /// Resolve a parent omitted from the in-memory map after restart. A clock
    /// head is usable only when its identity matches Simplex's selected parent.
    clock_store: Arc<dyn ClockStore>,
    /// A selected parent may arrive from a peer after journal replay. Only
    /// consensus selection authorizes moving such a body into durable recovery.
    block_store: Option<BlockStore>,
    selected_execution: Option<Arc<crate::frame_materializer::GlobalParentExecutor>>,
    /// Invoked when `verify` nullifies a proposal on a prover-tree FORK, and for
    /// one whose parent state is this node's. Wired to the frame materializer's
    /// `note_declared_state` so a fork detected at
    /// VOTE time — during the resulting halt, when nothing finalizes/materializes
    /// — still reaches the archive prover-tree reconcile, which targets the
    /// declared root once the halt has lasted (`FORK_TARGET_AGE`). Without it,
    /// the vote-time check halts on the fork but the reconcile never hears
    /// about it → permanent stall. Invoked as well with the state of the last
    /// published frame when this archive's prover tree is partly pulled, which
    /// that pull then repairs the tree to ([`Self::pin_repair`]): a state that
    /// only proposals declare is passed on then once more leaders declared it
    /// than can be faulty ([`Self::declared_by_an_honest_leader`]). `None` in
    /// tests / non-archive nodes.
    on_prover_fork: Option<Arc<dyn Fn(DeclaredState) + Send + Sync>>,
    /// The parent state each leader declared last. Its keys are committee
    /// members, so it holds at most one entry per member.
    declared_states: Mutex<HashMap<[u8; 32], ForkTarget>>,
    /// Proposals declaring a parent state other than this node's own
    /// execution of it ([`Self::note_own_parent_state`]).
    own_state_differs: Mutex<crate::bounded_warn::WarnLimiter<()>>,
    /// The view this node is letting a finalized parent publish in, and since
    /// when ([`Self::yield_to_publication`]), and how long it may.
    publication_wait: Mutex<Option<(u64, std::time::Instant)>>,
    publication_priority: std::time::Duration,
    /// Why this node's votes on recent views waited ([`Self::defer_vote`]).
    vote_waits: Mutex<std::collections::BTreeMap<u64, VoteWait>>,
    /// The proposal that passed every check but its confidential ones, while
    /// its vote waits for those ([`Self::confidential_wait`]).
    passed: Mutex<Option<PassedProposal>>,
    /// How often a proposal's body went through its full checks.
    #[cfg(test)]
    full_checks: std::sync::atomic::AtomicU64,
    /// Vote without asking for a verdict, as members did before this rule.
    #[cfg(test)]
    votes_unchecked: std::sync::atomic::AtomicBool,
    /// Proposal retries that found an execution source in use
    /// ([`Self::note_proposal_prepare`]).
    proposal_busy: Mutex<ProposalBusy>,
    /// This archive's wait for its finalized frames to publish
    /// ([`Self::await_sequenced_publication`]).
    sequenced_wait: Mutex<SequencedWait>,
    /// The latest view's wait for its parent to become final
    /// ([`Self::await_finality`]).
    finality_wait: Mutex<FinalityWait>,
    /// This archive's proposals in a row that left readers out.
    held_run: Mutex<HeldRun>,
    /// This node's votes and their waits per interval.
    votes: Mutex<crate::vote_tally::VoteTally>,
    /// The finalizer, which hands finalizations reported without their body
    /// to publication once the body arrives ([`Self::await_unheld_parent`]).
    finalizer: Option<Arc<GlobalSeamFinalizer>>,
    unheld_patience: std::time::Duration,
}

/// Longest a proposal or vote waits per view for this node to publish its
/// finalized parent rather than execute it privately, where executing it
/// privately gives the same state ([`GlobalSeamProposer::yield_to_publication`]).
/// An archive waits until publication instead
/// ([`GlobalSeamProposer::await_sequenced_publication`]).
const PUBLICATION_PRIORITY: std::time::Duration = std::time::Duration::from_secs(8);

/// How often an archive still waiting for its finalized frames to publish is
/// logged again.
const SEQUENCED_WAIT_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(120);

/// An archive's wait for its finalized GLOBAL frames to publish, as one
/// outage: its start, a repeat at most every [`SEQUENCED_WAIT_LOG_EVERY`] and
/// its end.
struct SequencedWait {
    outage: crate::outage::Outage,
    /// The published and highest finalized frame when last seen waiting.
    published: u64,
    finalized: u64,
    /// Whether it waited for a frame to publish, and for one to settle.
    publishing: bool,
    settling: bool,
    /// The view that waited last, since when, and the longest that one view
    /// waited.
    view: Option<(u64, std::time::Instant)>,
    longest: std::time::Duration,
}

impl SequencedWait {
    /// `view` waits at `now`, for the published frame to settle or for
    /// finalized frames to publish.
    fn waiting(&mut self, view: u64, settling: bool, now: std::time::Instant) {
        if !self.outage.is_active() {
            (self.publishing, self.settling) = (false, false);
            (self.view, self.longest) = (None, std::time::Duration::ZERO);
        }
        self.publishing |= !settling;
        self.settling |= settling;
        let since = match self.view {
            Some((waited, since)) if waited == view => since,
            _ => now,
        };
        self.view = Some((view, since));
        self.longest = self.longest.max(now.saturating_duration_since(since));
    }

    fn cause(&self) -> &'static str {
        match (self.publishing, self.settling) {
            (true, true) => "publication and settling",
            (false, true) => "settling",
            _ => "publication",
        }
    }
}

impl Default for SequencedWait {
    fn default() -> Self {
        Self {
            outage: crate::outage::Outage::begin_after_repeating(1, SEQUENCED_WAIT_LOG_EVERY),
            published: 0,
            finalized: 0,
            publishing: false,
            settling: false,
            view: None,
            longest: std::time::Duration::ZERO,
        }
    }
}

/// Longest a leader waits, once per view, for its parent to become final
/// before it proposes without the messages that read application state
/// ([`GlobalSeamProposer::await_finality`]). On devnets of four archives 94%
/// of 10,060 frames were published within 3 s of being proposed, and the time
/// from certificate to finality is a part of that. A tenth of the 30 s leader
/// timeout, so a parent that never becomes final costs no view.
pub(crate) const FINALITY_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// How often that wait looks again. Finality is noted on other threads, and
/// the adapter sleeps between calls without holding one.
const FINALITY_POLL: std::time::Duration = std::time::Duration::from_millis(250);

/// One view's wait for its parent to become final, counted in polls: the
/// adapter sleeps [`FINALITY_POLL`] after each on the host's clock.
#[derive(Default)]
struct FinalityWait {
    view: u64,
    polls: u32,
    /// No more polls in this view.
    over: bool,
}

/// This many proposals in a row that left readers out are logged as a run. On
/// mainnet no more than two frames in a row stood on an unfinalized parent
/// (1,540 frames, 2026-12-28).
const HELD_RUN_WARNS_AT: u64 = 3;

/// A run still going is logged again after this many more proposals.
const HELD_RUN_REPEATS_EVERY: u64 = 10;

/// Consecutive own proposals that left readers out.
#[derive(Default)]
struct HeldRun {
    proposals: u64,
    /// The longest run since this process started.
    longest: u64,
}

impl HeldRun {
    /// This archive proposed `frame` in `view` and left `held` readers out.
    /// Logs a run's start, bounded repeats and its end.
    fn proposed(&mut self, view: u64, frame: u64, held: usize) {
        if held == 0 {
            let proposals = std::mem::take(&mut self.proposals);
            if proposals >= HELD_RUN_WARNS_AT {
                tracing::info!(
                    view,
                    frame,
                    proposals,
                    longest_run = self.longest,
                    "GLOBAL leader's run of proposals without shard headers ended"
                );
            }
            return;
        }
        self.proposals += 1;
        self.longest = self.longest.max(self.proposals);
        let past = self.proposals.checked_sub(HELD_RUN_WARNS_AT);
        if past.is_some_and(|past| past % HELD_RUN_REPEATS_EVERY == 0) {
            tracing::warn!(
                view,
                frame,
                proposals = self.proposals,
                longest_run = self.longest,
                held_readers = held,
                finality_wait_s = FINALITY_WAIT.as_secs(),
                scope = "local or network",
                action = "check",
                check = "each of these proposals stood on a parent this archive had not published after finality_wait_s; other archives' leaders do not log this: check this archive's publication and settling lines and its load; most do: GLOBAL finalizes late, check the archives' votes and links",
                "GLOBAL leader keeps proposing without shard headers and other messages that read application state; they stay in the mempool, and a shard header expires there"
            );
        }
    }
}

/// How long a vote this node cannot check yet waits before it asks again.
const VOTE_DEFER: std::time::Duration = std::time::Duration::from_millis(200);

/// Recent views whose vote waits are remembered; an older view's vote was
/// decided long ago.
const VOTE_WAIT_VIEWS: u64 = 16;

/// The frame writes of GLOBAL consensus, as [`crate::bounded_warn`] reports
/// them.
const PROPOSAL_BODY: &str = "store of a GLOBAL proposal's body (this member abstains)";
const NOTARIZED_CANDIDATE: &str = "store of a notarized GLOBAL frame as a candidate";
const FINALIZED_CANDIDATE: &str = "store of a finalized GLOBAL frame as a candidate";
const FINALIZED_FRAME: &str = "store of a finalized GLOBAL frame";

/// How often a proposal that keeps finding a source in use is logged again.
/// A view's proposal retries each second for up to 20 s.
const PROPOSAL_BUSY_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// The votes declined for want of a proof verifier, as [`crate::bounded_warn`]
/// reports them.
const NO_VOTE_VERIFIER: &str = "GLOBAL vote declined: no confidential proof verifier";

/// A proposal's declared world size against this node's own record, as
/// [`crate::bounded_warn`] reports it.
const WORLD_SIZE_DIFFERS: &str =
    "GLOBAL proposal declares another world size than this node recorded at its parent";

/// What a vote waited for last in one view.
struct VoteWait {
    cause: String,
    /// What the operator checks if the vote is declined for it.
    check: &'static str,
    /// The view's first deferral on a source in use is logged; later ones
    /// are not.
    source_logged: bool,
    /// The wait was for an expected event that ends it, not an overrun.
    expected: bool,
}

/// A proposal whose body passed its checks in `view`, and what its vote waits
/// for. A deferred retry reads only where that stands; the checks run once
/// more before the yes.
struct PassedProposal {
    view: u64,
    digest: Digest,
    /// The frame that carries the operations, the proposal or an unfinalized
    /// ancestor, and its bundles.
    frame: u64,
    routed: crate::frame_materializer::RoutedBundles,
    /// The one operation of an ancestor that is waited for; `None` waits for
    /// all the frame carries.
    only: Option<[u8; 32]>,
}

/// What a vote on a frame does for the confidential operations it carries.
enum ConfidentialAnswer {
    /// Each has a verdict here, or there are none.
    Goes,
    /// One waits: the vote does too.
    Waits(std::time::Duration),
    /// This node can never have a verdict.
    Declines,
}

/// Why a vote is deferred.
enum Deferral<'a> {
    /// This node's own GLOBAL execution holds the lease or frame lock.
    OwnExecution,
    /// The finalized parent is publishing ([`GlobalSeamProposer::yield_to_publication`]).
    Publication,
    /// This archive's finalized frames wait to publish
    /// ([`GlobalSeamProposer::await_sequenced_publication`]), or, `settling`,
    /// for the published frame's headers to move their shards.
    SequencedPublication {
        parent: u64,
        published: u64,
        finalized: u64,
        settling: bool,
    },
    /// The parent descends from a finalization reported without its body
    /// ([`GlobalSeamProposer::await_unheld_parent`]).
    UnheldParent { finalized_view: u64 },
    /// The proposal carries a shard header whose application frame bodies
    /// this archive does not hold
    /// ([`crate::frame_materializer::GlobalParentExecutor::unheld_shard_body`]):
    /// the first such, what asking for its bodies did (`None`: not asked),
    /// and how many the proposal carries.
    ShardBody {
        address: &'a [u8],
        frame: u64,
        ask: Option<crate::leader_provider::ShardBodyAsk>,
        unheld: usize,
    },
    /// Frame `frame` carries confidential operation `operation`, on which
    /// this node has no verdict. `refused`: its state refuses the operation
    /// before its proof, so nothing checks it here.
    Confidential {
        frame: u64,
        leader: Option<[u8; 32]>,
        operation: [u8; 32],
        refused: bool,
        failures: u8,
    },
    /// The capture found a source in use ([`quil_execution::source_busy`]).
    BusySource {
        parent: u64,
        error: &'a quil_types::error::QuilError,
    },
}

impl Deferral<'_> {
    fn cause(&self) -> crate::vote_tally::Cause {
        use crate::vote_tally::Cause;
        match self {
            Self::OwnExecution => Cause::OwnExecution,
            Self::Publication => Cause::Publication,
            Self::SequencedPublication { settling: true, .. } => Cause::Settling,
            Self::SequencedPublication { .. } => Cause::SequencedPublication,
            Self::UnheldParent { .. } => Cause::UnheldParent,
            Self::ShardBody { .. } => Cause::ShardBody,
            Self::Confidential { .. } => Cause::Confidential,
            Self::BusySource { .. } => Cause::BusySource,
        }
    }
}

/// A proposal whose retries keep finding an execution source in use, as one
/// outage per view: its start, a repeat at most every
/// [`PROPOSAL_BUSY_LOG_EVERY`], and its end, instead of a warn per retry.
struct ProposalBusy {
    outage: crate::outage::Outage,
    view: u64,
    parent: u64,
    /// The latest busy retry, while the outage lasts.
    last: Option<std::time::Instant>,
}

impl Default for ProposalBusy {
    fn default() -> Self {
        Self {
            outage: crate::outage::Outage::begin_after_repeating(1, PROPOSAL_BUSY_LOG_EVERY),
            view: 0,
            parent: 0,
            last: None,
        }
    }
}

impl GlobalSeamProposer {
    pub fn new(
        leader_provider: Arc<dyn LeaderProvider<GlobalState>>,
        verifier: Arc<GlobalFrameVerifier>,
        filter: Vec<u8>,
        clock_store: Arc<dyn ClockStore>,
        on_prover_fork: Option<Arc<dyn Fn(DeclaredState) + Send + Sync>>,
    ) -> Self {
        Self {
            leader_provider,
            verifier,
            filter,
            block_meta: Arc::new(Mutex::new(HashMap::new())),
            clock_store,
            block_store: None,
            selected_execution: None,
            on_prover_fork,
            declared_states: Mutex::default(),
            own_state_differs: Mutex::new(crate::bounded_warn::WarnLimiter::new()),
            publication_wait: Mutex::new(None),
            publication_priority: PUBLICATION_PRIORITY,
            vote_waits: Mutex::default(),
            passed: Mutex::default(),
            #[cfg(test)]
            full_checks: Default::default(),
            #[cfg(test)]
            votes_unchecked: Default::default(),
            proposal_busy: Mutex::default(),
            sequenced_wait: Mutex::default(),
            finality_wait: Mutex::default(),
            held_run: Mutex::default(),
            votes: Mutex::default(),
            finalizer: None,
            unheld_patience: crate::unheld_finalization::UNHELD_PATIENCE,
        }
    }

    /// Defer `view`'s vote for `why`, remembering it for
    /// [`GlobalProposer::verify_patience_ran_out`]. The view's first deferral
    /// on a source in use is logged; the adapter asks again every
    /// [`VOTE_DEFER`], and those repeats are not.
    fn defer_vote(&self, view: u64, why: Deferral<'_>) -> std::time::Duration {
        self.votes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .deferred(view, why.cause(), std::time::Instant::now());
        let Ok(mut waits) = self.vote_waits.lock() else {
            return VOTE_DEFER;
        };
        let floor = view.saturating_sub(VOTE_WAIT_VIEWS);
        waits.retain(|waited, _| *waited > floor);
        let wait = waits.entry(view).or_insert_with(|| VoteWait {
            cause: String::new(),
            check: "",
            source_logged: false,
            expected: false,
        });
        wait.expected = matches!(
            why,
            Deferral::SequencedPublication { .. } | Deferral::UnheldParent { .. }
        );
        match why {
            Deferral::OwnExecution => {
                // Read at each deferral, the latest no older than VOTE_DEFER.
                let holder = quil_types::global_execution::describe();
                wait.cause = format!(
                    "this node's own GLOBAL execution: {}",
                    if holder.is_empty() {
                        "lease or frame lock, released before its holder was read"
                    } else {
                        &holder
                    }
                );
                wait.check = "this node's execution outlasted the patience; check its slow execution and publication lines";
            }
            Deferral::Publication => {
                wait.cause = "publication of the finalized parent".into();
                wait.check = "this node's parent publication outlasted the patience; check its publication lines";
            }
            Deferral::SequencedPublication {
                parent,
                published,
                settling: true,
                ..
            } => {
                wait.cause = format!(
                    "parent {parent} is above this archive's published frame {published}, whose own headers have yet to move their shards"
                );
                wait.check = "expected while this archive fetches the application records those headers name; its line on that wait names them";
            }
            Deferral::SequencedPublication {
                parent,
                published,
                finalized,
                settling: false,
            } => {
                wait.cause = format!(
                    "parent {parent} is above this archive's published frame {published} while finalized frames through {finalized} wait to publish"
                );
                wait.check = "expected while finalization ingests the application frames those frames sequence; it ends when they publish";
            }
            Deferral::UnheldParent { finalized_view } => {
                wait.cause = format!(
                    "the parent descends from the frame finalized at view {finalized_view}, whose body this node does not hold"
                );
                wait.check = "expected: it ends when that body arrives or the archive poller publishes the frame, at most 10 s after its finalization";
            }
            Deferral::ShardBody {
                address,
                frame,
                ask,
                unheld,
            } => {
                use crate::leader_provider::ShardBodyAsk;
                let others = match unheld.saturating_sub(1) {
                    0 => String::new(),
                    more => format!(" ({more} more of its shard headers too)"),
                };
                let (asked, check) = match ask {
                    // A refused header does not hold the vote
                    // (`first_unheld_shard_body`), so it is not named here.
                    None | Some(ShardBodyAsk::Refused | ShardBodyAsk::RefusedBefore) => (
                        String::new(),
                        "the leader proposed a shard header whose body this archive did not receive in time; check this archive's application frame ingest and gap fetch lines for that shard",
                    ),
                    Some(ShardBodyAsk::Asked) => (
                        "; asked for it at once".to_string(),
                        "the body this archive asked for did not arrive in time; check this archive's application frame ingest and gap fetch lines for that shard",
                    ),
                    Some(ShardBodyAsk::UnheldAnchor { anchor }) => (
                        format!("; not asked for yet: the header anchors to GLOBAL frame {anchor}, which this archive's clock lacks"),
                        "this archive could not judge the header before its anchor arrived; check its GLOBAL frame sync",
                    ),
                    Some(ShardBodyAsk::Unavailable) => (
                        "; not asked for yet: its certificate cannot be checked (state or prover registry unavailable)".to_string(),
                        "this archive could not judge the header's certificate; check its prover registry and state sync",
                    ),
                    Some(ShardBodyAsk::IngestUnavailable) => (
                        "; not asked for: this archive's application frame ingest could not take the ask".to_string(),
                        "this archive's application frame ingest stayed in use or unreadable; check its sequenced ingest and materialization lines",
                    ),
                    Some(ShardBodyAsk::OtherFrame { frame: other }) => (
                        format!("; at frame {other} it holds another frame of the shard than the one the header's chain names"),
                        "this archive votes once it holds the frame the header names; check the shard's frames at that number in this archive's ingest lines",
                    ),
                    Some(ShardBodyAsk::UnknownFrame { frame: other }) => (
                        format!("; at frame {other} it holds a body whose identity it no longer remembers"),
                        "this archive's frames of the shard ran far past its cursor; it judges the header again once GLOBAL sequences the shard closer to it",
                    ),
                };
                wait.cause = format!(
                    "the proposal carries shard {} frame {frame}{others}, and this archive lacks an application frame body executing it needs{asked}",
                    hex::encode(address)
                );
                wait.check = check;
            }
            Deferral::Confidential {
                frame,
                leader,
                operation,
                refused,
                failures,
            } => {
                let leader = leader.map_or_else(
                    || "unknown".to_string(),
                    |leader| crate::global_stall::tail(&hex::encode(leader)),
                );
                let standing = if refused {
                    "refused by this node's state before its proof"
                } else {
                    "unchecked"
                };
                wait.cause = format!(
                    "frame {frame} carries confidential operation {} with no verdict here (leader {leader}, standing: {standing}, failed checks: {failures})",
                    hex::encode(&operation[..8]),
                );
                wait.check = if refused {
                    "no action: the leader's state admits an operation this node's published state refuses; the next leaders leave it out for a while; check this node's publication if this repeats"
                } else if failures > 0 {
                    "this node's proof worker fails on the operation and tries it again at most every 10 min; check its worker lines, proofWorker.wallTimeoutSecs and cpuSeconds, and its memory limit"
                } else {
                    "the check did not end in time and goes on; check this node's proof verification summary lines for its queue and the time per proof"
                };
            }
            Deferral::BusySource { parent, error } => {
                wait.cause = error.to_string();
                wait.check = "another holder (a gossip validation, an RPC query or this node's own execution) kept the source past the patience; check this node's RPC and gossip load";
                if !wait.source_logged {
                    wait.source_logged = true;
                    tracing::info!(
                        view,
                        parent,
                        lock = %wait.cause,
                        waits_up_to_s = quil_cw_consensus::adapters::VERIFY_PATIENCE.as_secs(),
                        "GLOBAL vote deferred: an execution source is in use elsewhere; the vote waits up to waits_up_to_s for it, then declines"
                    );
                }
            }
        }
        VOTE_DEFER
    }

    /// What the vote on `passed`, a proposal of `context`, does for the
    /// confidential operations it waits for: the worst answer of each. An
    /// operation without a verdict is checked off the execution slot, so a
    /// certificate means that enough members could execute the frame. What
    /// this node's published state refuses has no verdict either, even when
    /// an earlier operation of the frame lifts the refusal: nothing checks
    /// it, and the vote waits for publication to lift it.
    fn confidential_wait(
        &self,
        executor: &crate::frame_materializer::GlobalParentExecutor,
        context: ProposalContext,
        passed: &PassedProposal,
    ) -> ConfidentialAnswer {
        use quil_execution::manager::ConfidentialStanding;
        #[cfg(test)]
        if self
            .votes_unchecked
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return ConfidentialAnswer::Goes;
        }
        let mut asked = executor.vote_operations(passed.frame, &passed.routed);
        asked.retain(|operation| passed.only.is_none_or(|only| only == operation.digest));
        if asked
            .iter()
            .any(|operation| matches!(operation.standing, ConfidentialStanding::NoVerifier))
        {
            if let Some(attempts) = crate::bounded_warn::due(NO_VOTE_VERIFIER, &[], &[]) {
                tracing::warn!(
                    attempts,
                    view = context.view,
                    frame = passed.frame,
                    scope = "local",
                    action = "check",
                    check = "enable this archive's proof worker: without it this archive votes for no GLOBAL frame that carries confidential operations",
                    "GLOBAL vote declined: no confidential proof verifier on this archive"
                );
            }
            return ConfidentialAnswer::Declines;
        }
        let refused =
            |standing: &ConfidentialStanding| matches!(standing, ConfidentialStanding::Refused);
        // The refused one is named first: no check of ours ends that wait.
        let Some((operation, refused)) = asked
            .iter()
            .filter(|operation| {
                refused(&operation.standing)
                    || matches!(operation.standing, ConfidentialStanding::Uncached(_))
            })
            // An ancestor's one was reached: its execution lifted the refusal.
            .map(|operation| {
                let refused = passed.only.is_none() && refused(&operation.standing);
                (operation.digest, refused)
            })
            .max_by_key(|(_, refused)| *refused)
        else {
            return ConfidentialAnswer::Goes;
        };
        executor.check_for_vote(passed.frame, &passed.routed, asked);
        ConfidentialAnswer::Waits(self.defer_vote(
            context.view,
            Deferral::Confidential {
                frame: passed.frame,
                leader: context.leader,
                operation,
                refused,
                failures: executor.checks().failures(&operation),
            },
        ))
    }

    /// Remember `passed` while its vote waits.
    fn remember_passed(&self, passed: Option<PassedProposal>) {
        *self.passed.lock().unwrap_or_else(|p| p.into_inner()) = passed;
    }

    /// Vote without asking for a verdict from now on.
    #[cfg(test)]
    pub(crate) fn vote_unchecked(&self) {
        self.votes_unchecked
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// How often a proposal's body went through its full checks.
    #[cfg(test)]
    pub(crate) fn times_checked(&self) -> u64 {
        self.full_checks.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Record one proposal attempt at `now` on `view`'s parent `parent`:
    /// `busy` is its prepare error if that only found a source in use. Logs
    /// the busy outage's start, bounded repeats and end; a new view ends the
    /// last view's outage at its last busy retry.
    pub(crate) fn note_proposal_prepare(
        &self,
        view: u64,
        parent: u64,
        busy: Option<&quil_types::error::QuilError>,
        now: std::time::Instant,
    ) {
        use crate::outage::OutageEvent;
        let Ok(mut state) = self.proposal_busy.lock() else {
            return;
        };
        let state = &mut *state;
        if state.view != view {
            if let Some(last) = state.last.take() {
                if let Some(OutageEvent::Ended { secs, failures }) =
                    state.outage.observe(last, true)
                {
                    tracing::info!(view = state.view, parent = state.parent, busy_s = secs, retries = failures,
                        "GLOBAL proposal stopped waiting for a busy execution source: its view ended");
                }
            }
            state.view = view;
        }
        state.parent = parent;
        let Some(error) = busy else {
            if state.last.take().is_some() {
                if let Some(OutageEvent::Ended { secs, failures }) = state.outage.observe(now, true)
                {
                    tracing::info!(
                        view,
                        parent,
                        busy_s = secs,
                        retries = failures,
                        "GLOBAL proposal no longer waits for a busy execution source"
                    );
                }
            }
            return;
        };
        state.last = Some(now);
        match state.outage.observe(now, false) {
            Some(OutageEvent::Began) => tracing::info!(view, parent, lock = %error,
                retry_every_s = 1,
                "GLOBAL proposal waits for an execution source in use elsewhere; it retries while the view lasts"),
            Some(OutageEvent::Continues { secs, failures }) => tracing::warn!(view, parent,
                lock = %error, busy_s = secs, retries = failures, scope = "local", action = "check",
                check = "another holder (a gossip validation, an RPC query or this node's own execution) keeps the source; check this node's RPC and gossip load",
                "GLOBAL proposal still waits for an execution source in use elsewhere"),
            _ => {}
        }
    }

    #[cfg(test)]
    pub(crate) fn vote_counts(&self) -> crate::vote_tally::Votes {
        self.votes.lock().unwrap().counts()
    }

    #[cfg(test)]
    pub(crate) fn with_publication_priority(mut self, priority: std::time::Duration) -> Self {
        self.publication_priority = priority;
        self
    }

    /// [`crate::frame_materializer::GlobalParentExecutor::sequenced_publication_wait`]
    /// for `view`'s parent `number`: `Some` while the proposal or vote waits
    /// for this archive's finalized frames to publish.
    /// Not bounded per view: the proposal retries and the vote defers while
    /// the view lasts, and the views after it wait the same way until those
    /// frames publish, which needs nothing from consensus. Logs the wait's
    /// start, a repeat every [`SEQUENCED_WAIT_LOG_EVERY`] and its end, and
    /// pokes the frame poller while a frame waits to publish: this archive may
    /// lack it, and the poller's backoff outlasts the view's proposal. An
    /// unread clock head holds nothing back and logs nothing here: the next
    /// read that succeeds tells whether the frames waited for published.
    ///
    /// From the follow executed tip frame the wait lasts until the published
    /// frame's own headers moved their shards, also for `proposing` on that
    /// frame ([`crate::frame_materializer::GlobalParentExecutor::proposal_settle_wait`]).
    fn await_sequenced_publication(
        &self,
        executor: &crate::frame_materializer::GlobalParentExecutor,
        view: u64,
        number: u64,
        proposing: bool,
    ) -> Option<crate::frame_materializer::PublicationWait> {
        use crate::outage::OutageEvent;
        let mut wait = executor.sequenced_publication_wait(number).ok()?;
        if proposing {
            wait = wait.or_else(|| executor.proposal_settle_wait(number));
        }
        let Ok(mut state) = self.sequenced_wait.lock() else {
            return wait;
        };
        let now = std::time::Instant::now();
        // The published frame's own headers have yet to move their shards,
        // whatever is final above it.
        let settling = wait.is_some_and(|wait| wait.settling);
        if let Some(wait) = wait {
            state.published = wait.published;
            state.finalized = wait.finalized;
            state.waiting(view, settling, now);
            // What a settling frame lacks are application records, which the
            // GLOBAL frame poller does not fetch.
            if !settling {
                executor.poke_poller();
            }
        }
        let (published, finalized) = (state.published, state.finalized);
        // Set while the frame after the published one has no verdict on a
        // confidential proof: its ingest is done, and only the check is left.
        let proof_wait = executor.proof_awaited_frame();
        match state.outage.observe(now, wait.is_none()) {
            Some(OutageEvent::Began) if settling => tracing::info!(
                view,
                parent = number,
                published,
                finalized,
                settling,
                proof_check_awaited_at = proof_wait,
                "GLOBAL proposals and votes wait for this archive's published frame to settle: its own shard \
                 headers have yet to move their shards, and executing on it first would miss that; the wait \
                 ends when it settles"
            ),
            Some(OutageEvent::Began) => tracing::info!(
                view,
                parent = number,
                published,
                finalized,
                settling,
                proof_check_awaited_at = proof_wait,
                "GLOBAL proposals and votes wait for this archive's finalized frames to publish: executing them \
                 first would miss the application frames their finalization ingests; the wait ends when they publish"
            ),
            Some(OutageEvent::Continues { secs, .. }) => tracing::warn!(
                view,
                parent = number,
                published,
                finalized,
                waited_s = secs,
                longest_view_wait_ms = state.longest.as_millis() as u64,
                settling,
                scope = "local",
                action = "wait",
                proof_check_awaited_at = proof_wait,
                check = if proof_wait.is_some() {
                    "GLOBAL execution waits for a proof check of the frame after the published one; its own lines say how long and why"
                } else if settling {
                    "the published frame's own headers have yet to move their shards; the line on that wait names the application records it lacks"
                } else {
                    "finalization of the frame after the published one is still ingesting its application frames; its sequenced pass and ingest lines show progress"
                },
                "GLOBAL proposals and votes still wait for this archive's finalized frames to publish and settle"
            ),
            Some(OutageEvent::Ended { secs, .. }) => tracing::info!(
                view,
                parent = number,
                through = finalized,
                cause = state.cause(),
                waited_s = secs,
                longest_view_wait_ms = state.longest.as_millis() as u64,
                "GLOBAL proposals and votes no longer wait: this archive published its finalized frames"
            ),
            _ => {}
        }
        wait
    }

    /// [`crate::frame_materializer::GlobalParentExecutor::application_changed`]
    /// for the private execution of `context`'s parent `number` that `role`
    /// (a proposal or vote) started at `since` over the published frame
    /// `published` and the application state `captured`: `Some(finalized)`
    /// when its result must not be used. The caller asks again; a finalized
    /// frame then holds it until it publishes
    /// ([`Self::await_sequenced_publication`]), and one finalization does not
    /// know yet is executed over the state its ingest left. One line per
    /// discard. An execution finalization changed nothing for counts.
    #[allow(clippy::too_many_arguments)] // what the one log line names
    fn discard_stale_execution(
        &self,
        executor: &crate::frame_materializer::GlobalParentExecutor,
        role: &'static str,
        context: ProposalContext,
        number: u64,
        published: u64,
        captured: Option<&ApplicationState>,
        since: std::time::Instant,
    ) -> Option<u64> {
        let captured = captured?;
        // A finalization reported without its body meanwhile is queued here
        // once this node holds the body, and its ingest is then waited for.
        let unheld = self.await_unheld_parent(executor, context);
        let (finalized, changed) = match (executor.application_changed(captured), unheld) {
            (Some(change), _) => change,
            (None, Some((view, _))) => (
                published,
                format!("the frame finalized at view {view} waits for its body, then its ingest"),
            ),
            (None, None) => return None,
        };
        tracing::info!(
            role,
            view = context.view,
            parent = number,
            published_at_start = published,
            finalized_now = finalized,
            lost_ms = since.elapsed().as_millis() as u64,
            changed = %changed,
            "GLOBAL private execution discarded: a frame it executed or built on was finalized meanwhile, \
             and the application state it read is not the one that frame publishes on; retrying"
        );
        Some(finalized)
    }

    /// Let the finalized parent `number` publish before executing it
    /// privately for `view`'s proposal: that executes it once instead of twice
    /// on the single execution lease. At most [`PUBLICATION_PRIORITY`] per
    /// view, so a finalizer that cannot publish (an application-frame gap)
    /// never holds a vote or proposal back for long.
    fn yield_to_publication(
        &self,
        executor: &crate::frame_materializer::GlobalParentExecutor,
        view: u64,
        number: u64,
    ) -> bool {
        if !executor.publication_pending(number) {
            return false;
        }
        let Ok(mut waiting) = self.publication_wait.lock() else {
            return false;
        };
        match *waiting {
            Some((waited_view, since)) if waited_view == view => {
                since.elapsed() < self.publication_priority
            }
            _ => {
                *waiting = Some((view, std::time::Instant::now()));
                true
            }
        }
    }

    /// Wait before `context`'s proposal on parent `number` for that parent to
    /// become final here: `Some(delay)` until the next look. The proposal would
    /// otherwise leave out every message that reads application state
    /// ([`crate::reader_rule`]), and a parent certified too late for any
    /// pacing is one the leader always reaches first: with every view that
    /// late, no shard header would land. Once final, the caller's other waits
    /// hold until the parent published and settled.
    ///
    /// At most [`FINALITY_WAIT`], once per view, and only while the mempool
    /// holds such a message; then the leader proposes without them. Called
    /// before the execution lease is taken.
    fn await_finality(
        &self,
        executor: &crate::frame_materializer::GlobalParentExecutor,
        context: ProposalContext,
        number: u64,
    ) -> Option<std::time::Duration> {
        if executor.published_frame() >= number || executor.finalized_frame() >= number {
            return None;
        }
        let mut wait = self.finality_wait.lock().ok()?;
        if wait.view > context.view || (wait.view == context.view && wait.over) {
            return None;
        }
        if wait.view < context.view {
            let holds = executor.would_hold_a_reader(
                context,
                number,
                self.block_store.as_ref()?,
                &self.verifier,
            );
            *wait = FinalityWait {
                view: context.view,
                polls: 0,
                over: !holds,
            };
            if !holds {
                return None;
            }
        }
        if FINALITY_POLL * wait.polls >= FINALITY_WAIT {
            wait.over = true;
            return None;
        }
        wait.polls += 1;
        Some(FINALITY_POLL)
    }

    /// The parent's number once nothing on this node has to end before a
    /// proposal on it is prepared; `None` is retried by `propose_retry`.
    fn proposal_parent(
        &self,
        executor: &crate::frame_materializer::GlobalParentExecutor,
        context: ProposalContext,
    ) -> Option<u64> {
        if !executor.accepts_context(context)
            || !executor.binds_clock(self.clock_store.as_ref())
            || self.await_unheld_parent(executor, context).is_some()
        {
            return None;
        }
        let number = self.selected_parent_number(context.parent)?;
        let waits = self
            .await_sequenced_publication(executor, context.view, number, true)
            .is_some()
            || self.yield_to_publication(executor, context.view, number);
        (!waits).then_some(number)
    }

    /// Prepare, prove and record `context`'s proposal on parent `number`.
    fn propose_on(
        &self,
        executor: &crate::frame_materializer::GlobalParentExecutor,
        context: ProposalContext,
        number: u64,
    ) -> Option<(Digest, Vec<u8>)> {
        // Read after the waits: the frames finalized before are published.
        let published = executor.published_frame();
        let started = std::time::Instant::now();
        let mut application = None;
        let prepared = executor.prepare_over(
            context,
            number,
            self.block_store.as_ref()?,
            &self.verifier,
            true,
            &mut application,
        );
        let busy = prepared
            .as_ref()
            .err()
            .filter(|error| quil_execution::source_busy(error));
        self.note_proposal_prepare(context.view, number, busy, std::time::Instant::now());
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(error) if quil_execution::source_busy(&error) => return None, // retried by `propose_retry`
            Err(error) => {
                if let Some(attempts) = crate::bounded_warn::due(
                    "selected GLOBAL parent execution unavailable",
                    &[],
                    &[],
                ) {
                    tracing::warn!(attempts, view = context.view, parent = number, %error, "selected GLOBAL parent execution unavailable");
                }
                return None;
            }
        };
        executor.settle_proposals(&prepared);
        crate::global_turn::start_proofs();
        let state = prepared.prove(&self.filter)
            .inspect_err(|error| if let Some(attempts) = crate::bounded_warn::due("private GLOBAL proposal failed", &[], &[]) {
                tracing::warn!(attempts, view = context.view, %error, "private GLOBAL proposal failed");
            }).ok()?;
        let frame = global_frame_from_state(&state);
        let header = frame.header.as_ref()?;
        let state_matches = prepared.matches_child(header);
        let proof_matches = self.verifier.validate(&frame).ok()?;
        let body_matches = self
            .verifier
            .verify_global_requests_root(header, &frame.requests);
        if !state_matches || !proof_matches || !body_matches {
            if let Some(attempts) =
                crate::bounded_warn::due("private GLOBAL proposal does not reproduce", &[], &[])
            {
                tracing::warn!(
                    attempts,
                    view = context.view,
                    state_matches,
                    proof_matches,
                    body_matches,
                    "private GLOBAL proposal does not reproduce selected parent state or valid input"
                );
            }
            return None;
        }
        // Preparing and proving take seconds; the waits above were checked
        // before them.
        if self
            .discard_stale_execution(
                executor,
                "proposal",
                context,
                number,
                published,
                application.as_deref(),
                started,
            )
            .is_some()
        {
            return None; // retried by `propose_retry`
        }
        let digest = frame_digest(header)?;
        let bytes = encode_global_frame(&frame).ok()?;
        if !GlobalFrameForm::Wire(&bytes).fits(executor.max_frame_bytes())
            || prepared.check().is_err()
        {
            return None;
        }
        for ancestor in prepared.ancestors() {
            if !self.persist_candidate(ancestor) {
                return None;
            }
        }
        if !self.persist_candidate(&frame) {
            return None;
        }
        prepared.check().ok()?;
        self.note_frame(digest, header.frame_number);
        if let Ok(routed) = executor.routed_bundles(&frame) {
            executor.note_proposal(context.view, (header.frame_number, digest), &routed, true);
        }
        let held_readers = prepared.held_readers();
        let finality_wait = {
            let wait = self.finality_wait.lock().unwrap_or_else(|p| p.into_inner());
            FINALITY_POLL
                * if wait.view == context.view {
                    wait.polls
                } else {
                    0
                }
        };
        if let Some(turns) = self.turns() {
            let proving = crate::global_turn::take_proofs();
            let now = std::time::Instant::now();
            turns.proposed(context.view, now - started, proving, now);
        }
        // One line per leader turn this node wins; the other members vote.
        tracing::info!(
            view = context.view,
            frame = header.frame_number,
            bytes = bytes.len(),
            unfinalized_ancestors = prepared.ancestors().len(),
            unfinalized_bytes = prepared.ancestor_bytes(),
            held_readers,
            finality_wait_ms = finality_wait.as_millis() as u64,
            "cw propose: proposed GLOBAL frame as leader"
        );
        self.held_run
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .proposed(context.view, header.frame_number, held_readers);
        Some((digest, bytes))
    }

    /// Build peer ingress without capturing the validated parent-height index.
    /// Peer bytes are candidates until consensus verifies them; the digest does
    /// not authenticate a claimed height. Only validated or recovered frames
    /// may populate `block_meta`. A block is held as its sending member's
    /// ([`BlockStore::put_from`]), so one member's bodies under a digest
    /// cannot crowd out another's. `name` labels a sender in logs. A body
    /// carrying more bundles and requests than a GLOBAL frame may
    /// ([`crate::frame_bound::MAX_GLOBAL_FRAME_ITEMS`]) cannot finalize and
    /// is refused before it is decoded.
    fn peer_ingress(
        self: &Arc<Self>,
        store: BlockStore,
        name: impl Fn(&FalconPublicKey) -> String + Send + Sync + 'static,
    ) -> Arc<dyn Fn(&FalconPublicKey, Vec<u8>) + Send + Sync> {
        let finalizer = self.finalizer.clone();
        Arc::new(move |from: &FalconPublicKey, bytes: Vec<u8>| {
            if crate::frame_bound::admit_global_block("committee block", &bytes, || name(from))
                .is_err()
            {
                tracing::debug!("cw block ingress: body refused before decoding, dropping");
                return;
            }
            let Ok(frame) = decode_global_frame(&bytes) else {
                tracing::debug!("cw block ingress: undecodable frame, dropping");
                return;
            };
            let Some(header) = frame.header.as_ref() else {
                return;
            };
            let Some(digest) = frame_digest(header) else {
                return;
            };
            let (frame_number, len) = (header.frame_number, bytes.len());
            store.put_from(digest, bytes, from.as_ref());
            tracing::debug!(
                frame = frame_number,
                bytes = len,
                "cw block ingress: stored peer frame"
            );
            if let Some(finalizer) = &finalizer {
                finalizer.body_arrived(&digest, len, || name(from));
            }
        })
    }

    /// Record the height of a validated or locally recovered frame.
    pub fn note_frame(&self, digest: Digest, frame_number: u64) {
        self.block_meta.lock().unwrap().insert(digest, frame_number);
    }

    pub fn with_block_store(mut self, store: BlockStore) -> Self {
        self.block_store = Some(store);
        self
    }

    pub fn with_selected_execution(
        mut self,
        execution: Arc<crate::frame_materializer::GlobalParentExecutor>,
    ) -> Self {
        self.selected_execution = Some(execution);
        self
    }

    /// Hand finalizations `finalizer` received without their body to it once
    /// the body arrives, and wait for them ([`Self::await_unheld_parent`]).
    pub fn with_finalizer(mut self, finalizer: Arc<GlobalSeamFinalizer>) -> Self {
        self.finalizer = Some(finalizer);
        self
    }

    /// Where the published frame's line learns what this node did in a view.
    fn turns(&self) -> Option<&crate::global_turn::GlobalTurns> {
        self.finalizer.as_ref()?.turns()
    }

    #[cfg(test)]
    pub(crate) fn with_unheld_patience(mut self, patience: std::time::Duration) -> Self {
        self.unheld_patience = patience;
        self
    }

    /// [`GlobalSeamFinalizer::await_unheld`] for `context`: `Some((view,
    /// since))` while its parent descends from the frame finalized at `view`
    /// without its body here, reported `since` ago. Only an archive whose
    /// publication ingests application frames first waits: elsewhere a private
    /// execution of the parent reproduces the published one. Bounded by the
    /// unheld patience after each such finalization, then the proposal or vote
    /// proceeds as before. A body that arrives is queued to publish, and
    /// [`Self::await_sequenced_publication`] then waits for it.
    fn await_unheld_parent(
        &self,
        executor: &crate::frame_materializer::GlobalParentExecutor,
        context: ProposalContext,
    ) -> Option<(u64, std::time::Duration)> {
        let finalizer = self.finalizer.as_ref()?;
        if !executor.sequences_with_ingest() {
            return None;
        }
        let max_bytes = executor.max_frame_bytes();
        finalizer.await_unheld(
            context,
            || {
                self.clock_store
                    .get_global_clock_frame(executor.published_frame())
                    .ok()
                    .and_then(|frame| frame.header)
                    .map_or(0, |header| header.rank)
            },
            |digest| {
                // Peer ingress keeps a different later body beside the first
                // one (`BlockStore::put_from`), and any member can send one
                // under the leader's digest: hand over the first that
                // authenticates, and none while none does.
                self.block_store
                    .as_ref()?
                    .candidates_bounded(digest, max_bytes)
                    .into_iter()
                    .find(|bytes| global_body_authenticates(&self.verifier, None, digest, bytes))
            },
            self.unheld_patience,
        )
    }

    /// While this archive's prover tree is partly pulled, name the state of
    /// the last published frame for the pull that repairs it. Such a tree
    /// executes no parent, so no fork shows, and when the archives that can
    /// vote are too few to finalize the next frame, no header arrives to pin
    /// the repair to: only the proposals and their parents declare that state.
    ///
    /// A frame already notarized over the published one proves it: Simplex
    /// lets a leader build on a certified parent alone, and the honest voters
    /// in its quorum executed the published frame and found the state the
    /// notarized header declares. A proposal directly over the published frame
    /// is its leader's word, so more leaders than can be faulty must agree.
    /// The state named here is vouched for, so the limits on a lone leader's
    /// word do not hold it back.
    fn pin_repair(
        &self,
        executor: &crate::frame_materializer::GlobalParentExecutor,
        context: ProposalContext,
        header: &GlobalFrameHeader,
    ) {
        if !executor.prover_tree_unfinished() {
            return;
        }
        let clock = self.clock_store.as_ref();
        let published = executor.published_frame();
        let named = if executor.identity_at(clock, published) == Some(context.parent) {
            // A header of another height declares another frame's state.
            (published.checked_add(1) == Some(header.frame_number)
                && self.declared_by_an_honest_leader(context, header))
            .then(|| DeclaredState::refused(ForkTarget::declared_by(header), context.leader))
        } else {
            self.block_store.as_ref().and_then(|blocks| {
                let child =
                    executor.notarized_over(published, context, clock, blocks, &self.verifier)?;
                // Its certificate's word, not that of this proposal's leader.
                let state = child.header.as_ref().map(ForkTarget::declared_by)?;
                Some(DeclaredState::refused(state, None))
            })
        };
        if let (Some(named), Some(cb)) = (named, self.on_prover_fork.as_ref()) {
            cb(named.vouched_by(1));
        }
    }

    /// The leaders of `frame`'s committee of whom one is honest: more than can
    /// be faulty. No number of an unknown committee is enough.
    fn leaders_with_an_honest_one(&self, frame: u64) -> usize {
        let (_, committee) = self.verifier.committee_for_frame(frame);
        if committee.is_empty() {
            return usize::MAX;
        }
        <N3f1 as Faults>::max_faults(committee.len() as u32) as usize + 1
    }

    /// Whether, with this proposal, more leaders of the frame's committee than
    /// can be faulty declared the parent state `header` declares: one of them
    /// is honest and executed that parent. Only each leader's latest
    /// declaration counts. An unknown committee vouches for nothing.
    fn declared_by_an_honest_leader(
        &self,
        context: ProposalContext,
        header: &GlobalFrameHeader,
    ) -> bool {
        let enough = self.leaders_with_an_honest_one(header.frame_number);
        let declared = ForkTarget::declared_by(header);
        let mut states = self
            .declared_states
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // A context Simplex did not make names no leader; those count as one.
        states.insert(context.leader.unwrap_or_default(), declared.clone());
        states.values().filter(|state| **state == declared).count() >= enough
    }

    fn selected_parent_number(&self, digest: Digest) -> Option<u64> {
        if let Some(number) = self.block_meta.lock().ok()?.get(&digest).copied() {
            return Some(number);
        }
        let frame = self.clock_store.get_latest_global_clock_frame().ok()?;
        let header = frame.header.as_ref()?;
        (frame_digest(header) == Some(digest)).then_some(header.frame_number)
    }

    /// The selected parent's recorded timestamp, from whichever local copy
    /// holds it. Not authenticated here: it only sets the pacing wait, which
    /// is capped at one interval and re-checked on the authenticated parent
    /// while proving.
    fn selected_parent_timestamp(&self, digest: Digest, number: u64) -> Option<i64> {
        let recorded = |frame: GlobalFrame| {
            frame
                .header
                .filter(|h| h.frame_number == number && frame_digest(h) == Some(digest))
                .map(|h| h.timestamp)
        };
        if let Some(bytes) = self
            .block_store
            .as_ref()
            .and_then(|store| store.get(&digest))
        {
            if let Some(timestamp) = decode_global_frame(&bytes).ok().and_then(recorded) {
                return Some(timestamp);
            }
        }
        self.clock_store
            .get_global_clock_frame_candidate(number, digest.as_ref())
            .ok()
            .and_then(recorded)
            .or_else(|| {
                self.clock_store
                    .get_global_clock_frame(number)
                    .ok()
                    .and_then(recorded)
            })
    }

    fn persist_selected_parent(&self, digest: Digest, number: u64) -> bool {
        let Some(store) = self.block_store.as_ref() else {
            return true;
        };
        let matches = |frame: &GlobalFrame| {
            frame.header.as_ref().is_some_and(|header| {
                header.frame_number == number && frame_digest(header) == Some(digest)
            })
        };
        if self
            .clock_store
            .get_global_clock_frame_candidate(number, digest.as_ref())
            .or_else(|_| self.clock_store.get_global_clock_frame(number))
            .is_ok_and(|frame| matches(&frame))
        {
            return true;
        }
        // Peer ingress keeps a different later body beside the first one
        // instead of replacing it (`BlockStore::put`): persist the first that
        // authenticates.
        for bytes in store.candidates(&digest) {
            let Ok(frame) = decode_global_frame(&bytes) else {
                continue;
            };
            if matches(&frame)
                && self.verifier.validate(&frame).unwrap_or(false)
                && self
                    .verifier
                    .verify_global_requests_root(frame.header.as_ref().unwrap(), &frame.requests)
            {
                return self.persist_candidate(&frame);
            }
        }
        false
    }

    /// Restore the canonical tip, `head` (`None` for a fresh store), and all
    /// outstanding candidate bodies before journal replay. Bounds apply to the
    /// unresolved tail, never to the full chain. A tail exceeding the budget
    /// refuses activation instead of silently dropping a parent the journal
    /// may have selected.
    ///
    /// A head held by its header alone, as a regular node stores it, does not
    /// refuse activation, which only a restart retries: its body is fetched
    /// while this member runs. Until then it neither votes nor proposes on the
    /// head, as its execution resolves a base only from a whole frame.
    pub fn recover_pending(
        &self,
        head: Option<GlobalFrame>,
        store: &BlockStore,
    ) -> quil_types::error::Result<Vec<(u64, Digest, Vec<u8>)>> {
        use quil_types::error::QuilError;
        let Some(head) = head else {
            return Ok(Vec::new());
        };
        let height = head
            .header
            .as_ref()
            .ok_or_else(|| QuilError::Store("GLOBAL head has no header".into()))?
            .frame_number;
        // Candidate bodies are a cache: a body not restored here is fetched
        // from or re-advertised by peers, or this member abstains and catches
        // up. A long halt persists a proposal per view; refusing activation
        // over that backlog would remove members from consensus.
        // Restore the lowest heights that fit the budgets and skip the rest.
        let mut frames = Vec::new();
        if let Some(next) = height.checked_add(1) {
            for limit in [65usize, 16, 4, 1] {
                match self
                    .clock_store
                    .range_global_clock_frame_candidates(next, u64::MAX, limit)
                {
                    Ok(found) => {
                        frames = found;
                        break;
                    }
                    Err(error) => {
                        tracing::warn!(limit, %error, "GLOBAL candidate recovery over budget; restoring fewer")
                    }
                }
            }
        }
        if frames.len() > 64 {
            tracing::warn!(
                found = frames.len(),
                "GLOBAL recovery restores the lowest 64 unresolved candidates"
            );
            frames.truncate(64);
        }
        let head_digest = frame_digest(
            head.header
                .as_ref()
                .ok_or_else(|| QuilError::Store("GLOBAL head has no header".into()))?,
        )
        .ok_or_else(|| QuilError::Store("GLOBAL head has no identity".into()))?;
        let header_alone = height > 0 && quil_store::lacks_its_requests(&head);
        if height > 0 {
            match self.verifier.validate(&head) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(QuilError::Store(
                        "invalid canonical GLOBAL head: its header or certificate does not verify"
                            .into(),
                    ))
                }
                Err(error) => {
                    return Err(QuilError::Store(format!(
                        "invalid canonical GLOBAL head: {error}"
                    )))
                }
            }
            if !header_alone
                && !self
                    .verifier
                    .verify_global_requests_root(head.header.as_ref().unwrap(), &head.requests)
            {
                return Err(QuilError::Store(
                    "invalid canonical GLOBAL head: its request body does not match its requests root".into()));
            }
        }
        self.note_frame(head_digest, height);
        let mut bytes_used = 0usize;
        if header_alone {
            tracing::warn!(
                frame = height,
                scope = "this node",
                action = "none: it votes and proposes again once execution has fetched and \
                          executed the whole frame, whose own warnings say when to act",
                "GLOBAL consensus starts on a head held by its header alone; this node abstains"
            );
        } else {
            let head_bytes = encode_global_frame(&head)?;
            bytes_used = head_bytes.len();
            store.put(head_digest, head_bytes);
        }
        let mut recovered = Vec::new();
        for frame in frames {
            let Some(header) = frame.header.as_ref() else {
                continue;
            };
            let Some(digest) = frame_digest(header) else {
                continue;
            };
            if !self.verifier.validate(&frame).unwrap_or(false)
                || !self
                    .verifier
                    .verify_global_requests_root(header, &frame.requests)
            {
                tracing::warn!(
                    frame = header.frame_number,
                    "skipping an invalid GLOBAL recovery candidate"
                );
                continue;
            }
            let bytes = encode_global_frame(&frame)?;
            bytes_used = bytes_used.saturating_add(bytes.len());
            if bytes_used > 64 * 1024 * 1024 {
                tracing::warn!(
                    frame = header.frame_number,
                    "GLOBAL recovery byte budget reached; skipping the rest"
                );
                break;
            }
            self.note_frame(digest, header.frame_number);
            // A stored candidate is not evidence of this process validating its
            // pre-state. Keep the unverified flag for the finalization boundary.
            store.put(digest, bytes.clone());
            recovered.push((header.frame_number, digest, bytes));
        }
        Ok(recovered)
    }

    /// Warn, bounded, while proposals declare a parent state other than this
    /// node's own execution of that parent. This node keeps its executed
    /// state, so it refuses every such proposal. Two causes: a proposer that
    /// executed its finalized parent privately before that parent published
    /// (an archive missing the parent's body, 2026-10-31), which ends at the
    /// next proposal; or GLOBAL provers on builds with other activation
    /// constants, which nothing reconciles and which halts GLOBAL when they
    /// split. One line when it starts, a repeat at most every ten minutes,
    /// and one when a proposal for a later frame agrees: in a split,
    /// proposers on this node's side still agree at the refused frame, and
    /// GLOBAL has not moved past it.
    pub(crate) fn note_own_parent_state(
        &self,
        view: u64,
        frame: u64,
        proposer: Option<[u8; 32]>,
        agrees: bool,
        difference: Option<crate::frame_materializer::ParentStateDifference>,
    ) {
        let now = std::time::Instant::now();
        let mut limiter = self
            .own_state_differs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(difference) = difference else {
            if agrees {
                if let Some(crate::bounded_warn::Report::Recovered { attempts, duration }) =
                    limiter.succeeded_at(&(), frame.saturating_sub(1), now)
                {
                    tracing::info!(
                        view,
                        frame,
                        refusals = attempts,
                        secs = duration.as_secs(),
                        "GLOBAL proposals agree with this node's own execution of their parent again"
                    );
                }
            }
            return;
        };
        if let Some(crate::bounded_warn::Report::Failing { attempts, duration }) =
            limiter.failed_at(&(), frame, now)
        {
            tracing::warn!(
                view,
                frame,
                parent_frame = frame.saturating_sub(1),
                own_prover_root = %hex::encode(&difference.own_prover_root),
                proposed_prover_root = %hex::encode(&difference.proposed_prover_root),
                auxiliary_roots_differ = difference.auxiliary_roots_differ,
                refusals = attempts,
                since_secs = duration.as_secs(),
                proposer = %proposer.map_or_else(
                    || "unknown".to_string(),
                    |address| crate::global_stall::tail(&hex::encode(address))
                ),
                scope = "the proposer, or this node if it refuses every proposer",
                action = "check",
                check = "if the line saying GLOBAL proposals agree again (refusals ended) follows \
                         within a few views, the proposer executed its parent before that parent published \
                         (it lacked the parent's body) and nothing is needed; if refusals continue across \
                         frames, GLOBAL provers run builds with different activation constants (such as \
                         MAINNET_EARLY_FENCE_FRAME), which does not resolve by itself: upgrade the provers on \
                         the other build, then stop each and replace its state for this frame \
                         (--adopt-prover-root from an upgraded prover, or a store resync)",
                "GLOBAL proposal declares a parent state other than this node's own execution of its parent frame; refusing it"
            );
        }
    }

    fn persist_candidate(&self, frame: &GlobalFrame) -> bool {
        let persisted = self
            .clock_store
            .put_global_clock_frame_candidate(frame, &NoopTxn);
        crate::bounded_warn::note_retry(
            PROPOSAL_BODY,
            frame.header.as_ref().map_or(0, |h| h.frame_number),
            persisted.as_ref().err(),
        );
        persisted.is_ok()
    }
}

impl GlobalSeamProposer {
    /// Defers while this node's own execution is busy (publishing the
    /// previous frame, proposing, or checking another proposal), a source its
    /// capture takes is in use by a reader, or a confidential operation of
    /// the proposal or an unfinalized ancestor has no verdict here
    /// ([`Self::confidential_wait`]); no wait holds the execution slot.
    /// Answering then nullified valid proposals at once, and a view needs a
    /// quorum of votes. A source poisoned by a panic is refused at once.
    fn check_or_defer(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> Result<bool, quil_cw_consensus::adapters::Deferral> {
        let Some(executor) = self.selected_execution.as_ref() else {
            return Ok(self.verify(context.view, context.parent, digest, bytes));
        };
        if !executor.accepts_context(context) || !executor.binds_clock(self.clock_store.as_ref()) {
            return Ok(false);
        }
        if let Some(turns) = self.turns() {
            turns.voting(context.view, std::time::Instant::now());
        }
        if executor.busy() {
            return Err(self.defer_vote(context.view, Deferral::OwnExecution).into());
        }
        let passed = self.passed.lock().unwrap_or_else(|p| p.into_inner()).take();
        let passed = passed.filter(|passed| passed.view == context.view && passed.digest == digest);
        let seen = passed.is_some();
        if let Some(passed) = passed {
            match self.confidential_wait(executor, context, &passed) {
                ConfidentialAnswer::Goes => {}
                ConfidentialAnswer::Waits(delay) => {
                    self.remember_passed(Some(passed));
                    return Err(delay.into());
                }
                ConfidentialAnswer::Declines => return Ok(false),
            }
        }
        #[cfg(test)]
        self.full_checks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let Some(bytes) =
            bytes.filter(|b| GlobalFrameForm::Wire(b).fits(executor.max_frame_bytes()))
        else {
            return Ok(false);
        };
        let Ok(frame) = decode_global_frame(&bytes) else {
            return Ok(false);
        };
        let Some(header) = frame.header.as_ref() else {
            return Ok(false);
        };
        if header.rank != context.view
            || header.parent_selector != context.parent.as_ref()
            || frame_digest(header) != Some(digest)
            || !self.verifier.validate(&frame).unwrap_or(false)
            || !self
                .verifier
                .verify_global_requests_root(header, &frame.requests)
        {
            return Ok(false);
        }
        if let Some((finalized_view, _)) = self.await_unheld_parent(executor, context) {
            return Err(self
                .defer_vote(context.view, Deferral::UnheldParent { finalized_view })
                .into());
        }
        // Before the parent's height is needed: an archive that votes on
        // nothing records none for the frames others notarize.
        self.pin_repair(executor, context, header);
        let Some(number) = self.selected_parent_number(context.parent) else {
            return Ok(false);
        };
        if let Some(wait) = self.await_sequenced_publication(executor, context.view, number, false)
        {
            return Err(self
                .defer_vote(
                    context.view,
                    Deferral::SequencedPublication {
                        parent: number,
                        published: wait.published,
                        finalized: wait.finalized,
                        settling: wait.settling,
                    },
                )
                .into());
        }
        if self.yield_to_publication(executor, context.view, number) {
            return Err(self.defer_vote(context.view, Deferral::Publication).into());
        }
        // Vote only for shard headers whose bodies this archive holds, as the
        // leader proposes only those (`unheld_shard_body`): a frame finalized
        // with a body no archive holds can never publish, and every proposal
        // and vote after it waits for that. The body check asks for what it
        // lacks once execution would vouch for each header; the vote waits for
        // it within the patience, then declines, naming why. A header
        // execution refuses does not hold the vote: no archive waits for its
        // bodies. Checked after the waits for this node's own publication, so
        // a voter behind on it names that wait.
        if let Some(unheld) = executor.unheld_shard_body(&frame) {
            return Err(self
                .defer_vote(
                    context.view,
                    Deferral::ShardBody {
                        address: &unheld.need.address,
                        frame: unheld.need.frame_number,
                        ask: unheld.ask,
                        unheld: unheld.unheld,
                    },
                )
                .into());
        }
        if executor.seals_a_value_unlike_its_copy(&frame) {
            tracing::warn!(
                view = context.view,
                frame = header.frame_number,
                leader = %context.leader.map(hex::encode).unwrap_or_default(),
                "cw verify: the proposal seals a value this archive holds, with the state's recorded hash, as other bytes; declining the vote (check the sealing member's storage)",
            );
            return Ok(false);
        }
        let Some(blocks) = self.block_store.as_ref() else {
            return Ok(false);
        };
        let routed = match executor.routed_bundles(&frame) {
            Ok(routed) => routed,
            Err(error) => {
                if let Some(attempts) =
                    crate::bounded_warn::due("GLOBAL proposal's routes unavailable", &[], &[])
                {
                    tracing::warn!(attempts, view = context.view, frame = header.frame_number, %error, "GLOBAL proposal's routes unavailable; declining the vote (check this node's prover registry)");
                }
                return Ok(false);
            }
        };
        if !seen {
            executor.note_proposal(context.view, (header.frame_number, digest), &routed, false);
        }
        let passed = PassedProposal {
            view: context.view,
            digest,
            frame: header.frame_number,
            routed,
            only: None,
        };
        match self.confidential_wait(executor, context, &passed) {
            ConfidentialAnswer::Goes => {}
            ConfidentialAnswer::Waits(delay) => {
                self.remember_passed(Some(passed));
                return Err(delay.into());
            }
            ConfidentialAnswer::Declines => return Ok(false),
        }
        // Read after the waits: the frames finalized before are published.
        let published = executor.published_frame();
        let started = std::time::Instant::now();
        let mut application = None;
        let prepared = executor.prepare_over(
            context,
            number,
            blocks,
            &self.verifier,
            false,
            &mut application,
        );
        // A stale execution refuses a correct proposal (or accepts one made
        // the same way), or fails on an ancestor's declared state: no answer
        // of it counts. One over the state publication executes on answers at
        // once, whatever was finalized meanwhile: deferring it would spend the
        // adapter's patience, then decline a vote already known. One that
        // found a source in use executed nothing.
        let executed = !prepared.as_ref().is_err_and(quil_execution::source_busy);
        if let Some(finalized) = executed
            .then(|| {
                self.discard_stale_execution(
                    executor,
                    "vote",
                    context,
                    number,
                    published,
                    application.as_deref(),
                    started,
                )
            })
            .flatten()
        {
            return Err(self
                .defer_vote(
                    context.view,
                    Deferral::SequencedPublication {
                        parent: number,
                        published,
                        finalized,
                        settling: false,
                    },
                )
                .into());
        }
        let prepared = match prepared {
            Ok(prepared) => prepared,
            // A gossip validation or RPC cost query can hold a source (the
            // engines) after `busy()` read false. Like the lease, it clears
            // without anything from the network; the adapter's patience
            // bounds the wait.
            Err(error) if quil_execution::source_busy(&error) => {
                return Err(self
                    .defer_vote(
                        context.view,
                        Deferral::BusySource {
                            parent: number,
                            error: &error,
                        },
                    )
                    .into())
            }
            Err(error) if quil_execution::manager::is_not_verified_here_yet(&error) => {
                let Some(missed) = executor.take_missed() else {
                    // No proof worker: nothing here will verify it.
                    return Ok(false);
                };
                let passed = PassedProposal {
                    view: context.view,
                    digest,
                    frame: missed.frame,
                    routed: missed.routed,
                    only: Some(missed.operation),
                };
                return match self.confidential_wait(executor, context, &passed) {
                    // Verified meanwhile.
                    ConfidentialAnswer::Goes => Err(VOTE_DEFER.into()),
                    ConfidentialAnswer::Waits(delay) => {
                        self.remember_passed(Some(passed));
                        Err(delay.into())
                    }
                    ConfidentialAnswer::Declines => Ok(false),
                };
            }
            Err(_) if executor.busy() => {
                return Err(self.defer_vote(context.view, Deferral::OwnExecution).into())
            }
            Err(error) => {
                if let Some(attempts) = crate::bounded_warn::due(
                    "selected GLOBAL verification parent unavailable",
                    &[],
                    &[],
                ) {
                    tracing::warn!(attempts, view = context.view, parent = number, %error, "selected GLOBAL verification parent unavailable");
                }
                return Ok(false);
            }
        };
        self.note_own_parent_state(
            context.view,
            header.frame_number,
            context.leader,
            prepared.matches_child(header),
            prepared.own_parent_state_differs(header),
        );
        if let Some((recorded, declared)) = prepared.world_size_differs(header) {
            if let Some(attempts) = crate::bounded_warn::due(WORLD_SIZE_DIFFERS, &[], &[]) {
                tracing::warn!(
                    attempts,
                    view = context.view,
                    frame = header.frame_number,
                    leader = %context.leader.map(hex::encode).unwrap_or_default(),
                    recorded,
                    declared,
                    scope = "this node or the leader",
                    action = "check",
                    check = "one leader: that archive's state differs; most leaders: this archive's does; the vote does not depend on it",
                    "{WORLD_SIZE_DIFFERS}"
                );
            }
        }
        if !prepared.matches_child(header) {
            // A re-synced or unreceipted member that disagrees with the
            // proposers' parent state notes the fork for the prover-tree
            // reconcile, which targets their root if GLOBAL stays stopped;
            // otherwise it could never vote again (the reconcile would target
            // a stale header root). No leader's word is certified: how long
            // it is held back says what it may do.
            if let Some(declared) = prepared.divergent_parent_root(header) {
                if let Some(attempts) = crate::bounded_warn::due(
                    "cw verify: unreceipted local prover tree differs",
                    &[],
                    &[],
                ) {
                    tracing::warn!(attempts, view = context.view, frame = header.frame_number,
                        declared = %hex::encode(&declared),
                        "cw verify: unreceipted local prover tree differs from the proposal's parent; refusing it");
                }
                if let Some(cb) = self.on_prover_fork.as_ref() {
                    // No certificate names the state, so one word is never
                    // enough, whatever the committee.
                    let enough = self.leaders_with_an_honest_one(header.frame_number).max(2);
                    let state = ForkTarget::declared_by(header);
                    cb(DeclaredState::refused(state, context.leader).vouched_by(enough));
                }
            }
            return Ok(false);
        }
        // A leader that declares the state here speaks against one that does
        // not.
        if let Some(cb) = self.on_prover_fork.as_ref() {
            cb(DeclaredState::agreed(
                ForkTarget::declared_by(header),
                context.leader,
            ));
        }
        if prepared.check().is_err() {
            return Ok(false);
        }
        for ancestor in prepared.ancestors() {
            if !self.persist_candidate(ancestor) {
                return Ok(false);
            }
        }
        if !self.persist_candidate(&frame) {
            return Ok(false);
        }
        if prepared.check().is_err() {
            return Ok(false);
        }
        self.note_frame(digest, header.frame_number);
        Ok(true)
    }
}

impl GlobalProposer for GlobalSeamProposer {
    fn propose_with_context(&self, context: ProposalContext) -> Option<(Digest, Vec<u8>)> {
        let Some(executor) = self.selected_execution.as_ref() else {
            return self.propose(context.view, context.parent);
        };
        let number = self.proposal_parent(executor, context)?;
        self.propose_on(executor, context, number)
    }

    /// [`Self::propose_with_context`], after a wait for a parent not final yet
    /// ([`Self::await_finality`]).
    fn propose_or_defer(
        &self,
        context: ProposalContext,
    ) -> Result<Option<(Digest, Vec<u8>)>, quil_cw_consensus::adapters::Deferral> {
        let Some(executor) = self.selected_execution.as_ref() else {
            return Ok(self.propose(context.view, context.parent));
        };
        let Some(number) = self.proposal_parent(executor, context) else {
            return Ok(None);
        };
        if let Some(delay) = self.await_finality(executor, context, number) {
            return Err(delay.into());
        }
        // It may have become final since the first look.
        if executor.publication_pending(number) && self.proposal_parent(executor, context).is_none()
        {
            return Ok(None);
        }
        Ok(self.propose_on(executor, context, number))
    }

    fn verify_with_context(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> bool {
        self.verify_or_defer(context, digest, bytes)
            .unwrap_or(false)
    }

    /// [`Self::check_or_defer`], counted.
    fn verify_or_defer(
        &self,
        context: ProposalContext,
        digest: Digest,
        bytes: Option<Vec<u8>>,
    ) -> Result<bool, quil_cw_consensus::adapters::Deferral> {
        let answer = self.check_or_defer(context, digest, bytes);
        let now = std::time::Instant::now();
        let mut votes = self.votes.lock().unwrap_or_else(|p| p.into_inner());
        if let Ok(voted) = answer {
            votes.answered(context.view, voted, now);
        }
        votes.report(now);
        drop(votes);
        answer
    }

    /// One warn per declined vote, with what it waited for.
    fn verify_patience_ran_out(&self, context: ProposalContext, waited: std::time::Duration) {
        {
            let now = std::time::Instant::now();
            let mut votes = self.votes.lock().unwrap_or_else(|p| p.into_inner());
            votes.declined(context.view, now);
            votes.report(now);
        }
        let wait = self.vote_waits.lock().ok().and_then(|waits| {
            waits
                .get(&context.view)
                .map(|wait| (wait.cause.clone(), wait.check, wait.expected))
        });
        let (cause, check, expected) = wait.map_or(
            (
                "unrecorded".to_string(),
                "no deferral was recorded for this view; report this line",
                false,
            ),
            |wait| wait,
        );
        if expected {
            tracing::info!(
                view = context.view,
                waited_s = waited.as_secs(),
                cause = %cause,
                scope = "local",
                action = "wait",
                check,
                "GLOBAL vote declined: still deferred when the verify patience ran out"
            );
            return;
        }
        tracing::warn!(
            view = context.view,
            waited_s = waited.as_secs(),
            cause = %cause,
            scope = "local",
            action = "check",
            check,
            "GLOBAL vote declined: still deferred when the verify patience ran out"
        );
    }

    fn propose_retry(&self) -> Option<std::time::Duration> {
        // Missing parents and materialization lag can clear during this view.
        // Avoid creating journals at network speed while every leader waits.
        Some(std::time::Duration::from_secs(1))
    }

    /// Wait out the leader's interval pacing before preparing: a
    /// selected-parent proposal holds the GLOBAL execution lease from
    /// preparation to proof, and pacing inside it held the lease ~10 s on
    /// every proposal, so the proposer published its parent ~10 s late and
    /// deferred its own votes (2026-10-04).
    fn proposal_pacing(&self, context: ProposalContext) -> Option<std::time::Duration> {
        let number = self.selected_parent_number(context.parent)?;
        let timestamp = self.selected_parent_timestamp(context.parent, number)?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        Some(crate::leader_provider::proposal_pacing_wait(
            number.saturating_add(1),
            timestamp,
            now_ms,
        ))
        .filter(|wait| !wait.is_zero())
    }
    fn propose(&self, view: u64, parent_digest: Digest) -> Option<(Digest, Vec<u8>)> {
        if self.selected_execution.is_some() {
            return None;
        } // Full context is mandatory.
          // parent digest bytes == prior frame identity (Poseidon(output)).
        let meta_hit = self.block_meta.lock().unwrap().get(&parent_digest).copied();
        let (prior_frame_number, prior_state_id): (u64, Vec<u8>) = match meta_hit {
            Some(n) => (n, digest_to_identity(&parent_digest).to_vec()),
            None => {
                let latest = self.clock_store.get_latest_global_clock_frame().ok()?;
                let header = latest.header.as_ref()?;
                if frame_digest(header) != Some(parent_digest) {
                    tracing::debug!(view, parent = %parent_digest, head = header.frame_number,
                        "cw propose: selected parent differs from the available clock head");
                    return None;
                }
                self.note_frame(parent_digest, header.frame_number);
                (
                    header.frame_number,
                    digest_to_identity(&parent_digest).to_vec(),
                )
            }
        };

        if !self.persist_selected_parent(parent_digest, prior_frame_number) {
            tracing::debug!(view, parent = %parent_digest,
                "cw propose: selected parent body is not durably available yet");
            return None;
        }

        let state = match self.leader_provider.prove_next_state(
            view,
            &self.filter,
            prior_frame_number,
            &prior_state_id,
        ) {
            Ok(s) => s,
            Err(e) => {
                // Surface WHY we can't propose — a swallowed error here means the
                // leader silently nullifies its own view, which (across all
                // leaders) stalls global production into a perpetual nullify
                // loop with no on-disk signal. Common causes: "needs sync"
                // (local parent frame identity ≠ the consensus parent) or "not a
                // prover".
                if let Some(attempts) = crate::bounded_warn::due(
                    "cw propose: prove_next_state failed — cannot build",
                    &[],
                    &[],
                ) {
                    tracing::warn!(
                        attempts,
                        view,
                        prior_frame_number,
                        parent = %hex::encode(&prior_state_id),
                        error = %e,
                        "cw propose: prove_next_state failed — cannot build a proposal (view nullifies)"
                    );
                }
                return None;
            }
        };

        let frame = global_frame_from_state(&state);
        let header = frame.header.as_ref()?;
        if header.rank != view || header.parent_selector != parent_digest.as_ref() {
            if let Some(attempts) = crate::bounded_warn::due(
                "cw propose: assembled frame changed the selected",
                &[],
                &[],
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    "cw propose: assembled frame changed the selected view or parent"
                );
            }
            return None;
        }
        let digest = frame_digest(header)?;
        let frame_number = header.frame_number;
        let bytes = encode_global_frame(&frame).ok()?;
        if !self.persist_candidate(&frame) {
            return None;
        }

        self.block_meta.lock().unwrap().insert(digest, frame_number);
        // One line per leader turn this node wins; the other members vote.
        tracing::info!(
            view,
            frame = frame_number,
            "cw propose: proposed GLOBAL frame as leader"
        );
        Some((digest, bytes))
    }

    fn verify(&self, view: u64, parent: Digest, digest: Digest, bytes: Option<Vec<u8>>) -> bool {
        if self.selected_execution.is_some() {
            return false;
        }
        let Some(bytes) = bytes else {
            // Block not yet delivered — nullify rather than vote blind.
            if let Some(attempts) =
                crate::bounded_warn::due("cw verify: block not delivered", &[], &[])
            {
                tracing::warn!(attempts, view, "cw verify: block not delivered (nullify)");
            }
            return false;
        };
        let Ok(frame) = decode_global_frame(&bytes) else {
            if let Some(attempts) =
                crate::bounded_warn::due("cw verify: undecodable block", &[], &[])
            {
                tracing::warn!(attempts, view, "cw verify: undecodable block (nullify)");
            }
            return false;
        };
        let Some(header) = frame.header.as_ref() else {
            return false;
        };
        if header.rank != view || header.parent_selector != parent.as_ref() {
            if let Some(attempts) =
                crate::bounded_warn::due("cw verify: view or parent mismatch", &[], &[])
            {
                tracing::warn!(
                    attempts,
                    view,
                    rank = header.rank,
                    "cw verify: view or parent mismatch (nullify)"
                );
            }
            return false;
        }
        // The digest must bind to this frame's identity.
        if frame_digest(header) != Some(digest) {
            if let Some(attempts) = crate::bounded_warn::due("cw verify: digest mismatch", &[], &[])
            {
                tracing::warn!(
                    attempts,
                    view,
                    frame = header.frame_number,
                    "cw verify: digest mismatch (nullify)"
                );
            }
            return false;
        }
        // Structural + VDF/BLS validation.
        match self.verifier.validate(&frame) {
            Ok(true) => {
                // BIND THE BODY TO THE HEADER. The digest commits only
                // `header.output` (which binds `requests_root` via the VDF
                // challenge) — NOT the carried `frame.requests`. Two frames with
                // the same header but different bodies share one digest, and the
                // channel-3 BlockStore is overwrite + re-read at verify/finalize/
                // broadcast time, so without this an attacker submits a valid
                // header + tampered body under the agreed digest → the committee
                // materializes a body inconsistent with the certified
                // `requests_root` (state divergence / halt). Recompute + reject on
                // mismatch, mirroring the app-shard seam (`app_engine`) and the
                // gossip receive path.
                if !self
                    .verifier
                    .verify_global_requests_root(header, &frame.requests)
                {
                    if let Some(attempts) = crate::bounded_warn::due(
                        "cw verify: request body does not match certified",
                        &[],
                        &[],
                    ) {
                        tracing::warn!(
                            attempts,
                            view,
                            frame = header.frame_number,
                            "cw verify: request body does not match certified requests_root (nullify)"
                        );
                    }
                    return false;
                }
                // VERIFY THE PROVER ROOT AGAINST LOCAL STATE BEFORE SIGNING. The
                // prover_tree_commitment is a deterministic function of committed
                // state through N-1 — which a valid voter has already materialized —
                // so reproducing it is a cheap local read. FAIL CLOSED: nullify if it
                // differs (a genuine prover-tree FORK) OR if we can't reproduce it yet
                // (not materialized to N-1). Previously the seam only checked the
                // leader's proof was self-consistent with the leader's OWN declared
                // root, so a divergent leader's frame finalized and every follower
                // reconcile-stormed forever. Nullifying makes a fork HALT (no quorum
                // forms) and paces production to materialization. Genesis (frame ≤ 1)
                // is deterministic/degenerate — skip.
                let n = header.frame_number;
                if n > 1 {
                    match self.leader_provider.local_prover_root(n) {
                        Some(local) if local == header.prover_tree_commitment => {}
                        Some(local) => {
                            if let Some(attempts) =
                                crate::bounded_warn::due("cw verify: prover-tree fork", &[], &[])
                            {
                                tracing::warn!(
                                    attempts,
                                    view,
                                    frame = n,
                                    local = %hex::encode(&local),
                                    declared = %hex::encode(&header.prover_tree_commitment),
                                    "cw verify: prover_tree_commitment != local computation \
                                     (prover-tree FORK) — nullify"
                                );
                            }
                            // Note this vote-time fork for the archive prover-tree
                            // reconcile: no frame will materialize during a halt to
                            // set the mismatch flag. If GLOBAL stays stopped, the
                            // reconcile targets this root, which makes the halt
                            // self-healing (fork → refusal → reconcile → converge →
                            // unhalt) instead of a permanent stall.
                            if let Some(cb) = self.on_prover_fork.as_ref() {
                                // Pass the DECLARED state (the proposers' lineage) so
                                // the archive reconcile targets it — a forked outlier
                                // must converge to the proposers, not to its own
                                // finalized root (which no peer holds).
                                // Without a context its leader is not known.
                                cb(DeclaredState::refused(
                                    ForkTarget::declared_by(header),
                                    None,
                                ));
                            }
                            return false;
                        }
                        None => {
                            if let Some(attempts) = crate::bounded_warn::due(
                                "cw verify: parent not materialized",
                                &[],
                                &[],
                            ) {
                                tracing::warn!(
                                    attempts,
                                    view,
                                    frame = n,
                                    "cw verify: cannot reproduce prover root — parent (N-1) not \
                                     materialized locally (lag) — nullify",
                                );
                            }
                            return false;
                        }
                    }
                    // The certified world-state size every venue prices from
                    // must equal the size this voter recorded at N-1. Fail
                    // closed exactly like the prover root.
                    match self.leader_provider.local_world_state_size(n) {
                        Some(local) if local == header.world_state_size => {}
                        other => {
                            if let Some(attempts) = crate::bounded_warn::due(
                                "cw verify: world_state_size != local recorded size",
                                &[],
                                &[],
                            ) {
                                tracing::warn!(
                                    attempts,
                                    view,
                                    frame = n,
                                    local = ?other,
                                    declared = header.world_state_size,
                                    "cw verify: world_state_size != local recorded size at N-1 — nullify"
                                );
                            }
                            return false;
                        }
                    }
                }
                if !self.persist_candidate(&frame) {
                    return false;
                }
                self.block_meta
                    .lock()
                    .unwrap()
                    .insert(digest, header.frame_number);
                tracing::debug!(view, frame = header.frame_number, "cw verify: OK (vote)");
                true
            }
            other => {
                if let Some(attempts) =
                    crate::bounded_warn::due("cw verify: validate failed", &[], &[])
                {
                    tracing::warn!(attempts, view, frame = header.frame_number, result = ?other, "cw verify: validate failed (nullify)");
                }
                false
            }
        }
    }
}

// ---------------------------------------------------------------------------
// FrameSink
// ---------------------------------------------------------------------------

/// simplex channel id reserved for out-of-band block (frame-bytes) delivery.
/// Distinct from the engine's three channels (0=vote, 1=cert, 2=resolver); the
/// node's inbound router feeds channel-3 payloads into the [`BlockStore`] rather
/// than the engine.
pub const CW_BLOCK_CHANNEL: u64 = 3;

/// Ships frame bytes to the committee over the CW `:8340` transport on the
/// dedicated block channel. The peer's inbound router demuxes channel 3 into its
/// `BlockStore` so `verify` can find the block behind a proposed digest.
pub struct GlobalSeamSink {
    transport: Arc<dyn GlobalConsensusTransport>,
    peers: Arc<[FalconPublicKey]>,
}

impl GlobalSeamSink {
    pub fn new(
        transport: Arc<dyn GlobalConsensusTransport>,
        peers: Arc<[FalconPublicKey]>,
    ) -> Self {
        Self { transport, peers }
    }
}

impl FrameSink for GlobalSeamSink {
    fn broadcast(&self, _digest: Digest, bytes: Vec<u8>, recipients: Recipients<FalconPublicKey>) {
        // Expand recipients; the transport fans out to the whole committee
        // regardless, so `All` and a forward-subset both deliver safely.
        let to: Vec<FalconPublicKey> = match recipients {
            Recipients::All => self.peers.to_vec(),
            Recipients::Some(r) => r,
            Recipients::One(r) => vec![r],
        };
        self.transport.deliver(CW_BLOCK_CHANNEL, to, bytes);
    }

    fn propose(&self, view: u64, _digest: Digest, bytes: Vec<u8>) {
        self.transport
            .deliver_proposal(view, self.peers.to_vec(), bytes);
    }
}

// ---------------------------------------------------------------------------
// FrameFinalizer
// ---------------------------------------------------------------------------

/// Hook the node supplies to bump head atomics / `CurrentFrame` when a frame
/// finalizes (so PeerInfo advertises the real head, catch-up starts from the
/// right point, and status reflects progress). Called with `(frame_number, rank)`.
pub type HeadHook = Arc<dyn Fn(u64, u64) + Send + Sync>;

/// How long the checks of a certified frame's bodies may take before they are
/// warned of.
pub(crate) const SLOW_CHECKS: std::time::Duration = std::time::Duration::from_secs(1);

/// The checks of the bodies held for one reported certificate. They run inside
/// the voter, which sends no vote meanwhile; the writes that follow them are
/// timed apart ([`timed_write`]).
#[derive(Default)]
pub(crate) struct BodyChecks {
    /// Bodies checked, and their bytes.
    pub(crate) bodies: usize,
    pub(crate) bytes: usize,
    pub(crate) took: std::time::Duration,
    /// The frame number of the body that passed.
    pub(crate) frame: Option<u64>,
}

impl BodyChecks {
    pub(crate) fn time<T>(&mut self, check: impl FnOnce() -> T) -> T {
        let started = std::time::Instant::now();
        let checked = check();
        self.took += started.elapsed();
        checked
    }
}

/// Hands finalized frames to execution; writes candidates on notarize.
pub struct GlobalSeamFinalizer {
    clock_store: Arc<dyn ClockStore>,
    /// Hand finalized frames to the node's existing global-materializer worker
    /// (which commits the CRDT/prover tree, verifies the root, evicts, marks
    /// bundles consumed, and drives split/merge rebalance). Reuses the exact
    /// same `(frame, frame_number)` channel the quil-consensus path fed, so no
    /// materialize logic is duplicated. Materialize MUST run off the consensus
    /// task — a slow commit must not stall the engine.
    mat_job_tx: tokio::sync::mpsc::UnboundedSender<(GlobalFrame, u64)>,
    /// Head atomics / CurrentFrame and proposer-only gossip. With a pipeline,
    /// the worker announces only after the frame is published.
    announcer: crate::global_finalization::FinalizedFrameAnnouncer,
    /// Atomic mode: keep the certified body as a durable candidate and queue
    /// it; the worker publishes clock and execution state together.
    pipeline: Option<Arc<crate::global_finalization::GlobalFinalizationPipeline>>,
    /// Finalizations reported without their body
    /// ([`Self::await_unheld`]).
    unheld: Mutex<crate::unheld_finalization::UnheldFinalizations>,
    /// Those finalizations and their bodies that arrived later, for the
    /// summary line ([`Self::report_late_bodies`]).
    late_bodies: Mutex<crate::unheld_finalization::LateBodies>,
    /// Authenticates a certified body this node never verified
    /// ([`FrameFinalizer::authenticates`]); without it no such body is
    /// taken.
    verifier: Option<Arc<GlobalFrameVerifier>>,
    /// The bodies authenticated for the certificate being reported.
    checks: Mutex<BodyChecks>,
    /// [`SLOW_CHECKS`], or a test's own.
    slow_checks: std::time::Duration,
}

impl GlobalSeamFinalizer {
    pub fn new(
        clock_store: Arc<dyn ClockStore>,
        mat_job_tx: tokio::sync::mpsc::UnboundedSender<(GlobalFrame, u64)>,
        head_hook: HeadHook,
        global_frame_publisher: Option<Arc<dyn Fn(Vec<u8>) + Send + Sync>>,
        local_prover_address: Vec<u8>,
    ) -> Self {
        Self {
            clock_store,
            mat_job_tx,
            announcer: crate::global_finalization::FinalizedFrameAnnouncer::new(
                head_hook,
                global_frame_publisher,
                local_prover_address,
            ),
            pipeline: None,
            unheld: Mutex::default(),
            late_bodies: Mutex::default(),
            verifier: None,
            checks: Mutex::default(),
            slow_checks: SLOW_CHECKS,
        }
    }

    /// Authenticate with `verifier` the certified bodies this node did not
    /// verify before it takes one.
    pub fn with_verifier(mut self, verifier: Arc<GlobalFrameVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    pub fn with_pipeline(
        mut self,
        pipeline: Option<Arc<crate::global_finalization::GlobalFinalizationPipeline>>,
    ) -> Self {
        self.pipeline = pipeline;
        self
    }

    fn turns(&self) -> Option<&crate::global_turn::GlobalTurns> {
        self.pipeline.as_ref().map(|pipeline| pipeline.turns())
    }

    /// The checks made so far for the certificate now reported, whose body is
    /// `body`.
    fn take_checks(&self, body: Option<&[u8]>) -> BodyChecks {
        let mut held = self.checks.lock().unwrap_or_else(|e| e.into_inner());
        let mut checks = std::mem::take(&mut *held);
        // One this node verified before is not authenticated again.
        if let Some(body) = body.filter(|_| checks.bodies == 0) {
            (checks.bodies, checks.bytes) = (1, body.len());
        }
        checks
    }

    /// Warn, bounded, when the `checks` for the `report` of `view` held the
    /// voter for long.
    fn warn_of_slow_checks(&self, report: &'static str, view: u64, checks: &BodyChecks) {
        if checks.took <= self.slow_checks {
            return;
        }
        let reason = "slow checks of certified GLOBAL bodies";
        if let Some(attempts) = crate::bounded_warn::due(reason, report.as_bytes(), &[]) {
            tracing::warn!(
                attempts,
                report,
                view,
                frame = checks.frame,
                bodies = checks.bodies,
                bytes = checks.bytes,
                ms = checks.took.as_millis() as u64,
                scope = "local",
                action =
                    "check this node's CPU load: votes wait for these checks; several bodies, \
                          or no frame named, mean that another GLOBAL member sent bodies the \
                          committee did not certify",
                "GLOBAL consensus waited for the checks of a certified frame's bodies"
            );
        }
    }

    /// Write the notarized (uncommitted) frame `bytes` as a candidate so a
    /// later `propose` can build on this tip before it finalizes (the leader
    /// provider resolves the parent from committed-or-candidate).
    fn keep_notarized(&self, view: u64, digest: Digest, bytes: &[u8], checks: &mut BodyChecks) {
        let Ok(frame) = checks.time(|| decode_global_frame(bytes)) else {
            return;
        };
        let Some(header) = frame.header.as_ref() else {
            return;
        };
        if header.rank != view
            || frame_digest(header) != Some(digest)
            || !checks.time(|| {
                crate::frame_validator::global_frame_body_matches_requests_root(
                    header,
                    &frame.requests,
                )
            })
        {
            if let Some(attempts) = crate::bounded_warn::due(
                "cw notarize: frame differs from reported proposal",
                &[],
                &[],
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    "cw notarize: frame differs from reported proposal"
                );
            }
            return;
        }
        checks.frame = Some(header.frame_number);
        if let Some(turns) = self.turns() {
            turns.certified(view, bytes.len());
        }
        let stored = timed_write(
            "notarized GLOBAL candidate",
            header.frame_number,
            bytes.len(),
            || {
                self.clock_store
                    .put_global_clock_frame_candidate(&frame, &NoopTxn)
            },
        );
        crate::bounded_warn::note_retry(
            NOTARIZED_CANDIDATE,
            header.frame_number,
            stored.as_ref().err(),
        );
    }
}

impl FrameFinalizer for GlobalSeamFinalizer {
    fn on_votes(&self, view: u64, quorum: bool) {
        if let Some(turns) = self.turns() {
            turns.votes(view, quorum, std::time::Instant::now());
        }
    }

    fn on_notarized(&self, view: u64, digest: Digest, bytes: Option<Vec<u8>>) {
        let mut checks = self.take_checks(bytes.as_deref());
        if let Some(bytes) = bytes {
            self.keep_notarized(view, digest, &bytes, &mut checks);
        }
        self.warn_of_slow_checks("notarization", view, &checks);
    }

    fn on_finalized(
        &self,
        view: u64,
        digest: Digest,
        bytes: Option<Vec<u8>>,
        cert: Option<Vec<u8>>,
        _locally_verified: bool,
    ) {
        let now = std::time::Instant::now();
        self.report_late_bodies(now);
        let mut checks = self.take_checks(bytes.as_deref());
        // Certificate-only replicas may not have locally verified these bytes,
        // so retain the context-free body re-bind check below at the persistence
        // boundary regardless of `_locally_verified`.
        let Some(bytes) = bytes else {
            if let Some(attempts) =
                crate::bounded_warn::due("cw finalize: finalized block body not held", &[], &[])
            {
                tracing::warn!(
                    attempts,
                    view,
                    "cw finalize: finalized block body not held locally; relying on peers"
                );
            }
            // Proposals and votes above it wait for its body or publication.
            if let Ok(mut unheld) = self.unheld.lock() {
                unheld.note(view, digest, cert, now);
            }
            if let Ok(mut late) = self.late_bodies.lock() {
                late.unheld(now);
            }
            self.warn_of_slow_checks("finalization", view, &checks);
            return;
        };
        self.finalize_body(view, digest, &bytes, cert, &mut checks);
        self.warn_of_slow_checks("finalization", view, &checks);
    }

    /// A body this node never verified is taken only if it authenticates as
    /// a voter would check it: the first body held under a digest may be
    /// another member's, with the leader's output but its own frame number,
    /// parent or roots.
    fn authenticates(&self, view: u64, digest: &Digest, bytes: &[u8]) -> bool {
        self.verifier.as_ref().is_some_and(|verifier| {
            let mut checks = self.checks.lock().unwrap_or_else(|e| e.into_inner());
            checks.bodies += 1;
            checks.bytes += bytes.len();
            checks.time(|| global_body_authenticates(verifier, Some(view), digest, bytes))
        })
    }
}

impl GlobalSeamFinalizer {
    /// A body of `digest`, `bytes` long, arrived over the block channel from
    /// the sender `name` labels: counted if its finalization was reported
    /// without it.
    fn body_arrived(&self, digest: &Digest, bytes: usize, name: impl FnOnce() -> String) {
        let now = std::time::Instant::now();
        let lag = self
            .unheld
            .lock()
            .ok()
            .and_then(|mut unheld| unheld.body_arrived(digest, now));
        if let (Some(lag), Ok(mut late)) = (lag, self.late_bodies.lock()) {
            late.arrived(&name(), lag, bytes, now);
        }
    }

    /// Log the summary of late bodies once its interval has passed.
    fn report_late_bodies(&self, now: std::time::Instant) {
        let Some(summary) = self
            .late_bodies
            .lock()
            .ok()
            .and_then(|mut late| late.due(now))
        else {
            return;
        };
        tracing::info!(
            interval_s = summary.interval.as_secs(),
            finalized_without_body = summary.unheld,
            late_bodies = summary.late,
            senders = %summary.senders,
            scope = "link",
            action = "check",
            check = "each sender's blocks reached this node only after the committee finalized \
                     them from votes; a sender with many, or with lags of seconds, has a slow link \
                     to this node: check the round trip and the sender's uplink to it; a finalized \
                     frame whose body did not arrive came from its publication",
            "GLOBAL block bodies arrived after this node finalized their frame"
        );
    }

    /// Take the finalized body `bytes` of `digest` at `view`: queue it for
    /// atomic publication or write it canonically. False when it is refused
    /// (it does not decode or does not match the finalized proposal). Its
    /// checks are added to `checks`.
    fn finalize_body(
        &self,
        view: u64,
        digest: Digest,
        bytes: &[u8],
        cert: Option<Vec<u8>>,
        checks: &mut BodyChecks,
    ) -> bool {
        let Ok(mut frame) = checks.time(|| decode_global_frame(bytes)) else {
            if let Some(attempts) = crate::bounded_warn::due(
                "cw finalize: finalized block body does not decode",
                &[],
                &[],
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    "cw finalize: finalized block body does not decode"
                );
            }
            return false;
        };
        let Some(header) = frame.header.as_ref() else {
            return false;
        };
        if header.rank != view || frame_digest(header) != Some(digest) {
            if let Some(attempts) = crate::bounded_warn::due(
                "cw finalize: frame differs from finalized proposal",
                &[],
                &[],
            ) {
                tracing::warn!(
                    attempts,
                    view,
                    "cw finalize: frame differs from finalized proposal"
                );
            }
            return false;
        }
        // Re-bind the body to the header at FINALIZE, not just at verify. The
        // block bytes are re-read from the shared (overwrite-able) BlockStore by
        // digest, so a body swapped in AFTER this node voted would otherwise be
        // materialized. Recompute the requests root and drop on mismatch — the
        // "post-verification body swap" guard the app-shard seam also has.
        if let Some(h) = frame.header.as_ref() {
            if !checks.time(|| {
                crate::frame_validator::global_frame_body_matches_requests_root(h, &frame.requests)
            }) {
                if let Some(attempts) = crate::bounded_warn::due(
                    "cw finalize: request body does not match certified",
                    &[],
                    &[],
                ) {
                    tracing::warn!(
                        attempts,
                        frame = h.frame_number,
                        "cw finalize: request body does not match certified requests_root — dropping"
                    );
                }
                return false;
            }
            checks.frame = Some(h.frame_number);
            if let Some(turns) = self.turns() {
                turns.certified(view, bytes.len());
            }
        }
        // Attach the simplex FINALIZATION cert to the frame header so followers
        // can verify this CW-finalized global frame against the fixed global
        // committee (genesis archives) rather than trusting VDF + the archive
        // source alone. Rides in the sig field's `signature` bytes with the CWCT
        // magic; `GlobalFrameVerifier` (poller path) detects + verifies it. The
        // cert isn't needed for coverage (the archives ARE the committee), but
        // delivering it makes synced global frames self-verifying.
        if let Some(cert) = cert.filter(|c| !c.is_empty()) {
            if let Some(h) = frame.header.as_mut() {
                h.public_key_signature_bls48581 =
                    Some(quil_types::proto::keys::Bls48581AggregateSignature {
                        public_key: Some(quil_types::proto::keys::Bls48581g2PublicKey {
                            key_value: Vec::new(),
                        }),
                        signature: quil_cw_consensus::app_cert::wrap_cert_for_header(&cert),
                        bitmask: Vec::new(),
                    });
            }
        }
        let frame_number = match frame.header.as_ref() {
            Some(h) => h.frame_number,
            None => return false,
        };
        // Beyond the admission window (a stalled worker), keep the legacy
        // order so the unresolved-candidate tail stays bounded for restarts.
        if let Some(pipeline) = self.pipeline.as_ref().filter(|p| p.admits(frame_number)) {
            // The certified body survives a restart as a candidate. The
            // canonical clock, head and gossip wait for atomic publication.
            // A failed durable write still queues it: publication is atomic,
            // and only restart recovery depends on the candidate.
            let stored = timed_write(
                "finalized GLOBAL candidate",
                frame_number,
                prost::Message::encoded_len(&frame),
                || {
                    self.clock_store
                        .put_global_clock_frame_candidate(&frame, &NoopTxn)
                },
            );
            crate::bounded_warn::note_retry(
                FINALIZED_CANDIDATE,
                frame_number,
                stored.as_ref().err(),
            );
            pipeline.offer(frame.clone());
            let _ = self.mat_job_tx.send((frame, frame_number));
            return true;
        }
        // A journal replay after a restart finalizes again the frames the
        // canonical clock already holds (every restart re-finalized the head).
        // Rewriting and re-announcing them is redundant. A different frame at
        // that height means the canonical record diverged from consensus; the
        // certified frame replaces it, loudly.
        if let Ok(stored) = self.clock_store.get_global_clock_frame(frame_number) {
            let identity = |frame: &GlobalFrame| {
                frame
                    .header
                    .as_ref()
                    .and_then(|h| quil_crypto::poseidon::hash_bytes_to_32(&h.output).ok())
            };
            if identity(&stored).is_some() && identity(&stored) == identity(&frame) {
                tracing::debug!(
                    frame = frame_number,
                    view,
                    "finalized GLOBAL frame is already canonical (journal replay)"
                );
                let _ = self.mat_job_tx.send((frame, frame_number));
                return true;
            }
            tracing::error!(frame = frame_number, view,
                "finalized GLOBAL frame differs from the canonical record at its height; replacing the record");
        } else if self.pipeline.is_some() {
            if let Some(attempts) =
                crate::bounded_warn::due("finalized GLOBAL frame beyond the admission", &[], &[])
            {
                tracing::warn!(
                    attempts,
                    frame = frame_number,
                    view,
                    "finalized GLOBAL frame beyond the admission window: writing it canonically"
                );
            }
        }
        // Its turn line waits for its execution, as a queued frame's does.
        if let Some(pipeline) = self.pipeline.as_ref() {
            pipeline.note_recorded(&frame);
        }
        // Durable commit, bump head atomics and gossip (proposer only), then
        // hand off to the materialize worker (non-blocking send; the worker
        // materializes in finalize order).
        let stored = timed_write(
            "finalized GLOBAL frame",
            frame_number,
            prost::Message::encoded_len(&frame),
            || self.clock_store.put_global_clock_frame(&frame, &NoopTxn),
        );
        crate::bounded_warn::note_retry(FINALIZED_FRAME, frame_number, stored.as_ref().err());
        if stored.is_err() {
            return false;
        }
        self.announcer.announce(&frame);
        let _ = self.mat_job_tx.send((frame, frame_number));
        true
    }
}

impl GlobalSeamFinalizer {
    /// Before a proposal or vote for `context` executes its parent, on an
    /// archive whose publication ingests application frames first: hand each
    /// finalization below the parent that was reported without its body, and
    /// whose body `body` now reads, to publication, and say whether to wait
    /// for one still unheld. `published` reads the rank of the published GLOBAL
    /// head. `Some((view, since))` while the proposal or vote waits for the
    /// finalization at `view`, reported `since` ago, at most `patience`; then
    /// it proceeds as before ([`crate::unheld_finalization`]).
    pub(crate) fn await_unheld(
        &self,
        context: ProposalContext,
        published: impl FnOnce() -> u64,
        body: impl Fn(&Digest) -> Option<Vec<u8>>,
        patience: std::time::Duration,
    ) -> Option<(u64, std::time::Duration)> {
        use crate::unheld_finalization::Decision;
        let now = std::time::Instant::now();
        let (published_ended, arrived) = {
            let mut unheld = self.unheld.lock().ok()?;
            if unheld.is_empty() {
                return None;
            }
            let ended = unheld.published_through(published(), now);
            (ended, unheld.arrived(context.parent_view, body))
        };
        // Publication takes the pipeline and clock locks: never under this one.
        let outcomes: Vec<_> = arrived
            .into_iter()
            .map(|(arrived, bytes)| {
                // Not the voter's checks: a proposal or vote of its own waits.
                let taken = self.finalize_body(
                    arrived.view,
                    arrived.digest,
                    &bytes,
                    arrived.cert,
                    &mut BodyChecks::default(),
                );
                (arrived.view, taken, bytes)
            })
            .collect();
        let mut unheld = self.unheld.lock().ok()?;
        let mut ended: Vec<_> = published_ended
            .into_iter()
            .map(|ended| (ended, "it published"))
            .collect();
        for (view, taken, bytes) in outcomes {
            if taken {
                ended.extend(
                    unheld
                        .taken(view, now)
                        .map(|ended| (ended, "its body arrived and was queued to publish")),
                );
            } else {
                unheld.refused(view, &bytes);
            }
        }
        let (decision, overran) = unheld.decide(context.parent_view, patience, now);
        drop(unheld);
        for (ended, how) in ended {
            if let Some(waited) = ended.waited {
                tracing::info!(
                    view = context.view,
                    finalized_view = ended.view,
                    waited_ms = waited.as_millis() as u64,
                    past_patience = ended.overran,
                    "GLOBAL proposals and votes no longer wait for a finalized frame this node held only \
                     the certificate of: {how}"
                );
            }
        }
        for (finalized_view, since) in overran {
            tracing::warn!(
                view = context.view,
                parent_view = context.parent_view,
                finalized_view,
                waited_s = since.as_secs(),
                scope = "local",
                action = "check",
                check = "this node received the frame's body neither from the block channel nor from the \
                         archive poller; it now proposes and votes on its private execution of the parent, \
                         which other archives may refuse until the frame publishes; check this node's \
                         archive poller lines and its block deliveries from the other GLOBAL provers",
                "GLOBAL proposals and votes stop waiting for a finalized frame this node holds only the certificate of"
            );
        }
        match decision {
            Decision::Proceed => None,
            Decision::Wait {
                view: finalized_view,
                since,
                began,
            } => {
                if began {
                    tracing::info!(
                        view = context.view,
                        parent_view = context.parent_view,
                        finalized_view,
                        patience_s = patience.as_secs(),
                        "GLOBAL proposals and votes wait for a finalized frame this node holds only the \
                         certificate of: executing above it first would miss the application frames its \
                         publication ingests; the wait ends when its body arrives or the archive poller \
                         publishes it, at most patience_s after its finalization"
                    );
                }
                Some((finalized_view, since))
            }
        }
    }
}

#[cfg(test)]
#[path = "cw_global_finalizer_tests.rs"]
mod finalizer_tests;

// ---------------------------------------------------------------------------
// Live activation orchestration. Assembles the simplex-backed global
// consensus from real dependencies and exposes the minimal contract the node
// must satisfy (implement `GlobalConsensusTransport`, feed inbound RPC into the
// returned `inbound` senders).
// ---------------------------------------------------------------------------

use quil_cw_consensus::adapters::BlockStore;
use quil_cw_consensus::engine_host::{spawn_global_host, GlobalEngineParams};
use quil_cw_consensus::falcon_simplex::SimplexFalconScheme;

/// Carries simplex's consensus channel messages over the node's `:8340`
/// transport. The node implements this (over `DirectGlobalConsensusPublisher`),
/// tagging `channel` so the receiving peer can demux back to the right channel.
pub trait GlobalConsensusTransport: Send + Sync + 'static {
    /// Deliver a simplex message on `channel` (0=vote, 1=certificate,
    /// 2=resolver) to `recipients` over `:8340`.
    fn deliver(&self, channel: u64, recipients: Vec<FalconPublicKey>, bytes: Vec<u8>);

    /// Deliver this node's own block of `view` to `recipients`; the node's
    /// transport logs how many of them it reached.
    fn deliver_proposal(&self, _view: u64, recipients: Vec<FalconPublicKey>, bytes: Vec<u8>) {
        self.deliver(CW_BLOCK_CHANNEL, recipients, bytes);
    }
}

/// The node's handle to the running simplex-backed global consensus. On each
/// inbound `:8340` message the node demuxes the channel id:
/// - channels 0/1/2 (vote/cert/resolver) → `inbound[channel].send(...)`;
/// - channel 3 (block) → `ingest_block(sender, bytes)` (feeds the shared
///   `BlockStore`).
pub struct GlobalConsensusCwHandle {
    pub inbound: [tokio::sync::mpsc::UnboundedSender<
        quil_cw_consensus::p2p_bridge::Message<FalconPublicKey>,
    >; 3],
    /// Feed a peer-delivered frame's canonical bytes into the engine's
    /// `BlockStore` (so `verify` finds the block behind a proposed digest) and
    /// leave its parent-height metadata untouched. Drops malformed bytes.
    /// Takes the sender's committee key and the bytes.
    pub ingest_block: Arc<dyn Fn(&FalconPublicKey, Vec<u8>) + Send + Sync>,
    /// Record each inbound consensus message's sender here, for the GLOBAL
    /// stall watch ([`crate::global_stall`]).
    pub contact: Arc<crate::global_stall::GlobalContact>,
}

/// The finalizer a GLOBAL consensus host reports to. It authenticates with
/// `verifier` a certified body this node did not verify before it takes
/// one; without it, no such body is taken.
fn host_finalizer(
    clock_store: Arc<dyn ClockStore>,
    mat_job_tx: tokio::sync::mpsc::UnboundedSender<(GlobalFrame, u64)>,
    head_hook: HeadHook,
    global_frame_publisher: Option<Arc<dyn Fn(Vec<u8>) + Send + Sync>>,
    local_prover_address: Vec<u8>,
    pipeline: Option<Arc<crate::global_finalization::GlobalFinalizationPipeline>>,
    verifier: Arc<GlobalFrameVerifier>,
) -> GlobalSeamFinalizer {
    GlobalSeamFinalizer::new(
        clock_store,
        mat_job_tx,
        head_hook,
        global_frame_publisher,
        local_prover_address,
    )
    .with_pipeline(pipeline)
    .with_verifier(verifier)
}

/// Assemble + start the simplex-backed global consensus from real dependencies.
/// Must be called from within the node's tokio runtime (spawns the outbound
/// drain task there); the engine itself runs on its own runtime thread.
///
/// `mat_job_tx` is the node's existing global-materializer channel (reused so
/// finalized frames run through the same commit/evict/rebalance worker). The
/// block bytes are shipped by the sink over the CW transport (channel 3); the
/// node must route inbound channel-3 payloads back into `ingest_block`.
#[allow(clippy::too_many_arguments)]
pub fn activate_global_consensus_cw(
    scheme: SimplexFalconScheme,
    peers: Arc<[FalconPublicKey]>,
    leader_provider: Arc<dyn LeaderProvider<GlobalState>>,
    verifier: Arc<GlobalFrameVerifier>,
    clock_store: Arc<dyn ClockStore>,
    // The stored GLOBAL head, which the caller has read: a failed read here
    // would end the activation, which only a restart retries. `None` for a
    // fresh store.
    recovery_head: Option<GlobalFrame>,
    mat_job_tx: tokio::sync::mpsc::UnboundedSender<(GlobalFrame, u64)>,
    head_hook: HeadHook,
    filter: Vec<u8>,
    epoch: u64,
    genesis_digest: quil_cw_consensus::adapters::Digest,
    genesis_frame_number: u64,
    leader_timeout_secs: u64,
    transport: Arc<dyn GlobalConsensusTransport>,
    // Persistent simplex-journal directory (see `spawn_global_host`). A stable
    // path under the node's data dir so consensus resumes across restarts
    // instead of replaying from the migration head.
    storage_directory: std::path::PathBuf,
    // GOSSIP publisher for finalized global frames (proposer-only), + this node's
    // prover address for the proposer gate. `None` publisher disables gossip
    // dissemination (regulars then rely on the RPC poller).
    global_frame_publisher: Option<Arc<dyn Fn(Vec<u8>) + Send + Sync>>,
    local_prover_address: Vec<u8>,
    // Called from the vote seam's `verify` when it nullifies on a prover-tree
    // FORK, and where a proposal's parent state is this node's — wired to the
    // materializer's `note_declared_state` so the archive reconcile can target
    // its root if the halt lasts — and when the prover tree is partly pulled.
    // `None` disables (tests/regulars).
    on_prover_fork: Option<Arc<dyn Fn(DeclaredState) + Send + Sync>>,
    selected_execution: Arc<crate::frame_materializer::GlobalParentExecutor>,
    // Atomic finalization: the finalizer queues certified bodies for the
    // materializer worker instead of writing the canonical clock first.
    pipeline: Option<Arc<crate::global_finalization::GlobalFinalizationPipeline>>,
    // How logs name each member of `peers` (same order), such as its peer
    // ID tail; a member without one is named by its key's tail.
    member_labels: Vec<String>,
) -> quil_types::error::Result<GlobalConsensusCwHandle> {
    // How the block ingress names a sender: by its label, as the stall watch
    // names it.
    let member_names: Vec<(FalconPublicKey, String)> = peers
        .iter()
        .cloned()
        .zip(member_labels.iter().cloned())
        .collect();
    // Operator signals: the GLOBAL stall watch reads the votes consensus
    // reports and when each member was last heard. Logging state only.
    let liveness = Arc::new(quil_cw_consensus::adapters::Liveness::default());
    let (contact, watch) = {
        use quil_cw_consensus::_crypto::certificate::Scheme as _;
        use quil_cw_consensus::_utils::ordered::Quorum as _;
        let participants = scheme.participants();
        let labels = participants
            .iter()
            .map(|member| {
                peers
                    .iter()
                    .position(|peer| peer == member)
                    .and_then(|index| member_labels.get(index).cloned())
                    .unwrap_or_else(|| crate::global_stall::tail(&hex::encode(member)))
            })
            .collect();
        // The quorum consensus counts votes against (`batcher/round.rs`).
        let quorum = participants.quorum::<quil_cw_consensus::_utils::N3f1>() as usize;
        let timeouts = GlobalEngineParams::new("global", epoch, genesis_digest)
            .with_leader_timeout_secs(leader_timeout_secs);
        let watch = crate::global_stall::GlobalWatch::new(
            labels,
            scheme.me().map(usize::from),
            quorum,
            epoch,
            timeouts.leader_timeout,
            timeouts.timeout_retry,
        );
        (
            Arc::new(crate::global_stall::GlobalContact::new(
                participants.iter().cloned(),
            )),
            watch,
        )
    };
    // Shared block store: `propose` inserts our own frame; the node inserts
    // peer-delivered frames via `ingest_block`; `verify`/`Relay`/`Reporter`
    // read it.
    let store = BlockStore::with_limits(
        quil_cw_consensus::adapters::BlockStoreLimits::global(),
        "GLOBAL",
    );

    // The finalizer is built first: the proposer hands it the bodies of
    // finalizations reported without them once they arrive.
    let finalizer = Arc::new(host_finalizer(
        clock_store.clone(),
        mat_job_tx,
        head_hook,
        global_frame_publisher,
        local_prover_address,
        pipeline,
        verifier.clone(),
    ));
    // Seams over real state. The proposer keeps a clock-store handle so it can
    // recover the parent frame number from the latest committed head when the
    // in-memory block map misses it after a restart.
    let proposer = GlobalSeamProposer::new(
        leader_provider,
        verifier,
        filter,
        clock_store.clone(),
        on_prover_fork,
    )
    .with_block_store(store.clone())
    .with_selected_execution(selected_execution)
    .with_finalizer(finalizer.clone());
    let proposer = Arc::new(proposer);
    // Seed the parent map so the FIRST proposal resolves the genesis parent's
    // frame number (block_meta is otherwise empty → prior_frame_number 0).
    proposer.note_frame(genesis_digest, genesis_frame_number);
    let sink = Arc::new(GlobalSeamSink::new(transport.clone(), peers.clone()));
    let mut recovered = proposer.recover_pending(recovery_head, &store)?;
    tracing::info!(
        candidates = recovered.len(),
        "restored GLOBAL consensus bodies before journal replay"
    );

    // Rebuild a failed host only after it joins. The transport routes, fixed
    // committee, body store and on-disk journal survive every replacement.
    let inbound = crate::cw_host_supervisor::supervise_global_host(
        {
            let proposer = proposer.clone();
            let sink = sink.clone();
            let store = store.clone();
            let liveness = liveness.clone();
            move |shutdown| {
                spawn_global_host(
                    scheme.clone(),
                    peers.clone(),
                    proposer.clone(),
                    sink.clone(),
                    finalizer.clone(),
                    store.clone(),
                    {
                        // The vote ledger is the host's, beside the journal:
                        // a restored, copied or wiped store starts the seat
                        // cold.
                        let mut params = GlobalEngineParams::new("global", epoch, genesis_digest)
                            .with_leader_timeout_secs(leader_timeout_secs);
                        params.liveness = Some(liveness.clone());
                        params
                    },
                    Some(storage_directory.clone()),
                    Some(shutdown),
                )
            }
        },
        transport,
    );
    crate::global_stall::spawn(watch, Arc::downgrade(&contact), liveness);

    // Another member may have stopped after voting but before keeping the old
    // candidate. Re-advertise this bounded recovered tail until finalized. The
    // receiver still authenticates it against the consensus-selected digest.
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(8));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut index = 0usize;
        while !recovered.is_empty() {
            tick.tick().await;
            if let Ok(head) = clock_store.get_latest_global_clock_frame() {
                if let Some(header) = head.header {
                    recovered.retain(|(number, _, _)| *number > header.frame_number);
                }
            }
            if recovered.is_empty() {
                break;
            }
            index %= recovered.len();
            let (_, digest, bytes) = &recovered[index];
            sink.broadcast(*digest, bytes.clone(), Recipients::All);
            index += 1;
        }
    });

    // Peer ingress can store candidates, but cannot change trusted heights.
    let ingest_block = proposer.peer_ingress(store.clone(), move |sender| {
        member_names
            .iter()
            .find(|(member, _)| member == sender)
            .map(|(_, name)| name.clone())
            .unwrap_or_else(|| crate::global_stall::tail(&hex::encode(sender)))
    });

    Ok(GlobalConsensusCwHandle {
        inbound,
        ingest_block,
        contact,
    })
}

#[cfg(test)]
#[path = "cw_global_reporter_tests.rs"]
mod reporter_tests;

#[cfg(test)]
mod ingress_tests {
    use super::*;

    struct NoProposal;
    impl LeaderProvider<GlobalState> for NoProposal {
        fn get_next_leaders(
            &self,
            _: Option<&State<GlobalState>>,
        ) -> quil_types::error::Result<Vec<Vec<u8>>> {
            unreachable!()
        }
        fn prove_next_state(
            &self,
            _: u64,
            _: &[u8],
            _: u64,
            _: &Vec<u8>,
        ) -> quil_types::error::Result<State<GlobalState>> {
            unreachable!()
        }
    }

    #[test]
    fn peer_ingress_preserves_validated_parent_height() {
        let proposer = Arc::new(GlobalSeamProposer::new(
            Arc::new(NoProposal),
            Arc::new(GlobalFrameVerifier::new(Arc::new(
                quil_crypto::WesolowskiFrameProver::new(2048),
            ))),
            vec![],
            Arc::new(quil_store::testing::InMemoryClockStore::new()),
            None,
        ));
        let store = BlockStore::new();
        let ingress = proposer.peer_ingress(store.clone(), |_| "…peer".into());
        let leader = FalconPublicKey::from_bytes(&[7; 897]).unwrap();
        let member = FalconPublicKey::from_bytes(&[8; 897]).unwrap();
        let mut frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 7,
                output: vec![3; 516],
                ..Default::default()
            }),
            ..Default::default()
        };
        let digest = frame_digest(frame.header.as_ref().unwrap()).unwrap();
        let honest = encode_global_frame(&frame).unwrap();
        proposer.note_frame(digest, 7);
        ingress(&leader, honest.clone());
        assert_eq!(store.get(&digest), Some(honest.clone()));
        frame.header.as_mut().unwrap().frame_number = u64::MAX / 2;
        assert_eq!(frame_digest(frame.header.as_ref().unwrap()), Some(digest));
        let forged = encode_global_frame(&frame).unwrap();
        ingress(&member, forged.clone());
        // The first body stays; another member's different later one waits
        // beside it, and that member's later bodies are not held.
        assert_eq!(store.get(&digest), Some(honest.clone()));
        assert_eq!(
            store.candidates(&digest),
            vec![honest.clone(), forged.clone()]
        );
        for n in 0..4u64 {
            frame.header.as_mut().unwrap().frame_number = u64::MAX / 3 + n;
            ingress(&member, encode_global_frame(&frame).unwrap());
        }
        assert_eq!(
            store.candidates(&digest),
            vec![honest.clone(), forged.clone()],
            "one body per member"
        );
        assert_eq!(proposer.selected_parent_number(digest), Some(7));
        store.seal(digest, honest.clone());
        ingress(&member, forged);
        assert_eq!(store.candidates(&digest), vec![honest]);
        ingress(&leader, vec![0xff]);
        assert_eq!(proposer.selected_parent_number(digest), Some(7));
        frame.header.as_mut().unwrap().output = vec![4; 516];
        let unknown = frame_digest(frame.header.as_ref().unwrap()).unwrap();
        ingress(&leader, encode_global_frame(&frame).unwrap());
        assert_eq!(proposer.selected_parent_number(unknown), None);
    }

    /// A block arriving after its frame finalized from votes alone is
    /// counted once, for its sender, with its lag.
    #[test]
    fn a_block_arriving_after_its_finalization_is_counted_for_its_sender() {
        use crate::unheld_finalization::LATE_BODY_SUMMARY_INTERVAL;
        let (mat_job_tx, _jobs) = tokio::sync::mpsc::unbounded_channel();
        let finalizer = Arc::new(GlobalSeamFinalizer::new(
            Arc::new(quil_store::testing::InMemoryClockStore::new()),
            mat_job_tx,
            Arc::new(|_, _| {}),
            None,
            vec![],
        ));
        let proposer = Arc::new(
            GlobalSeamProposer::new(
                Arc::new(NoProposal),
                Arc::new(GlobalFrameVerifier::new(Arc::new(
                    quil_crypto::WesolowskiFrameProver::new(2048),
                ))),
                vec![],
                Arc::new(quil_store::testing::InMemoryClockStore::new()),
                None,
            )
            .with_finalizer(finalizer.clone()),
        );
        let sender = FalconPublicKey::from_bytes(&[7; 897]).unwrap();
        let ingress = proposer.peer_ingress(BlockStore::new(), |_| "…erXRHA".into());
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 7,
                rank: 7,
                output: vec![3; 516],
                ..Default::default()
            }),
            ..Default::default()
        };
        let digest = frame_digest(frame.header.as_ref().unwrap()).unwrap();
        let bytes = encode_global_frame(&frame).unwrap();

        ingress(&sender, bytes.clone());
        finalizer.on_finalized(7, digest, None, None, false);
        ingress(&sender, bytes.clone());
        ingress(&sender, bytes);

        let summary = finalizer
            .late_bodies
            .lock()
            .unwrap()
            .due(std::time::Instant::now() + LATE_BODY_SUMMARY_INTERVAL)
            .expect("a summary is due");
        assert_eq!((summary.unheld, summary.late), (1, 1));
        assert!(
            summary.senders.starts_with("…erXRHA 1 max_lag="),
            "{}",
            summary.senders
        );
    }

    /// Bundles and requests a GLOBAL frame may carry: the selected-parent
    /// executor refuses a frame past them (`max_frame_items`).
    const FRAME_ITEMS: usize = crate::frame_bound::MAX_GLOBAL_FRAME_ITEMS;

    /// A GLOBAL frame whose header `frame_digest` names, with one bundle
    /// of `requests` zero-length requests: four wire bytes a request.
    fn member_body_of(requests: usize) -> (Digest, Vec<u8>) {
        let frame = GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 7,
                output: vec![3; 516],
                ..Default::default()
            }),
            ..Default::default()
        };
        let digest = frame_digest(frame.header.as_ref().unwrap()).unwrap();
        let mut bytes = encode_global_frame(&frame).unwrap();
        // The encoding ends with its bundle count, zero here.
        bytes.truncate(bytes.len() - 4);
        let mut bundle = quil_execution::message_envelope::TYPE_MESSAGE_BUNDLE
            .to_be_bytes()
            .to_vec();
        bundle.extend_from_slice(&(requests as u32).to_be_bytes());
        bundle.resize(bundle.len() + 4 * requests, 0);
        bundle.extend_from_slice(&1i64.to_be_bytes());
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.extend_from_slice(&(bundle.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&bundle);
        (digest, bytes)
    }

    /// More leaders than can be faulty vouch for a state: one of them is
    /// honest. An unknown committee vouches for nothing.
    #[test]
    fn more_leaders_than_can_be_faulty_vouch_for_a_state() {
        for (members, enough) in [(0, usize::MAX), (1, 1), (4, 2), (7, 3), (10, 4)] {
            let committee = (0..members).map(|member| vec![member; 8]).collect();
            let proposer = GlobalSeamProposer::new(
                Arc::new(NoProposal),
                Arc::new(
                    GlobalFrameVerifier::new(Arc::new(quil_crypto::WesolowskiFrameProver::new(
                        2048,
                    )))
                    .with_global_committee(committee),
                ),
                vec![],
                Arc::new(quil_store::testing::InMemoryClockStore::new()),
                None,
            );
            assert_eq!(
                proposer.leaders_with_an_honest_one(1),
                enough,
                "VOUCHERS: in a committee of {members}"
            );
        }
    }

    /// One line for a refusal that repeats with each proposal, not one each.
    #[test]
    fn a_repeated_proposal_refusal_is_one_line() {
        let proposer = GlobalSeamProposer::new(
            Arc::new(NoProposal),
            Arc::new(GlobalFrameVerifier::new(Arc::new(
                quil_crypto::WesolowskiFrameProver::new(2048),
            ))),
            vec![],
            Arc::new(quil_store::testing::InMemoryClockStore::new()),
            None,
        );
        let logs = crate::outage::test_logs::CapturedLogs::default();
        let _installed = logs.install();
        let any = digest_from_identity([7; 32]);
        for view in 0..5 {
            assert!(!GlobalProposer::verify(
                &proposer,
                view,
                any,
                any,
                Some(vec![1])
            ));
        }
        let refusals = logs.lines_with("undecodable block");
        assert_eq!(
            refusals.len(),
            1,
            "UNBOUNDED-WARN GLOBAL refusal: {refusals:?}"
        );
    }

    /// A committee member's block of zero-length requests decodes into one
    /// `MessageRequest` per four wire bytes, on the thread that delivers
    /// it. Peer ingress refuses a body carrying more bundles and requests
    /// than a GLOBAL frame may before decoding it, and holds one within
    /// that (one bundle and 99,999 requests), so the heap a member's block
    /// costs here stays bounded by the frame limit, not its bytes.
    #[test]
    fn a_member_block_past_the_frame_items_is_refused_before_decoding() {
        let proposer = Arc::new(GlobalSeamProposer::new(
            Arc::new(NoProposal),
            Arc::new(GlobalFrameVerifier::new(Arc::new(
                quil_crypto::WesolowskiFrameProver::new(2048),
            ))),
            vec![],
            Arc::new(quil_store::testing::InMemoryClockStore::new()),
            None,
        ));
        let member = FalconPublicKey::from_bytes(&[8; 897]).unwrap();
        let mut largest = 0.0f64;
        let mut outcomes = Vec::new();
        // One bundle each: at the limit (1 + 99,999 items) and one past it.
        for requests in [1 << 16, FRAME_ITEMS - 1, FRAME_ITEMS, 1 << 17, 1 << 18] {
            let store = BlockStore::new();
            let ingress = proposer.peer_ingress(store.clone(), |_| "…member".into());
            let (digest, bytes) = member_body_of(requests);
            let wire = bytes.len();
            let started = std::time::Instant::now();
            let ((), heap) = crate::test_alloc::peak_by(|| ingress(&member, bytes));
            let ingress_ms = started.elapsed().as_millis();
            let held = !store.candidates(&digest).is_empty();
            let ratio = heap as f64 / wire as f64;
            largest = largest.max(ratio);
            eprintln!(
                "MEMBER-INGRESS-MEASURE requests={requests} wire_bytes={wire} peak_heap={heap} \
                 per_wire_byte={ratio:.1} ingress_ms={ingress_ms} held={held}"
            );
            outcomes.push((requests, wire, heap, held));
        }
        let ceiling = crate::frame_materializer::MAX_GLOBAL_FRAME_BYTES;
        eprintln!(
            "MEMBER-INGRESS-MEASURE a {ceiling}-byte member block at {largest:.1} heap bytes a \
             wire byte: {:.0} MiB decoded on the delivering thread",
            largest * ceiling as f64 / f64::from(1 << 20)
        );
        for (requests, wire, heap, held) in outcomes {
            // One bundle and `requests` requests: within when at most the limit.
            if requests < FRAME_ITEMS {
                assert!(
                    held,
                    "MEMBER-BLOCK-WITHIN-ITEMS: peer ingress dropped a member's body of one \
                     bundle and {requests} requests, within the {FRAME_ITEMS} frame items"
                );
            } else {
                assert!(
                    !held && heap < 1 << 20,
                    "MEMBER-BLOCK-PAST-ITEMS: peer ingress decoded a member's body of one bundle \
                     and {requests} requests (frame items {FRAME_ITEMS}) from {wire} wire bytes \
                     into {heap} heap bytes, held={held}"
                );
            }
        }
    }
}
