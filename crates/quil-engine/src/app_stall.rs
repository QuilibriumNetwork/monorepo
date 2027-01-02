//! Operator signal for an app shard whose consensus stops finalizing: one
//! line once the running session host has finalized nothing for
//! [`STALL_AFTER`], a repeat every [`STALL_REPEAT`] with the duration, and
//! one line when a view finalizes again.
//!
//! A shard frame needs a quorum of members that applied its parent. While
//! too few have, its views time out one after another and a member's log
//! shows only nullified views: nothing says which members hold back. Each
//! line names, for the recent view whose proposal drew the most notarize
//! votes, the members that notarized it, those that nullified without
//! notarizing and those no vote of which reached this node, against the
//! quorum, and this member's own refused proposals and declined turns since
//! the last finalization, by reason. Nullify votes carry no reason, so the
//! other members' reasons are not known here. It also names the leaders of
//! the last views, each with what its turn drew, and when each member without
//! a vote last voted: a leader that is down costs its views, and a member
//! that voted a minute ago is not one that never did.
//!
//! Logging state only: nothing here feeds consensus. It reads the tallies
//! the session's [`quil_cw_consensus::adapters::Liveness`] already keeps,
//! from the engine's retry timer.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::app_body_delivery::mostly_slow_calls;
use quil_cw_consensus::adapters::{Decisions, ViewSigners};
use quil_cw_consensus::handoff::automaton::{
    CHECKPOINT_PROOF_WORKER_FAILED, PARENT_EXECUTING, PARENT_EXECUTION_LIMITED,
    PARENT_FAILS_CHECKS, PARENT_PROOF_WORKER_FAILED, PARENT_STORE_FAULT,
};

use crate::app_engine::SILENT_LISTED;
use crate::cw_app_seams::is_store_fault;

/// The shortest time without a finalization that is logged: shard frames
/// finalize about every 10 s, and a gap past 40 s is rarer than one in a
/// hundred.
pub(crate) const STALL_AFTER: Duration = Duration::from_secs(120);
/// How often a continuing stall is logged again.
pub(crate) const STALL_REPEAT: Duration = Duration::from_secs(300);
/// Views examined: [`quil_cw_consensus::adapters::Liveness`] keeps the
/// votes of its last 16.
const SCAN_VIEWS: u64 = 16;
/// Member indices listed per vote class; the rest are counted.
const LISTED: usize = 64;
/// Views whose leaders one line names.
const LEADERS_LISTED: u64 = 8;

/// One look at the running session host.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Look<'a> {
    /// The host: its session generation and the engine's host count.
    pub host: (u64, u64),
    /// The highest finalized view.
    pub finalized: u64,
    /// This member's decisions in the host so far.
    pub decided: &'a Decisions,
}

/// This member's decisions since the last finalization.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OwnDecisions {
    pub accepted: u64,
    pub refused: BTreeMap<&'static str, u64>,
    pub proposed: u64,
    pub declined: BTreeMap<&'static str, u64>,
}

/// The refusal reason of a parent that is not readable yet.
pub(crate) const PARENT_UNAVAILABLE: &str = "parent unavailable";

/// What an operator does about a stall this member causes by refusing.
const THIS_NODE_ACTION: &str = "own_refused says why: 'not at the parent frame' and 'anchored GLOBAL frame missing' \
     mean this worker has not applied the parent frame or its GLOBAL anchor yet (check its proof verification and \
     catch-up lines); a reason ending in 'not held' means it lacks its own record of an earlier frame, which it \
     makes as it applies frames; other reasons name the proposal's contents: report this line with its shard to the \
     maintainer; holding_back also names the other members that hold back";

/// The same, when every refusal is [`PARENT_UNAVAILABLE`] or a parent still
/// executing here, one whose proofs got no answer among them.
const PARENT_WAIT_ACTION: &str = "own_refused names only the parent: this worker waits for the parent frame's \
     state, and last_refused names for what; 'token proof worker' there means this node's proof worker was busy or \
     timed out: if it repeats, check this node's CPU and memory and its proofWorker settings; a GLOBAL state sync \
     installing its last chunk or the canonical execution of the next frame needs nothing fixed on this node; the \
     wait lasts a few minutes and ends by itself when the parent is applied and a view finalizes (logged); report \
     this line with its shard to the maintainer only if the stall lasts over 15 minutes; holding_back also names \
     the other members that hold back";

/// The same, when a refusal names a crash of this node's proof worker.
const PROOF_WORKER_ACTION: &str = "own_refused counts votes refused because this node's proof worker crashed or \
     could not run; if it was the last refusal, last_refused gives the worker's error after 'token proof worker'; \
     this is a fault of this node, not a wait, and it can repeat every view until its cause is fixed: check the \
     kernel log for an out-of-memory kill, then this node's free memory and its proofWorker settings; if neither \
     explains it, report this line with its shard to the maintainer; holding_back also names the other members \
     that hold back";

/// The same, when a refusal names a parent, a GLOBAL anchor or an own record
/// this node's store cannot give.
const STORE_ACTION: &str = "own_refused counts votes refused because this node could not read the parent, its GLOBAL \
     anchor or its own records from its store; if it was the last refusal, last_refused gives the store's error; this \
     is a fault of this node, not a wait: check the disk for errors, its free space and the store's file permissions; \
     if all are in order, report this line with its shard to the maintainer; holding_back also names the other \
     members that hold back";

/// The same, when a refusal names a private execution of the parent that
/// stopped at this node's own limit.
const LIMIT_ACTION: &str = "own_refused counts votes refused because this worker's private execution of the parent \
     stopped at a limit this node sets on it, or gave up its view of the store, at its age limit or for want of free \
     space; if it was the last refusal, last_refused names the limit; neither a store error nor the proposal is the \
     cause; it is tried again, with wider limits once a host slot and memory are free; if it repeats, check this \
     node's free memory, CPU and the volume's free space, or run fewer workers; if none explains it, report this line \
     with its shard to the maintainer; holding_back also names the other members that hold back";

/// The same, when a refusal names a notarized parent failing this node's
/// checks.
const PARENT_CHECKS_ACTION: &str = "own_refused counts votes refused because the parent, as this node holds it, \
     fails this node's own checks although other members notarized it; if it was the last refusal, last_refused \
     names the check; this is not a wait: the copy held here fails again every view; check that this node runs the \
     current release, then report this line with its shard to the maintainer; holding_back also names the other \
     members that hold back";

/// The same, when most refusals are this node's own calls being too slow.
const SLOW_CALLS_ACTION: &str = "own_refused counts mostly views that ended 1 s or more after this node asked for \
     its own checks of them, which had not started or returned: its checks or builds, which share its call slots, run too slowly; check this machine's CPU load and its seats per core (run fewer workers if it has \
     too many), then its disk (fsync latency, free space); 'this worker refused' lines of this shard name the call \
     that held a slot longest; if the machine is idle, report this line with its shard to the maintainer; \
     holding_back also names the other members that hold back";

impl OwnDecisions {
    pub(crate) fn refused_total(&self) -> u64 {
        self.refused.values().sum()
    }

    /// The action text of a stall caused by this member's refusals: a lasting
    /// fault of this node when any refusal names one, slow checks when they
    /// are most refusals, a wait when every refusal is an unreadable parent,
    /// else the generic text.
    pub(crate) fn refusal_action(&self) -> &'static str {
        let named = |reason: &str| self.refused.contains_key(reason);
        if named(PARENT_PROOF_WORKER_FAILED) || named(CHECKPOINT_PROOF_WORKER_FAILED) {
            return PROOF_WORKER_ACTION;
        }
        if named(PARENT_STORE_FAULT) || self.refused.keys().any(|reason| is_store_fault(reason)) {
            return STORE_ACTION;
        }
        if named(PARENT_EXECUTION_LIMITED) {
            return LIMIT_ACTION;
        }
        if named(PARENT_FAILS_CHECKS) {
            return PARENT_CHECKS_ACTION;
        }
        if mostly_slow_calls(&self.refused) {
            return SLOW_CALLS_ACTION;
        }
        let waiting = self
            .refused
            .keys()
            .all(|r| [PARENT_UNAVAILABLE, PARENT_EXECUTING].contains(r));
        if waiting {
            PARENT_WAIT_ACTION
        } else {
            THIS_NODE_ACTION
        }
    }
}

/// A stall warning's scope, action and message for `cause`. While this
/// worker's own gate is `shut` (why), it casts no vote and proposes nothing,
/// so the stall is this node's to look at whatever the votes show.
pub(crate) fn stall_text(
    cause: StallCause,
    bodies_arrived: usize,
    own: &OwnDecisions,
    shut: Option<&'static str>,
) -> (&'static str, String, &'static str) {
    if let Some(shut) = shut {
        return (
            "this node",
            format!(
                "this worker does not vote or propose: {shut}; it recovers by itself from its own state or from an \
                 archive; check that an archive is reachable; the line \"recoveries keep ending at the shard's \
                 committed tip\" names what is missing; holding_back also names the other members that hold back"
            ),
            "app shard consensus stalled, and this worker's own gate is shut",
        );
    }
    let (scope, action, message) = match cause {
        StallCause::NoProposal => (
            "network",
            no_proposal_action(bodies_arrived),
            "app shard consensus stalled: no proposal drew a vote in its recent views",
        ),
        StallCause::NotFinalizing => (
            "network",
            "the members' finalize votes fall short of the quorum or do not reach this node; check this node's \
             transport warnings; if it persists, report this line with its shard to the maintainer",
            "app shard consensus stalled although a proposal drew a quorum of notarize votes",
        ),
        StallCause::ThisNode => (
            "this node",
            own.refusal_action(),
            "app shard consensus stalled, and this worker refuses its proposals",
        ),
        StallCause::Members => (
            "peer",
            "nothing to fix on this node; holding_back names the members that nullified (a nullify vote carries no \
             reason: most often the member has not applied the parent frame yet, as while it verifies a proof, or \
             runs another build) and those whose votes did not reach this node; ends when enough of them vote for \
             a proposal (logged); if it persists, report this line with its shard to the maintainer",
            "app shard consensus stalled: too few members notarize the proposals this worker accepted",
        ),
    };
    (scope, action.to_string(), message)
}

/// What [`ViewStall::check`] logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StallLog {
    /// Nothing finalized for `stalled`; views after `since_view` belong to
    /// the stall.
    Stalled {
        stalled: Duration,
        repeat: bool,
        since_view: u64,
        own: OwnDecisions,
    },
    /// A logged stall ended after `stalled`, `how`.
    Ended {
        stalled: Duration,
        how: &'static str,
    },
}

/// When the running session host last finalized a view, and whether the
/// stall since was logged.
#[derive(Default)]
pub(crate) struct ViewStall {
    host: Option<(u64, u64)>,
    finalized: u64,
    progressed: Option<Instant>,
    base: Decisions,
    warned: Option<Instant>,
}

fn since(
    now: &BTreeMap<&'static str, u64>,
    then: &BTreeMap<&'static str, u64>,
) -> BTreeMap<&'static str, u64> {
    now.iter()
        .filter_map(|(reason, count)| {
            let new = count.saturating_sub(then.get(reason).copied().unwrap_or(0));
            (new > 0).then_some((*reason, new))
        })
        .collect()
}

impl ViewStall {
    /// Look at the host at `now`; `None` while no session host runs.
    pub(crate) fn check(&mut self, now: Instant, look: Option<Look<'_>>) -> Option<StallLog> {
        let Some(look) = look else {
            return self.stop(now, "its consensus host stopped");
        };
        if self.host != Some(look.host) {
            let ended = self.stop(now, "its consensus host was replaced");
            self.restart(now, look);
            return ended;
        }
        let progressed = self.progressed?;
        let stalled = now.saturating_duration_since(progressed);
        if look.finalized > self.finalized {
            let ended = self.warned.take().map(|_| StallLog::Ended {
                stalled,
                how: "a view finalized",
            });
            self.restart(now, look);
            return ended;
        }
        if stalled < STALL_AFTER {
            return None;
        }
        if self
            .warned
            .is_some_and(|warned| now.saturating_duration_since(warned) < STALL_REPEAT)
        {
            return None;
        }
        let repeat = self.warned.replace(now).is_some();
        let decided = look.decided;
        Some(StallLog::Stalled {
            stalled,
            repeat,
            since_view: self.finalized,
            own: OwnDecisions {
                accepted: decided.accepted.saturating_sub(self.base.accepted),
                refused: since(&decided.refused, &self.base.refused),
                proposed: decided.proposed.saturating_sub(self.base.proposed),
                declined: since(&decided.declined, &self.base.declined),
            },
        })
    }

    fn restart(&mut self, now: Instant, look: Look<'_>) {
        *self = Self {
            host: Some(look.host),
            finalized: look.finalized,
            progressed: Some(now),
            base: look.decided.clone(),
            warned: None,
        };
    }

    /// The host stopped at `now`, `how`: ends a logged stall.
    fn stop(&mut self, now: Instant, how: &'static str) -> Option<StallLog> {
        let ended = match (self.warned, self.progressed) {
            (Some(_), Some(progressed)) => Some(StallLog::Ended {
                stalled: now.saturating_duration_since(progressed),
                how,
            }),
            _ => None,
        };
        *self = Self::default();
        ended
    }
}

/// How the members voted in one recent view of a stall.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StallVotes {
    /// The view whose proposal drew the most notarize votes (with more
    /// votes in all, then the later, on a tie); `None` without any vote.
    pub view: Option<u64>,
    /// Voted for its best proposal (a finalize vote counts).
    pub notarized: Vec<u32>,
    /// Voted to nullify it and for none of its proposals that were counted.
    pub nullified: Vec<u32>,
    /// No vote of theirs in it reached this node.
    pub silent: Vec<u32>,
    /// Views of the stall examined, and those with a notarize vote.
    pub views: u64,
    pub proposed_views: u64,
}

/// The views after `since_view` up to `view`, of the last [`SCAN_VIEWS`].
pub(crate) fn scanned_views(since_view: u64, view: u64) -> std::ops::RangeInclusive<u64> {
    (since_view + 1).max(view.saturating_sub(SCAN_VIEWS - 1))..=view
}

/// What a stall whose views drew no notarize vote points at. A leader's
/// proposal arrives as its own notarize vote, and the body it proposes apart
/// from it: `bodies_arrived` is how many of the views a body arrived for.
/// Without the vote this worker has nothing to refuse or decline.
fn no_proposal_action(bodies_arrived: usize) -> &'static str {
    if bodies_arrived > 0 {
        "leaders proposed: bodies for bodies_arrived of these views reached this node, but no notarize vote did, not \
         even the leaders' own, so this worker had nothing to vote on; check this node's transport warnings and \
         direct delivery; ends when a view finalizes (logged)"
    } else {
        "its leaders did not propose, or their proposals did not reach this node (neither a leader's vote nor a body \
         arrived in these views; recent_leaders names them); own_declined and last_declined say why this node skipped its own turns ('leader not \
         ready to build on the parent' waits for the parent frame or for the GLOBAL head to advance); check that \
         GLOBAL advances; ends when a view finalizes (logged)"
    }
}

/// The members of `members` by their vote in the best of the
/// [`scanned_views`].
pub(crate) fn stall_votes(
    members: usize,
    since_view: u64,
    view: u64,
    signers: impl Fn(u64) -> Option<ViewSigners>,
) -> StallVotes {
    let mut result = StallVotes::default();
    let mut best: Option<((usize, usize, u64), BTreeSet<u32>, BTreeSet<u32>)> = None;
    for scanned in scanned_views(since_view, view) {
        let Some(signers) = signers(scanned) else {
            continue;
        };
        result.views += 1;
        let notarized: BTreeSet<u32> = signers.notarize.union(&signers.finalize).copied().collect();
        if !notarized.is_empty() {
            result.proposed_views += 1;
        }
        let nullified: BTreeSet<u32> = signers.nullify.difference(&notarized).copied().collect();
        let key = (notarized.len(), notarized.len() + nullified.len(), scanned);
        if best.as_ref().is_none_or(|(best, _, _)| key > *best) {
            best = Some((key, notarized, nullified));
        }
    }
    if let Some(((_, _, at), notarized, nullified)) = best {
        result.view = Some(at);
        result.silent = (0..members as u32)
            .filter(|member| !notarized.contains(member) && !nullified.contains(member))
            .collect();
        result.notarized = notarized.into_iter().collect();
        result.nullified = nullified.into_iter().collect();
    } else {
        result.silent = (0..members as u32).collect();
    }
    result
}

/// Why a stall lasts, as one member sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StallCause {
    /// No recent view drew a notarize vote: no proposal reached the members.
    NoProposal,
    /// A proposal drew a quorum of notarize votes, yet nothing finalized.
    NotFinalizing,
    /// This member refused the proposals.
    ThisNode,
    /// Too few members notarized the proposals this member accepted.
    Members,
}

impl StallCause {
    pub(crate) fn of(
        votes: &StallVotes,
        quorum: usize,
        me: Option<u32>,
        own: &OwnDecisions,
    ) -> Self {
        if votes.notarized.is_empty() {
            StallCause::NoProposal
        } else if votes.notarized.len() >= quorum {
            StallCause::NotFinalizing
        } else if me.is_some_and(|me| !votes.notarized.contains(&me)) && own.refused_total() > 0 {
            StallCause::ThisNode
        } else {
            StallCause::Members
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            StallCause::NoProposal => "no proposal",
            StallCause::NotFinalizing => "notarized, not finalized",
            StallCause::ThisNode => "this node refuses",
            StallCause::Members => "members hold back",
        }
    }
}

/// Member indices as `0,3,7`, at most [`LISTED`] of them, then `+N`.
pub(crate) fn indices(members: &[u32]) -> String {
    let mut listed = members
        .iter()
        .take(LISTED)
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    if members.len() > LISTED {
        listed.push_str(&format!(",+{}", members.len() - LISTED));
    }
    listed
}

/// The leaders of the stall's last [`LEADERS_LISTED`] views up to `view`,
/// oldest first, each as `label` names it, with what its turn drew here:
/// `signers` are the views' votes, `bodies` the views a proposal's body
/// arrived for. A leader's own notarize vote is no answer to its proposal.
/// `none` when no view of the stall was seen.
pub(crate) fn recent_leaders(
    since_view: u64,
    view: u64,
    signers: &BTreeMap<u64, ViewSigners>,
    bodies: &BTreeSet<u64>,
    leader: impl Fn(u64) -> Option<u32>,
    label: impl Fn(u32) -> String,
) -> String {
    let first = (since_view + 1).max(view.saturating_sub(LEADERS_LISTED - 1));
    let turns: Vec<String> = (first..=view)
        .filter_map(|at| {
            let leader = leader(at)?;
            let votes: BTreeSet<u32> = signers.get(&at).map_or_else(BTreeSet::new, |signers| {
                signers.notarize.union(&signers.finalize).copied().collect()
            });
            let others = votes.iter().filter(|&&member| member != leader).count();
            let drew = if others > 0 {
                format!("proposed, {} votes", votes.len())
            } else if !votes.is_empty() {
                "proposed, no vote but its own".to_string()
            } else if bodies.contains(&at) {
                "proposed, no vote".to_string()
            } else {
                "no proposal seen".to_string()
            };
            Some(format!("view {at}: {} {drew}", label(leader)))
        })
        .collect();
    if turns.is_empty() {
        "none".to_string()
    } else {
        turns.join("; ")
    }
}

/// When each of the first [`LISTED`] of `members` last voted, `since` ago:
/// `6 412 s ago; 9,11 not since this process started`, then `+N` for the
/// rest. Those never seen voting come last, together.
pub(crate) fn last_votes(members: &[u32], since: impl Fn(u32) -> Option<Duration>) -> String {
    let mut listed = Vec::new();
    let mut never = Vec::new();
    for &member in members.iter().take(LISTED) {
        match since(member) {
            Some(since) => listed.push(format!("{member} {} s ago", since.as_secs())),
            None => never.push(member),
        }
    }
    if !never.is_empty() {
        listed.push(format!(
            "{} not since this process started",
            indices(&never)
        ));
    }
    if members.len() > LISTED {
        listed.push(format!("+{}", members.len() - LISTED));
    }
    listed.join("; ")
}

/// The first [`SILENT_LISTED`] of `members`, each as `label` names it,
/// built for the listed members alone; the rest are counted by the caller.
pub(crate) fn listed_labels(
    members: impl IntoIterator<Item = usize>,
    label: impl FnMut(usize) -> String,
) -> Vec<String> {
    members.into_iter().take(SILENT_LISTED).map(label).collect()
}

/// When this engine last saw a GLOBAL state sync stop withholding its
/// state, to within the period of its polls: the commit that unlists the
/// sync's last partly installed scope or ends its hold
/// ([`quil_hypergraph::HypergraphCrdt::sync_completions`]). A one-chunk
/// sync without a hold withholds nothing and is not seen.
pub(crate) struct InstallClock {
    seen: u64,
    last: Option<Instant>,
}

impl InstallClock {
    /// A clock that has seen `count` completions: set only once the count
    /// moves past it.
    pub(crate) fn new(count: u64) -> Self {
        Self {
            seen: count,
            last: None,
        }
    }

    /// The completion count is `count` at `now`: a count that moved since
    /// the last poll is stamped `now`.
    pub(crate) fn poll(&mut self, count: u64, now: Instant) {
        if count != self.seen {
            self.seen = count;
            self.last = Some(now);
        }
    }

    /// Since the last completion seen, at `now`; `None` before any.
    pub(crate) fn since(&self, now: Instant) -> Option<Duration> {
        self.last.map(|last| now.saturating_duration_since(last))
    }
}

/// How the members voted in one view, by count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VoteCounts {
    pub notarize: usize,
    pub nullify: usize,
    pub finalize: usize,
}

impl VoteCounts {
    pub(crate) fn of(signers: &ViewSigners) -> Self {
        Self {
            notarize: signers.notarize.len(),
            nullify: signers.nullify.len(),
            finalize: signers.finalize.len(),
        }
    }
}

/// The votes of the view a stall line names and of the view before it,
/// whose timeout has passed, with that view's nullifying members.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ViewVotes {
    pub now: Option<VoteCounts>,
    pub prev: Option<VoteCounts>,
    /// The first members that voted to nullify the view before
    /// ([`listed_labels`]); `prev`'s nullify count counts them all.
    pub prev_nullifiers: Vec<String>,
}

/// What tells the causes of a burst of stalls apart (diagnostic): this
/// worker's own GLOBAL state sync, active now or installed during the
/// stall; the distance from the GLOBAL epoch boundary; and the members'
/// votes in the views at hand. Rendered as `key=value` pairs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StallContext {
    /// A GLOBAL state sync has installed some of its chunks but not the
    /// last; `None` without GLOBAL state of this engine's own, or unread.
    pub global_sync_active: Option<bool>,
    /// Since a GLOBAL state sync last stopped withholding its state
    /// ([`InstallClock`]).
    pub since_global_withhold_end: Option<Duration>,
    /// The latest GLOBAL frame this node holds a header of.
    pub global_frame: Option<u64>,
    /// GLOBAL frames per epoch.
    pub epoch_frames: u64,
    /// `None` on a line that names no view.
    pub views: Option<ViewVotes>,
}

impl StallContext {
    pub(crate) fn frames_since_epoch_start(&self) -> Option<u64> {
        self.global_frame
            .and_then(|frame| frame.checked_rem(self.epoch_frames))
    }
}

impl std::fmt::Display for StallContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let or_none =
            |value: Option<u64>| value.map_or_else(|| "none".to_string(), |v| v.to_string());
        let active = match self.global_sync_active {
            Some(true) => "true",
            Some(false) => "false",
            None => "unknown",
        };
        write!(
            f,
            "global_sync_active={active} secs_since_global_withhold_end={} global_frame={} \
             frames_since_epoch_start={}",
            or_none(self.since_global_withhold_end.map(|since| since.as_secs())),
            or_none(self.global_frame),
            or_none(self.frames_since_epoch_start()),
        )?;
        let Some(views) = &self.views else {
            return Ok(());
        };
        for (name, votes) in [("view", views.now), ("prev_view", views.prev)] {
            match votes {
                Some(votes) => write!(
                    f,
                    " {name}_notarize={} {name}_nullify={} {name}_finalize={}",
                    votes.notarize, votes.nullify, votes.finalize
                )?,
                None => write!(f, " {name}_votes=none")?,
            }
        }
        let listed = &views.prev_nullifiers;
        let unlisted = views
            .prev
            .map_or(0, |prev| prev.nullify)
            .saturating_sub(listed.len());
        let mut listed = listed.join("; ");
        if unlisted > 0 {
            if !listed.is_empty() {
                listed.push_str("; ");
            }
            listed.push_str(&format!("+{unlisted}"));
        }
        if listed.is_empty() {
            listed.push_str("none");
        }
        write!(f, " prev_view_nullifiers={listed}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn decided(accepted: u64, refused: &[(&'static str, u64)]) -> Decisions {
        Decisions {
            accepted,
            refused: refused.iter().copied().collect(),
            ..Decisions::default()
        }
    }

    fn look(host: (u64, u64), finalized: u64, decided: &Decisions) -> Option<Look<'_>> {
        Some(Look {
            host,
            finalized,
            decided,
        })
    }

    /// Nothing is logged before the threshold; at it, one stall line that
    /// counts only this member's decisions since the last finalization.
    #[test]
    fn a_stall_is_logged_once_nothing_finalized_for_its_threshold() {
        let start = Instant::now();
        let at = |secs: u32| start + SECOND * secs;
        let mut stall = ViewStall::default();
        let before = decided(40, &[("not at the parent frame", 2)]);
        assert_eq!(stall.check(at(0), look((7, 1), 90, &before)), None);
        let lagging = decided(
            41,
            &[("not at the parent frame", 9), ("block not delivered", 1)],
        );
        for secs in [10, 60, 119] {
            assert_eq!(
                stall.check(at(secs), look((7, 1), 90, &lagging)),
                None,
                "no line before 120 s ({secs})"
            );
        }
        assert_eq!(
            stall.check(at(120), look((7, 1), 90, &lagging)),
            Some(StallLog::Stalled {
                stalled: SECOND * 120,
                repeat: false,
                since_view: 90,
                own: OwnDecisions {
                    accepted: 1,
                    refused: [("block not delivered", 1), ("not at the parent frame", 7)].into(),
                    proposed: 0,
                    declined: Default::default(),
                },
            })
        );
    }

    /// A continuing stall is logged again only once the repeat interval
    /// has passed since its previous line, each time with its duration.
    #[test]
    fn a_continuing_stall_repeats_at_most_once_per_interval() {
        let start = Instant::now();
        let at = |secs: u32| start + SECOND * secs;
        let mut stall = ViewStall::default();
        let none = Decisions::default();
        assert_eq!(stall.check(at(0), look((7, 1), 90, &none)), None);
        let mut lines = Vec::new();
        for secs in (10..=1_000).step_by(10) {
            if let Some(StallLog::Stalled {
                stalled, repeat, ..
            }) = stall.check(at(secs), look((7, 1), 90, &none))
            {
                lines.push((stalled.as_secs(), repeat));
            }
        }
        assert_eq!(
            lines,
            vec![(120, false), (420, true), (720, true)],
            "a line at the threshold, then one per 300 s"
        );
    }

    /// A logged stall ends with one line when a view finalizes, or when its
    /// host stops or is replaced; a finalization after no line is quiet,
    /// and a new stall counts from it.
    #[test]
    fn a_logged_stall_ends_once_when_a_view_finalizes_or_its_host_goes() {
        let start = Instant::now();
        let at = |secs: u32| start + SECOND * secs;
        let mut stall = ViewStall::default();
        let none = Decisions::default();
        assert_eq!(stall.check(at(0), look((7, 1), 90, &none)), None);
        assert_eq!(
            stall.check(at(60), look((7, 1), 91, &none)),
            None,
            "an unlogged finalization is quiet"
        );
        assert!(matches!(
            stall.check(at(180), look((7, 1), 91, &none)),
            Some(StallLog::Stalled { stalled, repeat: false, since_view: 91, .. })
                if stalled == SECOND * 120
        ));
        assert_eq!(
            stall.check(at(250), look((7, 1), 95, &none)),
            Some(StallLog::Ended {
                stalled: SECOND * 190,
                how: "a view finalized"
            })
        );
        assert_eq!(
            stall.check(at(260), look((7, 1), 96, &none)),
            None,
            "ended once"
        );
        assert!(stall.check(at(380), look((7, 1), 96, &none)).is_some());
        assert_eq!(
            stall.check(at(390), look((8, 2), 0, &none)),
            Some(StallLog::Ended {
                stalled: SECOND * 130,
                how: "its consensus host was replaced"
            })
        );
        assert_eq!(
            stall.check(at(509), look((8, 2), 0, &none)),
            None,
            "the new host counts from its start"
        );
        assert!(stall.check(at(510), look((8, 2), 0, &none)).is_some());
        assert_eq!(
            stall.check(at(520), None),
            Some(StallLog::Ended {
                stalled: SECOND * 130,
                how: "its consensus host stopped"
            })
        );
        assert_eq!(stall.check(at(530), None), None);
    }

    fn view(notarize: &[u32], nullify: &[u32], finalize: &[u32]) -> ViewSigners {
        ViewSigners {
            view: 0,
            notarize: notarize.iter().copied().collect(),
            nullify: nullify.iter().copied().collect(),
            finalize: finalize.iter().copied().collect(),
        }
    }

    /// Members are named by their vote in the stalled view closest to a
    /// quorum: a member that notarized and later nullified, as every member
    /// does once the view times out, notarized; one that only nullified
    /// held back; one without a vote here was silent. The cause follows.
    #[test]
    fn members_are_attributed_by_their_vote_in_the_view_closest_to_a_quorum() {
        // 7 members, quorum 5. View 100 finalized; views 101-104 stall.
        let recent = |at: u64| match at {
            101 => Some(view(&[0, 1], &[0, 1, 2, 3, 4], &[])),
            102 => Some(view(&[0, 1, 2, 5], &[0, 1, 2, 3, 4, 5], &[])),
            103 => Some(view(&[], &[0, 1, 2, 3], &[])),
            104 => Some(view(&[0, 2], &[], &[1])),
            _ => None,
        };
        let votes = stall_votes(7, 100, 105, recent);
        assert_eq!(
            votes,
            StallVotes {
                view: Some(102),
                notarized: vec![0, 1, 2, 5],
                nullified: vec![3, 4],
                silent: vec![6],
                views: 4,
                proposed_views: 3,
            }
        );
        let accepted = OwnDecisions {
            accepted: 3,
            ..Default::default()
        };
        assert_eq!(
            StallCause::of(&votes, 5, Some(0), &accepted),
            StallCause::Members
        );
        let refused = OwnDecisions {
            refused: [("not at the parent frame", 3)].into(),
            ..Default::default()
        };
        assert_eq!(
            StallCause::of(&votes, 5, Some(3), &refused),
            StallCause::ThisNode
        );
        assert_eq!(
            StallCause::of(&votes, 4, Some(0), &accepted),
            StallCause::NotFinalizing
        );
        assert_eq!(indices(&votes.nullified), "3,4");
        assert_eq!(
            indices(&(0..70).collect::<Vec<_>>()),
            format!("{},+6", indices(&(0..64).collect::<Vec<_>>()))
        );

        // Only nullify votes: the view with the most votes, all held back.
        let skipped = |at: u64| match at {
            101 => Some(view(&[], &[0, 1, 2], &[])),
            102 => Some(view(&[], &[0, 1], &[])),
            _ => None,
        };
        let votes = stall_votes(4, 100, 102, skipped);
        assert_eq!(
            (votes.view, votes.nullified.clone(), votes.silent.clone()),
            (Some(101), vec![0, 1, 2], vec![3])
        );
        assert_eq!(
            StallCause::of(&votes, 3, Some(0), &accepted),
            StallCause::NoProposal
        );
        // No votes at all: every member is silent.
        assert_eq!(
            stall_votes(3, 100, 120, |_| None),
            StallVotes {
                silent: vec![0, 1, 2],
                ..Default::default()
            }
        );
    }

    #[test]
    fn a_stall_whose_only_refusal_is_an_unreadable_parent_is_a_wait() {
        let refused = OwnDecisions {
            refused: [("not at the parent frame", 3)].into(),
            ..Default::default()
        };
        let waiting = OwnDecisions {
            refused: [(PARENT_UNAVAILABLE, 5)].into(),
            ..Default::default()
        };
        assert_eq!(waiting.refusal_action(), PARENT_WAIT_ACTION);
        let action = waiting.refusal_action();
        for named in [
            "ends by itself",
            "token proof worker",
            "proofWorker settings",
        ] {
            assert!(action.contains(named), "{named} missing: {action}");
        }
        assert_eq!(refused.refusal_action(), THIS_NODE_ACTION);
        assert!(refused.refusal_action().contains("report this line"));
        let mixed = OwnDecisions {
            refused: [(PARENT_UNAVAILABLE, 5), ("block not delivered", 1)].into(),
            ..Default::default()
        };
        assert_eq!(mixed.refusal_action(), THIS_NODE_ACTION);
    }

    /// A lasting fault of this node among the refusals names itself, never a
    /// wait, whatever was refused beside it; a busy proof worker still reads
    /// as a wait. Control: `QUIL_MUTATION_FAULT_BEHIND_WAIT`.
    #[test]
    fn a_stall_with_a_lasting_fault_among_its_refusals_is_no_wait() {
        let action = |refused: &[(&'static str, u64)]| {
            OwnDecisions {
                refused: refused.iter().copied().collect(),
                ..Default::default()
            }
            .refusal_action()
        };
        for (fault, own, says) in [
            (
                PARENT_PROOF_WORKER_FAILED,
                PROOF_WORKER_ACTION,
                "proof worker crashed",
            ),
            (
                CHECKPOINT_PROOF_WORKER_FAILED,
                PROOF_WORKER_ACTION,
                "proof worker crashed",
            ),
            (PARENT_STORE_FAULT, STORE_ACTION, "check the disk"),
            (
                PARENT_FAILS_CHECKS,
                PARENT_CHECKS_ACTION,
                "runs the current release",
            ),
        ] {
            assert!(own.contains(says), "{own}");
            assert!(own.contains("not a wait") && !own.contains("ends by itself"));
            for beside in [
                PARENT_UNAVAILABLE,
                PARENT_EXECUTING,
                "not at the parent frame",
            ] {
                assert_eq!(action(&[(fault, 1), (beside, 9)]), own, "{fault}, {beside}");
            }
            assert_eq!(action(&[(fault, 1)]), own, "{fault}");
        }
        for unread in [
            crate::cw_app_seams::RECORDS_UNREADABLE,
            crate::cw_app_seams::ANCHOR_UNREADABLE,
        ] {
            let beside = [(unread, 1), (PARENT_EXECUTION_LIMITED, 9)];
            assert_eq!(action(&beside), STORE_ACTION, "{unread}");
        }
        // This node's own limit is neither a failed disk nor a mere wait.
        let limited = [(PARENT_EXECUTION_LIMITED, 1), (PARENT_UNAVAILABLE, 9)];
        assert_eq!(action(&limited), LIMIT_ACTION);
        assert!(!LIMIT_ACTION.contains("check the disk"), "{LIMIT_ACTION}");
        // A busy or timed-out proof worker is counted under this reason.
        assert_eq!(action(&[(PARENT_EXECUTING, 3)]), PARENT_WAIT_ACTION);
    }

    /// Refusals that are mostly this node's own slow calls say so, and are
    /// not reported as the proposals' contents; a lasting fault still leads.
    #[test]
    fn a_stall_of_mostly_slow_calls_names_them() {
        use quil_cw_consensus::adapters::{
            BRIEF_CALL, BRIEF_SLOT_WAIT, CALL_OUTLASTED_VIEW, NO_CALL_SLOT, REACHED_TOO_LATE,
        };
        let action = |refused: &[(&'static str, u64)]| {
            OwnDecisions {
                refused: refused.iter().copied().collect(),
                ..Default::default()
            }
            .refusal_action()
        };
        let slow = [(NO_CALL_SLOT, 3), (CALL_OUTLASTED_VIEW, 2)];
        let beside = |reason, n| action(&[slow[0], slow[1], (reason, n)]);
        assert!(
            beside("not at the parent frame", 4) == SLOW_CALLS_ACTION,
            "stall_slow_calls_unnamed"
        );
        assert_eq!(beside("not at the parent frame", 5), THIS_NODE_ACTION);
        let split = [
            (NO_CALL_SLOT, 3),
            (CALL_OUTLASTED_VIEW, 3),
            ("not at the parent frame", 4),
        ];
        assert_eq!(action(&split), SLOW_CALLS_ACTION);
        for brief in [BRIEF_SLOT_WAIT, BRIEF_CALL, REACHED_TOO_LATE] {
            assert!(
                action(&[(brief, 9)]) == THIS_NODE_ACTION,
                "stall_brief_calls_named_slow: {brief}"
            );
        }
        assert_eq!(beside(PARENT_STORE_FAULT, 1), STORE_ACTION);
    }

    /// A member whose own gate is shut never votes: its stall names the gate
    /// whatever the votes show, not the other members.
    #[test]
    fn a_stall_of_a_worker_whose_gate_is_shut_names_its_gate() {
        let own = OwnDecisions::default();
        for cause in [
            StallCause::NoProposal,
            StallCause::NotFinalizing,
            StallCause::ThisNode,
            StallCause::Members,
        ] {
            let (scope, action, message) = stall_text(cause, 0, &own, Some("no committed data"));
            assert_eq!(scope, "this node", "stall_names_the_shut_gate");
            assert!(action.contains("no committed data"), "{action}");
            assert!(!action.contains("nothing to fix"), "{action}");
            assert!(message.contains("own gate is shut"), "{message}");
        }
        let (scope, action, _) = stall_text(StallCause::Members, 0, &own, None);
        assert_eq!(scope, "peer");
        assert!(action.starts_with("nothing to fix on this node"));
    }

    /// Only the views of the stall that liveness still keeps are examined.
    #[test]
    fn only_the_stalls_kept_views_are_examined() {
        let scanned = std::cell::RefCell::new(Vec::new());
        stall_votes(4, 10, 1_000, |at| {
            scanned.borrow_mut().push(at);
            None
        });
        assert_eq!(scanned.into_inner(), (985..=1_000).collect::<Vec<_>>());
        let scanned = std::cell::RefCell::new(Vec::new());
        stall_votes(4, 995, 1_000, |at| {
            scanned.borrow_mut().push(at);
            None
        });
        assert_eq!(scanned.into_inner(), (996..=1_000).collect::<Vec<_>>());
    }

    /// A stall that drew no vote says whether its views' bodies arrived: only
    /// those of the examined views count.
    #[test]
    fn a_stall_without_votes_says_whether_proposal_bodies_arrived() {
        let delivery = crate::app_body_delivery::BodyDelivery::default();
        let now = Instant::now();
        let action = || no_proposal_action(delivery.bodies_in(scanned_views(10, 1_000)).len());
        delivery.body_arrived(now, 984, false, None);
        assert!(
            action().starts_with("its leaders did not propose"),
            "a body of an earlier view says nothing of these"
        );
        delivery.body_arrived(now, 985, false, None);
        assert!(
            action().starts_with("leaders proposed"),
            "a proposal body arrived in these views"
        );
    }

    /// Each of the last eight views of a stall names its leader and what its
    /// turn drew; views before the stall, and older ones, are left out.
    #[test]
    fn the_last_views_leaders_are_named_with_what_their_turns_drew() {
        // Member `view % 4` leads.
        let leaders = |since_view: u64, at: u64| {
            let signers = BTreeMap::from([
                (101, view(&[1], &[0, 2, 3], &[])),
                (102, view(&[], &[0, 1, 3], &[])),
                (104, view(&[0, 2], &[1], &[3])),
            ]);
            recent_leaders(
                since_view,
                at,
                &signers,
                &[102].into(),
                |at| Some((at % 4) as u32),
                |member| format!("m{member}"),
            )
        };
        assert_eq!(
            leaders(100, 104),
            "view 101: m1 proposed, no vote but its own; view 102: m2 proposed, no vote; \
             view 103: m3 no proposal seen; view 104: m0 proposed, 3 votes"
        );
        let views = |line: &str| line.matches("view ").count();
        assert_eq!(views(&leaders(10, 1_000)), 8);
        assert!(leaders(10, 1_000).starts_with("view 993: "));
        assert_eq!(leaders(104, 104), "none", "no view of the stall was seen");
    }

    /// Members without a vote are named with the age of their last one, or
    /// as not seen voting since this process started; past 64 they are
    /// counted.
    #[test]
    fn silent_members_are_named_with_their_last_votes() {
        let since = |member: u32| {
            [(2, 412), (5, 3)]
                .into_iter()
                .find(|(at, _)| *at == member)
                .map(|(_, secs)| Duration::from_secs(secs))
        };
        assert_eq!(
            last_votes(&[1, 2, 4, 5], since),
            "2 412 s ago; 5 3 s ago; 1,4 not since this process started"
        );
        assert_eq!(last_votes(&[], since), "");
        let many: Vec<u32> = (0..70).collect();
        let line = last_votes(&many, |_| Some(Duration::from_secs(9)));
        assert_eq!(line.matches(" s ago").count(), LISTED);
        assert!(line.ends_with("63 9 s ago; +6"), "{line}");
    }

    /// A stall line's context renders each cause field, `none` or
    /// `unknown` for what is not known, and lists the first
    /// [`SILENT_LISTED`] nullifying members, labelling only those and
    /// counting the rest: every member of a 25-member committee is named.
    #[test]
    fn a_stall_context_renders_its_cause_fields_and_bounds_its_nullifiers() {
        let label = |member: usize| format!("{member} {member:016x}");
        let context = |nullifiers: usize| {
            let mut labelled = 0;
            let prev_nullifiers = listed_labels(0..nullifiers, |member| {
                labelled += 1;
                label(member)
            });
            let nullify = (0..nullifiers as u32).collect::<Vec<_>>();
            let context = StallContext {
                global_sync_active: Some(true),
                since_global_withhold_end: Some(Duration::from_millis(42_900)),
                global_frame: Some(5 * 720 + 3),
                epoch_frames: 720,
                views: Some(ViewVotes {
                    now: Some(VoteCounts::of(&view(&[], &[0, 1, 2], &[]))),
                    prev: Some(VoteCounts::of(&view(&[4], &nullify, &[4]))),
                    prev_nullifiers,
                }),
            };
            (context.to_string(), labelled)
        };
        let line = |nullifiers: usize, listed: &str| {
            format!(
                "global_sync_active=true secs_since_global_withhold_end=42 global_frame=3603 \
                 frames_since_epoch_start=3 view_notarize=0 view_nullify=3 view_finalize=0 \
                 prev_view_notarize=1 prev_view_nullify={nullifiers} prev_view_finalize=1 \
                 prev_view_nullifiers={listed}"
            )
        };
        let names = |members: std::ops::Range<usize>| members.map(label).collect::<Vec<_>>();
        assert_eq!(
            context(25),
            (line(25, &names(0..25).join("; ")), 25),
            "stall context fields or nullifier bound wrong"
        );
        assert_eq!(
            context(40),
            (
                line(40, &format!("{}; +8", names(0..SILENT_LISTED).join("; "))),
                SILENT_LISTED
            ),
            "stall context fields or nullifier bound wrong"
        );
        let unknown = StallContext {
            epoch_frames: 720,
            views: Some(ViewVotes::default()),
            ..Default::default()
        };
        assert_eq!(
            unknown.to_string(),
            "global_sync_active=unknown secs_since_global_withhold_end=none global_frame=none \
             frames_since_epoch_start=none view_votes=none prev_view_votes=none \
             prev_view_nullifiers=none"
        );
        let ended = StallContext {
            global_sync_active: Some(false),
            global_frame: Some(720),
            epoch_frames: 720,
            ..Default::default()
        };
        assert_eq!(
            ended.to_string(),
            "global_sync_active=false secs_since_global_withhold_end=none global_frame=720 \
             frames_since_epoch_start=0"
        );
    }

    /// A completion is stamped at the first poll after it, once;
    /// completions before the clock was made are not counted.
    #[test]
    fn an_install_is_stamped_at_the_poll_after_it_completes() {
        let mut clock = InstallClock::new(1);
        let start = Instant::now();
        clock.poll(1, start);
        assert_eq!(
            clock.since(start + 5 * SECOND),
            None,
            "install stamped without a completion"
        );
        clock.poll(2, start + 10 * SECOND);
        clock.poll(2, start + 20 * SECOND);
        assert_eq!(
            clock.since(start + 25 * SECOND),
            Some(15 * SECOND),
            "install stamped without a completion"
        );
        clock.poll(3, start + 30 * SECOND);
        assert_eq!(clock.since(start + 31 * SECOND), Some(SECOND));
    }
}
